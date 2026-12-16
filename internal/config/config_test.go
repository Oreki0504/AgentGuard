package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func writeConfig(t *testing.T, dir, body string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

const example = `{
  "limits": {"max_timeout": "10m", "max_memory": "4GiB", "host_reserve": "1GiB", "max_tasks": 1024, "max_cpu": 2},
  "defaults": {"timeout": "2m", "memory": "1GiB", "tasks": 256, "cpu": 1},
  "admission": {"min_free_memory": "512MiB"},
  "lifecycle": {"on_guest_exit": "wait", "termination_grace": "1s"}
}`

func TestParseExample(t *testing.T) {
	f, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(f.Limits.MaxTimeout) != 10*time.Minute || f.Limits.MaxMemory != 4<<30 || f.Limits.MaxTasks != 1024 ||
		f.Limits.MaxCPU != 2 || f.Defaults.Tasks != 256 || f.Admission.MinFreeMemory != 512<<20 ||
		f.Lifecycle.OnGuestExit != "wait" || time.Duration(f.Lifecycle.TerminationGrace) != time.Second {
		t.Fatalf("parsed = %+v", f)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, body := range map[string]string{
		"unknown key":      `{"limits": {"max_memroy": "1GiB"}}`,
		"bad unit":         `{"limits": {"max_memory": "4GB"}}`,
		"bad duration":     `{"defaults": {"timeout": "two minutes"}}`,
		"negative tasks":   `{"limits": {"max_tasks": -1}}`,
		"negative cpu":     `{"defaults": {"cpu": -0.5}}`,
		"overflow cpu":     `{"defaults": {"cpu": 1e30}}`,
		"overflow limit":   `{"limits": {"max_cpu": 1e308}}`,
		"sub-millicore":    `{"limits": {"max_cpu": 0.0004}}`,
		"underflow cpu":    `{"limits": {"max_cpu": 1e-999}}`,
		"string cpu":       `{"defaults": {"cpu": "1.5"}}`,
		"negative grace":   `{"lifecycle": {"termination_grace": "-1s"}}`,
		"unknown policy":   `{"lifecycle": {"on_guest_exit": "ignore"}}`,
		"trailing data":    `{} {}`,
		"number as memory": `{"limits": {"max_memory": 4096}}`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if f, err := Parse([]byte(`{}`)); err != nil || f.Limits.MaxMemory != 0 {
		t.Fatalf("empty config must use defaults: %+v %v", f, err)
	}
}

func TestCPUFromConfig(t *testing.T) {
	f, err := Parse([]byte(`{"limits":{"max_cpu":1.001},"defaults":{"cpu":0.25}}`))
	if err != nil || f.Limits.MaxCPU.MilliCores() != 1001 || f.Defaults.CPU.MilliCores() != 250 {
		t.Fatalf("fractional CPU: %+v, %v", f, err)
	}
	f, err = Parse([]byte(`{"limits":{"max_cpu":0},"defaults":{"cpu":0.0e-2}}`))
	if err != nil || f.Limits.MaxCPU != 0 || f.Defaults.CPU != 0 {
		t.Fatalf("zero should select defaults: %+v, %v", f, err)
	}
}

func TestParseSize(t *testing.T) {
	for text, want := range map[string]int64{"0": 0, "1024": 1024, "512MiB": 512 << 20, "4GiB": 4 << 30, "1 KiB": 1024, "10B": 10} {
		if got, err := ParseSize(text); err != nil || got != want {
			t.Errorf("%q = %d, %v; want %d", text, got, err, want)
		}
	}
	for _, bad := range []string{"", "1.5GiB", "-1MiB", "4G", "lots"} {
		if _, err := ParseSize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoadOrder(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, `{"defaults": {"tasks": 64}}`, 0o600)

	l, err := Load(path, env(nil))
	if err != nil || l.Path != path || l.CandidatePath != path || l.File.Defaults.Tasks != 64 || l.Source() != "config: "+path {
		t.Fatalf("explicit: %+v %v", l, err)
	}
	l, err = Load("", env(map[string]string{"AGENTGUARD_CONFIG": path}))
	if err != nil || l.Path != path {
		t.Fatalf("env: %+v %v", l, err)
	}
	xdg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(xdg, "agentguard"), 0o700); err != nil {
		t.Fatal(err)
	}
	xdgPath := writeConfig(t, filepath.Join(xdg, "agentguard"), `{}`, 0o600)
	l, err = Load("", env(map[string]string{"XDG_CONFIG_HOME": xdg}))
	if err != nil || l.Path != xdgPath {
		t.Fatalf("xdg: %+v %v", l, err)
	}
	// Missing optional file: built-in defaults.
	home := t.TempDir()
	l, err = Load("", env(map[string]string{"HOME": home}))
	if err != nil || l.Path != "" || l.Source() != "default" || l.CandidatePath != filepath.Join(home, ".config", "agentguard", "config.json") {
		t.Fatalf("default: %+v %v", l, err)
	}
	// Missing explicitly named file: error.
	if _, err := Load(filepath.Join(dir, "absent.json"), env(nil)); err == nil {
		t.Fatal("missing explicit config accepted")
	}
	if _, err := Load("relative.json", env(nil)); err == nil {
		t.Fatal("relative config path accepted")
	}
}

func TestLoadRejectsUntrustedFiles(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, `{}`, 0o620)
	if _, err := Load(path, env(nil)); err == nil || !strings.Contains(err.Error(), "writable by group") {
		t.Fatalf("group-writable: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, env(nil)); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}
	big := writeConfig(t, t.TempDir(), `{}`+strings.Repeat(" ", maxFileSize), 0o600)
	if _, err := Load(big, env(nil)); err == nil {
		t.Fatal("oversized config accepted")
	}
	if _, err := Load(dir, env(nil)); err == nil {
		t.Fatal("directory accepted as config")
	}
}

func TestWithin(t *testing.T) {
	dir := t.TempDir()
	inner := filepath.Join(dir, "a", "config.json")
	if !Within(inner, dir) || !Within(dir, dir) || Within(dir+"-other/x", dir) || Within("/etc/passwd", dir) {
		t.Fatal("Within is wrong")
	}
}

func TestWithinMissingConfigThroughSymlinks(t *testing.T) {
	dir := t.TempDir()
	via := filepath.Join(dir, "via")
	if err := os.Mkdir(via, 0o700); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	link := filepath.Join(via, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("via/link", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "alias", "agentguard", "config.json")
	if !Within(path, target) || !Within(path, via) || !Within(path, dir) || !Within(path, "/") || Within(path, t.TempDir()) {
		t.Fatal("expected protection for the link and its target, even when the config directory is missing")
	}
}

func TestWithinFailsClosedOnSymlinkLoop(t *testing.T) {
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink("loop", loop); err != nil {
		t.Fatal(err)
	}
	if !Within(filepath.Join(loop, "config.json"), t.TempDir()) {
		t.Fatal("allowed writable mount despite an unresolvable config path")
	}
}

// The shipped example must stay valid.
func TestShippedExampleParses(t *testing.T) {
	data, err := os.ReadFile("../../contrib/agentguard.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatal(err)
	}
}
