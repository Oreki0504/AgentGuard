package linux

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestBootstrapWireContract(t *testing.T) {
	c := testConfig(t)
	c.Argv = []string{"/bin/sh", "", "-c", "printf ok"}
	c.Env = []string{"A=1", "EMPTY="}
	data, err := encodeBootstrapConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("/\x00/bin/sh\x00\x00-c\x00printf ok\x00A=1\x00EMPTY=\x00")
	// Literal independent header for the documented C protocol: version 2,
	// payload length 35, argc 4, envc 2, Shell profile.
	header, err := hex.DecodeString("4147424f4f54000200000023000000040000000200000000")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, append(header, payload...)) {
		t.Fatalf("wrong C contract bytes: %x", data)
	}
	for _, profile := range []byte{1, 2, 3} {
		cfg := c
		cfg.Controlled = profile&2 != 0
		if profile&1 != 0 {
			cfg.GoRoot, cfg.GoCache = "/opt/approved-go", "/tmp/approved-cache"
		}
		header[23] = profile
		if data, err := encodeBootstrapConfig(cfg); err != nil || !bytes.Equal(data, append(header, payload...)) {
			t.Fatalf("wrong profile %d contract bytes: %x, err: %v", profile, data, err)
		}
	}
}

func TestControlledSessionRequiresAssignedSocket(t *testing.T) {
	file, err := os.Open("/usr/bin/dash")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, tc := range []struct {
		controlled bool
		pin        *os.File
	}{{true, nil}, {true, file}, {false, file}} {
		cfg := testConfig(t)
		cfg.Controlled, cfg.ProxyPin = tc.controlled, tc.pin
		bootstrap, err := os.Open("/usr/bin/dash")
		if err != nil {
			t.Fatal(err)
		}
		if s, err := Prepare(cfg, bootstrap); err == nil {
			s.Close()
			t.Fatal("accepted missing, invalid or unexpected network endpoint")
		}
		if _, err := file.Stat(); err != nil {
			t.Fatal("closed borrowed descriptor")
		}
		if _, err := bootstrap.Stat(); err == nil {
			t.Fatal("leaked owned bootstrap descriptor")
		}
	}
}

func TestBootstrapConfigRejectsUnsafeLayout(t *testing.T) {
	tests := map[string]func(*Config){
		"bootstrap file":        func(c *Config) { c.Files = append(c.Files, File{Source: "/usr/bin/dash", Target: bootstrapEntry}) },
		"bootstrap directory":   func(c *Config) { c.Mounts = []BindMount{{Source: "/tmp", Target: "/.agentguard"}} },
		"workspace executable":  func(c *Config) { c.Files[0].Target = "/workspace/sh"; c.Argv[0] = "/workspace/sh" },
		"nested workspace":      func(c *Config) { c.Mounts = []BindMount{{Source: "/tmp", Target: "/workspace/sub"}} },
		"unapproved executable": func(c *Config) { c.Argv[0] = "/bin/missing" },
		"argv count":            func(c *Config) { c.Argv = append(c.Argv, make([]string, bootstrapMaxStrings)...) },
		"env count":             func(c *Config) { c.Env = make([]string, bootstrapMaxStrings+1) },
		"path length":           func(c *Config) { c.WorkingDir = "/" + strings.Repeat("x", 4095) },
		"payload length":        func(c *Config) { c.Argv = append(c.Argv, strings.Repeat("x", MaxConfigSize)) },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			c := testConfig(t)
			change(&c)
			if _, err := encodeBootstrapConfig(c); err == nil {
				t.Fatal("unsafe bootstrap input accepted")
			}
			if c.Validate() == nil {
				t.Fatal("unsafe bootstrap input passed outer launch validation")
			}
		})
	}
}

func TestBootstrapConfigMaximumFrame(t *testing.T) {
	c := testConfig(t)
	c.Argv = append(c.Argv, "")
	base, err := encodeBootstrapConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Argv[1] = strings.Repeat("x", MaxConfigSize-len(base))
	data, err := encodeBootstrapConfig(c)
	if err != nil || len(data) != MaxConfigSize {
		t.Fatalf("maximum frame: size=%d err=%v", len(data), err)
	}
	c.Argv[1] += "x"
	if _, err := encodeBootstrapConfig(c); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestBootstrapConfigDescriptorIsReadOnlyAndUnlinked(t *testing.T) {
	t.Setenv("AGENTGUARD_SECRET", "must-not-inherit")
	c := testConfig(t)
	c.Env = []string{"EXPLICIT=only"}
	dir := t.TempDir()
	file, err := newBootstrapConfig(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY {
		t.Fatalf("configuration is not read-only: flags=%x errno=%v", flags, errno)
	}
	info, err := file.Stat()
	if err != nil || info.Sys().(*syscall.Stat_t).Nlink != 0 {
		t.Fatalf("configuration is not anonymous: %v", err)
	}
	if _, err := file.Write([]byte("tamper")); err == nil {
		t.Fatal("configuration allowed a write")
	}
	data, err := io.ReadAll(file)
	if err != nil || !bytes.Contains(data, []byte("EXPLICIT=only")) ||
		bytes.Contains(data, []byte("must-not-inherit")) {
		t.Fatalf("wrong explicit configuration: err=%v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("configuration file leaked: %v", err)
	}
	fd := file.Fd()
	if err := closeVerified(file); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0); errno != syscall.EBADF {
		t.Fatalf("configuration FD leaked: %v", errno)
	}
}

func TestBootstrapPreparationRejectsBeforeMount(t *testing.T) {
	c := testConfig(t)
	if err := prepareBootstrapRootfs(c, nil, nil); err == nil {
		t.Fatal("missing bootstrap accepted")
	}
	source, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	c.Files = append(c.Files, File{Source: "/dev/null", Target: bootstrapEntry})
	if err := prepareBootstrapRootfs(c, nil, source); err == nil {
		t.Fatal("bootstrap path collision accepted")
	}
	if _, err := os.Stat(c.Rootfs); !os.IsNotExist(err) {
		t.Fatalf("invalid input reached filesystem setup: %v", err)
	}
}

func TestCopyApprovedFileRejectsReplacement(t *testing.T) {
	dir := t.TempDir()
	source, err := os.Open("/usr/bin/dash")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := copyApprovedFile(source, target); err == nil {
		t.Fatal("existing file overwritten")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "existing" {
		t.Fatal("existing file changed")
	}
}

func TestCopyApprovedFileSetsOnlyGuestMode(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "source")
	if err := os.WriteFile(name, []byte("tool"), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target := filepath.Join(dir, "copy")
	if err := copyApprovedFile(source, target); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{name: 0600, target: 0755} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("mode for %s, want %o, got %v (%v)", path, want, info, err)
		}
	}
}

func TestApprovedCopiesBeforeProviderDispatch(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "tool")
	files := []File{{Source: file, Target: "/bin/sh"}}
	if err := checkCopies(files); err == nil {
		t.Fatal("accepted missing tool")
	}
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkCopies(files); err == nil {
		t.Fatal("accepted empty tool")
	}
	if err := os.Truncate(file, maxApprovedFileBytes); err != nil {
		t.Fatal(err)
	}
	if err := checkCopies(files); err != nil {
		t.Fatal(err)
	}
	if err := checkCopies([]File{files[0], files[0], files[0]}); err == nil {
		t.Fatal("ignored rootfs size")
	}
	if err := os.Truncate(file, maxApprovedFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if err := checkCopies(files); err == nil {
		t.Fatal("accepted oversized tool")
	}
}
