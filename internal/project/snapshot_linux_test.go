package project

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func put(t *testing.T, base, path, data string) {
	t.Helper()
	name := filepath.Join(base, path)
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func snapshot(t *testing.T, base string, names ...string) *Snapshot {
	t.Helper()
	s, err := Import(t.Context(), base, names, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExplicitSelection(t *testing.T) {
	base := t.TempDir()
	put(t, base, "go.mod", "module a")
	put(t, base, "internal/workload/spec.go", "abc")
	put(t, base, "internal/workload/tests/example", "x")
	put(t, base, "internal/workload/tests/.env.local", "SECRET")
	put(t, base, "internal/workload/.git/HEAD", "SECRET")
	put(t, base, "internal/workload/sign.key", "SECRET")
	put(t, base, "internal/other/secret", "SECRET")
	put(t, base, "unselected", "SECRET")
	s := snapshot(t, base, "internal/workload/tests/example", "go.mod", "internal/workload")
	m := s.Manifest()
	want := Manifest{
		Directories: []string{"internal", "internal/workload", "internal/workload/tests"},
		Entries:     6, Bytes: 12,
		Files:   []File{{"go.mod", 8}, {"internal/workload/spec.go", 3}, {"internal/workload/tests/example", 1}},
		Skipped: []string{"internal/workload/.git", "internal/workload/sign.key", "internal/workload/tests/.env.local"},
	}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("manifest = %+v, want %+v", m, want)
	}
	if data, err := json.Marshal(m); err != nil || strings.Contains(string(data), base) || strings.Contains(string(data), "SECRET") {
		t.Fatal("unexpected local manifest contents", err)
	}
	in := s.Inputs()
	if len(in) != 3 || string(in["internal/workload/spec.go"]) != "abc" {
		t.Fatal(in)
	}
	delete(in, "go.mod")
	m.Files[0].Path = "replaced"
	m.Directories[0] = "lost"
	m.Skipped[0] = "lost"
	put(t, base, "go.mod", "new data")
	if !reflect.DeepEqual(s.Manifest(), want) || string(s.Inputs()["go.mod"]) != "module a" {
		t.Fatal("snapshot changed after import")
	}
}

func TestSnapshotKeepsEmptyDirectoriesPrivate(t *testing.T) {
	base := t.TempDir()
	put(t, base, "pkg/f", "file")
	put(t, base, "pkg/empty/.env", "excluded")
	s := snapshot(t, base, "pkg")
	dirs := s.Directories()
	if !reflect.DeepEqual(dirs, []string{"pkg", "pkg/empty"}) || !reflect.DeepEqual(s.Manifest().Directories, dirs) || s.Manifest().Entries != 3 {
		t.Fatal(dirs, s.Manifest())
	}
	dirs[0] = "altered"
	if s.Directories()[0] != "pkg" {
		t.Fatal("mutated snapshot through directory list")
	}
}

func TestRefuseUnsafeSelections(t *testing.T) {
	parent := t.TempDir()
	base := filepath.Join(parent, "project")
	put(t, base, "ok/test", "data")
	put(t, base, "filtered/.env", "secret")
	if err := os.Link(filepath.Join(base, "filtered/.env"), filepath.Join(base, "alias.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, filepath.Join(parent, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("ok", filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(base, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"", "/", filepath.Join(parent, "alias"), parent + "/alias/../project"} {
		if _, err := Import(t.Context(), root, []string{"ok"}, nil); err == nil {
			t.Errorf("accepted root %q", root)
		}
	}
	for _, name := range []string{"", ".", "..", "/ok", "ok/.", "./ok", "ok/../ok", "ok//test",
		"link", "link/test", "pipe", "filtered", "alias.txt", "ok/test\n", "ok/test/child"} {
		if _, err := Import(t.Context(), base, []string{name}, nil); err == nil {
			t.Errorf("accepted selection %q", name)
		}
	}
	if _, err := Import(t.Context(), base, nil, nil); err == nil {
		t.Error("accepted empty selections")
	}
	for _, name := range []string{".git", ".hg", ".svn", ".env", ".env.dev", ".ssh", ".aws", ".gnupg",
		".netrc", "x.key", "y.pem", "node_modules", "dist", "build"} {
		path := "dir/" + name + "/test"
		put(t, base, path, "secret")
		if _, err := Import(t.Context(), base, []string{"ok", path}, nil); err == nil {
			t.Errorf("accepted excluded selection %q", path)
		}
	}
	if err := os.Symlink("test", filepath.Join(base, "ok", "sibling")); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(t.Context(), base, []string{"ok"}, nil); err == nil {
		t.Error("accepted nested symlink")
	}
	snapshot(t, base, "ok/test") // selecting one regular file never walks its siblings
}

func TestImportAdmission(t *testing.T) {
	base := t.TempDir()
	put(t, base, "src/a", "one")
	put(t, base, "src/b", "two")
	put(t, base, "src/.env", "excluded")
	// A missing manifest alone would not prove that rejection happened
	// before the importer opened the selected files.
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	for _, name := range []string{"a", "b"} {
		if _, err := syscall.InotifyAddWatch(fd, filepath.Join(base, "src", name), syscall.IN_OPEN); err != nil {
			t.Fatal(err)
		}
	}
	selections := []string{"src/a", "src", "src/a"}
	denied := errors.New("not enough room")
	var calls int
	s, err := Import(t.Context(), base, selections, func(bytes int64) error {
		calls++
		if bytes != 6 {
			t.Fatalf("charged %d bytes for two selected files", bytes)
		}
		return denied
	})
	if s != nil || !errors.Is(err, denied) || calls != 1 {
		t.Fatalf("import after rejection: snapshot %v, error %v, calls %d", s, err, calls)
	}
	var event [syscall.SizeofInotifyEvent]byte
	if _, err := syscall.Read(fd, event[:]); err != syscall.EAGAIN {
		t.Fatalf("expected no file opens before admission, read error %v", err)
	}
}

func TestImportBounds(t *testing.T) {
	base := t.TempDir()
	put(t, base, "a/b/c", "123")
	for _, name := range []string{"a", "a/b/c"} {
		for _, limit := range []limits{{3, 3}, {3, 2}, {2, 3}} {
			_, err := importFiles(t.Context(), base, []string{name}, limit, nil)
			if (err == nil) != (limit == limits{3, 3}) {
				t.Errorf("selection %q limits %+v: %v", name, limit, err)
			}
		}
	}
	if err := os.Truncate(filepath.Join(base, "a", "b", "c"), MaxImportBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(t.Context(), base, []string{"a"}, nil); err == nil {
		t.Fatal("accepted sparse file over the logical byte limit")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Import(ctx, base, []string{"a"}, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled import: %v", err)
	}
}

// Exercise both actual limits together without allocating the full fixture on
// disk. The import must still charge and return all logical bytes.
func TestFullImportLimits(t *testing.T) {
	if os.Getenv("AGENTGUARD_TEST_IMPORT_LIMITS") != "1" {
		t.Skip("set AGENTGUARD_TEST_IMPORT_LIMITS=1 for the full 128 MiB import")
	}
	base := t.TempDir()
	put(t, base, "src/data", "")
	for i := 0; i < MaxImportEntries-2; i++ {
		if err := os.WriteFile(filepath.Join(base, "src", fmt.Sprint(i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	data := filepath.Join(base, "src", "data")
	if err := os.Truncate(data, MaxImportBytes); err != nil {
		t.Fatal(err)
	}
	names := []string{"src"}
	s, err := Import(t.Context(), base, names, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.manifest.Bytes != MaxImportBytes || s.manifest.Entries != MaxImportEntries ||
		len(s.files) != MaxImportEntries-1 || len(s.files["src/data"]) != MaxImportBytes {
		t.Fatal("failed to stage the full selection")
	}
	if _, err := ImportShell(t.Context(), base, names, nil); err == nil {
		t.Fatal("expanded Shell import limit")
	}
	put(t, base, "src/extra", "")
	if _, err := Import(t.Context(), base, names, nil); err == nil {
		t.Fatal("accepted an extra entry")
	}
}

func TestRejectEntryChangedDuringRead(t *testing.T) {
	base := t.TempDir()
	put(t, base, "f", "before")
	err := withTree(t.Context(), base, limits{100, 100}, func(tree *tree) error {
		if err := tree.inspect("f", true); err != nil {
			return err
		}
		if _, err := tree.readFile("f"); err != nil {
			return err
		}
		// Replace with the same number of bytes after reading but before
		// the final check, without changing the parent directory.
		put(t, base, "f", "change")
		return nil
	})
	if !errors.Is(err, errChanged) {
		t.Fatalf("accepted changed file: %v", err)
	}
}
