package project

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWritePatch(t *testing.T) {
	source, work := t.TempDir(), t.TempDir()
	for _, f := range []struct{ name, old, new string }{
		{"edit.go", "0\n1\n2\n3\n4\nOLD\n6\n7\n8\n9\n10\n", "0\n1\n2\n3\n4\nNEW\n6\n7\n8\n9\n10\n"},
		{"fill", "", "test"},
		{"truncate", "word", ""},
		{"名前 space \" tab", "before", "after"},
		{"crlf", "a\r\nb\r\n", "c\r\nb\r\n"},
		{"binary", "x\x00", "x\x00"},
		{"prepend", "x\ny", "new\nx\ny"},
		{"append", "x\ny\n", "x\ny\nnew\n"},
	} {
		put(t, source, "src/"+f.name, f.old)
		put(t, work, "src/"+f.name, f.new)
	}
	put(t, source, "src/.env", "secret")
	put(t, source, "src/delete", "gone")
	put(t, source, "src/remove empty", "")
	put(t, work, "src/add/new", "new")
	put(t, work, "src/add/empty", "")
	s := snapshot(t, source, "src")
	var b bytes.Buffer
	if err := s.WritePatch(t.Context(), work, &b); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"@@ -3,7 +3,7 @@", "-OLD\n+NEW", "\\ No newline at end of file", "new file mode", "deleted file mode"} {
		if !strings.Contains(b.String(), text) {
			t.Errorf("patch missing %q\n%s", text, b.String())
		}
	}
	if strings.Contains(b.String(), "binary") || strings.Contains(b.String(), ".env") {
		t.Fatal("unmodified or excluded file escaped into patch")
	}
	t.Run("git checks both directions without applying", func(t *testing.T) {
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("git unavailable")
		}
		for _, dir := range []string{source, work} {
			args := []string{"apply", "--check"}
			if dir == work {
				args = append(args, "--reverse")
			}
			cmd := exec.CommandContext(t.Context(), "git", args...)
			cmd.Dir = dir
			cmd.Env = []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CEILING_DIRECTORIES=" + filepath.Dir(dir)}
			cmd.Stdin = bytes.NewReader(b.Bytes())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %v: %s\n%s", args, err, out, b.String())
			}
		}
	})
	put(t, source, "src/edit.go", "later checkout edit")
	var again bytes.Buffer
	if err := s.WritePatch(t.Context(), work, &again); err != nil || !bytes.Equal(b.Bytes(), again.Bytes()) {
		t.Fatalf("patch depended on current host data: %v", err)
	}
}

func TestRejectDirectoryReplacedByFile(t *testing.T) {
	for _, kind := range []string{"empty", "contents", "excluded"} {
		t.Run(kind, func(t *testing.T) {
			source, work := t.TempDir(), t.TempDir()
			put(t, source, "src/keep", "before")
			if err := os.Mkdir(filepath.Join(source, "src/sub"), 0700); err != nil {
				t.Fatal(err)
			}
			if kind != "empty" {
				put(t, source, "src/sub/file", "original")
			}
			if kind == "excluded" {
				put(t, source, "src/sub/.env", "not imported")
			}
			s := snapshot(t, source, "src")
			put(t, work, "src/keep", "after")
			put(t, work, "src/sub", "replacement")
			var buf bytes.Buffer
			if err := s.WritePatch(t.Context(), work, &buf); err == nil || buf.Len() != 0 {
				t.Fatalf("directory replacement reached patch writer: %v, %d bytes", err, buf.Len())
			}
		})
	}
}

func TestRejectUnsafeOutputs(t *testing.T) {
	base := t.TempDir()
	put(t, base, "selected/f", "x")
	put(t, base, "other/file", "y")
	s := snapshot(t, base, "selected", "other/file")
	for _, name := range []string{"selected/.env", "selected/sub/.git/hooks/post-checkout", "selected/dist/item",
		"unselected", "selected2/f", "other/new", "selected/line\nbreak", "selected/f/file"} {
		work := t.TempDir()
		put(t, work, name, "new")
		if err := s.WritePatch(t.Context(), work, io.Discard); err == nil {
			t.Errorf("exported %q", name)
		}
	}
	for _, data := range []string{"a\x00b", "\xff"} {
		work := t.TempDir()
		put(t, work, "selected/f", data)
		if err := s.WritePatch(t.Context(), work, io.Discard); err == nil {
			t.Error("exported binary change")
		}
	}
	work := t.TempDir()
	if err := os.Symlink(base, filepath.Join(work, "selected")); err != nil {
		t.Fatal(err)
	}
	if err := s.WritePatch(t.Context(), work, io.Discard); err == nil {
		t.Error("followed output link")
	}
}

type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }

func TestPatchLimitsAndCancellation(t *testing.T) {
	base, work := t.TempDir(), t.TempDir()
	put(t, base, "dir/f", "same\n")
	put(t, work, "dir/f", "same\n")
	s := snapshot(t, base, "dir")
	var b bytes.Buffer
	if err := s.WritePatch(t.Context(), work, &b); err != nil || b.Len() != 0 {
		t.Fatalf("unchanged project: %d bytes: %v", b.Len(), err)
	}
	put(t, work, "dir/f", "same\nnew\n")
	if err := s.writePatch(t.Context(), work, &b, limits{4, 1}, MaxPatchBytes); err != nil {
		t.Fatal(err)
	}
	n := int64(b.Len())
	if err := s.writePatch(t.Context(), work, io.Discard, limits{4, 1}, n); err != nil {
		t.Error(err)
	}
	for _, check := range []struct {
		limit limits
		size  int64
	}{{limits{4, 0}, n}, {limits{3, 1}, n}, {limits{4, 1}, n - 1}} {
		if err := s.writePatch(t.Context(), work, io.Discard, check.limit, check.size); err == nil {
			t.Errorf("accepted over-limit patch %+v", check)
		}
	}
	if err := s.WritePatch(t.Context(), work, writerFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe })); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writer failed: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := s.WritePatch(ctx, work, writerFunc(func(p []byte) (int, error) { cancel(); return len(p), nil }))
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation during export was lost", err)
	}
}
