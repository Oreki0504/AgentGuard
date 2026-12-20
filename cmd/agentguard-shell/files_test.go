package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func TestOwnerResult(t *testing.T) {
	dir := t.TempDir()
	before := map[string][]byte{"unchanged": {}, "changed": []byte("before"), "deleted": {}}
	for path, contents := range map[string]string{"unchanged": "", "changed": "after", "new": "\x00\xff"} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "result")
	out := toolgateway.TaskOutput{Path: dir, Partial: true, Attempts: 3, Admitted: 2}
	if err := writeResult(t.Context(), file, before, out); err != nil {
		t.Fatal(err)
	}
	if err := writeResult(t.Context(), file, before, out); !os.IsExist(err) {
		t.Fatal("owner file was overwritten", err)
	}
	if entries, err := os.ReadDir(filepath.Dir(file)); err != nil || len(entries) != 1 {
		t.Fatal("unexpected result directory contents", entries, err)
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unexpected permissions", info, err)
	}
	data, err := os.ReadFile(file)
	var got taskResult
	if err != nil || json.Unmarshal(data, &got) != nil || !got.Partial || got.Attempts != 3 || got.Admitted != 2 ||
		len(got.Deleted) != 1 || got.Deleted[0] != "deleted" || len(got.Changes) != 2 ||
		string(got.Changes["new"]) != "\x00\xff" || string(got.Changes["changed"]) != "after" {
		t.Fatalf("unexpected result %+v, %v", got, err)
	}
}

func TestRejectUnsafeFiles(t *testing.T) {
	for name, create := range map[string]func(string) error{
		"link": func(p string) error { return os.Symlink("/etc/passwd", p) },
		"fifo": func(p string) error { return syscall.Mkfifo(p, 0600) },
		"sparse": func(p string) error {
			if err := os.WriteFile(p, nil, 0600); err != nil {
				return err
			}
			return os.Truncate(p, storageBytes+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := create(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFiles(t.Context(), dir); err == nil {
				t.Fatal("accepted unsafe entry")
			}
			dst := filepath.Join(t.TempDir(), "result")
			if err := writeResult(t.Context(), dst, nil, toolgateway.TaskOutput{Path: dir}); err == nil {
				t.Fatal("exported unsafe entry")
			}
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Fatal("unexpected result file", err)
			}
		})
	}
}

func TestProjectRootAndEntryLimits(t *testing.T) {
	parent := t.TempDir()
	project := filepath.Join(parent, "project")
	subdir := filepath.Join(project, "dir")
	if err := os.MkdirAll(subdir, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(project, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{alias, filepath.Join(alias, "dir"), alias + "/../project"} {
		if _, err := snapshotFiles(t.Context(), path); err == nil {
			t.Fatal("accepted a link in the project root", path)
		}
	}
	// Count the subdirectory itself, even though directories are not exported.
	for i := 1; i < storageFiles; i++ {
		if err := os.WriteFile(filepath.Join(subdir, fmt.Sprint(i)), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := snapshotFiles(t.Context(), project)
	if err != nil || len(files) != storageFiles-1 || string(files["dir/42"]) != "x" {
		t.Fatal("entry limit or nested file incorrect", len(files), err)
	}
	if err := os.Mkdir(filepath.Join(project, "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFiles(t.Context(), project); err == nil {
		t.Fatal("accepted an oversized directory")
	}
}

func TestCanceledExport(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "result")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := writeResult(ctx, dst, nil, toolgateway.TaskOutput{Path: dir}); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation before snapshot", err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := publish(ctx, dst, func(w io.Writer) error {
			_, err := io.WriteString(w, "complete")
			time.Sleep(2 * time.Second)
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("ignored deadline during export", err)
		}
	})
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("result or temporary file left behind", entries, err)
	}
}
