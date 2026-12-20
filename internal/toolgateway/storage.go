package toolgateway

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
)

func storageRoot(path string) (os.FileInfo, error) {
	if path == "" {
		return nil, nil // Attached-only host.
	}
	if !cleanPath(path) || path == "/" {
		return nil, fmt.Errorf("invalid workspace root")
	}
	// Apply the same no-symlink traversal as an actual task binding.
	probe, err := agruntime.OpenWorkspace("storage", path)
	if err != nil {
		return nil, err
	}
	defer probe.Close()
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !operatorOwned(info) {
		return nil, fmt.Errorf("workspace root must be operator-owned and not writable by group or others")
	}
	if !probe.Matches(info) {
		return nil, fmt.Errorf("workspace root changed")
	}
	return info, nil
}

func operatorOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0022 == 0
}

// provision owns only the private directory it creates. The trusted parent
// remains open for rollback until binding and policy preflight both succeed.
func (g *Gateway) provision(t *task, opts *ShellTaskOptions) error {
	if g.rootInfo == nil {
		return fmt.Errorf("managed tasks require a workspace root")
	}
	parent, err := os.OpenRoot(g.policy.WorkspaceRoot)
	if err != nil {
		return err
	}
	defer parent.Close()
	info, err := parent.Stat(".")
	if err != nil || !os.SameFile(g.rootInfo, info) || !operatorOwned(info) {
		return fmt.Errorf("workspace root changed")
	}
	// Keep the on-disk name independent of both the task and audit ID.
	name := "work-" + rand.Text()
	if err := parent.Mkdir(name, 0700); err != nil {
		return err
	}
	created, err := parent.Lstat(name)
	if err != nil || !created.IsDir() || created.Mode().Perm() != 0700 {
		return fmt.Errorf("cannot verify managed allocation %q, retained", name)
	}
	err = g.openWorkspace(t, filepath.Join(g.policy.WorkspaceRoot, name), created)
	if err == nil && opts != nil {
		err = g.checkShellStorage(t)
		if err == nil {
			err = stageFiles(t.path, created, opts.Inputs)
		}
		if err != nil {
			err = errors.Join(err, t.workspace.Close())
			t.workspace, t.path = nil, ""
		}
	}
	if err != nil {
		current, statErr := parent.Lstat(name)
		if statErr != nil || !current.IsDir() || !os.SameFile(created, current) {
			return errors.Join(err, fmt.Errorf("managed allocation %q changed, retained", name))
		}
		// No Guest ran. Never remove unexpected contents recursively.
		return errors.Join(err, parent.Remove(name))
	}
	return nil
}

func (g *Gateway) checkShellStorage(t *task) error {
	if g.checkQuota == nil {
		return fmt.Errorf("workspace quota check unavailable")
	}
	rule := t.shell.rule
	return g.checkQuota(t.workspace, rule.MaxStorageBytes, rule.MaxStorageFiles)
}

// Stage only caller-selected bytes in a new, private directory. No source
// traversal, links, executable metadata or implicit checkout inheritance.
func stageFiles(path string, created os.FileInfo, files map[string][]byte) (err error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(info, created) {
		return fmt.Errorf("workspace changed during staging")
	}
	var owned []string
	ownedDirs := make(map[string]bool)
	defer func() {
		if err != nil {
			for i := len(owned) - 1; i >= 0; i-- {
				err = errors.Join(err, root.Remove(owned[i]))
			}
		}
	}()
	for name, data := range files {
		if !fs.ValidPath(name) || name == "." {
			return fmt.Errorf("invalid staged file name")
		}
		for i, c := range name {
			if c != '/' {
				continue
			}
			dir := name[:i]
			if ownedDirs[dir] {
				continue
			}
			if err := root.Mkdir(dir, 0700); err != nil {
				return err
			}
			owned = append(owned, dir)
			ownedDirs[dir] = true
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		owned = append(owned, name)
		_, writeErr := f.Write(data)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
