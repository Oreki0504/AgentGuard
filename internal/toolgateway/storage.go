package toolgateway

import (
	"crypto/rand"
	"errors"
	"fmt"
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
func (g *Gateway) provision(t *task) error {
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
	if err := g.openWorkspace(t, filepath.Join(g.policy.WorkspaceRoot, name), created); err != nil {
		current, statErr := parent.Lstat(name)
		if statErr != nil || !current.IsDir() || !os.SameFile(created, current) {
			return errors.Join(err, fmt.Errorf("managed allocation %q changed, retained", name))
		}
		// No Guest ran. Never remove unexpected contents recursively.
		return errors.Join(err, parent.Remove(name))
	}
	return nil
}
