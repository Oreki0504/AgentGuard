package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type linkFunc func(string, string) error

// publishStaged runs in place of the wrapper after successful unmount.
// Only the host can select this private directory or the owner destination.
func publishStaged(ctx context.Context, stage, dst string, link linkFunc) error {
	info, err := os.Lstat(stage)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 ||
		filepath.Dir(stage) != filepath.Dir(dst) || !strings.HasPrefix(filepath.Base(stage), ".agentguard-output.") {
		return errors.New("invalid result staging directory")
	}
	src := filepath.Join(stage, "result")
	cutoff := filepath.Join(stage, "publish-before")
	// Only remove the wrapper's private names, never the owner path. Cleanup
	// of the private copy cannot change the outcome of a successful commit.
	defer os.Remove(stage)
	defer os.Remove(cutoff)
	defer os.Remove(src)

	info, err = os.Lstat(src)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("invalid staged result")
	}
	info, err = os.Lstat(cutoff)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 20 {
		return errors.New("invalid publication cutoff")
	}
	data, err := os.ReadFile(cutoff)
	if err != nil {
		return err
	}
	ns, err := strconv.ParseInt(strings.TrimSuffix(string(data), "\n"), 10, 64)
	if err != nil || ns <= 0 {
		return errors.New("invalid publication cutoff")
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(0, ns))
	defer cancel()
	return commitResult(ctx, src, dst, link)
}

// Entering the single no-replace link attempt closes cancellation. The
// kernel can complete it after the deadline. Only the syscall result decides
// whether the owner file became visible. Never unlink it to simulate rollback.
func commitResult(ctx context.Context, src, dst string, link linkFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The context timer callback may not have been scheduled yet.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return link(src, dst)
}
