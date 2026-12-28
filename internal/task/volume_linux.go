// Package task owns admission, private storage and result publication for a
// single native agent task.
package task

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// The image (including all guest files) is discarded after unmount and Wait.
type volume struct {
	dir, path, image string
	process          *os.Process
	done             chan struct{}
	exit             error
	mounted          bool
}

// Sample actual allocated blocks after the last Workload and before unmount.
// This includes filesystem bookkeeping and is separate from logical file size.
func (v *volume) usedBytes() *uint64 {
	var st syscall.Statfs_t
	if v == nil || syscall.Statfs(v.path, &st) != nil || st.Type != 0x65735546 ||
		st.Bfree > st.Blocks || st.Frsize <= 0 {
		return nil
	}
	used := (st.Blocks - st.Bfree) * uint64(st.Frsize)
	return &used
}

// Never pass provider credentials or ambient configuration to host utilities.
func utility(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd
}

func openVolume(ctx context.Context, fuse string, size, inodes int) (_ *volume, err error) {
	if !filepath.IsAbs(fuse) || filepath.Clean(fuse) != fuse {
		return nil, errors.New("set FUSE2FS_BIN to an absolute trusted fuse2fs path")
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		return nil, errors.New("private volumes require /dev/fuse")
	}
	dir, err := os.MkdirTemp("/tmp", "agentguard-volume-")
	if err != nil {
		return nil, err
	}
	v := &volume{dir: dir, path: filepath.Join(dir, "mount"), image: filepath.Join(dir, "volume.ext2")}
	defer func() {
		if err != nil {
			if closeErr := v.Close(); closeErr != nil {
				err = errors.Join(err, errCleanup, closeErr)
			}
		}
	}()
	if err = os.Mkdir(v.path, 0700); err != nil {
		return nil, err
	}
	img, err := os.OpenFile(v.image, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if err = errors.Join(img.Truncate(int64(size)), img.Close()); err != nil {
		return nil, err
	}
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	format := utility(setup, "/usr/sbin/mke2fs", "-q", "-t", "ext2", "-N", strconv.Itoa(inodes), "-m", "0",
		"-E", fmt.Sprintf("root_owner=%d:%d,root_perms=0700", os.Geteuid(), os.Getegid()), v.image)
	if err = format.Run(); err != nil {
		return nil, fmt.Errorf("format private volume: %w", err)
	}
	if err = v.start(setup, fuse); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *volume) start(setup context.Context, fuse string) error {
	// The creating thread stays alive until Wait so PDEATHSIG remains meaningful.
	// An expired task must not interrupt the volume before guest cleanup.
	cmd := utility(context.Background(), fuse, v.image, v.path, "-f", "-o", "no_default_opts,rw,nodev,nosuid,noexec,default_permissions,auto_unmount,attr_timeout=0,entry_timeout=0,negative_timeout=0")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	v.done = make(chan struct{})
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(v.done)
		if e := cmd.Start(); e != nil {
			started <- e
			return
		}
		v.process = cmd.Process
		started <- nil
		v.exit = cmd.Wait()
	}()
	if err := <-started; err != nil {
		return fmt.Errorf("start private volume: %w", err)
	}
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-setup.Done():
			return setup.Err()
		case <-v.done:
			return errors.New("fuse2fs stopped before mount")
		case <-timer.C:
			var st syscall.Statfs_t
			if syscall.Statfs(v.path, &st) == nil && st.Type == 0x65735546 {
				v.mounted = true
				const required = syscall.MS_NOEXEC | syscall.MS_NODEV | syscall.MS_NOSUID
				if st.Flags&required != required {
					return errors.New("missing private volume mount protections")
				}
				var stat syscall.Stat_t
				if err := syscall.Stat(v.path, &stat); err != nil {
					return err
				}
				if stat.Uid != uint32(os.Geteuid()) || stat.Mode&07777 != 0700 {
					return errors.New("private volume has unsafe root permissions")
				}
				return checkRewrite(v.path)
			}
		}
	}
}

// Some fuse2fs releases retain bytes after a short O_TRUNC write.
func checkRewrite(dir string) error {
	name := filepath.Join(dir, ".rewrite-check")
	if err := os.WriteFile(name, []byte("previous"), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(name, []byte("x"), 0600); err != nil {
		return err
	}
	data, err := os.ReadFile(name)
	if err != nil || string(data) != "x" {
		return errors.New("fuse2fs failed the short rewrite check")
	}
	return os.Remove(name)
}

func (v *volume) Close() error {
	if v == nil {
		return nil
	}
	var err error
	if v.process != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if v.mounted {
			err = utility(ctx, "/usr/bin/fusermount3", "-u", v.path).Run()
		}
		if err != nil || !v.mounted {
			_ = v.process.Kill()
		}
		select {
		case <-v.done:
			// A start failure can require killing an unmounted process.
			// Its exit describes setup. Only a mounted volume owes a
			// successful exit after unmount.
			if v.mounted {
				err = errors.Join(err, v.exit)
			}
		case <-ctx.Done():
			_ = v.process.Kill()
			return errors.New("volume process cleanup unconfirmed")
		}
	}
	// Never recursively delete a mountpoint, even if setup failed.
	for _, path := range []string{v.path, v.image, v.dir} {
		if e := os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) {
			return errors.Join(err, e)
		}
	}
	return err
}
