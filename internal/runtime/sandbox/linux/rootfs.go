package linux

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// The Bootstrap source is pinned by Runtime and checked against the installed
// image before namespace rootfs preparation. No direct-Guest layout is exposed.
func prepareBootstrapRootfs(c Config, sources []*os.File, bootstrap *os.File) error {
	return prepareProfileRootfs(c, sources, bootstrap, nil)
}

func prepareProfileRootfs(c Config, sources []*os.File, bootstrap *os.File, relay *loopbackRelay) error {
	if bootstrap == nil {
		return fmt.Errorf("missing trusted bootstrap")
	}
	if err := validateBootstrapConfig(c); err != nil {
		return err
	}
	if c.Controlled != (relay != nil) {
		return errors.New("wrong network profile")
	}
	return prepareRootfsLayout(c, sources, bootstrap, relay)
}

func prepareRootfsLayout(c Config, sources []*os.File, bootstrap *os.File, relay *loopbackRelay) error {
	directories := c.directories()
	if len(sources) != len(c.Files)+len(directories) {
		return fmt.Errorf("incorrect source descriptor count")
	}
	info, err := os.Lstat(c.Rootfs)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("rootfs must be a private directory")
	}
	entries, err := os.ReadDir(c.Rootfs)
	if err != nil || len(entries) != 0 {
		return fmt.Errorf("rootfs must be empty")
	}
	if err := makePrivate(); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", c.Rootfs, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=64m,mode=0700"); err != nil {
		return err
	}
	for _, dir := range []string{"proc", "dev", "tmp", ".oldroot"} {
		if err := os.Mkdir(filepath.Join(c.Rootfs, dir), 0700); err != nil {
			return err
		}
	}
	if bootstrap != nil {
		if err := os.Mkdir(filepath.Join(c.Rootfs, ".agentguard"), 0755); err != nil {
			return err
		}
		if err := copyApprovedFile(bootstrap, filepath.Join(c.Rootfs, bootstrapEntry)); err != nil {
			return err
		}
		if err := mountBootstrapWritableAreas(c); err != nil {
			return err
		}
		if relay != nil {
			if err := relay.prepare(c.Rootfs); err != nil {
				return err
			}
		}
	}
	for i, file := range c.Files {
		target := filepath.Join(c.Rootfs, file.Target)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := copyApprovedFile(sources[i], target); err != nil {
			return err
		}
	}
	for i, m := range directories {
		target := filepath.Join(c.Rootfs, m.Target)
		if err := os.MkdirAll(target, 0700); err != nil {
			return err
		}
		if err := bindVerifiedDirectory(
			sources[len(c.Files)+i],
			m,
			target,
			bootstrap != nil,
		); err != nil {
			return fmt.Errorf(
				"bind mount target=%q readonly=%t: %w",
				m.Target,
				m.ReadOnly,
				err,
			)
		}
	}
	// proc is mounted only by namespace PID 1, and exposes that PID namespace.
	if err := syscall.Mount("proc", filepath.Join(c.Rootfs, "proc"), "proc", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return err
	}
	null := filepath.Join(c.Rootfs, "dev/null")
	f, err := os.OpenFile(null, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	f.Close()
	if err := syscall.Mount("/dev/null", null, "", syscall.MS_BIND, ""); err != nil {
		return err
	}
	if err := syscall.Mount("", null, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_NOSUID|syscall.MS_NOEXEC, ""); err != nil {
		return err
	}
	// Drop every host source FD before detaching the old root.
	for _, source := range sources {
		closeSource := source.Close
		if bootstrap != nil {
			closeSource = func() error { return closeVerified(source) }
		}
		if err := closeSource(); err != nil {
			return err
		}
	}
	if bootstrap != nil {
		if err := closeVerified(bootstrap); err != nil {
			return err
		}
	}
	if err := syscall.PivotRoot(c.Rootfs, filepath.Join(c.Rootfs, ".oldroot")); err != nil {
		return err
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	if err := syscall.Unmount("/.oldroot", syscall.MNT_DETACH); err != nil {
		return err
	}
	if err := os.Remove("/.oldroot"); err != nil {
		return err
	}
	if bootstrap != nil {
		// The bound device retains host root ownership, so the parent's owner
		// rules on the staging rootfs cannot authorize reopening it there.
		// After pivot and old-root detach, use the existing /dev/null rule.
		if err := rebindBootstrapNullStdio("/dev/null"); err != nil {
			return err
		}
		if err := syscall.Mount("", "/", "", syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
			return err
		}
		return verifyBootstrapMounts(c)
	}
	return nil
}

const maxApprovedFileBytes = 32 << 20

func copyApprovedFile(source *os.File, target string) error {
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(source, maxApprovedFileBytes+1))
	if copyErr != nil {
		return errors.Join(copyErr, f.Close())
	}
	if n > maxApprovedFileBytes {
		return errors.Join(fmt.Errorf("approved tool too large"), f.Close())
	}
	// An inherited 0077 umask leaves dash unable to find subsequent tools
	// on PATH. Set the mode only on this new copy in the private rootfs.
	return errors.Join(f.Chmod(0755), f.Close())
}

type privateArea struct {
	target  string
	sizeMiB uint64
	noexec  bool
}

func (c Config) privateAreas() []privateArea {
	areas := []privateArea{{target: "/tmp", sizeMiB: 16, noexec: true}}
	if c.GoRoot != "" {
		areas[0].sizeMiB = 64
		areas = append(areas, privateArea{target: goBuildTarget, sizeMiB: 512})
	}
	for _, mount := range c.Mounts {
		if mount.Target == "/workspace" {
			return areas
		}
	}
	return append(areas, privateArea{target: "/workspace", sizeMiB: 16, noexec: true})
}

func mountBootstrapWritableAreas(c Config) error {
	for _, area := range c.privateAreas() {
		dir := filepath.Join(c.Rootfs, area.target)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV)
		if area.noexec {
			flags |= syscall.MS_NOEXEC
		}
		if err := syscall.Mount("tmpfs", dir, "tmpfs", flags, fmt.Sprintf("size=%dm,mode=0700", area.sizeMiB)); err != nil {
			return err
		}
	}
	return nil
}

func verifyBootstrapMounts(c Config) error {
	return checkBootstrapMounts(c, syscall.Statfs)
}

func checkBootstrapMounts(c Config, statfs func(string, *syscall.Statfs_t) error) error {
	check := func(target string, readOnly, noexec bool, tmpfsMiB uint64) error {
		var fs syscall.Statfs_t
		if err := statfs(target, &fs); err != nil {
			return err
		}
		flags := uint64(fs.Flags)
		if flags&syscall.MS_NOSUID == 0 || flags&syscall.MS_NODEV == 0 ||
			(flags&syscall.MS_RDONLY != 0) != readOnly || (flags&syscall.MS_NOEXEC != 0) != noexec {
			return fmt.Errorf("unexpected mount flags for %s", target)
		}
		const tmpfsMagic = 0x01021994
		if tmpfsMiB != 0 && (fs.Type != tmpfsMagic || fs.Frsize <= 0 ||
			fs.Blocks == 0 || fs.Blocks != (tmpfsMiB<<20)/uint64(fs.Frsize)) {
			return fmt.Errorf("unexpected tmpfs capacity for %s", target)
		}
		return nil
	}
	if err := check("/", true, false, 64); err != nil {
		return err
	}
	for _, area := range c.privateAreas() {
		if err := check(area.target, false, area.noexec, area.sizeMiB); err != nil {
			return err
		}
	}
	for _, mount := range c.directories() {
		if err := check(mount.Target, mount.ReadOnly, !mount.toolchain, 0); err != nil {
			return err
		}
	}
	return nil
}

func reopenVerifiedDirectory(path string, pinned *os.File) (*os.File, error) {
	// Reopen the path inside the current mount namespace.
	current, err := openSource(path, true)
	if err != nil {
		return nil, fmt.Errorf("reopen approved directory: %w", err)
	}

	// The original FD was opened by the trusted Runtime.
	originalInfo, err := pinned.Stat()
	if err != nil {
		current.Close()
		return nil, fmt.Errorf("stat pinned directory: %w", err)
	}

	currentInfo, err := current.Stat()
	if err != nil {
		current.Close()
		return nil, fmt.Errorf("stat reopened directory: %w", err)
	}

	// Refuse to mount a different filesystem object.
	if !os.SameFile(originalInfo, currentInfo) {
		current.Close()
		return nil, fmt.Errorf("approved directory changed before mount")
	}

	return current, nil
}

func bindVerifiedDirectory(
	pinned *os.File,
	m directoryMount,
	target string,
	verifyClose bool,
) (result error) {
	current, err := reopenVerifiedDirectory(m.Source, pinned)
	if err != nil {
		return err
	}
	defer func() {
		if verifyClose {
			result = errors.Join(result, closeVerified(current))
		} else {
			current.Close()
		}
	}()

	// This FD was opened in the current mount namespace.
	source := fmt.Sprintf("/proc/self/fd/%d", current.Fd())

	if err := bindDirectory(source, target, m); err != nil {
		return err
	}
	// A missing /opt/go bind would inherit the root's read-only executable
	// flags. Verify the mounted object before releasing any source handles.
	expected, err := current.Stat()
	if err != nil {
		return err
	}
	mounted, err := os.Stat(target)
	if err != nil || !os.SameFile(expected, mounted) {
		return fmt.Errorf("bound directory identity mismatch")
	}
	return nil
}
