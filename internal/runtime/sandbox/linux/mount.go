package linux

import (
	"fmt"
	"syscall"
)

func makePrivate() error {
	return syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")
}

func (m directoryMount) remountFlags() uintptr {
	flags := uintptr(syscall.MS_BIND | syscall.MS_REMOUNT | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC)
	if m.ReadOnly {
		flags |= syscall.MS_RDONLY
		if m.toolchain && m.Target == goRootTarget {
			flags &^= syscall.MS_NOEXEC
		}
	}
	return flags
}

func bindDirectory(source, target string, m directoryMount) error {
	if err := syscall.Mount(
		source, target, "", syscall.MS_BIND, "",
	); err != nil {
		return fmt.Errorf(
			"initial MS_BIND source=%q target=%q: %w",
			source, target, err,
		)
	}

	if err := syscall.Mount(
		"", target, "", m.remountFlags(), "",
	); err != nil {
		return fmt.Errorf(
			"bind MS_REMOUNT target=%q: %w",
			target, err,
		)
	}

	return nil
}
