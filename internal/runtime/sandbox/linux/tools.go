package linux

import (
	"errors"
	"fmt"
	"runtime"
)

// CheckTaskFiles catches missing or unsuitable host tools before the first
// provider call. Session preparation still reopens and pins each source.
func CheckTaskFiles(files []File) error {
	if err := ValidateTrustedExecutable(BootstrapPath); err != nil {
		return fmt.Errorf("check installed Bootstrap: %w", err)
	}
	return checkCopies(append([]File{{Source: BootstrapPath, Target: bootstrapEntry}}, files...))
}

func checkCopies(files []File) error {
	var total int64
	for _, file := range files {
		f, err := openSource(file.Source, false)
		if err != nil {
			return fmt.Errorf("open approved file for %s: %w", file.Target, err)
		}
		info, err := f.Stat()
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		if info.Size() == 0 || info.Size() > maxApprovedFileBytes {
			return fmt.Errorf("invalid approved file size for %s", file.Target)
		}
		total += info.Size()
		if total > 64<<20 {
			return errors.New("approved files exceed the root filesystem limit")
		}
	}
	return nil
}

// ShellFiles is the initial approved Debian/Ubuntu amd64 tool set. Adding a
// tool requires operator-supplied File mappings, including its dependencies.
func ShellFiles() ([]File, error) {
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("default shell tool set requires Linux amd64; configure explicit files on other hosts")
	}
	return []File{
		{Source: "/usr/bin/dash", Target: "/bin/sh"},
		{Source: "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", Target: "/lib64/ld-linux-x86-64.so.2"},
		{Source: "/usr/lib/x86_64-linux-gnu/libc.so.6", Target: "/usr/lib/x86_64-linux-gnu/libc.so.6"},
	}, nil
}
