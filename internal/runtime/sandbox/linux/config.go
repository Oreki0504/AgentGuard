// Package linux implements the trusted Linux sandbox launcher contract.
package linux

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Version 4 requires a fresh network namespace and binds two additional
	// source descriptors for the Go profile. Reject older launchers.
	Version               = 4
	DefaultStartupTimeout = 5 * time.Second
	MaxStartupTimeout     = 30 * time.Second
	MaxConfigSize         = 64 * 1024
	MaxWorkloadIDBytes    = 256

	MinTerminationGrace = 100 * time.Millisecond
	MaxTerminationGrace = 10 * time.Second

	goRootTarget     = "/opt/go"
	goCacheTarget    = "/cache/go"
	goBuildTarget    = "/build"
	ProxyConnections = 16
	ProxyActivate    = 1
	ProxyAddress     = "127.0.0.1:18080"
)

// BindMount and File are operator-authorized host exposures, never request
// fields. Directories are always nosuid, nodev and noexec. Files are copied
// into the private tmpfs and form the approved executable/library set.
type BindMount struct {
	Source   string
	Target   string
	ReadOnly bool
}

type File struct {
	Source string
	Target string
}

type Config struct {
	Version        int
	WorkloadID     string
	Argv           []string
	Env            []string
	WorkingDir     string
	Rootfs         string
	StartupTimeout time.Duration
	Mounts         []BindMount
	Files          []File
	// Both paths are supplied by the trusted Runtime or both absent. They
	// have dedicated descriptor slots and fixed destinations and modes.
	GoRoot, GoCache string
	// The host supplies the pinned per-Workload socket out of band. Only
	// the mode bit is serialized. Never pass a host socket path to the guest.
	Controlled bool
	ProxyPin   *os.File `json:"-"`
	// OnGuestExit is "wait" (drain descendants) or "terminate".
	OnGuestExit string
	// TerminationGrace is the SIGTERM-to-SIGKILL delay PID1 uses under the
	// terminate policy.
	TerminationGrace time.Duration
}

// The executable exception exists only in the derived mount table. No
// generic BindMount (including one from a legacy configuration) can set it.
type directoryMount struct {
	BindMount
	toolchain bool
}

func (c Config) directories() []directoryMount {
	dirs := make([]directoryMount, 0, len(c.Mounts)+2)
	for _, mount := range c.Mounts {
		dirs = append(dirs, directoryMount{BindMount: mount})
	}
	if c.GoRoot != "" {
		dirs = append(dirs,
			directoryMount{BindMount: BindMount{Source: c.GoRoot, Target: goRootTarget, ReadOnly: true}, toolchain: true},
			directoryMount{BindMount: BindMount{Source: c.GoCache, Target: goCacheTarget}},
		)
	}
	return dirs
}

func cleanAbsolute(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}

func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// Validate checks both launch framing and the C contract before allocation.
func (c Config) Validate() error {
	if _, err := encodeBootstrapConfig(c); err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil || len(data) > MaxConfigSize {
		return fmt.Errorf("launch configuration exceeds frame bounds")
	}
	return nil
}

func (c Config) validateBase() error {
	if c.Version != Version || c.WorkloadID == "" || len(c.WorkloadID) > MaxWorkloadIDBytes || strings.ContainsRune(c.WorkloadID, 0) {
		return fmt.Errorf("invalid protocol version or workload identity")
	}
	if len(c.Argv) == 0 || !cleanAbsolute(c.Argv[0]) || c.Argv[0] == "/" {
		return fmt.Errorf("guest executable must be an absolute, clean path")
	}
	for _, arg := range c.Argv {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("NUL in argument")
		}
	}
	seenEnv := map[string]bool{}
	for _, env := range c.Env {
		key, _, ok := strings.Cut(env, "=")
		if !ok || key == "" || strings.ContainsRune(env, 0) || seenEnv[key] {
			return fmt.Errorf("invalid or duplicate environment key")
		}
		seenEnv[key] = true
	}
	if !cleanAbsolute(c.WorkingDir) || !cleanAbsolute(c.Rootfs) || c.Rootfs == "/" {
		return fmt.Errorf("invalid working directory or rootfs")
	}
	if c.StartupTimeout <= 0 || c.StartupTimeout > MaxStartupTimeout {
		return fmt.Errorf("startup timeout must be positive and at most %s", MaxStartupTimeout)
	}
	if c.OnGuestExit != "wait" && c.OnGuestExit != "terminate" {
		return fmt.Errorf("on_guest_exit must be wait or terminate")
	}
	if c.TerminationGrace < MinTerminationGrace || c.TerminationGrace > MaxTerminationGrace {
		return fmt.Errorf("termination grace must be between %s and %s", MinTerminationGrace, MaxTerminationGrace)
	}
	if len(c.Mounts) > 32 || len(c.Files) == 0 || len(c.Files) > 32 {
		return fmt.Errorf("invalid number of filesystem exposures")
	}
	if c.GoRoot != "" || c.GoCache != "" {
		if !cleanAbsolute(c.GoRoot) || c.GoRoot == "/" || !utf8.ValidString(c.GoRoot) ||
			!cleanAbsolute(c.GoCache) || c.GoCache == "/" || !utf8.ValidString(c.GoCache) ||
			overlaps(c.GoRoot, c.GoCache) || overlaps(c.GoRoot, c.Rootfs) || overlaps(c.GoCache, c.Rootfs) {
			return fmt.Errorf("invalid Go toolchain or cache source")
		}
		for _, m := range c.Mounts {
			if m.Target != "/workspace" || overlaps(m.Source, c.GoRoot) || overlaps(m.Source, c.GoCache) {
				return fmt.Errorf("invalid Go workspace mapping")
			}
		}
		for _, f := range c.Files {
			if overlaps(f.Source, c.GoCache) {
				return fmt.Errorf("approved file overlaps Go cache")
			}
		}
	}
	targets := []string{}
	validate := func(source, target string, directory bool) error {
		if !cleanAbsolute(source) || source == "/" || !cleanAbsolute(target) || target == "/" {
			return fmt.Errorf("exposure paths must be absolute, clean and non-root")
		}
		for _, reserved := range []string{"/proc", "/dev", "/tmp", "/.oldroot", goRootTarget, goCacheTarget, goBuildTarget} {
			if overlaps(target, reserved) {
				return fmt.Errorf("reserved guest target: %s", target)
			}
		}
		if directory {
			for _, reserved := range []string{"/bin", "/lib", "/lib64", "/usr"} {
				if overlaps(target, reserved) {
					return fmt.Errorf("directory overlaps guest tools: %s", target)
				}
			}
		}
		for _, previous := range targets {
			if overlaps(target, previous) {
				return fmt.Errorf("overlapping guest targets")
			}
		}
		targets = append(targets, target)
		return nil
	}
	for _, f := range c.Files {
		if err := validate(f.Source, f.Target, false); err != nil {
			return err
		}
	}
	for _, m := range c.Mounts {
		if err := validate(m.Source, m.Target, true); err != nil {
			return err
		}
	}
	return nil
}
