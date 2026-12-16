// Package config loads the user's AgentGuard configuration file. Limits can
// only be raised or lowered here, never on the command line, so a caller that
// controls command-line arguments cannot exceed them.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxFileSize = 64 * 1024

// Duration is a JSON string such as "10m" or "1s".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return fmt.Errorf("duration must be a string like \"2m\": %w", err)
	}
	value, err := time.ParseDuration(text)
	if err != nil {
		return err
	}
	if value < 0 {
		return fmt.Errorf("duration %q must not be negative", text)
	}
	*d = Duration(value)
	return nil
}

// Size is a JSON string with a binary unit, such as "512MiB" or "4GiB".
type Size int64

func (s *Size) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return fmt.Errorf("size must be a string like \"1GiB\": %w", err)
	}
	value, err := ParseSize(text)
	if err != nil {
		return err
	}
	*s = Size(value)
	return nil
}

// ParseSize accepts a plain byte count or B, KiB, MiB, GiB, TiB suffixes.
func ParseSize(text string) (int64, error) {
	units := []struct {
		suffix string
		shift  uint
	}{{"TiB", 40}, {"GiB", 30}, {"MiB", 20}, {"KiB", 10}, {"B", 0}}
	number, shift := strings.TrimSpace(text), uint(0)
	for _, u := range units {
		if strings.HasSuffix(number, u.suffix) {
			number, shift = strings.TrimSpace(strings.TrimSuffix(number, u.suffix)), u.shift
			break
		}
	}
	value, err := strconv.ParseInt(number, 10, 64)
	if err != nil || value < 0 || value > (1<<62)>>shift {
		return 0, fmt.Errorf("invalid size %q: use a whole number with B, KiB, MiB, GiB or TiB", text)
	}
	return value << shift, nil
}

// CPU is a core count validated before conversion to integer millicores.
type CPU float64

// ParseCPU accepts a positive CPU request from a flag or config file.
func ParseCPU(text string) (CPU, error) {
	cores, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(cores) || math.IsInf(cores, 0) || cores <= 0 {
		return 0, fmt.Errorf("cpu must be a finite positive number, got %q", text)
	}
	milli := math.Round(cores * 1000)
	// The exclusive upper bound is exactly representable on both 32- and
	// 64-bit hosts. A positive value must never round to the default (0).
	if milli < 1 || milli >= float64(math.MaxInt)+1 {
		return 0, fmt.Errorf("cpu %q is out of range for integer millicores", text)
	}
	return CPU(cores), nil
}

func (c *CPU) UnmarshalJSON(data []byte) error {
	// Only a literal zero denotes the default. ParseFloat can also return
	// zero for a nonzero number whose exponent is too small to represent.
	text := string(data)
	mantissa, _, _ := strings.Cut(strings.ToLower(text), "e")
	if strings.Trim(mantissa, "-0.") == "" {
		*c = 0
		return nil
	}
	v, err := ParseCPU(text)
	if err != nil {
		return err
	}
	*c = v
	return nil
}

func (c CPU) MilliCores() int { return int(math.Round(float64(c) * 1000)) }

// File mirrors the JSON configuration. Zero values mean "use the default".
type File struct {
	Limits struct {
		MaxTimeout  Duration `json:"max_timeout"`
		MaxMemory   Size     `json:"max_memory"`
		HostReserve Size     `json:"host_reserve"`
		MaxTasks    int      `json:"max_tasks"`
		MaxCPU      CPU      `json:"max_cpu"`
	} `json:"limits"`
	Defaults struct {
		Timeout Duration `json:"timeout"`
		Memory  Size     `json:"memory"`
		Tasks   int      `json:"tasks"`
		CPU     CPU      `json:"cpu"`
	} `json:"defaults"`
	Admission struct {
		MinFreeMemory Size `json:"min_free_memory"`
	} `json:"admission"`
	Lifecycle struct {
		OnGuestExit      string   `json:"on_guest_exit"`
		TerminationGrace Duration `json:"termination_grace"`
	} `json:"lifecycle"`
}

// Loaded is a parsed configuration and where it came from.
type Loaded struct {
	File File
	// Path is the file that was read, or "" when built-in defaults apply.
	Path string
	// CandidatePath also includes a missing optional file. Writable mounts
	// must not let a guest create the configuration for the next run.
	CandidatePath string
}

// Source describes where settings came from, for messages and doctor.
func (l Loaded) Source() string {
	if l.Path == "" {
		return "default"
	}
	return "config: " + l.Path
}

// Locate returns the configuration path to use and whether it must exist.
// Order: explicit flag, $AGENTGUARD_CONFIG, then the XDG location.
func Locate(explicit string, getenv func(string) string) (path string, required bool, err error) {
	if explicit != "" {
		return explicit, true, nil
	}
	if env := getenv("AGENTGUARD_CONFIG"); env != "" {
		return env, true, nil
	}
	base := getenv("XDG_CONFIG_HOME")
	if base == "" {
		home := getenv("HOME")
		if home == "" {
			return "", false, nil
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "agentguard", "config.json"), false, nil
}

// Load finds and parses the configuration. A missing optional file yields
// built-in defaults; a missing explicitly named file is an error.
func Load(explicit string, getenv func(string) string) (Loaded, error) {
	path, required, err := Locate(explicit, getenv)
	if err != nil || path == "" {
		return Loaded{}, err
	}
	if !filepath.IsAbs(path) {
		return Loaded{}, fmt.Errorf("config path must be absolute: %q", path)
	}
	data, err := readTrusted(path)
	if errors.Is(err, os.ErrNotExist) && !required {
		return Loaded{CandidatePath: path}, nil
	}
	if err != nil {
		return Loaded{}, fmt.Errorf("config %s: %w", path, err)
	}
	file, err := Parse(data)
	if err != nil {
		return Loaded{}, fmt.Errorf("config %s: %w", path, err)
	}
	return Loaded{File: file, Path: path, CandidatePath: path}, nil
}

// readTrusted refuses files that someone other than the owner (or root)
// could have written: a symlink as the final component, the wrong owner,
// group/world write permission, or an oversized file.
func readTrusted(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("must not be a symbolic link")
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return nil, errors.New("must be a regular file")
	case st.Uid != uint32(os.Geteuid()) && st.Uid != 0:
		return nil, errors.New("must be owned by you or root")
	case st.Mode&0o022 != 0:
		return nil, errors.New("must not be writable by group or others")
	case st.Size > maxFileSize:
		return nil, fmt.Errorf("must not exceed %d bytes", maxFileSize)
	}
	return io.ReadAll(io.LimitReader(f, maxFileSize+1))
}

// Parse decodes JSON strictly: unknown keys, trailing data and negative
// values are errors.
func Parse(data []byte) (File, error) {
	var f File
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return File{}, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return File{}, errors.New("unexpected data after the JSON object")
	}
	if f.Limits.MaxTasks < 0 || f.Defaults.Tasks < 0 {
		return File{}, errors.New("tasks must not be negative")
	}
	switch f.Lifecycle.OnGuestExit {
	case "", "wait", "terminate":
	default:
		return File{}, fmt.Errorf("lifecycle.on_guest_exit must be \"wait\" or \"terminate\", got %q", f.Lifecycle.OnGuestExit)
	}
	return f, nil
}

// Within reports whether an absolute configuration path could be changed
// through an existing writable directory. Include the directories holding
// symlinks as well as their targets, and fail closed on resolution errors.
func Within(path, dir string) bool {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil || !filepath.IsAbs(root) || !filepath.IsAbs(path) {
		return true
	}
	parent := "/"
	links := 0
	for parent != root {
		if path == "" {
			return false
		}
		name, rest, _ := strings.Cut(path, "/")
		path = rest
		if name == "" {
			continue
		}
		next := filepath.Join(parent, name)
		info, err := os.Lstat(next)
		if err != nil {
			// A missing suffix cannot contain the existing mount source.
			return !errors.Is(err, os.ErrNotExist)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			parent = next
			continue
		}
		links++
		target, err := os.Readlink(next)
		if err != nil || links > 40 { // Linux pathname lookup limit
			return true
		}
		if filepath.IsAbs(target) {
			parent = "/"
		}
		path = target + "/" + path
	}
	return true
}
