// Package hostcheck measures the resources AgentGuard can actually use on this
// host, including cgroup v2 limits, CPU quota and affinity, and checks them
// against AgentGuard's minimum requirements. It is read-only and never
// requires root.
package hostcheck

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	cgroupMount       = "/sys/fs/cgroup"
	cgroup2SuperMagic = 0x63677270
	maxControlFile    = 64 * 1024
)

// Limit is one effective resource ceiling and the file that imposed it.
type Limit struct {
	Value  float64
	Source string
}

// Capacity holds static effective ceilings. AgentGuard refuses to start when
// these are below Minimum. Current usage never affects Capacity.
type Capacity struct {
	MemoryBytes Limit
	CPUs        Limit
	PIDs        Limit
	Warnings    []string
}

// Availability holds current headroom for project import and workload
// admission. Runtime construction only checks static capacity.
type Availability struct {
	MemoryBytes Limit
	PIDs        Limit
}

// Minimum is the smallest host AgentGuard will run on.
type Minimum struct {
	MemoryBytes int64
	CPUs        float64
	PIDs        int64
}

// Allow for memory unavailable to Linux on a nominal 2 GB machine.
var DefaultMinimum = Minimum{
	MemoryBytes: 1792 << 20,
	CPUs:        1,
	PIDs:        128,
}

const MinimumMemoryLabel = "2 GB (1.75 GiB effective)"

// MemoryRequirement includes the deficit when a rounded reading might look
// large enough. Both the CLI and doctor use the same effective threshold.
func (m Minimum) MemoryRequirement(have float64) string {
	need := FormatBytes(float64(m.MemoryBytes))
	if m.MemoryBytes == DefaultMinimum.MemoryBytes {
		need = MinimumMemoryLabel
	}
	if missing := float64(m.MemoryBytes) - have; missing > 0 {
		need += ", short by " + FormatBytes(missing)
	}
	return need
}

// Shortfall describes one resource below the minimum.
type Shortfall struct {
	Resource string
	Have     string
	Need     string
	Source   string
}

// InsufficientError reports every resource below the minimum.
type InsufficientError struct {
	Shortfalls []Shortfall
}

func (e *InsufficientError) Error() string {
	parts := make([]string, 0, len(e.Shortfalls))
	for _, s := range e.Shortfalls {
		parts = append(parts, fmt.Sprintf("%s %s < %s (limited by %s)", s.Resource, s.Have, s.Need, s.Source))
	}
	return "host does not meet AgentGuard minimum requirements: " + strings.Join(parts, "; ")
}

// Env isolates the host for tests. Production code uses DefaultEnv.
type Env struct {
	// Root is prepended to every absolute host path. Production uses "/".
	Root string
	// Affinity returns the number of CPUs in this process's affinity mask.
	Affinity func() (int, error)
	// FilesystemType returns the statfs f_type of a host path.
	FilesystemType func(string) (int64, error)
}

// DefaultEnv reads the real host.
func DefaultEnv() Env {
	return Env{Root: "/", Affinity: schedAffinityCPUs, FilesystemType: statfsType}
}

func (e Env) path(hostPath string) string {
	return filepath.Join(e.Root, hostPath)
}

func (e Env) read(hostPath string) ([]byte, error) {
	f, err := os.Open(e.path(hostPath))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxControlFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxControlFile {
		return nil, fmt.Errorf("%s exceeds %d bytes", hostPath, maxControlFile)
	}
	return data, nil
}

// readOptional returns ok=false when the file does not exist. A cgroup level
// without a controller file simply imposes no limit of that kind.
func (e Env) readOptional(hostPath string) (string, bool, error) {
	data, err := e.read(hostPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(data)), true, nil
}

// ResolveCgroupRoot returns the cgroup whose ancestors bound new workloads:
// the configured delegated root, or this process's own cgroup when unset.
func ResolveCgroupRoot(env Env, configured string) (string, error) {
	if configured != "" {
		clean := path.Clean(configured)
		if !path.IsAbs(configured) || clean != configured {
			return "", fmt.Errorf("cgroup root must be a clean absolute path: %q", configured)
		}
		if clean != cgroupMount && !strings.HasPrefix(clean, cgroupMount+"/") {
			return "", fmt.Errorf("cgroup root must be under %s: %q", cgroupMount, configured)
		}
		return clean, nil
	}
	data, err := env.read("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read own cgroup: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			return path.Join(cgroupMount, path.Clean("/"+rel)), nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 entry in /proc/self/cgroup")
}

// levels returns cgroupRoot and every ancestor up to the cgroup mount, nearest
// first. Limits anywhere on this chain bound workloads created below it.
func levels(cgroupRoot string) []string {
	var out []string
	for p := cgroupRoot; ; p = path.Dir(p) {
		out = append(out, p)
		if p == cgroupMount || p == "/" {
			return out
		}
	}
}

func (e Env) requireCgroup2() error {
	if e.FilesystemType == nil {
		return fmt.Errorf("filesystem type probe is not configured")
	}
	kind, err := e.FilesystemType(e.path(cgroupMount))
	if err != nil {
		return fmt.Errorf("inspect %s: %w", cgroupMount, err)
	}
	if kind != cgroup2SuperMagic {
		return fmt.Errorf("%s is not cgroup v2 (unified hierarchy); cgroup v1 and hybrid mode are unsupported", cgroupMount)
	}
	return nil
}

// ProbeCapacity measures static effective ceilings for workloads created under
// cgroupRoot. It does not consider current usage.
func ProbeCapacity(env Env, cgroupRoot string) (Capacity, error) {
	var c Capacity
	if err := env.requireCgroup2(); err != nil {
		return c, err
	}
	chain := levels(cgroupRoot)
	if _, err := os.Stat(env.path(cgroupRoot)); err != nil {
		return c, fmt.Errorf("cgroup root %s: %w", cgroupRoot, err)
	}

	meminfo, err := readMeminfo(env)
	if err != nil {
		return c, err
	}
	total, ok := meminfo["MemTotal"]
	if !ok {
		return c, fmt.Errorf("MemTotal missing from /proc/meminfo")
	}
	c.MemoryBytes = Limit{Value: float64(total), Source: "/proc/meminfo"}
	for _, level := range chain {
		value, limited, err := readMax(env, level+"/memory.max")
		if err != nil {
			return c, err
		}
		if limited && float64(value) < c.MemoryBytes.Value {
			c.MemoryBytes = Limit{Value: float64(value), Source: level + "/memory.max"}
		}
	}
	for _, level := range chain {
		value, limited, err := readMax(env, level+"/memory.high")
		if err != nil {
			return c, err
		}
		if limited && float64(value) < c.MemoryBytes.Value {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"%s/memory.high (%s) is below the effective memory limit; workloads will be throttled before reaching it",
				level, FormatBytes(float64(value))))
		}
	}

	if env.Affinity == nil {
		return c, fmt.Errorf("CPU affinity probe is not configured")
	}
	affinity, err := env.Affinity()
	if err != nil {
		return c, fmt.Errorf("read CPU affinity: %w", err)
	}
	c.CPUs = Limit{Value: float64(affinity), Source: "sched_getaffinity"}
	for _, level := range chain {
		list, exists, err := env.readOptional(level + "/cpuset.cpus.effective")
		if err != nil {
			return c, err
		}
		if !exists || list == "" {
			continue
		}
		n, err := countCPUList(list)
		if err != nil {
			return c, fmt.Errorf("%s/cpuset.cpus.effective: %w", level, err)
		}
		if float64(n) < c.CPUs.Value {
			c.CPUs = Limit{Value: float64(n), Source: level + "/cpuset.cpus.effective"}
		}
		break // The nearest level with the file is already effective.
	}
	for _, level := range chain {
		quota, limited, err := readCPUMax(env, level+"/cpu.max")
		if err != nil {
			return c, err
		}
		if limited && quota < c.CPUs.Value {
			c.CPUs = Limit{Value: quota, Source: level + "/cpu.max"}
		}
	}

	c.PIDs = Limit{Value: math.Inf(1)}
	for _, file := range []string{"/proc/sys/kernel/pid_max", "/proc/sys/kernel/threads-max"} {
		value, err := readInt(env, file)
		if err != nil {
			return c, err
		}
		if float64(value) < c.PIDs.Value {
			c.PIDs = Limit{Value: float64(value), Source: file}
		}
	}
	for _, level := range chain {
		value, limited, err := readMax(env, level+"/pids.max")
		if err != nil {
			return c, err
		}
		if limited && float64(value) < c.PIDs.Value {
			c.PIDs = Limit{Value: float64(value), Source: level + "/pids.max"}
		}
	}
	return c, nil
}

// Check reports every resource below m as an *InsufficientError.
func (c Capacity) Check(m Minimum) error {
	var short []Shortfall
	if c.MemoryBytes.Value < float64(m.MemoryBytes) {
		need := m.MemoryRequirement(c.MemoryBytes.Value)
		short = append(short, Shortfall{"memory", FormatBytes(c.MemoryBytes.Value), need, c.MemoryBytes.Source})
	}
	if c.CPUs.Value < m.CPUs {
		short = append(short, Shortfall{"cpu", formatCPUs(c.CPUs.Value), formatCPUs(m.CPUs), c.CPUs.Source})
	}
	if c.PIDs.Value < float64(m.PIDs) {
		short = append(short, Shortfall{"pids", strconv.FormatFloat(c.PIDs.Value, 'f', 0, 64), strconv.FormatInt(m.PIDs, 10), c.PIDs.Source})
	}
	if len(short) > 0 {
		return &InsufficientError{Shortfalls: short}
	}
	return nil
}

// ProbeAvailability measures current headroom for a new workload under
// cgroupRoot. Swap is not counted.
func ProbeAvailability(env Env, cgroupRoot string) (Availability, error) {
	var a Availability
	meminfo, err := readMeminfo(env)
	if err != nil {
		return a, err
	}
	available, ok := meminfo["MemAvailable"]
	if !ok {
		return a, fmt.Errorf("MemAvailable missing from /proc/meminfo")
	}
	a.MemoryBytes = Limit{Value: float64(available), Source: "/proc/meminfo"}
	chain := levels(cgroupRoot)
	for _, level := range chain {
		limit, limited, err := readMax(env, level+"/memory.max")
		if err != nil {
			return a, err
		}
		if !limited {
			continue
		}
		current, err := readInt(env, level+"/memory.current")
		if err != nil {
			return a, err
		}
		reclaimable, err := readStat(env, level+"/memory.stat", "inactive_file")
		if err != nil {
			return a, err
		}
		headroom := float64(limit - current + reclaimable)
		if headroom < 0 {
			headroom = 0
		}
		if headroom < a.MemoryBytes.Value {
			a.MemoryBytes = Limit{Value: headroom, Source: level + "/memory.max"}
		}
	}

	threadsMax, err := readInt(env, "/proc/sys/kernel/threads-max")
	if err != nil {
		return a, err
	}
	total, err := readTotalTasks(env)
	if err != nil {
		return a, err
	}
	a.PIDs = Limit{Value: float64(max(threadsMax-total, 0)), Source: "/proc/sys/kernel/threads-max"}
	for _, level := range chain {
		limit, limited, err := readMax(env, level+"/pids.max")
		if err != nil {
			return a, err
		}
		if !limited {
			continue
		}
		current, err := readInt(env, level+"/pids.current")
		if err != nil {
			return a, err
		}
		if headroom := float64(max(limit-current, 0)); headroom < a.PIDs.Value {
			a.PIDs = Limit{Value: headroom, Source: level + "/pids.max"}
		}
	}
	a.PIDs, err = pidHeadroom(env, total, a.PIDs)
	return a, err
}

func readMeminfo(env Env) (map[string]int64, error) {
	data, err := env.read("/proc/meminfo")
	if err != nil {
		return nil, fmt.Errorf("read /proc/meminfo: %w", err)
	}
	out := map[string]int64{}
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse /proc/meminfo %q: %w", s.Text(), err)
		}
		if len(fields) >= 3 && fields[2] == "kB" {
			value *= 1024
		}
		out[strings.TrimSuffix(fields[0], ":")] = value
	}
	return out, s.Err()
}

// readMax parses a cgroup value that is either "max" or a non-negative integer.
func readMax(env Env, hostPath string) (int64, bool, error) {
	text, exists, err := env.readOptional(hostPath)
	if err != nil || !exists || text == "max" {
		return 0, false, err
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 {
		return 0, false, fmt.Errorf("parse %s %q: invalid value", hostPath, text)
	}
	return value, true, nil
}

func readInt(env Env, hostPath string) (int64, error) {
	data, err := env.read(hostPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", hostPath, err)
	}
	value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", hostPath, err)
	}
	return value, nil
}

// readCPUMax parses "max PERIOD" or "QUOTA PERIOD" into a CPU count.
func readCPUMax(env Env, hostPath string) (float64, bool, error) {
	text, exists, err := env.readOptional(hostPath)
	if err != nil || !exists {
		return 0, false, err
	}
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return 0, false, fmt.Errorf("parse %s %q: expected QUOTA PERIOD", hostPath, text)
	}
	if fields[0] == "max" {
		return 0, false, nil
	}
	quota, err1 := strconv.ParseInt(fields[0], 10, 64)
	period, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0, false, fmt.Errorf("parse %s %q: invalid quota or period", hostPath, text)
	}
	return float64(quota) / float64(period), true, nil
}

func readStat(env Env, hostPath, key string) (int64, error) {
	data, err := env.read(hostPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", hostPath, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == key {
			value, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("parse %s %s: %w", hostPath, key, err)
			}
			return value, nil
		}
	}
	return 0, fmt.Errorf("%s has no %s field", hostPath, key)
}

// readTotalTasks returns the system-wide task count from /proc/loadavg's
// fourth field ("running/total").
func readTotalTasks(env Env) (int64, error) {
	data, err := env.read("/proc/loadavg")
	if err != nil {
		return 0, fmt.Errorf("read /proc/loadavg: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 4 {
		return 0, fmt.Errorf("parse /proc/loadavg: too few fields")
	}
	_, totalText, ok := strings.Cut(fields[3], "/")
	if !ok {
		return 0, fmt.Errorf("parse /proc/loadavg: invalid task field %q", fields[3])
	}
	total, err := strconv.ParseInt(totalText, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/loadavg: %w", err)
	}
	return total, nil
}

// countCPUList counts CPUs in a cpuset list such as "0-3,6,8-9".
func countCPUList(list string) (int, error) {
	count := 0
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		first, err := strconv.Atoi(lo)
		if err != nil || first < 0 {
			return 0, fmt.Errorf("invalid CPU %q", part)
		}
		last := first
		if isRange {
			if last, err = strconv.Atoi(hi); err != nil || last < first {
				return 0, fmt.Errorf("invalid CPU range %q", part)
			}
		}
		count += last - first + 1
	}
	return count, nil
}

// FormatBytes renders a byte count with a binary unit, e.g. "3.8 GiB".
func FormatBytes(b float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0
	for b >= 1024 && i < len(units)-1 {
		b /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", b)
	}
	// Keep common quarter-unit thresholds such as 1.75 GiB legible.
	if math.Trunc(b*10) == b*10 {
		return fmt.Sprintf("%.1f %s", b, units[i])
	}
	return fmt.Sprintf("%.2f %s", b, units[i])
}

func formatCPUs(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64) + " vCPU"
}
