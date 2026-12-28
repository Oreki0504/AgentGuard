package cgroupv2

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const cpuPeriodMicros int64 = 100_000

type Group struct {
	path string
	// memoryBaseline is memory.events at creation, before any process was
	// placed in the group. It is nil when no memory limit is configured.
	memoryBaseline   *MemoryEvents
	ancestorBaseline map[string]MemoryEvents
}

// MemoryEvents holds the cgroup v2 memory.events counters.
type MemoryEvents struct {
	Low          uint64
	High         uint64
	Max          uint64
	OOM          uint64 // usage hit memory.max; not proof that anything was killed
	OOMKill      uint64 // processes killed by the OOM killer
	OOMGroupKill uint64 // whole-group OOM kills (memory.oom.group=1)
}

func Create(
	root string,
	name string,
	resources workload.ResourceSpec,
) (*Group, error) {
	if root == "" {
		return nil, fmt.Errorf("cgroup root must not be empty")
	}

	if err := validateName(name); err != nil {
		return nil, err
	}

	path := filepath.Join(root, name)

	if err := os.Mkdir(path, 0o755); err != nil {
		return nil, fmt.Errorf("create cgroup %q: %w", path, err)
	}

	success := false

	defer func() {
		if !success {
			_ = os.Remove(path)
		}
	}()

	if resources.MemoryBytes > 0 {
		if err := writeControl(
			filepath.Join(path, "memory.max"),
			strconv.FormatInt(resources.MemoryBytes, 10),
		); err != nil {
			return nil, fmt.Errorf("set memory limit: %w", err)
		}

		if err := writeControl(
			filepath.Join(path, "memory.swap.max"),
			"0",
		); err != nil {
			return nil, fmt.Errorf("disable workload swap: %w", err)
		}

		// Kill the whole workload on OOM rather than one arbitrary member,
		// which could be the launcher or init instead of the guest.
		if err := writeControl(
			filepath.Join(path, "memory.oom.group"),
			"1",
		); err != nil {
			return nil, fmt.Errorf("enable group OOM kill: %w", err)
		}
	}

	if resources.MaxTasks > 0 {
		if err := writeControl(
			filepath.Join(path, "pids.max"),
			strconv.Itoa(resources.MaxTasks),
		); err != nil {
			return nil, fmt.Errorf("set process limit: %w", err)
		}
	}

	if resources.CPUMilliCores > 0 {
		cpuMax, err := cpuMaxValue(resources.CPUMilliCores)
		if err != nil {
			return nil, fmt.Errorf("set CPU limit: %w", err)
		}

		if err := writeControl(
			filepath.Join(path, "cpu.max"),
			cpuMax,
		); err != nil {
			return nil, fmt.Errorf("set CPU limit: %w", err)
		}
	}

	group := &Group{path: path}

	if resources.MemoryBytes > 0 {
		// A freshly created group has zero counters. Anything else means
		// the group is not new, and later OOM attribution would be wrong.
		baseline, err := group.MemoryEvents()
		if err != nil {
			return nil, fmt.Errorf("read memory events baseline: %w", err)
		}
		if baseline != (MemoryEvents{}) {
			return nil, fmt.Errorf("cgroup %q is not fresh: memory events %+v", path, baseline)
		}
		group.memoryBaseline = &baseline
		// Ancestor counters are attribution evidence, not workload controls.
		// If unavailable, preserve an unknown scope instead of guessing.
		group.ancestorBaseline, _ = group.AncestorMemoryEvents()
	}

	success = true

	return group, nil
}

// MemoryPeak is optional telemetry. Older kernels can enforce memory.max
// without exposing the high water mark.
func (g *Group) MemoryPeak() (uint64, error) {
	data, err := os.ReadFile(filepath.Join(g.path, "memory.peak"))
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

// MemoryEvents reads the group's current memory.events counters.
func (g *Group) MemoryEvents() (MemoryEvents, error) {
	data, err := os.ReadFile(filepath.Join(g.path, "memory.events"))
	if err != nil {
		return MemoryEvents{}, fmt.Errorf("read memory.events: %w", err)
	}
	return parseMemoryEvents(string(data))
}

// AncestorMemoryEvents reads the counters from the delegated root through
// the visible cgroup hierarchy, using memory.events.local so sibling OOMs
// do not look like ancestor limits. The hierarchy root has no memory controller
// counters; missing files at any other level make the snapshot incomplete.
func (g *Group) AncestorMemoryEvents() (map[string]MemoryEvents, error) {
	return readAncestorMemoryEvents(filepath.Dir(g.path), "/sys/fs/cgroup")
}

func readAncestorMemoryEvents(root, mount string) (map[string]MemoryEvents, error) {
	root, mount = filepath.Clean(root), filepath.Clean(mount)
	if root != mount && !strings.HasPrefix(root, mount+string(filepath.Separator)) {
		return nil, fmt.Errorf("cgroup ancestor %q is outside %q", root, mount)
	}
	events := make(map[string]MemoryEvents)
	for level := root; ; level = filepath.Dir(level) {
		data, err := os.ReadFile(filepath.Join(level, "memory.events.local"))
		if err != nil {
			if level == mount && os.IsNotExist(err) {
				return events, nil
			}
			return nil, fmt.Errorf("read ancestor memory.events.local at %q: %w", level, err)
		}
		event, err := parseMemoryEvents(string(data))
		if err != nil {
			return nil, fmt.Errorf("parse ancestor memory.events.local at %q: %w", level, err)
		}
		events[level] = event
		if level == mount {
			return events, nil
		}
	}
}

// AncestorMemoryBaseline is the visible ancestor snapshot from creation.
// A nil map means that a complete baseline could not be read.
func (g *Group) AncestorMemoryBaseline() map[string]MemoryEvents {
	if g.ancestorBaseline == nil {
		return nil
	}
	out := make(map[string]MemoryEvents, len(g.ancestorBaseline))
	for path, events := range g.ancestorBaseline {
		out[path] = events
	}
	return out
}

// MemoryBaseline returns memory.events captured at creation, or false when
// the group has no memory limit.
func (g *Group) MemoryBaseline() (MemoryEvents, bool) {
	if g.memoryBaseline == nil {
		return MemoryEvents{}, false
	}
	return *g.memoryBaseline, true
}

func parseMemoryEvents(data string) (MemoryEvents, error) {
	var ev MemoryEvents
	fields := map[string]*uint64{
		"low": &ev.Low, "high": &ev.High, "max": &ev.Max,
		"oom": &ev.OOM, "oom_kill": &ev.OOMKill, "oom_group_kill": &ev.OOMGroupKill,
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if len(parts) != 2 {
			return MemoryEvents{}, fmt.Errorf("invalid memory.events line %q", line)
		}
		target, known := fields[parts[0]]
		if !known {
			continue // e.g. sock_throttled on newer kernels
		}
		value, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return MemoryEvents{}, fmt.Errorf("invalid memory.events %s value %q", parts[0], parts[1])
		}
		*target = value
		seen[parts[0]] = true
	}
	// oom_group_kill exists only on newer kernels; the others are required.
	for _, required := range []string{"oom", "oom_kill"} {
		if !seen[required] {
			return MemoryEvents{}, fmt.Errorf("memory.events has no %s field", required)
		}
	}
	return ev, nil
}

func (g *Group) Open() (*os.File, error) {
	f, err := os.Open(g.path)
	if err != nil {
		return nil, fmt.Errorf("open cgroup %q: %w", g.path, err)
	}

	return f, nil
}

func (g *Group) Remove() error {
	if err := os.Remove(g.path); err != nil {
		return fmt.Errorf("remove cgroup %q: %w", g.path, err)
	}

	return nil
}

func (g *Group) Path() string {
	return g.path
}

func writeControl(path string, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	if _, err := f.WriteString(value); err != nil {
		return fmt.Errorf("write %q: %w", path, err)
	}

	return nil
}

func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("cgroup name must not be empty")
	}

	for _, r := range name {
		valid :=
			r >= 'a' && r <= 'z' ||
				r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' ||
				r == '-' ||
				r == '_' ||
				r == '.'

		if !valid {
			return fmt.Errorf(
				"invalid character %q in cgroup name %q",
				r,
				name,
			)
		}
	}

	if name == "." || name == ".." {
		return fmt.Errorf("invalid cgroup name %q", name)
	}

	return nil
}

func (g *Group) Kill() error {
	if err := writeControl(
		filepath.Join(g.path, "cgroup.kill"),
		"1",
	); err != nil {
		return fmt.Errorf("kill cgroup %q: %w", g.path, err)
	}

	return nil
}

// Populated reports whether any live process remains in the group. Zombies
// do not count.
func (g *Group) Populated() (bool, error) {
	return readPopulated(filepath.Join(g.path, "cgroup.events"))
}

// Procs returns the PIDs currently in the group.
func (g *Group) Procs() ([]int, error) {
	data, err := os.ReadFile(filepath.Join(g.path, "cgroup.procs"))
	if err != nil {
		return nil, fmt.Errorf("read cgroup.procs: %w", err)
	}
	var pids []int
	for _, field := range strings.Fields(string(data)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("invalid cgroup.procs entry %q", field)
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

func (g *Group) WaitEmpty(ctx context.Context) error {
	const pollInterval = 10 * time.Millisecond

	eventsPath := filepath.Join(g.path, "cgroup.events")

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		populated, err := readPopulated(eventsPath)
		if err != nil {
			return fmt.Errorf(
				"read cgroup populated state %q: %w",
				g.path,
				err,
			)
		}

		if !populated {
			return nil
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf(
				"wait for cgroup %q to become empty: %w",
				g.path,
				ctx.Err(),
			)

		case <-ticker.C:
		}
	}
}

func readPopulated(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read %q: %w", path, err)
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)

		if len(fields) != 2 || fields[0] != "populated" {
			continue
		}

		switch fields[1] {
		case "0":
			return false, nil

		case "1":
			return true, nil

		default:
			return false, fmt.Errorf(
				"invalid populated value %q",
				fields[1],
			)
		}
	}

	return false, fmt.Errorf("populated field not found")
}

func cpuMaxValue(milliCores int) (string, error) {
	if milliCores <= 0 {
		return "", fmt.Errorf(
			"CPU millicores must be positive",
		)
	}

	quotaMicros :=
		int64(milliCores) * cpuPeriodMicros / 1000

	if quotaMicros < 1000 {
		return "", fmt.Errorf(
			"CPU limit %d millicores is too small",
			milliCores,
		)
	}

	return fmt.Sprintf(
		"%d %d",
		quotaMicros,
		cpuPeriodMicros,
	), nil
}
