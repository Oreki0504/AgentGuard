package hostcheck

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

// Linux allocates IDs below pid_max, skipping IDs below RESERVED_PIDS
// after the first wrap. A lower pid_max does not renumber existing tasks.
const firstRecycledPID = 300

// pidHeadroom refines the threads-max and cgroup bounds. When even charging
// every system thread to both limits leaves ample headroom, avoid walking
// procfs. Near exhaustion count only visible IDs in range and threads of
// the caller's real UID. Both snapshots are estimates, as with pids.current.
func pidHeadroom(env Env, total int64, current Limit) (Limit, error) {
	const pidPath = "/proc/sys/kernel/pid_max"
	pidMax, err := readInt(env, pidPath)
	if err != nil {
		return Limit{}, err
	}
	uid, nproc, err := processLimit(env)
	if err != nil {
		return Limit{}, err
	}
	slots := max(pidMax-firstRecycledPID, 0)
	threshold := min(DefaultMinimum.PIDs, int64(current.Value))
	countIDs, countUID := slots-total < threshold, nproc-total < threshold
	var ids, threads int64
	if countIDs || countUID {
		processes, err := os.ReadDir(env.path("/proc"))
		if err != nil {
			return Limit{}, err
		}
		for _, proc := range processes {
			if _, err := strconv.Atoi(proc.Name()); err != nil {
				continue
			}
			path := "/proc/" + proc.Name()
			// A process may disappear or be hidden during the walk.
			if countIDs {
				tasks, _ := os.ReadDir(env.path(path + "/task"))
				for _, task := range tasks {
					tid, err := strconv.ParseInt(task.Name(), 10, 64)
					if err == nil && tid >= firstRecycledPID && tid < pidMax {
						ids++
					}
				}
			}
			if countUID {
				data, err := env.read(path + "/status")
				status := string(data)
				if err == nil && firstField(status, "Uid:") == uid {
					n, err := strconv.ParseInt(firstField(status, "Threads:"), 10, 32)
					if err == nil && n > 0 {
						threads += n
					}
				}
			}
		}
	}
	apply := func(limit, used int64, counted bool, source string) {
		if !counted {
			used = total
			source += " (conservative estimate)"
		} else {
			source += " (visible tasks)"
		}
		if available := float64(max(limit-used, 0)); available < current.Value {
			current = Limit{Value: available, Source: source}
		}
	}
	apply(slots, ids, countIDs, pidPath)
	apply(nproc, threads, countUID, "RLIMIT_NPROC")
	return current, nil
}

// processLimit reads the soft RLIMIT_NPROC without architecture-specific
// getrlimit resource numbers. Linux exempts real UID zero and privileged
// callers with CAP_SYS_ADMIN or CAP_SYS_RESOURCE.
func processLimit(env Env) (string, int64, error) {
	limits, err := env.read("/proc/self/limits")
	if err != nil {
		return "", 0, err
	}
	soft := firstField(string(limits), "Max processes")
	if soft == "unlimited" {
		return "", math.MaxInt64, nil
	}
	limit, err := strconv.ParseUint(soft, 10, 64)
	if err != nil {
		return "", 0, fmt.Errorf("parse /proc/self/limits Max processes: %w", err)
	}
	status, err := env.read("/proc/self/status")
	if err != nil {
		return "", 0, err
	}
	uid := firstField(string(status), "Uid:")
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
		return "", 0, fmt.Errorf("parse /proc/self/status Uid: %w", err)
	}
	caps, err := strconv.ParseUint(firstField(string(status), "CapEff:"), 16, 64)
	if err != nil {
		return "", 0, fmt.Errorf("parse /proc/self/status CapEff: %w", err)
	}
	if uid == "0" || caps&((1<<21)|(1<<24)) != 0 {
		// Root and capabilities inside a remapped user namespace do
		// not imply the exemption in the initial user namespace.
		mapping, err := env.read("/proc/self/uid_map")
		if err != nil {
			return "", 0, err
		}
		if strings.Join(strings.Fields(string(mapping)), " ") == "0 0 4294967295" {
			return "", math.MaxInt64, nil
		}
	}
	return uid, int64(min(limit, math.MaxInt64)), nil
}

func firstField(text, key string) string {
	for line := range strings.SplitSeq(text, "\n") {
		if rest, ok := strings.CutPrefix(line, key); ok {
			if fields := strings.Fields(rest); len(fields) != 0 {
				return fields[0]
			}
		}
	}
	return ""
}
