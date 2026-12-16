package hostcheck

import (
	"math/bits"
	"syscall"
	"unsafe"
)

// schedAffinityCPUs counts CPUs in the calling thread's affinity mask. Child
// processes, including the launcher, inherit this mask.
func schedAffinityCPUs() (int, error) {
	var mask [128]uint64 // 8192 CPUs
	n, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 0,
		uintptr(len(mask)*8), uintptr(unsafe.Pointer(&mask[0])))
	if errno != 0 {
		return 0, errno
	}
	count := 0
	for i := 0; i < int(n)/8; i++ {
		count += bits.OnesCount64(mask[i])
	}
	return count, nil
}

func statfsType(hostPath string) (int64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(hostPath, &fs); err != nil {
		return 0, err
	}
	return int64(fs.Type), nil
}
