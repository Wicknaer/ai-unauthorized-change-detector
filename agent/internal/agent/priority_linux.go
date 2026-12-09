package agent

import "golang.org/x/sys/unix"

const (
	ioprioWhoProcess = 1
	ioprioClassBE    = 2
	ioprioClassShift = 13
)

// lowerThreadPriority lowers the CPU (nice) and I/O (best-effort, level 7) priority of the
// calling OS thread only, like "nice -n N ionice -c2 -n7" for the scan (NFR-09). Lowering a
// priority needs no capability. The caller must hold the thread with runtime.LockOSThread.
func lowerThreadPriority(nice int) error {
	tid := unix.Gettid()
	if err := unix.Setpriority(unix.PRIO_PROCESS, tid, nice); err != nil {
		return err
	}
	_, _, errno := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassBE<<ioprioClassShift|7)
	if errno != 0 {
		return errno
	}
	return nil
}
