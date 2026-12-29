// Package refusedumpable is for tests only: it makes the kernel refuse PR_SET_DUMPABLE and PR_GET_DUMPABLE with EPERM to this
// process and everything it starts, as AWS Lambda does (decision 0065). It is a seccomp filter that only takes away, so it needs no
// privilege. The program that is tested is not changed or faked: the refusal it meets is the kernel's.
package refusedumpable

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Install adds the filter to every thread of the process. It cannot be removed.
func Install() error {
	const (
		nrOffset   = 0  // seccomp_data.nr
		arg0Offset = 16 // the low 32 bits of seccomp_data.args[0], on a little-endian machine (amd64, arm64)
		load       = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal      = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret        = unix.BPF_RET | unix.BPF_K
	)
	filter := []unix.SockFilter{
		{Code: load, K: nrOffset},
		{Code: equal, K: unix.SYS_PRCTL, Jf: 4},
		{Code: load, K: arg0Offset},
		{Code: equal, K: unix.PR_SET_DUMPABLE, Jt: 1},
		{Code: equal, K: unix.PR_GET_DUMPABLE, Jf: 1},
		{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		{Code: ret, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // G115: seven instructions
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Without privilege the kernel takes a filter only from a thread that cannot gain privileges; TSYNC gives both to all threads.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog))) //nolint:gosec // G103: the seccomp system call takes a pointer
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d could not take the filter", r)
	}
	return nil
}
