//go:build windows

package mount

import "syscall"

var (
	stateKernel32            = syscall.NewLazyDLL("kernel32.dll")
	stateOpenProcess         = stateKernel32.NewProc("OpenProcess")
	stateGetExitCodeProcess  = stateKernel32.NewProc("GetExitCodeProcess")
	stateCloseHandle         = stateKernel32.NewProc("CloseHandle")
)

// processAlive reports whether pid is a live process (independent of the
// helper currently shutting down). OpenProcess with query-limited access works
// for same-user helper processes. Pids reused after a crash are still guarded
// by the authenticated health probe in `cloudsync mount-status`.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	const processQueryLimitedInformation = 0x1000
	const stillActive = 259
	h, _, _ := stateOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(uint32(pid)))
	if h == 0 {
		return false
	}
	defer stateCloseHandle.Call(h)
	var code uint32
	r1, _, _ := stateGetExitCodeProcess.Call(h, uintptr(unsafePointerUint32(&code)))
	return r1 != 0 && code == stillActive
}
