//go:build windows

package mount

import "syscall"

// directoryNotEmptyError maps to Windows STATUS_DIRECTORY_NOT_EMPTY through
// go-winfsp's errno table so Explorer/PowerShell can enumerate and remove the
// children before retrying the directory removal.
func directoryNotEmptyError() error { return syscall.ERROR_DIR_NOT_EMPTY }
