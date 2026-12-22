//go:build !windows

package mount

import "errors"

// errWinFSPUnsupported is returned by the non-Windows stub. WinFsp is a
// Windows-only filesystem framework, so mounting is unavailable elsewhere.
var errWinFSPUnsupported = errors.New("WinFsp mounts are only supported on Windows")

// winFSPHandle is the non-Windows placeholder for a mounted WinFsp volume.
type winFSPHandle struct{}

var _ Unmounter = (*winFSPHandle)(nil)

// mountWinFSP always fails on non-Windows systems.
func mountWinFSP(_ *VFS, _ MountSettings) (*winFSPHandle, error) {
	return nil, errWinFSPUnsupported
}

// Unmount implements Unmounter for the non-Windows placeholder.
func (*winFSPHandle) Unmount() error {
	return errWinFSPUnsupported
}
