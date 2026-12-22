package mount

// Unmounter is implemented by a running mounted volume.
type Unmounter interface {
	Unmount() error
}

// MountFS exposes vfs as a native WinFsp volume using settings. On systems
// without WinFsp support it returns a descriptive error.
func MountFS(vfs *VFS, settings MountSettings) (Unmounter, error) {
	return mountWinFSP(vfs, settings)
}
