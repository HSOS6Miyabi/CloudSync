// Package mount implements an in-process, read/write filesystem mount for
// OpenList storages. The filesystem core in this package is portable; the
// Windows-only files use go-winfsp to expose it as a WinFsp volume.
package mount

import (
	"context"
	"io"
	"time"
)

// Entry is the subset of remote object metadata needed by a mounted
// filesystem. Paths handled by a Backend are always slash-separated and
// relative to the mounted storage root (the root itself is ".").
type Entry struct {
	Name    string
	Size    int64
	ModTime time.Time
	IsDir   bool
	ID      string
}

// Capabilities describes the mounted storage to the auto-tuner. It is
// deliberately independent from any particular driver implementation.
type Capabilities struct {
	Driver        string
	Name          string
	Local         bool
	ReadOnly      bool
	RangeReads    bool
	RandomWrites  bool
	StreamingOnly bool
	ProxyOnly     bool
	PreferProxy   bool
	NoCache       bool
	OnlyIndices   bool
}

// Backend is the narrow storage port used by the VFS. Implementations must
// be safe for concurrent use.
type Backend interface {
	// List returns direct children of the directory rel.
	List(ctx context.Context, rel string) ([]Entry, error)
	// Stat returns metadata for rel. rel == "." is the mounted root.
	Stat(ctx context.Context, rel string) (Entry, error)
	// OpenRange opens length bytes at offset of the regular file rel.
	// length < 0 means "until end of file". The caller closes the reader.
	OpenRange(ctx context.Context, rel string, offset, length int64) (io.ReadCloser, error)
	// Create uploads r as rel, replacing an existing file when overwrite is
	// true. An existing file is opened for overwrite by Windows even when its
	// final size is unchanged, so implementations should tolerate no-op
	// replacements.
	Create(ctx context.Context, rel string, r io.Reader, size int64, modTime time.Time, overwrite bool) error
	MakeDir(ctx context.Context, rel string) error
	Remove(ctx context.Context, rel string) error
	// Rename moves a file or directory, possibly to another directory.
	Rename(ctx context.Context, oldRel, newRel string) error
	Capabilities() Capabilities
	// Close releases backend resources (for example link references).
	Close() error
}

// MountSettings contains the platform-level settings used to expose a VFS.
type MountSettings struct {
	MountPoint  string
	NetworkMode bool
	VolumeName  string
	Debug       bool
	ReadOnly    bool
}
