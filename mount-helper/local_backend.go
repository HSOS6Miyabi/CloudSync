package mount

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	stdpath "path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zeebo/blake3"
)

// localBackend exposes a local directory as a mount Backend. It is used for
// CloudSync workspace/synced folders and for direct-storage configurations
// whose backend is "local". Local backends get the "local" auto-tuning
// profile: small chunks, no disk cache, short metadata TTLs.
type localBackend struct {
	root     string
	readOnly bool
}

var _ Backend = (*localBackend)(nil)

// NewLocalBackend validates root and returns a backend rooted there. The
// directory must already exist; mounts never create the target by accident.
func NewLocalBackend(root string, readOnly bool) (*localBackend, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, fmt.Errorf("local mount requires a directory")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve local mount root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil {
		abs = resolved
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("local mount root %q: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("local mount root %q is not a directory", root)
	}
	return &localBackend{root: abs, readOnly: readOnly}, nil
}

func (b *localBackend) Root() string { return b.root }

// localRel validates a mount-relative path and resolves it below the root.
func (b *localBackend) localPath(rel string) (string, error) {
	if rel == "" || rel == "." || rel == "/" {
		return b.root, nil
	}
	if strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%w: invalid relative path %q", os.ErrInvalid, rel)
	}
	if strings.ContainsAny(rel, "\\:") {
		return "", fmt.Errorf("%w: invalid relative path %q", os.ErrInvalid, rel)
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("%w: invalid relative path %q", os.ErrInvalid, rel)
		}
	}
	full := filepath.Join(b.root, filepath.FromSlash(rel))
	// filepath.Join cleans the result; make sure a crafted name did not escape.
	relCheck, err := filepath.Rel(b.root, full)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: path %q escapes the mount root", os.ErrInvalid, rel)
	}
	return full, nil
}

func localEntry(name, rel string, info os.FileInfo) Entry {
	id := blake3.Sum256([]byte(rel))
	return Entry{
		Name:    name,
		Size:    info.Size(),
		ModTime: info.ModTime(),
		IsDir:   info.IsDir(),
		ID:      hex.EncodeToString(id[:16]),
	}
}

func (b *localBackend) List(ctx context.Context, rel string) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := b.localPath(rel)
	if err != nil {
		return nil, err
	}
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, mapBackendError(err)
	}
	out := make([]Entry, 0, len(items))
	for _, item := range items {
		info, err := item.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue // raced with a concurrent delete
			}
			return nil, mapBackendError(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Follow links on the local filesystem; the path itself is still
			// constrained below the mount root.
			if target, terr := os.Stat(filepath.Join(dir, item.Name())); terr == nil {
				info = target
			} else {
				continue
			}
		}
		child := item.Name()
		if rel != "" && rel != "." {
			child = rel + "/" + item.Name()
		}
		out = append(out, localEntry(item.Name(), child, info))
	}
	sort.Slice(out, func(i, j int) bool {
		a, c := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != c {
			return a < c
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (b *localBackend) Stat(ctx context.Context, rel string) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	full, err := b.localPath(rel)
	if err != nil {
		return Entry{}, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return Entry{}, mapBackendError(err)
	}
	name := info.Name()
	if rel == "" || rel == "." || rel == "/" {
		name = ""
	}
	return localEntry(name, rel, info), nil
}

type localRange struct {
	*os.File
	reader io.Reader
}

func (r *localRange) Read(p []byte) (int, error) { return r.reader.Read(p) }

func (b *localBackend) OpenRange(ctx context.Context, rel string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if offset < 0 {
		return nil, fmt.Errorf("%w: negative range offset %d", os.ErrInvalid, offset)
	}
	full, err := b.localPath(rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return nil, mapBackendError(err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory", os.ErrInvalid, rel)
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, mapBackendError(err)
	}
	size := info.Size()
	if offset >= size {
		return &localRange{File: f, reader: strings.NewReader("")}, nil
	}
	remaining := size - offset
	if length < 0 || length > remaining {
		length = remaining
	}
	sr := io.NewSectionReader(f, offset, length)
	return &localRange{File: f, reader: sr}, nil
}

// Create streams r into a temporary file next to the destination and only
// replaces the destination after every byte was written and the size matches.
// This keeps a failed upload from truncating an existing file.
func (b *localBackend) Create(ctx context.Context, rel string, r io.Reader, size int64, modTime time.Time, overwrite bool) error {
	if b.readOnly {
		return os.ErrPermission
	}
	full, err := b.localPath(rel)
	if err != nil {
		return err
	}
	if full == b.root {
		return fmt.Errorf("%w: cannot replace the mounted root", os.ErrInvalid)
	}
	if !overwrite {
		if _, err := os.Lstat(full); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return mapBackendError(err)
		}
	}
	dir := filepath.Dir(full)
	if info, err := os.Stat(dir); err != nil {
		return mapBackendError(err)
	} else if !info.IsDir() {
		return fmt.Errorf("%w: parent of %s is not a directory", os.ErrInvalid, rel)
	}
	tmp, err := os.CreateTemp(dir, ".cloudsync-vfs-*.tmp")
	if err != nil {
		return mapBackendError(err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	written, copyErr := io.Copy(tmp, r)
	if copyErr != nil {
		cleanup()
		return mapBackendError(copyErr)
	}
	if size >= 0 && written != size {
		cleanup()
		return fmt.Errorf("short write for %s: wrote %d of %d bytes", rel, written, size)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return mapBackendError(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return mapBackendError(err)
	}
	if !modTime.IsZero() {
		_ = os.Chtimes(tmpName, modTime, modTime)
	}
	if err := os.Rename(tmpName, full); err != nil {
		_ = os.Remove(tmpName)
		return mapBackendError(err)
	}
	return nil
}

func (b *localBackend) MakeDir(ctx context.Context, rel string) error {
	if b.readOnly {
		return os.ErrPermission
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	full, err := b.localPath(rel)
	if err != nil {
		return err
	}
	if full == b.root {
		return nil
	}
	if err := os.Mkdir(full, 0o755); err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, serr := os.Stat(full); serr == nil && info.IsDir() {
				return nil
			}
		}
		return mapBackendError(err)
	}
	return nil
}

func (b *localBackend) Remove(ctx context.Context, rel string) error {
	if b.readOnly {
		return os.ErrPermission
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	full, err := b.localPath(rel)
	if err != nil {
		return err
	}
	if full == b.root {
		return os.ErrPermission
	}
	info, err := os.Lstat(full)
	if err != nil {
		return mapBackendError(err)
	}
	if info.IsDir() {
		// Windows sends directory deletes in several steps; remove only an
		// empty directory so a non-empty tree is never removed implicitly.
		if err := os.Remove(full); err != nil {
			return mapBackendError(err)
		}
		return nil
	}
	if err := os.Remove(full); err != nil {
		return mapBackendError(err)
	}
	return nil
}

func (b *localBackend) Rename(ctx context.Context, oldRel, newRel string) error {
	if b.readOnly {
		return os.ErrPermission
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	oldFull, err := b.localPath(oldRel)
	if err != nil {
		return err
	}
	newFull, err := b.localPath(newRel)
	if err != nil {
		return err
	}
	if oldFull == b.root || newFull == b.root {
		return os.ErrPermission
	}
	if oldFull == newFull {
		return nil
	}
	oldInfo, err := os.Lstat(oldFull)
	if err != nil {
		return mapBackendError(err)
	}
	if _, err := os.Lstat(newFull); err == nil {
		newInfo, _ := os.Lstat(newFull)
		if oldInfo.IsDir() && newInfo != nil && !newInfo.IsDir() {
			return os.ErrExist
		}
		if !oldInfo.IsDir() && newInfo != nil && newInfo.IsDir() {
			return os.ErrExist
		}
		// Case-only rename resolves to the source itself on Windows; just
		// let os.Rename do the case change.
		if !strings.EqualFold(oldFull, newFull) {
			// Replacing files is expected (save/rename-overwrite); a non-empty
			// directory target cannot be replaced by os.Rename on Windows.
			if oldInfo.IsDir() && newInfo != nil && newInfo.IsDir() {
				if err := os.Remove(newFull); err != nil {
					return mapBackendError(err)
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return mapBackendError(err)
	}
	if err := os.Rename(oldFull, newFull); err != nil {
		return mapBackendError(err)
	}
	return nil
}

func (b *localBackend) Capabilities() Capabilities {
	return Capabilities{
		Driver:       "local",
		Name:         "CloudSync local workspace",
		Local:        true,
		ReadOnly:     b.readOnly,
		RangeReads:   true,
		RandomWrites: true,
	}
}

func (b *localBackend) Close() error { return nil }

// mapBackendError translates backend failures into the standard errors that
// the VFS and gofs understand. Windows error strings are matched only as a
// fallback; errors.Is on wrapped os errors is preferred.
func mapBackendError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.ErrNotExist
	case errors.Is(err, os.ErrExist):
		return os.ErrExist
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%w: %v", os.ErrPermission, err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrClosed), errors.Is(err, os.ErrInvalid):
		return err
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "system cannot find the file") || strings.Contains(msg, "system cannot find the path") ||
		strings.Contains(msg, "cannot find the file") || strings.Contains(msg, "cannot find the path") ||
		strings.Contains(msg, "no such file"):
		return os.ErrNotExist
	case strings.Contains(msg, "already exists"):
		return os.ErrExist
	case strings.Contains(msg, "directory is not empty") || strings.Contains(msg, "directory not empty"):
		return directoryNotEmptyError()
	case strings.Contains(msg, "access is denied") || strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "read-only file system") || strings.Contains(msg, "readonly"):
		return fmt.Errorf("%w: %v", os.ErrPermission, err)
	}
	return err
}

// ensure stdpath stays referenced when build tags strip code that uses it.
var _ = stdpath.Base
