package mount

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	stdpath "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zeebo/blake3"

	"cloudsync-mount-helper/singleflight"
	"log"
)

// File mirrors gofs.File. Keeping the interface in the portable package
// lets VFS and its tests run on every platform; winfs_windows.go adapts it to
// the WinFsp-specific return type.
type File interface {
	io.ReadWriteCloser
	io.ReaderAt
	io.WriterAt
	io.Seeker
	Readdir(count int) ([]os.FileInfo, error)
	Stat() (os.FileInfo, error)
	Sync() error
	Truncate(size int64) error
}

var _ File = (*vfsFile)(nil)

type attrCacheEntry struct {
	entry   Entry
	expires time.Time
}

type dirCacheEntry struct {
	entries []Entry
	expires time.Time
}

// VFS is the in-process filesystem exposed to WinFsp. It provides:
//   - metadata (directory and attribute) caching with single-flight loads;
//   - direct or disk-backed random access with coalesced block fetches;
//   - case-insensitive path lookup preserving the remote spelling;
//   - whole-file staged writes uploaded atomically at Sync/Close.
type VFS struct {
	backend Backend
	opts    EffectiveOptions
	ctx     context.Context
	cancel  context.CancelFunc

	metaMu sync.RWMutex
	attrs  map[string]attrCacheEntry
	dirs   map[string]dirCacheEntry
	// cacheKeys tracks paths seen by the disk range cache so directory
	// removal/rename can invalidate every cached child, not just the
	// directory's own (unused) key.
	cacheKeys map[string]struct{}

	statGroup singleflight.Group[lookupResult]
	dirGroup  singleflight.Group[[]Entry]

	rangeCache *rangeCache

	// Exclude writer opens and uploads while Remove/Rename change the
	// backend and detach/remap sessions. Lock before writeMu, then s.mu;
	// writeMu need not span the backend remove/rename request.
	namespaceMu sync.RWMutex
	writeMu     sync.Mutex
	writes      map[string]*writeSession
	ownedBridge *bridgeBackend // explicit scope-qualified fresh-write protocol, otherwise nil
	// recovery records upload failures whose staged data is intentionally
	// retained on disk for retry/recovery; guarded by writeMu.
	recovery map[string]recoveryEntry
	// Preserve records we cannot safely associate with this backend, even
	// when another mount has a pending upload with the same relative path.
	unclaimed []recoveryEntry

	closeOnce sync.Once
	closed    atomic.Bool
}

// NewVFS builds a portable filesystem over backend. opts must be the result
// of Options.Resolve (or equivalent validated settings).
func NewVFS(backend Backend, opts EffectiveOptions) (*VFS, error) {
	if backend == nil {
		return nil, errors.New("mount: nil backend")
	}
	ctx, cancel := context.WithCancel(context.Background())
	v := &VFS{
		backend:   backend,
		opts:      opts,
		ctx:       ctx,
		cancel:    cancel,
		attrs:     make(map[string]attrCacheEntry),
		dirs:      make(map[string]dirCacheEntry),
		cacheKeys: make(map[string]struct{}),
		writes:    make(map[string]*writeSession),
		recovery:  make(map[string]recoveryEntry),
	}
	if b, ok := backend.(*bridgeBackend); ok && b.ownedPart > 0 {
		v.ownedBridge = b
	}
	if !v.readOnly() {
		var err error
		if v.ownedBridge != nil {
			err = v.loadOwnedRecovery()
		} else {
			err = v.loadRecovery()
		}
		if err != nil {
			cancel()
			return nil, fmt.Errorf("mount: load recovery manifest: %w", err)
		}
	}
	if opts.CacheMode == CacheModeFull {
		block := opts.ReadChunkSize
		if block <= 0 {
			block = 4 << 20
		}
		cacheDir := opts.CacheDir
		if cacheDir == "" {
			cacheDir = os.TempDir()
		}
		rc, err := newRangeCache(cacheDir, block, opts.CacheMaxSize, opts.CacheMaxAge)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("mount: initialize VFS cache: %w", err)
		}
		v.rangeCache = rc
	}
	return v, nil
}

func (v *VFS) readOnly() bool {
	return v.opts.ReadOnly || v.backend.Capabilities().ReadOnly
}

// Close cancels in-flight backend requests, releases the disk cache and
// closes the backend. It is idempotent.
func (v *VFS) Close() error {
	var first error
	v.closeOnce.Do(func() {
		v.namespaceMu.Lock()
		v.closed.Store(true)
		// Forced unmount must not discard dirty staging data. Retry every
		// pending or previously failed upload before closing backend resources;
		// staged files are removed only after a successful upload. Failures are
		// retained in the writes directory with a recovery manifest and
		// reported in the returned error.
		v.writeMu.Lock()
		hadRecovery := len(v.recovery) != 0
		for rel, s := range v.writes {
			s.mu.Lock()
			if s.owned != nil {
				if s.dirty && !s.ownedNeedsWriter {
					if err := s.syncLocked(); err != nil {
						s.lastErr = err
					}
				}
				if !s.dirty {
					delete(v.writes, rel)
				} else {
					s.retained = true
					if s.lastErr == nil {
						s.lastErr = errors.New("owned mount recovery awaits explicit writer")
					}
					if first == nil {
						first = fmt.Errorf("mounted write %s retained in owner state (session %s): %w", rel, s.owned.id, s.lastErr)
					}
				}
				s.mu.Unlock()
				continue
			}
			// A previous close attempt may have retained the staged file and
			// closed its handle. Reopen it so syncLocked can retry the upload.
			if s.f == nil && s.dirty {
				if f, oerr := os.OpenFile(s.path, os.O_RDWR, 0o600); oerr == nil {
					s.f = f
				} else {
					msg := fmt.Errorf("mount: staged data for %s is missing at %s: %w", s.rel, s.path, oerr)
					log.Printf("%v", msg)
					s.retained = true
					s.lastErr = msg
					v.recovery[rel] = recoveryEntry{Rel: s.rel, Staging: s.path, Error: msg.Error(), UpdatedAt: time.Now().Unix()}
					if first == nil {
						first = msg
					}
					s.mu.Unlock()
					continue
				}
			}
			var err error
			if s.f != nil && s.dirty {
				err = s.syncLocked()
			}
			if s.f != nil {
				_ = s.f.Close()
				s.f = nil
			}
			if err == nil && !s.dirty {
				// Uploaded successfully (or never dirty): now it is safe to
				// remove the staged bytes.
				_ = os.Remove(s.path)
				delete(v.writes, rel)
				delete(v.recovery, rel)
				s.mu.Unlock()
				continue
			}
			// Retain staging + session for recovery or a later unmount retry.
			s.retained = true
			if err != nil {
				s.lastErr = err
			} else if s.lastErr == nil {
				s.lastErr = errors.New("write session remains dirty after unmount retry")
			}
			v.recovery[rel] = recoveryEntry{Rel: s.rel, Staging: s.path, Error: s.lastErr.Error(), UpdatedAt: time.Now().Unix()}
			log.Printf("mount: upload of %s during unmount failed: %v; staged data retained at %s (recovery manifest: %s)", s.rel, s.lastErr, s.path, v.recoveryManifestPath())
			if first == nil {
				first = fmt.Errorf("mount: upload of %s failed during unmount: %v; staged data retained at %s (recovery manifest: %s)", s.rel, s.lastErr, s.path, v.recoveryManifestPath())
			}
			s.mu.Unlock()
		}
		if hadRecovery || len(v.recovery) != 0 {
			v.writeRecoveryLocked()
		}
		v.writeMu.Unlock()
		v.namespaceMu.Unlock()
		v.cancel()
		if v.rangeCache != nil {
			if err := v.rangeCache.Close(); first == nil {
				first = err
			}
		}
		if err := v.backend.Close(); first == nil {
			first = err
		}
	})
	return first
}

func cleanRel(name string) (string, error) {
	s := strings.ReplaceAll(name, "\\", "/")
	for _, part := range strings.Split(s, "/") {
		if part == ".." {
			return "", fmt.Errorf("%w: path %q escapes the mount root", os.ErrInvalid, name)
		}
	}
	clean := stdpath.Clean("/" + strings.TrimLeft(s, "/"))
	if clean == "/" {
		return ".", nil
	}
	return strings.TrimPrefix(clean, "/"), nil
}

func relFromParts(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return stdpath.Join(dir, name)
}

// canonicalNewRel resolves the parent (case-insensitively) for a path that
// does not exist yet and joins the caller's requested leaf spelling.
func (v *VFS) canonicalNewRel(ctx context.Context, rel string) (string, error) {
	parent := stdpath.Dir(rel)
	base := stdpath.Base(rel)
	if parent == "." || parent == "/" {
		return base, nil
	}
	parentActual, pe, err := v.lookup(ctx, parent)
	if err != nil {
		return "", err
	}
	if !pe.IsDir {
		return "", os.ErrInvalid
	}
	return relFromParts(parentActual, base), nil
}

func (v *VFS) clearMeta() {
	v.metaMu.Lock()
	clear(v.attrs)
	clear(v.dirs)
	v.metaMu.Unlock()
}

func (v *VFS) afterMutation(rel string) {
	v.invalidateSubtree(rel)
}

func (v *VFS) rememberEntry(rel string, e Entry) {
	if v.opts.AttrTimeout > 0 {
		v.metaMu.Lock()
		v.attrs[rel] = attrCacheEntry{entry: e, expires: time.Now().Add(v.opts.AttrTimeout)}
		v.metaMu.Unlock()
	}
}

func (v *VFS) cachedAttr(rel string) (Entry, bool) {
	if v.opts.AttrTimeout <= 0 {
		return Entry{}, false
	}
	v.metaMu.RLock()
	a, ok := v.attrs[rel]
	v.metaMu.RUnlock()
	if !ok || time.Now().After(a.expires) {
		return Entry{}, false
	}
	return a.entry, true
}

func (v *VFS) cachedDir(rel string) ([]Entry, bool) {
	if v.opts.DirCacheTime <= 0 {
		return nil, false
	}
	v.metaMu.RLock()
	d, ok := v.dirs[rel]
	v.metaMu.RUnlock()
	if !ok || time.Now().After(d.expires) {
		return nil, false
	}
	return d.entries, true
}

func (v *VFS) storeDir(rel string, entries []Entry) {
	now := time.Now()
	if v.opts.DirCacheTime > 0 {
		expires := now.Add(v.opts.DirCacheTime)
		// Store a copy so callers cannot mutate cached metadata.
		cp := append([]Entry(nil), entries...)
		v.metaMu.Lock()
		v.dirs[rel] = dirCacheEntry{entries: cp, expires: expires}
		if v.opts.AttrTimeout > 0 {
			for _, e := range entries {
				if e.IsDir {
					// Directory size is not meaningful; keep zero.
					e.Size = 0
				}
				v.attrs[relFromParts(rel, e.Name)] = attrCacheEntry{entry: e, expires: now.Add(v.opts.AttrTimeout)}
			}
		}
		v.metaMu.Unlock()
	}
}

func (v *VFS) listDir(ctx context.Context, rel string) ([]Entry, error) {
	if v.closed.Load() {
		return nil, os.ErrClosed
	}
	if entries, ok := v.cachedDir(rel); ok {
		return v.overlayActiveWrites(rel, entries), nil
	}
	entries, err, _ := v.dirGroup.Do(rel, func() ([]Entry, error) {
		if entries, ok := v.cachedDir(rel); ok {
			return entries, nil
		}
		entries, err := v.backend.List(ctx, rel)
		if err != nil {
			return nil, mapBackendError(err)
		}
		v.storeDir(rel, entries)
		return entries, nil
	})
	if err != nil {
		return nil, err
	}
	return v.overlayActiveWrites(rel, entries), nil
}

func (s *writeSession) stat() (os.FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owned != nil {
		return s.owned.stat(), nil
	}
	if s.f != nil {
		return s.f.Stat()
	}
	if s.retained || s.dirty {
		return os.Stat(s.path)
	}
	return nil, os.ErrClosed
}

// sessionEntry returns the live metadata of a staged writable file. Pending
// writes must be visible even before WinFsp dispatches the final Close callback
// that uploads them to the backend.
func (v *VFS) sessionEntry(rel string) (Entry, bool) {
	v.writeMu.Lock()
	s := v.writes[rel]
	if s == nil {
		v.writeMu.Unlock()
		return Entry{}, false
	}
	st, err := s.stat()
	v.writeMu.Unlock()
	if err != nil {
		return Entry{}, false
	}
	return Entry{Name: stdpath.Base(rel), Size: st.Size(), ModTime: st.ModTime()}, true
}

// overlayActiveWrites merges staged files into a directory listing. The
// backend listing may be shared from the metadata cache, so the overlay always
// allocates a fresh slice.
func (v *VFS) overlayActiveWrites(rel string, entries []Entry) []Entry {
	v.writeMu.Lock()
	if len(v.writes) == 0 {
		v.writeMu.Unlock()
		return entries
	}
	out := append([]Entry(nil), entries...)
	changed := false
	for p, s := range v.writes {
		if stdpath.Dir(p) != rel {
			continue
		}
		st, err := s.stat()
		if err != nil {
			continue
		}
		e := Entry{Name: stdpath.Base(p), Size: st.Size(), ModTime: st.ModTime()}
		replaced := false
		for i := range out {
			if strings.EqualFold(out[i].Name, e.Name) {
				out[i] = e
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, e)
		}
		changed = true
	}
	v.writeMu.Unlock()
	if changed {
		sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	}
	return out
}

type lookupResult struct {
	actual string
	entry  Entry
}

// lookup resolves rel case-insensitively and returns the remote spelling.
func (v *VFS) lookup(ctx context.Context, rel string) (string, Entry, error) {
	if v.closed.Load() {
		return "", Entry{}, os.ErrClosed
	}
	if rel == "." {
		e, err := v.backend.Stat(ctx, ".")
		if err != nil {
			return "", Entry{}, mapBackendError(err)
		}
		e.Name = ""
		e.IsDir = true
		e.Size = 0
		return ".", e, nil
	}
	if e, ok := v.sessionEntry(rel); ok {
		return rel, e, nil
	}
	if e, ok := v.cachedAttr(rel); ok {
		return rel, e, nil
	}
	res, err, _ := v.statGroup.Do(rel, func() (lookupResult, error) {
		if e, ok := v.cachedAttr(rel); ok {
			return lookupResult{actual: rel, entry: e}, nil
		}
		e, err := v.backend.Stat(ctx, rel)
		if err == nil {
			if e.IsDir {
				e.Size = 0
			}
			v.rememberEntry(rel, e)
			return lookupResult{actual: rel, entry: e}, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return lookupResult{}, mapBackendError(err)
		}
		// The remote may be case-sensitive while Windows is not. Find the
		// real spelling from the parent listing before reporting ENOENT.
		parent := stdpath.Dir(rel)
		if parent == "." || parent == "/" {
			parent = "."
		}
		parentActual := parent
		if parent != "." {
			var perr error
			parentActual, _, perr = v.lookup(ctx, parent)
			if perr != nil {
				if errors.Is(perr, os.ErrNotExist) {
					return lookupResult{}, os.ErrNotExist
				}
				return lookupResult{}, perr
			}
		}
		entries, derr := v.listDir(ctx, parentActual)
		if derr != nil {
			if errors.Is(derr, os.ErrNotExist) {
				return lookupResult{}, os.ErrNotExist
			}
			return lookupResult{}, derr
		}
		base := stdpath.Base(rel)
		for _, candidate := range entries {
			if strings.EqualFold(candidate.Name, base) {
				if candidate.IsDir {
					candidate.Size = 0
				}
				actual := relFromParts(parentActual, candidate.Name)
				v.rememberEntry(actual, candidate)
				return lookupResult{actual: actual, entry: candidate}, nil
			}
		}
		return lookupResult{}, os.ErrNotExist
	})
	if err != nil {
		return "", Entry{}, err
	}
	return res.actual, res.entry, nil
}

type fileInfo struct {
	entry    Entry
	readOnly bool
	path     string
}

func (f *fileInfo) Name() string { return f.entry.Name }
func (f *fileInfo) Size() int64 {
	if f.entry.IsDir {
		return 0
	}
	return f.entry.Size
}
func (f *fileInfo) Mode() os.FileMode {
	if f.entry.IsDir {
		if f.readOnly {
			return os.ModeDir | 0555
		}
		return os.ModeDir | 0777
	}
	if f.readOnly {
		return 0444
	}
	return 0666
}
func (f *fileInfo) ModTime() time.Time { return f.entry.ModTime }
func (f *fileInfo) IsDir() bool        { return f.entry.IsDir }
func (f *fileInfo) Sys() any           { return nil }
func (f *fileInfo) FileID() uint64 {
	id := f.entry.ID
	if id == "" {
		id = f.path
	}
	sum := blake3.Sum256([]byte(id))
	return binary.LittleEndian.Uint64(sum[:8])
}

var _ os.FileInfo = (*fileInfo)(nil)

func (v *VFS) infoFor(rel string, e Entry) os.FileInfo {
	return &fileInfo{entry: e, readOnly: v.readOnly(), path: rel}
}

// Stat implements gofs.FileSystem.
func (v *VFS) Stat(name string) (os.FileInfo, error) {
	rel, err := cleanRel(name)
	if err != nil {
		return nil, err
	}
	actual, e, err := v.lookup(v.ctx, rel)
	if err != nil {
		return nil, err
	}
	return v.infoFor(actual, e), nil
}

type writeSession struct {
	v                *VFS
	rel              string
	f                *os.File
	owned            *ownedWriteHandle
	ownedNeedsWriter bool // remounted pending source is never auto-published by merely listing/reading
	ownedWantsCommit bool // an actual writer closed while other handles remain
	path             string
	refs             int
	dirty            bool
	retained         bool
	discarded        bool
	lastErr          error
	mu               sync.Mutex
}

// recoveryEntry is one retained staging file recorded in recovery.json for a
// failed upload. Staging is kept until a retry succeeds, so an upload failure
// never loses the only copy of newly written data.
type recoveryEntry struct {
	Rel       string `json:"rel"`
	Staging   string `json:"staging"`
	Error     string `json:"error"`
	UpdatedAt int64  `json:"updated_at"`
	Root      string `json:"root,omitempty"`
}

type recoveryManifest struct {
	Version int             `json:"version"`
	Entries []recoveryEntry `json:"entries"`
}

func (v *VFS) writesDir() string {
	base := v.opts.CacheDir
	if base == "" {
		base = os.TempDir()
	}
	return stdpath.Join(base, "cloudsync-vfs-writes")
}

func (v *VFS) recoveryManifestPath() string {
	return stdpath.Join(v.writesDir(), "recovery.json")
}

// A cache directory can be reused for a different mount. Only retry when
// the backend exposes a stable root (localBackend does; the loopback bridge
// does not). Legacy records without a root remain available for recovery.
func (v *VFS) recoveryRoot() string {
	if b, ok := v.backend.(interface{ Root() string }); ok {
		return b.Root()
	}
	return ""
}

// Old and new staging names both use a 32-byte hex digest. Keep the exact
// manifest path inside the writes directory, without following symlinks.
func (v *VFS) statRecoveryFile(staging string) (os.FileInfo, error) {
	base := filepath.Base(staging)
	if filepath.FromSlash(staging) != filepath.Join(v.writesDir(), base) || !strings.HasSuffix(base, ".tmp") {
		return nil, os.ErrInvalid
	}
	if hash, err := hex.DecodeString(strings.TrimSuffix(base, ".tmp")); err != nil || len(hash) != 32 {
		return nil, os.ErrInvalid
	}
	return os.Lstat(staging)
}

// Rebuild only from the same actual server-owned SQLite receipt index. No
// helper spool or recovery JSON is created/modified by this route.
func (v *VFS) loadOwnedRecovery() error {
	pending, err := v.ownedBridge.ownedPending(v.ctx)
	if err != nil {
		return err
	}
	for _, entry := range pending.Entries {
		rel, err := cleanRel(entry.Path)
		if err != nil || rel != entry.Path || rel == "." || v.writes[rel] != nil {
			return errors.New("invalid retained owned mount path")
		}
		if entry.State == "committed" {
			continue
		}
		if entry.State == "hold" {
			return fmt.Errorf("mounted session %s at %s is held; no automatic replay", entry.Session, rel)
		}
		h, err := v.ownedBridge.ownedBegin(v.ctx, rel, entry.Session)
		if err != nil {
			return err
		}
		if h.state == "committed" {
			continue
		}
		v.writes[rel] = &writeSession{v: v, rel: rel, owned: h, dirty: true, retained: true, ownedNeedsWriter: true}
	}
	return nil
}

func (v *VFS) loadRecovery() error {
	manifest := v.recoveryManifestPath()
	data, err := os.ReadFile(manifest)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var payload recoveryManifest
	if json.Unmarshal(data, &payload) != nil || payload.Version != 1 || payload.Entries == nil {
		aside := fmt.Sprintf("%s.corrupt-%d", manifest, time.Now().UnixNano())
		if err := os.Rename(manifest, aside); err != nil {
			return err
		}
		log.Printf("mount: unrecognized recovery manifest preserved at %s", aside)
		return nil
	}
	root := v.recoveryRoot()
	for _, e := range payload.Entries {
		st, err := v.statRecoveryFile(e.Staging)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		rel, rerr := cleanRel(e.Rel)
		if err != nil || !st.Mode().IsRegular() || root == "" || e.Root != root ||
			rerr != nil || rel != e.Rel || rel == "." || strings.ContainsAny(rel, ":\x00") || v.writes[rel] != nil {
			v.unclaimed = append(v.unclaimed, e)
			continue
		}
		v.recovery[rel] = e
		v.writes[rel] = &writeSession{v: v, rel: rel, path: e.Staging, dirty: true, retained: true}
	}
	if len(v.recovery)+len(v.unclaimed) < len(payload.Entries) {
		// Prune confirmed missing files before the new VFS is published.
		v.writeMu.Lock()
		v.writeRecoveryLocked()
		v.writeMu.Unlock()
	}
	return nil
}

// writeRecoveryLocked rewrites (or removes) the recovery manifest. Callers
// must hold v.writeMu.
func (v *VFS) writeRecoveryLocked() {
	manifest := v.recoveryManifestPath()
	if len(v.recovery) == 0 && len(v.unclaimed) == 0 {
		_ = os.Remove(manifest)
		return
	}
	entries := make([]recoveryEntry, 0, len(v.recovery)+len(v.unclaimed))
	entries = append(entries, v.unclaimed...)
	root := v.recoveryRoot()
	for _, e := range v.recovery {
		e.Root = root
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Rel < entries[j].Rel })
	payload := recoveryManifest{Version: 1, Entries: entries}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		log.Printf("mount: encode recovery manifest %s: %v", manifest, err)
		return
	}
	if err := os.MkdirAll(v.writesDir(), 0o700); err != nil {
		log.Printf("mount: create recovery directory %s: %v", v.writesDir(), err)
		return
	}
	tmp := manifest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		log.Printf("mount: write recovery manifest %s: %v", manifest, err)
		return
	}
	if err := os.Rename(tmp, manifest); err != nil {
		_ = os.Remove(tmp)
		log.Printf("mount: publish recovery manifest %s: %v", manifest, err)
	}
}

func (s *writeSession) syncLocked() error {
	if s.owned != nil {
		if !s.dirty || s.discarded {
			return nil
		}
		if s.ownedNeedsWriter {
			return errors.New("retained mounted source awaits explicit writer")
		}
		if err := s.owned.commit(); err != nil {
			return mapBackendError(err)
		}
		s.dirty = false
		s.v.afterMutationWrite(s.rel, s.owned.size)
		return nil
	}
	if s.f == nil {
		return os.ErrClosed
	}
	if !s.dirty || s.discarded {
		return nil
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	st, err := s.f.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	reader := io.NewSectionReader(s.f, 0, size)
	if err := s.v.backend.Create(s.v.ctx, s.rel, reader, size, time.Now(), true); err != nil {
		return mapBackendError(err)
	}
	s.dirty = false
	s.v.afterMutationWrite(s.rel, size)
	return nil
}

func (v *VFS) afterMutationWrite(rel string, size int64) {
	v.metaMu.Lock()
	// Update the cached entry in place with a temporary-style object: it is
	// enough for the next Stat to see the new size and Open to get a fresh
	// handle. Directory caches are invalidated so listings reload.
	if a, ok := v.attrs[rel]; ok {
		a.entry.Size = size
		a.entry.ModTime = time.Now()
		a.expires = time.Now().Add(v.opts.AttrTimeout)
		v.attrs[rel] = a
	}
	parent := stdpath.Dir(rel)
	if parent == "/" {
		parent = "."
	}
	delete(v.dirs, parent)
	delete(v.cacheKeys, rel)
	v.metaMu.Unlock()
	if v.rangeCache != nil {
		v.rangeCache.Invalidate(rel)
	}
}

func (v *VFS) acquireWrite(rel string, e Entry, materialize bool, existing bool, truncate bool, appendMode bool) (*writeSession, error) {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if s, err := v.retainWriteSessionLocked(rel); s != nil || err != nil {
		if s != nil && s.owned != nil {
			s.mu.Lock()
			s.ownedNeedsWriter = false
			s.mu.Unlock()
		}
		return s, err
	}
	if v.ownedBridge != nil {
		mode := "fresh"
		if existing {
			if !v.ownedBridge.ownedExistingRawTruncate || !truncate || appendMode || e.IsDir {
				return nil, fmt.Errorf("%w: owned mounted replacement not qualified", os.ErrPermission)
			}
			mode = "truncate_existing_raw"
		}
		h, err := v.ownedBridge.ownedBeginMode(v.ctx, rel, "", mode)
		if err != nil {
			return nil, mapBackendError(err)
		}
		if h.state == "committed" {
			return nil, fmt.Errorf("%w: mounted create already committed", os.ErrExist)
		}
		s := &writeSession{v: v, rel: rel, owned: h, refs: 1, dirty: true}
		v.writes[rel] = s
		return s, nil
	}
	writeDir := v.writesDir()
	if err := os.MkdirAll(writeDir, 0o700); err != nil {
		return nil, err
	}
	sum := blake3.Sum256([]byte(v.mountIdentity() + "\x00" + rel))
	tmpPath := stdpath.Join(writeDir, hex.EncodeToString(sum[:])+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	cleanup := func(err error) (*writeSession, error) {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if materialize && e.Size > 0 {
		if err := v.materialize(rel, e, f); err != nil {
			return cleanup(err)
		}
	}
	// A materialized snapshot is clean, even for a zero-byte file. Only
	// creation and O_TRUNC require an upload without a subsequent write.
	s := &writeSession{v: v, rel: rel, f: f, path: tmpPath, refs: 1, dirty: !materialize}
	v.writes[rel] = s
	return s, nil
}

func (v *VFS) mountIdentity() string {
	return strconv.FormatInt(time.Now().UnixNano(), 10)
}

func (v *VFS) materialize(rel string, e Entry, dst *os.File) error {
	size := e.Size
	if size <= 0 {
		return nil
	}
	buf := make([]byte, 1<<20)
	var off int64
	for off < size {
		n := int(min(int64(len(buf)), size-off))
		got, err := v.readAt(v.ctx, rel, e, off, buf[:n], nil)
		if got > 0 {
			if _, werr := dst.WriteAt(buf[:got], off); werr != nil {
				return werr
			}
			off += int64(got)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if got == 0 {
			if err == nil {
				return io.ErrUnexpectedEOF
			}
			break
		}
	}
	if off != size {
		return fmt.Errorf("mount: short cache materialization for %s: got %d of %d bytes", rel, off, size)
	}
	_, err := dst.Seek(0, io.SeekStart)
	return err
}

type directReadBuf struct {
	mu   sync.Mutex
	off  int64
	data []byte
}

func (v *VFS) rangeRead(ctx context.Context, rel string, size, off int64, p []byte, direct *directReadBuf) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if size >= 0 {
		if off >= size {
			return 0, io.EOF
		}
		if int64(len(p)) > size-off {
			p = p[:size-off]
		}
	}
	if v.opts.CacheMode == CacheModeFull && v.rangeCache != nil {
		fetch := func(fctx context.Context, fo, fl int64) (io.ReadCloser, error) {
			return v.backend.OpenRange(fctx, rel, fo, fl)
		}
		readAhead := v.opts.ReadAhead
		if v.opts.ReadChunkSizeLimit > 0 {
			if maxAhead := v.opts.ReadChunkSizeLimit - v.opts.ReadChunkSize; maxAhead < readAhead {
				readAhead = maxAhead
			}
		}
		if readAhead < 0 {
			readAhead = 0
		}
		v.metaMu.Lock()
		v.cacheKeys[rel] = struct{}{}
		v.metaMu.Unlock()
		n, err := v.rangeCache.ReadAt(v.ctx, rel, size, off, p, fetch, readAhead)
		if err != nil && errors.Is(err, io.EOF) && n == len(p) {
			err = nil
		}
		return n, err
	}
	if direct == nil {
		// Materializing an existing file in a non-full cache mode needs no
		// persistent buffer; fetch just the requested region.
		return v.fetchDirect(rel, size, off, p, nil)
	}
	direct.mu.Lock()
	defer direct.mu.Unlock()
	if direct.data != nil && off >= direct.off && off+int64(len(p)) <= direct.off+int64(len(direct.data)) {
		n := copy(p, direct.data[off-direct.off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	window := int64(len(p))
	if v.opts.ReadChunkSize > window {
		window = v.opts.ReadChunkSize
	}
	if v.opts.ReadAhead > 0 {
		window += v.opts.ReadAhead
	}
	if limit := v.opts.ReadChunkSizeLimit; limit > 0 && window > limit {
		window = limit
	}
	if buffer := v.opts.BufferSize; buffer > 0 && window > buffer {
		window = buffer
	}
	if int64(len(p)) > window {
		window = int64(len(p))
	}
	if size >= 0 && window > size-off {
		window = size - off
	}
	if window > math.MaxInt32 {
		window = math.MaxInt32
	}
	buf := make([]byte, int(window))
	n, err := v.fetchDirect(rel, size, off, buf, nil)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	if n == 0 {
		return 0, err
	}
	if n == len(buf) {
		direct.off = off
		direct.data = buf
	}
	got := copy(p, buf[:n])
	if got < len(p) {
		return got, io.EOF
	}
	return got, nil
}

func (v *VFS) fetchDirect(rel string, size, off int64, p []byte, direct *directReadBuf) (int, error) {
	length := int64(len(p))
	if size >= 0 && length > size-off {
		length = size - off
	}
	rc, err := v.backend.OpenRange(v.ctx, rel, off, length)
	if err != nil {
		return 0, mapBackendError(err)
	}
	defer rc.Close()
	n, err := readRange(rc, p[:length])
	if err != nil {
		return n, fmt.Errorf("mount: read %s at %d: %w", rel, off, err)
	}
	if int64(n) < int64(len(p)) {
		// Caller may have had p truncated to available bytes above.
		return n, io.EOF
	}
	return n, nil
}

func (v *VFS) readAt(ctx context.Context, rel string, e Entry, off int64, p []byte, direct *directReadBuf) (int, error) {
	if off < 0 {
		return 0, errors.New("mount: negative read offset")
	}
	size := e.Size
	if size < 0 {
		size = math.MaxInt64
	}
	return v.rangeRead(ctx, rel, size, off, p, direct)
}

type vfsFile struct {
	v       *VFS
	rel     string
	entry   Entry
	info    os.FileInfo
	dir     bool
	dirEnts []os.FileInfo
	dirPos  int
	dirRead bool
	dirDone bool

	mu     sync.Mutex
	off    int64
	closed bool

	allowRead  bool
	allowWrite bool
	appendMode bool
	session    *writeSession
	direct     directReadBuf
}

func (f *vfsFile) failClosed() error {
	if f.closed {
		return os.ErrClosed
	}
	return nil
}

func (v *VFS) OpenFile(name string, flag int, perm os.FileMode) (File, error) {
	writeIntent := flag&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_TRUNC) != 0
	if writeIntent {
		v.namespaceMu.RLock()
		defer v.namespaceMu.RUnlock()
	}
	if v.closed.Load() {
		return nil, os.ErrClosed
	}
	rel, err := cleanRel(name)
	if err != nil {
		return nil, err
	}
	actual, e, err := v.lookup(v.ctx, rel)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	exists := err == nil
	if !exists && errors.Is(err, os.ErrNotExist) && flag&os.O_CREATE != 0 {
		actual, err = v.canonicalNewRel(v.ctx, rel)
		if err != nil {
			return nil, err
		}
	}
	if exists && flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0 {
		return nil, os.ErrExist
	}
	if !exists && flag&os.O_CREATE == 0 {
		return nil, os.ErrNotExist
	}
	if writeIntent && v.readOnly() {
		return nil, os.ErrPermission
	}
	allowRead := flag&(os.O_RDONLY|os.O_RDWR) != 0 || !writeIntent
	if exists && e.IsDir {
		entries, derr := v.listDir(v.ctx, actual)
		if derr != nil {
			return nil, derr
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for _, child := range entries {
			childRel := relFromParts(actual, child.Name)
			infos = append(infos, v.infoFor(childRel, child))
		}
		sort.Slice(infos, func(i, j int) bool { return strings.ToLower(infos[i].Name()) < strings.ToLower(infos[j].Name()) })
		return &vfsFile{v: v, rel: actual, entry: e, info: v.infoFor(actual, e), dir: true, dirEnts: infos, allowRead: true}, nil
	}
	if !exists {
		e = Entry{Name: stdpath.Base(actual), ModTime: time.Now()}
	}
	if writeIntent {
		truncate := flag&os.O_TRUNC != 0
		appendMode := flag&os.O_APPEND != 0
		s, aerr := v.acquireWrite(actual, e, exists && !truncate, exists, truncate, appendMode)
		if aerr != nil {
			return nil, aerr
		}
		if truncate {
			s.mu.Lock()
			var err error
			if s.owned != nil {
				err = s.owned.truncate(0)
			} else if s.f == nil {
				err = os.ErrClosed
			} else {
				err = s.f.Truncate(0)
			}
			if err != nil {
				if s.owned != nil {
					s.ownedNeedsWriter = true
				}
				s.mu.Unlock()
				v.releaseWrite(s, false)
				return nil, err
			}
			s.dirty = true
			s.mu.Unlock()
		}
		info := v.infoFor(actual, e)
		if !exists {
			info = &fileInfo{entry: Entry{Name: e.Name, ModTime: e.ModTime}, readOnly: false, path: actual}
		}
		return &vfsFile{v: v, rel: actual, entry: e, info: info, allowRead: allowRead, allowWrite: true, appendMode: flag&os.O_APPEND != 0, session: s}, nil
	}
	v.writeMu.Lock()
	s, err := v.retainWriteSessionLocked(actual)
	v.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	return &vfsFile{v: v, rel: actual, entry: e, info: v.infoFor(actual, e), allowRead: allowRead, allowWrite: false, session: s}, nil
}

func (v *VFS) lookupEntry(rel string) (Entry, error) {
	_, e, err := v.lookup(v.ctx, rel)
	return e, err
}

// Readers and writers share the staged bytes, including after a failed
// upload. Keep the manifest until success or confirmed loss of staging,
// not just until reopen. Caller holds writeMu.
func (v *VFS) retainWriteSessionLocked(rel string) (*writeSession, error) {
	if v.closed.Load() {
		return nil, os.ErrClosed
	}
	s := v.writes[rel]
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owned != nil {
		if s.owned.failed {
			return nil, errors.New("mounted write request uncertain; retained in owner state, no automatic publish")
		}
		s.refs++
		return s, nil
	}
	if s.f == nil {
		f, err := os.OpenFile(s.path, os.O_RDWR, 0o600)
		if errors.Is(err, os.ErrNotExist) {
			delete(v.writes, rel)
			delete(v.recovery, rel)
			v.writeRecoveryLocked()
			log.Printf("mount: lost staged data for %q: staging file %q no longer exists", rel, s.path)
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		s.f = f
		s.retained = false
	}
	s.refs++
	return s, nil
}

func (v *VFS) releaseWrite(s *writeSession, upload bool) error {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	s.mu.Lock()
	if v.closed.Load() && !s.discarded {
		// Unmount already closed this session. A late handle close must
		// not rewrite the recovery state of a subsequent mount.
		s.mu.Unlock()
		return os.ErrClosed
	}
	if s.owned != nil {
		var upErr error
		if upload {
			s.ownedWantsCommit = true
		}
		s.refs--
		if s.refs <= 0 {
			if s.dirty && !s.ownedNeedsWriter && s.ownedWantsCommit {
				upErr = s.syncLocked()
			} else if s.dirty && !s.ownedWantsCommit {
				s.ownedNeedsWriter = true
			}

			if !s.dirty {
				if v.writes[s.rel] == s {
					delete(v.writes, s.rel)
				}
			} else {
				s.retained = true
				if upErr != nil {
					s.lastErr = upErr
				}
				if s.lastErr == nil {
					s.lastErr = errors.New("owned mounted source awaits explicit writer")
				}
				upErr = fmt.Errorf("mounted source %s retained in owner state (session %s): %w", s.rel, s.owned.id, s.lastErr)
			}
		} else if upload && s.dirty && s.owned.state == "open" {
			// Another open handle may still write the same source. Flush it,
			// but only the last close or explicit Sync publishes fresh.
			upErr = s.owned.syncSource()
		}
		s.mu.Unlock()
		return upErr
	}
	var upErr error
	if upload {
		upErr = s.syncLocked()
	}
	s.refs--
	if s.refs <= 0 {
		if s.f != nil {
			_ = s.f.Close()
			s.f = nil
		}
		if s.dirty && !s.discarded {
			// Upload failed or the session still holds unsynced data: retain
			// the staging file and the session so the next close/open or the
			// unmount Close retries the upload. Never delete the only copy.
			s.retained = true
			if upErr != nil {
				s.lastErr = upErr
			} else if s.lastErr == nil {
				s.lastErr = errors.New("write session closed with unsynced staged data")
			}
			v.recovery[s.rel] = recoveryEntry{Rel: s.rel, Staging: s.path, Error: s.lastErr.Error(), UpdatedAt: time.Now().Unix()}
			v.writeRecoveryLocked()
			log.Printf("mount: upload of %s failed: %v; staged data retained at %s (recovery manifest: %s); it will be retried on a later close or unmount", s.rel, s.lastErr, s.path, v.recoveryManifestPath())
			err := fmt.Errorf("mount: upload of %s failed: %v; staged data retained at %s (recovery manifest: %s); reopen the file or unmount to retry", s.rel, s.lastErr, s.path, v.recoveryManifestPath())
			s.mu.Unlock()
			return err
		}
		// A discarded handle no longer owns the name or its recovery entry.
		_ = os.Remove(s.path)
		if v.writes[s.rel] == s {
			delete(v.writes, s.rel)
			if _, ok := v.recovery[s.rel]; ok {
				delete(v.recovery, s.rel)
				v.writeRecoveryLocked()
			}
		}
		s.mu.Unlock()
		return upErr
	}
	if upErr != nil {
		// Other handles are still open; keep the staging file (not removed
		// until the last reference closes and an upload succeeds) and record
		// the failure for the unmount retry/recovery manifest.
		s.lastErr = upErr
		v.recovery[s.rel] = recoveryEntry{Rel: s.rel, Staging: s.path, Error: upErr.Error(), UpdatedAt: time.Now().Unix()}
		v.writeRecoveryLocked()
		log.Printf("mount: upload of %s failed while another handle is open: %v; staged data retained at %s", s.rel, upErr, s.path)
	}
	s.mu.Unlock()
	return upErr
}

func (f *vfsFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return 0, err
	}
	if f.dir {
		return 0, errors.New("mount: read on directory")
	}
	if !f.allowRead {
		return 0, os.ErrPermission
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := f.readAtLocked(p, f.off)
	if n > 0 {
		f.off += int64(n)
	}
	if errors.Is(err, io.EOF) && n > 0 {
		// os.File.Read returns data without EOF until the next call when it
		// exactly filled the buffer. For partial reads EOF is valid.
		return n, nil
	}
	return n, err
}

func (f *vfsFile) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return 0, err
	}
	if f.dir {
		return 0, errors.New("mount: read on directory")
	}
	short := f.entry.Size >= 0 && off+int64(len(p)) > f.entry.Size && f.session == nil
	n, err := f.readAtLocked(p, off)
	if err == nil && short && n < len(p) {
		err = io.EOF
	}
	return n, err
}

func (f *vfsFile) readAtLocked(p []byte, off int64) (int, error) {
	if f.session != nil {
		f.session.mu.Lock()
		defer f.session.mu.Unlock()
		if f.session.owned != nil {
			return f.session.owned.readAt(p, off)
		}
		if f.session.f == nil {
			return 0, os.ErrClosed
		}
		n, err := f.session.f.ReadAt(p, off)
		if err != nil {
			return n, err
		}
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	if !f.allowRead {
		return 0, os.ErrPermission
	}
	return f.v.readAt(f.v.ctx, f.rel, f.entry, off, p, &f.direct)
}

func (f *vfsFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return 0, err
	}
	if f.dir {
		return 0, os.ErrInvalid
	}
	if !f.allowWrite || f.session == nil {
		return 0, os.ErrPermission
	}
	off := f.off
	if f.appendMode {
		f.session.mu.Lock()
		if f.session.owned != nil {
			off = f.session.owned.size
		} else if st, err := f.session.f.Stat(); err == nil {
			off = st.Size()
		}
		f.session.mu.Unlock()
	}
	n, err := f.writeAtSession(p, off)
	if n > 0 {
		f.off = off + int64(n)
	}
	return n, err
}

func (f *vfsFile) writeAtSession(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	f.session.mu.Lock()
	defer f.session.mu.Unlock()
	if f.session.owned != nil {
		n, err := f.session.owned.writeAt(p, off)
		if n > 0 || f.session.owned.failed {
			f.session.dirty = true
		}
		return n, err
	}
	if f.session.f == nil {
		return 0, os.ErrClosed
	}
	n, err := f.session.f.WriteAt(p, off)
	if n > 0 {
		f.session.dirty = true
	}
	return n, err
}

func (f *vfsFile) WriteAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return 0, err
	}
	if f.dir {
		return 0, os.ErrInvalid
	}
	if !f.allowWrite || f.session == nil {
		return 0, os.ErrPermission
	}
	return f.writeAtSession(p, off)
}

func (f *vfsFile) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return 0, err
	}
	var base int64
	switch whence {
	case io.SeekStart:
		base = 0
	case io.SeekCurrent:
		base = f.off
	case io.SeekEnd:
		st, err := f.statLocked()
		if err != nil {
			return 0, err
		}
		base = st.Size()
	default:
		return 0, os.ErrInvalid
	}
	next := base + offset
	if next < 0 {
		return 0, os.ErrInvalid
	}
	f.off = next
	return next, nil
}

func (f *vfsFile) Readdir(count int) ([]os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return nil, err
	}
	if !f.dir {
		return nil, errors.New("mount: readdir on regular file")
	}
	if f.dirDone {
		return nil, io.EOF
	}
	if !f.dirRead {
		f.dirRead = true
		if len(f.dirEnts) == 0 {
			f.dirDone = true
			return []os.FileInfo{}, nil
		}
	}
	if f.dirPos >= len(f.dirEnts) {
		f.dirDone = true
		return nil, io.EOF
	}
	n := len(f.dirEnts) - f.dirPos
	if count > 0 && count < n {
		n = count
	}
	out := append([]os.FileInfo(nil), f.dirEnts[f.dirPos:f.dirPos+n]...)
	f.dirPos += n
	if count > 0 && f.dirPos >= len(f.dirEnts) {
		// os.File.Readdir returns entries with a nil error; the following
		// call returns io.EOF. Keep that convention.
	}
	return out, nil
}

func (f *vfsFile) Stat() (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return nil, err
	}
	return f.statLocked()
}

func (f *vfsFile) statLocked() (os.FileInfo, error) {
	if f.session != nil {
		f.session.mu.Lock()
		defer f.session.mu.Unlock()
		var st os.FileInfo
		var err error
		if f.session.owned != nil {
			st = f.session.owned.stat()
		} else {
			if f.session.f == nil {
				return nil, os.ErrClosed
			}
			st, err = f.session.f.Stat()
		}
		if err != nil {
			return nil, err
		}
		e := f.entry
		e.Size = st.Size()
		e.ModTime = st.ModTime()
		e.IsDir = false
		if e.Name == "" {
			e.Name = stdpath.Base(f.rel)
		}
		return &fileInfo{entry: e, readOnly: f.v.readOnly(), path: f.rel}, nil
	}
	return f.info, nil
}

func (f *vfsFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	if f.session == nil {
		return nil
	}
	f.v.namespaceMu.RLock()
	defer f.v.namespaceMu.RUnlock()
	f.session.mu.Lock()
	defer f.session.mu.Unlock()
	return f.session.syncLocked()
}

func (f *vfsFile) Truncate(size int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failClosed(); err != nil {
		return err
	}
	if f.dir || !f.allowWrite || f.session == nil {
		return os.ErrPermission
	}
	if size < 0 {
		return os.ErrInvalid
	}
	f.session.mu.Lock()
	defer f.session.mu.Unlock()
	if f.session.owned != nil {
		err := f.session.owned.truncate(size)
		if err == nil || f.session.owned.failed {
			f.session.dirty = true
		}
		return err
	}
	if f.session.f == nil {
		return os.ErrClosed
	}
	if err := f.session.f.Truncate(size); err != nil {
		return err
	}
	f.session.dirty = true
	return nil
}

func (f *vfsFile) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	s := f.session
	f.mu.Unlock()
	if s == nil {
		return nil
	}
	f.v.namespaceMu.RLock()
	defer f.v.namespaceMu.RUnlock()
	err := f.v.releaseWrite(s, true)
	if err != nil {
		log.Printf("mount: upload of %s failed: %v", f.rel, err)
	}
	return err
}

// Mkdir implements gofs.FileSystem.
func (v *VFS) Mkdir(name string, perm os.FileMode) error {
	if v.ownedBridge != nil {
		return fmt.Errorf("%w: owned mounted namespace is fresh-create-only", os.ErrPermission)
	}
	if v.closed.Load() {
		return os.ErrClosed
	}
	if v.readOnly() {
		return os.ErrPermission
	}
	rel, err := cleanRel(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.ErrExist
	}
	if _, _, err := v.lookup(v.ctx, rel); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	rel, err = v.canonicalNewRel(v.ctx, rel)
	if err != nil {
		return err
	}
	if err := v.backend.MakeDir(v.ctx, rel); err != nil {
		return mapBackendError(err)
	}
	v.clearMeta()
	if v.rangeCache != nil {
		v.rangeCache.Invalidate(rel)
	}
	return nil
}

// Remove implements gofs.FileSystem.
func (v *VFS) Remove(name string) error {
	if v.ownedBridge != nil {
		return fmt.Errorf("%w: owned mounted namespace is fresh-create-only", os.ErrPermission)
	}
	v.namespaceMu.Lock()
	defer v.namespaceMu.Unlock()
	if v.closed.Load() {
		return os.ErrClosed
	}
	if v.readOnly() {
		return os.ErrPermission
	}
	rel, err := cleanRel(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.ErrPermission
	}
	actual, e, err := v.lookup(v.ctx, rel)
	if err != nil {
		return err
	}
	err = v.backend.Remove(v.ctx, actual)
	v.writeMu.Lock()
	if err != nil && !(errors.Is(err, os.ErrNotExist) && v.writes[actual] != nil) {
		v.writeMu.Unlock()
		return mapBackendError(err)
	}
	if v.discardWriteSessionsLocked(actual, e.IsDir) {
		v.writeRecoveryLocked()
	}
	v.writeMu.Unlock()
	v.afterMutation(actual)
	return nil
}

// Rename implements gofs.FileSystem.
func (v *VFS) Rename(source, target string) error {
	if v.ownedBridge != nil {
		return fmt.Errorf("%w: owned mounted namespace is fresh-create-only", os.ErrPermission)
	}
	v.namespaceMu.Lock()
	defer v.namespaceMu.Unlock()
	if v.closed.Load() {
		return os.ErrClosed
	}
	if v.readOnly() {
		return os.ErrPermission
	}
	oldRel, err := cleanRel(source)
	if err != nil {
		return err
	}
	newRel, err := cleanRel(target)
	if err != nil {
		return err
	}
	if oldRel == "." || newRel == "." {
		return os.ErrPermission
	}
	oldActual, e, err := v.lookup(v.ctx, oldRel)
	if err != nil {
		return err
	}
	newRel, err = v.canonicalNewRel(v.ctx, newRel)
	if err != nil {
		return err
	}
	// Preserve the target's requested spelling (the destination might not
	// exist yet); only the source needs canonical case.
	if oldActual == newRel {
		return nil
	}
	if strings.HasPrefix(newRel, oldActual+"/") || strings.HasPrefix(oldActual, newRel+"/") {
		return os.ErrInvalid
	}
	if err := v.backend.Rename(v.ctx, oldActual, newRel); err != nil {
		// A new staged file has no backend source yet. Do not mistake a
		// missing destination parent or another rename failure for that case.
		if _, staged := v.sessionEntry(oldActual); !staged || !errors.Is(err, os.ErrNotExist) {
			return mapBackendError(err)
		}
		if _, serr := v.backend.Stat(v.ctx, oldActual); !errors.Is(serr, os.ErrNotExist) {
			return mapBackendError(err)
		}
		if dst, derr := v.backend.Stat(v.ctx, newRel); derr != nil && !errors.Is(derr, os.ErrNotExist) {
			return mapBackendError(derr)
		} else if dst.IsDir {
			return os.ErrExist
		}
	}
	v.remapWriteSessions(oldActual, newRel, e.IsDir)
	v.invalidateSubtree(oldActual)
	v.invalidateSubtree(newRel)
	v.clearMeta()
	return nil
}

// discardWriteSessionsLocked unlinks staged files without invalidating any
// open handles. The last reference removes the bytes but must never upload
// them again. Caller holds writeMu and publishes the updated manifest.
func (v *VFS) discardWriteSessionsLocked(rel string, dir bool) bool {
	changed := false
	for key, s := range v.writes {
		if key != rel && !(dir && strings.HasPrefix(key, rel+"/")) {
			continue
		}
		delete(v.writes, key)
		if _, ok := v.recovery[key]; ok {
			delete(v.recovery, key)
			changed = true
		}
		s.mu.Lock()
		s.dirty, s.retained, s.discarded = false, false, true
		if s.refs == 0 {
			_ = os.Remove(s.path)
		}
		s.mu.Unlock()
	}
	return changed
}

// remapWriteSessions replaces destination sessions before moving the source
// and its recovery records. Caller must hold neither writeMu nor any s.mu.
func (v *VFS) remapWriteSessions(oldRel, newRel string, dir bool) {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	prefix := oldRel + "/"
	changed := v.discardWriteSessionsLocked(newRel, dir)
	for rel, s := range v.writes {
		var suffix string
		switch {
		case rel == oldRel:
			suffix = ""
		case dir && strings.HasPrefix(rel, prefix):
			suffix = strings.TrimPrefix(rel, oldRel)
		default:
			continue
		}
		newKey := newRel + suffix
		delete(v.writes, rel)
		s.mu.Lock()
		s.rel = newKey
		s.mu.Unlock()
		v.writes[newKey] = s
		if e, ok := v.recovery[rel]; ok {
			delete(v.recovery, rel)
			e.Rel = newKey
			v.recovery[newKey] = e
			changed = true
		}
	}
	if changed {
		v.writeRecoveryLocked()
	}
}

func (v *VFS) invalidateSubtree(rel string) {
	prefix := rel + "/"
	var cacheKeys []string
	v.metaMu.Lock()
	for key := range v.attrs {
		if key == rel || strings.HasPrefix(key, prefix) {
			delete(v.attrs, key)
		}
	}
	for key := range v.dirs {
		if key == rel || strings.HasPrefix(key, prefix) {
			delete(v.dirs, key)
		}
	}
	for key := range v.cacheKeys {
		if key == rel || strings.HasPrefix(key, prefix) {
			cacheKeys = append(cacheKeys, key)
			delete(v.cacheKeys, key)
		}
	}
	if rel != "." {
		if parent := stdpath.Dir(rel); parent != "/" && parent != "." {
			delete(v.dirs, parent)
		} else {
			delete(v.dirs, ".")
		}
	}
	v.metaMu.Unlock()
	if v.rangeCache != nil {
		if len(cacheKeys) == 0 {
			v.rangeCache.Invalidate(rel)
		} else {
			for _, key := range cacheKeys {
				v.rangeCache.Invalidate(key)
			}
		}
	}
}
