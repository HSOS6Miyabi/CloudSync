package mount

import (
	"container/list"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zeebo/blake3"
)

// The range cache is a sparse, on-disk block cache for remote range reads.
//
// Blocks are fixed-size slices of a file identified by an opaque caller key.
// Keys are hashed with BLAKE3 before they touch the filesystem, so a key may
// contain any character (path separators, colons, "..", even NUL) without
// escaping the cache directory. Each rangeCache instance owns a fresh
// subdirectory of the caller-supplied root; two mounts sharing a root never
// see or remove each other's files, and Close removes only the instance's own
// subdirectory.
//
// A block is written to a temporary file and atomically renamed into place
// only after every byte of the block was received. Cached files are
// immutable. A cache hit is validated (length and expected block geometry)
// before it is served; a short, missing, or corrupted block is dropped and
// fetched again rather than being zero-filled. Failures and short reads are
// never cached.
//
// Concurrency:
//   - All bookkeeping (LRU, expiry order, in-flight map) is guarded by one
//     mutex. Network fetches and file I/O run outside that mutex.
//   - Concurrent misses on the same key and block share one fetch
//     (singleflight); waiters may leave early when their context is canceled
//     without aborting a fetch others (or a prefetch) may still need.
//   - Cache hits pin their block so LRU eviction and Invalidate cannot remove
//     the backing file while it is being read. Deletion of a pinned block is
//     deferred until its last reader releases it.
//   - readAhead schedules blocks after the requested range on a fixed pool of
//     two prefetch workers fed by a bounded queue. At most
//     rangeCacheMaxPrefetchBlocks blocks are considered per ReadAt call and
//     excess queue entries are dropped instead of blocking the read.
//   - Close cancels all outstanding fetches (via the cache context), waits for
//     prefetch workers, in-flight fetches and active ReadAt calls, and then
//     removes the session's directory. A well-behaved fetch must honor its
//     context. No background fetch is started after Close begins.
//
// Age and size limits:
//   - maxSize == 0 means no size limit. A positive maxSize is a hard limit on
//     the sum of cached block lengths; least-recently-used unpinned blocks
//     are evicted to make room. A block larger than maxSize is passed through
//     to the caller but not cached. Pinned blocks are never evicted, so a
//     new block is left uncached if pinned blocks prevent making room.
//   - maxAge == 0 means no expiry. Otherwise a block is valid for strictly
//     less than maxAge from the time it was admitted; expired blocks are
//     dropped when looked up or when new blocks are admitted. The age is not
//     extended by cache hits. No background sweeper goroutine is used.
//   - If ReadAt is called with a different size for a key, that key's cached
//     blocks (and in-flight results from the old size) are invalidated before
//     the read proceeds. Callers that change a file's contents without
//     changing its size must call Invalidate.
type rangeCache struct {
	dir       string
	blockSize int64
	maxSize   int64
	maxAge    time.Duration

	// now is time.Now in production; tests may replace it before first use to
	// exercise maxAge deterministically.
	now func() time.Time

	ctx    context.Context
	cancel context.CancelFunc

	prefetchCh chan rangePrefetchTask

	// wg tracks prefetch workers and every fetch goroutine.
	wg sync.WaitGroup
	// readWG tracks active ReadAt calls so Close can let cache readers finish
	// before deleting the session directory.
	readWG sync.WaitGroup

	closeOnce sync.Once
	closeErr  error

	fileSeq atomic.Uint64

	mu        sync.Mutex
	closed    bool
	keys      map[string]*rangeKeyState
	lru       *list.List // *rangeBlockEntry, least recently used at the front
	expOrder  *list.List // *rangeBlockEntry, oldest cachedAt at the front
	inflight  map[rangeFlightID]*rangeBlockFlight
	totalSize int64
	nextGen   uint64
}

// rangeFetchFunc fetches length bytes at offset. The returned reader is
// owned by the cache and always closed. The context is the cache's lifetime
// context, canceled by Close; a caller that abandons a ReadAt does not cancel
// a shared fetch still useful to other readers or to the prefetcher.
type rangeFetchFunc func(ctx context.Context, offset, length int64) (io.ReadCloser, error)

// rangeKeyState is the per-key cache generation. blocks maps a block index to
// its cached entry. gen changes whenever the key is invalidated or its size
// changes so that fetches started under the old generation are not admitted.
type rangeKeyState struct {
	hash   string
	size   int64
	gen    uint64
	blocks map[int64]*rangeBlockEntry
}

type rangeBlockEntry struct {
	ks       *rangeKeyState
	block    int64
	path     string
	length   int64
	cachedAt time.Time
	lastUsed time.Time
	pins     int
	removed  bool
	lruElem  *list.Element
	expElem  *list.Element
}

type rangeFlightID struct {
	hash  string
	gen   uint64
	block int64
}

// rangeBlockFlight is one in-flight fetch of one block. data and err are
// written by the flight goroutine before done is closed and are immutable
// afterwards. Waiters get the bytes from memory, so an eviction or
// invalidation racing with the completion cannot break a reader that joined
// the flight.
type rangeBlockFlight struct {
	id      rangeFlightID
	keyHash string
	size    int64
	block   int64
	offset  int64
	want    int64
	ks      *rangeKeyState
	gen     uint64
	done    chan struct{}
	data    []byte
	err     error
}

type rangePrefetchTask struct {
	hash  string
	size  int64
	gen   uint64
	ks    *rangeKeyState
	block int64
	fetch rangeFetchFunc
}

const (
	// rangeCacheMaxBlockSize caps a single block (and therefore one fetch
	// buffer) at 256 MiB. Block sizes need not be powers of two.
	rangeCacheMaxBlockSize = 256 << 20
	// rangeCachePrefetchWorkers bounds concurrent background prefetches.
	rangeCachePrefetchWorkers = 2
	// rangeCachePrefetchQueue bounds queued prefetch work. The queue is also
	// the maximum number of ahead blocks considered by a single ReadAt call.
	rangeCachePrefetchQueue = 64
	// rangeCacheMaxPrefetchBlocks caps how many blocks one ReadAt may queue.
	rangeCacheMaxPrefetchBlocks = rangeCachePrefetchQueue
)

var errRangeCacheClosed = errors.New("mount: range cache is closed")

// newRangeCache creates a block cache rooted at a new, uniquely named
// subdirectory of dir. dir is created (with 0700 permissions) if necessary;
// the caller's root itself is left in place by Close.
//
// blockSize must be positive and at most 256 MiB. maxSize < 0 and maxAge < 0
// are rejected. maxSize == 0 means unlimited cache size; maxAge == 0 means
// blocks never expire. Two workers and the fetch bookkeeping goroutines are
// started before newRangeCache returns.
func newRangeCache(dir string, blockSize, maxSize int64, maxAge time.Duration) (*rangeCache, error) {
	if dir == "" {
		return nil, errors.New("mount: range cache: cache directory is required")
	}
	if blockSize <= 0 {
		return nil, fmt.Errorf("mount: range cache: block size must be positive, got %d", blockSize)
	}
	if blockSize > rangeCacheMaxBlockSize {
		return nil, fmt.Errorf("mount: range cache: block size %d exceeds maximum %d", blockSize, rangeCacheMaxBlockSize)
	}
	if maxSize < 0 {
		return nil, fmt.Errorf("mount: range cache: max size must not be negative, got %d", maxSize)
	}
	if maxAge < 0 {
		return nil, fmt.Errorf("mount: range cache: max age must not be negative, got %s", maxAge)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mount: range cache: create cache root: %w", err)
	}
	root, err := os.MkdirTemp(dir, "rangecache-")
	if err != nil {
		return nil, fmt.Errorf("mount: range cache: create session directory: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &rangeCache{
		dir:        root,
		blockSize:  blockSize,
		maxSize:    maxSize,
		maxAge:     maxAge,
		now:        time.Now,
		ctx:        ctx,
		cancel:     cancel,
		prefetchCh: make(chan rangePrefetchTask, rangeCachePrefetchQueue),
		keys:       make(map[string]*rangeKeyState),
		lru:        list.New(),
		expOrder:   list.New(),
		inflight:   make(map[rangeFlightID]*rangeBlockFlight),
		nextGen:    1,
	}
	c.wg.Add(rangeCachePrefetchWorkers)
	for i := 0; i < rangeCachePrefetchWorkers; i++ {
		go c.prefetchWorker()
	}
	return c, nil
}

// rangeCacheKeyHash returns the lower-case hex BLAKE3 of an opaque caller
// key. Only this hash is ever used in filesystem paths or logs.
func rangeCacheKeyHash(key string) string {
	sum := blake3.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// rangeBlockLength returns the number of valid bytes in block blockIdx for a
// file of size bytes, or zero when the block starts beyond the file.
func rangeBlockLength(size, blockIdx, blockSize int64) int64 {
	start := blockIdx * blockSize
	if start >= size {
		return 0
	}
	n := size - start
	if n > blockSize {
		n = blockSize
	}
	return n
}

// ReadAt reads up to len(dst) bytes at off from the logical file identified
// by key and size, populating missing blocks via fetch. It follows
// io.ReaderAt semantics: it returns n < len(dst) together with io.EOF when the
// declared size ends before dst is full (or when the source ends early), and
// a nil error when all len(dst) bytes were read. off must not be negative and
// size must not be negative. A zero-length dst performs no I/O and returns
// (0, nil). An off at or beyond size returns (0, io.EOF), after applying any
// pending size-change invalidation for the key.
//
// fetch is called as fetch(ctx, blockStart, blockLength) for whole blocks and
// must return a reader covering the requested range; the cache closes it.
// fetch must honor ctx, which is canceled by Close. The same key and size
// must map to the same data for all concurrent callers: singleflight shares
// the first caller's fetch with every waiter and with read-ahead.
//
// readAhead, when positive, is the number of bytes past the end of the
// requested range to prefetch asynchronously. It is rounded up to whole
// blocks, clamped to size, and at most rangeCacheMaxPrefetchBlocks blocks are
// queued per call; work is executed by two background workers and excess
// queue entries are dropped rather than blocking the read. ReadAt returns as
// soon as the requested bytes are available and never waits for read-ahead.
// readAhead == 0 disables prefetch for this call.
//
// If a different size is seen for key than the cache recorded, that key's
// cached blocks and in-flight commits are invalidated first, including when
// size is zero. Call Invalidate when file contents change at the same size.
func (c *rangeCache) ReadAt(ctx context.Context, key string, size, off int64, dst []byte, fetch func(context.Context, int64, int64) (io.ReadCloser, error), readAhead int64) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if fetch == nil {
		return 0, errors.New("mount: range cache: nil fetch function")
	}
	if size < 0 {
		return 0, fmt.Errorf("mount: range cache: negative file size %d", size)
	}
	if off < 0 {
		return 0, fmt.Errorf("mount: range cache: negative offset %d", off)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, errRangeCacheClosed
	}
	c.readWG.Add(1)
	c.mu.Unlock()
	defer c.readWG.Done()

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	hash := rangeCacheKeyHash(key)
	// Apply a pending size change (including a truncation to zero) before
	// deciding that the read is empty or beyond EOF, so a stale block can
	// never satisfy a later read under the new size.
	now := c.now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, errRangeCacheClosed
	}
	_, stale := c.keyForReadLocked(hash, size, now)
	c.mu.Unlock()
	c.removePaths(stale)

	if len(dst) == 0 {
		return 0, nil
	}
	if off >= size {
		return 0, io.EOF
	}

	want := int64(len(dst))
	if want > size-off {
		want = size - off
	}
	end := off + want
	read := int64(0)
	for pos := off; pos < end; {
		if err := ctx.Err(); err != nil {
			return int(read), err
		}
		blockIdx := pos / c.blockSize
		blockStart := blockIdx * c.blockSize
		blockLen := rangeBlockLength(size, blockIdx, c.blockSize)
		blockOff := int(pos - blockStart)
		n := blockLen - int64(blockOff)
		if n > end-pos {
			n = end - pos
		}
		got, err := c.readBlock(ctx, hash, size, blockIdx, blockOff, dst[read:read+n], fetch)
		read += int64(got)
		if err != nil {
			return int(read), err
		}
		if int64(got) < n {
			return int(read), io.EOF
		}
		pos += n
	}
	if read < int64(len(dst)) {
		// The declared size ended before the destination was filled.
		return int(read), io.EOF
	}
	if readAhead > 0 && ctx.Err() == nil {
		c.schedulePrefetch(hash, size, end, readAhead, fetch)
	}
	return int(read), nil
}

// Invalidate drops every cached block for key and prevents fetches that were
// already in flight for the old generation from being admitted. Readers that
// already pinned a block finish reading it; new calls fetch fresh data. The
// backing files are removed (or deferred until a pinned reader releases
// them). Invalidate is safe to call for unknown keys, repeatedly, and
// concurrently with ReadAt; it is a no-op after Close.
func (c *rangeCache) Invalidate(key string) {
	hash := rangeCacheKeyHash(key)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	ks := c.keys[hash]
	if ks == nil {
		c.mu.Unlock()
		return
	}
	delete(c.keys, hash)
	paths := c.purgeKeyLocked(ks)
	c.mu.Unlock()
	c.removePaths(paths)
}

// Close stops the cache. It cancels all outstanding fetches and prefetch
// work, waits for prefetch workers, in-flight fetches and active ReadAt calls
// to finish, and removes the session's own directory. It does not remove the
// caller-supplied cache root and never touches another rangeCache instance's
// files. Close is idempotent: later calls return the same result and do no
// further work. After Close begins, no new background fetch is started and
// ReadAt returns errRangeCacheClosed. fetch implementations must honor their
// context for Close to return promptly.
func (c *rangeCache) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.cancel()
		// Fetch goroutines and prefetch workers are tracked by wg; active
		// ReadAt callers are tracked by readWG. Cancel first so blocked
		// fetches return, then wait for flights, workers and readers before
		// removing files they may still be reading.
		c.wg.Wait()
		c.readWG.Wait()
		if err := os.RemoveAll(c.dir); err != nil {
			c.closeErr = fmt.Errorf("mount: range cache: remove session directory: %w", err)
		}
	})
	return c.closeErr
}

// keyForReadLocked returns the key state for hash, creating it or resetting
// it when the declared size changed. Stale files that can be removed
// immediately are returned for deletion outside the lock. c.mu must be held.
func (c *rangeCache) keyForReadLocked(hash string, size int64, now time.Time) (*rangeKeyState, []string) {
	ks := c.keys[hash]
	if ks == nil {
		ks = &rangeKeyState{
			hash:   hash,
			size:   size,
			gen:    c.nextGen,
			blocks: make(map[int64]*rangeBlockEntry),
		}
		c.nextGen++
		c.keys[hash] = ks
		return ks, nil
	}
	if ks.size == size {
		return ks, nil
	}
	paths := c.purgeKeyLocked(ks)
	ks.size = size
	ks.gen = c.nextGen
	c.nextGen++
	return ks, paths
}

// purgeKeyLocked removes every cached block of ks from the indexes and marks
// its entry removed, returning files that can be deleted immediately. Pinned
// entries have their file removed when the last reader unpins them. c.mu must
// be held.
func (c *rangeCache) purgeKeyLocked(ks *rangeKeyState) []string {
	var paths []string
	for _, e := range ks.blocks {
		if p := c.removeEntryLocked(e); p != "" {
			paths = append(paths, p)
		}
	}
	clear(ks.blocks)
	return paths
}

// removeEntryLocked unlinks e from the block index, LRU and expiry lists and
// marks it removed. It returns e.path when no reader pins the file (so the
// caller can remove it outside the lock), or "" when removal is deferred to
// unpinEntry. c.mu must be held.
func (c *rangeCache) removeEntryLocked(e *rangeBlockEntry) string {
	if e.removed {
		return ""
	}
	e.removed = true
	if e.ks != nil && e.ks.blocks[e.block] == e {
		delete(e.ks.blocks, e.block)
	}
	if e.lruElem != nil {
		c.lru.Remove(e.lruElem)
		e.lruElem = nil
	}
	if e.expElem != nil {
		c.expOrder.Remove(e.expElem)
		e.expElem = nil
	}
	c.totalSize -= e.length
	if e.pins == 0 {
		return e.path
	}
	return ""
}

// removePaths removes files whose entries have already been unlinked. Removal
// is best effort: Close removes the whole session directory afterwards and a
// missing file is not an error.
func (c *rangeCache) removePaths(paths []string) {
	for _, p := range paths {
		if p != "" {
			_ = os.Remove(p)
		}
	}
}

// expireLocked drops blocks whose age has reached maxAge, returning files to
// remove. The expiry list is in admission order (cachedAt is non-decreasing),
// so the scan stops at the first block that is still valid. c.mu must be
// held.
func (c *rangeCache) expireLocked(now time.Time) []string {
	if c.maxAge <= 0 {
		return nil
	}
	var paths []string
	for f := c.expOrder.Front(); f != nil; {
		next := f.Next()
		e := f.Value.(*rangeBlockEntry)
		if now.Sub(e.cachedAt) < c.maxAge {
			break
		}
		if p := c.removeEntryLocked(e); p != "" {
			paths = append(paths, p)
		}
		f = next
	}
	return paths
}

// evictForLocked removes least-recently-used unpinned entries until need more
// bytes fit under maxSize. It never evicts a pinned entry. If all remaining
// candidates are pinned, it stops; the caller checks the budget again. c.mu
// must be held.
func (c *rangeCache) evictForLocked(need int64) []string {
	if c.maxSize <= 0 {
		return nil
	}
	var paths []string
	for c.totalSize+need > c.maxSize {
		var victim *rangeBlockEntry
		for f := c.lru.Front(); f != nil; f = f.Next() {
			e := f.Value.(*rangeBlockEntry)
			if e.pins == 0 {
				victim = e
				break
			}
		}
		if victim == nil {
			break
		}
		if p := c.removeEntryLocked(victim); p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

// acquireBlock atomically resolves a block request to either a pinned cache
// entry or an in-flight fetch. The cache lookup and the in-flight lookup
// happen under the same lock, so two concurrent misses cannot both start a
// fetch and a reader cannot slip between a completing fetch and its cached
// entry. Stale file paths are returned for removal outside the lock.
func (c *rangeCache) acquireBlock(hash string, size, blockIdx, want int64, fetch rangeFetchFunc) (*rangeBlockEntry, *rangeBlockFlight, []string, error) {
	now := c.now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, nil, nil, errRangeCacheClosed
	}
	ks, stale := c.keyForReadLocked(hash, size, now)
	if existing := ks.blocks[blockIdx]; existing != nil {
		if existing.length == want && (c.maxAge <= 0 || now.Sub(existing.cachedAt) < c.maxAge) {
			existing.pins++
			existing.lastUsed = now
			if existing.lruElem != nil {
				c.lru.MoveToBack(existing.lruElem)
			}
			c.mu.Unlock()
			return existing, nil, stale, nil
		}
		if p := c.removeEntryLocked(existing); p != "" {
			stale = append(stale, p)
		}
	}
	fid := rangeFlightID{hash: hash, gen: ks.gen, block: blockIdx}
	fl := c.inflight[fid]
	if fl == nil {
		fl = &rangeBlockFlight{
			id:      fid,
			keyHash: hash,
			size:    size,
			block:   blockIdx,
			offset:  blockIdx * c.blockSize,
			want:    want,
			ks:      ks,
			gen:     ks.gen,
			done:    make(chan struct{}),
		}
		c.inflight[fid] = fl
		c.wg.Add(1)
		go c.runFlight(fl, fetch)
	}
	c.mu.Unlock()
	return nil, fl, stale, nil
}

// readBlock serves the part of one block described by blockOff and dst from
// either the disk cache or an in-flight fetch. On a cache hit dst is read
// directly from the block file; on a miss the bytes are copied from the
// flight's in-memory result after the flight completes. A corrupt or
// unreadable cached entry is dropped and fetched again.
func (c *rangeCache) readBlock(ctx context.Context, hash string, size, blockIdx int64, blockOff int, dst []byte, fetch rangeFetchFunc) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	want := rangeBlockLength(size, blockIdx, c.blockSize)
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		entry, fl, stale, err := c.acquireBlock(hash, size, blockIdx, want, fetch)
		c.removePaths(stale)
		if err != nil {
			return 0, err
		}
		if entry != nil {
			rerr := readEntryAt(entry.path, entry.length, blockOff, dst)
			if rerr == nil {
				c.unpinEntry(entry)
				return len(dst), nil
			}
			lastErr = rerr
			// Drop the unusable entry and retry; the next iteration will
			// either fetch the block or join someone else's fetch.
			c.mu.Lock()
			p := c.removeEntryLocked(entry)
			c.mu.Unlock()
			c.removePaths([]string{p})
			c.unpinEntry(entry)
			continue
		}
		select {
		case <-fl.done:
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-c.ctx.Done():
			return 0, errRangeCacheClosed
		}
		data, ferr := fl.data, fl.err
		n := 0
		if blockOff < len(data) {
			n = copy(dst, data[blockOff:])
		}
		if ferr != nil {
			return n, ferr
		}
		if n < len(dst) {
			return n, io.EOF
		}
		return n, nil
	}
	if lastErr == nil {
		lastErr = errors.New("cached block could not be read")
	}
	return 0, fmt.Errorf("mount: range cache: block %d: %w", blockIdx, lastErr)
}

// readEntryAt reads len(dst) bytes at off from a cached block file. Before
// reading it verifies that the file still has exactly the expected length so
// a truncated or externally replaced file is treated as a miss rather than
// being silently served.
func readEntryAt(path string, expectedLen int64, off int, dst []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	fi, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return statErr
	}
	if fi.Size() != expectedLen {
		_ = f.Close()
		return fmt.Errorf("cached block file size %d, want %d", fi.Size(), expectedLen)
	}
	n, rerr := f.ReadAt(dst, int64(off))
	cerr := f.Close()
	if n == len(dst) {
		return nil
	}
	if rerr != nil {
		return rerr
	}
	if cerr != nil {
		return cerr
	}
	return io.ErrUnexpectedEOF
}

// unpinEntry releases a reader's pin. If the entry was removed while pinned,
// its file is deleted now that no reader can still open it.
func (c *rangeCache) unpinEntry(e *rangeBlockEntry) {
	c.mu.Lock()
	e.pins--
	var path string
	if e.pins == 0 && e.removed {
		path = e.path
	}
	c.mu.Unlock()
	if path != "" {
		_ = os.Remove(path)
	}
}

// runFlight fetches one block, commits it to the disk cache when the full
// expected block was received and the key generation is still current, then
// wakes waiters and unregisters the flight. All flights are tracked by c.wg.
func (c *rangeCache) runFlight(fl *rangeBlockFlight, fetch rangeFetchFunc) {
	defer c.wg.Done()
	data, cacheable, err := c.fetchBlock(fl, fetch)
	fl.data = data
	fl.err = err
	if cacheable {
		c.commitBlock(fl, data)
	}
	c.mu.Lock()
	if c.inflight[fl.id] == fl {
		delete(c.inflight, fl.id)
	}
	c.mu.Unlock()
	close(fl.done)
}

// readRange fills buf or returns a short count on clean EOF. Unlike
// io.ReadFull it preserves the distinction between a short source and an
// interrupted response (the reader itself returned io.ErrUnexpectedEOF).
func readRange(r io.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		got, err := r.Read(buf[n:])
		n += got
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// fetchBlock performs the network fetch for one flight using the cache
// lifetime context. It reads exactly want bytes or returns the shorter data
// and error. A short reader (EOF before want bytes) is reported as nil error
// with short data and is not cacheable. The reader is always closed. Read
// errors are wrapped so errors.Is still finds the underlying error.
func (c *rangeCache) fetchBlock(fl *rangeBlockFlight, fetch rangeFetchFunc) (data []byte, cacheable bool, err error) {
	if cerr := c.ctx.Err(); cerr != nil {
		return nil, false, errRangeCacheClosed
	}
	rc, ferr := fetch(c.ctx, fl.offset, fl.want)
	if ferr != nil {
		if rc != nil {
			_ = rc.Close()
		}
		return nil, false, fmt.Errorf("mount: range cache: fetch block %d: %w", fl.block, ferr)
	}
	if rc == nil {
		return nil, false, fmt.Errorf("mount: range cache: fetch block %d: nil reader", fl.block)
	}
	defer func() { _ = rc.Close() }()

	// blockSize is capped at 256 MiB, so int(fl.want) always fits.
	buf := make([]byte, int(fl.want))
	n, rerr := readRange(rc, buf)
	data = buf[:n]
	if rerr != nil {
		return data, false, fmt.Errorf("mount: range cache: read block %d: %w", fl.block, rerr)
	}
	return data, n == len(buf), nil
}

// commitBlock writes a fully fetched block to the session directory and
// admits it to the cache indexes if the key state is still the one the flight
// was started for. All disk I/O and the expensive validation happen outside
// c.mu; only index updates and budget checks hold it.
func (c *rangeCache) commitBlock(fl *rangeBlockFlight, data []byte) {
	if int64(len(data)) != fl.want || fl.want <= 0 {
		return
	}
	// Cheap pre-check before allocating and writing a block that may already
	// be stale.
	c.mu.Lock()
	if c.closed || c.keys[fl.keyHash] != fl.ks || fl.ks.gen != fl.gen || fl.ks.size != fl.size {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	tmp, werr := c.writeTemp(data)
	if werr != nil {
		return
	}
	final := filepath.Join(c.dir, fmt.Sprintf("%s-%d-%d.blk", fl.keyHash, fl.block, c.fileSeq.Add(1)))
	if rerr := os.Rename(tmp, final); rerr != nil {
		_ = os.Remove(tmp)
		return
	}

	now := c.now()
	var paths []string
	c.mu.Lock()
	if c.closed || c.keys[fl.keyHash] != fl.ks || fl.ks.gen != fl.gen || fl.ks.size != fl.size {
		// Invalidate or a size change raced with the write; the filename is
		// unique to this flight, so removing it cannot affect a newer entry.
		c.mu.Unlock()
		_ = os.Remove(final)
		return
	}
	ks := fl.ks
	if old := ks.blocks[fl.block]; old != nil {
		if old.length == fl.want && (c.maxAge <= 0 || now.Sub(old.cachedAt) < c.maxAge) {
			// Another flight already admitted a valid block for this index.
			c.mu.Unlock()
			_ = os.Remove(final)
			return
		}
		if p := c.removeEntryLocked(old); p != "" {
			paths = append(paths, p)
		}
	}
	if c.maxAge > 0 {
		paths = append(paths, c.expireLocked(now)...)
	}
	if c.maxSize > 0 {
		if fl.want > c.maxSize {
			// A single block larger than the budget is passed through to the
			// caller from flight memory but is never cached.
			c.mu.Unlock()
			_ = os.Remove(final)
			c.removePaths(paths)
			return
		}
		paths = append(paths, c.evictForLocked(fl.want)...)
		if c.totalSize+fl.want > c.maxSize {
			// Pinned blocks occupy the remaining budget; skip caching this
			// block instead of exceeding maxSize or evicting a pinned block.
			c.mu.Unlock()
			_ = os.Remove(final)
			c.removePaths(paths)
			return
		}
	}
	e := &rangeBlockEntry{
		ks:       ks,
		block:    fl.block,
		path:     final,
		length:   fl.want,
		cachedAt: now,
		lastUsed: now,
	}
	e.lruElem = c.lru.PushBack(e)
	if c.maxAge > 0 {
		e.expElem = c.expOrder.PushBack(e)
	}
	ks.blocks[fl.block] = e
	c.totalSize += e.length
	c.mu.Unlock()
	c.removePaths(paths)
}

// writeTemp writes data to a uniquely named temporary file in the session
// directory and returns its path. The caller renames it into place or removes
// it. Temp files never appear in the cache index, so a partial write can
// never be observed as a cached block.
func (c *rangeCache) writeTemp(data []byte) (string, error) {
	f, err := os.CreateTemp(c.dir, ".rc-*.tmp")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, werr := f.Write(data); werr != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", werr
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(name)
		return "", cerr
	}
	return name, nil
}

// schedulePrefetch queues blocks after the requested range for asynchronous
// fetch. It runs after ReadAt has already returned the requested bytes. The
// window is [after, after+readAhead) clamped to size, rounded up to whole
// blocks, and capped at rangeCacheMaxPrefetchBlocks. Blocks already cached or
// in flight for the same generation are skipped; queue overflow is dropped.
func (c *rangeCache) schedulePrefetch(hash string, size, after, readAhead int64, fetch rangeFetchFunc) {
	if readAhead <= 0 || after >= size || fetch == nil {
		return
	}
	end := after + readAhead
	if end < after || end > size {
		end = size
	}
	if end <= after {
		return
	}
	firstBlock := after / c.blockSize
	if after%c.blockSize != 0 {
		firstBlock++
	}
	lastBlock := (end - 1) / c.blockSize
	if lastBlock < firstBlock {
		return
	}
	if lastBlock-firstBlock+1 > rangeCacheMaxPrefetchBlocks {
		lastBlock = firstBlock + rangeCacheMaxPrefetchBlocks - 1
	}
	now := c.now()
	var tasks []rangePrefetchTask
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	ks := c.keys[hash]
	if ks == nil || ks.size != size {
		c.mu.Unlock()
		return
	}
	gen := ks.gen
	for b := firstBlock; b <= lastBlock; b++ {
		if e := ks.blocks[b]; e != nil {
			if e.length == rangeBlockLength(size, b, c.blockSize) && (c.maxAge <= 0 || now.Sub(e.cachedAt) < c.maxAge) {
				continue
			}
		}
		if _, ok := c.inflight[rangeFlightID{hash: hash, gen: gen, block: b}]; ok {
			continue
		}
		tasks = append(tasks, rangePrefetchTask{
			hash:  hash,
			size:  size,
			gen:   gen,
			ks:    ks,
			block: b,
			fetch: fetch,
		})
	}
	c.mu.Unlock()
	for _, task := range tasks {
		select {
		case c.prefetchCh <- task:
		default:
			// The queue is full; skip the rest instead of delaying ReadAt.
			return
		}
	}
}

// prefetchWorker consumes prefetch tasks until Close cancels the cache
// context. Workers are started by newRangeCache and tracked by c.wg.
func (c *rangeCache) prefetchWorker() {
	defer c.wg.Done()
	for {
		select {
		case <-c.ctx.Done():
			return
		case task := <-c.prefetchCh:
			c.runPrefetch(task)
		}
	}
}

// runPrefetch handles one prefetch task. It validates the key generation,
// skips blocks that became cached or in flight, and otherwise starts a
// background flight and waits for it so at most rangeCachePrefetchWorkers
// background fetches run concurrently.
func (c *rangeCache) runPrefetch(task rangePrefetchTask) {
	if c.ctx.Err() != nil {
		return
	}
	now := c.now()
	c.mu.Lock()
	if c.closed || c.keys[task.hash] != task.ks || task.ks.gen != task.gen || task.ks.size != task.size {
		c.mu.Unlock()
		return
	}
	want := rangeBlockLength(task.size, task.block, c.blockSize)
	if want <= 0 {
		c.mu.Unlock()
		return
	}
	if e := task.ks.blocks[task.block]; e != nil {
		if e.length == want && (c.maxAge <= 0 || now.Sub(e.cachedAt) < c.maxAge) {
			// A hit for read-ahead counts as a use for LRU purposes.
			e.lastUsed = now
			if e.lruElem != nil {
				c.lru.MoveToBack(e.lruElem)
			}
			c.mu.Unlock()
			return
		}
	}
	fid := rangeFlightID{hash: task.hash, gen: task.gen, block: task.block}
	if c.inflight[fid] != nil {
		c.mu.Unlock()
		return
	}
	fl := &rangeBlockFlight{
		id:      fid,
		keyHash: task.hash,
		size:    task.size,
		block:   task.block,
		offset:  task.block * c.blockSize,
		want:    want,
		ks:      task.ks,
		gen:     task.gen,
		done:    make(chan struct{}),
	}
	c.inflight[fid] = fl
	c.wg.Add(1)
	go c.runFlight(fl, task.fetch)
	c.mu.Unlock()
	select {
	case <-fl.done:
	case <-c.ctx.Done():
	}
}
