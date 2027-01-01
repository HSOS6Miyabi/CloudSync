package mount

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeebo/blake3"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// rcTestContent returns deterministic, non-zero bytes so a missing or
// zero-filled region can never accidentally compare equal to the source.
func rcTestContent(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((i*131+17)%251) + 1
	}
	return b
}

type rcTestCall struct {
	off, length int64
}

// rcTestSource is a deterministic in-memory range source with call tracking,
// concurrency accounting, an optional blocking hook, and optional delays.
type rcTestSource struct {
	mu        sync.Mutex
	data      []byte
	calls     []rcTestCall
	active    int
	maxActive int
	hook      func(ctx context.Context, off, length int64) error
}

func newRCTestSource(data []byte) *rcTestSource {
	return &rcTestSource{data: append([]byte(nil), data...)}
}

func (s *rcTestSource) fetch(ctx context.Context, off, length int64) (io.ReadCloser, error) {
	s.mu.Lock()
	s.calls = append(s.calls, rcTestCall{off: off, length: length})
	s.active++
	if s.active > s.maxActive {
		s.maxActive = s.active
	}
	hook := s.hook
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
	}()
	if hook != nil {
		if err := hook(ctx, off, length); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	data := s.data
	s.mu.Unlock()
	if off < 0 || off >= int64(len(data)) || length <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	end := off + length
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return io.NopCloser(bytes.NewReader(data[off:end])), nil
}

func (s *rcTestSource) setHook(fn func(ctx context.Context, off, length int64) error) {
	s.mu.Lock()
	s.hook = fn
	s.mu.Unlock()
}

func (s *rcTestSource) setData(data []byte) {
	s.mu.Lock()
	s.data = append([]byte(nil), data...)
	s.mu.Unlock()
}

func (s *rcTestSource) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *rcTestSource) callsCopy() []rcTestCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]rcTestCall(nil), s.calls...)
}

func (s *rcTestSource) activeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func (s *rcTestSource) maxConcurrent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxActive
}

func rcTestCallOffsets(calls []rcTestCall) []int64 {
	out := make([]int64, len(calls))
	for i, c := range calls {
		out[i] = c.off
	}
	return out
}

func rcTestCallSummary(calls []rcTestCall) string {
	parts := make([]string, len(calls))
	for i, c := range calls {
		parts[i] = fmt.Sprintf("{off:%d,len:%d}", c.off, c.length)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func newRCTestCacheRoot(t *testing.T, root string, blockSize, maxSize int64, maxAge time.Duration) *rangeCache {
	t.Helper()
	c, err := newRangeCache(root, blockSize, maxSize, maxAge)
	if err != nil {
		t.Fatalf("newRangeCache(%q, %d, %d, %s): %v", root, blockSize, maxSize, maxAge, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newRCTestCache(t *testing.T, blockSize, maxSize int64, maxAge time.Duration) (*rangeCache, string) {
	t.Helper()
	root := t.TempDir()
	return newRCTestCacheRoot(t, root, blockSize, maxSize, maxAge), root
}

func rcTestMustRead(t *testing.T, c *rangeCache, key string, size, off int64, n int, fetch rangeFetchFunc, readAhead int64) []byte {
	t.Helper()
	dst := make([]byte, n)
	got, err := c.ReadAt(context.Background(), key, size, off, dst, fetch, readAhead)
	if err != nil {
		t.Fatalf("ReadAt(key=%q, size=%d, off=%d, n=%d): unexpected error: %v", key, size, off, n, err)
	}
	if got != n {
		t.Fatalf("ReadAt(key=%q, size=%d, off=%d, n=%d) returned n=%d, want %d", key, size, off, n, got, n)
	}
	return dst
}

func rcTestWaitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s", what)
	}
}

// rcTestWaitStable waits until cond has been true continuously for stable,
// which gives background workers time to finish any task they just dequeued.
func rcTestWaitStable(t *testing.T, timeout, stable time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	since := time.Now()
	for time.Now().Before(deadline) {
		if cond() {
			if time.Since(since) >= stable {
				return
			}
		} else {
			since = time.Now()
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s to be stable", what)
	}
}

func rcTestBlockFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.blk"))
	if err != nil {
		t.Fatalf("glob block files: %v", err)
	}
	sort.Strings(files)
	return files
}

func rcTestFilesFor(t *testing.T, dir, key string) []string {
	t.Helper()
	prefix := rangeCacheKeyHash(key) + "-"
	var out []string
	for _, f := range rcTestBlockFiles(t, dir) {
		if strings.HasPrefix(filepath.Base(f), prefix) {
			out = append(out, f)
		}
	}
	return out
}

func rcTestCacheState(c *rangeCache) (total int64, entries int, inflight int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ks := range c.keys {
		entries += len(ks.blocks)
	}
	return c.totalSize, entries, len(c.inflight)
}

func rcTestEntry(c *rangeCache, key string, block int64) *rangeBlockEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	ks := c.keys[rangeCacheKeyHash(key)]
	if ks == nil {
		return nil
	}
	return ks.blocks[block]
}

type rcTestClock struct {
	nanos atomic.Int64
}

func newRCTestClock() *rcTestClock { return &rcTestClock{} }

func (cl *rcTestClock) Now() time.Time { return time.Unix(0, cl.nanos.Load()) }

func (cl *rcTestClock) Advance(d time.Duration) { cl.nanos.Add(int64(d)) }

type rcTestTrackingReader struct {
	r      io.Reader
	closed *atomic.Int32
}

func (r *rcTestTrackingReader) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r *rcTestTrackingReader) Close() error               { r.closed.Add(1); return nil }

type rcTestErrorReader struct {
	data   []byte
	err    error
	closed atomic.Int32
}

func (r *rcTestErrorReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}
func (r *rcTestErrorReader) Close() error { r.closed.Add(1); return nil }

// ---------------------------------------------------------------------------
// Read semantics: arbitrary offsets, cross-block reads, EOF, empty reads
// ---------------------------------------------------------------------------

func TestRangeCacheReadAtArbitraryOffsetsAndEOF(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(5*int(block) + 7) // 87 bytes: 5 full blocks + 7-byte tail
	size := int64(len(content))
	src := newRCTestSource(content)
	c, _ := newRCTestCache(t, block, 0, 0)

	cases := []struct {
		off int64
		n   int
	}{
		{0, 1}, {0, 16}, {1, 15}, {15, 2}, {16, 16}, {10, 30}, {7, 70},
		{0, len(content)}, {size - 1, 1}, {size - 5, 5}, {33, 19}, {80, 7},
	}
	for _, tc := range cases {
		got := make([]byte, tc.n)
		n, err := c.ReadAt(context.Background(), "file", size, tc.off, got, src.fetch, 0)
		if err != nil {
			t.Fatalf("ReadAt(off=%d, n=%d): unexpected error: %v", tc.off, tc.n, err)
		}
		if n != tc.n {
			t.Fatalf("ReadAt(off=%d, n=%d) returned n=%d", tc.off, tc.n, n)
		}
		if !bytes.Equal(got, content[tc.off:tc.off+int64(tc.n)]) {
			t.Fatalf("ReadAt(off=%d, n=%d) returned wrong bytes", tc.off, tc.n)
		}
	}

	// Every block was fetched exactly once, at a block-aligned offset and with
	// the full expected block length (including the short tail block).
	if got, want := src.callCount(), 6; got != want {
		t.Fatalf("fetch calls = %d, want %d (one per block): %s", got, want, rcTestCallSummary(src.callsCopy()))
	}
	for _, call := range src.callsCopy() {
		if call.off%block != 0 {
			t.Fatalf("fetch offset %d is not block aligned", call.off)
		}
		want := block
		if rem := size - call.off; rem < want {
			want = rem
		}
		if call.length != want {
			t.Fatalf("fetch at off=%d had length %d, want %d", call.off, call.length, want)
		}
	}
	files := rcTestBlockFiles(t, c.dir)
	if len(files) != 6 {
		t.Fatalf("cached block files = %d, want 6", len(files))
	}
	lastBlockFile := false
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatalf("stat cached block %s: %v", f, err)
		}
		if fi.Size() == 7 {
			lastBlockFile = true
		}
		if fi.Size() != block && fi.Size() != 7 {
			t.Fatalf("unexpected cached block size %d in %s", fi.Size(), f)
		}
	}
	if !lastBlockFile {
		t.Fatal("short tail block (7 bytes) was not found among cached block files")
	}

	// A destination extending past the declared size returns the available
	// bytes and io.EOF, without zero-filling or fetching past size.
	callsBefore := src.callCount()
	tail := make([]byte, 30)
	n, err := c.ReadAt(context.Background(), "file", size, size-10, tail, src.fetch, 0)
	if n != 10 || !errors.Is(err, io.EOF) {
		t.Fatalf("tail read = (%d, %v), want (10, io.EOF)", n, err)
	}
	if !bytes.Equal(tail[:n], content[size-10:]) {
		t.Fatal("tail read returned wrong bytes")
	}
	if src.callCount() != callsBefore {
		t.Fatalf("fully cached tail read fetched %d blocks, want 0", src.callCount()-callsBefore)
	}

	// off at or beyond size: zero bytes, io.EOF.
	for _, off := range []int64{size, size + 1, size + 1000} {
		n, err = c.ReadAt(context.Background(), "file", size, off, tail, src.fetch, 0)
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(off=%d beyond size) = (%d, %v), want (0, io.EOF)", off, n, err)
		}
	}

	// An empty destination is a no-op even at EOF.
	if n, err = c.ReadAt(context.Background(), "file", size, 3, nil, src.fetch, 0); n != 0 || err != nil {
		t.Fatalf("empty read = (%d, %v), want (0, nil)", n, err)
	}
	if n, err = c.ReadAt(context.Background(), "file", size, size+5, nil, src.fetch, 0); n != 0 || err != nil {
		t.Fatalf("empty read at EOF = (%d, %v), want (0, nil)", n, err)
	}
	if src.callCount() != callsBefore {
		t.Fatal("empty/beyond-EOF reads triggered fetch calls")
	}

	// A zero-size file is immediately EOF and never fetched.
	emptySrc := newRCTestSource(nil)
	if n, err = c.ReadAt(context.Background(), "empty", 0, 0, tail, emptySrc.fetch, 0); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("zero-size read = (%d, %v), want (0, io.EOF)", n, err)
	}
	if emptySrc.callCount() != 0 {
		t.Fatalf("zero-size file triggered %d fetches", emptySrc.callCount())
	}
}

func TestRangeCacheNewValidationAndCloseCleanup(t *testing.T) {
	root := t.TempDir()
	bad := []struct {
		name    string
		dir     string
		block   int64
		maxSize int64
		maxAge  time.Duration
	}{
		{"empty dir", "", 16, 0, 0},
		{"zero block", root, 0, 0, 0},
		{"negative block", root, -16, 0, 0},
		{"block too large", root, rangeCacheMaxBlockSize + 1, 0, 0},
		{"negative max size", root, 16, -1, 0},
		{"negative max age", root, 16, 0, -time.Second},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newRangeCache(tc.dir, tc.block, tc.maxSize, tc.maxAge)
			if err == nil {
				_ = c.Close()
				t.Fatal("newRangeCache succeeded, want error")
			}
		})
	}

	// The maximum block size and a non-power-of-two block size are accepted.
	for _, block := range []int64{1, 3, 7, rangeCacheMaxBlockSize} {
		c, err := newRangeCache(t.TempDir(), block, 0, 0)
		if err != nil {
			t.Fatalf("newRangeCache(block=%d) failed: %v", block, err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("Close(block=%d): %v", block, err)
		}
	}

	// A missing nested root is created and the caller's root is kept after
	// Close, while the instance subdirectory is removed.
	nested := filepath.Join(t.TempDir(), "a", "b", "cache-root")
	c, err := newRangeCache(nested, 16, 0, 0)
	if err != nil {
		t.Fatalf("newRangeCache(nested): %v", err)
	}
	if fi, err := os.Stat(nested); err != nil || !fi.IsDir() {
		t.Fatalf("cache root was not created: %v", err)
	}
	sessionDir := c.dir
	if !strings.HasPrefix(sessionDir, nested+string(filepath.Separator)) || sessionDir == nested {
		t.Fatalf("session dir %q is not a child of root %q", sessionDir, nested)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(sessionDir); !os.IsNotExist(err) {
		t.Fatalf("session dir still exists after Close: %v", err)
	}
	if fi, err := os.Stat(nested); err != nil || !fi.IsDir() {
		t.Fatalf("caller root was removed by Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	c.Invalidate("anything") // no-op after Close, must not panic

	src := newRCTestSource(rcTestContent(16))
	dst := make([]byte, 4)
	n, err := c.ReadAt(context.Background(), "k", 16, 0, dst, src.fetch, 0)
	if n != 0 || !errors.Is(err, errRangeCacheClosed) {
		t.Fatalf("ReadAt after Close = (%d, %v), want (0, errRangeCacheClosed)", n, err)
	}
	if src.callCount() != 0 {
		t.Fatalf("ReadAt after Close performed %d fetches", src.callCount())
	}
}

func TestRangeCacheReadAtArgumentErrors(t *testing.T) {
	c, _ := newRCTestCache(t, 16, 0, 0)
	src := newRCTestSource(rcTestContent(16))
	dst := make([]byte, 4)

	if n, err := c.ReadAt(context.Background(), "k", 16, 0, dst, nil, 0); n != 0 || err == nil {
		t.Fatalf("nil fetch = (%d, %v), want (0, error)", n, err)
	}
	if n, err := c.ReadAt(context.Background(), "k", -1, 0, dst, src.fetch, 0); n != 0 || err == nil {
		t.Fatalf("negative size = (%d, %v), want (0, error)", n, err)
	}
	if n, err := c.ReadAt(context.Background(), "k", 16, -1, dst, src.fetch, 0); n != 0 || err == nil {
		t.Fatalf("negative offset = (%d, %v), want (0, error)", n, err)
	}
	if src.callCount() != 0 {
		t.Fatalf("argument errors triggered %d fetches", src.callCount())
	}

	// An already-canceled context returns promptly without fetching.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n, err := c.ReadAt(ctx, "k", 16, 0, dst, src.fetch, 0); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled ReadAt = (%d, %v), want (0, context.Canceled)", n, err)
	}
	if src.callCount() != 0 {
		t.Fatalf("pre-canceled read triggered %d fetches", src.callCount())
	}
}

// ---------------------------------------------------------------------------
// Fetch errors, short sources, corrupt cache files
// ---------------------------------------------------------------------------

func TestRangeCacheFetchErrorsRetryAndReaderClose(t *testing.T) {
	const block = int64(16)
	c, _ := newRCTestCache(t, block, 0, 0)
	content := rcTestContent(32)
	src := newRCTestSource(content)
	dst := make([]byte, block)

	// A fetch error is returned (wrapped, errors.Is still works), is not
	// cached, and a later call retries and succeeds.
	errBoom := errors.New("boom")
	calls := 0
	failing := func(ctx context.Context, off, length int64) (io.ReadCloser, error) {
		calls++
		return nil, errBoom
	}
	n, err := c.ReadAt(context.Background(), "k", 32, 0, dst, failing, 0)
	if n != 0 || !errors.Is(err, errBoom) {
		t.Fatalf("fetch error ReadAt = (%d, %v), want (0, errBoom)", n, err)
	}
	if calls != 1 || len(rcTestFilesFor(t, c.dir, "k")) != 0 {
		t.Fatalf("failed fetch must not be cached (calls=%d, files=%d)", calls, len(rcTestFilesFor(t, c.dir, "k")))
	}
	got := rcTestMustRead(t, c, "k", 32, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("retry after fetch error returned wrong bytes")
	}
	// Now cached: second read must be a hit.
	_ = rcTestMustRead(t, c, "k", 32, 0, int(block), src.fetch, 0)
	if src.callCount() != 1 {
		t.Fatalf("fetch calls after successful retry + hit = %d, want 1", src.callCount())
	}

	// fetch returning (nil, nil) is an error, not a panic.
	n, err = c.ReadAt(context.Background(), "nil-reader", 16, 0, dst, func(context.Context, int64, int64) (io.ReadCloser, error) {
		return nil, nil
	}, 0)
	if n != 0 || err == nil {
		t.Fatalf("nil reader = (%d, %v), want (0, error)", n, err)
	}

	// A short read from an on-disk block is not cached: it returns the bytes
	// actually delivered plus EOF and retries the fetch next time. The reader
	// is always closed.
	var shortClosed atomic.Int32
	shortFetch := func(context.Context, int64, int64) (io.ReadCloser, error) {
		return &rcTestTrackingReader{r: bytes.NewReader(content[:8]), closed: &shortClosed}, nil
	}
	n, err = c.ReadAt(context.Background(), "short", 16, 0, dst, shortFetch, 0)
	if n != 8 || !errors.Is(err, io.EOF) {
		t.Fatalf("short source = (%d, %v), want (8, io.EOF)", n, err)
	}
	if !bytes.Equal(dst[:n], content[:8]) {
		t.Fatal("short source returned wrong bytes")
	}
	if shortClosed.Load() != 1 {
		t.Fatalf("short source reader Close calls = %d, want 1", shortClosed.Load())
	}
	if len(rcTestFilesFor(t, c.dir, "short")) != 0 {
		t.Fatal("short block was cached")
	}
	if n, err = c.ReadAt(context.Background(), "short", 16, 0, dst, shortFetch, 0); n != 8 || !errors.Is(err, io.EOF) {
		t.Fatalf("short source retry = (%d, %v), want (8, io.EOF)", n, err)
	}
	if shortClosed.Load() != 2 {
		t.Fatalf("short source reader Close calls = %d, want 2", shortClosed.Load())
	}

	// An error after partial data returns the partial prefix with the wrapped
	// error, does not cache, and retries cleanly.
	errRead := errors.New("read failed")
	partial := &rcTestErrorReader{data: content[:5], err: errRead}
	partialFetch := func(context.Context, int64, int64) (io.ReadCloser, error) { return partial, nil }
	dst = make([]byte, block)
	n, err = c.ReadAt(context.Background(), "partial", 16, 0, dst, partialFetch, 0)
	if n != 5 || !errors.Is(err, errRead) {
		t.Fatalf("partial+error = (%d, %v), want (5, errRead)", n, err)
	}
	if !bytes.Equal(dst[:n], content[:5]) {
		t.Fatal("partial+error returned wrong prefix")
	}
	if partial.closed.Load() != 1 {
		t.Fatalf("partial reader Close calls = %d, want 1", partial.closed.Load())
	}
	if len(rcTestFilesFor(t, c.dir, "partial")) != 0 {
		t.Fatal("partial block was cached")
	}
	got = rcTestMustRead(t, c, "partial", 16, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("retry after partial error returned wrong bytes")
	}

	// A successful reader is closed after the requested block length is read,
	// even if it has extra bytes, and only the expected block is cached.
	var fullClosed atomic.Int32
	full := &rcTestTrackingReader{r: bytes.NewReader(append(append([]byte(nil), content[:block]...), 0xAA, 0xBB, 0xCC)), closed: &fullClosed}
	fullFetch := func(context.Context, int64, int64) (io.ReadCloser, error) { return full, nil }
	got = rcTestMustRead(t, c, "extra", 16, 0, int(block), fullFetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("reader with trailing bytes returned wrong block")
	}
	if fullClosed.Load() != 1 {
		t.Fatalf("successful reader Close calls = %d, want 1", fullClosed.Load())
	}
	files := rcTestFilesFor(t, c.dir, "extra")
	if len(files) != 1 {
		t.Fatalf("cached files after one block = %d, want 1", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(data, content[:block]) {
		t.Fatalf("cached block = %v (len %d), want %d bytes of source", err, len(data), block)
	}

	// If fetch returns both a reader and an error, the reader is closed.
	errWithReader := errors.New("fetch failed with reader")
	var ignoredClosed atomic.Int32
	ignored := &rcTestTrackingReader{r: bytes.NewReader(nil), closed: &ignoredClosed}
	n, err = c.ReadAt(context.Background(), "err-reader", 16, 0, dst, func(context.Context, int64, int64) (io.ReadCloser, error) {
		return ignored, errWithReader
	}, 0)
	if n != 0 || !errors.Is(err, errWithReader) {
		t.Fatalf("fetch error with reader = (%d, %v), want (0, errWithReader)", n, err)
	}
	if ignoredClosed.Load() != 1 {
		t.Fatalf("reader returned with error Close calls = %d, want 1", ignoredClosed.Load())
	}
}

func TestRangeCacheShortSourceNeverCachedAsZeros(t *testing.T) {
	const block = int64(16)
	c, _ := newRCTestCache(t, block, 0, 0)
	content := rcTestContent(64)
	truncated := content[:10] // declared size is 64, source only has 10 bytes
	src := newRCTestSource(truncated)

	dst := make([]byte, 64)
	n, err := c.ReadAt(context.Background(), "short-file", 64, 0, dst, src.fetch, 0)
	if n != 10 || !errors.Is(err, io.EOF) {
		t.Fatalf("truncated source = (%d, %v), want (10, io.EOF)", n, err)
	}
	if !bytes.Equal(dst[:n], content[:10]) {
		t.Fatal("truncated source returned wrong bytes")
	}
	if src.callCount() != 1 {
		t.Fatalf("truncated source fetch calls = %d, want 1", src.callCount())
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 0 {
		t.Fatalf("short block was cached as %d file(s)", len(files))
	}

	// Re-reading fetches again and still never returns zero padding.
	n, err = c.ReadAt(context.Background(), "short-file", 64, 0, dst, src.fetch, 0)
	if n != 10 || !errors.Is(err, io.EOF) {
		t.Fatalf("truncated source retry = (%d, %v), want (10, io.EOF)", n, err)
	}
	if src.callCount() != 2 {
		t.Fatalf("truncated source retry fetch calls = %d, want 2", src.callCount())
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 0 {
		t.Fatalf("short block was cached on retry as %d file(s)", len(files))
	}

	// A read lying wholly inside the delivered prefix succeeds (n == len),
	// but is still not cached: the next read goes to the source again.
	src2 := newRCTestSource(truncated)
	prefix := make([]byte, 4)
	n, err = c.ReadAt(context.Background(), "short-file", 64, 5, prefix, src2.fetch, 0)
	if n != 4 || err != nil {
		t.Fatalf("read inside truncated prefix = (%d, %v), want (4, nil)", n, err)
	}
	if !bytes.Equal(prefix, content[5:9]) {
		t.Fatal("read inside truncated prefix returned wrong bytes")
	}
	if src2.callCount() != 1 || len(rcTestBlockFiles(t, c.dir)) != 0 {
		t.Fatalf("truncated block must be fetched but not cached (calls=%d, files=%d)", src2.callCount(), len(rcTestBlockFiles(t, c.dir)))
	}
}

func TestRangeCacheCacheHitAndCorruptBlockRefetch(t *testing.T) {
	const block = int64(16)
	c, _ := newRCTestCache(t, block, 0, 0)
	content := rcTestContent(48)
	size := int64(len(content))
	src := newRCTestSource(content)

	got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("initial read returned wrong bytes")
	}
	if src.callCount() != 1 {
		t.Fatalf("initial fetch calls = %d, want 1", src.callCount())
	}
	// Cache hit: no new fetch.
	got = rcTestMustRead(t, c, "k", size, 3, 10, src.fetch, 0)
	if !bytes.Equal(got, content[3:13]) || src.callCount() != 1 {
		t.Fatalf("cache hit failed: calls=%d, bytes=%v", src.callCount(), got)
	}
	files := rcTestBlockFiles(t, c.dir)
	if len(files) != 1 {
		t.Fatalf("block files = %d, want 1", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(data, content[:block]) {
		t.Fatalf("cached block contents wrong: %v", err)
	}

	// Truncate and zero the cached file. Even a read that fits in the
	// remaining prefix must detect the size mismatch, drop the entry, refetch
	// the whole block, and return real source bytes (not the zeros).
	if err := os.WriteFile(files[0], make([]byte, 5), 0o600); err != nil {
		t.Fatalf("corrupt cached block: %v", err)
	}
	got = rcTestMustRead(t, c, "k", size, 0, 5, src.fetch, 0)
	if !bytes.Equal(got, content[:5]) {
		t.Fatalf("truncated cached block served zeros/wrong bytes: %v", got)
	}
	if src.callCount() != 2 {
		t.Fatalf("fetch calls after truncated cached block = %d, want 2", src.callCount())
	}
	files = rcTestBlockFiles(t, c.dir)
	if len(files) != 1 {
		t.Fatalf("block files after refetch = %d, want 1", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(data, content[:block]) {
		t.Fatalf("refetched cached block has wrong size/content (err=%v, len=%d)", err, len(data))
	}

	// A missing backing file is also treated as a miss. Keep the read inside
	// block 0 (off=1, n=15) so only that block is expected to be fetched.
	if err := os.Remove(files[0]); err != nil {
		t.Fatalf("remove cached block: %v", err)
	}
	got = rcTestMustRead(t, c, "k", size, 1, int(block)-1, src.fetch, 0)
	if !bytes.Equal(got, content[1:block]) {
		t.Fatal("missing cached block returned wrong bytes")
	}
	if src.callCount() != 3 {
		t.Fatalf("fetch calls after missing cached file = %d, want 3", src.callCount())
	}
}

// ---------------------------------------------------------------------------
// Singleflight and cancellation
// ---------------------------------------------------------------------------

func TestRangeCacheSingleflight(t *testing.T) {
	const block = int64(16)
	c, _ := newRCTestCache(t, block, 0, 0)
	content := rcTestContent(int(block))
	src := newRCTestSource(content)

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	var entered atomic.Int32
	src.setHook(func(ctx context.Context, off, length int64) error {
		entered.Add(1)
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	const workers = 8
	offsets := make([]int64, workers)
	results := make([][]byte, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		offsets[i] = int64(i % 4) // all readers hit block 0 at different offsets
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			dst := make([]byte, 8)
			_, errs[i] = c.ReadAt(context.Background(), "shared", block, offsets[i], dst, src.fetch, 0)
			results[i] = dst
		}(i)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("fetch did not start")
	}
	// Let the remaining readers join the in-flight fetch before it completes.
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("reader %d: %v", i, errs[i])
		}
		want := content[offsets[i] : offsets[i]+8]
		if !bytes.Equal(results[i], want) {
			t.Fatalf("reader %d got %v, want %v", i, results[i], want)
		}
	}
	if src.callCount() != 1 {
		t.Fatalf("concurrent readers triggered %d fetches, want 1: %s", src.callCount(), rcTestCallSummary(src.callsCopy()))
	}
	if entered.Load() != 1 {
		t.Fatalf("fetch hook entered %d times, want 1", entered.Load())
	}
	if got := src.maxConcurrent(); got != 1 {
		t.Fatalf("max concurrent fetches = %d, want 1", got)
	}
}

func TestRangeCacheCanceledWaiterDoesNotAbortSharedFetch(t *testing.T) {
	const block = int64(16)
	c, _ := newRCTestCache(t, block, 0, 0)
	content := rcTestContent(48)
	src := newRCTestSource(content)

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	src.setHook(func(ctx context.Context, off, length int64) error {
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		dst := make([]byte, block)
		_, err := c.ReadAt(ctx, "k", 48, 0, dst, src.fetch, 0)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("fetch did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled ReadAt error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadAt did not return promptly after context cancellation")
	}

	// The canceled waiter must not cancel the shared flight: once released,
	// the block is cached and the next read needs no fetch.
	close(release)
	rcTestWaitFor(t, 5*time.Second, "canceled waiter's fetch to be cached", func() bool {
		return rcTestEntry(c, "k", 0) != nil
	})
	got := rcTestMustRead(t, c, "k", 48, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("cached block after canceled waiter is wrong")
	}
	if src.callCount() != 1 {
		t.Fatalf("fetch calls = %d, want 1 (canceled waiter must not cause a refetch)", src.callCount())
	}

	// A second waiter canceled while the fetch is blocked returns
	// context.Canceled promptly, and the fetch still completes for a later
	// reader.
	fetch2Started := make(chan struct{})
	release2 := make(chan struct{})
	var startOnce2 sync.Once
	src.setHook(func(ctx context.Context, off, length int64) error {
		startOnce2.Do(func() { close(fetch2Started) })
		select {
		case <-release2:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	waiterCtx, waiterCancel := context.WithCancel(context.Background())
	defer waiterCancel()
	waiterDone := make(chan error, 1)
	go func() {
		dst := make([]byte, block)
		_, err := c.ReadAt(waiterCtx, "k", 48, block, dst, src.fetch, 0)
		waiterDone <- err
	}()
	select {
	case <-fetch2Started:
	case <-time.After(5 * time.Second):
		t.Fatal("second fetch did not start")
	}
	waiterCancel()
	select {
	case err := <-waiterDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled waiter error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadAt did not return promptly after waiter cancellation")
	}
	close(release2)
	rcTestWaitFor(t, 5*time.Second, "second block cached", func() bool { return rcTestEntry(c, "k", 1) != nil })
	got = rcTestMustRead(t, c, "k", 48, block, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[block:2*block]) {
		t.Fatal("cached block after canceled second waiter is wrong")
	}
	if src.callCount() != 2 {
		t.Fatalf("fetch calls after canceled second waiter = %d, want 2", src.callCount())
	}
}

func TestRangeCacheSlowFetchDoesNotBlockOtherReads(t *testing.T) {
	const block = int64(16)
	c, _ := newRCTestCache(t, block, 0, 0)
	content := rcTestContent(32)
	slowSrc := newRCTestSource(content)
	fastContent := rcTestContent(int(block))
	for i := range fastContent {
		fastContent[i] ^= 0x5A
	}
	fastSrc := newRCTestSource(fastContent)

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	slowSrc.setHook(func(ctx context.Context, off, length int64) error {
		if off != 0 {
			return nil
		}
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	slowDone := make(chan error, 1)
	go func() {
		dst := make([]byte, block)
		_, err := c.ReadAt(context.Background(), "slow", 2*block, 0, dst, slowSrc.fetch, 0)
		slowDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("slow fetch did not start")
	}

	// Another key and another block of the same key must complete while the
	// slow fetch is blocked, proving no global lock is held across fetch.
	checkDuringSlow := func(name string, key string, size, off int64, src *rcTestSource, want []byte) {
		t.Helper()
		res := make(chan error, 1)
		dst := make([]byte, len(want))
		go func() {
			_, err := c.ReadAt(context.Background(), key, size, off, dst, src.fetch, 0)
			res <- err
		}()
		select {
		case err := <-res:
			if err != nil {
				t.Fatalf("read of %s failed during slow fetch: %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("read of %s blocked while another fetch was blocked", name)
		}
		if !bytes.Equal(dst, want) {
			t.Fatalf("read of %s during slow fetch returned wrong bytes", name)
		}
	}
	checkDuringSlow("another key", "fast", block, 0, fastSrc, fastContent)
	checkDuringSlow("another block of the same key", "slow", 2*block, block, slowSrc, content[block:])

	close(release)
	select {
	case err := <-slowDone:
		if err != nil {
			t.Fatalf("slow read: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("slow read did not finish after release")
	}
}

// ---------------------------------------------------------------------------
// Readahead / bounded prefetch
// ---------------------------------------------------------------------------

func TestRangeCacheReadaheadCorrectness(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(8 * int(block))
	size := int64(len(content))

	t.Run("readahead fetches following blocks only", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 0, 0)
		got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 3*block)
		if !bytes.Equal(got, content[:block]) {
			t.Fatal("initial read wrong")
		}
		rcTestWaitFor(t, 5*time.Second, "blocks 1..3 to be prefetched", func() bool {
			return src.callCount() == 4
		})
		time.Sleep(30 * time.Millisecond)
		calls := src.callsCopy()
		if len(calls) != 4 {
			t.Fatalf("fetch calls = %d, want 4 (block 0 + 3 ahead): %s", len(calls), rcTestCallSummary(calls))
		}
		if calls[0].off != 0 || calls[0].length != block {
			t.Fatalf("first fetch = %+v, want block 0", calls[0])
		}
		seen := map[int64]bool{}
		for _, call := range calls[1:] {
			if call.length != block {
				t.Fatalf("prefetch call length = %d, want %d", call.length, block)
			}
			if call.off != block && call.off != 2*block && call.off != 3*block {
				t.Fatalf("unexpected prefetch offset %d", call.off)
			}
			if seen[call.off] {
				t.Fatalf("duplicate prefetch offset %d", call.off)
			}
			seen[call.off] = true
		}
		// Prefetched blocks are cache hits.
		got = rcTestMustRead(t, c, "k", size, block, int(block), src.fetch, 0)
		if !bytes.Equal(got, content[block:2*block]) || src.callCount() != 4 {
			t.Fatalf("prefetched block 1 not served from cache (calls=%d)", src.callCount())
		}
		got = rcTestMustRead(t, c, "k", size, 3*block, int(block), src.fetch, 0)
		if !bytes.Equal(got, content[3*block:4*block]) || src.callCount() != 4 {
			t.Fatalf("prefetched block 3 not served from cache (calls=%d)", src.callCount())
		}
	})

	t.Run("readAhead zero disables prefetch", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 0, 0)
		rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
		time.Sleep(50 * time.Millisecond)
		if src.callCount() != 1 {
			t.Fatalf("readAhead=0 fetched %d blocks, want 1", src.callCount())
		}
	})

	t.Run("readahead clamped to file size", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 0, 0)
		rcTestMustRead(t, c, "k", size, size-block, int(block), src.fetch, 100*block)
		time.Sleep(30 * time.Millisecond)
		if src.callCount() != 1 {
			t.Fatalf("last-block read fetched %d blocks, want 1: %s", src.callCount(), rcTestCallSummary(src.callsCopy()))
		}

		src = newRCTestSource(content)
		c, _ = newRCTestCache(t, block, 0, 0)
		rcTestMustRead(t, c, "k", size, 6*block, int(block), src.fetch, 100*block)
		rcTestWaitFor(t, 5*time.Second, "only tail block prefetched", func() bool { return src.callCount() == 2 })
		time.Sleep(30 * time.Millisecond)
		if src.callCount() != 2 {
			t.Fatalf("read at block 6 fetched %d blocks, want 2: %s", src.callCount(), rcTestCallSummary(src.callsCopy()))
		}
		seen := map[int64]bool{}
		for _, call := range src.callsCopy() {
			seen[call.off] = true
			if call.length != block {
				t.Fatalf("tail fetch length = %d, want %d", call.length, block)
			}
		}
		if !seen[6*block] || !seen[7*block] || len(seen) != 2 {
			t.Fatalf("unexpected tail fetch offsets: %s", rcTestCallSummary(src.callsCopy()))
		}
	})

	t.Run("read spanning blocks starts prefetch after the last requested block", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 0, 0)
		rcTestMustRead(t, c, "k", size, 0, int(2*block), src.fetch, 2*block)
		rcTestWaitFor(t, 5*time.Second, "blocks 2 and 3 prefetched", func() bool { return src.callCount() == 4 })
		time.Sleep(30 * time.Millisecond)
		calls := src.callsCopy()
		if len(calls) != 4 {
			t.Fatalf("fetch calls = %d, want 4: %s", len(calls), rcTestCallSummary(calls))
		}
		seen := map[int64]bool{}
		for _, call := range calls {
			seen[call.off] = true
		}
		for _, off := range []int64{0, block, 2 * block, 3 * block} {
			if !seen[off] {
				t.Fatalf("missing fetch at offset %d: %s", off, rcTestCallSummary(calls))
			}
		}
		if len(seen) != 4 {
			t.Fatalf("unexpected fetch offsets: %s", rcTestCallSummary(calls))
		}
	})

	t.Run("read ending mid-block prefetches the next full block", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 0, 0)
		// off=5, n=20 -> reads blocks 0 and 1, ends at 25; next block is 2.
		rcTestMustRead(t, c, "k", size, 5, 20, src.fetch, block)
		rcTestWaitFor(t, 5*time.Second, "block 2 prefetched", func() bool { return src.callCount() == 3 })
		time.Sleep(30 * time.Millisecond)
		calls := src.callsCopy()
		if len(calls) != 3 {
			t.Fatalf("fetch calls = %d, want 3: %s", len(calls), rcTestCallSummary(calls))
		}
		seen := map[int64]bool{}
		for _, call := range calls {
			seen[call.off] = true
		}
		for _, off := range []int64{0, block, 2 * block} {
			if !seen[off] {
				t.Fatalf("missing fetch at offset %d: %s", off, rcTestCallSummary(calls))
			}
		}
	})

	t.Run("prefetch is capped per read", func(t *testing.T) {
		bigContent := rcTestContent(100 * int(block))
		bigSize := int64(len(bigContent))
		src := newRCTestSource(bigContent)
		c, _ := newRCTestCache(t, block, 0, 0)
		rcTestMustRead(t, c, "k", bigSize, 0, int(block), src.fetch, 100*block)
		wantCalls := 1 + rangeCacheMaxPrefetchBlocks
		rcTestWaitFor(t, 5*time.Second, "capped prefetch", func() bool { return src.callCount() == wantCalls })
		time.Sleep(50 * time.Millisecond)
		if got := src.callCount(); got != wantCalls {
			t.Fatalf("readAhead beyond cap fetched %d blocks, want %d", got, wantCalls)
		}
		seen := map[int64]bool{}
		for _, call := range src.callsCopy() {
			if seen[call.off] {
				t.Fatalf("duplicate fetch at offset %d", call.off)
			}
			seen[call.off] = true
			if call.off > int64(rangeCacheMaxPrefetchBlocks)*block {
				t.Fatalf("prefetch offset %d beyond cap", call.off)
			}
			if call.length != block {
				t.Fatalf("capped prefetch length = %d, want %d", call.length, block)
			}
		}
		if !seen[0] {
			t.Fatal("first block was not fetched")
		}
	})
}

func TestRangeCacheReadaheadBoundedWorkersAndCloseCancellation(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(8 * int(block))
	size := int64(len(content))
	c, root := newRCTestCache(t, block, 0, 0)
	src := newRCTestSource(content)

	aheadStarted := make(chan struct{}, 16)
	release := make(chan struct{})
	var activeAhead atomic.Int32
	src.setHook(func(ctx context.Context, off, length int64) error {
		if off == 0 {
			return nil
		}
		activeAhead.Add(1)
		defer activeAhead.Add(-1)
		aheadStarted <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	// ReadAt must return while the prefetched blocks' fetches are still blocked.
	start := time.Now()
	got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 4*block)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ReadAt waited %s for read-ahead fetches", elapsed)
	}
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("initial read returned wrong bytes")
	}
	for i := 0; i < rangeCachePrefetchWorkers; i++ {
		select {
		case <-aheadStarted:
		case <-time.After(5 * time.Second):
			t.Fatalf("prefetch worker %d did not start a fetch", i)
		}
	}
	time.Sleep(60 * time.Millisecond)
	if got := activeAhead.Load(); got != int32(rangeCachePrefetchWorkers) {
		t.Fatalf("active prefetches = %d, want bounded at %d", got, rangeCachePrefetchWorkers)
	}
	if got := src.maxConcurrent(); got > rangeCachePrefetchWorkers {
		t.Fatalf("max concurrent fetches = %d, want <= %d", got, rangeCachePrefetchWorkers)
	}

	// Close must cancel the blocked prefetch fetches and return promptly.
	closeDone := make(chan error, 1)
	go func() { closeDone <- c.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return promptly; blocked prefetch was not canceled")
	}
	if active := activeAhead.Load(); active != 0 {
		t.Fatalf("prefetch fetches still active after Close: %d", active)
	}
	callsAfterClose := src.callCount()
	time.Sleep(60 * time.Millisecond)
	if got := src.callCount(); got != callsAfterClose {
		t.Fatalf("background fetch started after Close: calls %d -> %d", callsAfterClose, got)
	}
	if _, err := os.Stat(c.dir); !os.IsNotExist(err) {
		t.Fatalf("session dir still exists after Close: %v", err)
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		t.Fatalf("cache root missing after Close: %v", err)
	}

	// No fetch is started by a ReadAt after Close.
	dst := make([]byte, block)
	if n, err := c.ReadAt(context.Background(), "k", size, 0, dst, src.fetch, block); n != 0 || !errors.Is(err, errRangeCacheClosed) {
		t.Fatalf("ReadAt after Close = (%d, %v), want (0, errRangeCacheClosed)", n, err)
	}
	if got := src.callCount(); got != callsAfterClose {
		t.Fatalf("ReadAt after Close triggered fetch: calls %d -> %d", callsAfterClose, got)
	}
}

func TestRangeCachePrefetchJoinsForegroundFlight(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(4 * int(block))
	size := int64(len(content))
	c, _ := newRCTestCache(t, block, 0, 0)
	src := newRCTestSource(content)

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	src.setHook(func(ctx context.Context, off, length int64) error {
		if off == 0 {
			return nil
		}
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	// Read block 0 with read-ahead one block: block 1 starts prefetching and
	// blocks in the hook.
	got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, block)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("block 0 read wrong")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch of block 1 did not start")
	}
	// A foreground read of block 1 must join the in-flight prefetch, not
	// start a second fetch.
	result := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		dst := make([]byte, block)
		_, err := c.ReadAt(context.Background(), "k", size, block, dst, src.fetch, 0)
		errCh <- err
		result <- dst
	}()
	time.Sleep(40 * time.Millisecond)
	if got := src.callCount(); got != 2 {
		t.Fatalf("fetch calls while block 1 prefetch in flight = %d, want 2: %s", got, rcTestCallSummary(src.callsCopy()))
	}
	close(release)
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("foreground join failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("foreground read joining prefetch did not finish")
	}
	if got := <-result; !bytes.Equal(got, content[block:2*block]) {
		t.Fatal("foreground read joining prefetch returned wrong bytes")
	}
	if got := src.callCount(); got != 2 {
		t.Fatalf("fetch calls after join = %d, want 2: %s", got, rcTestCallSummary(src.callsCopy()))
	}
}

func TestRangeCacheInvalidateSkipsQueuedPrefetch(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(8 * int(block))
	size := int64(len(content))
	c, _ := newRCTestCache(t, block, 0, 0)
	src := newRCTestSource(content)

	aheadStarted := make(chan struct{}, 16)
	release := make(chan struct{})
	var activeAhead atomic.Int32
	src.setHook(func(ctx context.Context, off, length int64) error {
		if off == 0 {
			return nil
		}
		activeAhead.Add(1)
		defer activeAhead.Add(-1)
		aheadStarted <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	// Three blocks ahead: two workers start, the third stays queued.
	rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 3*block)
	for i := 0; i < rangeCachePrefetchWorkers; i++ {
		select {
		case <-aheadStarted:
		case <-time.After(5 * time.Second):
			t.Fatalf("prefetch worker %d did not start", i)
		}
	}
	if got := src.callCount(); got != 3 { // block 0 + two in-flight prefetches
		t.Fatalf("fetch calls before Invalidate = %d, want 3: %s", got, rcTestCallSummary(src.callsCopy()))
	}
	c.Invalidate("k")
	close(release)
	rcTestWaitFor(t, 5*time.Second, "in-flight prefetch to finish", func() bool { return activeAhead.Load() == 0 })
	rcTestWaitStable(t, 5*time.Second, 80*time.Millisecond, "prefetch workers idle after Invalidate", func() bool {
		_, _, inflight := rcTestCacheState(c)
		return inflight == 0 && len(c.prefetchCh) == 0 && src.activeCount() == 0
	})
	if got := src.callCount(); got != 3 {
		t.Fatalf("stale prefetches kept fetching after Invalidate: calls = %d, want 3: %s", got, rcTestCallSummary(src.callsCopy()))
	}
	if _, entries, _ := rcTestCacheState(c); entries != 0 {
		t.Fatalf("stale prefetch entries survived Invalidate: %d", entries)
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 0 {
		t.Fatalf("stale prefetch files survived Invalidate: %d", len(files))
	}
	// A fresh read after Invalidate fetches block 0 again and caches it.
	got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("read after Invalidate returned wrong bytes")
	}
	if got := src.callCount(); got != 4 {
		t.Fatalf("fetch calls after fresh read = %d, want 4", got)
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 1 {
		t.Fatalf("block files after fresh read = %d, want 1", len(files))
	}
}

// ---------------------------------------------------------------------------
// LRU eviction, unlimited budget, pinned blocks, maxAge
// ---------------------------------------------------------------------------

func TestRangeCacheLRUEviction(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(4 * int(block))
	size := int64(len(content))
	src := newRCTestSource(content)
	c, _ := newRCTestCache(t, block, 2*block, 0)

	readBlock := func(i int64) []byte {
		return rcTestMustRead(t, c, "k", size, i*block, int(block), src.fetch, 0)
	}
	readBlock(0) // cache [0]
	readBlock(1) // cache [0,1], 0 is LRU
	if got := src.callCount(); got != 2 {
		t.Fatalf("fetch calls after blocks 0,1 = %d, want 2", got)
	}
	readBlock(0) // hit; LRU order becomes [1,0]
	if got := src.callCount(); got != 2 {
		t.Fatalf("hit on block 0 refetched: calls = %d", got)
	}
	readBlock(2) // evicts block 1, cache [0,2]
	if got := src.callCount(); got != 3 {
		t.Fatalf("fetch calls after block 2 = %d, want 3", got)
	}
	total, entries, _ := rcTestCacheState(c)
	if total != 2*block || entries != 2 {
		t.Fatalf("cache state after eviction: total=%d entries=%d, want %d/2", total, entries, 2*block)
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 2 {
		t.Fatalf("block files after eviction = %d, want 2", len(files))
	}
	// Block 0 is still cached; block 1 was evicted and must refetch.
	readBlock(0)
	if got := src.callCount(); got != 3 {
		t.Fatalf("block 0 should still be cached: calls = %d", got)
	}
	readBlock(1) // LRU order [2,0] -> evicts 2; cache [0,1]
	if got := src.callCount(); got != 4 {
		t.Fatalf("evicted block 1 should refetch: calls = %d", got)
	}
	readBlock(2) // evicts 0; cache [1,2]
	if got := src.callCount(); got != 5 {
		t.Fatalf("evicted block 2 should refetch: calls = %d", got)
	}
	total, entries, _ = rcTestCacheState(c)
	if total > 2*block || entries > 2 {
		t.Fatalf("budget exceeded: total=%d entries=%d", total, entries)
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 2 {
		t.Fatalf("block files at end = %d, want 2", len(files))
	}
	// Nothing was prefetched in the background (readAhead == 0).
	time.Sleep(40 * time.Millisecond)
	if got := src.callCount(); got != 5 {
		t.Fatalf("unexpected background fetch: calls = %d, want 5", got)
	}
}

func TestRangeCacheBudgetUnlimitedAndTooSmall(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(4 * int(block))
	size := int64(len(content))

	t.Run("maxSize zero is unlimited", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 0, 0)
		for i := int64(0); i < 4; i++ {
			got := rcTestMustRead(t, c, "k", size, i*block, int(block), src.fetch, 0)
			if !bytes.Equal(got, content[i*block:(i+1)*block]) {
				t.Fatalf("block %d wrong", i)
			}
		}
		total, entries, _ := rcTestCacheState(c)
		if total != size || entries != 4 {
			t.Fatalf("unlimited cache state: total=%d entries=%d, want %d/4", total, entries, size)
		}
		if files := rcTestBlockFiles(t, c.dir); len(files) != 4 {
			t.Fatalf("unlimited cache files = %d, want 4", len(files))
		}
		for i := int64(0); i < 4; i++ {
			rcTestMustRead(t, c, "k", size, i*block, int(block), src.fetch, 0)
		}
		if got := src.callCount(); got != 4 {
			t.Fatalf("unlimited cache refetched on hits: calls = %d, want 4", got)
		}
	})

	t.Run("block larger than budget is passed through but not cached", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 8, 0) // budget smaller than one 16-byte block
		got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
		if !bytes.Equal(got, content[:block]) {
			t.Fatal("pass-through block returned wrong bytes")
		}
		total, entries, _ := rcTestCacheState(c)
		if total != 0 || entries != 0 || len(rcTestBlockFiles(t, c.dir)) != 0 {
			t.Fatalf("oversized block was cached: total=%d entries=%d files=%d", total, entries, len(rcTestBlockFiles(t, c.dir)))
		}
		// Not cached, so the next read fetches again.
		_ = rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
		if got := src.callCount(); got != 2 {
			t.Fatalf("uncacheable block was not refetched: calls = %d", got)
		}
	})

	t.Run("last partial block can be cached when budget fits", func(t *testing.T) {
		tailContent := rcTestContent(3*int(block) + 7) // 55 bytes: 3 full blocks + 7-byte tail
		tailSize := int64(len(tailContent))
		src := newRCTestSource(tailContent)
		c, _ := newRCTestCache(t, block, 7, 0) // exactly the tail block length
		dst := make([]byte, block)
		n, err := c.ReadAt(context.Background(), "k", tailSize, 3*block, dst, src.fetch, 0)
		if n != 7 || !errors.Is(err, io.EOF) {
			t.Fatalf("tail read = (%d, %v), want (7, io.EOF)", n, err)
		}
		if !bytes.Equal(dst[:n], tailContent[3*block:]) {
			t.Fatal("tail read returned wrong bytes")
		}
		total, entries, _ := rcTestCacheState(c)
		if total != 7 || entries != 1 || len(rcTestBlockFiles(t, c.dir)) != 1 {
			t.Fatalf("tail block cache state: total=%d entries=%d files=%d, want 7/1/1", total, entries, len(rcTestBlockFiles(t, c.dir)))
		}
	})
}

func TestRangeCachePinnedBlocksSurviveEviction(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(4 * int(block))
	size := int64(len(content))

	t.Run("pinned LRU block is skipped for eviction", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, 2*block, 0)
		rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
		rcTestMustRead(t, c, "k", size, block, int(block), src.fetch, 0)

		// Simulate a reader that has pinned block 0 by reading it from disk.
		e0 := rcTestEntry(c, "k", 0)
		if e0 == nil {
			t.Fatal("block 0 not cached")
		}
		c.mu.Lock()
		e0.pins++
		c.mu.Unlock()

		// Adding block 2 must evict LRU block 1, not the pinned block 0.
		rcTestMustRead(t, c, "k", size, 2*block, int(block), src.fetch, 0)
		if got := src.callCount(); got != 3 {
			t.Fatalf("fetch calls = %d, want 3", got)
		}
		if rcTestEntry(c, "k", 0) != e0 {
			t.Fatal("pinned block 0 was evicted")
		}
		if rcTestEntry(c, "k", 1) != nil {
			t.Fatal("LRU unpinned block 1 should have been evicted")
		}
		total, entries, _ := rcTestCacheState(c)
		if total != 2*block || entries != 2 {
			t.Fatalf("cache over budget with pinned block: total=%d entries=%d", total, entries)
		}

		c.mu.Lock()
		e0.pins--
		c.mu.Unlock()
		// Block 0 is still a hit.
		rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
		if got := src.callCount(); got != 3 {
			t.Fatalf("pinned block 0 was not usable after unpin: calls = %d", got)
		}
	})

	t.Run("pinned blocks prevent caching rather than exceeding budget", func(t *testing.T) {
		src := newRCTestSource(content)
		c, _ := newRCTestCache(t, block, block, 0) // budget = one block
		rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
		e0 := rcTestEntry(c, "k", 0)
		if e0 == nil {
			t.Fatal("block 0 not cached")
		}
		c.mu.Lock()
		e0.pins++
		c.mu.Unlock()

		// Block 1 cannot evict pinned block 0, so its fetch is passed through
		// and not cached; budget stays hard.
		got := rcTestMustRead(t, c, "k", size, block, int(block), src.fetch, 0)
		if !bytes.Equal(got, content[block:2*block]) {
			t.Fatal("uncached block 1 returned wrong bytes")
		}
		total, entries, _ := rcTestCacheState(c)
		if total != block || entries != 1 || rcTestEntry(c, "k", 0) != e0 {
			t.Fatalf("cache state while block 0 pinned: total=%d entries=%d, want %d/1", total, entries, block)
		}
		if files := rcTestBlockFiles(t, c.dir); len(files) != 1 {
			t.Fatalf("block files while block 0 pinned = %d, want 1", len(files))
		}

		c.mu.Lock()
		e0.pins--
		c.mu.Unlock()
		// With block 0 unpinned, block 1 now evicts it and is cached.
		_ = rcTestMustRead(t, c, "k", size, block, int(block), src.fetch, 0)
		if got := src.callCount(); got != 3 {
			t.Fatalf("fetch calls = %d, want 3", got)
		}
		total, entries, _ = rcTestCacheState(c)
		if total != block || entries != 1 || rcTestEntry(c, "k", 1) == nil || rcTestEntry(c, "k", 0) != nil {
			t.Fatalf("unexpected cache state after unpin: total=%d entries=%d block1=%v block0=%v", total, entries, rcTestEntry(c, "k", 1) != nil, rcTestEntry(c, "k", 0) != nil)
		}
		if files := rcTestBlockFiles(t, c.dir); len(files) != 1 {
			t.Fatalf("block files after unpin = %d, want 1", len(files))
		}
	})
}

func TestRangeCacheEvictionWhileFlightInProgress(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(3 * int(block))
	size := int64(len(content))

	for _, maxSize := range []int64{block, 8} {
		name := fmt.Sprintf("maxSize=%d", maxSize)
		t.Run(name, func(t *testing.T) {
			c, _ := newRCTestCache(t, block, maxSize, 0)
			src := newRCTestSource(content)
			started := make(chan struct{})
			release := make(chan struct{})
			var startOnce sync.Once
			src.setHook(func(ctx context.Context, off, length int64) error {
				if off != block {
					return nil
				}
				startOnce.Do(func() { close(started) })
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})

			// Start a slow read of block 1; its flight stays in progress while
			// block 0 is fetched and cached.
			slowDst := make([]byte, block)
			slowErr := make(chan error, 1)
			go func() {
				_, err := c.ReadAt(context.Background(), "k", size, block, slowDst, src.fetch, 0)
				slowErr <- err
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("slow block 1 fetch did not start")
			}
			got0 := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
			if !bytes.Equal(got0, content[:block]) {
				t.Fatal("block 0 wrong")
			}
			// While block 1 is still in flight, block 0 is cached (if budget
			// allows); finishing block 1 may evict it.
			close(release)
			select {
			case err := <-slowErr:
				if err != nil {
					t.Fatalf("slow block 1 read: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("slow block 1 read did not finish")
			}
			if !bytes.Equal(slowDst, content[block:2*block]) {
				t.Fatal("slow block 1 returned wrong bytes after concurrent eviction")
			}
			total, entries, _ := rcTestCacheState(c)
			if maxSize > 0 && total > maxSize {
				t.Fatalf("cache total %d exceeds maxSize %d", total, maxSize)
			}
			if maxSize >= block {
				if total != block || entries != 1 {
					t.Fatalf("after eviction: total=%d entries=%d, want %d/1", total, entries, block)
				}
				if rcTestEntry(c, "k", 1) == nil {
					t.Fatal("newly fetched block 1 should be cached (evicting block 0)")
				}
				if files := rcTestBlockFiles(t, c.dir); len(files) != 1 {
					t.Fatalf("block files = %d, want 1", len(files))
				}
			} else {
				if total != 0 || entries != 0 || len(rcTestBlockFiles(t, c.dir)) != 0 {
					t.Fatalf("block larger than budget was cached: total=%d entries=%d files=%d", total, entries, len(rcTestBlockFiles(t, c.dir)))
				}
			}
			if got := src.callCount(); got != 2 {
				t.Fatalf("fetch calls = %d, want 2: %s", got, rcTestCallSummary(src.callsCopy()))
			}
		})
	}
}

func TestRangeCacheMaxAgeExpiry(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(3 * int(block))
	size := int64(len(content))
	src := newRCTestSource(content)
	c, _ := newRCTestCache(t, block, 0, time.Minute)
	clock := newRCTestClock()
	c.now = clock.Now

	rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if got := src.callCount(); got != 1 {
		t.Fatalf("initial fetch calls = %d, want 1", got)
	}
	// Age is measured from admission and is not extended by hits.
	clock.Advance(30 * time.Second)
	_ = rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if got := src.callCount(); got != 1 {
		t.Fatalf("hit before expiry refetched: calls = %d", got)
	}
	clock.Advance(29 * time.Second) // age 59s < 60s
	_ = rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if got := src.callCount(); got != 1 {
		t.Fatalf("hit at 59s refetched: calls = %d", got)
	}
	clock.Advance(time.Second) // age exactly maxAge -> expired
	got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("refetched block after expiry wrong")
	}
	if got := src.callCount(); got != 2 {
		t.Fatalf("expired block was not refetched: calls = %d", got)
	}
	files := rcTestBlockFiles(t, c.dir)
	if len(files) != 1 {
		t.Fatalf("block files after expiry refetch = %d, want 1", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(data, content[:block]) {
		t.Fatal("replacement file after expiry has wrong content")
	}

	// Admit block 1 at t=60s, then advance well past both blocks' ages.
	// Refetching block 0 at t=121s must sweep expired block 1 as well.
	_ = rcTestMustRead(t, c, "k", size, block, int(block), src.fetch, 0)
	if files := rcTestBlockFiles(t, c.dir); len(files) != 2 {
		t.Fatalf("block files with two cached blocks = %d, want 2", len(files))
	}
	clock.Advance(61 * time.Second)
	got = rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) {
		t.Fatal("read after second expiry wrong")
	}
	if got := src.callCount(); got != 4 {
		t.Fatalf("fetch calls after second expiry = %d, want 4", got)
	}
	files = rcTestBlockFiles(t, c.dir)
	if len(files) != 1 {
		t.Fatalf("expired block 1 was not swept on admission: files = %d, want 1", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(data, content[:block]) {
		t.Fatal("file after sweep is not the fresh block 0")
	}
}

func TestRangeCacheMaxAgeZeroNeverExpires(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(2 * int(block))
	size := int64(len(content))
	src := newRCTestSource(content)
	c, _ := newRCTestCache(t, block, 0, 0)
	clock := newRCTestClock()
	c.now = clock.Now

	rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	clock.Advance(365 * 24 * time.Hour)
	got := rcTestMustRead(t, c, "k", size, 0, int(block), src.fetch, 0)
	if !bytes.Equal(got, content[:block]) || src.callCount() != 1 {
		t.Fatalf("maxAge=0 block expired: calls = %d", src.callCount())
	}
}

// ---------------------------------------------------------------------------
// Invalidate and size changes
// ---------------------------------------------------------------------------

func TestRangeCacheInvalidate(t *testing.T) {
	const block = int64(16)
	contentA := rcTestContent(4 * int(block))
	contentB := rcTestContent(4 * int(block))
	for i := range contentB {
		contentB[i] ^= 0x5A
	}
	size := int64(len(contentA))
	srcA := newRCTestSource(contentA)
	srcB := newRCTestSource(contentB)
	c, _ := newRCTestCache(t, block, 0, 0)

	rcTestMustRead(t, c, "a", size, 0, len(contentA), srcA.fetch, 0)
	rcTestMustRead(t, c, "b", size, 0, len(contentB), srcB.fetch, 0)
	if srcA.callCount() != 4 || srcB.callCount() != 4 {
		t.Fatalf("initial fetch calls A=%d B=%d, want 4/4", srcA.callCount(), srcB.callCount())
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 8 {
		t.Fatalf("block files before Invalidate = %d, want 8", len(files))
	}

	c.Invalidate("a")
	if files := rcTestBlockFiles(t, c.dir); len(files) != 4 {
		t.Fatalf("block files after invalidating a = %d, want 4 (b untouched)", len(files))
	}
	// Key b is unaffected and still a cache hit.
	got := rcTestMustRead(t, c, "b", size, 0, len(contentB), srcB.fetch, 0)
	if !bytes.Equal(got, contentB) || srcB.callCount() != 4 {
		t.Fatalf("key b was affected by invalidating a: calls=%d", srcB.callCount())
	}
	// Key a refetches, picking up new contents for the same size (which is
	// why callers must Invalidate when contents change without a size change).
	newA := rcTestContent(4 * int(block))
	for i := range newA {
		newA[i] = newA[i] + byte(i%7) + 1
	}
	srcA.setData(newA)
	got = rcTestMustRead(t, c, "a", size, 0, len(newA), srcA.fetch, 0)
	if !bytes.Equal(got, newA) {
		t.Fatal("invalidated key a did not fetch new contents")
	}
	if srcA.callCount() != 8 {
		t.Fatalf("fetch calls for a after Invalidate = %d, want 8", srcA.callCount())
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 8 {
		t.Fatalf("block files after refetching a = %d, want 8", len(files))
	}

	// Repeated and unknown-key invalidations are harmless.
	c.Invalidate("does-not-exist")
	c.Invalidate("a")
	c.Invalidate("a")
	// A cached read after a second invalidation fetches again.
	_ = rcTestMustRead(t, c, "b", size, 0, int(block), srcB.fetch, 0)
	if srcB.callCount() != 4 {
		t.Fatalf("unrelated key b refetched after repeated invalidations: calls=%d", srcB.callCount())
	}
	_ = rcTestMustRead(t, c, "a", size, 0, int(block), srcA.fetch, 0)
	if srcA.callCount() != 9 {
		t.Fatalf("fetch calls for a after second Invalidate = %d, want 9", srcA.callCount())
	}
}

func TestRangeCacheInvalidateDuringFlight(t *testing.T) {
	const block = int64(16)
	oldData := rcTestContent(int(block))
	newData := rcTestContent(int(block))
	for i := range newData {
		newData[i] ^= 0xFF
	}

	c, _ := newRCTestCache(t, block, 0, 0)
	var mu sync.Mutex
	current := append([]byte(nil), oldData...)
	fetches := 0
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	fetch := func(ctx context.Context, off, length int64) (io.ReadCloser, error) {
		mu.Lock()
		data := append([]byte(nil), current...)
		fetches++
		mu.Unlock()
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
			return io.NopCloser(bytes.NewReader(data[off : off+length])), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	getFetches := func() int { mu.Lock(); defer mu.Unlock(); return fetches }

	firstDone := make(chan error, 1)
	firstDst := make([]byte, block)
	go func() {
		_, err := c.ReadAt(context.Background(), "k", int64(block), 0, firstDst, fetch, 0)
		firstDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first fetch did not start")
	}
	c.Invalidate("k")
	mu.Lock()
	current = append([]byte(nil), newData...)
	mu.Unlock()
	close(release)
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first read: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first read did not finish")
	}
	// The old reader got the data it started fetching, but that flight was
	// invalidated and must not have been admitted.
	if !bytes.Equal(firstDst, oldData) {
		t.Fatal("in-flight reader got wrong bytes")
	}
	if _, entries, _ := rcTestCacheState(c); entries != 0 {
		t.Fatalf("invalidated flight was admitted: entries = %d", entries)
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 0 {
		t.Fatalf("invalidated flight left %d block file(s)", len(files))
	}

	// New read fetches fresh contents and caches them.
	got := rcTestMustRead(t, c, "k", int64(block), 0, int(block), fetch, 0)
	if !bytes.Equal(got, newData) {
		t.Fatal("read after in-flight invalidation returned stale bytes")
	}
	if got := getFetches(); got != 2 {
		t.Fatalf("fetch calls after invalidated flight = %d, want 2", got)
	}
	got = rcTestMustRead(t, c, "k", int64(block), 0, int(block), fetch, 0)
	if !bytes.Equal(got, newData) || getFetches() != 2 {
		t.Fatalf("fresh block was not cached (calls=%d)", getFetches())
	}
	files := rcTestBlockFiles(t, c.dir)
	if len(files) != 1 {
		t.Fatalf("fresh cached block files = %d, want 1", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(data, newData) {
		t.Fatal("cached file after in-flight invalidation contains stale bytes")
	}
}

func TestRangeCacheSizeChangeInvalidates(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(64)
	src := newRCTestSource(content)
	c, _ := newRCTestCache(t, block, 0, 0)

	// Initial size 48: three full blocks.
	got := rcTestMustRead(t, c, "k", 48, 0, 48, src.fetch, 0)
	if !bytes.Equal(got, content[:48]) || src.callCount() != 3 {
		t.Fatalf("initial read calls=%d, want 3", src.callCount())
	}

	// Shrink to 40: old blocks invalidated; block 2 is now 8 bytes.
	got = rcTestMustRead(t, c, "k", 40, 0, 40, src.fetch, 0)
	if !bytes.Equal(got, content[:40]) {
		t.Fatal("shrunk read returned wrong bytes")
	}
	if src.callCount() != 6 {
		t.Fatalf("fetch calls after shrink = %d, want 6: %s", src.callCount(), rcTestCallSummary(src.callsCopy()))
	}
	shrinkCalls := src.callsCopy()[3:]
	if len(shrinkCalls) != 3 || shrinkCalls[0] != (rcTestCall{0, 16}) || shrinkCalls[1] != (rcTestCall{16, 16}) || shrinkCalls[2] != (rcTestCall{32, 8}) {
		t.Fatalf("shrink fetch calls = %s, want {0,16} {16,16} {32,8}", rcTestCallSummary(shrinkCalls))
	}
	files := rcTestBlockFiles(t, c.dir)
	if len(files) != 3 {
		t.Fatalf("files after shrink = %d, want 3", len(files))
	}
	sizes := make([]int64, 0, len(files))
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		sizes = append(sizes, fi.Size())
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	if len(sizes) != 3 || sizes[0] != 8 || sizes[1] != 16 || sizes[2] != 16 {
		t.Fatalf("cached block sizes after shrink = %v, want [8 16 16]", sizes)
	}

	// Truncate to zero: old blocks removed, no fetch, EOF.
	before := src.callCount()
	dst := make([]byte, 4)
	n, err := c.ReadAt(context.Background(), "k", 0, 0, dst, src.fetch, 0)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("size-0 ReadAt = (%d, %v), want (0, io.EOF)", n, err)
	}
	if src.callCount() != before {
		t.Fatalf("size-0 read fetched %d blocks", src.callCount()-before)
	}
	if files := rcTestBlockFiles(t, c.dir); len(files) != 0 {
		t.Fatalf("files after truncation to zero = %d, want 0", len(files))
	}
	// Same key, size still zero: stays EOF and does not resurrect old blocks.
	n, err = c.ReadAt(context.Background(), "k", 0, 0, dst, src.fetch, 0)
	if n != 0 || !errors.Is(err, io.EOF) || src.callCount() != before {
		t.Fatalf("repeated size-0 read = (%d, %v) calls=%d", n, err, src.callCount())
	}

	// Grow to 24: two blocks, the second short (8 bytes).
	got = rcTestMustRead(t, c, "k", 24, 0, 24, src.fetch, 0)
	if !bytes.Equal(got, content[:24]) {
		t.Fatal("grown read returned wrong bytes")
	}
	if src.callCount() != before+2 {
		t.Fatalf("fetch calls after grow = %d, want %d", src.callCount(), before+2)
	}
	growCalls := src.callsCopy()[before:]
	if len(growCalls) != 2 || growCalls[0] != (rcTestCall{0, 16}) || growCalls[1] != (rcTestCall{16, 8}) {
		t.Fatalf("grow fetch calls = %s, want {0,16} {16,8}", rcTestCallSummary(growCalls))
	}
	// Reading 40 now resets the 24-byte cache and refetches 16+16+8.
	got = rcTestMustRead(t, c, "k", 40, 0, 40, src.fetch, 0)
	if !bytes.Equal(got, content[:40]) || src.callCount() != before+5 {
		t.Fatalf("regrow read calls=%d, want %d", src.callCount(), before+5)
	}

	// Shrink inside a single block while the source contents also change.
	// The old 40-byte blocks must be gone so no bytes beyond size 10 leak.
	newSmall := content[20:30]
	src.setData(newSmall)
	got = rcTestMustRead(t, c, "k", 10, 0, 10, src.fetch, 0)
	if !bytes.Equal(got, content[20:30]) {
		t.Fatalf("shrink-with-new-data read = %v, want %v", got, content[20:30])
	}
	if src.callCount() != before+6 {
		t.Fatalf("fetch calls after shrink to 10 = %d, want %d", src.callCount(), before+6)
	}
	last := src.callsCopy()[len(src.callsCopy())-1]
	if last != (rcTestCall{0, 10}) {
		t.Fatalf("final fetch call = %+v, want {0,10}", last)
	}
	files = rcTestBlockFiles(t, c.dir)
	if len(files) != 1 {
		t.Fatalf("files after shrink to 10 = %d, want 1", len(files))
	}
	if fi, err := os.Stat(files[0]); err != nil || fi.Size() != 10 {
		t.Fatalf("cached file size after shrink to 10 = %v (err=%v), want 10", func() int64 {
			if fi != nil {
				return fi.Size()
			}
			return -1
		}(), err)
	}
}

// ---------------------------------------------------------------------------
// Close concurrency, stress, key hashing/isolation
// ---------------------------------------------------------------------------

func TestRangeCacheConcurrentClose(t *testing.T) {
	const block = int64(16)
	content := rcTestContent(4 * int(block))
	size := int64(len(content))
	c, root := newRCTestCache(t, block, 0, 0)

	started := make(chan struct{}, 64)
	var fetchCount atomic.Int32
	fetch := func(ctx context.Context, off, length int64) (io.ReadCloser, error) {
		fetchCount.Add(1)
		started <- struct{}{}
		if off == 0 {
			return io.NopCloser(bytes.NewReader(content[off : off+length])), nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
		return io.NopCloser(bytes.NewReader(content[off : off+length])), nil
	}

	const readers = 8
	var readerWG sync.WaitGroup
	readerErrs := make(chan error, readers)
	for i := 0; i < readers; i++ {
		readerWG.Add(1)
		go func(i int) {
			defer readerWG.Done()
			off := int64(i%4) * block
			dst := make([]byte, block)
			n, err := c.ReadAt(context.Background(), "k", size, off, dst, fetch, 0)
			if n < 0 || n > len(dst) {
				readerErrs <- fmt.Errorf("reader %d: invalid n=%d", i, n)
				return
			}
			if n > 0 && !bytes.Equal(dst[:n], content[off:off+int64(n)]) {
				readerErrs <- fmt.Errorf("reader %d: wrong bytes at off=%d n=%d", i, off, n)
				return
			}
			if err == nil && n != len(dst) {
				readerErrs <- fmt.Errorf("reader %d: short read with nil error: n=%d", i, n)
				return
			}
			if err != nil && n == len(dst) {
				readerErrs <- fmt.Errorf("reader %d: full read with error: %v", i, err)
			}
		}(i)
	}
	// Let the readers enter fetches.
	time.Sleep(30 * time.Millisecond)

	var closeWG sync.WaitGroup
	closeErrs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			closeErrs <- c.Close()
		}()
	}
	allDone := make(chan struct{})
	go func() {
		closeWG.Wait()
		readerWG.Wait()
		close(allDone)
	}()
	select {
	case <-allDone:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent Close/readers did not finish")
	}
	close(closeErrs)
	for err := range closeErrs {
		if err != nil {
			t.Fatalf("concurrent Close returned error: %v", err)
		}
	}
	close(readerErrs)
	for err := range readerErrs {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close after concurrent closes: %v", err)
	}
	if _, err := os.Stat(c.dir); !os.IsNotExist(err) {
		t.Fatalf("session dir still exists after Close: %v", err)
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		t.Fatalf("cache root missing after Close: %v", err)
	}
	before := fetchCount.Load()
	time.Sleep(40 * time.Millisecond)
	if got := fetchCount.Load(); got != before {
		t.Fatalf("fetch after Close: count %d -> %d", before, got)
	}
	dst := make([]byte, block)
	if n, err := c.ReadAt(context.Background(), "k", size, 0, dst, fetch, 0); n != 0 || !errors.Is(err, errRangeCacheClosed) {
		t.Fatalf("ReadAt after close = (%d, %v), want (0, errRangeCacheClosed)", n, err)
	}
	if got := fetchCount.Load(); got != before {
		t.Fatalf("ReadAt after Close triggered a fetch: count %d -> %d", before, got)
	}
}

func TestRangeCacheConcurrentMixedReadsAndEviction(t *testing.T) {
	const block = int64(64)
	content := rcTestContent(16 * int(block))
	size := int64(len(content))
	src := newRCTestSource(content)
	c, _ := newRCTestCache(t, block, 5*block, 0)
	src.setHook(func(ctx context.Context, off, length int64) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(off%3) * 100 * time.Microsecond):
		}
		return nil
	})

	const workers = 8
	const iters = 35
	errCh := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(w) + 1))
			for i := 0; i < iters; i++ {
				off := rng.Int63n(size)
				n := 1 + rng.Intn(int(block)*2)
				if off+int64(n) > size {
					n = int(size - off)
				}
				dst := make([]byte, n)
				var readAhead int64
				if i%3 == 0 {
					readAhead = block
				}
				got, err := c.ReadAt(context.Background(), "stress", size, off, dst, src.fetch, readAhead)
				if err != nil {
					errCh <- fmt.Errorf("worker %d iter %d: ReadAt(off=%d,n=%d): %v", w, i, off, n, err)
					return
				}
				if got != n {
					errCh <- fmt.Errorf("worker %d iter %d: got n=%d, want %d", w, i, got, n)
					return
				}
				if !bytes.Equal(dst, content[off:off+int64(n)]) {
					errCh <- fmt.Errorf("worker %d iter %d: wrong bytes at off=%d n=%d", w, i, off, n)
					return
				}
				if i%7 == 0 {
					c.Invalidate("stress")
				}
			}
		}(w)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
loop:
	for {
		select {
		case <-done:
			break loop
		case <-time.After(5 * time.Millisecond):
			c.mu.Lock()
			total, limit := c.totalSize, c.maxSize
			c.mu.Unlock()
			if total > limit {
				t.Fatalf("cache total %d exceeded maxSize %d during stress", total, limit)
			}
		}
	}
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Wait for queued read-ahead work to settle, then check invariants.
	rcTestWaitStable(t, 10*time.Second, 150*time.Millisecond, "background prefetch drain", func() bool {
		total, _, inflight := rcTestCacheState(c)
		return total <= 5*block && inflight == 0 && len(c.prefetchCh) == 0 && src.activeCount() == 0
	})
	total, entries, inflight := rcTestCacheState(c)
	if total > 5*block {
		t.Fatalf("final cache total %d exceeds maxSize %d", total, 5*block)
	}
	if inflight != 0 {
		t.Fatalf("inflight flights after drain = %d", inflight)
	}
	files := rcTestBlockFiles(t, c.dir)
	if len(files) != entries {
		t.Fatalf("cached files = %d, index entries = %d (leaked or missing files)", len(files), entries)
	}
	var fileBytes int64
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		fileBytes += fi.Size()
	}
	if fileBytes != total {
		t.Fatalf("cached file bytes = %d, cache totalSize = %d", fileBytes, total)
	}
}

func TestRangeCacheHashedKeysAndInstanceIsolation(t *testing.T) {
	root := t.TempDir()
	c1 := newRCTestCacheRoot(t, root, 16, 0, 0)
	c2 := newRCTestCacheRoot(t, root, 16, 0, 0)
	if c1.dir == c2.dir {
		t.Fatalf("two cache instances share session dir %q", c1.dir)
	}
	sep := string(filepath.Separator)
	for _, c := range []*rangeCache{c1, c2} {
		if !strings.HasPrefix(c.dir, root+sep) || filepath.Dir(c.dir) != root {
			t.Fatalf("session dir %q is not a direct child of root %q", c.dir, root)
		}
	}

	keys := []string{
		"../../outside",
		`..\..\windows\evil`,
		"dir/sub/file.bin",
		`C:\temp\x`,
		"a:b*c?d|e",
		"key with spaces",
		string([]byte{0x00, 0x01, 0xff, 0xfe}),
		"",
		".",
		"..",
	}
	keyContent := make(map[string][]byte, len(keys))
	c2Content := make(map[string][]byte, len(keys))
	for i, key := range keys {
		data := rcTestContent(16)
		for j := range data {
			data[j] = byte(i*17+int(data[j])+1) | 1 // non-zero and key-specific
		}
		keyContent[key] = data
		src1 := newRCTestSource(data)
		got := rcTestMustRead(t, c1, key, 16, 0, 16, src1.fetch, 0)
		if !bytes.Equal(got, data) {
			t.Fatalf("key %q on c1 returned wrong bytes", key)
		}
		if src1.callCount() != 1 {
			t.Fatalf("key %q on c1 fetch calls = %d, want 1", key, src1.callCount())
		}

		// The same key in the other instance is independent and must not see
		// c1's cached bytes.
		other := append([]byte(nil), data...)
		other[0] ^= 0xFF
		c2Content[key] = other
		src2 := newRCTestSource(other)
		got = rcTestMustRead(t, c2, key, 16, 0, 16, src2.fetch, 0)
		if !bytes.Equal(got, other) {
			t.Fatalf("key %q on c2 returned c1's bytes", key)
		}
		if src2.callCount() != 1 {
			t.Fatalf("key %q on c2 fetch calls = %d, want 1", key, src2.callCount())
		}
	}

	// Only hashed, flat block files exist under each session directory; no
	// key-derived path or directory escaped anywhere.
	nameRE := regexp.MustCompile(`^[0-9a-f]{64}-\d+-\d+\.blk$`)
	for _, c := range []*rangeCache{c1, c2} {
		entries, err := os.ReadDir(c.dir)
		if err != nil {
			t.Fatalf("read session dir: %v", err)
		}
		if len(entries) != len(keys) {
			t.Fatalf("session dir %s has %d entries, want %d", c.dir, len(entries), len(keys))
		}
		for _, ent := range entries {
			if ent.IsDir() {
				t.Fatalf("unexpected directory %q in session dir %s", ent.Name(), c.dir)
			}
			if !nameRE.MatchString(ent.Name()) {
				t.Fatalf("unexpected file name %q in session dir %s", ent.Name(), c.dir)
			}
		}
	}

	// File names begin with the BLAKE3 hex of the caller key.
	wantHash := blake3.Sum256([]byte("../../outside"))
	wantPrefix := hex.EncodeToString(wantHash[:]) + "-"
	found := false
	entries, err := os.ReadDir(c1.dir)
	if err != nil {
		t.Fatalf("read c1 dir: %v", err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), wantPrefix) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no block file for ../../outside starts with BLAKE3 prefix %q", wantPrefix)
	}

	// The caller's root contains only the two session subdirectories; no
	// "outside", "evil", or key-named directory was created.
	rootEntries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	if len(rootEntries) != 2 {
		names := make([]string, len(rootEntries))
		for i, ent := range rootEntries {
			names[i] = ent.Name()
		}
		t.Fatalf("cache root contains %d entries (%v), want 2 session dirs", len(rootEntries), names)
	}
	for _, ent := range rootEntries {
		if !ent.IsDir() || !strings.HasPrefix(ent.Name(), "rangecache-") {
			t.Fatalf("unexpected entry %q in cache root", ent.Name())
		}
	}

	// Closing c1 removes only c1's directory; c2 keeps working and its hits
	// stay cached.
	if err := c1.Close(); err != nil {
		t.Fatalf("close c1: %v", err)
	}
	if _, err := os.Stat(c1.dir); !os.IsNotExist(err) {
		t.Fatalf("c1 session dir still exists after close: %v", err)
	}
	if _, err := os.Stat(c2.dir); err != nil {
		t.Fatalf("c2 session dir disappeared when c1 closed: %v", err)
	}
	cachedSrc := newRCTestSource(c2Content["../../outside"])
	got := rcTestMustRead(t, c2, "../../outside", 16, 0, 16, cachedSrc.fetch, 0)
	if !bytes.Equal(got, c2Content["../../outside"]) {
		t.Fatal("c2 read after c1 close wrong")
	}
	if cachedSrc.callCount() != 0 {
		t.Fatalf("c2 cache was lost when c1 closed: fetch calls = %d", cachedSrc.callCount())
	}
	// c1 is closed: its ReadAt fails without fetching.
	closedSrc := newRCTestSource(rcTestContent(16))
	dst := make([]byte, 16)
	if n, err := c1.ReadAt(context.Background(), "x", 16, 0, dst, closedSrc.fetch, 0); n != 0 || !errors.Is(err, errRangeCacheClosed) {
		t.Fatalf("closed c1 ReadAt = (%d, %v), want (0, errRangeCacheClosed)", n, err)
	}
	if closedSrc.callCount() != 0 {
		t.Fatalf("closed c1 performed %d fetches", closedSrc.callCount())
	}

	if err := c2.Close(); err != nil {
		t.Fatalf("close c2: %v", err)
	}
	rootEntries, err = os.ReadDir(root)
	if err != nil {
		t.Fatalf("read root after close: %v", err)
	}
	if len(rootEntries) != 0 {
		t.Fatalf("cache root has %d leftover entries after closing both instances", len(rootEntries))
	}
}
