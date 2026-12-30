package mount

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	stdpath "path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memBackend is a deterministic in-memory Backend for portable VFS tests.
type memBackend struct {
	mu       sync.Mutex
	files    map[string][]byte
	dirs     map[string]bool
	dirsTime map[string]time.Time
	caps     Capabilities
	reads    []memRead
	creates  atomic.Int32
}

type memRead struct {
	Path   string
	Offset int64
	Length int64
}

func newMemBackend(caps Capabilities) *memBackend {
	return &memBackend{
		files:    make(map[string][]byte),
		dirs:     map[string]bool{".": true},
		dirsTime: map[string]time.Time{},
		caps:     caps,
	}
}

func (m *memBackend) Capabilities() Capabilities { return m.caps }
func (m *memBackend) Close() error               { return nil }

func (m *memBackend) parentDirs(rel string) []string {
	var out []string
	for d := stdpath.Dir(rel); ; d = stdpath.Dir(d) {
		if d == "/" || d == "." {
			return out
		}
		out = append(out, d)
	}
}

func (m *memBackend) List(_ context.Context, rel string) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.dirs[rel] {
		return nil, os.ErrNotExist
	}
	var out []Entry
	for p := range m.dirs {
		if p != "." && stdpath.Dir(p) == rel {
			out = append(out, Entry{Name: stdpath.Base(p), IsDir: true, ModTime: m.dirsTime[p]})
		}
	}
	for p, data := range m.files {
		if stdpath.Dir(p) == rel {
			out = append(out, Entry{Name: stdpath.Base(p), Size: int64(len(data)), ModTime: time.Unix(1700000000, 0), ID: p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *memBackend) Stat(_ context.Context, rel string) (Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rel == "." {
		return Entry{Name: "", IsDir: true}, nil
	}
	if m.dirs[rel] {
		return Entry{Name: stdpath.Base(rel), IsDir: true, ModTime: m.dirsTime[rel]}, nil
	}
	if data, ok := m.files[rel]; ok {
		return Entry{Name: stdpath.Base(rel), Size: int64(len(data)), ModTime: time.Unix(1700000000, 0), ID: rel}, nil
	}
	return Entry{}, os.ErrNotExist
}

func (m *memBackend) OpenRange(_ context.Context, rel string, offset, length int64) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[rel]
	if !ok {
		if m.dirs[rel] {
			return nil, os.ErrInvalid
		}
		return nil, os.ErrNotExist
	}
	m.reads = append(m.reads, memRead{Path: rel, Offset: offset, Length: length})
	if offset > int64(len(data)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	end := int64(len(data))
	if length >= 0 && offset+length < end {
		end = offset + length
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), data[offset:end]...))), nil
}

func (m *memBackend) Create(_ context.Context, rel string, r io.Reader, size int64, _ time.Time, overwrite bool) error {
	m.creates.Add(1)
	if m.caps.ReadOnly {
		return os.ErrPermission
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("size mismatch")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirs[rel] {
		return os.ErrExist
	}
	if _, ok := m.files[rel]; ok && !overwrite {
		return os.ErrExist
	}
	if !m.dirs[stdpath.Dir(rel)] {
		return os.ErrNotExist
	}
	m.files[rel] = data
	return nil
}

func (m *memBackend) MakeDir(_ context.Context, rel string) error {
	if m.caps.ReadOnly {
		return os.ErrPermission
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirs[rel] || m.files[rel] != nil {
		return os.ErrExist
	}
	m.dirs[rel] = true
	m.dirsTime[rel] = time.Unix(1700000000, 0)
	return nil
}

func (m *memBackend) Remove(_ context.Context, rel string) error {
	if m.caps.ReadOnly {
		return os.ErrPermission
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirs[rel] {
		delete(m.dirs, rel)
		return nil
	}
	if _, ok := m.files[rel]; ok {
		delete(m.files, rel)
		return nil
	}
	return os.ErrNotExist
}

func (m *memBackend) Rename(_ context.Context, oldRel, newRel string) error {
	if m.caps.ReadOnly {
		return os.ErrPermission
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if data, ok := m.files[oldRel]; ok {
		delete(m.files, oldRel)
		m.files[newRel] = data
		return nil
	}
	if m.dirs[oldRel] {
		delete(m.dirs, oldRel)
		m.dirs[newRel] = true
		return nil
	}
	return os.ErrNotExist
}

func testEffective(mode CacheMode, dir string) EffectiveOptions {
	return EffectiveOptions{
		CacheMode:     mode,
		CacheDir:      dir,
		CacheMaxSize:  64 << 20,
		CacheMaxAge:   time.Hour,
		ReadChunkSize: 4,
		ReadAhead:     0,
		DirCacheTime:  time.Hour,
		AttrTimeout:   time.Hour,
		NetworkMode:   true,
		VolumeName:    "OpenList",
	}
}

func newTestVFS(t *testing.T, mode CacheMode, caps Capabilities) (*VFS, *memBackend) {
	t.Helper()
	b := newMemBackend(caps)
	v, err := NewVFS(b, testEffective(mode, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v, b
}

func TestVFSReadMultipleModesAcrossChunkBoundaries(t *testing.T) {
	for _, mode := range []CacheMode{CacheModeOff, CacheModeWrites, CacheModeMinimal, CacheModeFull} {
		t.Run(string(mode), func(t *testing.T) {
			v, b := newTestVFS(t, mode, Capabilities{RangeReads: true, RandomWrites: true})
			data := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
			b.files["dir/data.bin"] = data
			b.dirs["dir"] = true
			f, err := v.OpenFile("/dir/data.bin", os.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			for _, tc := range []struct {
				off  int64
				size int
			}{{0, 7}, {3, 15}, {10, 4}, {34, 10}, {36, 2}, {0, 36}} {
				got := make([]byte, tc.size)
				n, err := f.ReadAt(got, tc.off)
				wantN := tc.size
				if tc.off+int64(tc.size) > int64(len(data)) {
					wantN = int(int64(len(data)) - tc.off)
				}
				if n != wantN {
					t.Fatalf("ReadAt(%d,%d) n=%d err=%v want n=%d", tc.off, tc.size, n, err, wantN)
				}
				if !bytes.Equal(got[:n], data[tc.off:tc.off+int64(n)]) {
					t.Fatalf("ReadAt(%d,%d)=%q want %q", tc.off, tc.size, got[:n], data[tc.off:tc.off+int64(n)])
				}
				if tc.off+int64(tc.size) > int64(len(data)) && !errors.Is(err, io.EOF) {
					t.Fatalf("expected EOF for short ReadAt, got %v", err)
				}
			}
			// Sequential Read and Seek must agree.
			if _, err := f.Seek(5, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 9)
			if _, err := io.ReadFull(f, buf); err != nil {
				t.Fatal(err)
			}
			if string(buf) != "56789abcd" {
				t.Fatalf("sequential read got %q", buf)
			}
			if _, err := f.Seek(-3, io.SeekEnd); err != nil {
				t.Fatal(err)
			}
			tail, err := io.ReadAll(f)
			if err != nil || string(tail) != "xyz" {
				t.Fatalf("tail=%q err=%v", tail, err)
			}
		})
	}
}

func TestVFSBridgeShortRead(t *testing.T) {
	for _, mode := range []CacheMode{CacheModeOff, CacheModeFull} {
		for _, tc := range []struct {
			name, length, body string
			wantErr            error
		}{
			{"interrupted", "4", "ab", io.ErrUnexpectedEOF},
			{"empty", "4", "", io.ErrUnexpectedEOF},
			{"clean", "2", "ab", io.EOF},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				var healthy atomic.Bool
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/vfs/stat":
						io.WriteString(w, `{"name":"file","size":4}`)
					case "/vfs/read":
						if healthy.Load() {
							io.WriteString(w, "WXYZ")
							return
						}
						w.Header().Set("Content-Length", tc.length)
						w.WriteHeader(http.StatusOK)
						io.WriteString(w, tc.body)
					case "/vfs/close":
					default:
						http.NotFound(w, r)
					}
				}))
				defer server.Close()
				b := &bridgeBackend{base: server.URL, client: server.Client()}
				v, err := NewVFS(b, testEffective(mode, t.TempDir()))
				if err != nil {
					t.Fatal(err)
				}
				defer v.Close()
				f, err := v.OpenFile("/file", os.O_RDONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				buf := make([]byte, 4)
				n, err := f.ReadAt(buf, 0)
				if !errors.Is(err, tc.wantErr) || (tc.wantErr == io.EOF && string(buf[:n]) != tc.body) {
					t.Errorf("ReadAt = (%d, %v), want %v", n, err, tc.wantErr)
				}
				if tc.wantErr != io.EOF {
					if n, err := f.Read(buf); !errors.Is(err, tc.wantErr) || errors.Is(err, io.EOF) {
						t.Errorf("Read = (%d, %v), want %v", n, err, tc.wantErr)
					}
				}
				// Even a request inside the short prefix must fetch again.
				healthy.Store(true)
				if n, err := f.ReadAt(buf[:1], 0); err != nil || n != 1 || buf[0] != 'W' {
					t.Errorf("retry = (%q, %v), want fresh prefix", buf[:n], err)
				}
			})
		}
	}
}

func TestVFSWriteUploadsOnCloseForEveryMode(t *testing.T) {
	for _, mode := range []CacheMode{CacheModeOff, CacheModeWrites, CacheModeMinimal, CacheModeFull} {
		t.Run(string(mode), func(t *testing.T) {
			v, b := newTestVFS(t, mode, Capabilities{RangeReads: true, RandomWrites: true})
			f, err := v.OpenFile("/new.txt", os.O_CREATE|os.O_RDWR, 0666)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteAt([]byte(" world"), 5); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 11)
			if n, err := f.ReadAt(got, 0); err != nil || n != len(got) || string(got) != "hello world" {
				t.Fatalf("read your writes: n=%d err=%v got=%q", n, err, got)
			}
			st, err := f.Stat()
			if err != nil || st.Size() != 11 {
				t.Fatalf("stat=%v err=%v", st, err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			b.mu.Lock()
			data := append([]byte(nil), b.files["new.txt"]...)
			b.mu.Unlock()
			if string(data) != "hello world" {
				t.Fatalf("uploaded=%q", data)
			}
			// A fresh read handle must see the uploaded bytes and size.
			f2, err := v.OpenFile("/new.txt", os.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f2.Close()
			got2, err := io.ReadAll(f2)
			if err != nil || string(got2) != "hello world" {
				t.Fatalf("fresh read=%q err=%v", got2, err)
			}
		})
	}
}

func TestVFSUnmodifiedWriteSession(t *testing.T) {
	for _, tc := range []struct {
		name, initial string
		flag          int
	}{
		{"close", "original", os.O_RDWR},
		{"sync", "", os.O_WRONLY | os.O_CREATE},
		{"unmount", "original", os.O_WRONLY | os.O_APPEND},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, b := newTestVFS(t, CacheModeWrites, Capabilities{RangeReads: true})
			b.files["file"] = []byte(tc.initial)
			f, err := v.OpenFile("file", tc.flag, 0)
			if err != nil {
				t.Fatal(err)
			}
			b.files["file"] = []byte("newer")
			if tc.name == "sync" {
				if err := f.Sync(); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "unmount" {
				err = v.Close()
			} else {
				err = f.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := string(b.files["file"]); got != "newer" || b.creates.Load() != 0 {
				t.Errorf("backend = %q, Create calls = %d; want newer, 0", got, b.creates.Load())
			}
			if len(v.writes) != 0 || len(v.recovery) != 0 {
				t.Error("clean session still retained")
			}
			checkNoStaging(t, v)
		})
	}
}

func TestVFSWriteSessionMutations(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag int
		want string
	}{
		{"new-empty", os.O_CREATE | os.O_RDWR, ""},
		{"open-truncate", os.O_WRONLY | os.O_TRUNC, ""},
		{"truncate", os.O_RDWR, "ab"},
		{"write", os.O_RDWR, "Xbc"},
		{"append", os.O_WRONLY | os.O_APPEND, "abcX"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, b := newTestVFS(t, CacheModeWrites, Capabilities{RangeReads: true})
			if tc.flag&os.O_CREATE == 0 {
				b.files["file"] = []byte("abc")
			}
			f, err := v.OpenFile("file", tc.flag, 0o666)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "truncate":
				err = f.Truncate(2)
			case "write", "append":
				_, err = f.Write([]byte("X"))
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if got, ok := b.files["file"]; !ok || string(got) != tc.want || b.creates.Load() != 1 {
				t.Errorf("backend = %q, exists = %v, Create calls = %d; want %q, true, 1", got, ok, b.creates.Load(), tc.want)
			}
			checkNoStaging(t, v)
		})
	}
}

func TestVFSOpenExistingForOverwriteMaterializesAndTruncates(t *testing.T) {
	v, b := newTestVFS(t, CacheModeOff, Capabilities{RangeReads: true, RandomWrites: true})
	b.files["a.bin"] = []byte("abcdef")
	f, err := v.OpenFile("/a.bin", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("ZZ"), 2); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if string(b.files["a.bin"]) != "abZZef" {
		t.Fatalf("after overwrite=%q", b.files["a.bin"])
	}
	f, err = v.OpenFile("/a.bin", os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if string(b.files["a.bin"]) != "new" {
		t.Fatalf("after truncate=%q", b.files["a.bin"])
	}
}

func TestVFSMetadataCasePreservationAndMutations(t *testing.T) {
	v, b := newTestVFS(t, CacheModeOff, Capabilities{RangeReads: true, RandomWrites: true})
	b.dirs["Docs"] = true
	b.files["Docs/ReadMe.txt"] = []byte("Hi")
	st, err := v.Stat(`\docs\readme.TXT`)
	if err != nil {
		t.Fatal(err)
	}
	if st.Name() != "ReadMe.txt" || st.Size() != 2 {
		t.Fatalf("stat=%v size=%d", st.Name(), st.Size())
	}
	f, err := v.OpenFile(`\DOCS\readme.txt`, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "Hi" {
		t.Fatalf("data=%q err=%v", data, err)
	}
	if err := v.Mkdir(`\Docs\Sub`, 0777); err != nil {
		t.Fatal(err)
	}
	if !b.dirs["Docs/Sub"] {
		t.Fatal("Mkdir did not create Docs/Sub")
	}
	if err := v.Rename(`\docs\readme.TXT`, `\Docs\Sub\Renamed.txt`); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.files["Docs/Sub/Renamed.txt"]; !ok {
		t.Fatalf("rename did not reach backend: %#v", b.files)
	}
	if err := v.Remove(`\docs\sub\renamed.TXT`); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.files["Docs/Sub/Renamed.txt"]; ok {
		t.Fatal("Remove did not remove file")
	}
}

func TestVFSReadOnlyAndPermissions(t *testing.T) {
	v, b := newTestVFS(t, CacheModeOff, Capabilities{RangeReads: true, ReadOnly: true})
	b.files["a"] = []byte("x")
	eff := v.opts
	eff.ReadOnly = true
	v.opts = eff
	if _, err := v.OpenFile("/a", os.O_RDWR, 0); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("write open on read-only: %v", err)
	}
	if err := v.Mkdir("/d", 0777); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("mkdir on read-only: %v", err)
	}
	if err := v.Remove("/a"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("remove on read-only: %v", err)
	}
	if err := v.Rename("/a", "/b"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("rename on read-only: %v", err)
	}
}

func TestVFSReaddirAndStat(t *testing.T) {
	v, b := newTestVFS(t, CacheModeOff, Capabilities{RangeReads: true, RandomWrites: true})
	b.files["d/a.txt"] = []byte("a")
	b.files["d/b.txt"] = []byte("bb")
	b.dirs["d"] = true
	b.dirs["d/sub"] = true
	dir, err := v.OpenFile("/d", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos, err := dir.Readdir(-1)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 3 {
		t.Fatalf("got %d children", len(infos))
	}
	if _, err := dir.Readdir(1); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after Readdir(-1), got %v", err)
	}
	_ = dir.Close()
	fi, err := v.Stat("/d")
	if err != nil || !fi.IsDir() || strings.Contains(fi.Name(), "/") {
		t.Fatalf("root stat: %+v %v", fi, err)
	}

	// Windows directory enumeration expects an empty directory to return an
	// empty batch with a nil error first, and io.EOF only on the next call.
	b.dirs["empty"] = true
	empty, err := v.OpenFile("/empty", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos, err = empty.Readdir(-1)
	if err != nil || len(infos) != 0 {
		t.Fatalf("empty Readdir = %v, %v; want empty, nil", infos, err)
	}
	if _, err := empty.Readdir(-1); !errors.Is(err, io.EOF) {
		t.Fatalf("second empty Readdir error = %v, want EOF", err)
	}
	_ = empty.Close()
}

func TestVFSActiveWriteVisibleBeforeClose(t *testing.T) {
	v, b := newTestVFS(t, CacheModeOff, Capabilities{RangeReads: true, RandomWrites: true})
	f, err := v.OpenFile("/pending.txt", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("hello pending")); err != nil {
		t.Fatal(err)
	}
	dir, err := v.OpenFile("/", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos, err := dir.Readdir(-1)
	_ = dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	var pending os.FileInfo
	for _, fi := range infos {
		if fi.Name() == "pending.txt" {
			pending = fi
		}
	}
	if pending == nil || pending.Size() != int64(len("hello pending")) {
		t.Fatalf("pending file not visible with live size: %+v", infos)
	}
	reader, err := v.OpenFile("/pending.txt", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open pending file before writer close: %v", err)
	}
	data, err := io.ReadAll(reader)
	if err != nil || string(data) != "hello pending" {
		t.Fatalf("pending read = %q, %v", data, err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	committed := string(b.files["pending.txt"])
	b.mu.Unlock()
	if committed != "hello pending" {
		t.Fatalf("reader flush committed %q", committed)
	}
	if _, err := f.WriteAt([]byte("!"), 5); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	final := string(b.files["pending.txt"])
	b.mu.Unlock()
	if final != "hello!pending" {
		t.Fatalf("final committed %q", final)
	}
}

func TestVFSCloseFlushesDirtyWriteSession(t *testing.T) {
	b := newMemBackend(Capabilities{RangeReads: true, RandomWrites: true})
	v, err := NewVFS(b, testEffective(CacheModeOff, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := v.OpenFile("/unmount-during-write.txt", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("flushed during unmount")); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("VFS.Close: %v", err)
	}
	b.mu.Lock()
	got := string(b.files["unmount-during-write.txt"])
	b.mu.Unlock()
	if got != "flushed during unmount" {
		t.Fatalf("dirty session after VFS.Close = %q", got)
	}
}

func TestVFSRemoveInvalidatesParentListingAndCachedDescendants(t *testing.T) {
	v, b := newTestVFS(t, CacheModeFull, Capabilities{RangeReads: true, RandomWrites: true})
	b.dirs["dir"] = true
	b.files["dir/a.txt"] = []byte("AAAA")

	// Warm both the directory listing and the full-mode content cache.
	dir, err := v.OpenFile("/dir", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos, err := dir.Readdir(-1)
	_ = dir.Close()
	if err != nil || len(infos) != 1 {
		t.Fatalf("warm listing: %v, %v", infos, err)
	}
	readAll := func(path string) string {
		t.Helper()
		f, err := v.OpenFile(path, os.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open %s: %v", path, err)
		}
		defer f.Close()
		data, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(data)
	}
	if got := readAll("/dir/a.txt"); got != "AAAA" {
		t.Fatalf("warm read = %q", got)
	}

	// Removing a child must evict the parent's cached listing immediately.
	if err := v.Remove("/dir/a.txt"); err != nil {
		t.Fatal(err)
	}
	dir, err = v.OpenFile("/dir", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos, err = dir.Readdir(-1)
	_ = dir.Close()
	if err != nil || len(infos) != 0 {
		t.Fatalf("listing after Remove = %v, %v; want empty", infos, err)
	}

	// The same path may be recreated externally with the same size and
	// different content. Removing the old name must also drop its disk cache.
	b.mu.Lock()
	b.files["dir/a.txt"] = []byte("BBBB")
	b.mu.Unlock()
	if got := readAll("/dir/a.txt"); got != "BBBB" {
		t.Fatalf("content after external replacement = %q, want BBBB (stale block cache?)", got)
	}

	// Recursively cached descendants must be dropped when their directory is
	// removed and later recreated at the same paths.
	if err := v.Remove("/dir"); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	delete(b.files, "dir/a.txt")
	delete(b.dirs, "dir")
	b.dirs["dir"] = true
	b.files["dir/a.txt"] = []byte("CCCC")
	b.mu.Unlock()
	if got := readAll("/dir/a.txt"); got != "CCCC" {
		t.Fatalf("descendant content after directory recreate = %q, want CCCC", got)
	}
}
