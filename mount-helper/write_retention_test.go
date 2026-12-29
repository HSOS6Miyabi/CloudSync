package mount

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// flakyBackend injects upload failures while delegating everything else to
// memBackend. It is used to verify that a failed upload never loses the only
// copy of newly written data.
type flakyBackend struct {
	*memBackend
	root       string
	failRel    string
	failCreate atomic.Bool
}

func (b *flakyBackend) Root() string { return b.root }

func (b *flakyBackend) Create(ctx context.Context, rel string, r io.Reader, size int64, modTime time.Time, overwrite bool) error {
	if b.failCreate.Load() && (b.failRel == "" || rel == b.failRel) {
		return errors.New("injected upload failure")
	}
	return b.memBackend.Create(ctx, rel, r, size, modTime, overwrite)
}

func newFlakyVFS(t *testing.T, mode CacheMode, cacheDir string) (*VFS, *flakyBackend) {
	t.Helper()
	b := &flakyBackend{memBackend: newMemBackend(Capabilities{RangeReads: true, RandomWrites: true}), root: "mem:/"}
	v, err := NewVFS(b, testEffective(mode, cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	return v, b
}

func stagingFiles(t *testing.T, cacheDir string) []string {
	t.Helper()
	entries, _ := filepath.Glob(filepath.Join(cacheDir, "cloudsync-vfs-writes", "*.tmp"))
	out := make([]string, 0, len(entries))
	for _, p := range entries {
		if !strings.HasSuffix(p, "recovery.json.tmp") {
			out = append(out, p)
		}
	}
	return out
}

func readManifest(t *testing.T, cacheDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(cacheDir, "cloudsync-vfs-writes", "recovery.json"))
	if err != nil {
		t.Fatalf("recovery manifest missing: %v", err)
	}
	return string(data)
}

func TestVFSFailedUploadRetainsStagingAndCloseRetrySucceeds(t *testing.T) {
	for _, mode := range []CacheMode{CacheModeOff, CacheModeWrites, CacheModeFull} {
		t.Run(string(mode), func(t *testing.T) {
			cacheDir := t.TempDir()
			v, b := newFlakyVFS(t, mode, cacheDir)
			defer v.Close()

			f, err := v.OpenFile("/new.txt", os.O_CREATE|os.O_RDWR, 0o666)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write([]byte("important new bytes")); err != nil {
				t.Fatal(err)
			}
			b.failCreate.Store(true)
			err = f.Close()
			if err == nil {
				t.Fatal("expected the failed close to report an error")
			}
			if !strings.Contains(err.Error(), "staged data retained at") || !strings.Contains(err.Error(), "recovery.json") {
				t.Fatalf("error should report the retained staging path and manifest: %v", err)
			}
			b.memBackend.mu.Lock()
			_, uploaded := b.memBackend.files["new.txt"]
			b.memBackend.mu.Unlock()
			if uploaded {
				t.Fatal("backend unexpectedly has the file after a failed upload")
			}
			// The only copy must still exist, with the full new content.
			staged := stagingFiles(t, cacheDir)
			if len(staged) != 1 {
				t.Fatalf("expected 1 retained staging file, got %v", staged)
			}
			if data, rerr := os.ReadFile(staged[0]); rerr != nil || string(data) != "important new bytes" {
				t.Fatalf("retained staging content = %q, err=%v", data, rerr)
			}
			manifest := readManifest(t, cacheDir)
			if !strings.Contains(manifest, `"rel": "new.txt"`) || !strings.Contains(manifest, "injected upload failure") {
				t.Fatalf("manifest should name the file and error: %s", manifest)
			}

			// Unmount (VFS.Close) retries the upload and only removes staging
			// after success.
			b.failCreate.Store(false)
			if err := v.Close(); err != nil {
				t.Fatalf("unmount retry failed: %v", err)
			}
			b.memBackend.mu.Lock()
			got := append([]byte(nil), b.memBackend.files["new.txt"]...)
			b.memBackend.mu.Unlock()
			if string(got) != "important new bytes" {
				t.Fatalf("uploaded after unmount retry = %q", got)
			}
			if staged := stagingFiles(t, cacheDir); len(staged) != 0 {
				t.Fatalf("staging not removed after successful retry: %v", staged)
			}
			if _, err := os.Stat(filepath.Join(cacheDir, "cloudsync-vfs-writes", "recovery.json")); !os.IsNotExist(err) {
				t.Fatalf("recovery manifest should be removed after successful retry: %v", err)
			}
		})
	}
}

func TestVFSFailedUploadCanBeReopenedAndRetried(t *testing.T) {
	cacheDir := t.TempDir()
	v, b := newFlakyVFS(t, CacheModeWrites, cacheDir)
	defer v.Close()

	f, err := v.OpenFile("/reopen.txt", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("survives failed close")); err != nil {
		t.Fatal(err)
	}
	b.failCreate.Store(true)
	if err := f.Close(); err == nil {
		t.Fatal("expected close error")
	}
	// Reopening the same path reuses the retained staging file instead of
	// starting from an empty/truncated file; its content is readable.
	b.failCreate.Store(false)
	f2, err := v.OpenFile("/reopen.txt", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatalf("reopen retained staging: %v", err)
	}
	got, err := io.ReadAll(f2)
	if err != nil || string(got) != "survives failed close" {
		t.Fatalf("read after reopen = %q, err=%v", got, err)
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("close after retry: %v", err)
	}
	b.memBackend.mu.Lock()
	uploaded := append([]byte(nil), b.memBackend.files["reopen.txt"]...)
	b.memBackend.mu.Unlock()
	if string(uploaded) != "survives failed close" {
		t.Fatalf("uploaded after reopen = %q", uploaded)
	}
	if staged := stagingFiles(t, cacheDir); len(staged) != 0 {
		t.Fatalf("staging not removed after successful retry: %v", staged)
	}
}

func TestVFSFailedUnmountUploadRetainsRecoveryData(t *testing.T) {
	cacheDir := t.TempDir()
	v, b := newFlakyVFS(t, CacheModeOff, cacheDir)
	f, err := v.OpenFile("/unmount-fail.txt", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("must survive unmount failure")); err != nil {
		t.Fatal(err)
	}
	b.failCreate.Store(true)
	// Unmount while the handle is still open, then flush retry keeps failing.
	err = v.Close()
	if err == nil {
		t.Fatal("expected VFS.Close to report a retained upload failure")
	}
	if !strings.Contains(err.Error(), "staged data retained at") || !strings.Contains(err.Error(), "recovery manifest") {
		t.Fatalf("unmount error should include staging path and manifest: %v", err)
	}
	// The only copy is retained on disk and recorded in the manifest.
	staged := stagingFiles(t, cacheDir)
	if len(staged) != 1 {
		t.Fatalf("expected retained staging after failed unmount, got %v", staged)
	}
	if data, rerr := os.ReadFile(staged[0]); rerr != nil || string(data) != "must survive unmount failure" {
		t.Fatalf("retained staging after failed unmount = %q, err=%v", data, rerr)
	}
	manifest := readManifest(t, cacheDir)
	// The manifest stores the staging path with mixed separators (native base +
	// slash-joined subdirs) and JSON-escaped backslashes; compare its basename.
	if !strings.Contains(manifest, `"rel": "unmount-fail.txt"`) || !strings.Contains(manifest, `"staging"`) || !strings.Contains(manifest, filepath.Base(staged[0])) {
		t.Fatalf("manifest missing rel/staging path: %s", manifest)
	}
	b.memBackend.mu.Lock()
	_, uploaded := b.memBackend.files["unmount-fail.txt"]
	b.memBackend.mu.Unlock()
	if uploaded {
		t.Fatal("backend should not have the file while the upload is failing")
	}
}

func TestVFSRenameRemapsOpenWriteSession(t *testing.T) {
	v, b := newFlakyVFS(t, CacheModeOff, t.TempDir())
	defer v.Close()
	b.memBackend.mu.Lock()
	b.memBackend.files["old.txt"] = []byte("old")
	b.memBackend.mu.Unlock()
	f, err := v.OpenFile("/old.txt", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("NEW"), 0); err != nil {
		t.Fatal(err)
	}
	if err := v.Rename("/old.txt", "/renamed.txt"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close after rename: %v", err)
	}
	b.memBackend.mu.Lock()
	_, oldExists := b.memBackend.files["old.txt"]
	renamed := string(b.memBackend.files["renamed.txt"])
	b.memBackend.mu.Unlock()
	if oldExists {
		t.Fatal("closing the renamed write session resurrected the old path")
	}
	if renamed != "NEW" {
		t.Fatalf("renamed path content = %q, want NEW", renamed)
	}
}

func stageFile(t *testing.T, v *VFS, name, data string, flag int) File {
	t.Helper()
	f, err := v.OpenFile(name, flag, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	return f
}

func checkNoStaging(t *testing.T, v *VFS) {
	t.Helper()
	if files := stagingFiles(t, v.opts.CacheDir); len(files) != 0 {
		t.Errorf("unexpected staging files: %v", files)
	}
	if _, err := os.Stat(v.recoveryManifestPath()); !os.IsNotExist(err) {
		t.Errorf("expected no recovery manifest, got %v", err)
	}
}

func TestVFSRemoveStagedFile(t *testing.T) {
	for _, name := range []string{"existing", "new"} {
		t.Run(name, func(t *testing.T) {
			v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
			defer v.Close()
			flag := os.O_RDWR
			if name == "existing" {
				b.files[name] = []byte("old")
			} else {
				flag |= os.O_CREATE
			}
			f := stageFile(t, v, name, "dirty", flag)
			defer f.Close()
			if err := v.Remove(name); err != nil {
				t.Fatal(err)
			}
			if _, err := v.Stat(name); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("removed name still visible: %v", err)
			}
			// The old handle still owns the bytes, but no longer owns the name.
			if _, err := f.WriteAt([]byte("!"), 0); err != nil {
				t.Fatal(err)
			}
			if err := f.Sync(); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 5)
			if _, err := f.ReadAt(buf, 0); err != nil || string(buf) != "!irty" {
				t.Fatalf("removed handle read = %q, %v", buf, err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := v.Close(); err != nil {
				t.Fatal(err)
			}
			if _, ok := b.files[name]; ok {
				t.Error("removed file was uploaded again")
			}
			checkNoStaging(t, v)
		})
	}
}

func TestVFSRenameOverRetainedTarget(t *testing.T) {
	v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
	defer v.Close()
	b.files["source"] = []byte("fresh")
	b.files["target"] = []byte("old")
	f := stageFile(t, v, "/target", "stale", os.O_RDWR)
	b.failCreate.Store(true)
	if err := f.Close(); err == nil {
		t.Fatal("expected failed upload")
	}
	b.failCreate.Store(false)
	if err := v.Rename("/source", "/target"); err != nil {
		t.Fatal(err)
	}
	checkNoStaging(t, v)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if got := string(b.files["target"]); got != "fresh" {
		t.Fatalf("renamed target = %q, want fresh", got)
	}
}

func TestVFSRenameNewStagedFile(t *testing.T) {
	v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
	defer v.Close()
	f := stageFile(t, v, "/tmp", "fresh", os.O_CREATE|os.O_RDWR)
	if err := v.Rename("/tmp", "/final"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.files["tmp"]; ok || string(b.files["final"]) != "fresh" {
		t.Fatalf("unexpected files after close: %q", b.files)
	}
	checkNoStaging(t, v)
}

func TestVFSRenameOverOpenTarget(t *testing.T) {
	v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
	defer v.Close()
	b.files["source"] = []byte("old")
	b.files["target"] = []byte("old")
	src := stageFile(t, v, "source", "fresh", os.O_RDWR)
	dst := stageFile(t, v, "target", "stale", os.O_RDWR)
	if err := v.Rename("source", "target"); err != nil {
		t.Fatal(err)
	}
	b.failCreate.Store(true)
	if err := src.Close(); err == nil {
		t.Fatal("expected failed upload")
	}
	b.failCreate.Store(false)
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readManifest(t, v.opts.CacheDir), `"rel": "target"`) {
		t.Fatal("closing the overwritten handle lost the replacement's recovery entry")
	}
	if err := v.Close(); err != nil || string(b.files["target"]) != "fresh" {
		t.Fatalf("target = %q, err=%v", b.files["target"], err)
	}
	checkNoStaging(t, v)
}

func TestVFSDiscardStagedDescendants(t *testing.T) {
	for _, op := range []string{"remove", "rename"} {
		t.Run(op, func(t *testing.T) {
			v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
			defer v.Close()
			b.dirs["dir"], b.dirs["src"] = true, true
			f := stageFile(t, v, "dir/child", "stale", os.O_CREATE|os.O_RDWR)
			b.failCreate.Store(true)
			if err := f.Close(); err == nil {
				t.Fatal("expected failed upload")
			}
			b.failCreate.Store(false)
			var err error
			if op == "remove" {
				err = v.Remove("dir")
			} else {
				err = v.Rename("src", "dir")
			}
			if err != nil {
				t.Fatal(err)
			}
			checkNoStaging(t, v)
			if err := v.Close(); err != nil || len(b.files) != 0 {
				t.Fatalf("unmount after %s: files=%q, err=%v", op, b.files, err)
			}
		})
	}
}

func TestVFSRetainedVisibleAndTruncated(t *testing.T) {
	v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
	defer v.Close()
	f := stageFile(t, v, "new", strings.Repeat("x", 100), os.O_CREATE|os.O_WRONLY)
	b.failCreate.Store(true)
	if err := f.Close(); err == nil {
		t.Fatal("expected failed upload")
	}
	if st, err := v.Stat("new"); err != nil || st.Size() != 100 {
		t.Errorf("retained Stat = %v, %v; want 100 bytes", st, err)
	}
	dir, err := v.OpenFile("/", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	infos, err := dir.Readdir(-1)
	_ = dir.Close()
	if err != nil || len(infos) != 1 || infos[0].Name() != "new" || infos[0].Size() != 100 {
		t.Errorf("retained Readdir = %v, %v", infos, err)
	}
	f = stageFile(t, v, "new", "ok", os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if _, err := os.Stat(v.recoveryManifestPath()); err != nil {
		t.Errorf("reopen lost the manifest before upload: %v", err)
	}
	b.failCreate.Store(false)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := string(b.files["new"]); got != "ok" {
		t.Fatalf("uploaded %d bytes after O_TRUNC, want just 'ok'", len(got))
	}
	checkNoStaging(t, v)
}

func TestVFSRetainedReadOnlyOpen(t *testing.T) {
	v, b := newFlakyVFS(t, CacheModeFull, t.TempDir())
	defer v.Close()
	b.files["file"] = []byte("remote")
	f := stageFile(t, v, "file", "pending", os.O_WRONLY|os.O_TRUNC)
	b.failCreate.Store(true)
	if err := f.Close(); err == nil {
		t.Fatal("expected failed upload")
	}
	reader, err := v.OpenFile("file", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil || string(data) != "pending" {
		t.Errorf("read retained file = %q, %v", data, err)
	}
	b.failCreate.Store(false)
	if err := reader.Close(); err != nil || string(b.files["file"]) != "pending" {
		t.Fatalf("retry on close = %q, %v", b.files["file"], err)
	}
	checkNoStaging(t, v)
}

func TestVFSRetainedStagingOpenErrors(t *testing.T) {
	retain := func(t *testing.T) (*VFS, *flakyBackend, string) {
		t.Helper()
		v, b := newFlakyVFS(t, CacheModeWrites, t.TempDir())
		t.Cleanup(func() { _ = v.Close() })
		b.files["file"] = []byte("remote")
		f := stageFile(t, v, "file", "pending", os.O_WRONLY|os.O_TRUNC)
		b.failCreate.Store(true)
		if f.Close() == nil {
			t.Fatal("expected failed upload")
		}
		b.failCreate.Store(false)
		return v, b, v.recovery["file"].Staging
	}
	for _, tc := range []struct {
		name string
		flag int
	}{{"missing-reader", os.O_RDONLY}, {"missing-writer", os.O_RDWR}} {
		t.Run(tc.name, func(t *testing.T) {
			v, b, path := retain(t)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			f, err := v.OpenFile("file", tc.flag, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(v.recoveryManifestPath()); !os.IsNotExist(err) {
				t.Errorf("stale recovery manifest after reopen: %v", err)
			}
			if data, err := io.ReadAll(f); err != nil || string(data) != "remote" {
				t.Fatalf("reopened content = %q, %v", data, err)
			}
			want := "remote"
			if tc.flag == os.O_RDWR {
				if _, err := f.Write([]byte("!")); err != nil {
					t.Fatal(err)
				}
				want += "!"
			}
			if err := f.Close(); err != nil || string(b.files["file"]) != want {
				t.Fatalf("close = %q, %v; want %q", b.files["file"], err, want)
			}
			if len(v.writes) != 0 || len(v.recovery) != 0 {
				t.Error("lost staging session still retained")
			}
			checkNoStaging(t, v)
		})
	}
	t.Run("other-error", func(t *testing.T) {
		v, b, path := retain(t)
		manifest := readManifest(t, v.opts.CacheDir)
		// A directory rejects O_RDWR even when running with elevated privileges.
		if err := os.Rename(path, path+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := v.OpenFile("file", os.O_RDWR, 0); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected non-missing staging open error, got %v", err)
		}
		if readManifest(t, v.opts.CacheDir) != manifest {
			t.Fatal("failed reopen changed the recovery record")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".saved", path); err != nil {
			t.Fatal(err)
		}
		if err := v.Close(); err != nil || string(b.files["file"]) != "pending" {
			t.Fatalf("retry = %q, %v", b.files["file"], err)
		}
		checkNoStaging(t, v)
	})
}

func TestVFSRecoveryAcrossRemounts(t *testing.T) {
	cacheDir := t.TempDir()
	v, b := newFlakyVFS(t, CacheModeWrites, cacheDir)
	b.failRel = "pending"
	b.failCreate.Store(true)
	f := stageFile(t, v, "pending", "survive", os.O_CREATE|os.O_RDWR)
	if err := v.Close(); err == nil {
		t.Fatal("expected failed unmount")
	}
	staged := stagingFiles(t, cacheDir)
	if len(staged) != 1 {
		t.Fatalf("staging files = %v", staged)
	}
	remount := func() *VFS {
		t.Helper()
		v, err := NewVFS(b, testEffective(CacheModeWrites, cacheDir))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v = remount()
	other := stageFile(t, v, "other", "unrelated", os.O_CREATE|os.O_RDWR)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readManifest(t, cacheDir), `"rel": "pending"`) {
		t.Fatal("unrelated close lost recovery record")
	}
	if err := v.Close(); err == nil {
		t.Fatal("expected failed retry on second unmount")
	}
	if !strings.Contains(readManifest(t, cacheDir), filepath.Base(staged[0])) {
		t.Fatal("unmount lost recovery record")
	}
	if data, err := os.ReadFile(staged[0]); err != nil || string(data) != "survive" {
		t.Fatalf("retained bytes = %q, %v", data, err)
	}
	b.failCreate.Store(false)
	v = remount()
	if err := v.Close(); err != nil || string(b.files["pending"]) != "survive" {
		t.Fatalf("third unmount = %q, %v", b.files["pending"], err)
	}
	_ = f.Close() // A late close from the first mount must not restore its old manifest.
	checkNoStaging(t, v)
}

func TestVFSRecoveryUnclaimed(t *testing.T) {
	for _, root := range []string{"", "other:/"} {
		cacheDir := t.TempDir()
		v, b := newFlakyVFS(t, CacheModeWrites, cacheDir)
		b.root = root // No stable identity (legacy/bridge), or another mount.
		b.failCreate.Store(true)
		f := stageFile(t, v, "pending", "keep", os.O_CREATE|os.O_WRONLY)
		if f.Close() == nil || v.Close() == nil {
			t.Fatal("expected failed uploads")
		}
		manifest := readManifest(t, cacheDir)
		v, b = newFlakyVFS(t, CacheModeWrites, cacheDir)
		// Force a manifest rewrite even when the same name is used again.
		b.failCreate.Store(true)
		f = stageFile(t, v, "pending", "other", os.O_CREATE|os.O_WRONLY)
		if f.Close() == nil || len(stagingFiles(t, cacheDir)) != 2 {
			t.Fatal("expected independent staging files")
		}
		b.failCreate.Store(false)
		if err := v.Close(); err != nil || string(b.files["pending"]) != "other" {
			t.Fatalf("unverified retry: files=%q, err=%v", b.files, err)
		}
		if readManifest(t, cacheDir) != manifest || len(stagingFiles(t, cacheDir)) != 1 {
			t.Fatal("lost unclaimed recovery data")
		}
	}
}

func TestVFSRecoveryMissingStaging(t *testing.T) {
	cacheDir := t.TempDir()
	v, b := newFlakyVFS(t, CacheModeWrites, cacheDir)
	b.failCreate.Store(true)
	f := stageFile(t, v, "pending", "lost", os.O_CREATE|os.O_WRONLY)
	if f.Close() == nil || v.Close() == nil {
		t.Fatal("expected failed uploads")
	}
	if err := os.Remove(stagingFiles(t, cacheDir)[0]); err != nil {
		t.Fatal(err)
	}
	v, b = newFlakyVFS(t, CacheModeWrites, cacheDir)
	if err := v.Close(); err != nil || len(b.files) != 0 {
		t.Fatalf("retry of missing file: files=%q, err=%v", b.files, err)
	}
	checkNoStaging(t, v)
}

func TestVFSRecoveryCorruptManifest(t *testing.T) {
	cacheDir := t.TempDir()
	dir := filepath.Join(cacheDir, "cloudsync-vfs-writes")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery.json"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := newFlakyVFS(t, CacheModeWrites, cacheDir)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("expected preserved manifest: %v, %v", files, err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, files[0].Name())); err != nil || string(data) != "broken" {
		t.Fatalf("corrupt manifest was overwritten: %q, %v", data, err)
	}
}

func TestVFSRecoveryLocalRoot(t *testing.T) {
	root, cacheDir := t.TempDir(), t.TempDir()
	mount := func(readOnly bool) *VFS {
		t.Helper()
		b, err := NewLocalBackend(root, readOnly)
		if err != nil {
			t.Fatal(err)
		}
		v, err := NewVFS(b, testEffective(CacheModeOff, cacheDir))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := mount(false)
	if err := v.Mkdir("dir", 0o700); err != nil {
		t.Fatal(err)
	}
	f := stageFile(t, v, "dir/new", "saved", os.O_CREATE|os.O_RDWR)
	// Lose the destination directory while the write is still staged.
	if err := os.Remove(filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	if f.Close() == nil || v.Close() == nil {
		t.Fatal("expected failed uploads")
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := mount(true).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "dir", "new")); !os.IsNotExist(err) {
		t.Fatalf("read-only mount retried upload: %v", err)
	}
	v = mount(false)
	if err := v.Rename("dir/new", "final"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readManifest(t, cacheDir), `"rel": "final"`) {
		t.Fatal("retained rename did not update recovery record")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "final")); err != nil || string(got) != "saved" {
		t.Fatalf("local retry = %q, %v", got, err)
	}
	checkNoStaging(t, v)
}
