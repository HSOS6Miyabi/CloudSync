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
	failCreate atomic.Bool
}

func (b *flakyBackend) Create(ctx context.Context, rel string, r io.Reader, size int64, modTime time.Time, overwrite bool) error {
	if b.failCreate.Load() {
		return errors.New("injected upload failure")
	}
	return b.memBackend.Create(ctx, rel, r, size, modTime, overwrite)
}

func newFlakyVFS(t *testing.T, mode CacheMode, cacheDir string) (*VFS, *flakyBackend) {
	t.Helper()
	b := &flakyBackend{memBackend: newMemBackend(Capabilities{RangeReads: true, RandomWrites: true})}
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
