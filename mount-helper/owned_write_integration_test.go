package mount

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Rust test owns and starts the synthetic local root, state, marker,
// selected transform config and loopback listener. Normal Go tests do not
// contact any configured or user-owned endpoint.
func TestOwnedMountBridgeReal(t *testing.T) {
	if os.Getenv("CLOUDSYNC_OWNED_VFS_FIXTURE") != "owned-local-loopback-v1" {
		t.Skip("explicit same-source Rust owned loopback fixture required")
	}
	endpoint, token := os.Getenv("CLOUDSYNC_OWNED_VFS_ENDPOINT"), os.Getenv("CLOUDSYNC_OWNED_VFS_TOKEN")
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") || len(token) < 16 {
		t.Fatal("missing owned loopback scope")
	}
	backend, err := NewBridgeBackend(&helperConfig{Endpoint: endpoint, Token: token, OwnedRandomWrites: true, BackendName: "local"})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	v, err := NewVFS(backend, testEffective(CacheModeOff, cache))
	if err != nil {
		t.Fatal(err)
	}
	const n = int64(512 * 1024 * 1024)
	f, err := v.OpenFile("payload.bin", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	// Actual VFS session random ordering, not direct bridge PUT or a Go
	// tempfile. 512 bounded 1MiB segments written backwards into one inode.
	block := make([]byte, 1024*1024)
	for i := range block {
		block[i] = byte(i % 31)
	}
	for i := int64(511); i >= 0; i-- {
		binary.LittleEndian.PutUint64(block[:8], uint64(i))
		got, err := f.WriteAt(block, i*int64(len(block)))
		if err != nil || got != len(block) {
			t.Fatalf("actual random write %d: %d %v", i, got, err)
		}
	}
	if got, err := f.WriteAt([]byte("overlap"), 19); err != nil || got != 7 {
		t.Fatalf("overlap %d %v", got, err)
	}
	if got, err := f.WriteAt([]byte("discard tail"), n); err != nil || got != 12 {
		t.Fatalf("tail %d %v", got, err)
	}
	if err := f.Truncate(n); err != nil {
		t.Fatal(err)
	}
	read := make([]byte, 7)
	if got, err := f.ReadAt(read, 19); err != nil || got != 7 || !bytes.Equal(read, []byte("overlap")) {
		t.Fatalf("actual random readback %q %d %v", read, got, err)
	}
	info, err := f.Stat()
	if err != nil || info.Size() != n {
		t.Fatalf("owned actual staged size %v %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(cache, "cloudsync-vfs-writes")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected helper spool: %v", err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("forbidden second generation"), 0); err == nil {
		t.Fatal("unqualified postpublication replacement accepted")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.OpenFile("payload.bin", os.O_WRONLY|os.O_TRUNC, 0600); err == nil {
		t.Fatal("unqualified existing target overwrite accepted")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "cloudsync-vfs-writes")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected helper recovery spool: %v", err)
	}
}
