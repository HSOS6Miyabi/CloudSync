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

// Same-source Rust + Go v2 raw O_TRUNC existing-file replacement acceptance.
// Covers Scenarios A (fresh + raw O_TRUNC same-inode), C (foreign refusal),
// and E (non-O_TRUNC/append/O_EXCL refusals + candidate hiding vs foreign prefix).
func TestOwnedMountBridgeRawReplaceReal(t *testing.T) {
	if os.Getenv("CLOUDSYNC_OWNED_VFS_FIXTURE") != "owned-local-raw-replace-v2" {
		t.Skip("explicit same-source Rust owned raw-replace v2 loopback fixture required")
	}
	endpoint, token := os.Getenv("CLOUDSYNC_OWNED_VFS_ENDPOINT"), os.Getenv("CLOUDSYNC_OWNED_VFS_TOKEN")
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") || len(token) < 16 {
		t.Fatal("missing owned loopback scope")
	}
	mib := int64(512)
	if raw := os.Getenv("CLOUDSYNC_OWNED_VFS_SIZE_MIB"); raw != "" {
		var parsed int64
		for _, ch := range raw {
			if ch < '0' || ch > '9' {
				t.Fatalf("invalid CLOUDSYNC_OWNED_VFS_SIZE_MIB %q", raw)
			}
			parsed = parsed*10 + int64(ch-'0')
		}
		if parsed > 0 {
			mib = parsed
		}
	}
	n := mib * 1024 * 1024
	backend, err := NewBridgeBackend(&helperConfig{Endpoint: endpoint, Token: token, OwnedRandomWrites: true, BackendName: "local"})
	if err != nil {
		t.Fatal(err)
	}
	if !backend.ownedExistingRawTruncate || backend.ownedPart <= 0 || backend.ownedPart > 4<<20 {
		t.Fatalf("expected v2 existing_raw_truncate capability, got existing=%v max_part=%d", backend.ownedExistingRawTruncate, backend.ownedPart)
	}
	cache := t.TempDir()
	v, err := NewVFS(backend, testEffective(CacheModeOff, cache))
	if err != nil {
		t.Fatal(err)
	}
	// Step 1: Publish fresh prior via production owned writes.
	f1, err := v.OpenFile("payload.bin", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1024*1024)
	for i := range block {
		block[i] = byte((i * 7) % 251)
	}
	for i := mib - 1; i >= 0; i-- {
		binary.LittleEndian.PutUint64(block[:8], uint64(i))
		got, err := f1.WriteAt(block, i*int64(len(block)))
		if err != nil || got != len(block) {
			t.Fatalf("prior write %d: %d %v", i, got, err)
		}
	}
	if got, err := f1.WriteAt([]byte("prior!"), 13); err != nil || got != 6 {
		t.Fatalf("prior overlap %d %v", got, err)
	}
	if err := f1.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "cloudsync-vfs-writes")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected helper spool after prior: %v", err)
	}

	// Step 2: Refusals (Scenario C & E) - non-O_TRUNC, append, O_EXCL, foreign file.
	if _, err := v.OpenFile("payload.bin", os.O_RDWR, 0600); err == nil {
		t.Fatal("existing non-O_TRUNC open unexpectedly succeeded")
	}
	if _, err := v.OpenFile("payload.bin", os.O_WRONLY|os.O_APPEND, 0600); err == nil {
		t.Fatal("existing O_APPEND open unexpectedly succeeded")
	}
	if _, err := v.OpenFile("payload.bin", os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0600); err == nil {
		t.Fatal("existing O_TRUNC|O_APPEND open unexpectedly succeeded")
	}
	if _, err := v.OpenFile("payload.bin", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("O_EXCL collision expected ErrExist, got %v", err)
	}
	if _, err := v.OpenFile("foreign.bin", os.O_WRONLY|os.O_TRUNC, 0600); err == nil {
		t.Fatal("foreign file without prior receipt unexpectedly accepted O_TRUNC")
	}

	// Step 3: Real O_TRUNC replacement of existing payload.bin.
	f2, err := v.OpenFile("payload.bin", os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("O_TRUNC existing raw replacement failed: %v", err)
	}
	if st, err := f2.Stat(); err != nil || st.Size() != 0 {
		t.Fatalf("O_TRUNC candidate must start empty, got size=%v err=%v", st, err)
	}
	// Verify foreign same-prefix file IS visible in list, while our real active candidate is HIDDEN.
	rootDir, err := v.OpenFile(".", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := rootDir.Readdir(-1)
	_ = rootDir.Close()
	if err != nil {
		t.Fatal(err)
	}
	foreignPrefix := ".cloudsync-localapply-stage-" + strings.Repeat("f", 64) + ".tmp"
	sawForeignPrefix := false
	for _, e := range ents {
		if e.Name() == foreignPrefix {
			sawForeignPrefix = true
			continue
		}
		if strings.HasPrefix(strings.ToLower(e.Name()), ".cloudsync-localapply-stage-") ||
			strings.HasPrefix(strings.ToLower(e.Name()), ".cloudsync-local-ingress-") {
			t.Fatalf("active owned candidate leaked into VFS listing: %s", e.Name())
		}
	}
	if !sawForeignPrefix {
		t.Fatalf("foreign same-prefix file %s was incorrectly hidden", foreignPrefix)
	}

	// Write different replacement content out-of-order backwards + overlap + tail + truncate.
	for i := range block {
		block[i] = byte((i*13 + 5) % 251)
	}
	for i := mib - 1; i >= 0; i-- {
		binary.LittleEndian.PutUint64(block[:8], uint64(i)^0x5a5a5a5a5a5a5a5a)
		got, err := f2.WriteAt(block, i*int64(len(block)))
		if err != nil || got != len(block) {
			t.Fatalf("replacement write %d: %d %v", i, got, err)
		}
	}
	if got, err := f2.WriteAt([]byte("newovlp"), 29); err != nil || got != 7 {
		t.Fatalf("replacement overlap %d %v", got, err)
	}
	if got, err := f2.WriteAt([]byte("tail-discard"), n); err != nil || got != 12 {
		t.Fatalf("replacement tail %d %v", got, err)
	}
	if err := f2.Truncate(n); err != nil {
		t.Fatal(err)
	}
	rb := make([]byte, 7)
	if got, err := f2.ReadAt(rb, 29); err != nil || got != 7 || !bytes.Equal(rb, []byte("newovlp")) {
		t.Fatalf("replacement mid-body readback %q %d %v", rb, got, err)
	}
	if err := f2.Sync(); err != nil {
		t.Fatalf("replacement sync/commit failed: %v", err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err := v.Stat("payload.bin"); err != nil || st.Size() != n {
		t.Fatalf("post-commit stat failed: %v %v", st, err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "cloudsync-vfs-writes")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected helper recovery spool after replacement: %v", err)
	}
}
