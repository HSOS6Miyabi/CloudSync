package mount

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMountBlake3IDs(t *testing.T) {
	info, err := os.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	// Same first 16 bytes and lowercase hex as the Rust direct-store bridge.
	if got := localEntry("abc", "abc", info).ID; got != "6437b3ac38465133ffb63b75273a8db5" {
		t.Fatalf("unexpected local ID %q", got)
	}
	for _, f := range []*fileInfo{{entry: Entry{ID: "abc"}, path: "ignored"}, {path: "abc"}} {
		if got := f.FileID(); got != 0x33514638acb33764 {
			t.Fatalf("unexpected file ID %x", got)
		}
	}
}

func TestLegacyStagingNameSurvivesDigestChange(t *testing.T) {
	root, cache := t.TempDir(), t.TempDir()
	b, err := NewLocalBackend(root, false)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cache, "cloudsync-vfs-writes")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// The legacy manifest owns the original path. Never recompute or replace it.
	path := filepath.Join(dir, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.tmp")
	if err := os.WriteFile(path, []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := recoveryManifest{Version: 1, Entries: []recoveryEntry{{Rel: "old", Root: b.Root(), Staging: path}}}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery.json"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	v, err := NewVFS(b, testEffective(CacheModeOff, cache))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "old")); err != nil || string(got) != "retained" {
		t.Fatalf("legacy recovery = %q, %v", got, err)
	}
}
