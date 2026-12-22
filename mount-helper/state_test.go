package mount

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMsDurationClampsInt64Edge(t *testing.T) {
	const maxMs = int64(math.MaxInt64) / int64(time.Millisecond)
	if got := msDuration(1500); got != 1500*time.Millisecond {
		t.Fatalf("normal value: %v", got)
	}
	if got := msDuration(math.MaxInt64); got != time.Duration(maxMs)*time.Millisecond || got <= 0 {
		t.Fatalf("clamped value overflowed: %v", got)
	}
	if got := msDuration(maxMs); got != time.Duration(maxMs)*time.Millisecond {
		t.Fatalf("boundary value: %v", got)
	}
	if msDuration(0) != 0 || msDuration(-5) != 0 {
		t.Fatal("non-positive ms should map to zero")
	}
}

// TestRebuildStateFileKeepsOtherLiveMounts guards the state-ID filter: mount
// IDs are 16 hex characters without a hyphen, and unmounting one mount must not
// drop the other mounts from state.json.
func TestRebuildStateFileKeepsOtherLiveMounts(t *testing.T) {
	dir := t.TempDir()
	alive := func(mountpoint, remote string) map[string]any {
		return map[string]any{
			"mountpoint": mountpoint, "remote": remote, "backend": "local",
			"state": "mounted", "pid": os.Getpid(), "network_mode": true,
			"volname": "CloudSync", "read_only": false, "profile": "local",
			"cache_mode": "off", "error": nil,
		}
	}
	dead := map[string]any{
		"mountpoint": "W:", "remote": "local:C:\\gone", "backend": "local",
		"state": "mounted", "pid": 2147483000, "network_mode": true,
		"volname": "CloudSync", "read_only": false, "profile": "local",
		"cache_mode": "off", "error": nil,
	}
	ids := []string{"0123456789abcdef", "fedcba9876543210", "aaaaaaaaaaaaaaaa"}
	records := []map[string]any{alive("R:", "local:C:\\one"), alive("S:", "local:C:\\two"), dead}
	for i, rec := range records {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ids[i]+".json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Unrelated files must be ignored by the registry filter.
	_ = os.WriteFile(filepath.Join(dir, "notes.json"), []byte(`{"hello":"world"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"version":1,"mounts":[],"stale":[]}`), 0o600)

	removeState(dir, ids[0])
	var state struct {
		Version int              `json:"version"`
		Mounts  []map[string]any `json:"mounts"`
		Stale   []map[string]any `json:"stale"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("state.json was not rewritten: %v", err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("state.json invalid: %v", err)
	}
	if state.Version != 1 {
		t.Fatalf("unexpected version %d", state.Version)
	}
	if len(state.Mounts) != 1 || state.Mounts[0]["mountpoint"] != "S:" {
		t.Fatalf("expected the other live mount S: to survive, got %#v", state.Mounts)
	}
	if len(state.Stale) != 1 || state.Stale[0]["mountpoint"] != "W:" || state.Stale[0]["state"] != "stale" {
		t.Fatalf("expected dead record W: in stale, got %#v", state.Stale)
	}
	if _, err := os.Stat(filepath.Join(dir, ids[0]+".json")); !os.IsNotExist(err) {
		t.Fatalf("removed record still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ids[1]+".json")); err != nil {
		t.Fatalf("other live mount record was deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.json")); err != nil {
		t.Fatalf("unrelated json file should be untouched: %v", err)
	}
}
