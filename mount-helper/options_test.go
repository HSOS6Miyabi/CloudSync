package mount

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Capability fixtures for the automatic tuning profiles. The cloud fixture
// deliberately leaves all proxy/streaming hints unset; the streaming fixtures
// cover both ways a streaming backend advertises itself.
var (
	optionsTestLocalCaps = Capabilities{
		Driver: "local", Name: "Local Disk",
		Local: true, RangeReads: true, RandomWrites: true,
	}
	optionsTestCloudCaps = Capabilities{
		Driver: "onedrive", Name: "OneDrive",
		RangeReads: true, RandomWrites: true,
	}
	optionsTestStreamingCaps = Capabilities{
		Driver: "streaming", Name: "Streaming",
		RangeReads: true, StreamingOnly: true, RandomWrites: true,
	}
	optionsTestNonRangeCaps = Capabilities{
		Driver: "legacy", Name: "Legacy",
		RangeReads: false, RandomWrites: true,
	}
	optionsTestGenericCaps = Capabilities{
		Driver: "webdav", Name: "WebDAV",
		RangeReads: true, ProxyOnly: true, RandomWrites: true,
	}
)

// allOptionsExplicitFlags lists every canonical flag name Options.Explicit
// documents. Each mount flag appears in exactly one place.
var allOptionsExplicitFlags = []string{
	"vfs-cache-mode", "vfs-cache-max-size", "vfs-cache-max-age", "vfs-cache-dir",
	"vfs-read-ahead", "vfs-read-chunk-size", "vfs-read-chunk-size-limit", "buffer-size",
	"dir-cache-time", "attr-timeout", "read-only", "network-mode", "volname", "debug",
}

func optionsDefaultCacheDir() string {
	return filepath.Join(os.TempDir(), "openlist-vfs")
}

// optionsBaseWant is the part of EffectiveOptions that every profile inherits
// from DefaultOptions.
func optionsBaseWant() EffectiveOptions {
	return EffectiveOptions{
		CacheDir:    optionsDefaultCacheDir(),
		NetworkMode: true,
		VolumeName:  "OpenList",
	}
}

func optionsLocalWant() EffectiveOptions {
	want := optionsBaseWant()
	want.Profile = "local"
	want.CacheMode = CacheModeOff
	want.ReadChunkSize = 256 << 10
	want.BufferSize = 256 << 10
	want.DirCacheTime = time.Second
	want.AttrTimeout = time.Second
	return want
}

func optionsCloudWant() EffectiveOptions {
	want := optionsBaseWant()
	want.Profile = "cloud"
	want.CacheMode = CacheModeFull
	want.CacheMaxSize = 10 << 30
	want.CacheMaxAge = 24 * time.Hour
	want.ReadAhead = 16 << 20
	want.ReadChunkSize = 4 << 20
	want.ReadChunkSizeLimit = 64 << 20
	want.BufferSize = 1 << 20
	want.DirCacheTime = time.Minute
	want.AttrTimeout = time.Second
	return want
}

func optionsStreamingWant() EffectiveOptions {
	want := optionsBaseWant()
	want.Profile = "streaming"
	want.CacheMode = CacheModeFull
	want.CacheMaxSize = 20 << 30
	want.CacheMaxAge = 24 * time.Hour
	want.ReadAhead = 32 << 20
	want.ReadChunkSize = 8 << 20
	want.ReadChunkSizeLimit = 256 << 20
	want.BufferSize = 1 << 20
	want.DirCacheTime = 5 * time.Minute
	want.AttrTimeout = time.Second
	return want
}

func optionsGenericWant() EffectiveOptions {
	want := optionsStreamingWant()
	want.Profile = "generic"
	return want
}

func optionsReadOnlyWant(want EffectiveOptions) EffectiveOptions {
	want.ReadOnly = true
	return want
}

func optionsResolveDefaults(t *testing.T, caps Capabilities) EffectiveOptions {
	t.Helper()
	eff, err := DefaultOptions().Resolve(caps)
	if err != nil {
		t.Fatalf("DefaultOptions().Resolve(%+v) returned error: %v", caps, err)
	}
	return eff
}

func optionsCheckEffective(t *testing.T, name string, got, want EffectiveOptions) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got: %+v\nwant: %+v", name, got, want)
	}
}

func optionsRequireError(t *testing.T, err error, substrings ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q, got nil", strings.Join(substrings, " / "))
	}
	for _, want := range substrings {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
}

func TestOptionsCacheModeConstants(t *testing.T) {
	cases := map[CacheMode]string{
		CacheModeAuto:    "auto",
		CacheModeOff:     "off",
		CacheModeMinimal: "minimal",
		CacheModeWrites:  "writes",
		CacheModeFull:    "full",
	}
	for mode, want := range cases {
		if string(mode) != want {
			t.Errorf("CacheMode constant %v = %q, want %q", mode, string(mode), want)
		}
	}
}

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()

	if !opts.NetworkMode {
		t.Error("DefaultOptions().NetworkMode = false, want true")
	}
	if opts.VolumeName != "OpenList" {
		t.Errorf("DefaultOptions().VolumeName = %q, want %q", opts.VolumeName, "OpenList")
	}
	if opts.CacheMode != CacheModeAuto {
		t.Errorf("DefaultOptions().CacheMode = %q, want %q", opts.CacheMode, CacheModeAuto)
	}
	wantDir := filepath.Join(os.TempDir(), "openlist-vfs")
	if opts.CacheDir != wantDir {
		t.Errorf("DefaultOptions().CacheDir = %q, want %q", opts.CacheDir, wantDir)
	}
	if filepath.Base(opts.CacheDir) != "openlist-vfs" {
		t.Errorf("DefaultOptions().CacheDir base = %q, want openlist-vfs", filepath.Base(opts.CacheDir))
	}
	if filepath.Dir(opts.CacheDir) != filepath.Clean(os.TempDir()) {
		t.Errorf("DefaultOptions().CacheDir parent = %q, want os.TempDir() %q", filepath.Dir(opts.CacheDir), os.TempDir())
	}
	if opts.MountPoint != "" || opts.Remote != "" {
		t.Errorf("DefaultOptions() should not prefill mount coordinates, got mountpoint %q remote %q", opts.MountPoint, opts.Remote)
	}
	if opts.ReadOnly || opts.Debug {
		t.Errorf("DefaultOptions() ReadOnly=%v Debug=%v, want both false", opts.ReadOnly, opts.Debug)
	}

	zeroFields := []struct {
		name  string
		value int64
	}{
		{"CacheMaxSize", opts.CacheMaxSize},
		{"ReadAhead", opts.ReadAhead},
		{"ReadChunkSize", opts.ReadChunkSize},
		{"ReadChunkSizeLimit", opts.ReadChunkSizeLimit},
		{"BufferSize", opts.BufferSize},
	}
	for _, field := range zeroFields {
		if field.value != 0 {
			t.Errorf("DefaultOptions().%s = %d, want zero (auto sentinel)", field.name, field.value)
		}
	}
	zeroDurations := []struct {
		name  string
		value time.Duration
	}{
		{"CacheMaxAge", opts.CacheMaxAge},
		{"DirCacheTime", opts.DirCacheTime},
		{"AttrTimeout", opts.AttrTimeout},
	}
	for _, field := range zeroDurations {
		if field.value != 0 {
			t.Errorf("DefaultOptions().%s = %s, want zero (auto sentinel)", field.name, field.value)
		}
	}
	if len(opts.Explicit) != 0 {
		t.Errorf("DefaultOptions().Explicit = %v, want nil or empty", opts.Explicit)
	}
	if err := opts.Validate(); err != nil {
		t.Errorf("DefaultOptions().Validate() = %v, want nil", err)
	}

	// Every default capability profile must resolve without further tuning.
	for name, caps := range map[string]Capabilities{
		"local":     optionsTestLocalCaps,
		"cloud":     optionsTestCloudCaps,
		"streaming": optionsTestStreamingCaps,
		"non-range": optionsTestNonRangeCaps,
		"generic":   optionsTestGenericCaps,
		"zero":      {},
	} {
		if _, err := opts.Resolve(caps); err != nil {
			t.Errorf("DefaultOptions().Resolve(%s caps) = %v, want nil", name, err)
		}
	}

	// DefaultOptions returns a fresh value each time: changing one result must
	// not leak into the next.
	changed := DefaultOptions()
	changed.CacheDir = "elsewhere"
	changed.NetworkMode = false
	changed.VolumeName = "Changed"
	again := DefaultOptions()
	if again.CacheDir != wantDir || !again.NetworkMode || again.VolumeName != "OpenList" {
		t.Errorf("DefaultOptions() leaks state between calls: %+v", again)
	}
}

func TestResolveAutoProfiles(t *testing.T) {
	cases := []struct {
		name string
		caps Capabilities
		want EffectiveOptions
	}{
		{
			name: "local backend",
			caps: optionsTestLocalCaps,
			want: optionsLocalWant(),
		},
		{
			// RangeReads is false in a zero-valued Capabilities, yet a local
			// backend is still local and must not be mistaken for streaming.
			name: "local backend with zero-valued range flag",
			caps: Capabilities{Local: true},
			want: optionsLocalWant(),
		},
		{
			name: "local read-only backend",
			caps: Capabilities{Driver: "local", Local: true, RangeReads: true, ReadOnly: true},
			want: optionsReadOnlyWant(optionsLocalWant()),
		},
		{
			name: "local wins over proxy and streaming hints",
			caps: Capabilities{Driver: "local", Local: true, StreamingOnly: true, ProxyOnly: true, RangeReads: true},
			want: optionsLocalWant(),
		},
		{
			name: "cloud range backend",
			caps: optionsTestCloudCaps,
			want: optionsCloudWant(),
		},
		{
			name: "cloud range backend without random writes",
			caps: Capabilities{Driver: "onedrive", RangeReads: true, RandomWrites: false},
			want: optionsCloudWant(),
		},
		{
			// OnlyIndices is not one of the generic hints; a range-capable
			// backend that only advertises indices still uses the cloud profile
			// unless StreamingOnly is also set.
			name: "cloud range backend with only-indices hint",
			caps: Capabilities{Driver: "indexed", RangeReads: true, OnlyIndices: true},
			want: optionsCloudWant(),
		},
		{
			name: "cloud read-only backend",
			caps: Capabilities{Driver: "onedrive", RangeReads: true, ReadOnly: true},
			want: optionsReadOnlyWant(optionsCloudWant()),
		},
		{
			name: "streaming-only backend",
			caps: optionsTestStreamingCaps,
			want: optionsStreamingWant(),
		},
		{
			name: "backend without range reads",
			caps: optionsTestNonRangeCaps,
			want: optionsStreamingWant(),
		},
		{
			name: "zero capabilities fall back to streaming",
			caps: Capabilities{},
			want: optionsStreamingWant(),
		},
		{
			name: "streaming wins over proxy hint",
			caps: Capabilities{Driver: "streaming", RangeReads: true, StreamingOnly: true, ProxyOnly: true},
			want: optionsStreamingWant(),
		},
		{
			name: "non-range wins over proxy hint",
			caps: Capabilities{Driver: "legacy", RangeReads: false, PreferProxy: true, NoCache: true},
			want: optionsStreamingWant(),
		},
		{
			name: "generic proxy-only backend",
			caps: optionsTestGenericCaps,
			want: optionsGenericWant(),
		},
		{
			name: "generic prefer-proxy backend",
			caps: Capabilities{Driver: "webdav", RangeReads: true, PreferProxy: true},
			want: optionsGenericWant(),
		},
		{
			name: "generic no-cache backend",
			caps: Capabilities{Driver: "webdav", RangeReads: true, NoCache: true},
			want: optionsGenericWant(),
		},
		{
			name: "generic read-only backend",
			caps: Capabilities{Driver: "webdav", RangeReads: true, PreferProxy: true, ReadOnly: true},
			want: optionsReadOnlyWant(optionsGenericWant()),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			got, err := opts.Resolve(tc.caps)
			if err != nil {
				t.Fatalf("Resolve returned error: %v", err)
			}
			optionsCheckEffective(t, tc.name, got, tc.want)
		})
	}
}

func TestAutoProfileTuningRelations(t *testing.T) {
	local := optionsResolveDefaults(t, optionsTestLocalCaps)
	cloud := optionsResolveDefaults(t, optionsTestCloudCaps)
	streaming := optionsResolveDefaults(t, optionsTestStreamingCaps)
	generic := optionsResolveDefaults(t, optionsTestGenericCaps)

	// Local: no disk cache, no prefetch, no chunk growth, small reads and
	// buffers, and short metadata TTLs.
	for name, value := range map[string]int64{
		"CacheMaxSize":       local.CacheMaxSize,
		"CacheMaxAge":        int64(local.CacheMaxAge),
		"ReadAhead":          local.ReadAhead,
		"ReadChunkSizeLimit": local.ReadChunkSizeLimit,
	} {
		if value != 0 {
			t.Errorf("local.%s = %d, want 0 (disabled/unlimited)", name, value)
		}
	}
	if local.CacheMode != CacheModeOff {
		t.Errorf("local.CacheMode = %q, want %q", local.CacheMode, CacheModeOff)
	}
	if local.ReadChunkSize <= 0 || local.ReadChunkSize > 1<<20 {
		t.Errorf("local.ReadChunkSize = %d, want a small positive chunk (<= 1 MiB)", local.ReadChunkSize)
	}
	if local.BufferSize <= 0 || local.BufferSize > 1<<20 {
		t.Errorf("local.BufferSize = %d, want a small positive buffer (<= 1 MiB)", local.BufferSize)
	}
	if local.DirCacheTime <= 0 || local.DirCacheTime > 5*time.Second {
		t.Errorf("local.DirCacheTime = %s, want a short positive TTL (<= 5s)", local.DirCacheTime)
	}
	if local.AttrTimeout <= 0 || local.AttrTimeout > time.Second {
		t.Errorf("local.AttrTimeout = %s, want a low positive timeout (<= 1s)", local.AttrTimeout)
	}
	if local.CacheDir != optionsDefaultCacheDir() {
		t.Errorf("local.CacheDir = %q, want %q", local.CacheDir, optionsDefaultCacheDir())
	}

	// Cloud, streaming and generic all keep a bounded full disk cache with
	// sane limits and TTLs.
	for name, eff := range map[string]EffectiveOptions{
		"cloud":     cloud,
		"streaming": streaming,
		"generic":   generic,
	} {
		if eff.CacheMode != CacheModeFull {
			t.Errorf("%s.CacheMode = %q, want %q", name, eff.CacheMode, CacheModeFull)
		}
		if eff.CacheDir == "" {
			t.Errorf("%s.CacheDir is empty for a disk-caching profile", name)
		}
		if eff.CacheMaxSize <= 0 {
			t.Errorf("%s.CacheMaxSize = %d, want a positive bound", name, eff.CacheMaxSize)
		}
		if eff.CacheMaxAge <= 0 {
			t.Errorf("%s.CacheMaxAge = %s, want a positive bound", name, eff.CacheMaxAge)
		}
		if eff.ReadChunkSize <= 0 {
			t.Errorf("%s.ReadChunkSize = %d, want positive", name, eff.ReadChunkSize)
		}
		if eff.ReadChunkSizeLimit <= eff.ReadChunkSize {
			t.Errorf("%s.ReadChunkSizeLimit = %d, want above ReadChunkSize %d", name, eff.ReadChunkSizeLimit, eff.ReadChunkSize)
		}
		if eff.ReadAhead <= 0 {
			t.Errorf("%s.ReadAhead = %d, want positive prefetch", name, eff.ReadAhead)
		}
		if eff.BufferSize <= 0 {
			t.Errorf("%s.BufferSize = %d, want positive", name, eff.BufferSize)
		}
		if eff.DirCacheTime <= 0 || eff.AttrTimeout <= 0 {
			t.Errorf("%s metadata TTLs = %s/%s, want positive", name, eff.DirCacheTime, eff.AttrTimeout)
		}
		if eff.AttrTimeout > time.Second {
			t.Errorf("%s.AttrTimeout = %s, want low (<= 1s)", name, eff.AttrTimeout)
		}
	}

	// Ordering: local reads are smallest, cloud is moderate, streaming is
	// largest; metadata TTLs grow in the same direction; cloud stays about a
	// minute and uses less cache than streaming.
	if !(local.ReadChunkSize < cloud.ReadChunkSize && cloud.ReadChunkSize < streaming.ReadChunkSize) {
		t.Errorf("read chunk sizes not ordered local < cloud < streaming: %d, %d, %d",
			local.ReadChunkSize, cloud.ReadChunkSize, streaming.ReadChunkSize)
	}
	if !(local.ReadAhead < cloud.ReadAhead && cloud.ReadAhead < streaming.ReadAhead) {
		t.Errorf("read-ahead not ordered local < cloud < streaming: %d, %d, %d",
			local.ReadAhead, cloud.ReadAhead, streaming.ReadAhead)
	}
	if !(local.BufferSize <= cloud.BufferSize && cloud.BufferSize == streaming.BufferSize) {
		t.Errorf("buffer sizes not ordered local <= cloud == streaming: %d, %d, %d",
			local.BufferSize, cloud.BufferSize, streaming.BufferSize)
	}
	if !(local.DirCacheTime < cloud.DirCacheTime && cloud.DirCacheTime < streaming.DirCacheTime) {
		t.Errorf("dir cache TTLs not ordered local < cloud < streaming: %s, %s, %s",
			local.DirCacheTime, cloud.DirCacheTime, streaming.DirCacheTime)
	}
	if cloud.DirCacheTime < 30*time.Second || cloud.DirCacheTime > 2*time.Minute {
		t.Errorf("cloud.DirCacheTime = %s, want about one minute", cloud.DirCacheTime)
	}
	if !(cloud.ReadChunkSizeLimit < streaming.ReadChunkSizeLimit) {
		t.Errorf("chunk limits not ordered cloud < streaming: %d, %d", cloud.ReadChunkSizeLimit, streaming.ReadChunkSizeLimit)
	}
	if !(cloud.CacheMaxSize < streaming.CacheMaxSize) {
		t.Errorf("cache bounds not ordered cloud < streaming: %d, %d", cloud.CacheMaxSize, streaming.CacheMaxSize)
	}

	// Generic is the streaming-like full-cache profile under another name.
	genericLikeStreaming := generic
	genericLikeStreaming.Profile = streaming.Profile
	if genericLikeStreaming != streaming {
		t.Errorf("generic profile should share streaming tuning:\n generic: %+v\nstreaming: %+v", generic, streaming)
	}
}

func TestResolveExplicitOverrides(t *testing.T) {
	customDir := filepath.Join(t.TempDir(), "custom-vfs-cache")
	opts := DefaultOptions()
	opts.CacheMode = CacheModeWrites
	opts.CacheDir = customDir
	opts.CacheMaxSize = 2 << 30
	opts.CacheMaxAge = 3 * time.Hour
	opts.ReadAhead = 2 << 20
	opts.ReadChunkSize = 1 << 20
	opts.ReadChunkSizeLimit = 3 << 20
	opts.BufferSize = 64 << 10
	opts.DirCacheTime = 7 * time.Second
	opts.AttrTimeout = 250 * time.Millisecond
	opts.ReadOnly = true
	opts.NetworkMode = false
	opts.VolumeName = "My Volume"
	opts.Debug = true
	opts.Explicit = make(map[string]bool, len(allOptionsExplicitFlags))
	for _, name := range allOptionsExplicitFlags {
		opts.Explicit[name] = true
	}

	got, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error for all-explicit options: %v", err)
	}
	want := EffectiveOptions{
		CacheMode:          CacheModeWrites,
		CacheDir:           customDir,
		CacheMaxSize:       2 << 30,
		CacheMaxAge:        3 * time.Hour,
		ReadAhead:          2 << 20,
		ReadChunkSize:      1 << 20,
		ReadChunkSizeLimit: 3 << 20,
		BufferSize:         64 << 10,
		DirCacheTime:       7 * time.Second,
		AttrTimeout:        250 * time.Millisecond,
		ReadOnly:           true,
		NetworkMode:        false,
		VolumeName:         "My Volume",
		Debug:              true,
		Profile:            "cloud",
	}
	optionsCheckEffective(t, "all fields explicit", got, want)

	// Explicit overrides do not change the informational profile name, and
	// applying the same overrides on a local backend keeps the local profile.
	opts.CacheMode = CacheModeFull
	opts.ReadChunkSize = 512 << 10
	opts.ReadChunkSizeLimit = 0
	gotLocal, err := opts.Resolve(optionsTestLocalCaps)
	if err != nil {
		t.Fatalf("Resolve(local) returned error for explicit overrides: %v", err)
	}
	if gotLocal.Profile != "local" {
		t.Errorf("explicit overrides changed Profile to %q, want local", gotLocal.Profile)
	}
	if gotLocal.CacheMode != CacheModeFull {
		t.Errorf("explicit full cache mode on local = %q, want full", gotLocal.CacheMode)
	}
	if gotLocal.ReadAhead != 2<<20 || gotLocal.BufferSize != 64<<10 || gotLocal.CacheDir != customDir {
		t.Errorf("explicit overrides not applied on local: %+v", gotLocal)
	}
}

func TestResolveIgnoresNonExplicitFields(t *testing.T) {
	// Every auto-tunable field holds a deliberately bogus value, including an
	// inconsistent chunk limit. With a nil Explicit map none of them may
	// influence Resolve: the automatic profile wins.
	opts := DefaultOptions()
	opts.CacheMode = CacheModeAuto
	opts.CacheDir = filepath.Join(t.TempDir(), "ignored")
	opts.CacheMaxSize = 12345
	opts.CacheMaxAge = 3 * time.Hour
	opts.ReadAhead = 12345
	opts.ReadChunkSize = 32 << 20
	opts.ReadChunkSizeLimit = 1 << 20
	opts.BufferSize = 12345
	opts.DirCacheTime = 3 * time.Hour
	opts.AttrTimeout = 3 * time.Hour

	gotLocal, err := opts.Resolve(optionsTestLocalCaps)
	if err != nil {
		t.Fatalf("Resolve(local) with non-explicit values returned error: %v", err)
	}
	optionsCheckEffective(t, "non-explicit values ignored on local", gotLocal, optionsLocalWant())

	gotCloud, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve(cloud) with non-explicit values returned error: %v", err)
	}
	optionsCheckEffective(t, "non-explicit values ignored on cloud", gotCloud, optionsCloudWant())

	// Only the one explicitly named field is taken from Options; neighbouring
	// non-explicit fields keep the profile values.
	opts = DefaultOptions()
	opts.ReadAhead = 5 << 20
	opts.CacheMaxSize = 99
	opts.ReadChunkSize = 16 << 20
	opts.Explicit = map[string]bool{"vfs-read-ahead": true}
	gotCloud, err = opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve(cloud) with one explicit field returned error: %v", err)
	}
	wantCloud := optionsCloudWant()
	wantCloud.ReadAhead = 5 << 20
	optionsCheckEffective(t, "only explicit field overrides", gotCloud, wantCloud)

	// A false map entry means "not set", and unknown flag names are ignored.
	opts = DefaultOptions()
	opts.ReadAhead = 5 << 20
	opts.BufferSize = 2 << 20
	opts.Explicit = map[string]bool{
		"vfs-read-ahead":   false,
		"some-future-flag": true,
	}
	gotCloud, err = opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve(cloud) with false/unknown explicit entries returned error: %v", err)
	}
	optionsCheckEffective(t, "false and unknown explicit entries ignored", gotCloud, optionsCloudWant())
}

func TestResolveCacheModeAppliesWithoutExplicitMarker(t *testing.T) {
	// CacheMode's auto sentinel is "auto" (or empty), not zero-meaning-unset.
	// A concrete non-auto mode therefore selects that mode even when the map
	// does not list vfs-cache-mode; the other tuning fields still come from
	// the automatic profile.
	opts := DefaultOptions()
	opts.CacheMode = CacheModeWrites
	gotCloud, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve(cloud) returned error: %v", err)
	}
	wantCloud := optionsCloudWant()
	wantCloud.CacheMode = CacheModeWrites
	optionsCheckEffective(t, "non-auto cache mode without explicit marker on cloud", gotCloud, wantCloud)

	gotLocal, err := opts.Resolve(optionsTestLocalCaps)
	if err != nil {
		t.Fatalf("Resolve(local) returned error: %v", err)
	}
	wantLocal := optionsLocalWant()
	wantLocal.CacheMode = CacheModeWrites
	optionsCheckEffective(t, "non-auto cache mode without explicit marker on local", gotLocal, wantLocal)

	opts = DefaultOptions()
	opts.CacheMode = CacheModeOff
	for name, caps := range map[string]Capabilities{
		"streaming": optionsTestStreamingCaps,
		"non-range": optionsTestNonRangeCaps,
	} {
		if _, err := opts.Resolve(caps); err == nil {
			t.Errorf("Resolve(%s) = nil error for non-explicit off mode on a non-range backend", name)
		}
	}
}

func TestResolveExplicitZeroValues(t *testing.T) {
	// Zero is a meaningful explicit value for these fields: unlimited cache,
	// never expire, disabled prefetch/buffer/metadata caches, unlimited chunk
	// growth. The read chunk size itself must stay positive.
	opts := DefaultOptions()
	opts.ReadAhead = 0
	opts.CacheMaxSize = 0
	opts.CacheMaxAge = 0
	opts.DirCacheTime = 0
	opts.AttrTimeout = 0
	opts.BufferSize = 0
	opts.ReadChunkSizeLimit = 0
	opts.Explicit = map[string]bool{
		"vfs-read-ahead":            true,
		"vfs-cache-max-size":        true,
		"vfs-cache-max-age":         true,
		"dir-cache-time":            true,
		"attr-timeout":              true,
		"buffer-size":               true,
		"vfs-read-chunk-size-limit": true,
	}
	got, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error for explicit zeros: %v", err)
	}
	want := optionsCloudWant()
	want.ReadAhead = 0
	want.CacheMaxSize = 0
	want.CacheMaxAge = 0
	want.DirCacheTime = 0
	want.AttrTimeout = 0
	want.BufferSize = 0
	want.ReadChunkSizeLimit = 0
	// ReadChunkSize was not explicit and keeps the cloud profile value.
	optionsCheckEffective(t, "explicit zeros on cloud", got, want)

	// An explicit limit of 0 means unlimited and permits a chunk size above
	// the profile's bounded limit.
	opts = DefaultOptions()
	opts.ReadChunkSize = 128 << 20
	opts.ReadChunkSizeLimit = 0
	opts.Explicit = map[string]bool{
		"vfs-read-chunk-size":       true,
		"vfs-read-chunk-size-limit": true,
	}
	got, err = opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error for explicit zero limit: %v", err)
	}
	want = optionsCloudWant()
	want.ReadChunkSize = 128 << 20
	want.ReadChunkSizeLimit = 0
	optionsCheckEffective(t, "explicit zero chunk limit is unlimited", got, want)

	// Explicit zeros override a non-zero profile value on local too.
	opts = DefaultOptions()
	opts.ReadAhead = 0
	opts.BufferSize = 0
	opts.Explicit = map[string]bool{
		"vfs-read-ahead": true,
		"buffer-size":    true,
	}
	got, err = opts.Resolve(optionsTestLocalCaps)
	if err != nil {
		t.Fatalf("Resolve(local) returned error for explicit zero buffer: %v", err)
	}
	want = optionsLocalWant()
	want.BufferSize = 0
	optionsCheckEffective(t, "explicit zero buffer on local", got, want)
}

func TestResolveExplicitCacheModes(t *testing.T) {
	cases := []struct {
		name     string
		mode     CacheMode
		explicit bool
		caps     Capabilities
		want     EffectiveOptions
	}{
		{
			name: "off stays off on local", mode: CacheModeOff, explicit: true,
			caps: optionsTestLocalCaps, want: optionsLocalWant(),
		},
		{
			name: "off is allowed on range-capable cloud", mode: CacheModeOff, explicit: true,
			caps: optionsTestCloudCaps, want: func() EffectiveOptions {
				w := optionsCloudWant()
				w.CacheMode = CacheModeOff
				return w
			}(),
		},
		{
			name: "off is allowed on range-capable generic", mode: CacheModeOff, explicit: true,
			caps: optionsTestGenericCaps, want: func() EffectiveOptions {
				w := optionsGenericWant()
				w.CacheMode = CacheModeOff
				return w
			}(),
		},
		{
			name: "minimal overrides cloud auto", mode: CacheModeMinimal, explicit: true,
			caps: optionsTestCloudCaps, want: func() EffectiveOptions {
				w := optionsCloudWant()
				w.CacheMode = CacheModeMinimal
				return w
			}(),
		},
		{
			name: "writes overrides cloud auto", mode: CacheModeWrites, explicit: true,
			caps: optionsTestCloudCaps, want: func() EffectiveOptions {
				w := optionsCloudWant()
				w.CacheMode = CacheModeWrites
				return w
			}(),
		},
		{
			// Only off is rejected for non-range backends; an explicit
			// write-oriented mode is honored.
			name: "writes is honored on streaming", mode: CacheModeWrites, explicit: true,
			caps: optionsTestStreamingCaps, want: func() EffectiveOptions {
				w := optionsStreamingWant()
				w.CacheMode = CacheModeWrites
				return w
			}(),
		},
		{
			name: "minimal is honored on non-range backend", mode: CacheModeMinimal, explicit: true,
			caps: optionsTestNonRangeCaps, want: func() EffectiveOptions {
				w := optionsStreamingWant()
				w.CacheMode = CacheModeMinimal
				return w
			}(),
		},
		{
			name: "full overrides local auto", mode: CacheModeFull, explicit: true,
			caps: optionsTestLocalCaps, want: func() EffectiveOptions {
				w := optionsLocalWant()
				w.CacheMode = CacheModeFull
				return w
			}(),
		},
		{
			name: "auto explicit is automatic", mode: CacheModeAuto, explicit: true,
			caps: optionsTestCloudCaps, want: optionsCloudWant(),
		},
		{
			name: "empty mode with explicit flag is auto", mode: "", explicit: true,
			caps: optionsTestCloudCaps, want: optionsCloudWant(),
		},
		{
			name: "empty mode without explicit flag is auto", mode: "", explicit: false,
			caps: optionsTestCloudCaps, want: optionsCloudWant(),
		},
		{
			name: "mode is case and whitespace normalized", mode: "  FuLl ", explicit: true,
			caps: optionsTestCloudCaps, want: optionsCloudWant(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			opts.CacheMode = tc.mode
			opts.Explicit = map[string]bool{"vfs-cache-mode": tc.explicit}
			got, err := opts.Resolve(tc.caps)
			if err != nil {
				t.Fatalf("Resolve returned error: %v", err)
			}
			want := tc.want
			optionsCheckEffective(t, tc.name, got, want)
		})
	}
}

func TestResolveExplicitOffKeepsReportedValues(t *testing.T) {
	// Explicit cache limits are reported even when caching is effectively
	// off; the VFS simply ignores them then. They must not be rejected.
	opts := DefaultOptions()
	opts.CacheMode = CacheModeOff
	opts.CacheMaxSize = 5 << 30
	opts.CacheMaxAge = 6 * time.Hour
	opts.ReadAhead = 4 << 20
	opts.Explicit = map[string]bool{
		"vfs-cache-mode":     true,
		"vfs-cache-max-size": true,
		"vfs-cache-max-age":  true,
		"vfs-read-ahead":     true,
	}
	got, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error for explicit cache limits with off mode: %v", err)
	}
	want := optionsCloudWant()
	want.CacheMode = CacheModeOff
	want.CacheMaxSize = 5 << 30
	want.CacheMaxAge = 6 * time.Hour
	want.ReadAhead = 4 << 20
	optionsCheckEffective(t, "explicit limits reported with off mode", got, want)

	// Auto mode on a local backend resolves to off; explicit limits are still
	// accepted and reported.
	opts = DefaultOptions()
	opts.CacheMaxSize = 1 << 20
	opts.CacheMaxAge = time.Hour
	opts.Explicit = map[string]bool{
		"vfs-cache-max-size": true,
		"vfs-cache-max-age":  true,
	}
	got, err = opts.Resolve(optionsTestLocalCaps)
	if err != nil {
		t.Fatalf("Resolve(local) returned error for explicit cache limits: %v", err)
	}
	want = optionsLocalWant()
	want.CacheMaxSize = 1 << 20
	want.CacheMaxAge = time.Hour
	optionsCheckEffective(t, "explicit limits reported on local off profile", got, want)
}

func TestResolveZeroValueOptions(t *testing.T) {
	// Resolve does not require DefaultOptions: missing profile fields fall
	// back to their defaults (volume label, cache dir), while ordinary
	// non-auto fields simply carry the zero value they were given.
	got, err := (Options{}).Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Options{}.Resolve(cloud) returned error: %v", err)
	}
	want := optionsCloudWant()
	want.NetworkMode = false // zero value; DefaultOptions is what sets true.
	optionsCheckEffective(t, "zero Options on cloud", got, want)

	got, err = (Options{}).Resolve(optionsTestLocalCaps)
	if err != nil {
		t.Fatalf("Options{}.Resolve(local) returned error: %v", err)
	}
	want = optionsLocalWant()
	want.NetworkMode = false
	optionsCheckEffective(t, "zero Options on local", got, want)

	got, err = (Options{Explicit: map[string]bool{}}).Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Options{Explicit: {}}.Resolve(cloud) returned error: %v", err)
	}
	want = optionsCloudWant()
	want.NetworkMode = false
	optionsCheckEffective(t, "empty Explicit map behaves like nil", got, want)
}

func TestResolveReadOnly(t *testing.T) {
	t.Run("read-only capabilities force ReadOnly for every profile", func(t *testing.T) {
		cases := []struct {
			name string
			caps Capabilities
			want EffectiveOptions
		}{
			{
				name: "local",
				caps: Capabilities{Driver: "local", Local: true, RangeReads: true, ReadOnly: true},
				want: optionsReadOnlyWant(optionsLocalWant()),
			},
			{
				name: "cloud",
				caps: Capabilities{Driver: "onedrive", RangeReads: true, ReadOnly: true},
				want: optionsReadOnlyWant(optionsCloudWant()),
			},
			{
				name: "streaming",
				caps: Capabilities{Driver: "streaming", RangeReads: true, StreamingOnly: true, ReadOnly: true},
				want: optionsReadOnlyWant(optionsStreamingWant()),
			},
			{
				name: "generic",
				caps: Capabilities{Driver: "webdav", RangeReads: true, PreferProxy: true, ReadOnly: true},
				want: optionsReadOnlyWant(optionsGenericWant()),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := DefaultOptions().Resolve(tc.caps)
				if err != nil {
					t.Fatalf("Resolve returned error: %v", err)
				}
				optionsCheckEffective(t, tc.name, got, tc.want)
			})
		}
	})

	t.Run("explicit read-only forces ReadOnly", func(t *testing.T) {
		opts := DefaultOptions()
		opts.ReadOnly = true
		opts.Explicit = map[string]bool{"read-only": true}
		got, err := opts.Resolve(optionsTestCloudCaps)
		if err != nil {
			t.Fatalf("Resolve returned error: %v", err)
		}
		optionsCheckEffective(t, "explicit read-only", got, optionsReadOnlyWant(optionsCloudWant()))
	})

	t.Run("explicit read-only false cannot override a read-only backend", func(t *testing.T) {
		opts := DefaultOptions()
		opts.ReadOnly = false
		opts.Explicit = map[string]bool{"read-only": true}
		caps := optionsTestCloudCaps
		caps.ReadOnly = true
		got, err := opts.Resolve(caps)
		if err != nil {
			t.Fatalf("Resolve returned error: %v", err)
		}
		optionsCheckEffective(t, "explicit read-only false", got, optionsReadOnlyWant(optionsCloudWant()))
	})

	t.Run("writable backend stays writable", func(t *testing.T) {
		got, err := DefaultOptions().Resolve(optionsTestCloudCaps)
		if err != nil {
			t.Fatalf("Resolve returned error: %v", err)
		}
		if got.ReadOnly {
			t.Errorf("ReadOnly = true for writable caps: %+v", got)
		}
		optionsCheckEffective(t, "writable cloud", got, optionsCloudWant())
	})

	t.Run("read-only backend keeps the explicit cache mode", func(t *testing.T) {
		opts := DefaultOptions()
		opts.CacheMode = CacheModeWrites
		opts.Explicit = map[string]bool{"vfs-cache-mode": true}
		caps := optionsTestCloudCaps
		caps.ReadOnly = true
		got, err := opts.Resolve(caps)
		if err != nil {
			t.Fatalf("Resolve returned error for read-only backend with writes mode: %v", err)
		}
		want := optionsReadOnlyWant(optionsCloudWant())
		want.CacheMode = CacheModeWrites
		optionsCheckEffective(t, "read-only with explicit writes", got, want)
	})

	t.Run("auto stays full for a read-only cloud backend", func(t *testing.T) {
		caps := optionsTestCloudCaps
		caps.ReadOnly = true
		got, err := DefaultOptions().Resolve(caps)
		if err != nil {
			t.Fatalf("Resolve returned error: %v", err)
		}
		if got.CacheMode != CacheModeFull {
			t.Errorf("auto read-only cloud CacheMode = %q, want full so reads are still cached", got.CacheMode)
		}
	})
}

func TestResolveVolumeNameAndMountFields(t *testing.T) {
	// DefaultOptions defaults are carried through unchanged.
	got, err := DefaultOptions().Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	if got.VolumeName != "OpenList" || !got.NetworkMode || got.Debug {
		t.Errorf("defaults not preserved: VolumeName=%q NetworkMode=%v Debug=%v", got.VolumeName, got.NetworkMode, got.Debug)
	}

	// Explicit mount-related fields are carried over; surrounding whitespace
	// is trimmed from the volume label.
	opts := DefaultOptions()
	opts.VolumeName = "  Custom Label  "
	opts.NetworkMode = false
	opts.Debug = true
	opts.Explicit = map[string]bool{"volname": true, "network-mode": true, "debug": true}
	got, err = opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	if got.VolumeName != "Custom Label" {
		t.Errorf("VolumeName = %q, want %q", got.VolumeName, "Custom Label")
	}
	if got.NetworkMode {
		t.Error("NetworkMode = true, want false")
	}
	if !got.Debug {
		t.Error("Debug = false, want true")
	}

	// An explicit empty or blank volume label falls back to the default.
	for _, name := range []string{"", "   ", "\t"} {
		opts = DefaultOptions()
		opts.VolumeName = name
		opts.Explicit = map[string]bool{"volname": true}
		got, err = opts.Resolve(optionsTestCloudCaps)
		if err != nil {
			t.Fatalf("Resolve returned error for blank volume label %q: %v", name, err)
		}
		if got.VolumeName != "OpenList" {
			t.Errorf("VolumeName for blank %q = %q, want OpenList", name, got.VolumeName)
		}
	}

	// A NUL byte cannot be passed to WinFsp's UTF-16 label conversion.
	opts = DefaultOptions()
	opts.VolumeName = "bad\x00label"
	_, err = opts.Resolve(optionsTestCloudCaps)
	optionsRequireError(t, err, "volname")
	if err := opts.Validate(); err == nil {
		t.Error("Validate() = nil for a volume label containing NUL")
	}
}

func TestResolveRejectsInvalidCacheModes(t *testing.T) {
	for _, mode := range []CacheMode{"bogus", "invalid", "disabled", "none", "cached"} {
		t.Run(string(mode), func(t *testing.T) {
			opts := DefaultOptions()
			opts.CacheMode = mode
			opts.Explicit = map[string]bool{"vfs-cache-mode": true}

			got, err := opts.Resolve(optionsTestCloudCaps)
			optionsRequireError(t, err, "vfs-cache-mode", string(mode))
			optionsCheckEffective(t, "EffectiveOptions on error", got, EffectiveOptions{})
			if err := opts.Validate(); err == nil {
				t.Error("Validate() = nil for an invalid cache mode")
			}
		})
	}
}

func TestResolveRejectsNegativeValues(t *testing.T) {
	cases := []struct {
		name   string
		flag   string
		mutate func(*Options)
	}{
		{
			name: "negative cache max size", flag: "vfs-cache-max-size",
			mutate: func(o *Options) { o.CacheMaxSize = -1 },
		},
		{
			name: "negative cache max age", flag: "vfs-cache-max-age",
			mutate: func(o *Options) { o.CacheMaxAge = -time.Second },
		},
		{
			name: "negative read ahead", flag: "vfs-read-ahead",
			mutate: func(o *Options) { o.ReadAhead = -1 },
		},
		{
			name: "negative read chunk size", flag: "vfs-read-chunk-size",
			mutate: func(o *Options) { o.ReadChunkSize = -1 },
		},
		{
			name: "negative read chunk size limit", flag: "vfs-read-chunk-size-limit",
			mutate: func(o *Options) { o.ReadChunkSizeLimit = -1 },
		},
		{
			name: "negative buffer size", flag: "buffer-size",
			mutate: func(o *Options) { o.BufferSize = -1 },
		},
		{
			name: "negative dir cache time", flag: "dir-cache-time",
			mutate: func(o *Options) { o.DirCacheTime = -time.Millisecond },
		},
		{
			name: "negative attr timeout", flag: "attr-timeout",
			mutate: func(o *Options) { o.AttrTimeout = -time.Millisecond },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Negative values are invalid whether or not the field is marked
			// explicit.
			for _, explicit := range []bool{false, true} {
				opts := DefaultOptions()
				tc.mutate(&opts)
				if explicit {
					opts.Explicit = map[string]bool{tc.flag: true}
				}
				for capsName, caps := range map[string]Capabilities{
					"cloud":     optionsTestCloudCaps,
					"local":     optionsTestLocalCaps,
					"streaming": optionsTestStreamingCaps,
				} {
					got, err := opts.Resolve(caps)
					optionsRequireError(t, err, tc.flag)
					optionsCheckEffective(t, "EffectiveOptions on error", got, EffectiveOptions{})
					_ = capsName
				}
				if err := opts.Validate(); err == nil {
					t.Errorf("Validate() = nil for %s (explicit=%v)", tc.name, explicit)
				}
			}
		})
	}
}

func TestResolveRejectsExplicitZeroReadChunkSize(t *testing.T) {
	// Only an explicit vfs-read-chunk-size=0 is invalid; the zero auto
	// sentinel without the explicit marker must keep working.
	for _, caps := range []Capabilities{optionsTestCloudCaps, optionsTestLocalCaps, optionsTestStreamingCaps} {
		opts := DefaultOptions()
		opts.ReadChunkSize = 0
		opts.Explicit = map[string]bool{"vfs-read-chunk-size": true}
		_, err := opts.Resolve(caps)
		optionsRequireError(t, err, "vfs-read-chunk-size", "greater than 0")
		if err := opts.Validate(); err == nil {
			t.Errorf("Validate() = nil for explicit zero read chunk size with caps %+v", caps)
		}
	}

	// The same invalid explicit zero is caught even when the cache is off.
	opts := DefaultOptions()
	opts.CacheMode = CacheModeOff
	opts.ReadChunkSize = 0
	opts.Explicit = map[string]bool{"vfs-read-chunk-size": true, "vfs-cache-mode": true}
	_, err := opts.Resolve(optionsTestCloudCaps)
	optionsRequireError(t, err, "vfs-read-chunk-size", "greater than 0")

	// An explicit zero limit is fine: it means unlimited.
	opts = DefaultOptions()
	opts.ReadChunkSizeLimit = 0
	opts.Explicit = map[string]bool{"vfs-read-chunk-size-limit": true}
	if _, err := opts.Resolve(optionsTestCloudCaps); err != nil {
		t.Errorf("Resolve returned error for explicit zero chunk limit: %v", err)
	}
}

func TestResolveReadChunkSizeLimit(t *testing.T) {
	explicit := func(names ...string) map[string]bool {
		m := make(map[string]bool, len(names))
		for _, name := range names {
			m[name] = true
		}
		return m
	}

	valid := []struct {
		name   string
		caps   Capabilities
		mutate func(*Options)
	}{
		{
			name: "cloud explicit limit above automatic chunk",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 8 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "cloud explicit limit equals automatic chunk",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 4 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "cloud explicit chunk below automatic limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 1 << 20
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
		{
			name: "cloud explicit chunk equals automatic limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 64 << 20
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
		{
			name: "cloud explicit chunk above automatic limit with unlimited limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 128 << 20
				o.ReadChunkSizeLimit = 0
				o.Explicit = explicit("vfs-read-chunk-size", "vfs-read-chunk-size-limit")
			},
		},
		{
			name: "cloud explicit chunk above automatic limit with larger limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 128 << 20
				o.ReadChunkSizeLimit = 256 << 20
				o.Explicit = explicit("vfs-read-chunk-size", "vfs-read-chunk-size-limit")
			},
		},
		{
			name: "local explicit limit above automatic chunk",
			caps: optionsTestLocalCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 1 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "local explicit chunk equals explicit limit",
			caps: optionsTestLocalCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 1 << 20
				o.ReadChunkSizeLimit = 1 << 20
				o.Explicit = explicit("vfs-read-chunk-size", "vfs-read-chunk-size-limit")
			},
		},
		{
			name: "local explicit chunk below unlimited automatic limit",
			caps: optionsTestLocalCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 128 << 10
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
		{
			name: "local explicit chunk above unlimited automatic limit",
			caps: optionsTestLocalCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 8 << 20
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
		{
			name: "streaming explicit limit equals automatic chunk",
			caps: optionsTestStreamingCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 256 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "streaming explicit chunk below automatic limit",
			caps: optionsTestStreamingCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 16 << 20
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
		{
			name: "generic explicit limit equals automatic chunk",
			caps: optionsTestGenericCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 8 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			tc.mutate(&opts)
			if err := opts.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
			got, err := opts.Resolve(tc.caps)
			if err != nil {
				t.Fatalf("Resolve returned unexpected error: %v", err)
			}
			if got.ReadChunkSize <= 0 {
				t.Errorf("ReadChunkSize = %d, want positive", got.ReadChunkSize)
			}
			if got.ReadChunkSizeLimit > 0 && got.ReadChunkSizeLimit < got.ReadChunkSize {
				t.Errorf("Resolve returned limit %d below chunk %d", got.ReadChunkSizeLimit, got.ReadChunkSize)
			}
		})
	}

	invalid := []struct {
		name   string
		caps   Capabilities
		mutate func(*Options)
	}{
		{
			name: "cloud explicit limit below automatic chunk",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 1 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "streaming explicit limit below automatic chunk",
			caps: optionsTestStreamingCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 4 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "generic explicit limit below automatic chunk",
			caps: optionsTestGenericCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 4 << 20
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "local explicit limit below automatic chunk",
			caps: optionsTestLocalCaps,
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = 128 << 10
				o.Explicit = explicit("vfs-read-chunk-size-limit")
			},
		},
		{
			name: "cloud explicit chunk above explicit limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 8 << 20
				o.ReadChunkSizeLimit = 4 << 20
				o.Explicit = explicit("vfs-read-chunk-size", "vfs-read-chunk-size-limit")
			},
		},
		{
			name: "cloud explicit chunk above automatic limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 128 << 20
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
		{
			name: "explicit chunk one byte above automatic limit",
			caps: optionsTestCloudCaps,
			mutate: func(o *Options) {
				o.ReadChunkSize = 64<<20 + 1
				o.Explicit = explicit("vfs-read-chunk-size")
			},
		},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			tc.mutate(&opts)
			got, err := opts.Resolve(tc.caps)
			optionsRequireError(t, err, "vfs-read-chunk-size-limit", "vfs-read-chunk-size")
			optionsCheckEffective(t, "EffectiveOptions on error", got, EffectiveOptions{})
			// When both values were explicit, standalone validation also sees
			// the conflict.
			if opts.Explicit["vfs-read-chunk-size"] && opts.Explicit["vfs-read-chunk-size-limit"] {
				if err := opts.Validate(); err == nil {
					t.Error("Validate() = nil for explicit chunk/limit conflict")
				}
			}
		})
	}

	// Validate can only compare the raw values; it cannot know that the cloud
	// profile will supply a 4 MiB chunk, so Resolve is the authoritative check.
	opts := DefaultOptions()
	opts.ReadChunkSizeLimit = 1 << 20
	opts.Explicit = map[string]bool{"vfs-read-chunk-size-limit": true}
	if err := opts.Validate(); err != nil {
		t.Errorf("Validate() = %v before profile resolution, want nil", err)
	}
	_, err := opts.Resolve(optionsTestCloudCaps)
	optionsRequireError(t, err, "vfs-read-chunk-size-limit", "vfs-read-chunk-size")
}

func TestResolveCacheDirValidation(t *testing.T) {
	customDir := filepath.Join(t.TempDir(), "cache dir with spaces")
	cases := []struct {
		name     string
		caps     Capabilities
		mode     CacheMode
		dir      string
		wantErr  bool
		wantMode CacheMode
		wantDir  string
	}{
		{
			name: "explicit empty dir with cloud auto", caps: optionsTestCloudCaps,
			mode: CacheModeAuto, dir: "", wantErr: true,
		},
		{
			name: "explicit empty dir with streaming auto", caps: optionsTestStreamingCaps,
			mode: CacheModeAuto, dir: "", wantErr: true,
		},
		{
			name: "explicit whitespace dir with cloud full", caps: optionsTestCloudCaps,
			mode: CacheModeFull, dir: "   ", wantErr: true,
		},
		{
			name: "explicit empty dir with explicit minimal", caps: optionsTestCloudCaps,
			mode: CacheModeMinimal, dir: "", wantErr: true,
		},
		{
			name: "explicit empty dir with local auto is allowed", caps: optionsTestLocalCaps,
			mode: CacheModeAuto, dir: "", wantMode: CacheModeOff, wantDir: "",
		},
		{
			name: "explicit empty dir with cloud off is allowed", caps: optionsTestCloudCaps,
			mode: CacheModeOff, dir: "", wantMode: CacheModeOff, wantDir: "",
		},
		{
			name: "explicit empty dir with local full is rejected", caps: optionsTestLocalCaps,
			mode: CacheModeFull, dir: "", wantErr: true,
		},
		{
			name: "explicit custom dir is preserved", caps: optionsTestCloudCaps,
			mode: CacheModeAuto, dir: customDir, wantMode: CacheModeFull, wantDir: customDir,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			opts.CacheMode = tc.mode
			opts.CacheDir = tc.dir
			opts.Explicit = map[string]bool{"vfs-cache-dir": true}
			if tc.mode != CacheModeAuto {
				opts.Explicit["vfs-cache-mode"] = true
			}
			got, err := opts.Resolve(tc.caps)
			if tc.wantErr {
				optionsRequireError(t, err, "vfs-cache-dir")
				optionsCheckEffective(t, "EffectiveOptions on error", got, EffectiveOptions{})
				return
			}
			if err != nil {
				t.Fatalf("Resolve returned unexpected error: %v", err)
			}
			if got.CacheDir != tc.wantDir {
				t.Errorf("CacheDir = %q, want %q", got.CacheDir, tc.wantDir)
			}
			if got.CacheMode != tc.wantMode {
				t.Errorf("CacheMode = %q, want %q", got.CacheMode, tc.wantMode)
			}
			if tc.mode == CacheModeAuto {
				if tc.caps.Local {
					optionsCheckEffective(t, "local empty dir", func() EffectiveOptions {
						w := optionsLocalWant()
						w.CacheDir = ""
						return w
					}(), got)
				} else {
					w := optionsCloudWant()
					w.CacheDir = tc.wantDir
					optionsCheckEffective(t, "cloud custom dir", w, got)
				}
			}
		})
	}
}

func TestResolveOffWithNonRangeBackends(t *testing.T) {
	rejected := []struct {
		name string
		caps Capabilities
	}{
		{"backend without range reads", optionsTestNonRangeCaps},
		{"streaming-only backend that also says range reads", optionsTestStreamingCaps},
		{"zero-value capabilities", Capabilities{}},
		{"proxy backend without range reads", Capabilities{Driver: "webdav", RangeReads: false, ProxyOnly: true}},
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			opts.CacheMode = CacheModeOff
			opts.Explicit = map[string]bool{"vfs-cache-mode": true}
			// Validate itself only checks raw values; the conflict is a
			// capability mismatch resolved by Resolve.
			if err := opts.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil before capability resolution", err)
			}
			got, err := opts.Resolve(tc.caps)
			optionsRequireError(t, err, "vfs-cache-mode=off", "range reads")
			optionsCheckEffective(t, "EffectiveOptions on error", got, EffectiveOptions{})
		})
	}

	allowed := []struct {
		name string
		caps Capabilities
	}{
		{"cloud range backend", optionsTestCloudCaps},
		{"generic proxy range backend", optionsTestGenericCaps},
		{"local range backend", optionsTestLocalCaps},
		{"local backend with zero-valued range flag", Capabilities{Local: true}},
		{"local backend with streaming hint", Capabilities{Local: true, StreamingOnly: true}},
	}
	for _, tc := range allowed {
		t.Run("allows "+tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			opts.CacheMode = CacheModeOff
			opts.Explicit = map[string]bool{"vfs-cache-mode": true}
			got, err := opts.Resolve(tc.caps)
			if err != nil {
				t.Fatalf("Resolve returned unexpected error: %v", err)
			}
			if got.CacheMode != CacheModeOff {
				t.Errorf("CacheMode = %q, want off", got.CacheMode)
			}
			if got.CacheDir == "" {
				t.Error("CacheDir is empty for off mode; default directory should still be reported")
			}
		})
	}

	// Auto mode on a streaming backend selects full automatically.
	got, err := DefaultOptions().Resolve(optionsTestNonRangeCaps)
	if err != nil {
		t.Fatalf("Resolve(auto, non-range) returned error: %v", err)
	}
	if got.CacheMode != CacheModeFull || got.Profile != "streaming" {
		t.Errorf("auto non-range = mode %q profile %q, want full/streaming", got.CacheMode, got.Profile)
	}

	// Only off is rejected for streaming backends: minimal, writes and full
	// are explicit user choices and are honored.
	for _, mode := range []CacheMode{CacheModeMinimal, CacheModeWrites, CacheModeFull} {
		for _, caps := range []Capabilities{optionsTestStreamingCaps, optionsTestNonRangeCaps} {
			opts := DefaultOptions()
			opts.CacheMode = mode
			opts.Explicit = map[string]bool{"vfs-cache-mode": true}
			got, err := opts.Resolve(caps)
			if err != nil {
				t.Fatalf("Resolve(%q, %+v) returned error: %v", mode, caps, err)
			}
			if got.CacheMode != mode {
				t.Errorf("CacheMode = %q, want explicit %q", got.CacheMode, mode)
			}
			if got.Profile != "streaming" {
				t.Errorf("Profile = %q, want streaming", got.Profile)
			}
		}
	}
}

func TestResolveAllowsSmallCacheBound(t *testing.T) {
	// Only non-negative cache bounds are validated: a small positive bound is
	// reported even when it is below one read chunk.
	opts := DefaultOptions()
	opts.CacheMaxSize = 1234
	opts.CacheMaxAge = time.Nanosecond
	opts.Explicit = map[string]bool{
		"vfs-cache-max-size": true,
		"vfs-cache-max-age":  true,
	}
	got, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve rejected a small positive cache bound: %v", err)
	}
	if got.CacheMaxSize != 1234 {
		t.Errorf("CacheMaxSize = %d, want 1234", got.CacheMaxSize)
	}
	if got.CacheMaxAge != time.Nanosecond {
		t.Errorf("CacheMaxAge = %s, want 1ns", got.CacheMaxAge)
	}
}

func TestResolveDoesNotMutateOptions(t *testing.T) {
	opts := DefaultOptions()
	opts.CacheMode = CacheModeOff
	opts.ReadAhead = 0
	opts.Explicit = map[string]bool{"vfs-cache-mode": true, "vfs-read-ahead": true}
	explicitBefore := map[string]bool{"vfs-cache-mode": true, "vfs-read-ahead": true}

	_, err := opts.Resolve(optionsTestCloudCaps)
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	if opts.CacheMode != CacheModeOff {
		t.Errorf("Resolve changed o.CacheMode to %q", opts.CacheMode)
	}
	if opts.ReadAhead != 0 {
		t.Errorf("Resolve changed o.ReadAhead to %d", opts.ReadAhead)
	}
	if !reflect.DeepEqual(opts.Explicit, explicitBefore) {
		t.Errorf("Resolve changed o.Explicit: got %v, want %v", opts.Explicit, explicitBefore)
	}
	if opts.VolumeName != "OpenList" || !opts.NetworkMode || opts.CacheDir != optionsDefaultCacheDir() {
		t.Errorf("Resolve changed default fields: %+v", opts)
	}

	// Resolve must not create the cache directory as a side effect.
	fresh := filepath.Join(t.TempDir(), "not-created-yet")
	opts = DefaultOptions()
	opts.CacheDir = fresh
	opts.Explicit = map[string]bool{"vfs-cache-dir": true}
	if _, err := opts.Resolve(optionsTestCloudCaps); err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	if _, statErr := os.Stat(fresh); !os.IsNotExist(statErr) {
		t.Errorf("Resolve created the cache directory or stat failed unexpectedly: %v", statErr)
	}
}

func TestValidate(t *testing.T) {
	valid := []struct {
		name   string
		mutate func(*Options)
	}{
		{"defaults", func(*Options) {}},
		{
			name: "explicit zeros for optional fields",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeOff
				o.ReadAhead = 0
				o.CacheMaxSize = 0
				o.CacheMaxAge = 0
				o.DirCacheTime = 0
				o.AttrTimeout = 0
				o.BufferSize = 0
				o.ReadChunkSizeLimit = 0
				o.Explicit = map[string]bool{
					"vfs-cache-mode": true, "vfs-read-ahead": true, "vfs-cache-max-size": true,
					"vfs-cache-max-age": true, "dir-cache-time": true, "attr-timeout": true,
					"buffer-size": true, "vfs-read-chunk-size-limit": true,
				}
			},
		},
		{
			name: "explicit cache limits with off mode are accepted",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeOff
				o.CacheMaxSize = 5 << 30
				o.CacheMaxAge = time.Hour
				o.Explicit = map[string]bool{
					"vfs-cache-mode": true, "vfs-cache-max-size": true, "vfs-cache-max-age": true,
				}
			},
		},
		{
			name: "explicit equal chunk and limit",
			mutate: func(o *Options) {
				o.ReadChunkSize = 8 << 20
				o.ReadChunkSizeLimit = 8 << 20
				o.Explicit = map[string]bool{"vfs-read-chunk-size": true, "vfs-read-chunk-size-limit": true}
			},
		},
		{
			name: "explicit chunk below limit",
			mutate: func(o *Options) {
				o.ReadChunkSize = 4 << 20
				o.ReadChunkSizeLimit = 8 << 20
				o.Explicit = map[string]bool{"vfs-read-chunk-size": true, "vfs-read-chunk-size-limit": true}
			},
		},
		{
			name: "explicit empty cache dir with auto mode",
			mutate: func(o *Options) {
				o.CacheDir = ""
				o.Explicit = map[string]bool{"vfs-cache-dir": true}
			},
		},
		{
			name: "explicit empty cache dir with off mode",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeOff
				o.CacheDir = ""
				o.Explicit = map[string]bool{"vfs-cache-dir": true, "vfs-cache-mode": true}
			},
		},
		{
			name: "small positive cache bound below chunk size",
			mutate: func(o *Options) {
				o.CacheMaxSize = 1234
				o.Explicit = map[string]bool{"vfs-cache-max-size": true}
			},
		},
		{
			name: "blank volume label falls back to default",
			mutate: func(o *Options) {
				o.VolumeName = "   "
				o.Explicit = map[string]bool{"volname": true}
			},
		},
		{
			name: "explicit cache chunk above profile limit with unlimited limit",
			mutate: func(o *Options) {
				o.ReadChunkSize = 128 << 20
				o.ReadChunkSizeLimit = 0
				o.Explicit = map[string]bool{"vfs-read-chunk-size": true, "vfs-read-chunk-size-limit": true}
			},
		},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			tc.mutate(&opts)
			if err := opts.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}

	invalid := []struct {
		name   string
		mutate func(*Options)
		want   string
	}{
		{
			name: "invalid cache mode",
			mutate: func(o *Options) {
				o.CacheMode = "bogus"
				o.Explicit = map[string]bool{"vfs-cache-mode": true}
			},
			want: "vfs-cache-mode",
		},
		{
			name: "invalid cache mode without explicit marker",
			mutate: func(o *Options) {
				o.CacheMode = "bogus"
			},
			want: "vfs-cache-mode",
		},
		{
			name: "negative cache max size",
			mutate: func(o *Options) {
				o.CacheMaxSize = -1
				o.Explicit = map[string]bool{"vfs-cache-max-size": true}
			},
			want: "vfs-cache-max-size",
		},
		{
			name: "negative cache max age",
			mutate: func(o *Options) {
				o.CacheMaxAge = -time.Second
				o.Explicit = map[string]bool{"vfs-cache-max-age": true}
			},
			want: "vfs-cache-max-age",
		},
		{
			name: "negative read ahead",
			mutate: func(o *Options) {
				o.ReadAhead = -1
				o.Explicit = map[string]bool{"vfs-read-ahead": true}
			},
			want: "vfs-read-ahead",
		},
		{
			name: "negative read chunk size",
			mutate: func(o *Options) {
				o.ReadChunkSize = -1
				o.Explicit = map[string]bool{"vfs-read-chunk-size": true}
			},
			want: "vfs-read-chunk-size",
		},
		{
			name: "negative read chunk size limit",
			mutate: func(o *Options) {
				o.ReadChunkSizeLimit = -1
				o.Explicit = map[string]bool{"vfs-read-chunk-size-limit": true}
			},
			want: "vfs-read-chunk-size-limit",
		},
		{
			name: "negative buffer size",
			mutate: func(o *Options) {
				o.BufferSize = -1
				o.Explicit = map[string]bool{"buffer-size": true}
			},
			want: "buffer-size",
		},
		{
			name: "negative dir cache time",
			mutate: func(o *Options) {
				o.DirCacheTime = -time.Second
				o.Explicit = map[string]bool{"dir-cache-time": true}
			},
			want: "dir-cache-time",
		},
		{
			name: "negative attr timeout",
			mutate: func(o *Options) {
				o.AttrTimeout = -time.Second
				o.Explicit = map[string]bool{"attr-timeout": true}
			},
			want: "attr-timeout",
		},
		{
			name: "explicit zero read chunk size",
			mutate: func(o *Options) {
				o.ReadChunkSize = 0
				o.Explicit = map[string]bool{"vfs-read-chunk-size": true}
			},
			want: "vfs-read-chunk-size",
		},
		{
			name: "read chunk limit below read chunk size",
			mutate: func(o *Options) {
				o.ReadChunkSize = 8 << 20
				o.ReadChunkSizeLimit = 4 << 20
				o.Explicit = map[string]bool{"vfs-read-chunk-size": true, "vfs-read-chunk-size-limit": true}
			},
			want: "vfs-read-chunk-size-limit",
		},
		{
			name: "explicit empty cache dir with explicit full mode",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeFull
				o.CacheDir = ""
				o.Explicit = map[string]bool{"vfs-cache-dir": true, "vfs-cache-mode": true}
			},
			want: "vfs-cache-dir",
		},
		{
			name: "explicit whitespace cache dir with explicit writes mode",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeWrites
				o.CacheDir = "   "
				o.Explicit = map[string]bool{"vfs-cache-dir": true, "vfs-cache-mode": true}
			},
			want: "vfs-cache-dir",
		},
		{
			name: "NUL volume label",
			mutate: func(o *Options) {
				o.VolumeName = "bad\x00label"
				o.Explicit = map[string]bool{"volname": true}
			},
			want: "volname",
		},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			tc.mutate(&opts)
			optionsRequireError(t, opts.Validate(), tc.want)
		})
	}

	// Validate is independent of capabilities: an explicit off mode is valid
	// even for a streaming backend, and Resolve reports the mismatch.
	opts := DefaultOptions()
	opts.CacheMode = CacheModeOff
	opts.Explicit = map[string]bool{"vfs-cache-mode": true}
	if err := opts.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil for off mode without capabilities", err)
	}
	_, err := opts.Resolve(optionsTestStreamingCaps)
	optionsRequireError(t, err, "range reads")

	// Validate compares raw values even without explicit markers, while
	// non-explicit values are ignored by Resolve.
	opts = DefaultOptions()
	opts.ReadChunkSize = 8 << 20
	opts.ReadChunkSizeLimit = 4 << 20
	if err := opts.Validate(); err == nil {
		t.Error("Validate() = nil for raw limit below raw chunk size")
	}
	if _, err := opts.Resolve(optionsTestCloudCaps); err != nil {
		t.Errorf("Resolve returned error for ignored non-explicit values: %v", err)
	}
}

// TestResolveAcceptsValidatedOptionSets makes sure value-only validation and
// Resolve agree on representative valid option sets with a concrete cache
// mode when the profile-relative checks also pass on a capable cloud backend.
func TestResolveAcceptsValidatedOptionSets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	cases := []struct {
		name   string
		mutate func(*Options)
	}{
		{
			name: "explicit cache tuning",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeWrites
				o.CacheDir = dir
				o.CacheMaxSize = 64 << 20
				o.CacheMaxAge = time.Hour
				o.ReadAhead = 2 << 20
				o.ReadChunkSize = 1 << 20
				o.ReadChunkSizeLimit = 4 << 20
				o.BufferSize = 512 << 10
				o.DirCacheTime = 5 * time.Second
				o.AttrTimeout = 500 * time.Millisecond
				o.Explicit = map[string]bool{
					"vfs-cache-mode": true, "vfs-cache-dir": true, "vfs-cache-max-size": true,
					"vfs-cache-max-age": true, "vfs-read-ahead": true, "vfs-read-chunk-size": true,
					"vfs-read-chunk-size-limit": true, "buffer-size": true,
					"dir-cache-time": true, "attr-timeout": true,
				}
			},
		},
		{
			name: "explicit all zeros",
			mutate: func(o *Options) {
				o.ReadAhead = 0
				o.CacheMaxSize = 0
				o.CacheMaxAge = 0
				o.DirCacheTime = 0
				o.AttrTimeout = 0
				o.BufferSize = 0
				o.ReadChunkSizeLimit = 0
				o.Explicit = map[string]bool{
					"vfs-read-ahead": true, "vfs-cache-max-size": true, "vfs-cache-max-age": true,
					"dir-cache-time": true, "attr-timeout": true, "buffer-size": true,
					"vfs-read-chunk-size-limit": true,
				}
			},
		},
		{
			name: "explicit full cache",
			mutate: func(o *Options) {
				o.CacheMode = CacheModeFull
				o.Explicit = map[string]bool{"vfs-cache-mode": true}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := DefaultOptions()
			tc.mutate(&opts)
			if err := opts.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if _, err := opts.Resolve(optionsTestCloudCaps); err != nil {
				t.Errorf("Resolve(cloud) = %v after Validate accepted the options", err)
			}
		})
	}
}
