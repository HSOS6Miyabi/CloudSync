package mount

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CacheMode selects how the VFS uses its disk cache. The values mirror
// rclone's --vfs-cache-mode flag. CacheModeAuto is only meaningful in
// Options: Resolve replaces it with a concrete mode derived from the backend
// capabilities.
type CacheMode string

const (
	// CacheModeAuto lets Resolve choose the cache strategy from the backend
	// capabilities.
	CacheModeAuto CacheMode = "auto"
	// CacheModeOff disables the disk cache: reads and writes go directly to
	// the backend. This is the automatic choice for local backends.
	CacheModeOff CacheMode = "off"
	// CacheModeMinimal caches only while files are open for writing; files
	// that are only read bypass the disk cache.
	CacheModeMinimal CacheMode = "minimal"
	// CacheModeWrites caches files opened for writing; read-only files bypass
	// the disk cache.
	CacheModeWrites CacheMode = "writes"
	// CacheModeFull caches every file opened for reading or writing. It is
	// the mode that provides disk-backed random reads, and the automatic
	// choice for network and streaming backends.
	CacheModeFull CacheMode = "full"
)

// Auto-tuning profiles reported in EffectiveOptions.Profile.
const (
	optProfileLocal     = "local"
	optProfileCloud     = "cloud"
	optProfileStreaming = "streaming"
	optProfileGeneric   = "generic"
)

// optDefaultVolumeName is the volume label used when Options.VolumeName is
// empty. Windows volume labels are limited to 32 UTF-16 code units; WinFsp
// truncates longer labels.
const optDefaultVolumeName = "OpenList"

// Options contains the user-facing settings of an openlist mount. Fields that
// can be tuned automatically start at their zero value ("auto" sentinel) in
// DefaultOptions. The Explicit map records which of them the user set on the
// command line; those fields override the automatic profile, including an
// explicit zero (which disables the feature or means "unlimited"/"never", as
// documented on EffectiveOptions).
//
// MountPoint and Remote describe where to mount and what to mount. They are
// consumed by the CLI and are deliberately not part of EffectiveOptions.
type Options struct {
	MountPoint string
	Remote     string

	// NetworkMode exposes the mount as a Windows network drive (true) or a
	// local disk drive (false).
	NetworkMode bool
	// VolumeName is the volume label shown for the mount. Empty falls back to
	// "OpenList".
	VolumeName string
	// ReadOnly forces a read-only mount. A read-only backend always produces
	// a read-only mount, even when this field is false.
	ReadOnly bool
	Debug    bool

	// CacheMode selects the VFS cache strategy; the zero value and "auto"
	// both mean automatic selection from the backend capabilities. A concrete
	// non-auto mode is honored even when "vfs-cache-mode" is not listed in
	// Explicit, because "auto" is its own sentinel value.
	CacheMode CacheMode
	// CacheDir is the directory for the disk cache and staged uploads. When
	// not explicit, Resolve uses os.TempDir()/openlist-vfs.
	CacheDir string
	// CacheMaxSize bounds the disk cache in bytes. 0 means unlimited.
	// Negative values are invalid.
	CacheMaxSize int64
	// CacheMaxAge is how long cached objects are kept. 0 means they never
	// expire. Negative values are invalid.
	CacheMaxAge time.Duration
	// ReadAhead is extra data read ahead per request. 0 disables prefetch.
	// Negative values are invalid.
	ReadAhead int64
	// ReadChunkSize is the initial/read block size in bytes. When explicit it
	// must be greater than zero; otherwise the profile value is used.
	ReadChunkSize int64
	// ReadChunkSizeLimit bounds the grown read chunk size. 0 means unlimited;
	// when nonzero it must be at least ReadChunkSize.
	ReadChunkSizeLimit int64
	// BufferSize is the per-stream in-memory buffer in bytes. 0 disables it.
	BufferSize int64
	// DirCacheTime is how long directory listings are cached. 0 disables the
	// directory cache.
	DirCacheTime time.Duration
	// AttrTimeout is how long file attributes are cached. 0 disables the
	// attribute cache.
	AttrTimeout time.Duration

	// Explicit lists the canonical long flag names the user explicitly set
	// (for example "vfs-cache-mode", "vfs-read-ahead", "vfs-cache-max-size",
	// "vfs-cache-max-age", "vfs-cache-dir", "vfs-read-chunk-size",
	// "vfs-read-chunk-size-limit", "buffer-size", "dir-cache-time",
	// "attr-timeout", "read-only", "network-mode", "volname", "debug").
	// Any auto-tunable field absent from Explicit is taken from the selected
	// profile even if its Options field is nonzero. CacheMode is the one
	// exception: only "auto"/empty selects the profile, so any concrete mode
	// is applied regardless of the map. The map may be nil.
	Explicit map[string]bool
}

// EffectiveOptions is the validated, fully resolved option set handed to the
// VFS and the platform mount layer. Every field has its final value: explicit
// user settings have been applied over the automatic backend profile, and
// ReadOnly includes the backend's own read-only capability.
type EffectiveOptions struct {
	CacheMode CacheMode
	CacheDir  string
	// CacheMaxSize is the cache size limit in bytes; 0 means unlimited.
	CacheMaxSize int64
	// CacheMaxAge is the cache retention age; 0 means never expire.
	CacheMaxAge time.Duration
	// ReadAhead is the extra read-ahead per request; 0 disables prefetch.
	ReadAhead int64
	// ReadChunkSize is the initial/read block size; always greater than 0.
	ReadChunkSize int64
	// ReadChunkSizeLimit bounds chunk growth; 0 means unlimited.
	ReadChunkSizeLimit int64
	// BufferSize is the per-stream in-memory buffer; 0 disables it.
	BufferSize int64
	// DirCacheTime is the directory listing TTL; 0 disables the cache.
	DirCacheTime time.Duration
	// AttrTimeout is the file attribute TTL; 0 disables the cache.
	AttrTimeout time.Duration
	ReadOnly    bool
	NetworkMode bool
	VolumeName  string
	Debug       bool
	// Profile names the automatic tuning profile: "local", "cloud",
	// "streaming" or "generic". It is informational and reflects the backend
	// capabilities even when explicit fields override individual values.
	Profile string
}

// profileTuning holds the values auto tuning assigns to a capability profile.
type profileTuning struct {
	cacheMode          CacheMode
	cacheMaxSize       int64
	cacheMaxAge        time.Duration
	readAhead          int64
	readChunkSize      int64
	readChunkSizeLimit int64
	bufferSize         int64
	dirCacheTime       time.Duration
	attrTimeout        time.Duration
}

// DefaultOptions returns the options for a mount with no tuning flags set.
// The defaults are chosen to be safe when mounted without further tuning:
// network mode is on, the volume label is "OpenList", the cache mode is auto,
// and the cache directory is under os.TempDir()/openlist-vfs. All auto-tunable
// values are left at zero and are filled in by Resolve.
func DefaultOptions() Options {
	return Options{
		NetworkMode: true,
		VolumeName:  optDefaultVolumeName,
		CacheMode:   CacheModeAuto,
		CacheDir:    vfsDefaultCacheDir(),
	}
}

// vfsDefaultCacheDir is the default directory for disk-cache data and staged
// uploads.
func vfsDefaultCacheDir() string {
	return filepath.Join(os.TempDir(), "openlist-vfs")
}

// normalizeCacheMode canonicalizes mode and rejects values outside the
// auto/off/minimal/writes/full set. The empty string is treated as auto.
func normalizeCacheMode(mode CacheMode) (CacheMode, error) {
	normalized := CacheMode(strings.ToLower(strings.TrimSpace(string(mode))))
	switch normalized {
	case "", CacheModeAuto:
		return CacheModeAuto, nil
	case CacheModeOff, CacheModeMinimal, CacheModeWrites, CacheModeFull:
		return normalized, nil
	default:
		return "", optErrorf("invalid vfs-cache-mode %q (want auto, off, minimal, writes or full)", string(mode))
	}
}

// optErrorf formats an option validation error.
func optErrorf(format string, args ...any) error {
	return fmt.Errorf("mount options: "+format, args...)
}

// isExplicit reports whether the canonical flag name was set by the user.
// The lookup tolerates surrounding whitespace and different letter case in
// map keys, but canonical lower-case names are the documented form.
func (o Options) isExplicit(name string) bool {
	if len(o.Explicit) == 0 {
		return false
	}
	if o.Explicit[name] {
		return true
	}
	for key, set := range o.Explicit {
		if set && strings.EqualFold(strings.TrimSpace(key), name) {
			return true
		}
	}
	return false
}

// normalizeVolumeName trims surrounding whitespace and falls back to the
// default label when the result is empty.
func normalizeVolumeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return optDefaultVolumeName
	}
	return name
}

// validateScalarValues checks value-level constraints that do not depend on
// the backend capabilities or on the automatic profile.
func (o Options) validateScalarValues(mode CacheMode) error {
	if o.CacheMaxSize < 0 {
		return optErrorf("vfs-cache-max-size must not be negative (got %d bytes)", o.CacheMaxSize)
	}
	if o.CacheMaxAge < 0 {
		return optErrorf("vfs-cache-max-age must not be negative (got %s)", o.CacheMaxAge)
	}
	if o.ReadAhead < 0 {
		return optErrorf("vfs-read-ahead must not be negative (got %d bytes)", o.ReadAhead)
	}
	if o.ReadChunkSize < 0 {
		return optErrorf("vfs-read-chunk-size must not be negative (got %d bytes)", o.ReadChunkSize)
	}
	if o.ReadChunkSizeLimit < 0 {
		return optErrorf("vfs-read-chunk-size-limit must not be negative (got %d bytes)", o.ReadChunkSizeLimit)
	}
	if o.BufferSize < 0 {
		return optErrorf("buffer-size must not be negative (got %d bytes)", o.BufferSize)
	}
	if o.DirCacheTime < 0 {
		return optErrorf("dir-cache-time must not be negative (got %s)", o.DirCacheTime)
	}
	if o.AttrTimeout < 0 {
		return optErrorf("attr-timeout must not be negative (got %s)", o.AttrTimeout)
	}
	if o.isExplicit("vfs-read-chunk-size") && o.ReadChunkSize == 0 {
		return optErrorf("vfs-read-chunk-size must be greater than 0 (got 0); omit the flag to use the automatic profile value")
	}
	if strings.ContainsRune(o.VolumeName, '\x00') {
		return optErrorf("volname must not contain NUL characters")
	}
	// An empty cache directory is unusable when disk caching is definitely
	// enabled. Auto mode is resolved later, and off mode never needs a
	// directory.
	if o.isExplicit("vfs-cache-dir") && strings.TrimSpace(o.CacheDir) == "" &&
		mode != CacheModeAuto && mode != CacheModeOff {
		return optErrorf("vfs-cache-dir must not be empty with vfs-cache-mode=%s", mode)
	}
	return nil
}

// Validate checks the raw option values without consulting backend
// capabilities. It rejects unknown cache modes, negative sizes and durations,
// an explicit zero vfs-read-chunk-size, an explicit read chunk limit smaller
// than the read chunk size, an empty cache directory for an explicit caching
// mode, and NUL characters in the volume label.
//
// Validate cannot know the backend profile. In particular, an explicit
// vfs-read-chunk-size-limit is compared against the automatic read chunk size
// by Resolve, and a cache mode that conflicts with the backend's range-read
// capability is reported by Resolve. Callers that need the final settings
// should use Resolve, which runs Validate's value checks and adds the
// capability- and profile-dependent checks.
func (o Options) Validate() error {
	mode, err := normalizeCacheMode(o.CacheMode)
	if err != nil {
		return err
	}
	if err := o.validateScalarValues(mode); err != nil {
		return err
	}
	if o.ReadChunkSize > 0 && o.ReadChunkSizeLimit > 0 && o.ReadChunkSizeLimit < o.ReadChunkSize {
		return optErrorf("vfs-read-chunk-size-limit (%d bytes) must be 0 (unlimited) or at least vfs-read-chunk-size (%d bytes)",
			o.ReadChunkSizeLimit, o.ReadChunkSize)
	}
	return nil
}

// streamingProfileTuning is the large-chunk full-cache profile used for
// streaming-only backends and for generic proxy-driven network backends.
func streamingProfileTuning() profileTuning {
	return profileTuning{
		cacheMode:          CacheModeFull,
		cacheMaxSize:       20 << 30,
		cacheMaxAge:        24 * time.Hour,
		readAhead:          32 << 20,
		readChunkSize:      8 << 20,
		readChunkSizeLimit: 256 << 20,
		bufferSize:         1 << 20,
		dirCacheTime:       5 * time.Minute,
		attrTimeout:        time.Second,
	}
}

// profileForCaps selects the automatic tuning profile and its values from the
// backend capabilities.
//
// Precedence: local backends always get the local profile; then streaming-only
// or non-range backends; then proxy-preferring/no-cache network backends get
// the generic large-chunk profile; everything else with range reads is a
// regular cloud backend.
func profileForCaps(caps Capabilities) (string, profileTuning) {
	switch {
	case caps.Local:
		// Local storage is fast and may change outside OpenList: read
		// directly in small pieces, prefetch nothing and keep metadata TTLs
		// short.
		return optProfileLocal, profileTuning{
			cacheMode:          CacheModeOff,
			cacheMaxSize:       0,
			cacheMaxAge:        0,
			readAhead:          0,
			readChunkSize:      256 << 10,
			readChunkSizeLimit: 0,
			bufferSize:         256 << 10,
			dirCacheTime:       time.Second,
			attrTimeout:        time.Second,
		}
	case caps.StreamingOnly || !caps.RangeReads:
		// The backend cannot serve arbitrary ranges: keep a full disk cache
		// with large sequential chunks and generous read-ahead.
		return optProfileStreaming, streamingProfileTuning()
	case caps.ProxyOnly || caps.PreferProxy || caps.NoCache:
		// Network ranges, but through a proxy or with server-side caching
		// disabled. Use the same large-chunk full cache as streaming backends.
		return optProfileGeneric, streamingProfileTuning()
	default:
		// Regular network backend with range reads: full disk-backed
		// sequential read/write caching, 4 MiB initial chunks growing to
		// 64 MiB, 16 MiB read-ahead, ~1 minute directory cache and a low
		// attribute timeout.
		return optProfileCloud, profileTuning{
			cacheMode:          CacheModeFull,
			cacheMaxSize:       10 << 30,
			cacheMaxAge:        24 * time.Hour,
			readAhead:          16 << 20,
			readChunkSize:      4 << 20,
			readChunkSizeLimit: 64 << 20,
			bufferSize:         1 << 20,
			dirCacheTime:       time.Minute,
			attrTimeout:        time.Second,
		}
	}
}

// Resolve validates the options and fills in the automatic tuning profile for
// the backend described by caps.
//
// Explicit fields override the profile, including explicit zero values with
// the meanings documented on EffectiveOptions: ReadAhead 0 disables prefetch,
// CacheMaxSize 0 is unlimited, CacheMaxAge 0 never expires, DirCacheTime 0
// disables the directory cache, AttrTimeout 0 disables the attribute cache,
// BufferSize 0 disables the buffer and ReadChunkSizeLimit 0 means unlimited.
// An explicit ReadChunkSize must be greater than zero. Fields absent from
// Explicit always take their profile value, even if the Options field holds a
// nonzero value. CacheMode is the exception: a concrete non-auto mode selects
// that mode even without a matching Explicit entry, while the empty string and
// CacheModeAuto select the profile.
//
// A read-only backend (caps.ReadOnly) forces EffectiveOptions.ReadOnly. An
// explicit CacheModeOff is rejected for non-local backends that cannot serve
// range reads, because direct reads would not be seekable; minimal, writes and
// full are honored as explicit choices. Nothing is created on disk by Resolve.
func (o Options) Resolve(caps Capabilities) (EffectiveOptions, error) {
	mode, err := normalizeCacheMode(o.CacheMode)
	if err != nil {
		return EffectiveOptions{}, err
	}
	if err := o.validateScalarValues(mode); err != nil {
		return EffectiveOptions{}, err
	}

	profile, tuning := profileForCaps(caps)
	eff := EffectiveOptions{
		CacheMode:          tuning.cacheMode,
		CacheDir:           vfsDefaultCacheDir(),
		CacheMaxSize:       tuning.cacheMaxSize,
		CacheMaxAge:        tuning.cacheMaxAge,
		ReadAhead:          tuning.readAhead,
		ReadChunkSize:      tuning.readChunkSize,
		ReadChunkSizeLimit: tuning.readChunkSizeLimit,
		BufferSize:         tuning.bufferSize,
		DirCacheTime:       tuning.dirCacheTime,
		AttrTimeout:        tuning.attrTimeout,
		ReadOnly:           o.ReadOnly || caps.ReadOnly,
		NetworkMode:        o.NetworkMode,
		VolumeName:         normalizeVolumeName(o.VolumeName),
		Debug:              o.Debug,
		Profile:            profile,
	}

	if mode != CacheModeAuto {
		eff.CacheMode = mode
	}
	if o.isExplicit("vfs-cache-dir") {
		eff.CacheDir = o.CacheDir
	}
	if o.isExplicit("vfs-cache-max-size") {
		eff.CacheMaxSize = o.CacheMaxSize
	}
	if o.isExplicit("vfs-cache-max-age") {
		eff.CacheMaxAge = o.CacheMaxAge
	}
	if o.isExplicit("vfs-read-ahead") {
		eff.ReadAhead = o.ReadAhead
	}
	if o.isExplicit("vfs-read-chunk-size") {
		eff.ReadChunkSize = o.ReadChunkSize
	}
	if o.isExplicit("vfs-read-chunk-size-limit") {
		eff.ReadChunkSizeLimit = o.ReadChunkSizeLimit
	}
	if o.isExplicit("buffer-size") {
		eff.BufferSize = o.BufferSize
	}
	if o.isExplicit("dir-cache-time") {
		eff.DirCacheTime = o.DirCacheTime
	}
	if o.isExplicit("attr-timeout") {
		eff.AttrTimeout = o.AttrTimeout
	}

	// A local backend can seek its files directly even though the range-read
	// capability flag is false, so the streaming rule only applies to
	// non-local backends.
	streamingBackend := !caps.Local && (caps.StreamingOnly || !caps.RangeReads)
	if streamingBackend && eff.CacheMode == CacheModeOff {
		return EffectiveOptions{}, optErrorf(
			"vfs-cache-mode=off cannot be used with backend %q: it does not support range reads (StreamingOnly=%t, RangeReads=%t); use auto, minimal, writes or full",
			caps.Driver, caps.StreamingOnly, caps.RangeReads)
	}
	if eff.CacheMode != CacheModeOff && eff.CacheDir == "" {
		return EffectiveOptions{}, optErrorf("vfs-cache-dir must not be empty when vfs-cache-mode=%s", eff.CacheMode)
	}
	if eff.ReadChunkSizeLimit > 0 && eff.ReadChunkSizeLimit < eff.ReadChunkSize {
		return EffectiveOptions{}, optErrorf("vfs-read-chunk-size-limit (%d bytes) must be 0 (unlimited) or at least vfs-read-chunk-size (%d bytes)",
			eff.ReadChunkSizeLimit, eff.ReadChunkSize)
	}
	return eff, nil
}
