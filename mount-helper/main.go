// cloudsync-mount-helper is the native WinFsp host used by `cloudsync mount`.
//
// The Rust CLI resolves the CloudSync remote, validates and auto-tunes all
// options, writes them as JSON to this process's stdin and then waits for a
// ready file. The helper creates the VFS, mounts it through WinFsp (network
// drive by default) and serves a tiny localhost control endpoint used by
// `cloudsync unmount` to trigger a graceful unmount.
package mount

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const helperVersion = "1.0.0"

type effectiveOptions struct {
	Profile            string `json:"profile"`
	CacheMode          string `json:"cache_mode"`
	CacheDir           string `json:"cache_dir"`
	CacheMaxSize       int64  `json:"cache_max_size"`
	CacheMaxAgeMs      int64  `json:"cache_max_age_ms"`
	ReadAhead          int64  `json:"read_ahead"`
	ReadChunkSize      int64  `json:"read_chunk_size"`
	ReadChunkSizeLimit int64  `json:"read_chunk_size_limit"`
	BufferSize         int64  `json:"buffer_size"`
	DirCacheTimeMs     int64  `json:"dir_cache_time_ms"`
	AttrTimeoutMs      int64  `json:"attr_timeout_ms"`
}

type helperConfig struct {
	Backend      string           `json:"backend"`
	Root         string           `json:"root"`
	Endpoint     string           `json:"endpoint"`
	Token        string           `json:"token"`
	RemotePath   string           `json:"remote_path"`
	OwnedRandomWrites bool        `json:"owned_random_writes"`
	BackendName  string           `json:"backend_name"`
	BackendLabel string           `json:"backend_label"`
	CapReadOnly  bool             `json:"backend_read_only"`
	MountPoint   string           `json:"mount_point"`
	NetworkMode  bool             `json:"network_mode"`
	Volname      string           `json:"volname"`
	ReadOnly     bool             `json:"read_only"`
	Debug        bool             `json:"debug"`
	ReadyFile    string           `json:"ready_file"`
	StateDir     string           `json:"state_dir"`
	MountID      string           `json:"mount_id"`
	Effective    effectiveOptions `json:"effective"`
}

type readyMessage struct {
	Version      int    `json:"version"`
	OK           bool   `json:"ok"`
	PID          int    `json:"pid,omitempty"`
	ControlPort  int    `json:"control_port,omitempty"`
	ControlToken string `json:"control_token,omitempty"`
	MountPoint   string `json:"mount_point,omitempty"`
	MountedAt    int64  `json:"mounted_at,omitempty"`
	Error        string `json:"error,omitempty"`
	OwnedWriteVersion int `json:"owned_write_version,omitempty"`
}

// Main is the helper entry point. It reads its configuration from stdin and
// blocks until the mount is unmounted.
func Main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("cloudsync-mount-helper: ")
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--version", "-version":
			fmt.Println(helperVersion)
			return
		case "--owned-write-version":
			fmt.Println("cloudsync-owned-write-v1")
			return
		case "--help", "-h":
			fmt.Println("usage: cloudsync-mount-helper < config.json")
			fmt.Println("The helper is normally started by `cloudsync mount`; configuration is read from stdin as JSON.")
			return
		}
	}
	cfg, err := readConfig(os.Stdin)
	if err != nil {
		fatalReady("", fmt.Errorf("read helper configuration: %w", err))
	}
	if err := run(cfg); err != nil {
		log.Printf("failed: %v", err)
	}
}

func readConfig(r io.Reader) (*helperConfig, error) {
	data, err := io.ReadAll(io.LimitReader(r, 2<<20))
	if err != nil {
		return nil, err
	}
	var cfg helperConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.MountPoint == "" {
		return nil, errors.New("mount_point is required")
	}
	if cfg.ReadyFile == "" {
		return nil, errors.New("ready_file is required")
	}
	return &cfg, nil
}

// fatalReady reports a startup error through the ready file when possible.
func fatalReady(readyFile string, err error) {
	if readyFile != "" {
		_ = writeReady(readyFile, readyMessage{Version: 1, OK: false, Error: err.Error()})
	}
	log.Printf("error: %v", err)
	os.Exit(1)
}

func writeReady(path string, msg readyMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func randomToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand on Windows uses the OS CSPRNG and effectively never fails.
		return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	return hex.EncodeToString(b[:])
}

func run(cfg *helperConfig) error {
	backend, caps, err := buildBackend(cfg)
	if err != nil {
		fatalReady(cfg.ReadyFile, err)
	}
	effective := EffectiveOptions{
		CacheMode:          CacheMode(strings.ToLower(strings.TrimSpace(cfg.Effective.CacheMode))),
		CacheDir:           cfg.Effective.CacheDir,
		CacheMaxSize:       cfg.Effective.CacheMaxSize,
		CacheMaxAge:        msDuration(cfg.Effective.CacheMaxAgeMs),
		ReadAhead:          cfg.Effective.ReadAhead,
		ReadChunkSize:      cfg.Effective.ReadChunkSize,
		ReadChunkSizeLimit: cfg.Effective.ReadChunkSizeLimit,
		BufferSize:         cfg.Effective.BufferSize,
		DirCacheTime:       msDuration(cfg.Effective.DirCacheTimeMs),
		AttrTimeout:        msDuration(cfg.Effective.AttrTimeoutMs),
		ReadOnly:           cfg.ReadOnly || cfg.CapReadOnly || caps.ReadOnly,
		NetworkMode:        cfg.NetworkMode,
		VolumeName:         cfg.Volname,
		Debug:              cfg.Debug,
		Profile:            cfg.Effective.Profile,
	}
	opts := DefaultOptions()
	opts.NetworkMode = cfg.NetworkMode
	opts.VolumeName = cfg.Volname
	opts.ReadOnly = cfg.ReadOnly
	opts.Debug = cfg.Debug
	opts.CacheMode = effective.CacheMode
	if err := validateEffective(effective); err != nil {
		fatalReady(cfg.ReadyFile, err)
	}
	vfs, err := NewVFS(backend, effective)
	if err != nil {
		_ = backend.Close()
		fatalReady(cfg.ReadyFile, fmt.Errorf("initialize VFS: %w", err))
	}
	settings := MountSettings{
		MountPoint:  cfg.MountPoint,
		NetworkMode: effective.NetworkMode,
		VolumeName:  effective.VolumeName,
		Debug:       effective.Debug,
		ReadOnly:    effective.ReadOnly,
	}
	handle, err := MountFS(vfs, settings)
	if err != nil {
		_ = vfs.Close()
		fatalReady(cfg.ReadyFile, err)
	}
	// The mount point is live from here on. Any error must unmount before exit
	// so a half-initialized helper never leaves a drive behind.
	cleanup := func(unmount bool) error {
		var first error
		if unmount && handle != nil {
			if err := handle.Unmount(); err != nil {
				first = err
			}
		}
		if err := vfs.Close(); err != nil && first == nil {
			first = err
		}
		removeState(cfg.StateDir, cfg.MountID)
		return first
	}

	// Control endpoint: localhost only, authenticated with a per-mount random
	// token. It is what `cloudsync unmount` and `mount-status` use.
	controlToken := randomToken()
	unmountCh := make(chan struct{}, 1)
	requestUnmount := func() { select { case unmountCh <- struct{}{}: default: } }
	auth := func(r *http.Request) bool {
		got := r.Header.Get("X-CloudSync-Control")
		return len(got) == len(controlToken) && subtle.ConstantTimeCompare([]byte(got), []byte(controlToken)) == 1
	}
	mux := http.NewServeMux()
	var unmountOnce sync.Once
	var unmountErr error
	unmountMu := sync.Mutex{}
	doUnmount := func() error {
		unmountMu.Lock()
		defer unmountMu.Unlock()
		unmountOnce.Do(func() {
			unmountErr = cleanup(true)
			handle = nil
		})
		return unmountErr
	}
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			http.Error(w, `{"ok":false,"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":1,"ok":true,"mounted":true,"pid":`+fmt.Sprint(os.Getpid())+`}`)
	})
	mux.HandleFunc("/unmount", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"ok":false,"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !auth(r) {
			http.Error(w, `{"ok":false,"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		err := doUnmount()
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "ok": false, "error": err.Error()})
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "ok": true, "mount_point": cfg.MountPoint})
		}
		requestUnmount()
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = cleanup(true)
		fatalReady(cfg.ReadyFile, fmt.Errorf("start mount control endpoint: %w", err))
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if serveErr := server.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("control endpoint stopped: %v", serveErr)
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	ownedWriteVersion := 0
	if vfs.ownedBridge != nil && vfs.ownedBridge.ownedPart > 0 { ownedWriteVersion = 1 }
	if err := writeReady(cfg.ReadyFile, readyMessage{
		Version: 1, OK: true, PID: os.Getpid(), ControlPort: port,
		ControlToken: controlToken, MountPoint: cfg.MountPoint, MountedAt: time.Now().Unix(),
		OwnedWriteVersion: ownedWriteVersion,
	}); err != nil {
		_ = server.Close()
		_ = cleanup(true)
		log.Printf("error: write ready file: %v", err)
		return err
	}
	mode := "network"
	if !effective.NetworkMode {
		mode = "local"
	}
	log.Printf("mounted %s at %s (%s drive, profile %s, cache %s)", cfg.RemotePath, cfg.MountPoint, mode, effective.Profile, effective.CacheMode)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-unmountCh:
		// The /unmount handler already performed cleanup and wrote the reply.
	case <-sigCh:
		if err := doUnmount(); err != nil {
			log.Printf("unmount %s: %v", cfg.MountPoint, err)
		}
	}
	// Ensure cleanup ran even if the handler queued the request before finishing
	// (doUnmount is idempotent).
	if err := doUnmount(); err != nil {
		log.Printf("unmount %s: %v", cfg.MountPoint, err)
		_ = server.Close()
		removeState(cfg.StateDir, cfg.MountID)
		return err
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = server.Shutdown(shutdownCtx)
	cancel()
	log.Printf("unmounted %s", cfg.MountPoint)
	return nil
}

func validateEffective(o EffectiveOptions) error {
	switch o.CacheMode {
	case CacheModeOff, CacheModeMinimal, CacheModeWrites, CacheModeFull:
	case CacheModeAuto, "":
		return errors.New("helper requires a resolved vfs-cache-mode (auto must be resolved by the CLI)")
	default:
		return fmt.Errorf("invalid vfs-cache-mode %q", o.CacheMode)
	}
	if o.CacheMaxSize < 0 || o.CacheMaxAge < 0 || o.ReadAhead < 0 || o.ReadChunkSize <= 0 ||
		o.ReadChunkSizeLimit < 0 || o.BufferSize < 0 || o.DirCacheTime < 0 || o.AttrTimeout < 0 {
		return errors.New("invalid effective tuning values")
	}
	if o.ReadChunkSizeLimit > 0 && o.ReadChunkSizeLimit < o.ReadChunkSize {
		return errors.New("vfs-read-chunk-size-limit must be 0 or at least vfs-read-chunk-size")
	}
	if o.ReadOnly {
		// Read-only mounts never need a cache directory.
		return nil
	}
	if o.CacheMode != CacheModeOff && strings.TrimSpace(o.CacheDir) == "" {
		return fmt.Errorf("vfs-cache-dir must not be empty when vfs-cache-mode=%s", o.CacheMode)
	}
	return nil
}

// msDuration converts a millisecond count to time.Duration without the int64
// overflow that plain `time.Duration(ms) * time.Millisecond` has above
// MaxInt64/1e6 milliseconds. The Rust option parser clamps to the same bound;
// this is defense in depth for direct helper invocations.
func msDuration(ms int64) time.Duration {
	if ms <= 0 {
		return 0
	}
	const maxMs = int64(^uint64(0)>>1) / int64(time.Millisecond)
	if ms > maxMs {
		ms = maxMs
	}
	return time.Duration(ms) * time.Millisecond
}

// removeState drops this mount's per-mount record and refreshes the aggregate
// state file used by shell extensions and the desktop UI.
func removeState(stateDir, mountID string) {
	if stateDir == "" || mountID == "" {
		return
	}
	_ = os.Remove(filepath.Join(stateDir, mountID+".json"))
	rebuildStateFile(stateDir)
}

// mountRecordFile matches the per-mount state records written by the Rust CLI:
// 16 lower-case hex characters + .json (mount IDs have no hyphen).
var mountRecordFile = regexp.MustCompile(`^[0-9a-f]{16}\.json$`)

// rebuildStateFile recomposes state.json from the remaining per-mount records,
// classifying records whose helper pid is gone as stale. It is used after this
// helper unmounts itself (or exits with a retained-upload error) so shell menus
// and the desktop UI immediately reflect the change.
func rebuildStateFile(stateDir string) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return
	}
	mounts := make([]json.RawMessage, 0, len(entries))
	stale := make([]json.RawMessage, 0)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || name == "state.json" || !mountRecordFile.MatchString(name) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(stateDir, name))
		if err != nil {
			continue
		}
		var record map[string]any
		if json.Unmarshal(data, &record) != nil {
			continue
		}
		if state, _ := record["state"].(string); state == "unmounted" {
			continue
		}
		pid, _ := record["pid"].(float64)
		state, _ := record["state"].(string)
		if state != "error" && pid > 0 && processAlive(int(pid)) {
			mounts = append(mounts, json.RawMessage(data))
			continue
		}
		// Keep stale records visible (with state "stale") until the CLI
		// mount-status/unmount cleans them up.
		record["state"] = "stale"
		if encoded, merr := json.Marshal(record); merr == nil {
			stale = append(stale, json.RawMessage(encoded))
		}
	}
	payload := map[string]any{
		"version":    1,
		"mounts":     mounts,
		"stale":      stale,
		"updated_at": time.Now().Unix(),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	tmp := filepath.Join(stateDir, fmt.Sprintf("state.json.tmp-%d", os.Getpid()))
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(stateDir, "state.json"))
	}
}

// buildBackend constructs the requested backend.
func buildBackend(cfg *helperConfig) (Backend, Capabilities, error) {
	switch cfg.Backend {
	case "local", "":
		backend, err := NewLocalBackend(cfg.Root, cfg.ReadOnly || cfg.CapReadOnly)
		if err != nil {
			return nil, Capabilities{}, err
		}
		return backend, backend.Capabilities(), nil
	case "bridge":
		backend, err := NewBridgeBackend(cfg)
		if err != nil {
			return nil, Capabilities{}, err
		}
		return backend, backend.Capabilities(), nil
	default:
		return nil, Capabilities{}, fmt.Errorf("unsupported mount backend %q", cfg.Backend)
	}
}
