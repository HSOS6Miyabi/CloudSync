package mount

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// bridgeBackend talks to the local CloudSync VFS bridge served by the Rust
// `cloudsync mount` process. The bridge exposes a CloudSync direct-storage
// backend (S3, WebDAV, SFTP, FTP/FTPS) through remote_store::Store.
//
// Only loopback HTTP is used, authenticated with a per-invocation random
// token. The backend implements the same Backend port as localBackend so the
// proven VFS/cache/options code is shared unchanged.
type bridgeBackend struct {
	base       string
	token      string
	remotePath string
	client     *http.Client
	caps                     Capabilities
	ownedPart                int  // positive only after explicit authenticated owned-session capability handshake
	ownedExistingRawTruncate bool // true only after explicit v2 existing_raw_truncate capability handshake
}

type bridgeEntry struct {
	Name         string  `json:"name"`
	Size         int64   `json:"size"`
	ModifiedUnix float64 `json:"modified_unix"`
	IsDir        bool    `json:"is_dir"`
	ID           string  `json:"id"`
}

func (e bridgeEntry) entry() Entry {
	var mod time.Time
	if e.ModifiedUnix > 0 {
		sec := int64(e.ModifiedUnix)
		nsec := int64((e.ModifiedUnix - float64(sec)) * 1e9)
		mod = time.Unix(sec, nsec)
	}
	return Entry{Name: e.Name, Size: e.Size, ModTime: mod, IsDir: e.IsDir, ID: e.ID}
}

func NewBridgeBackend(cfg *helperConfig) (*bridgeBackend, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, errors.New("bridge backend requires an endpoint")
	}
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") && !strings.HasPrefix(endpoint, "http://localhost:") {
		return nil, fmt.Errorf("bridge endpoint must be loopback HTTP, got %q", endpoint)
	}
	if len(cfg.Token) < 16 {
		return nil, errors.New("bridge token is missing or too short")
	}
	name := cfg.BackendName
	if name == "" {
		name = "remote"
	}
	label := cfg.BackendLabel
	if label == "" {
		label = "CloudSync remote storage"
	}
	b := &bridgeBackend{
		base:       endpoint,
		token:      cfg.Token,
		remotePath: strings.Trim(cfg.RemotePath, "/"),
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:                 nil, // never send loopback traffic through a proxy
				MaxIdleConns:          64,
				MaxIdleConnsPerHost:   64,
				IdleConnTimeout:       90 * time.Second,
				ResponseHeaderTimeout: 5 * time.Minute,
			},
		},
		caps: Capabilities{
			Driver:       name,
			Name:         label,
			Local:        false,
			ReadOnly:     cfg.CapReadOnly || cfg.ReadOnly,
			RangeReads:   true,
			RandomWrites: true,
		},
	}
	if cfg.OwnedRandomWrites {
		var capability struct {
			Version             int  `json:"version"`
			FreshCreate         bool `json:"fresh_create"`
			FreshOnly           bool `json:"fresh_create_only"`
			ExistingRawTruncate bool `json:"existing_raw_truncate"`
			MaxPart             int  `json:"max_part"`
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := b.post(ctx, "owned-write/capability", map[string]any{}, &capability)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("qualified owned write bridge unavailable (no fallback): %w", err)
		}
		if capability.MaxPart <= 0 || capability.MaxPart > 4<<20 {
			return nil, errors.New("invalid owned write max_part capability")
		}
		switch capability.Version {
		case 1:
			if !capability.FreshOnly || capability.ExistingRawTruncate {
				return nil, errors.New("invalid owned v1 fresh-write capability")
			}
			b.ownedPart = capability.MaxPart
			b.ownedExistingRawTruncate = false
		case 2:
			if !capability.FreshCreate {
				return nil, errors.New("invalid owned v2 write capability")
			}
			b.ownedPart = capability.MaxPart
			b.ownedExistingRawTruncate = capability.ExistingRawTruncate
		default:
			return nil, fmt.Errorf("unsupported owned write capability version %d", capability.Version)
		}
	}
	return b,nil
}

func (b *bridgeBackend) Capabilities() Capabilities { return b.caps }

func bridgeError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &payload) == nil && payload.Error != "" {
		msg = payload.Error
	}
	if len(msg) > 600 {
		msg = msg[:600] + "…"
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	if lower := strings.ToLower(msg); strings.Contains(lower, "directory is not empty") ||
		strings.Contains(lower, "directory not empty") || strings.Contains(lower, "is not empty") ||
		strings.Contains(lower, "still contains items") || strings.Contains(lower, "gained items") {
		return directoryNotEmptyError()
	}
	switch status {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", os.ErrNotExist, msg)
	case http.StatusConflict:
		return fmt.Errorf("%w: %s", os.ErrExist, msg)
	case http.StatusForbidden, http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", os.ErrPermission, msg)
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w: %s", os.ErrInvalid, msg)
	default:
		return fmt.Errorf("CloudSync storage bridge: %s (HTTP %d)", msg, status)
	}
}

func (b *bridgeBackend) post(ctx context.Context, op string, request any, out any) error {
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.base+"/vfs/"+op, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CloudSync-VFS-Token", b.token)
	resp, err := b.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("CloudSync storage bridge is unavailable: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return bridgeError(resp.StatusCode, body)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode bridge response for %s: %w", op, err)
		}
	}
	return nil
}

func (b *bridgeBackend) path(rel string) string {
	rel = strings.Trim(rel, "/")
	if b.remotePath == "" {
		return rel
	}
	if rel == "" || rel == "." {
		return b.remotePath
	}
	return b.remotePath + "/" + rel
}

func (b *bridgeBackend) List(ctx context.Context, rel string) ([]Entry, error) {
	var resp struct {
		Entries []bridgeEntry `json:"entries"`
	}
	if err := b.post(ctx, "list", map[string]any{"path": b.path(rel)}, &resp); err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(resp.Entries))
	for _, item := range resp.Entries {
		out = append(out, item.entry())
	}
	return out, nil
}

func (b *bridgeBackend) Stat(ctx context.Context, rel string) (Entry, error) {
	var entry bridgeEntry
	if err := b.post(ctx, "stat", map[string]any{"path": b.path(rel)}, &entry); err != nil {
		return Entry{}, err
	}
	return entry.entry(), nil
}

type httpReadCloser struct {
	io.ReadCloser
}

func (b *bridgeBackend) OpenRange(ctx context.Context, rel string, offset, length int64) (io.ReadCloser, error) {
	if offset < 0 {
		return nil, fmt.Errorf("%w: negative range offset %d", os.ErrInvalid, offset)
	}
	q := url.Values{}
	q.Set("path", b.path(rel))
	q.Set("offset", strconv.FormatInt(offset, 10))
	if length >= 0 {
		q.Set("length", strconv.FormatInt(length, 10))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.base+"/vfs/read?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-CloudSync-VFS-Token", b.token)
	resp, err := b.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("CloudSync storage bridge is unavailable: %w", err)
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		resp.Body.Close()
		return io.NopCloser(strings.NewReader("")), nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		return nil, bridgeError(resp.StatusCode, body)
	}
	return &httpReadCloser{ReadCloser: resp.Body}, nil
}

func (b *bridgeBackend) Create(ctx context.Context, rel string, r io.Reader, size int64, modTime time.Time, overwrite bool) error {
	if b.ownedPart > 0 { return errors.New("owned fresh-write bridge forbids generic upload fallback") }
	q := url.Values{}
	q.Set("path", b.path(rel))
	q.Set("overwrite", strconv.FormatBool(overwrite))
	if size >= 0 {
		q.Set("size", strconv.FormatInt(size, 10))
	}
	if !modTime.IsZero() {
		q.Set("mtime", strconv.FormatInt(modTime.Unix(), 10))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, b.base+"/vfs/write?"+q.Encode(), r)
	if err != nil {
		return err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	req.Header.Set("X-CloudSync-VFS-Token", b.token)
	resp, err := b.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("CloudSync storage bridge is unavailable: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return bridgeError(resp.StatusCode, body)
	}
	return nil
}

func (b *bridgeBackend) MakeDir(ctx context.Context, rel string) error {
	return b.post(ctx, "mkdir", map[string]any{"path": b.path(rel)}, nil)
}

func (b *bridgeBackend) Remove(ctx context.Context, rel string) error {
	return b.post(ctx, "remove", map[string]any{"path": b.path(rel)}, nil)
}

func (b *bridgeBackend) Rename(ctx context.Context, oldRel, newRel string) error {
	if b.path(oldRel) == b.path(newRel) {
		return nil
	}
	return b.post(ctx, "rename", map[string]any{"old": b.path(oldRel), "new": b.path(newRel)}, nil)
}

func (b *bridgeBackend) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = b.post(ctx, "close", map[string]any{}, nil)
	b.client.CloseIdleConnections()
	return nil
}
