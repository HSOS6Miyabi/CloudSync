package mount

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

// Owned write wire adapter. Only an explicit backend capability enables this
// port; no ordinary bridge/local provider path issues this handshake or
// receives a second disk stage. A session is an opaque server-issued ID.
type ownedSessionReply struct {
	Session string `json:"session"`
	Size    int64  `json:"size"`
	State   string `json:"state"`
}
type ownedPendingReply struct {
	Entries []struct {
		Session string `json:"session"`
		Path    string `json:"path"`
		State   string `json:"state"`
	} `json:"entries"`
}
type ownedWriteHandle struct {
	backend        *bridgeBackend
	ctx            context.Context
	rel, id, state string
	size           int64
	modified       time.Time
	failed         bool // uncertain mutation/request: do not publish automatically
}

func (b *bridgeBackend) ownedBegin(ctx context.Context, rel string, resumeID string) (*ownedWriteHandle, error) {
	return b.ownedBeginMode(ctx, rel, resumeID, "")
}
func (b *bridgeBackend) ownedBeginMode(ctx context.Context, rel string, resumeID string, mode string) (*ownedWriteHandle, error) {
	if b.ownedPart <= 0 {
		return nil, os.ErrPermission
	}
	req := map[string]any{"path": b.path(rel)}
	op := "owned-write/begin"
	if resumeID != "" {
		op = "owned-write/resume"
		req["session"] = resumeID
	} else if mode != "" {
		req["mode"] = mode
	}
	var out ownedSessionReply
	if err := b.post(ctx, op, req, &out); err != nil {
		return nil, err
	}
	if len(out.Session) != 32 || out.Size < 0 || (resumeID != "" && out.Session != resumeID) ||
		(out.State != "open" && out.State != "sealed" && out.State != "committed") {
		return nil, errors.New("invalid exact mounted session response")
	}
	return &ownedWriteHandle{backend: b, ctx: ctx, rel: rel, id: out.Session, state: out.State, size: out.Size, modified: time.Now()}, nil
}
func (b *bridgeBackend) ownedPending(ctx context.Context) (ownedPendingReply, error) {
	var out ownedPendingReply
	if b.ownedPart <= 0 {
		return out, os.ErrPermission
	}
	err := b.post(ctx, "owned-write/pending", map[string]any{}, &out)
	return out, err
}
func (h *ownedWriteHandle) writable() error {
	if h.failed {
		return errors.New("mounted write request uncertain; exact server-owned source retained")
	}
	if h.state != "open" {
		return errors.New("fresh mounted source sealed/committed; replacement not qualified")
	}
	return nil
}
func (h *ownedWriteHandle) stat() os.FileInfo {
	return &fileInfo{entry: Entry{Size: h.size, ModTime: h.modified}, path: h.rel}
}
func (h *ownedWriteHandle) writeAt(p []byte, off int64) (int, error) {
	if err := h.writable(); err != nil {
		return 0, err
	}
	if off < 0 || int64(len(p)) > int64(^uint64(0)>>1)-off {
		return 0, os.ErrInvalid
	}
	total := 0
	for len(p) > 0 {
		n := min(len(p), h.backend.ownedPart)
		q := url.Values{"session": {h.id}, "offset": {strconv.FormatInt(off+int64(total), 10)}, "size": {strconv.Itoa(n)}}
		req, err := http.NewRequestWithContext(h.ctx, http.MethodPut, h.backend.base+"/vfs/owned-write/write?"+q.Encode(), bytes.NewReader(p[:n]))
		if err != nil {
			return total, err
		}
		req.Header.Set("X-CloudSync-VFS-Token", h.backend.token)
		req.ContentLength = int64(n)
		// Explicit mutation is never retried by this adapter. A lost or
		// partial response leaves the actual server source retained; it is
		// not safe to automatically commit unknown request coverage.
		resp, err := h.backend.client.Do(req)
		if err != nil {
			h.failed = true
			return total, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err != nil {
			h.failed = true
			return total, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			h.failed = true
			return total, bridgeError(resp.StatusCode, body)
		}
		var result struct {
			Written int `json:"written"`
		}
		if err := json.Unmarshal(body, &result); err != nil || result.Written != n {
			h.failed = true
			return total, errors.New("mounted write acknowledgment differs")
		}
		total += n
		p = p[n:]
		if end := off + int64(total); end > h.size {
			h.size = end
		}
		h.modified = time.Now()
	}
	return total, nil
}
func (h *ownedWriteHandle) readAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	if h.failed || h.state != "open" {
		return 0, errors.New("closed or uncertain mounted source; reopen exact retained session")
	}
	total := 0
	for len(p) > 0 {
		n := min(len(p), h.backend.ownedPart)
		q := url.Values{"session": {h.id}, "offset": {strconv.FormatInt(off+int64(total), 10)}, "size": {strconv.Itoa(n)}}
		req, err := http.NewRequestWithContext(h.ctx, http.MethodGet, h.backend.base+"/vfs/owned-write/read?"+q.Encode(), nil)
		if err != nil {
			return total, err
		}
		req.Header.Set("X-CloudSync-VFS-Token", h.backend.token)
		resp, err := h.backend.client.Do(req)
		if err != nil {
			return total, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			return total, bridgeError(resp.StatusCode, body)
		}
		got, err := io.ReadFull(resp.Body, p[:n])
		resp.Body.Close()
		total += got
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return total, io.EOF
		}
		if err != nil {
			return total, err
		}
		p = p[got:]
	}
	return total, nil
}
func (h *ownedWriteHandle) truncate(size int64) error {
	if err := h.writable(); err != nil {
		return err
	}
	if size < 0 {
		return os.ErrInvalid
	}
	var result struct {
		Size int64 `json:"size"`
	}
	if err := h.backend.post(h.ctx, "owned-write/truncate", map[string]any{"session": h.id, "size": size}, &result); err != nil {
		h.failed = true
		return err
	}
	if result.Size != size {
		h.failed = true
		return errors.New("mounted truncate acknowledgment differs")
	}
	h.size = size
	h.modified = time.Now()
	return nil
}
func (h *ownedWriteHandle) syncSource() error {
	if err := h.writable(); err != nil {
		return err
	}
	var result struct {
		Size int64 `json:"size"`
	}
	if err := h.backend.post(h.ctx, "owned-write/sync", map[string]any{"session": h.id}, &result); err != nil {
		h.failed = true
		return err
	}
	if result.Size != h.size {
		h.failed = true
		return errors.New("mounted source sync extent differs")
	}
	return nil
}
func (h *ownedWriteHandle) commit() error {
	if h.failed {
		return errors.New("uncertain mounted write source retained; automatic publication refused")
	}
	if h.state == "committed" {
		return nil
	}
	var result ownedSessionReply
	// This endpoint admits only exact known no-publication sealed retry, or
	// returns the same already committed durable receipt. Unknown never replays.
	err := h.backend.post(h.ctx, "owned-write/commit", map[string]any{"session": h.id, "path": h.backend.path(h.rel), "size": h.size}, &result)
	if err != nil {
		h.state = "sealed"
		return err
	}
	if result.Session != h.id || result.Size != h.size || result.State != "committed" {
		h.state = "sealed"
		return errors.New("mounted publication receipt differs")
	}
	h.state = "committed"
	return nil
}
