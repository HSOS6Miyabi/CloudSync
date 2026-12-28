//go:build windows

// Test-only independent producer. Copy this file (and only this file) into
// drivers/chunk of an isolated OpenList HEAD 812488e2... worktree.
// No server, credentials, HTTP endpoint or real storage is used.
package chunk

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "github.com/OpenListTeam/OpenList/v4/drivers/local"
	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/OpenListTeam/OpenList/v4/internal/db"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/OpenListTeam/OpenList/v4/internal/stream"
	"github.com/OpenListTeam/OpenList/v4/pkg/http_range"
	"github.com/OpenListTeam/OpenList/v4/pkg/utils"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

const csFixturePart int64 = 64 * 1024
const csFixtureSize int64 = 2*csFixturePart + 17
const csFixtureName = "foreign.bin"
const csFixtureSuffix = ".jpg"

type csFixtureReader struct{ pos int64 }

func (r *csFixtureReader) Read(p []byte) (int, error) {
	if r.pos == csFixtureSize {
		return 0, io.EOF
	}
	if left := csFixtureSize - r.pos; int64(len(p)) > left {
		p = p[:int(left)]
	}
	for i := range p {
		p[i] = byte((r.pos + int64(i)) % 251)
	}
	r.pos += int64(len(p))
	return len(p), nil
}

func csFixtureOrdinary(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	attr, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok || attr.FileAttributes&0x00441400 != 0 || info.IsDir() != dir || info.Mode()&os.ModeSymlink != 0 || (!dir && !info.Mode().IsRegular()) {
		return fmt.Errorf("nonordinary fixture path: %s", filepath.Base(path))
	}
	return nil
}

func TestCSForeignActualChunkProducerLocalOnly(t *testing.T) {
	if os.Getenv("CS_OWN_OPENLIST_CHUNK_PRODUCER") != "EXACT_OPENLIST_CHUNK_LOCAL_FOREIGN_V1" {
		t.Fatal("explicit owned fixture permit required")
	}
	root := os.Getenv("CS_OWN_OPENLIST_CHUNK_ROOT")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("canonical owned root required")
	}
	leaf := filepath.Base(root)
	nonce, ok := strings.CutPrefix(leaf, "olc-")
	if !ok || len(nonce) != 16 {
		t.Fatal("unique fixture root name required")
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		t.Fatal("fixture nonce invalid")
	}
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil || !strings.EqualFold(rootResolved, root) {
		t.Fatal("linked or unknown root")
	}
	for current := root; ; current = filepath.Dir(current) {
		if err := csFixtureOrdinary(current, true); err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("fresh empty fixture root required")
	}
	physical := filepath.Join(root, "foreign")
	if err = os.Mkdir(physical, 0700); err != nil {
		t.Fatal(err)
	}
	if err = csFixtureOrdinary(physical, true); err != nil {
		t.Fatal(err)
	}
	// Isolated process-global state; only this selector runs in a fresh process.
	// The actual Local driver is registered, no production config/database opened.
	conf.Conf = conf.DefaultConfig(filepath.Join(root, "unused-config"))
	gormDB, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gormDB.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db.Init(gormDB)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ctx = context.WithValue(ctx, conf.SkipHookKey, struct{}{})
	add, err := json.Marshal(map[string]any{"root_folder_path": physical, "thumbnail": false, "show_hidden": true, "mkdir_perm": "700"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = op.CreateStorage(ctx, model.Storage{Driver: "Local", MountPath: "/cs-owned-local", Addition: string(add)}); err != nil {
		t.Fatal(err)
	}
	driver := &Chunk{Addition: Addition{RemotePath: "/cs-owned-local", PartSize: csFixturePart, ChunkLargeFileOnly: true, ChunkPrefix: "[openlist_chunk]", CustomExt: csFixtureSuffix, StoreHash: true, NumListWorkers: 1, ShowHidden: true}}
	if err = driver.Init(ctx); err != nil {
		t.Fatal(err)
	}
	md := md5.New()
	s1 := sha1.New()
	s256 := sha256.New()
	written, err := io.CopyBuffer(io.MultiWriter(md, s1, s256), &csFixtureReader{}, make([]byte, 64*1024))
	if err != nil || written != csFixtureSize {
		t.Fatal("independent input hash extent", err)
	}
	hashes := map[*utils.HashType]string{utils.MD5: hex.EncodeToString(md.Sum(nil)), utils.SHA1: hex.EncodeToString(s1.Sum(nil)), utils.SHA256: hex.EncodeToString(s256.Sum(nil))}
	input := &stream.FileStream{Ctx: ctx, Obj: &model.Object{Name: csFixtureName, Size: csFixtureSize, Modified: time.Now(), HashInfo: utils.NewHashInfoByMap(hashes)}, Reader: &csFixtureReader{}, Mimetype: "application/octet-stream"}
	parent := &model.Object{Path: "/", Name: "/", IsFolder: true}
	// Primary evidence: exact real Chunk.Put code, not a duplicate of its layout.
	if err = driver.Put(ctx, parent, input, func(float64) {}); err != nil {
		t.Fatal(err)
	}
	if err = input.Close(); err != nil {
		t.Fatal(err)
	}
	listed, err := driver.List(ctx, parent, model.ListArgs{Refresh: true})
	if err != nil || len(listed) != 1 || listed[0].GetName() != csFixtureName || listed[0].IsDir() || listed[0].GetSize() != csFixtureSize {
		t.Fatal("actual Chunk.List extent", err)
	}
	obj, err := driver.Get(ctx, "/"+csFixtureName)
	if err != nil || obj.IsDir() || obj.GetName() != csFixtureName || obj.GetSize() != csFixtureSize {
		t.Fatal("actual Chunk.Get extent", err)
	}
	for kind, want := range hashes {
		if obj.GetHash().GetHash(kind) != want {
			t.Fatalf("actual marker hash %s differs", kind.Name)
		}
	}
	link, err := driver.Link(ctx, obj, model.LinkArgs{})
	if err != nil || link.RangeReader == nil {
		t.Fatal("actual Chunk.Link", err)
	}
	defer link.Close()
	reader, err := link.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: -1})
	if err != nil {
		t.Fatal(err)
	}
	readHash := sha256.New()
	readBytes, err := io.CopyBuffer(readHash, io.LimitReader(reader, csFixtureSize+1), make([]byte, 64*1024))
	closeErr := reader.Close()
	if err != nil || closeErr != nil || readBytes != csFixtureSize || hex.EncodeToString(readHash.Sum(nil)) != hashes[utils.SHA256] {
		t.Fatal("actual full Chunk.Link readback", err, closeErr)
	}
	files, err := os.ReadDir(physical)
	if err != nil || len(files) != 1 || files[0].Name() != "[openlist_chunk]"+csFixtureName || !files[0].IsDir() {
		t.Fatal("actual Local physical group", err)
	}
	group := filepath.Join(physical, files[0].Name())
	if err = csFixtureOrdinary(group, true); err != nil {
		t.Fatal(err)
	}
	expected := map[string]int64{"0.jpg": csFixturePart, "1.jpg": csFixturePart, "2.jpg": 17}
	for kind, h := range hashes {
		expected[fmt.Sprintf("hash_%s_%s%s", kind.Name, h, csFixtureSuffix)] = 1
	}
	members, err := os.ReadDir(group)
	if err != nil || len(members) != len(expected) {
		t.Fatal("actual Local physical members", err)
	}
	for _, member := range members {
		if err = csFixtureOrdinary(filepath.Join(group, member.Name()), false); err != nil {
			t.Fatal(err)
		}
		extent, ok := expected[member.Name()]
		info, err := member.Info()
		if !ok || err != nil || !info.Mode().IsRegular() || info.Size() != extent {
			t.Fatal("physical member mismatch", member.Name(), err)
		}
		if extent == 1 {
			v, err := os.ReadFile(filepath.Join(group, member.Name()))
			if err != nil || len(v) != 1 || v[0] != 0 {
				t.Fatal("actual hash marker byte", err)
			}
		}
	}
	// No fake provider receipt; this marker is only emitted after actual calls.
	t.Logf("CS_OPENLIST_CHUNK_PRODUCER actual_put_list_get_link=true bytes=%d sha256=%s members=%d", readBytes, hashes[utils.SHA256], len(members))
}
