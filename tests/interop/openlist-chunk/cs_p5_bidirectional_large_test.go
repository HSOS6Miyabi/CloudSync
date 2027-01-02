//go:build windows

// P5 bidirectional >1GiB real OpenList interoperability tests (Raw Chunk + Crypt over Chunk).
// Copy into drivers/chunk of an isolated OpenList 812488e2... tree alongside
// the tracked fixtures if needed. Both >1GiB producer entry points are in this file.
package chunk

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/OpenListTeam/OpenList/v4/drivers/crypt"
	_ "github.com/OpenListTeam/OpenList/v4/drivers/local"
	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/OpenListTeam/OpenList/v4/internal/db"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
	"github.com/OpenListTeam/OpenList/v4/internal/stream"
	"github.com/OpenListTeam/OpenList/v4/pkg/http_range"
	"github.com/OpenListTeam/OpenList/v4/pkg/utils"
	"github.com/glebarez/sqlite"
	rcCrypt "github.com/rclone/rclone/backend/crypt"
	"github.com/zeebo/blake3"
	"gorm.io/gorm"
)

type csMod251Stream struct {
	pos  int64
	size int64
}

func (r *csMod251Stream) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	if left := r.size - r.pos; int64(len(p)) > left {
		p = p[:int(left)]
	}
	for i := range p {
		p[i] = byte((r.pos + int64(i)) % 251)
	}
	r.pos += int64(len(p))
	return len(p), nil
}

type csP5OpenListReceipt struct {
	Direction            string `json:"direction"`
	OpenListCommit       string `json:"openlist_commit"`
	GoVersion            string `json:"go_version"`
	LogicalName          string `json:"logical_name"`
	LogicalBytes         int64  `json:"logical_bytes"`
	LogicalSHA256        string `json:"logical_sha256"`
	StoredSHA256         string `json:"stored_sha256,omitempty"`
	StoredBytes          int64  `json:"stored_bytes,omitempty"`
	LogicalBLAKE3        string `json:"logical_blake3"`
	InputConsumedBytes   int64  `json:"input_consumed_bytes,omitempty"`
	FullReadbackVerified bool   `json:"full_readback_verified"`
	PartBytes            int64  `json:"part_bytes"`
	PhysicalMembers      int    `json:"physical_members"`
	DataParts            *int   `json:"data_parts,omitempty"`
	MarkerCount          *int   `json:"marker_count,omitempty"`
	RangeBoundaryCheck   bool   `json:"range_boundary_check"`
	WrongKeyRejected     bool   `json:"wrong_key_rejected"`
	GoHeapAllocBytes     uint64 `json:"go_heap_alloc_bytes"`
	GoSysBytes           uint64 `json:"go_sys_bytes"`
	ElapsedMs            int64  `json:"elapsed_ms"`
}

// Only a fresh private local Windows fixture, never a real storage tree,
// production config or database. Runner also verifies identities/ACLs.
func requireCSP5Ordinary(t *testing.T, path string, isDir bool) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal("fixture lstat:", err)
	}
	attr, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok || attr.FileAttributes&0x00441400 != 0 || info.IsDir() != isDir ||
		info.Mode()&os.ModeSymlink != 0 || (!isDir && !info.Mode().IsRegular()) {
		t.Fatal("nonordinary fixture path:", filepath.Base(path))
	}
}

func requireCSP5OwnedRoot(t *testing.T) string {
	t.Helper()
	root := os.Getenv("CS_P5_OPENLIST_OWNED_ROOT")
	vol := filepath.VolumeName(root)
	nonce, ok := strings.CutPrefix(filepath.Base(root), "ol-p5-")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || len(vol) != 2 ||
		vol[1] != ':' || !ok || len(nonce) != 16 {
		t.Fatal("canonical private local fixture root ol-p5-<16 hex> required")
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		t.Fatal("invalid fixture nonce")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || !strings.EqualFold(resolved, root) {
		t.Fatal("linked or unresolved fixture root")
	}
	for current := root; ; current = filepath.Dir(current) {
		requireCSP5Ordinary(t, current, true)
		if filepath.Dir(current) == current {
			break
		}
	}
	return root
}

func requireCSP5Dir(t *testing.T, root, dir string, empty bool) {
	t.Helper()
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !strings.EqualFold(filepath.Dir(dir), root) {
		t.Fatal("fixture directory must be a direct owned-root child")
	}
	requireCSP5Ordinary(t, dir, true)
	if empty {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatal("fresh empty fixture output directory required", err)
		}
	}
}

func requireCSP5Receipt(t *testing.T, root, path string) {
	t.Helper()
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.EqualFold(filepath.Dir(path), root) ||
		strings.ToLower(filepath.Ext(path)) != ".json" {
		t.Fatal("receipt must be a direct owned-root .json child")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("receipt must not already exist")
	}
}

func writeCSP5Receipt(t *testing.T, path string, value any) {
	t.Helper()
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := out.Write(encoded)
	syncErr := out.Sync()
	closeErr := out.Close()
	if n != len(encoded) || writeErr != nil || syncErr != nil || closeErr != nil {
		t.Fatal("receipt create/write/sync", n, writeErr, syncErr, closeErr)
	}
}

func requireCSP5Digest(t *testing.T, digest, what string) {
	t.Helper()
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		t.Fatal("invalid digest:", what)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		t.Fatal("invalid digest:", what, err)
	}
}

// A plaintext range must straddle the first physical encrypted chunk boundary,
// not merely the same numerical logical offset after crypt framing.
func csP5CryptLogicalBoundary(partBytes int64) int64 {
	const headerSize int64 = 32
	const plainBlock int64 = 64 * 1024
	const tagSize int64 = 16
	wireOff := partBytes - headerSize
	block := wireOff / (plainBlock + tagSize)
	inBlock := wireOff % (plainBlock + tagSize)
	if inBlock < tagSize {
		inBlock = tagSize
	}
	return block*plainBlock + inBlock - tagSize
}

func checkCSP5Range(t *testing.T, ctx context.Context, link *model.Link, boundary int64, what string) {
	t.Helper()
	start := boundary - 113
	const length int64 = 4096
	reader, err := link.RangeReader.RangeRead(ctx, http_range.Range{Start: start, Length: length})
	if err != nil {
		t.Fatal(what, "boundary RangeRead:", err)
	}
	actual, err := io.ReadAll(io.LimitReader(reader, length+1))
	closeErr := reader.Close()
	if err != nil || closeErr != nil || int64(len(actual)) != length {
		t.Fatalf("%s boundary read len=%d err=%v close=%v", what, len(actual), err, closeErr)
	}
	for i, b := range actual {
		if b != byte((start+int64(i))%251) {
			t.Fatalf("%s boundary differs at logical offset %d", what, start+int64(i))
		}
	}
}

// Actual reopened native driver Link, independent of both the Put reader
// and CS import. Both receipt digests in one bounded 64KiB buffered pass.
func checkCSP5Full(t *testing.T, ctx context.Context, link *model.Link, size int64, wantSHA, wantB3, what string) (string, string) {
	t.Helper()
	reader, err := link.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: -1})
	if err != nil {
		t.Fatal(what, "full RangeRead:", err)
	}
	sha, b3 := sha256.New(), blake3.New()
	n, err := io.CopyBuffer(io.MultiWriter(sha, b3), io.LimitReader(reader, size+1), make([]byte, 64*1024))
	closeErr := reader.Close()
	gotSHA, gotB3 := hex.EncodeToString(sha.Sum(nil)), hex.EncodeToString(b3.Sum(nil))
	if err != nil || closeErr != nil || n != size || gotSHA != wantSHA || gotB3 != wantB3 {
		t.Fatalf("%s full readback n=%d sha256=%s want=%s blake3=%s want=%s err=%v close=%v",
			what, n, gotSHA, wantSHA, gotB3, wantB3, err, closeErr)
	}
	return gotSHA, gotB3
}

func checkCSP5Group(t *testing.T, outDir, wireName string, wireSize, partBytes int64, hashes map[*utils.HashType]string) (int, int) {
	t.Helper()
	groupName := "[openlist_chunk]" + wireName
	roots, err := os.ReadDir(outDir)
	if err != nil || len(roots) != 1 || roots[0].Name() != groupName || !roots[0].IsDir() {
		t.Fatal("actual single physical group", err)
	}
	groupDir := filepath.Join(outDir, groupName)
	requireCSP5Ordinary(t, groupDir, true)
	expectedParts := make(map[string]int64)
	for i, left := 0, wireSize; left > 0; i++ {
		n := left
		if n > partBytes {
			n = partBytes
		}
		expectedParts[fmt.Sprintf("%d.jpg", i)] = n
		left -= n
	}
	expectedMarkers := make(map[string]struct{})
	for kind, digest := range hashes {
		expectedMarkers[fmt.Sprintf("hash_%s_%s.jpg", kind.Name, digest)] = struct{}{}
	}
	members, err := os.ReadDir(groupDir)
	if err != nil || len(members) != len(expectedParts)+len(expectedMarkers) {
		t.Fatalf("actual physical member count %d want=%d err=%v", len(members), len(expectedParts)+len(expectedMarkers), err)
	}
	parts, markers := 0, 0
	for _, m := range members {
		path := filepath.Join(groupDir, m.Name())
		requireCSP5Ordinary(t, path, false)
		info, err := m.Info()
		if err != nil {
			t.Fatal("member info", err)
		}
		if extent, ok := expectedParts[m.Name()]; ok {
			if info.Size() != extent {
				t.Fatal("data part extent differs", m.Name(), info.Size(), extent)
			}
			parts++
		} else if _, ok := expectedMarkers[m.Name()]; ok {
			if info.Size() != 1 {
				t.Fatal("marker extent differs", m.Name())
			}
			b, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(b, []byte{0}) {
				t.Fatal("marker content differs", m.Name(), err)
			}
			markers++
		} else {
			t.Fatal("unexpected physical member", m.Name())
		}
	}
	return parts, markers
}

func checkCSP5WrongKey(t *testing.T, ctx context.Context, remotePath, pw, salt string, obj model.Obj) {
	t.Helper()
	wrong := &crypt.Crypt{Addition: crypt.Addition{
		FileNameEnc: "off", DirNameEnc: "false", RemotePath: remotePath,
		Password: pw + "-wrong-key", Salt: salt, EncryptedSuffix: ".bin",
		FileNameEncoding: "base64", ShowHidden: true,
	}}
	if err := wrong.Init(ctx); err != nil {
		t.Fatal("init wrongCrypt:", err)
	}
	link, err := wrong.Link(ctx, obj, model.LinkArgs{})
	if err != nil {
		t.Fatal("wrong-key driver could not open the same object", err)
	}
	if link == nil || link.RangeReader == nil {
		t.Fatal("wrong-key test has no actual read path")
	}
	defer link.Close()
	reader, err := link.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: 65536})
	if err != nil {
		if !errors.Is(err, rcCrypt.ErrorEncryptedBadBlock) {
			t.Fatal("wrong-key range failed for unrelated reason", err)
		}
		return
	}
	_, readErr := io.ReadAll(io.LimitReader(reader, 65537))
	_ = reader.Close()
	if !errors.Is(readErr, rcCrypt.ErrorEncryptedBadBlock) {
		t.Fatal("actual OpenList wrong password did not fail block authentication", readErr)
	}
}

func initIsolatedOpenListDB(t *testing.T, root string) func() {
	t.Helper()
	conf.Conf = conf.DefaultConfig(filepath.Join(root, "unused-openlist-conf"))
	gormDB, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal("open memory sqlite:", err)
	}
	sqlDB, err := gormDB.DB()
	if err != nil {
		t.Fatal("unwrap sqlDB:", err)
	}
	db.Init(gormDB)
	return func() { _ = sqlDB.Close() }
}

// TestCSP5OpenListReadCSProducedBeyond1GiBRawAndCrypt verifies that real OpenList
// native drivers (`Local` + `Chunk`, and `Local` + `Chunk` + `Crypt` with
// `filename_encryption=off`) list, stat, full-stream read, and cross-chunk range-read
// >1GiB files written by CloudSync's streaming chunk pipeline, and reject wrong keys.
func TestCSP5OpenListReadCSProducedBeyond1GiBRawAndCrypt(t *testing.T) {
	if os.Getenv("CS_P5_OPENLIST_VERIFY_CS_EXPORT") != "EXACT_P5_CS_TO_OPENLIST_1GIB_V1" {
		t.Skip("requires CS_P5_OPENLIST_VERIFY_CS_EXPORT=EXACT_P5_CS_TO_OPENLIST_1GIB_V1")
	}
	rawDir := os.Getenv("CS_P5_OPENLIST_RAW_DIR")
	cryptDir := os.Getenv("CS_P5_OPENLIST_CRYPT_DIR")
	receiptOut := os.Getenv("CS_P5_OPENLIST_RECEIPT_JSON")
	wantRawSHA := os.Getenv("CS_P5_WANT_RAW_SHA256")
	wantCryptSHA := os.Getenv("CS_P5_WANT_CRYPT_SHA256")
	wantRawB3 := os.Getenv("CS_P5_WANT_RAW_BLAKE3")
	wantCryptB3 := os.Getenv("CS_P5_WANT_CRYPT_BLAKE3")
	pw := os.Getenv("CS_P5_CRYPT_PASSWORD")
	salt := os.Getenv("CS_P5_CRYPT_SALT")
	if pw == "" {
		t.Fatal("missing synthetic crypt password")
	}
	root := requireCSP5OwnedRoot(t)
	requireCSP5Dir(t, root, rawDir, false)
	requireCSP5Dir(t, root, cryptDir, false)
	if strings.EqualFold(rawDir, cryptDir) {
		t.Fatal("raw and crypt inputs must be distinct")
	}
	requireCSP5Receipt(t, root, receiptOut)
	requireCSP5Digest(t, wantRawSHA, "CS raw SHA256")
	requireCSP5Digest(t, wantCryptSHA, "CS crypt SHA256")
	requireCSP5Digest(t, wantRawB3, "CS raw BLAKE3")
	requireCSP5Digest(t, wantCryptB3, "CS crypt BLAKE3")

	const rawName = "cs-openlist-raw-1gib.bin"
	const rawSize int64 = 1024*1024*1024 + 17
	const cryptName = "cs-openlist-crypt-1gib.dat"
	const cryptSize int64 = 1024*1024*1024 + 49175
	const partBytes int64 = 16 * 1024 * 1024

	cleanup := initIsolatedOpenListDB(t, filepath.Dir(receiptOut))
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	ctx = context.WithValue(ctx, conf.SkipHookKey, struct{}{})

	// 1) Mount Raw Local + Chunk and read CS-produced >1GiB raw chunk group
	startRaw := time.Now()
	rawAdd, _ := json.Marshal(map[string]any{
		"root_folder_path": rawDir,
		"thumbnail":        false,
		"show_hidden":      true,
		"mkdir_perm":       "700",
	})
	if _, err := op.CreateStorage(ctx, model.Storage{
		Driver:    "Local",
		MountPath: "/p5-raw-local",
		Addition:  string(rawAdd),
	}); err != nil {
		t.Fatal("mount raw Local:", err)
	}
	rawChunk := &Chunk{
		Addition: Addition{
			RemotePath:         "/p5-raw-local",
			PartSize:           partBytes,
			ChunkLargeFileOnly: true,
			ChunkPrefix:        "[openlist_chunk]",
			CustomExt:          ".jpg",
			StoreHash:          true,
			NumListWorkers:     2,
			ShowHidden:         true,
		},
	}
	if err := rawChunk.Init(ctx); err != nil {
		t.Fatal("init raw Chunk:", err)
	}
	rootObj := &model.Object{Path: "/", Name: "/", IsFolder: true}
	listed, err := rawChunk.List(ctx, rootObj, model.ListArgs{Refresh: true})
	if err != nil || len(listed) != 1 || listed[0].GetName() != rawName || listed[0].IsDir() || listed[0].GetSize() != rawSize {
		t.Fatalf("raw Chunk.List mismatch: len=%d err=%v", len(listed), err)
	}
	obj, err := rawChunk.Get(ctx, "/"+rawName)
	if err != nil || obj == nil || obj.GetSize() != rawSize || obj.GetHash().GetHash(utils.SHA256) != wantRawSHA {
		t.Fatalf("raw Chunk.Get mismatch: err=%v", err)
	}
	link, err := rawChunk.Link(ctx, obj, model.LinkArgs{})
	if err != nil || link == nil || link.RangeReader == nil {
		t.Fatal("raw Chunk.Link:", err)
	}
	checkCSP5Range(t, ctx, link, partBytes, "CS raw")
	gotRawSHA, gotRawB3 := checkCSP5Full(t, ctx, link, rawSize, wantRawSHA, wantRawB3, "CS raw")
	if err := link.Close(); err != nil {
		t.Fatal("close raw Link", err)
	}
	// CloudSync's export writes only the selected SHA256 marker. This differs
	// from our independent native Go raw producer's three upstream markers.
	// Check all 65 data part extents and this actual 1-byte marker, not a
	// relaxed physical-member count or a digest inferred from its name.
	rawParts, rawMarkers := checkCSP5Group(t, rawDir, rawName, rawSize, partBytes,
		map[*utils.HashType]string{utils.SHA256: gotRawSHA})
	if rawParts != 65 || rawMarkers != 1 {
		t.Fatal("CS raw export expected exactly 65 data parts and one SHA256 marker")
	}
	var msRaw runtime.MemStats
	runtime.ReadMemStats(&msRaw)
	rawElapsed := time.Since(startRaw).Milliseconds()

	// 2) Mount Local -> Chunk -> Crypt (filename_encryption=off) and read CS-produced >1GiB encrypted+chunked file
	startCrypt := time.Now()
	cryptLocalAdd, _ := json.Marshal(map[string]any{
		"root_folder_path": cryptDir,
		"thumbnail":        false,
		"show_hidden":      true,
		"mkdir_perm":       "700",
	})
	if _, err := op.CreateStorage(ctx, model.Storage{
		Driver:    "Local",
		MountPath: "/p5-crypt-local",
		Addition:  string(cryptLocalAdd),
	}); err != nil {
		t.Fatal("mount crypt Local:", err)
	}
	chunkAdd, _ := json.Marshal(map[string]any{
		"remote_path":           "/p5-crypt-local",
		"part_size":             partBytes,
		"chunk_large_file_only": true,
		"chunk_prefix":          "[openlist_chunk]",
		"custom_ext":            ".jpg",
		"store_hash":            true,
		"num_list_workers":      2,
		"thumbnail":             false,
		"show_hidden":           true,
	})
	if _, err := op.CreateStorage(ctx, model.Storage{
		Driver:    "Chunk",
		MountPath: "/p5-crypt-chunk",
		Addition:  string(chunkAdd),
	}); err != nil {
		t.Fatal("mount Chunk storage:", err)
	}

	cryptDriver := &crypt.Crypt{
		Addition: crypt.Addition{
			FileNameEnc:      "off",
			DirNameEnc:       "false",
			RemotePath:       "/p5-crypt-chunk",
			Password:         pw,
			Salt:             salt,
			EncryptedSuffix:  ".bin",
			FileNameEncoding: "base64",
			ShowHidden:       true,
		},
	}
	if err := cryptDriver.Init(ctx); err != nil {
		t.Fatal("init Crypt driver:", err)
	}
	cryptRoot := &model.Object{Path: "/p5-crypt-chunk", Name: "/", IsFolder: true}
	cListed, err := cryptDriver.List(ctx, cryptRoot, model.ListArgs{Refresh: true})
	if err != nil || len(cListed) != 1 || cListed[0].GetName() != cryptName || cListed[0].IsDir() || cListed[0].GetSize() != cryptSize {
		t.Fatalf("Crypt.List mismatch: len=%d err=%v item=%+v", len(cListed), err, cListed)
	}
	cLink, err := cryptDriver.Link(ctx, cListed[0], model.LinkArgs{})
	if err != nil || cLink == nil || cLink.RangeReader == nil {
		t.Fatal("Crypt.Link:", err)
	}
	checkCSP5Range(t, ctx, cLink, csP5CryptLogicalBoundary(partBytes), "CS Crypt")
	gotCryptSHA, gotCryptB3 := checkCSP5Full(t, ctx, cLink, cryptSize, wantCryptSHA, wantCryptB3, "CS Crypt")
	if err := cLink.Close(); err != nil {
		t.Fatal("close crypt Link", err)
	}
	checkCSP5WrongKey(t, ctx, "/p5-crypt-chunk", pw, salt, cListed[0])

	// CS's selected marker on Crypt+Chunk is the SHA256 of the actual
	// encrypted wire stream, never the plaintext SHA256. Read the underlying
	// native Go Chunk Link independently (bounded buffer; no temporary copy),
	// then verify its metadata, each physical part and the marker body/name.
	const plainBlock int64 = 64 * 1024
	wireSize := cryptSize + 32 + ((cryptSize+plainBlock-1)/plainBlock)*16
	wireName := cryptName + ".bin"
	chunkStorage, err := op.GetStorageByMountPath("/p5-crypt-chunk")
	if err != nil {
		t.Fatal("get actual ciphertext Chunk storage", err)
	}
	wireChunk, ok := chunkStorage.(*Chunk)
	if !ok {
		t.Fatal("unexpected native ciphertext Chunk driver")
	}
	wireObj, err := wireChunk.Get(ctx, "/"+wireName)
	if err != nil || wireObj == nil || wireObj.IsDir() || wireObj.GetName() != wireName || wireObj.GetSize() != wireSize {
		t.Fatal("actual ciphertext Chunk.Get extent/name", err)
	}
	wireLink, err := wireChunk.Link(ctx, wireObj, model.LinkArgs{})
	if err != nil || wireLink == nil || wireLink.RangeReader == nil {
		t.Fatal("actual ciphertext Chunk.Link", err)
	}
	wireReader, err := wireLink.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: -1})
	if err != nil {
		t.Fatal("actual ciphertext full RangeRead", err)
	}
	wireHasher := sha256.New()
	wireN, err := io.CopyBuffer(wireHasher, io.LimitReader(wireReader, wireSize+1), make([]byte, 64*1024))
	wireReadClose := wireReader.Close()
	wireLinkClose := wireLink.Close()
	wireSHA := hex.EncodeToString(wireHasher.Sum(nil))
	if err != nil || wireReadClose != nil || wireLinkClose != nil || wireN != wireSize ||
		wireSHA == gotCryptSHA || wireObj.GetHash().GetHash(utils.SHA256) != wireSHA {
		t.Fatalf("actual ciphertext extent/SHA256/marker metadata mismatch n=%d err=%v close=%v/%v", wireN, err, wireReadClose, wireLinkClose)
	}
	cryptParts, cryptMarkers := checkCSP5Group(t, cryptDir, wireName, wireSize, partBytes,
		map[*utils.HashType]string{utils.SHA256: wireSHA})
	if cryptParts != 65 || cryptMarkers != 1 {
		t.Fatal("CS crypt export expected exactly 65 data parts and one ciphertext SHA256 marker")
	}
	var msCrypt runtime.MemStats
	runtime.ReadMemStats(&msCrypt)
	cryptElapsed := time.Since(startCrypt).Milliseconds()

	out := []csP5OpenListReceipt{
		{
			Direction:            "cs_to_openlist_raw_beyond_1gib",
			OpenListCommit:       "812488e2b1ed4da28d1affdbb68ffd1754c59167",
			GoVersion:            runtime.Version(),
			LogicalName:          rawName,
			LogicalBytes:         rawSize,
			LogicalSHA256:        gotRawSHA,
			StoredSHA256:         gotRawSHA,
			StoredBytes:          rawSize,
			LogicalBLAKE3:        gotRawB3,
			FullReadbackVerified: true,
			PartBytes:            partBytes,
			PhysicalMembers:      rawParts + rawMarkers,
			DataParts:            &rawParts,
			MarkerCount:          &rawMarkers,
			RangeBoundaryCheck:   true,
			WrongKeyRejected:     false,
			GoHeapAllocBytes:     msRaw.HeapAlloc,
			GoSysBytes:           msRaw.Sys,
			ElapsedMs:            rawElapsed,
		},
		{
			Direction:            "cs_to_openlist_crypt_chunk_beyond_1gib",
			OpenListCommit:       "812488e2b1ed4da28d1affdbb68ffd1754c59167",
			GoVersion:            runtime.Version(),
			LogicalName:          cryptName,
			LogicalBytes:         cryptSize,
			LogicalSHA256:        gotCryptSHA,
			StoredSHA256:         wireSHA,
			StoredBytes:          wireSize,
			LogicalBLAKE3:        gotCryptB3,
			FullReadbackVerified: true,
			PartBytes:            partBytes,
			PhysicalMembers:      cryptParts + cryptMarkers,
			DataParts:            &cryptParts,
			MarkerCount:          &cryptMarkers,
			RangeBoundaryCheck:   true,
			WrongKeyRejected:     true,
			GoHeapAllocBytes:     msCrypt.HeapAlloc,
			GoSysBytes:           msCrypt.Sys,
			ElapsedMs:            cryptElapsed,
		},
	}
	writeCSP5Receipt(t, receiptOut, out)
	t.Logf("CS_P5_TO_OPENLIST_PASS raw_sha=%s crypt_sha=%s", gotRawSHA, gotCryptSHA)
}

// TestCSP5OpenListRawChunkProducerBeyond1GiBForCS writes the actual Go foreign
// raw source consumed by CS import, using native Chunk.Put -> Local.Put.
func TestCSP5OpenListRawChunkProducerBeyond1GiBForCS(t *testing.T) {
	if os.Getenv("CS_P5_OPENLIST_PRODUCE_RAW") != "EXACT_P5_OPENLIST_RAW_TO_CS_1GIB_V1" {
		t.Skip("requires CS_P5_OPENLIST_PRODUCE_RAW=EXACT_P5_OPENLIST_RAW_TO_CS_1GIB_V1")
	}
	outDir := os.Getenv("CS_P5_OPENLIST_FOREIGN_RAW_DIR")
	receiptOut := os.Getenv("CS_P5_OPENLIST_RAW_PRODUCER_RECEIPT")
	root := requireCSP5OwnedRoot(t)
	requireCSP5Dir(t, root, outDir, true)
	requireCSP5Receipt(t, root, receiptOut)
	const logicalName = "foreign-large.bin"
	const logicalSize int64 = 1024*1024*1024 + 17
	const partBytes int64 = 16 * 1024 * 1024
	start := time.Now()
	cleanup := initIsolatedOpenListDB(t, root)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	ctx = context.WithValue(ctx, conf.SkipHookKey, struct{}{})

	localAdd, err := json.Marshal(map[string]any{
		"root_folder_path": outDir, "thumbnail": false, "show_hidden": true, "mkdir_perm": "700",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.CreateStorage(ctx, model.Storage{
		Driver: "Local", MountPath: "/p5-raw-prod-local", Addition: string(localAdd),
	}); err != nil {
		t.Fatal("mount raw producer Local:", err)
	}
	driver := &Chunk{Addition: Addition{
		RemotePath: "/p5-raw-prod-local", PartSize: partBytes, ChunkLargeFileOnly: true,
		ChunkPrefix: "[openlist_chunk]", CustomExt: ".jpg", StoreHash: true, NumListWorkers: 2, ShowHidden: true,
	}}
	if err := driver.Init(ctx); err != nil {
		t.Fatal("init raw producer Chunk:", err)
	}
	md, s1, s256 := md5.New(), sha1.New(), sha256.New()
	if n, err := io.CopyBuffer(io.MultiWriter(md, s1, s256), &csMod251Stream{size: logicalSize}, make([]byte, 64*1024)); err != nil || n != logicalSize {
		t.Fatalf("precompute required upstream OpenList marker input n=%d err=%v", n, err)
	}
	hashes := map[*utils.HashType]string{
		utils.MD5:    hex.EncodeToString(md.Sum(nil)),
		utils.SHA1:   hex.EncodeToString(s1.Sum(nil)),
		utils.SHA256: hex.EncodeToString(s256.Sum(nil)),
	}
	source := &csMod251Stream{size: logicalSize}
	b3 := blake3.New()
	input := &stream.FileStream{
		Ctx:    ctx,
		Obj:    &model.Object{Name: logicalName, Size: logicalSize, Modified: time.Now(), HashInfo: utils.NewHashInfoByMap(hashes)},
		Reader: io.TeeReader(source, b3), Mimetype: "application/octet-stream", ForceStreamUpload: true,
	}
	parent := &model.Object{Path: "/", Name: "/", IsFolder: true}
	putErr := driver.Put(ctx, parent, input, func(float64) {})
	closeErr := input.Close()
	if putErr != nil || closeErr != nil || source.pos != logicalSize {
		t.Fatalf("actual native raw Chunk.Put n=%d err=%v close=%v", source.pos, putErr, closeErr)
	}
	wantB3, wantSHA := hex.EncodeToString(b3.Sum(nil)), hashes[utils.SHA256]
	listed, err := driver.List(ctx, parent, model.ListArgs{Refresh: true})
	if err != nil || len(listed) != 1 || listed[0].GetName() != logicalName || listed[0].IsDir() || listed[0].GetSize() != logicalSize {
		t.Fatal("actual raw Go producer Chunk.List", err)
	}
	obj, err := driver.Get(ctx, "/"+logicalName)
	if err != nil || obj == nil || obj.IsDir() || obj.GetName() != logicalName || obj.GetSize() != logicalSize {
		t.Fatal("actual raw Go producer Chunk.Get", err)
	}
	for kind, expected := range hashes {
		if obj.GetHash().GetHash(kind) != expected {
			t.Fatal("actual raw marker differs", kind.Name)
		}
	}
	link, err := driver.Link(ctx, obj, model.LinkArgs{})
	if err != nil || link == nil || link.RangeReader == nil {
		t.Fatal("actual raw Go producer Chunk.Link", err)
	}
	checkCSP5Range(t, ctx, link, partBytes, "Go raw producer")
	gotSHA, gotB3 := checkCSP5Full(t, ctx, link, logicalSize, wantSHA, wantB3, "Go raw producer")
	if err := link.Close(); err != nil {
		t.Fatal("raw producer link close", err)
	}
	parts, markers := checkCSP5Group(t, outDir, logicalName, logicalSize, partBytes, hashes)
	if parts != 65 || markers != 3 {
		t.Fatal("expected 65 parts, three upstream markers")
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeCSP5Receipt(t, receiptOut, csP5OpenListReceipt{
		Direction: "openlist_raw_chunk_to_cs_beyond_1gib", OpenListCommit: "812488e2b1ed4da28d1affdbb68ffd1754c59167",
		GoVersion: runtime.Version(), LogicalName: logicalName, LogicalBytes: logicalSize,
		LogicalSHA256: gotSHA, LogicalBLAKE3: gotB3, InputConsumedBytes: source.pos, FullReadbackVerified: true,
		PartBytes: partBytes, PhysicalMembers: parts + markers, DataParts: &parts, MarkerCount: &markers,
		RangeBoundaryCheck: true, WrongKeyRejected: false,
		GoHeapAllocBytes: ms.HeapAlloc, GoSysBytes: ms.Sys, ElapsedMs: time.Since(start).Milliseconds(),
	})
	t.Logf("CS_P5_OPENLIST_RAW_PRODUCER_PASS bytes=%d sha256=%s blake3=%s parts=%d markers=%d", logicalSize, gotSHA, gotB3, parts, markers)
}

// TestCSP5OpenListCryptChunkProducerBeyond1GiBForCS writes a >1GiB encrypted+chunked
// logical file via real OpenList `Crypt.Put` -> `Chunk.Put` -> `Local.Put` so CloudSync's
// streaming importer can independently reconstruct and authenticate it.
func TestCSP5OpenListCryptChunkProducerBeyond1GiBForCS(t *testing.T) {
	if os.Getenv("CS_P5_OPENLIST_PRODUCE_CRYPT") != "EXACT_P5_OPENLIST_CRYPT_TO_CS_1GIB_V1" {
		t.Skip("requires CS_P5_OPENLIST_PRODUCE_CRYPT=EXACT_P5_OPENLIST_CRYPT_TO_CS_1GIB_V1")
	}
	outDir := os.Getenv("CS_P5_OPENLIST_OUT_DIR")
	receiptOut := os.Getenv("CS_P5_OPENLIST_PRODUCER_RECEIPT")
	pw := os.Getenv("CS_P5_CRYPT_PASSWORD")
	salt := os.Getenv("CS_P5_CRYPT_SALT")
	if pw == "" {
		t.Fatal("missing synthetic crypt password")
	}
	root := requireCSP5OwnedRoot(t)
	requireCSP5Dir(t, root, outDir, true)
	requireCSP5Receipt(t, root, receiptOut)

	const logicalName = "openlist-crypt-to-cs.dat"
	const logicalSize int64 = 1024*1024*1024 + 8205
	const partBytes int64 = 16 * 1024 * 1024

	start := time.Now()
	cleanup := initIsolatedOpenListDB(t, filepath.Dir(receiptOut))
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	ctx = context.WithValue(ctx, conf.SkipHookKey, struct{}{})

	localAdd, _ := json.Marshal(map[string]any{
		"root_folder_path": outDir,
		"thumbnail":        false,
		"show_hidden":      true,
		"mkdir_perm":       "700",
	})
	if _, err := op.CreateStorage(ctx, model.Storage{
		Driver:    "Local",
		MountPath: "/p5-prod-local",
		Addition:  string(localAdd),
	}); err != nil {
		t.Fatal("mount Local:", err)
	}
	chunkAdd, _ := json.Marshal(map[string]any{
		"remote_path":           "/p5-prod-local",
		"part_size":             partBytes,
		"chunk_large_file_only": true,
		"chunk_prefix":          "[openlist_chunk]",
		"custom_ext":            ".jpg",
		"store_hash":            true,
		"num_list_workers":      2,
		"thumbnail":             false,
		"show_hidden":           true,
	})
	if _, err := op.CreateStorage(ctx, model.Storage{
		Driver:    "Chunk",
		MountPath: "/p5-prod-chunk",
		Addition:  string(chunkAdd),
	}); err != nil {
		t.Fatal("mount Chunk:", err)
	}
	cryptAdd, _ := json.Marshal(map[string]any{
		"filename_encryption":       "off",
		"directory_name_encryption": "false",
		"remote_path":               "/p5-prod-chunk",
		"password":                  pw,
		"salt":                      salt,
		"encrypted_suffix":          ".bin",
		"filename_encoding":         "base64",
		"thumbnail":                 false,
		"show_hidden":               true,
	})
	cryptMountPath, err := op.CreateStorage(ctx, model.Storage{
		Driver:    "Crypt",
		MountPath: "/p5-prod-crypt",
		Addition:  string(cryptAdd),
	})
	_ = cryptMountPath
	if err != nil {
		t.Fatal("mount Crypt:", err)
	}
	cryptStorage, err := op.GetStorageByMountPath("/p5-prod-crypt")
	if err != nil {
		t.Fatal("get Crypt storage:", err)
	}

	// Crypt.Put has no plaintext marker name contract. Measure both digests
	// on the actual Put reader, with no full input pre-pass or disk copy.
	source := &csMod251Stream{size: logicalSize}
	s256, b3 := sha256.New(), blake3.New()
	inStream := &stream.FileStream{
		Ctx: ctx,
		Obj: &model.Object{
			Name:     logicalName,
			Size:     logicalSize,
			Modified: time.Now(),
		},
		Reader:            io.TeeReader(source, io.MultiWriter(s256, b3)),
		Mimetype:          "application/octet-stream",
		ForceStreamUpload: true,
	}
	if err := op.Put(ctx, cryptStorage, "/", inStream, func(float64) {}); err != nil || source.pos != logicalSize {
		t.Fatalf("OpenList op.Put via Crypt->Chunk->Local: n=%d err=%v", source.pos, err)
	}
	wantSHA, wantB3 := hex.EncodeToString(s256.Sum(nil)), hex.EncodeToString(b3.Sum(nil))

	// Verify real Crypt.List and separate Crypt.Link before handing physical directory to CloudSync.
	listed, err := op.List(ctx, cryptStorage, "/", model.ListArgs{Refresh: true})
	if err != nil || len(listed) != 1 || listed[0].GetName() != logicalName || listed[0].IsDir() || listed[0].GetSize() != logicalSize {
		t.Fatalf("OpenList Crypt op.List mismatch: len=%d err=%v", len(listed), err)
	}
	link, _, err := op.Link(ctx, cryptStorage, "/"+logicalName, model.LinkArgs{})
	if err != nil || link == nil || link.RangeReader == nil {
		t.Fatal("actual produced Crypt op.Link", err)
	}
	checkCSP5Range(t, ctx, link, csP5CryptLogicalBoundary(partBytes), "Go Crypt producer")
	gotSHA, gotB3 := checkCSP5Full(t, ctx, link, logicalSize, wantSHA, wantB3, "Go Crypt producer")
	if err := link.Close(); err != nil {
		t.Fatal("crypt producer Link close", err)
	}
	// Direct driver List gives the real encoded path for a separate wrong-key check.
	actualCrypt, ok := cryptStorage.(*crypt.Crypt)
	if !ok {
		t.Fatal("unexpected native Crypt driver type")
	}
	rows, err := actualCrypt.List(ctx, &model.Object{Path: "/p5-prod-chunk", Name: "/", IsFolder: true}, model.ListArgs{Refresh: true})
	if err != nil || len(rows) != 1 || rows[0].GetName() != logicalName || rows[0].GetSize() != logicalSize {
		t.Fatal("actual Crypt driver List for wrong key", err)
	}
	checkCSP5WrongKey(t, ctx, "/p5-prod-chunk", pw, salt, rows[0])
	const plainBlock int64 = 64 * 1024
	wireSize := logicalSize + 32 + ((logicalSize+plainBlock-1)/plainBlock)*16
	parts, markers := checkCSP5Group(t, outDir, logicalName+".bin", wireSize, partBytes, nil)
	if parts != 65 || markers != 0 {
		t.Fatal("crypt group expected 65 data parts, zero markers")
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	rec := csP5OpenListReceipt{
		Direction:            "openlist_crypt_chunk_to_cs_beyond_1gib",
		OpenListCommit:       "812488e2b1ed4da28d1affdbb68ffd1754c59167",
		GoVersion:            runtime.Version(),
		LogicalName:          logicalName,
		LogicalBytes:         logicalSize,
		LogicalSHA256:        gotSHA,
		LogicalBLAKE3:        gotB3,
		InputConsumedBytes:   source.pos,
		FullReadbackVerified: true,
		PartBytes:            partBytes,
		PhysicalMembers:      parts + markers,
		DataParts:            &parts,
		MarkerCount:          &markers,
		RangeBoundaryCheck:   true,
		WrongKeyRejected:     true,
		GoHeapAllocBytes:     ms.HeapAlloc,
		GoSysBytes:           ms.Sys,
		ElapsedMs:            time.Since(start).Milliseconds(),
	}
	writeCSP5Receipt(t, receiptOut, rec)
	t.Logf("CS_P5_OPENLIST_CRYPT_PRODUCER_PASS bytes=%d sha256=%s blake3=%s parts=%d markers=%d", logicalSize, gotSHA, gotB3, parts, markers)
}
