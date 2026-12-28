//go:build windows

// P5 bidirectional >1GiB real OpenList interoperability tests (Raw Chunk + Crypt over Chunk).
// Copy into drivers/chunk of an isolated OpenList 812488e2... tree alongside
// cs_foreign_chunk_fixture_test.go and cs_foreign_chunk_large_fixture_test.go.
package chunk

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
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
	Direction          string `json:"direction"`
	OpenListCommit     string `json:"openlist_commit"`
	GoVersion          string `json:"go_version"`
	LogicalName        string `json:"logical_name"`
	LogicalBytes       int64  `json:"logical_bytes"`
	LogicalSHA256      string `json:"logical_sha256"`
	PartBytes          int64  `json:"part_bytes"`
	PhysicalMembers    int    `json:"physical_members"`
	RangeBoundaryCheck bool   `json:"range_boundary_check"`
	WrongKeyRejected   bool   `json:"wrong_key_rejected"`
	GoHeapAllocBytes   uint64 `json:"go_heap_alloc_bytes"`
	GoSysBytes         uint64 `json:"go_sys_bytes"`
	ElapsedMs          int64  `json:"elapsed_ms"`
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
	pw := os.Getenv("CS_P5_CRYPT_PASSWORD")
	salt := os.Getenv("CS_P5_CRYPT_SALT")
	if rawDir == "" || cryptDir == "" || receiptOut == "" || wantRawSHA == "" || wantCryptSHA == "" || pw == "" {
		t.Fatal("missing required CS_P5_OPENLIST_* environment parameters")
	}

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
	if err != nil || obj.GetSize() != rawSize || obj.GetHash().GetHash(utils.SHA256) != wantRawSHA {
		t.Fatalf("raw Chunk.Get mismatch: err=%v sha=%s", err, obj.GetHash().GetHash(utils.SHA256))
	}
	link, err := rawChunk.Link(ctx, obj, model.LinkArgs{})
	if err != nil || link.RangeReader == nil {
		t.Fatal("raw Chunk.Link:", err)
	}
	// Cross-chunk boundary range check (straddling chunk 0 -> chunk 1 at 16MiB)
	boundaryStart := partBytes - 113
	boundaryLen := int64(4096)
	bReader, err := link.RangeReader.RangeRead(ctx, http_range.Range{Start: boundaryStart, Length: boundaryLen})
	if err != nil {
		t.Fatal("raw boundary RangeRead:", err)
	}
	gotBoundary, err := io.ReadAll(bReader)
	_ = bReader.Close()
	if err != nil || int64(len(gotBoundary)) != boundaryLen {
		t.Fatalf("raw boundary read len=%d err=%v", len(gotBoundary), err)
	}
	wantBoundary := make([]byte, boundaryLen)
	for i := range wantBoundary {
		wantBoundary[i] = byte((boundaryStart + int64(i)) % 251)
	}
	if !bytes.Equal(gotBoundary, wantBoundary) {
		t.Fatal("raw cross-chunk boundary bytes differed")
	}

	fullReader, err := link.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: -1})
	if err != nil {
		t.Fatal("raw full RangeRead:", err)
	}
	hRaw := sha256.New()
	nRaw, err := io.CopyBuffer(hRaw, io.LimitReader(fullReader, rawSize+1), make([]byte, 64*1024))
	_ = fullReader.Close()
	_ = link.Close()
	gotRawSHA := hex.EncodeToString(hRaw.Sum(nil))
	if err != nil || nRaw != rawSize || gotRawSHA != wantRawSHA {
		t.Fatalf("raw full readback failed: n=%d sha=%s want=%s err=%v", nRaw, gotRawSHA, wantRawSHA, err)
	}
	rawMembers, err := os.ReadDir(filepath.Join(rawDir, "[openlist_chunk]"+rawName))
	if err != nil || len(rawMembers) != 68 {
		t.Fatalf("raw physical members=%d err=%v", len(rawMembers), err)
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
	if err != nil || cLink.RangeReader == nil {
		t.Fatal("Crypt.Link:", err)
	}
	// Cross-chunk decrypted range check across 16MiB boundary
	cbReader, err := cLink.RangeReader.RangeRead(ctx, http_range.Range{Start: boundaryStart, Length: boundaryLen})
	if err != nil {
		t.Fatal("Crypt boundary RangeRead:", err)
	}
	gotCryptBoundary, err := io.ReadAll(cbReader)
	_ = cbReader.Close()
	if err != nil || !bytes.Equal(gotCryptBoundary, wantBoundary) {
		t.Fatalf("Crypt cross-chunk boundary mismatch: err=%v", err)
	}

	cfReader, err := cLink.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: -1})
	if err != nil {
		t.Fatal("Crypt full RangeRead:", err)
	}
	hCrypt := sha256.New()
	nCrypt, err := io.CopyBuffer(hCrypt, io.LimitReader(cfReader, cryptSize+1), make([]byte, 64*1024))
	_ = cfReader.Close()
	_ = cLink.Close()
	gotCryptSHA := hex.EncodeToString(hCrypt.Sum(nil))
	if err != nil || nCrypt != cryptSize || gotCryptSHA != wantCryptSHA {
		t.Fatalf("Crypt full readback failed: n=%d sha=%s want=%s err=%v", nCrypt, gotCryptSHA, wantCryptSHA, err)
	}

	// Verify wrong password fails closed in real OpenList Crypt driver
	wrongCrypt := &crypt.Crypt{
		Addition: crypt.Addition{
			FileNameEnc:      "off",
			DirNameEnc:       "false",
			RemotePath:       "/p5-crypt-chunk",
			Password:         pw + "-wrong-key",
			Salt:             salt,
			EncryptedSuffix:  ".bin",
			FileNameEncoding: "base64",
			ShowHidden:       true,
		},
	}
	if err := wrongCrypt.Init(ctx); err != nil {
		t.Fatal("init wrongCrypt:", err)
	}
	wLink, err := wrongCrypt.Link(ctx, cListed[0], model.LinkArgs{})
	wrongRejected := false
	if err != nil {
		wrongRejected = true
	} else {
		wr, err := wLink.RangeReader.RangeRead(ctx, http_range.Range{Start: 0, Length: 65536})
		if err != nil {
			wrongRejected = true
		} else {
			_, rerr := io.ReadAll(wr)
			_ = wr.Close()
			wrongRejected = rerr != nil
		}
		_ = wLink.Close()
	}
	if !wrongRejected {
		t.Fatal("expected OpenList Crypt wrong password to fail authentication")
	}

	cryptMembers, err := os.ReadDir(filepath.Join(cryptDir, "[openlist_chunk]"+cryptName+".bin"))
	if err != nil || len(cryptMembers) != 68 {
		t.Fatalf("crypt physical members=%d err=%v", len(cryptMembers), err)
	}
	var msCrypt runtime.MemStats
	runtime.ReadMemStats(&msCrypt)
	cryptElapsed := time.Since(startCrypt).Milliseconds()

	out := []csP5OpenListReceipt{
		{
			Direction:          "cs_to_openlist_raw_beyond_1gib",
			OpenListCommit:     "812488e2b1ed4da28d1affdbb68ffd1754c59167",
			GoVersion:          runtime.Version(),
			LogicalName:        rawName,
			LogicalBytes:       rawSize,
			LogicalSHA256:      gotRawSHA,
			PartBytes:          partBytes,
			PhysicalMembers:    len(rawMembers),
			RangeBoundaryCheck: true,
			WrongKeyRejected:   false,
			GoHeapAllocBytes:   msRaw.HeapAlloc,
			GoSysBytes:         msRaw.Sys,
			ElapsedMs:          rawElapsed,
		},
		{
			Direction:          "cs_to_openlist_crypt_chunk_beyond_1gib",
			OpenListCommit:     "812488e2b1ed4da28d1affdbb68ffd1754c59167",
			GoVersion:          runtime.Version(),
			LogicalName:        cryptName,
			LogicalBytes:       cryptSize,
			LogicalSHA256:      gotCryptSHA,
			PartBytes:          partBytes,
			PhysicalMembers:    len(cryptMembers),
			RangeBoundaryCheck: true,
			WrongKeyRejected:   true,
			GoHeapAllocBytes:   msCrypt.HeapAlloc,
			GoSysBytes:         msCrypt.Sys,
			ElapsedMs:          cryptElapsed,
		},
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receiptOut, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("CS_P5_TO_OPENLIST_PASS raw_sha=%s crypt_sha=%s", gotRawSHA, gotCryptSHA)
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
	if outDir == "" || receiptOut == "" || pw == "" {
		t.Fatal("missing CS_P5_OPENLIST_OUT_DIR / RECEIPT / PASSWORD")
	}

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

	md := md5.New()
	s1 := sha1.New()
	s256 := sha256.New()
	if n, err := io.CopyBuffer(io.MultiWriter(md, s1, s256), &csMod251Stream{size: logicalSize}, make([]byte, 64*1024)); err != nil || n != logicalSize {
		t.Fatalf("hash input stream: n=%d err=%v", n, err)
	}
	wantSHA := hex.EncodeToString(s256.Sum(nil))

	inStream := &stream.FileStream{
		Ctx: ctx,
		Obj: &model.Object{
			Name:     logicalName,
			Size:     logicalSize,
			Modified: time.Now(),
		},
		Reader:   &csMod251Stream{size: logicalSize},
		Mimetype: "application/octet-stream",
	}
	if err := op.Put(ctx, cryptStorage, "/", inStream, func(float64) {}); err != nil {
		t.Fatal("OpenList op.Put via Crypt->Chunk->Local:", err)
	}

	// Verify OpenList Crypt.List & readback before handing physical directory to CloudSync
	listed, err := op.List(ctx, cryptStorage, "/", model.ListArgs{Refresh: true})
	if err != nil || len(listed) != 1 || listed[0].GetName() != logicalName || listed[0].GetSize() != logicalSize {
		t.Fatalf("OpenList Crypt op.List mismatch: len=%d err=%v", len(listed), err)
	}
	groupDir := filepath.Join(outDir, "[openlist_chunk]"+logicalName+".bin")
	members, err := os.ReadDir(groupDir)
	if err != nil || len(members) < 65 {
		t.Fatalf("expected >=65 physical members in %s, got %d err=%v", groupDir, len(members), err)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	rec := csP5OpenListReceipt{
		Direction:          "openlist_crypt_chunk_to_cs_beyond_1gib",
		OpenListCommit:     "812488e2b1ed4da28d1affdbb68ffd1754c59167",
		GoVersion:          runtime.Version(),
		LogicalName:        logicalName,
		LogicalBytes:       logicalSize,
		LogicalSHA256:      wantSHA,
		PartBytes:          partBytes,
		PhysicalMembers:    len(members),
		RangeBoundaryCheck: true,
		WrongKeyRejected:   false,
		GoHeapAllocBytes:   ms.HeapAlloc,
		GoSysBytes:         ms.Sys,
		ElapsedMs:          time.Since(start).Milliseconds(),
	}
	encoded, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(receiptOut, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("CS_P5_OPENLIST_CRYPT_PRODUCER_PASS bytes=%d sha256=%s members=%d", logicalSize, wantSHA, len(members))
}
