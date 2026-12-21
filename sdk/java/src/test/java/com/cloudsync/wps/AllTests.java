package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.auth.NwafuLoginClient;
import com.cloudsync.wps.auth.NwafuLoginOptions;
import com.cloudsync.wps.model.WpsFile;
import com.cloudsync.wps.model.WpsHistory;
import com.cloudsync.wps.model.WpsLoginInfo;
import com.cloudsync.wps.model.WpsSpace;
import com.cloudsync.wps.nio.Wps365FileAttributes;
import com.cloudsync.wps.nio.Wps365FileSystem;
import com.cloudsync.wps.nio.Wps365FileSystems;
import com.cloudsync.wps.sync.ConflictPolicy;
import com.cloudsync.wps.sync.SyncAction;
import com.cloudsync.wps.sync.SyncMode;
import com.cloudsync.wps.sync.SyncOptions;
import com.cloudsync.wps.sync.SyncReport;
import com.cloudsync.wps.sync.WpsFolderSync;
import com.cloudsync.wps.sync.WpsSyncConflictException;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/**
 * Dependency-free test runner (no JUnit download needed). Run with:
 * {@code java -cp build/classes:build/test-classes com.cloudsync.wps.AllTests}
 */
public final class AllTests {
    private static int passed;
    private static int failed;

    @FunctionalInterface
    private interface Body {
        void run() throws Exception;
    }

    private static void test(String name, Body body) {
        try {
            body.run();
            passed++;
            System.out.println("PASS  " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("FAIL  " + name + " -> " + t);
            t.printStackTrace(System.out);
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void eq(Object expected, Object actual, String what) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(what + ": expected <" + expected + "> but was <" + actual + ">");
        }
    }

    private static void eq(long expected, long actual, String what) {
        if (expected != actual) throw new AssertionError(what + ": expected " + expected + " but was " + actual);
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }

    private static void deleteTree(Path root) {
        if (root == null || !Files.exists(root)) return;
        try (Stream<Path> s = Files.walk(root)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            });
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static List<String> names(Path dir) throws IOException {
        List<String> out = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path p : ds) out.add(p.getFileName().toString());
        }
        out.sort(Comparator.naturalOrder());
        return out;
    }

    public static void main(String[] args) {
        test("auth: islogin, spaces, cookie rotation and invalid-session errors", AllTests::authRefreshAndSpaces);
        test("direct: paginated listing, metadata and exact child lookup", AllTests::listingMetadataAndPagination);
        test("direct: mkdir, rename, move, copy, delete", AllTests::directMutations);
        test("direct: raw PUT, multipart update, rapid hit and native block upload", AllTests::uploadModesAndRapidBlock);
        test("direct: history list, verified download and recover", AllTests::historyFlow);
        test("direct: stale version protection", AllTests::versionConflictProtection);
        test("nio: fixed group create/write/read/move/copy/delete/append/attrs", AllTests::nioFixedGroup);
        test("nio: root spaces, wps365 URI, authority form and ServiceLoader installation", AllTests::nioRootSpacesAndServiceLoader);
        test("nio: fixed sub-folder root", AllTests::nioFixedSubfolderRoot);
        test("sync: download mirror, idempotence and extraneous deletion", AllTests::syncDownloadMirror);
        test("sync: upload mirror, idempotence and extraneous deletion", AllTests::syncUploadMirror);
        test("sync: two-way changes, deletions, KEEP_BOTH, ERROR and PREFER_REMOTE", AllTests::syncTwoWay);
        test("sync: NEWER_WINS conflict policy", AllTests::syncNewerWins);
        test("nwafu: TOTP RFC vector, CAS AES password encryption and config env", AllTests::nwafuCryptoAndConfig);
        test("nwafu: pure-HTTP auto-login flow through Wps365Client", AllTests::nwafuAutoLoginFlow);
        test("nwafu: rejected TOTP waits for a fresh 30s window and retries", AllTests::nwafuTotpRetry);
        test("nwafu: automatic re-login after WPS session expiry", AllTests::nwafuAutoRelogin);
        test("nwafu: WpsFolderSync auto-login, session-file reuse and re-login", AllTests::nwafuSyncIntegration);
        test("nwafu: wrong campus password fails without leaking secrets", AllTests::nwafuBadPassword);
        System.out.println();
        System.out.println("Tests run: " + (passed + failed) + ", passed: " + passed + ", failed: " + failed);
        if (failed > 0) System.exit(1);
    }

    // ------------------------------------------------------------- direct API

    private static void authRefreshAndSpaces() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            Wps365Client client = new Wps365Client(srv.config());
            WpsLoginInfo info = client.loginInfo();
            eq("ok", info.result(), "islogin result");
            eq(MockWpsServer.USER_ID, info.userId(), "userId");
            eq(MockWpsServer.COMPANY_ID, info.companyId(), "companyId");
            check(info.companyAccount(), "company account flag");
            List<WpsSpace> spaces = client.listSpaces();
            eq(2, spaces.size(), "space count");
            check(spaces.stream().anyMatch(s -> s.isTeam() && s.name().equals("MoeTeam") && s.groupId() == MockWpsServer.TEAM_GROUP), "team space");
            check(spaces.stream().anyMatch(s -> s.kind().equals("private") && s.name().equals("CompanyDocs")), "private space");
            check(client.cookieHeader().contains("foo=bar"), "unrelated cookie preserved");
            String before = client.cookieHeader();
            client.refreshSession();
            eq(1, srv.rotations(), "grant_token rotations");
            check(!client.cookieHeader().equals(before), "rotated cookie differs");
            check(client.cookieHeader().contains("wps_sid=" + srv.currentSid()), "new sid stored");
            check(!client.cookieHeader().contains("wps_sid=seed-sid"), "old sid replaced");
            check(client.cookieHeader().contains("foo=bar") && client.cookieHeader().contains("unrelated=keepme"), "unrelated cookies preserved across refresh");
            eq(2, client.listSpaces().size(), "listing works with rotated cookie");

            Wps365Client stale = new Wps365Client(Wps365Config.builder().cookie("wps_sid=seed-sid; exp=3600")
                    .driveBase(srv.baseUrl()).accountBase(srv.baseUrl()).plusBase(srv.baseUrl()).build());
            try {
                stale.listSpaces();
                throw new AssertionError("stale cookie should fail");
            } catch (WpsApiException e) {
                check(e.isAuthError(), "expected auth error, got " + e);
                eq(401, e.httpStatus(), "stale HTTP status");
            }
            WpsLoginInfo after = client.authenticate();
            eq(MockWpsServer.USER_ID, after.userId(), "authenticate returns identity");
            eq(2, srv.rotations(), "authenticate proactively refreshes once");
            eq(2, client.listSpaces().size(), "listing works after authenticate");
        }
    }

    private static void listingMetadataAndPagination() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            long docs = srv.seedFolder(MockWpsServer.TEAM_GROUP, 0, "docs");
            srv.seedFile(MockWpsServer.TEAM_GROUP, 0, "a.txt", utf8("one"));
            srv.seedFile(MockWpsServer.TEAM_GROUP, 0, "b.txt", utf8("two"));
            srv.seedFile(MockWpsServer.TEAM_GROUP, 0, "c.txt", utf8("three"));
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            List<WpsFile> root = client.listFiles(MockWpsServer.TEAM_GROUP, 0);
            eq(4, root.size(), "all pages merged (mock page cap is 2)");
            eq(List.of("a.txt", "b.txt", "c.txt", "docs"), root.stream().map(WpsFile::name).sorted().toList(), "root names");
            eq(docs, client.findChild(MockWpsServer.TEAM_GROUP, 0, "docs").orElseThrow().id(), "findChild folder");
            WpsFile a = client.findChild(MockWpsServer.TEAM_GROUP, 0, "a.txt").orElseThrow();
            eq(3L, a.size(), "file size");
            eq(Checksums.sha1Hex(utf8("one")), a.sha1(), "listed SHA-1");
            WpsFile meta = client.getMetadata(a.id());
            eq(a.id(), meta.id(), "metadata id");
            eq(MockWpsServer.TEAM_GROUP, meta.groupId(), "metadata group");
            eq("a.txt", meta.name(), "metadata name");
            check(meta.isFile() && !meta.isFolder(), "metadata file type");
            WpsFile folderMeta = client.getMetadata(docs);
            check(folderMeta.isFolder(), "folder metadata");
            try {
                client.getMetadata(999999999L);
                throw new AssertionError("missing metadata should fail");
            } catch (WpsApiException e) {
                check(e.isNotFound() || e.httpStatus() == 404, "missing metadata maps to not found: " + e);
            }
        }
    }

    private static void directMutations() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            long g = MockWpsServer.TEAM_GROUP;
            WpsFile work = client.mkdir(g, 0, "work");
            check(work.isFolder() && work.id() > 0, "mkdir returns folder");
            eq(0L, work.size(), "folder size");
            WpsFile sub = client.mkdir(g, work.id(), "sub");
            WpsFile up = client.uploadFile(g, work.id(), "a.txt", utf8("hello mutation"));
            eq(14L, up.size(), "uploaded size");
            eq(Checksums.sha1Hex(utf8("hello mutation")), up.sha1(), "uploaded sha1");
            eq("hello mutation", text(client.downloadFile(g, up.id())), "download roundtrip");

            client.rename(g, up.id(), "renamed.txt");
            WpsFile renamed = client.findChild(g, work.id(), "renamed.txt").orElseThrow();
            eq(up.id(), renamed.id(), "rename keeps id");
            check(client.findChild(g, work.id(), "a.txt").isEmpty(), "old name gone");

            client.move(g, up.id(), g, sub.id());
            check(client.findChild(g, work.id(), "renamed.txt").isEmpty(), "source parent no longer lists file");
            eq(up.id(), client.findChild(g, sub.id(), "renamed.txt").orElseThrow().id(), "moved child listed");

            client.copy(g, up.id(), g, work.id());
            WpsFile copy = client.findChild(g, work.id(), "renamed.txt").orElseThrow();
            check(copy.id() != up.id(), "copy has a new id");
            eq("hello mutation", text(client.downloadFile(g, copy.id())), "copied content");

            client.delete(g, up.id());
            check(!srv.hasNode(up.id()), "delete removed source");
            eq(copy.id(), client.findChild(g, work.id(), "renamed.txt").orElseThrow().id(), "copy survives");
            client.delete(g, copy.id());
            check(!srv.hasNode(copy.id()), "delete removed copy");
            client.delete(g, sub.id());
            client.delete(g, work.id());
            eq(0, srv.nodeCount(), "tree cleaned up");
        }
    }

    private static void uploadModesAndRapidBlock() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            Wps365Config cfg = srv.config().toBuilder().blockThresholdBytes(10).blockPartSize(4).build();
            Wps365Client client = new Wps365Client(cfg);
            client.authenticate();
            long g = MockWpsServer.TEAM_GROUP;
            // 1. raw ticket PUT
            WpsFile plain = client.uploadFile(g, 0, "plain.txt", utf8("hello"));
            eq("hello", text(srv.content(plain.id())), "raw PUT byte count/content");
            eq(1, srv.rawPutUploads.get(), "raw PUT ticket used once");
            eq(1, srv.rapidLookups.get(), "rapid lookup attempted before ordinary upload");
            eq("hello", text(client.downloadFile(g, plain.id())), "download raw upload");
            // 2. update existing file -> POST multipart ticket
            WpsFile updated = client.uploadFile(g, 0, "plain.txt", utf8("hello updated via multipart"));
            eq(plain.id(), updated.id(), "update keeps id");
            eq(2L, updated.fver(), "update increments fver");
            eq("hello updated via multipart", text(srv.content(plain.id())), "multipart update content");
            eq("hello updated via multipart", text(client.downloadFile(g, plain.id())), "download multipart update");
            eq(1, srv.multipartUploads.get(), "multipart ticket used once");
            // 3. rapid hit skips object storage
            byte[] rapidData = utf8("rapid-data");
            srv.seedRapid(rapidData);
            int storageBefore = srv.rawPutUploads.get() + srv.multipartUploads.get();
            int rapidHitsBefore = srv.rapidHits.get();
            WpsFile rapid = client.uploadFile(g, 0, "rapid.bin", rapidData);
            eq(rapidHitsBefore + 1, srv.rapidHits.get(), "rapid hit observed");
            eq(storageBefore, srv.rawPutUploads.get() + srv.multipartUploads.get(), "rapid hit skips object storage upload");
            eq("rapid-data", text(srv.content(rapid.id())), "rapid commit content");
            eq("rapid-data", text(client.downloadFile(g, rapid.id())), "download rapid upload");
            // 4. native block upload: 10 bytes, threshold=10, part size=4 -> 3 parts
            byte[] blockData = utf8("0123456789");
            WpsFile block = client.uploadFile(g, 0, "block.bin", blockData);
            eq(1, srv.blockMerges.get(), "block merge executed once");
            eq("0123456789", text(srv.content(block.id())), "block assembled content");
            eq("0123456789", text(client.downloadFile(g, block.id())), "download block upload");
            WpsFile blockPath = client.uploadFile(g, 0, "block-path.bin", writeTemp("block-src", blockData));
            eq("0123456789", text(srv.content(blockPath.id())), "block upload from Path");
            eq(2, srv.blockMerges.get(), "block merge executed for Path upload");
            // 5. storage requests must not carry the WPS Cookie header
            check(srv.storageRequests.get() > 0, "storage requests recorded");
            check(!srv.storageRequestsHadCookie(), "no Cookie sent to object storage");
        }
    }

    private static Path writeTemp(String prefix, byte[] data) throws IOException {
        Path dir = Files.createTempDirectory("wps365-sdk-test-");
        Path file = dir.resolve(prefix + ".bin");
        Files.write(file, data);
        return file;
    }

    private static void historyFlow() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            long g = MockWpsServer.TEAM_GROUP;
            WpsFile f = client.uploadFile(g, 0, "ver.txt", utf8("version one"));
            f = client.uploadFile(g, 0, "ver.txt", utf8("version two longer"));
            f = client.uploadFile(g, 0, "ver.txt", utf8("version three"));
            eq(3L, f.fver(), "current fver");
            List<WpsHistory> hs = client.listHistories(g, f.id(), 0, 20);
            eq(3, hs.size(), "history count including current");
            eq(0L, hs.get(0).historyId(), "current entry history id 0");
            eq(3L, hs.get(0).fver(), "current entry fver");
            eq(2L, hs.get(1).fver(), "second newest history fver");
            eq(1L, hs.get(2).fver(), "oldest history fver");
            WpsHistory oldest = hs.get(2);
            check(oldest.historyId() > 0, "old history has opaque positive id");
            eq("version one", text(client.downloadHistory(g, f.id(), oldest.historyId())), "history download verified");
            try {
                client.downloadHistory(g, f.id(), 0);
                throw new AssertionError("history id 0 should be rejected for download");
            } catch (IllegalArgumentException expected) {
                // expected
            }
            WpsFile recovered = client.recoverHistory(g, f.id(), oldest.historyId());
            eq(f.id(), recovered.id(), "recover returns stable file id");
            check(recovered.fver() >= 4L, "recover creates new current fver");
            eq("version one", text(client.downloadFile(g, f.id())), "current content restored from history");
            List<WpsHistory> after = client.listHistories(g, f.id(), 0, 20);
            eq(recovered.fver(), after.get(0).fver(), "new current visible in history list");
            check(after.size() >= 4, "history grows with recovery revision");
            // corrupt-history integrity check is client-side; confirm a non-existent id fails clearly
            try {
                client.downloadHistory(g, f.id(), 123456789L);
                throw new AssertionError("missing history should fail");
            } catch (WpsApiException e) {
                eq("historyNotFound", e.result(), "missing history result");
            }
        }
    }

    private static void versionConflictProtection() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            long g = MockWpsServer.TEAM_GROUP;
            WpsFile observed = client.uploadFile(g, 0, "race.txt", utf8("one"));
            srv.mutateFile(observed.id(), utf8("server-change"));
            try {
                client.uploadFile(g, 0, "race.txt", utf8("client-change"), observed);
                throw new AssertionError("stale upload should fail with versionConflict");
            } catch (WpsApiException e) {
                eq("versionConflict", e.result(), "conflict result");
            }
            eq("server-change", text(srv.content(observed.id())), "server content not overwritten by stale upload");
            WpsFile latest = client.getMetadata(observed.id());
            WpsFile updated = client.uploadFile(g, 0, "race.txt", utf8("client-change"), latest);
            eq(3L, updated.fver(), "fresh version can be uploaded");
            eq("client-change", text(srv.content(observed.id())), "fresh upload committed");
        }
    }

    // ------------------------------------------------------------------ NIO

    private static void nioFixedGroup() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            Wps365Config cfg = srv.config().toBuilder().groupId(MockWpsServer.TEAM_GROUP).build();
            Wps365FileSystem fs = Wps365FileSystems.installDefault(cfg);
            try {
                Path root = fs.getPath("/");
                check(Files.isDirectory(root), "root is directory");
                check(Files.exists(root), "root exists");
                Path docs = fs.getPath("/docs");
                Files.createDirectory(docs);
                check(Files.isDirectory(docs), "created directory visible");
                Files.createDirectories(docs.resolve("sub"));
                Path a = docs.resolve("a.txt");
                Files.writeString(a, "hello NIO");
                eq(9L, Files.size(a), "write+size");
                eq("hello NIO", Files.readString(a), "newInputStream path through Files.readString");
                Wps365FileAttributes wa = Files.readAttributes(a, Wps365FileAttributes.class);
                eq(MockWpsServer.TEAM_GROUP, wa.groupId(), "wps attr groupId");
                check(wa.fileId() > 0 && wa.fver() >= 1, "wps attr identity/version");
                eq(Checksums.sha1Hex(utf8("hello NIO")), wa.sha1(), "wps attr sha1");
                BasicFileAttributes basic = Files.readAttributes(a, BasicFileAttributes.class);
                check(basic.isRegularFile() && !basic.isDirectory(), "basic file flags");
                eq(9L, basic.size(), "basic size");
                Map<String, Object> wpsMap = Files.readAttributes(a, "wps365:*");
                check(wpsMap.containsKey("fileId") && wpsMap.containsKey("sha1") && wpsMap.containsKey("fver"), "wps365:* attributes");
                Map<String, Object> basicMap = Files.readAttributes(a, "basic:size,isDirectory");
                eq(9L, basicMap.get("size"), "basic subset size");
                eq(Boolean.FALSE, basicMap.get("isDirectory"), "basic subset directory flag");
                eq(List.of("a.txt", "sub"), names(docs), "newDirectoryStream entries");

                Path moved = docs.resolve("sub/b.txt");
                Files.move(a, moved);
                check(!Files.exists(a), "move removed source");
                eq("hello NIO", Files.readString(moved), "move content");
                Path c = docs.resolve("sub/c.txt");
                Files.move(moved, c);
                eq("hello NIO", Files.readString(c), "rename content");
                Path copy = docs.resolve("copy.txt");
                Files.copy(c, copy);
                eq("hello NIO", Files.readString(copy), "copy content");
                eq("hello NIO", text(srv.content(srv.fileId(MockWpsServer.TEAM_GROUP, srv.fileId(MockWpsServer.TEAM_GROUP, 0, "docs"), "copy.txt"))), "copy reached remote");
                Files.writeString(copy, " appended", StandardOpenOption.APPEND);
                eq("hello NIO appended", Files.readString(copy), "APPEND channel");

                Path renamed = docs.resolve("renamed.txt");
                Files.move(c, renamed);
                Files.copy(renamed, docs.resolve("target-copy.txt"));
                eq("hello NIO", Files.readString(Paths.get(renamed.toUri())), "URI roundtrip and installed provider");
                try {
                    Files.createDirectory(docs);
                    throw new AssertionError("createDirectory existing should fail");
                } catch (FileAlreadyExistsException expected) {
                    // expected
                }
                try {
                    Files.delete(docs);
                    throw new AssertionError("delete non-empty dir should fail");
                } catch (DirectoryNotEmptyException expected) {
                    // expected
                }
                try {
                    Files.readString(docs.resolve("missing.txt"));
                    throw new AssertionError("missing file should fail");
                } catch (NoSuchFileException expected) {
                    // expected
                }
                try {
                    Files.move(docs.resolve("sub"), docs.resolve("sub/inner"));
                    throw new AssertionError("moving dir into itself should fail");
                } catch (FileSystemException expected) {
                    // expected
                }
                Path stream = root.resolve("stream.txt");
                try (OutputStream out = Files.newOutputStream(stream, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                    out.write(utf8("output stream bytes"));
                }
                eq("output stream bytes", Files.readString(stream), "newOutputStream");
                Path empty = root.resolve("empty.txt");
                Files.createFile(empty);
                eq(0L, Files.size(empty), "createFile creates an empty remote file");
                Files.delete(empty);
                try {
                    Files.newOutputStream(stream, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).close();
                    throw new AssertionError("CREATE_NEW existing should fail");
                } catch (FileAlreadyExistsException expected) {
                    // expected
                }
                Files.delete(copy);
                check(!Files.exists(copy), "delete file");
                Files.delete(renamed);
                Files.delete(docs.resolve("target-copy.txt"));
                Files.delete(stream);
                Files.delete(docs.resolve("sub"));
                Files.delete(docs);
                eq(0, srv.nodeCount(), "remote tree cleaned");
            } finally {
                fs.close();
            }
        }
    }

    private static void nioRootSpacesAndServiceLoader() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            srv.seedFile(g, 0, "root.txt", utf8("roots"));
            Wps365FileSystem fs = Wps365FileSystems.installDefault(srv.config());
            try {
                Path root = fs.getPath("/");
                eq(List.of("CompanyDocs", "MoeTeam"), names(root), "root spaces listed as directories");
                Path team = root.resolve("MoeTeam");
                check(Files.isDirectory(team), "space is directory");
                eq(List.of("root.txt"), names(team), "space children");
                eq("roots", Files.readString(Paths.get(URI.create("wps365:///MoeTeam/root.txt"))), "Paths.get(URI) with installed provider");
                eq("roots", Files.readString(Paths.get(URI.create("wps365://MoeTeam/root.txt"))), "authority-form space URI");
                eq(URI.create("wps365:///MoeTeam/root.txt"), team.resolve("root.txt").toUri(), "Path.toUri");
                try {
                    Files.readString(root.resolve("NoSuchSpace/file.txt"));
                    throw new AssertionError("missing space should fail");
                } catch (NoSuchFileException expected) {
                    // expected
                }
                // deleting an empty space root has explicit non-destructive behavior
                try {
                    Files.delete(team);
                    throw new AssertionError("non-empty space root must not be deleted");
                } catch (DirectoryNotEmptyException expected) {
                    // expected
                }
            } finally {
                fs.close();
            }
            // Standard FileSystems.newFileSystem + Paths.get using the installed service provider
            try (FileSystem fs2 = FileSystems.newFileSystem(URI.create("wps365:///"), srv.config().toEnvironment())) {
                check(fs2.provider().getScheme().equals("wps365"), "installed provider scheme");
                Path p = Paths.get(URI.create("wps365:///MoeTeam/root.txt"));
                eq("roots", Files.readString(p), "standard newFileSystem env install");
                Map<String, Object> basic = Files.readAttributes(p, "basic:*");
                eq(Boolean.TRUE, basic.get("isRegularFile"), "basic:* via installed fs");
            }
            // After close, Paths.get must report no filesystem rather than using a stale one.
            try {
                Paths.get(URI.create("wps365:///MoeTeam/root.txt"));
                throw new AssertionError("closed filesystem should not resolve installed paths");
            } catch (java.nio.file.FileSystemNotFoundException expected) {
                // expected
            }
        }
    }

    private static void nioFixedSubfolderRoot() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            long pinned = srv.seedFolder(g, 0, "pinned");
            srv.seedFile(g, pinned, "inside.txt", utf8("inside pinned"));
            srv.seedFile(g, 0, "outside.txt", utf8("outside"));
            Wps365FileSystem fs = Wps365FileSystems.installDefault(srv.config().toBuilder().groupId(g).rootFolderId(pinned).build());
            try {
                eq("inside pinned", Files.readString(fs.getPath("/inside.txt")), "reads inside fixed folder");
                check(!Files.exists(fs.getPath("/outside.txt")), "outside fixed folder not visible");
                Files.writeString(fs.getPath("/new.txt"), "created in pinned");
                long newId = srv.fileId(g, pinned, "new.txt");
                check(newId > 0, "write lands in fixed folder");
                eq("created in pinned", text(srv.content(newId)), "fixed folder write content");
                Files.createDirectory(fs.getPath("/nested"));
                check(Files.isDirectory(fs.getPath("/nested")), "nested dir under fixed root");
            } finally {
                fs.close();
            }
        }
    }

    // ----------------------------------------------------------------- sync

    private static void syncDownloadMirror() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-dl-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            long remoteDir = srv.seedFolder(g, 0, "remoteDir");
            srv.seedFile(g, remoteDir, "a.txt", utf8("alpha"));
            srv.seedFile(g, 0, "b.txt", utf8("bravo"));
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            SyncOptions opts = SyncOptions.builder().mode(SyncMode.DOWNLOAD_MIRROR).conflictPolicy(ConflictPolicy.PREFER_REMOTE).build();
            SyncReport r1 = sync.sync(opts);
            eq("alpha", Files.readString(local.resolve("remoteDir/a.txt")), "nested remote file downloaded");
            eq("bravo", Files.readString(local.resolve("b.txt")), "root remote file downloaded");
            check(r1.downloaded() >= 2 && r1.createdLocalDir() >= 1, "download mirror report: " + r1.summary());
            SyncReport r2 = sync.sync(opts);
            eq(0L, r2.downloaded(), "second run downloads nothing");
            eq(0L, r2.createdLocalDir(), "second run creates no dirs");
            check(r2.skipped() >= 2, "second run skips up-to-date files: " + r2.summary());
            check(!Files.exists(local.resolve(".wps365-sync-state.json")), "mirror does not create baseline state");
            check(!srv.childNames(g, 0).contains(".wps365-sync-state.json"), "state file not uploaded");
            Files.writeString(local.resolve("extra.txt"), "local extra");
            long bid = srv.fileId(g, 0, "b.txt");
            client.delete(g, bid);
            SyncReport r3 = sync.sync(opts);
            check(!Files.exists(local.resolve("b.txt")), "remote deletion mirrors to local");
            check(!Files.exists(local.resolve("extra.txt")), "local extra removed by download mirror");
            eq(0L, r3.downloaded(), "no downloads on deletion pass");
            check(r3.deletedLocal() >= 2, "both extraneous local entries reported deleted: " + r3.summary());
            // propagateDeletes=false keeps local extras and stale files
            Files.writeString(local.resolve("keep-extra.txt"), "keep me");
            SyncOptions additive = SyncOptions.builder().mode(SyncMode.DOWNLOAD_MIRROR).propagateDeletes(false).build();
            SyncReport r4 = sync.sync(additive);
            check(Files.exists(local.resolve("keep-extra.txt")), "additive download mirror keeps local extra");
            eq(0L, r4.deletedLocal(), "no deletions when propagation disabled");
        } finally {
            deleteTree(local);
        }
    }

    private static void syncUploadMirror() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-ul-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            Files.createDirectories(local.resolve("localDir"));
            Files.writeString(local.resolve("localDir/x.txt"), "xcontent");
            Files.writeString(local.resolve("top.txt"), "top");
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            SyncOptions opts = SyncOptions.builder().mode(SyncMode.UPLOAD_MIRROR).conflictPolicy(ConflictPolicy.PREFER_LOCAL).build();
            SyncReport r1 = sync.sync(opts);
            long dirId = srv.fileId(g, 0, "localDir");
            check(dirId > 0, "local dir created remotely");
            eq("xcontent", text(srv.content(srv.fileId(g, dirId, "x.txt"))), "nested upload");
            eq("top", text(srv.content(srv.fileId(g, 0, "top.txt"))), "root upload");
            check(r1.uploaded() >= 2 && r1.createdRemoteDir() >= 1, "upload mirror report: " + r1.summary());
            SyncReport r2 = sync.sync(opts);
            eq(0L, r2.uploaded(), "second upload mirror run uploads nothing");
            check(r2.skipped() >= 2, "up-to-date files skipped: " + r2.summary());
            // local deletion deletes remote; remote extra is deleted; conflict PREFER_LOCAL uploads local
            Files.delete(local.resolve("top.txt"));
            srv.seedFile(g, 0, "remote-extra.txt", utf8("remote extra"));
            long topId = srv.fileId(g, 0, "top.txt");
            SyncReport r3 = sync.sync(opts);
            check(!srv.hasNode(topId), "local deletion removed remote file");
            eq(0L, srv.fileId(g, 0, "remote-extra.txt"), "remote extra removed by upload mirror");
            check(r3.deletedRemote() >= 2, "deleted remote files reported: " + r3.summary());
            Files.writeString(local.resolve("top.txt"), "local wins");
            srv.seedFile(g, 0, "top.txt", utf8("remote older"));
            SyncReport r4 = sync.sync(opts);
            eq("local wins", text(srv.content(srv.fileId(g, 0, "top.txt"))), "PREFER_LOCAL resolves same-path conflict");
            eq(1L, r4.conflictsResolved(), "conflict resolved reported");
            Files.writeString(local.resolve("top.txt"), "local wins again");
            long top = srv.fileId(g, 0, "top.txt");
            srv.mutateFile(top, utf8("remote newer"));
            SyncReport r5 = sync.sync(SyncOptions.builder().mode(SyncMode.UPLOAD_MIRROR).propagateDeletes(false).build());
            eq(1L, r5.conflictsResolved(), "default KEEP_BOTH resolves the conflict");
            eq("remote newer", text(srv.content(top)), "KEEP_BOTH leaves remote content at the original path");
            eq("remote newer", Files.readString(local.resolve("top.txt")), "KEEP_BOTH restores remote content locally");
            Path topConflict = null;
            for (Path p : Files.newDirectoryStream(local, "top.conflict-local-*")) topConflict = p;
            check(topConflict != null, "KEEP_BOTH created a local conflict copy in upload mirror");
            eq("local wins again", Files.readString(topConflict), "KEEP_BOTH conflict copy content");
            eq("local wins again", text(srv.content(srv.fileId(g, 0, topConflict.getFileName().toString()))),
                    "KEEP_BOTH uploaded the conflict copy as a remote sibling");
        } finally {
            deleteTree(local);
        }
    }

    private static void syncTwoWay() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-2w-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            Files.writeString(local.resolve("a.txt"), "local-a-v1");
            srv.seedFile(g, 0, "r.txt", utf8("remote-r-v1"));
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            SyncOptions keep = SyncOptions.builder().mode(SyncMode.TWO_WAY).conflictPolicy(ConflictPolicy.KEEP_BOTH).build();
            SyncReport r1 = sync.sync(keep);
            eq("local-a-v1", text(srv.content(srv.fileId(g, 0, "a.txt"))), "initial local-only uploaded");
            eq("remote-r-v1", Files.readString(local.resolve("r.txt")), "initial remote-only downloaded");
            eq(1L, r1.uploaded(), "initial uploaded count");
            eq(1L, r1.downloaded(), "initial downloaded count");
            check(Files.isRegularFile(local.resolve(".wps365-sync-state.json")), "two-way baseline written");
            check(!srv.childNames(g, 0).contains(".wps365-sync-state.json"), "baseline is local-only");
            SyncReport r2 = sync.sync(keep);
            eq(0L, r2.uploaded(), "idempotent uploaded");
            eq(0L, r2.downloaded(), "idempotent downloaded");
            eq(2L, r2.skipped(), "both files skipped up-to-date");

            Files.writeString(local.resolve("a.txt"), "local-a-v2");
            SyncReport r3 = sync.sync(keep);
            eq(1L, r3.uploaded(), "local change uploaded");
            eq(0L, r3.downloaded(), "no download for local change");
            eq("local-a-v2", text(srv.content(srv.fileId(g, 0, "a.txt"))), "remote updated by local change");

            long rid = srv.fileId(g, 0, "r.txt");
            srv.mutateFile(rid, utf8("remote-r-v2"));
            SyncReport r4 = sync.sync(keep);
            eq(1L, r4.downloaded(), "remote change downloaded");
            eq(0L, r4.uploaded(), "no upload for remote change");
            eq("remote-r-v2", Files.readString(local.resolve("r.txt")), "local updated by remote change");

            Files.delete(local.resolve("a.txt"));
            SyncReport r5 = sync.sync(keep);
            eq(1L, r5.deletedRemote(), "local deletion propagated remotely");
            eq(0L, srv.fileId(g, 0, "a.txt"), "deleted remote file gone");

            srv.seedFile(g, 0, "remote-new.txt", utf8("new remote"));
            SyncReport r5b = sync.sync(keep);
            eq("new remote", Files.readString(local.resolve("remote-new.txt")), "new remote file downloaded");
            eq(1L, r5b.downloaded(), "only new remote downloaded");
            Files.delete(local.resolve("remote-new.txt"));
            SyncReport r5c = sync.sync(keep);
            eq(1L, r5c.deletedRemote(), "deletion of newly downloaded file propagates");
            eq(0L, srv.fileId(g, 0, "remote-new.txt"), "new remote file deleted");

            client.delete(g, rid);
            SyncReport r6 = sync.sync(keep);
            eq(1L, r6.deletedLocal(), "remote deletion propagated locally");
            check(!Files.exists(local.resolve("r.txt")), "deleted remote file removed locally");

            // KEEP_BOTH content conflict: local backed up + uploaded as sibling, remote restored at original path
            Files.writeString(local.resolve("c.txt"), "local-c-1");
            sync.sync(keep);
            Files.writeString(local.resolve("c.txt"), "local-c-2");
            long cid = srv.fileId(g, 0, "c.txt");
            srv.mutateFile(cid, utf8("remote-c-2"));
            SyncReport r8 = sync.sync(keep);
            eq(1L, r8.conflictsResolved(), "KEEP_BOTH conflict resolved");
            eq("remote-c-2", Files.readString(local.resolve("c.txt")), "remote content at original path after KEEP_BOTH");
            Path localConflict = null;
            for (Path p : Files.newDirectoryStream(local, "c.conflict-local-*")) localConflict = p;
            check(localConflict != null, "KEEP_BOTH created local conflict copy");
            eq("local-c-2", Files.readString(localConflict), "local conflict copy preserves old local content");
            String conflictName = localConflict.getFileName().toString();
            long remoteConflictId = srv.fileId(g, 0, conflictName);
            check(remoteConflictId > 0, "conflict copy uploaded as remote sibling");
            eq("local-c-2", text(srv.content(remoteConflictId)), "remote conflict copy content");
            check(r8.uploaded() >= 1 && r8.downloaded() >= 1, "conflict actions reported: " + r8.summary());

            // ERROR policy leaves both sides untouched
            Files.writeString(local.resolve("c.txt"), "local-c-3");
            srv.mutateFile(cid, utf8("remote-c-3"));
            try {
                sync.sync(SyncOptions.builder().mode(SyncMode.TWO_WAY).conflictPolicy(ConflictPolicy.ERROR).build());
                throw new AssertionError("ERROR policy should throw");
            } catch (WpsSyncConflictException e) {
                eq("c.txt", e.path(), "conflict path");
            }
            eq("local-c-3", Files.readString(local.resolve("c.txt")), "local untouched on ERROR");
            eq("remote-c-3", text(srv.content(cid)), "remote untouched on ERROR");

            // PREFER_REMOTE resolves both-changed conflict by downloading remote
            SyncReport r9 = sync.sync(SyncOptions.builder().mode(SyncMode.TWO_WAY).conflictPolicy(ConflictPolicy.PREFER_REMOTE).build());
            eq(1L, r9.conflictsResolved(), "PREFER_REMOTE conflict reported");
            eq("remote-c-3", Files.readString(local.resolve("c.txt")), "PREFER_REMOTE takes remote content");
            SyncReport r10 = sync.sync(keep);
            eq(0L, r10.uploaded() + r10.downloaded() + r10.deletedLocal() + r10.deletedRemote(), "post-resolution state is in sync: " + r10.summary());
            check(r10.skipped() >= 2, "post-resolution entries skipped: " + r10.summary());
        } finally {
            deleteTree(local);
        }
    }

    private static void syncNewerWins() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-newer-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            srv.seedFile(g, 0, "pick.txt", utf8("remote older"));
            Files.writeString(local.resolve("pick.txt"), "local newer");
            long future = System.currentTimeMillis() + 60_000L;
            Files.setLastModifiedTime(local.resolve("pick.txt"), java.nio.file.attribute.FileTime.fromMillis(future));
            Wps365Client client = new Wps365Client(srv.config());
            client.authenticate();
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            SyncOptions newer = SyncOptions.builder().mode(SyncMode.TWO_WAY)
                    .conflictPolicy(ConflictPolicy.NEWER_WINS).build();
            SyncReport r1 = sync.sync(newer);
            eq(1L, r1.conflictsResolved(), "NEWER_WINS conflict reported");
            eq("local newer", text(srv.content(srv.fileId(g, 0, "pick.txt"))), "newer local wins and is uploaded");
            eq(1L, r1.uploaded(), "local newer upload");
            // Make the local copy look old and change both sides; remote newer should win.
            Files.writeString(local.resolve("pick.txt"), "local stale content");
            Files.setLastModifiedTime(local.resolve("pick.txt"), java.nio.file.attribute.FileTime.fromMillis(1_000_000L));
            srv.mutateFile(srv.fileId(g, 0, "pick.txt"), utf8("remote freshest"));
            SyncReport r2 = sync.sync(newer);
            eq(1L, r2.conflictsResolved(), "second NEWER_WINS conflict reported");
            eq(1L, r2.downloaded(), "remote newer downloaded");
            eq("remote freshest", Files.readString(local.resolve("pick.txt")), "newer remote wins");
        } finally {
            deleteTree(local);
        }
    }

    // ----------------------------------------------------------- NWAFU login

    private static Wps365Config nwafuConfig(MockWpsServer srv, AtomicLong clock, String password) {
        NwafuLoginClient.resetTotpReplayCacheForTests();
        NwafuLoginOptions options = NwafuLoginOptions.builder()
                .accountBase(srv.baseUrl()).authBase(srv.baseUrl())
                .minWindowRemainingSeconds(10).maxOtpAttempts(2)
                .clockSeconds(clock::get)
                .sleeper(seconds -> clock.addAndGet(seconds))
                .build();
        return srv.config().toBuilder()
                .cookie("")
                .nwafuCredentials("20260001", password, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                .nwafuLoginOptions(options)
                .build();
    }

    private static void nwafuCryptoAndConfig() throws Exception {
        // RFC 6238 SHA-1 test vector: secret "12345678901234567890", T=59.
        eq("287082", NwafuLoginClient.totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59L, 0), "RFC 6238 TOTP vector");
        eq("287082", NwafuLoginClient.totpCode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59L), "TOTP secret normalization/padding");
        String salt = "1234567890abcdef";
        String encrypted = NwafuLoginClient.encryptCasPassword("mock-campus-password", salt);
        String plain = NwafuLoginClient.decryptCasPasswordForTest(encrypted, salt);
        check(plain.endsWith("mock-campus-password"), "AES ciphertext decrypts to random prefix + password");
        // Ciphertext-only wire format: CBC blocks after the first decrypt without
        // the random IV, so the verifiable plaintext suffix is 48 random chars +
        // password (the first 16-char random block is skipped).
        eq(48 + "mock-campus-password".length(), plain.length(), "CAS random prefix + password suffix recovered");
        check(!encrypted.contains("mock-campus-password"), "password is not sent in plaintext");
        try {
            NwafuLoginClient.encryptCasPassword("x", "short");
            throw new AssertionError("bad salt length should fail");
        } catch (NwafuLoginException expected) {
            // expected
        }
        // Config support: credentials without a cookie; env map and builder; redacted diagnostics.
        Wps365Config cfg = Wps365Config.fromEnvironment(Map.of(
                "nwafuUsername", "20260001", "nwafuPassword", "mock-campus-password",
                "nwafuTotpSecret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        check(cfg.cookie().isEmpty(), "cookie optional with NWAFU credentials");
        check(cfg.nwafuCredentials() != null && cfg.nwafuCredentials().username().equals("20260001"), "env credentials parsed");
        check(cfg.effectiveNwafuLoginOptions() != null, "effective login options built");
        check(!cfg.nwafuCredentials().toString().contains("mock-campus-password"), "credentials toString redacts password");
        check(!cfg.nwafuCredentials().toString().contains("GEZDGNBVGY3TQOJQ"), "credentials toString redacts TOTP secret");
        try {
            Wps365Config.fromEnvironment(Map.of("nwafuUsername", "20260001"));
            throw new AssertionError("partial NWAFU credentials should fail");
        } catch (IllegalArgumentException expected) {
            // expected
        }
        try {
            Wps365Config.builder().build();
            throw new AssertionError("no cookie and no credentials should fail");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    private static void nwafuAutoLoginFlow() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Config cfg = nwafuConfig(srv, clock, "mock-campus-password");
            check(cfg.autoRelogin(), "auto relogin default");
            Wps365Client client = new Wps365Client(cfg);
            check(client.nwafuAutoLoginEnabled(), "client reports NWAFU auto login");
            eq("", client.cookieHeader(), "no cookie before first auto-login");
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "identity after NWAFU auto-login");
            eq(1, srv.nwafuLogins(), "one WPS login issued");
            eq(1, srv.nwafuPasswordPosts(), "one encrypted CAS password POST");
            eq(1, srv.nwafuOtpSubmits(), "one OTP submission");
            eq(0, srv.nwafuOtpRejections(), "no OTP rejections");
            eq(1, srv.nwafuCsrfChecks(), "verify_active CSRF checked once");
            check(srv.nwafuCsrfValid(), "CSRF cookie/form/header agree");
            check(srv.nwafuAuthCookieSeen(), "CAS session cookie retained across auth requests");
            check(!srv.nwafuPasswordWasPlaintext(), "password field was encrypted, not plaintext");
            check(srv.nwafuOtpSubmits() == 1, "OTP not logged/leaked; submitted once");
            String cookie = client.cookieHeader();
            check(cookie.contains("wps_sid=nwafu-sid-1"), "WPS session cookie installed");
            check(cookie.contains("kso_sid=kso-1"), "kso_sid cookie installed");
            check(cookie.contains("csrf="), "CSRF cookie retained in WPS jar");
            eq(2, client.listSpaces().size(), "signed-in API works with issued cookie");
            eq(1, srv.nwafuLogins(), "no extra login for ordinary API calls");
            // A valid preconfigured cookie should not trigger NWAFU login.
            Wps365Client cookieOnly = new Wps365Client(srv.config());
            eq(2, cookieOnly.listSpaces().size(), "cookie-only mode still works");
            eq(1, srv.nwafuLogins(), "cookie-only client did not call campus login");
        }
    }

    private static void nwafuTotpRetry() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.rejectNextOtpOnce();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, "mock-campus-password"));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "login succeeds on retry");
            eq(2, srv.nwafuOtpSubmits(), "second OTP attempt submitted");
            eq(1, srv.nwafuOtpRejections(), "first OTP was rejected once");
            check(clock.get() > System.currentTimeMillis() / 1000L - 5, "fake clock advanced for fresh window");
            eq(2, client.listSpaces().size(), "session valid after retry");
        }
    }

    private static void nwafuAutoRelogin() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, "mock-campus-password"));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "initial login");
            long clockAfterFirstLogin = clock.get();
            srv.expireWpsSession();
            // First call hits 401 -> grant_token fails -> full NWAFU re-login -> request retried.
            List<WpsSpace> spaces = client.listSpaces();
            eq(2, spaces.size(), "listing succeeds after automatic re-login");
            eq(2, srv.nwafuLogins(), "exactly one automatic re-login");
            eq(2, srv.nwafuOtpSubmits(), "fresh OTP submitted for re-login");
            eq(0, srv.nwafuOtpRejections(), "re-login TOTP was fresh (not reused)");
            check(clock.get() > clockAfterFirstLogin, "re-login waited for the next TOTP window");
            check(client.cookieHeader().contains("wps_sid=nwafu-sid-2"), "re-login replaced cookie with new session");
            eq("ok", client.loginInfo().result(), "new session passes islogin");
            eq(2, srv.nwafuLogins(), "no further login after recovery");
        }
    }

    private static void nwafuSyncIntegration() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-nwafu-sync-");
        Path sessionFile = Files.createTempDirectory("wps365-sdk-nwafu-session-").resolve("session.json");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            Files.writeString(local.resolve("doc.txt"), "v1");
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Config cfg = nwafuConfig(srv, clock, "mock-campus-password").toBuilder()
                    .sessionFile(sessionFile).build();
            Wps365Client client = new Wps365Client(cfg);
            SyncOptions opts = SyncOptions.builder().mode(SyncMode.UPLOAD_MIRROR)
                    .conflictPolicy(ConflictPolicy.PREFER_LOCAL).propagateDeletes(false).build();
            SyncReport r1 = new WpsFolderSync(client, g, 0, local).sync(opts);
            eq(1L, r1.uploaded(), "initial sync auto-logged in and uploaded");
            eq(1, srv.nwafuLogins(), "sync triggered one NWAFU login");
            eq("v1", text(srv.content(srv.fileId(g, 0, "doc.txt"))), "uploaded content");
            check(Files.isRegularFile(sessionFile), "rotated/login session persisted");
            // New client loads the saved session file: no new campus login.
            Wps365Client second = new Wps365Client(cfg);
            eq(2, second.listSpaces().size(), "saved session cookie works");
            eq(1, srv.nwafuLogins(), "session-file reuse avoids login");
            srv.expireWpsSession();
            Files.writeString(local.resolve("doc.txt"), "v2");
            WpsFolderSync sync2 = new WpsFolderSync(second, g, 0, local);
            SyncReport r2 = sync2.sync(opts);
            eq(1L, r2.uploaded(), "sync after expiry re-logs in and uploads");
            eq(2, srv.nwafuLogins(), "sync-driven automatic re-login performed once");
            eq(2, srv.nwafuOtpSubmits(), "fresh TOTP used for sync re-login");
            eq("v2", text(srv.content(srv.fileId(g, 0, "doc.txt"))), "re-logged-in upload content");
            eq(2, second.listSpaces().size(), "re-logged-in session usable");
        } finally {
            deleteTree(local);
            deleteTree(sessionFile.getParent());
        }
    }

    private static void nwafuBadPassword() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, "wrong-campus-password"));
            try {
                client.authenticate();
                throw new AssertionError("wrong password should fail");
            } catch (WpsAuthException e) {
                check(e.getMessage().contains("NWAFU"), "failure explains NWAFU login: " + e.getMessage());
                check(!e.getMessage().contains("wrong-campus-password"), "error does not leak password");
                check(!e.getMessage().contains("GEZDGNBVGY3TQOJQ"), "error does not leak TOTP secret");
            }
            eq(1, srv.nwafuPasswordPosts(), "CAS password attempted once (no blind retry)");
            eq(0, srv.nwafuLogins(), "no WPS login issued");
            eq(0, srv.nwafuOtpSubmits(), "no OTP submitted after password failure");
            check(!srv.nwafuPasswordWasPlaintext(), "bad password still AES-encrypted");
        }
    }
}
