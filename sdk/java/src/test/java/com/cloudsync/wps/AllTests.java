package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.auth.NwafuLoginClient;
import com.cloudsync.wps.auth.NwafuLoginOptions;
import com.cloudsync.wps.auth.NwafuSliderCaptcha;
import com.cloudsync.wps.auth.WpsEmailCredentials;
import com.cloudsync.wps.auth.WpsEmailLoginClient;
import com.cloudsync.wps.auth.WpsEmailLoginOptions;
import com.cloudsync.wps.internal.Json;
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
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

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
        test("nwafu: slider captcha fixtures (detect, key, track, AES sign) and env switches", AllTests::nwafuSliderCaptchaOffline);
        test("nwafu: slider captcha auto-login and automatic re-login", AllTests::nwafuCaptchaLoginAndRelogin);
        test("nwafu: captcha 401 fallback after false/transient checkNeedCaptcha", AllTests::nwafuCaptchaDeferredAndPrecheckFailure);
        test("nwafu: forced captcha, disabled off switch, slider retry and wrong-password safety", AllTests::nwafuCaptchaForceDisableRetryWrongPassword);
        test("email: config keys, env references, helper options and stable session key", AllTests::emailConfigAndSessionKey);
        test("email: helper auto-login, env-only credentials and cookie > email > NWAFU precedence", AllTests::emailAutoLoginAndPrecedence);
        test("email: session-file reuse and automatic re-login through WpsFolderSync", AllTests::emailSessionReuseAndSyncRelogin);
        test("email: helper failure/timeout diagnostics, auth-safe args and helper discovery", AllTests::emailHelperFailuresAndDiscovery);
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

    private static NwafuLoginOptions.Builder nwafuBaseOptions(MockWpsServer srv, AtomicLong clock) {
        return NwafuLoginOptions.builder()
                .accountBase(srv.baseUrl()).authBase(srv.baseUrl())
                .minWindowRemainingSeconds(10).maxOtpAttempts(2)
                .clockSeconds(clock::get)
                .sleeper(seconds -> clock.addAndGet(seconds))
                // Keep mock tests deterministic even when run under
                // NWAFU_CAPTCHA_FORCE/TRACE/SLIDER from a live-check shell.
                .solveSliderCaptcha(true).forceCaptcha(false).captchaTrace(false);
    }

    private static Wps365Config nwafuConfig(MockWpsServer srv, AtomicLong clock, String password) {
        NwafuLoginClient.resetTotpReplayCacheForTests();
        return nwafuConfig(srv, clock, password, nwafuBaseOptions(srv, clock).build());
    }

    private static Wps365Config nwafuConfig(MockWpsServer srv, AtomicLong clock, String password, NwafuLoginOptions options) {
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

    // ---------------------------------------------------- NWAFU slider captcha

    private static String decryptSliderSignForTest(String sign, byte[] key) throws Exception {
        byte[] raw = Base64.getDecoder().decode(sign);
        check(raw.length >= 80 && raw.length % 16 == 0, "slider sign is valid AES-CBC ciphertext");
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        // The random 64-char blind hides the real IV; start decrypting at block 4
        // with the preceding ciphertext block (C3) as CBC's IV, exactly like the
        // CAS server's decryptPassword does.
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(raw, 48, 16));
        return new String(cipher.doFinal(raw, 64, raw.length - 64), StandardCharsets.UTF_8);
    }

    private static void nwafuSliderCaptchaOffline() throws Exception {
        int[] expectedX = {234, 215, 221};
        int[] expectedY = {152, 115, 106};
        int[] expectedBigWidth = {590, 590, 500};
        int[] expectedPiece = {90, 90, 82};
        String[] expectedKeys = {"ORsqNMxap38NF8Xc", "WaBWyk8aOKIJAf5l", "PIVLlIoYrTPQ7nzq"};
        for (int i = 0; i < 3; i++) {
            int caseNo = i + 1;
            byte[] big = MockWpsServer.nwafuFixture(caseNo, "bigImage.jpg");
            byte[] small = MockWpsServer.nwafuFixture(caseNo, "smallImage.png");
            NwafuSliderCaptcha.Target target = NwafuSliderCaptcha.detectTarget(big, small);
            String tag = "fixture case" + caseNo + ": ";
            eq(expectedX[i], target.x(), tag + "hole x");
            eq(expectedY[i], target.y(), tag + "hole/alpha y");
            eq(expectedBigWidth[i], target.bigWidth(), tag + "big width");
            eq(expectedPiece[i], target.pieceWidth(), tag + "piece width");
            check(target.score() > 100.0, tag + "outline/ring score is a sharp peak: " + target.score());
            double expectedMove = expectedX[i] * 280.0 / expectedBigWidth[i];
            check(Math.abs(target.moveLength() - expectedMove) < 1e-9,
                    tag + "moveLength scales 280/bigWidth not a fixed 590: " + target.moveLength());

            byte[] key = NwafuSliderCaptcha.safeSecureKey(small);
            eq(expectedKeys[i], new String(key, StandardCharsets.US_ASCII), tag + "safeSecure key");
            check(Arrays.equals(key, Arrays.copyOfRange(small, small.length - 16, small.length)),
                    tag + "ASCII tail equals the last 16 raw PNG bytes");

            NwafuSliderCaptcha.Challenge challenge = new NwafuSliderCaptcha.Challenge(
                    Base64.getEncoder().encodeToString(big), Base64.getEncoder().encodeToString(small), 93, 0);
            NwafuSliderCaptcha.Solution sol = NwafuSliderCaptcha.solve(challenge);
            eq(expectedX[i], sol.target().x(), tag + "solved x");
            NwafuSliderCaptcha.Challenge reparsed = NwafuSliderCaptcha.Challenge.fromJson(Json.stringify(Json.obj(
                    "bigImage", challenge.bigImage(), "smallImage", challenge.smallImage(),
                    "tagWidth", 93, "yHeight", 0)));
            eq(challenge.bigImage(), reparsed.bigImage(), tag + "challenge JSON bigImage");
            eq(93, reparsed.tagWidth(), tag + "challenge JSON tagWidth");
            eq(0, reparsed.yHeight(), tag + "challenge JSON yHeight");
            String payload = sol.payloadJson();
            List<NwafuSliderCaptcha.TrackPoint> pts = sol.track().points();
            check(pts.size() >= 19 && pts.size() <= 22, tag + "19-22 track points: " + pts.size());
            double previous = -1;
            long total = 0;
            for (int j = 0; j < pts.size(); j++) {
                NwafuSliderCaptcha.TrackPoint p = pts.get(j);
                boolean last = j == pts.size() - 1;
                int index = j + 1;
                check(p.a() >= previous - 1e-9, tag + "a is monotonic");
                check(p.a() >= 0 && p.a() <= target.moveLength() + 1e-9, tag + "a stays in 0..moveLength");
                check(p.b() >= -1 && p.b() <= 1, tag + "b in -1..1");
                if (last) {
                    check(!p.integral(), tag + "final a is serialized as a float");
                    eq(target.moveLength(), p.a(), tag + "final a equals moveLength");
                    eq(0, p.b(), tag + "final b is 0");
                    check(p.c() >= 400 && p.c() <= 700, tag + "final pause 400-700ms: " + p.c());
                } else {
                    check(p.integral(), tag + "intermediate a is integral");
                    check(p.a() == Math.rint(p.a()), tag + "intermediate a has no fraction");
                    if (index <= 2) check(p.c() >= 45 && p.c() <= 85, tag + "first two c 45-85: " + p.c());
                    else if (index >= pts.size() - 2) check(p.c() >= 70 && p.c() <= 160, tag + "last two c 70-160: " + p.c());
                    else check(p.c() >= 28 && p.c() <= 38, tag + "middle c 28-38: " + p.c());
                }
                previous = p.a();
                total += p.c();
            }
            eq(total, sol.waitMillis(), tag + "waitMs is sum(c)");
            check(total >= 650 && total <= 1800, tag + "total drag time plausible: " + total);
            check(sol.track().canvasLength() == 280, tag + "canvasLength 280");

            Map<String, Object> parsed = Json.parseObject(payload);
            eq(280L, Json.longValue(parsed, "canvasLength"), tag + "payload canvasLength");
            check(parsed.get("moveLength") instanceof Double, tag + "moveLength is a JSON float");
            eq(target.moveLength(), ((Number) parsed.get("moveLength")).doubleValue(), tag + "payload moveLength");
            List<Object> tracks = Json.list(parsed, "tracks");
            eq(pts.size(), tracks.size(), tag + "payload track count");
            Map<String, Object> lastTrack = Json.map(tracks.get(tracks.size() - 1));
            check(lastTrack.get("a") instanceof Double, tag + "final a parsed as float");
            for (int j = 0; j < tracks.size() - 1; j++) {
                check(Json.map(tracks.get(j)).get("a") instanceof Long, tag + "intermediate a parsed as integer");
            }
            String prefix = "{\"canvasLength\":280,\"moveLength\":" + Double.toString(target.moveLength()) + ",\"tracks\":[";
            check(payload.startsWith(prefix), tag + "payload field order/format: " + payload.substring(0, Math.min(90, payload.length())));
            check(payload.contains("{\"a\":" + Double.toString(target.moveLength()) + ",\"b\":0,\"c\":"
                    + pts.get(pts.size() - 1).c() + "}"), tag + "final JSON point has float a and b=0");

            String recovered = decryptSliderSignForTest(sol.sign(), key);
            eq(payload, recovered, tag + "sign decrypts to the exact payload after the 64-char blind");
            byte[] raw = Base64.getDecoder().decode(sol.sign());
            check(raw.length > 80 && raw.length % 16 == 0, tag + "ciphertext is block-aligned and longer than the blind");
            check(!sol.sign().equals(NwafuSliderCaptcha.encryptSliderSign(payload, key)),
                    tag + "random IV/prefix makes two signatures differ");
        }

        // safeSecure UTF-8 widening for non-ASCII tail bytes, and short inputs.
        byte[] ascii16 = new byte[16];
        for (int i = 0; i < 16; i++) ascii16[i] = (byte) i;
        check(Arrays.equals(ascii16, NwafuSliderCaptcha.safeSecureKey(ascii16)), "16 ASCII bytes are used unchanged");
        byte[] widenedInput = new byte[16];
        System.arraycopy("0123456789abcde".getBytes(StandardCharsets.US_ASCII), 0, widenedInput, 0, 15);
        widenedInput[15] = (byte) 0xff;
        byte[] widenedExpected = "0123456789abcde".getBytes(StandardCharsets.US_ASCII);
        byte[] expectedWide = Arrays.copyOf(widenedExpected, 17);
        expectedWide[15] = (byte) 0xc3;
        expectedWide[16] = (byte) 0xbf;
        check(Arrays.equals(expectedWide, NwafuSliderCaptcha.safeSecureKey(widenedInput)),
                "non-ASCII tail byte widens to its 2-byte UTF-8 encoding");
        try {
            NwafuSliderCaptcha.safeSecureKey(new byte[15]);
            throw new AssertionError("short safeSecure input should fail");
        } catch (NwafuLoginException expected) {
            // expected
        }
        try {
            NwafuSliderCaptcha.generateTrack(-1.0);
            throw new AssertionError("negative moveLength should fail");
        } catch (NwafuLoginException expected) {
            // expected
        }
        try {
            NwafuSliderCaptcha.Challenge.fromJson("{not json");
            throw new AssertionError("malformed challenge JSON should fail");
        } catch (NwafuLoginException expected) {
            // expected
        }

        // Deterministic track shape / serialization.
        NwafuSliderCaptcha.Track track = NwafuSliderCaptcha.generateTrack(123.75, new Random(42));
        eq(280, track.canvasLength(), "deterministic canvasLength");
        eq(123.75, track.moveLength(), "deterministic moveLength");
        check(track.points().size() >= 19 && track.points().size() <= 22, "deterministic 19-22 samples");
        String trackJson = NwafuSliderCaptcha.payloadJson(track);
        check(trackJson.startsWith("{\"canvasLength\":280,\"moveLength\":123.75,\"tracks\":["),
                "deterministic JSON prefix: " + trackJson.substring(0, Math.min(90, trackJson.length())));
        long lastC = track.points().get(track.points().size() - 1).c();
        check(trackJson.contains("{\"a\":123.75,\"b\":0,\"c\":" + lastC + "}"),
                "deterministic final JSON point");
        check(track.waitMillis() >= 650 && track.waitMillis() <= 1800, "deterministic drag time plausible");

        // Environment switches + programmatic overrides.
        NwafuLoginOptions.CaptchaEnvironment off = NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_SLIDER", "off"));
        check(!off.solveSliderCaptcha() && !off.forceCaptcha() && !off.captchaTrace(), "NWAFU_CAPTCHA_SLIDER=off disables solving");
        for (String value : new String[]{"0", "false", "no", "disabled", "OFF"}) {
            check(!NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_SLIDER", value)).solveSliderCaptcha(),
                    "NWAFU_CAPTCHA_SLIDER=" + value + " disables solving");
        }
        check(NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_SLIDER", "on")).solveSliderCaptcha(), "on keeps solving");
        for (String value : new String[]{"1", "true", "yes", "on", "TRUE"}) {
            check(NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_FORCE", value)).forceCaptcha(),
                    "NWAFU_CAPTCHA_FORCE=" + value + " forces the solver");
        }
        check(!NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_FORCE", "0")).forceCaptcha(), "force=0 is off");
        check(NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_TRACE", "1")).captchaTrace(), "trace flag parsed");
        NwafuLoginOptions tuned = NwafuLoginOptions.builder()
                .solveSliderCaptcha(false).forceCaptcha(true).sliderMaxAttempts(2).captchaTrace(true).build();
        check(!tuned.solveSliderCaptcha() && tuned.forceCaptcha() && tuned.sliderMaxAttempts() == 2 && tuned.captchaTrace(),
                "programmatic captcha switches override environment defaults");
        NwafuLoginOptions defaults = NwafuLoginOptions.defaults();
        check(defaults.sliderMaxAttempts() == 3, "default slider attempts is 3");
        check(NwafuLoginOptions.builder().forceCaptcha(false).build().forceCaptcha() == false, "explicit forceCaptcha(false) honored");
        // The system-like env map path (Wps365Config.fromEnvironment(Map)) carries
        // the same captcha switches into the effective NWAFU login options.
        Wps365Config envCfg = Wps365Config.fromEnvironment(Map.of(
                "nwafuUsername", "20260001", "nwafuPassword", "mock-campus-password",
                "nwafuTotpSecret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "NWAFU_CAPTCHA_FORCE", "1", "NWAFU_CAPTCHA_TRACE", "on", "NWAFU_CAPTCHA_SLIDER", "on"));
        check(envCfg.effectiveNwafuLoginOptions().forceCaptcha(), "fromEnvironment(Map) forceCaptcha=1");
        check(envCfg.effectiveNwafuLoginOptions().captchaTrace(), "fromEnvironment(Map) captchaTrace=on");
        check(envCfg.effectiveNwafuLoginOptions().solveSliderCaptcha(), "fromEnvironment(Map) captcha stays enabled");
        Wps365Config envOffCfg = Wps365Config.fromEnvironment(Map.of(
                "nwafuUsername", "20260001", "nwafuPassword", "mock-campus-password",
                "nwafuTotpSecret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "NWAFU_CAPTCHA_SLIDER", "off"));
        check(!envOffCfg.effectiveNwafuLoginOptions().solveSliderCaptcha(), "fromEnvironment(Map) NWAFU_CAPTCHA_SLIDER=off");
        Wps365Config configSwitch = Wps365Config.builder()
                .nwafuCredentials("20260001", "mock-campus-password", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                .solveSliderCaptcha(false).forceCaptcha(true).captchaTrace(true).sliderMaxAttempts(2).build();
        NwafuLoginOptions configSwitchOptions = configSwitch.effectiveNwafuLoginOptions();
        check(!configSwitchOptions.solveSliderCaptcha() && configSwitchOptions.forceCaptcha()
                && configSwitchOptions.captchaTrace() && configSwitchOptions.sliderMaxAttempts() == 2,
                "Wps365Config builder captcha switches reach effective login options");
        check(configSwitch.toBuilder().build().effectiveNwafuLoginOptions().forceCaptcha(),
                "Wps365Config.toBuilder preserves captcha switches");
        try {
            NwafuLoginOptions.builder().sliderMaxAttempts(0).build();
            throw new AssertionError("sliderMaxAttempts=0 should fail");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    private static void nwafuCaptchaLoginAndRelogin() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.requireNwafuCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD));
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "captcha login identity");
            eq(1, srv.nwafuLogins(), "one WPS login after captcha");
            eq(1, srv.nwafuPasswordPosts(), "one encrypted password POST");
            eq(1, srv.nwafuSliderOpens(), "one challenge opened");
            eq(1, srv.nwafuSliderVerifies(), "one slider signature verified");
            eq(1, srv.nwafuToSliderCalls(), "toSliderCaptcha fetched before open");
            eq(0, srv.nwafuSliderRejects(), "slider accepted on first try");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once");
            eq(0, srv.nwafuOtpRejections(), "no TOTP rejection");
            eq("e1s1", srv.nwafuLastAcceptedExecution(), "password used the initial execution token");
            check(srv.nwafuAuthCookieSeen(), "same CAS JSESSIONID shared by slider and login");

            srv.expireWpsSession();
            List<WpsSpace> spaces = client.listSpaces();
            eq(2, spaces.size(), "listing works after automatic re-login");
            eq(2, srv.nwafuLogins(), "exactly one automatic re-login");
            eq(2, srv.nwafuPasswordPosts(), "re-login posted the password once");
            eq(2, srv.nwafuSliderOpens(), "re-login fetched a fresh challenge");
            eq(2, srv.nwafuSliderVerifies(), "re-login solved and verified a fresh slider");
            eq(2, srv.nwafuToSliderCalls(), "re-login initialised the slider page first");
            eq(0, srv.nwafuSliderRejects(), "no slider rejection on re-login");
            eq(2, srv.nwafuOtpSubmits(), "fresh TOTP for re-login");
            eq(0, srv.nwafuOtpRejections(), "re-login TOTP was fresh");
            eq("e1s1", srv.nwafuLastAcceptedExecution(), "re-login re-parsed a fresh execution token");
            check(client.cookieHeader().contains("wps_sid=nwafu-sid-2"), "re-login replaced the WPS cookie");
        }
    }

    private static void nwafuCaptchaDeferredAndPrecheckFailure() throws Exception {
        // checkNeedCaptcha=false but the password POST rejects with a captcha 401
        // and a refreshed form: the client must solve on the refreshed execution
        // and rotated salt, and succeed on the second password POST.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.challengeNwafuCaptchaOnPasswordPost();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "login succeeds after forced captcha retry");
            eq(2, srv.nwafuPasswordPosts(), "first password POST rejected, second accepted");
            eq(1, srv.nwafuSliderOpens(), "exactly one slider challenge for the retry");
            eq(1, srv.nwafuSliderVerifies(), "slider verified once");
            eq(0, srv.nwafuSliderRejects(), "slider accepted");
            eq("e1s2", srv.nwafuLastAcceptedExecution(), "retry used the rotated execution from the 401 page");
            eq("fedcba0987654321", srv.nwafuCurrentSalt(), "retry encrypted with the rotated pwdEncryptSalt");
            eq(1, srv.nwafuOtpSubmits(), "TOTP still submitted once (single-use preserved)");
            eq(2, client.listSpaces().size(), "issued session works");
        }
        // checkNeedCaptcha fails transiently (HTTP 503): the password POST must
        // still drive a captcha retry and never abort the login pre-emptively.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.failNwafuCaptchaPrecheck();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD));
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "login survives failed captcha precheck");
            eq(1, srv.nwafuLogins(), "one WPS login after precheck failure");
            eq(2, srv.nwafuPasswordPosts(), "401 captcha error retried once on refreshed form");
            eq(1, srv.nwafuSliderVerifies(), "forced slider solved after precheck failure");
            eq(1, srv.nwafuSliderOpens(), "one challenge opened after precheck failure");
            eq("e1s2", srv.nwafuLastAcceptedExecution(), "rotated execution used after precheck failure");
            eq("fedcba0987654321", srv.nwafuCurrentSalt(), "rotated salt used after precheck failure");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once after precheck failure");
        }
    }

    private static void nwafuCaptchaForceDisableRetryWrongPassword() throws Exception {
        // NWAFU_CAPTCHA_FORCE / forceCaptcha(true): solve a slider even though the
        // server would not have required it, then complete the normal login.
        try (MockWpsServer srv = new MockWpsServer()) {
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            NwafuLoginOptions forced = nwafuBaseOptions(srv, clock).forceCaptcha(true).build();
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD, forced));
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "forced-captcha login identity");
            eq(1, srv.nwafuLogins(), "forced-captcha login completed");
            eq(1, srv.nwafuPasswordPosts(), "one password POST after forced slider");
            eq(1, srv.nwafuSliderOpens(), "forced mode opened a challenge");
            eq(1, srv.nwafuSliderVerifies(), "forced mode solved and verified a slider");
            eq(0, srv.nwafuSliderRejects(), "forced slider accepted");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once in forced mode");
            eq("e1s1", srv.nwafuLastAcceptedExecution(), "forced mode used the initial execution token");
        }
        // NWAFU_CAPTCHA_SLIDER=off / solveSliderCaptcha(false): fail fast with a
        // clear error when the server asks for a slider, without posting the
        // password or trying a challenge.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.requireNwafuCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            NwafuLoginOptions disabled = nwafuBaseOptions(srv, clock).solveSliderCaptcha(false).build();
            try {
                new NwafuLoginClient(disabled).login(MockWpsServer.NWAFU_USERNAME,
                        MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("captcha disabled should fail when server requires it");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("automatic solving is disabled"), "off switch error is explicit: " + e.getMessage());
                check(!e.getMessage().contains(MockWpsServer.NWAFU_PASSWORD), "off switch error does not leak password");
                check(!e.getMessage().contains("GEZDGNBVGY3TQOJQ"), "off switch error does not leak TOTP secret");
            }
            eq(0, srv.nwafuPasswordPosts(), "password not posted when solving is disabled and captcha required");
            eq(0, srv.nwafuSliderOpens(), "no slider challenge opened when solving is disabled");
            eq(0, srv.nwafuSliderVerifies(), "no slider verification when solving is disabled");
            eq(0, srv.nwafuLogins(), "no WPS login when solving is disabled");
        }
        // A rejected slider is retried on a brand-new challenge within the budget.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.requireNwafuCaptcha();
            srv.rejectNextNwafuSlider();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "login succeeds after one slider rejection");
            eq(1, srv.nwafuPasswordPosts(), "password posted only after the accepted slider");
            eq(2, srv.nwafuSliderOpens(), "second fresh challenge opened after rejection");
            eq(2, srv.nwafuSliderVerifies(), "two slider verifications attempted");
            eq(2, srv.nwafuToSliderCalls(), "slider page re-initialised for the retry");
            eq(1, srv.nwafuSliderRejects(), "first slider rejected, second accepted");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once after slider retry");
        }
        // sliderMaxAttempts=1 bounds the retries; the password is not posted.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.requireNwafuCaptcha();
            srv.rejectNextNwafuSlider();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            NwafuLoginOptions oneAttempt = nwafuBaseOptions(srv, clock).sliderMaxAttempts(1).build();
            try {
                new NwafuLoginClient(oneAttempt).login(MockWpsServer.NWAFU_USERNAME,
                        MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("slider budget exhaustion should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("slider captcha attempt 1/1"), "bounded error names attempts: " + e.getMessage());
                check(e.getMessage().contains("rejected"), "bounded error explains rejection: " + e.getMessage());
            }
            eq(0, srv.nwafuPasswordPosts(), "password not posted when slider attempts are exhausted");
            eq(1, srv.nwafuSliderOpens(), "only one challenge within sliderMaxAttempts=1");
            eq(1, srv.nwafuSliderVerifies(), "only one verification within sliderMaxAttempts=1");
            eq(1, srv.nwafuSliderRejects(), "one slider rejected");
        }
        // Wrong password with a required captcha: solve it, post once, do not retry.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.requireNwafuCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            try {
                new NwafuLoginClient(nwafuBaseOptions(srv, clock).build()).login(MockWpsServer.NWAFU_USERNAME,
                        "wrong-campus-password", MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("wrong password should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("账号或密码错误"), "wrong-password error preserved: " + e.getMessage());
                check(!e.getMessage().contains("wrong-campus-password"), "wrong-password error does not leak password");
                check(!e.getMessage().contains("GEZDGNBVGY3TQOJQ"), "wrong-password error does not leak TOTP secret");
            }
            eq(1, srv.nwafuPasswordPosts(), "clear wrong password retried zero times");
            eq(1, srv.nwafuSliderVerifies(), "slider was solved before the single wrong-password POST");
            eq(0, srv.nwafuLogins(), "no WPS login for a wrong password");
            eq(0, srv.nwafuOtpSubmits(), "no TOTP submitted for a wrong password");
        }
        // Wrong password while checkNeedCaptcha is failing: precheck_failed=true
        // must still recognize the explicit wrong-credential error and not retry.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.failNwafuCaptchaPrecheck();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            try {
                new NwafuLoginClient(nwafuBaseOptions(srv, clock).build()).login(MockWpsServer.NWAFU_USERNAME,
                        "wrong-campus-password", MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("wrong password with failed precheck should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("账号或密码错误"), "ambiguous precheck still reports wrong credentials: " + e.getMessage());
            }
            eq(1, srv.nwafuPasswordPosts(), "wrong credential retried zero times even after precheck failure");
            eq(0, srv.nwafuSliderOpens(), "no slider wasted on a clear wrong-password error");
            eq(0, srv.nwafuSliderVerifies(), "no slider verification on a clear wrong-password error");
            eq(0, srv.nwafuLogins(), "no WPS login for wrong password after precheck failure");
        }
    }

    // ----------------------------------------------------- email/password login

    private static Wps365Config emailConfig(MockWpsServer srv, FakeEmailHelper helper, Path sessionFile) {
        Wps365Config.Builder b = srv.config().toBuilder().cookie("")
                .wpsEmail(FakeEmailHelper.EMAIL).wpsPassword(FakeEmailHelper.PASSWORD)
                .wpsEmailHelper(helper.path());
        if (sessionFile != null) b.sessionFile(sessionFile);
        return b.build();
    }

    private static void emailConfigAndSessionKey() throws Exception {
        String email = " User@Example.Test ";
        eq("wps-email-login-v1:user@example.test:https://account.example.test",
                WpsEmailLoginClient.sessionSource(email, "https://account.example.test///"),
                "stable email session key: lowercase trimmed email + account base");
        WpsEmailCredentials creds = new WpsEmailCredentials(email, "p@ss word;not-trimmed ");
        eq("User@Example.Test", creds.email(), "email trimmed");
        eq("p@ss word;not-trimmed ", creds.password(), "password preserved (not trimmed)");
        check(!creds.toString().contains("p@ss word"), "credentials toString redacts password");
        check(!new com.cloudsync.wps.auth.WpsEmailSession("wps_sid=secret-cookie", email, 1, "email:x").toString()
                .contains("secret-cookie"), "session toString redacts cookie");

        try {
            Wps365Config.builder().wpsEmail("user@example.test").build();
            throw new AssertionError("email without password should fail");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("wps_password"), "partial email config mentions wps_password: " + e.getMessage());
        }
        try {
            Wps365Config.builder().wpsPassword("secret").build();
            throw new AssertionError("password without email should fail");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("wps_email"), "partial email config mentions wps_email: " + e.getMessage());
        }
        Wps365Config cfg = Wps365Config.fromEnvironment(Map.of(
                "wps_email", " user@example.test ", "wps_password", "p@ss word ",
                "wps_email_helper", "C:/tools/wps-email-login/wps-email-login.mjs",
                "wps_email_headless", "false", "wps_email_timeout_secs", "30"));
        check(cfg.cookie().isEmpty(), "cookie optional with email credentials");
        eq("user@example.test", cfg.wpsEmailCredentials().email(), "wps_email config key");
        eq("p@ss word ", cfg.wpsEmailCredentials().password(), "wps_password config key");
        eq(Path.of("C:/tools/wps-email-login/wps-email-login.mjs"), cfg.wpsEmailHelper(), "wps_email_helper config key");
        eq(false, cfg.wpsEmailHeadless(), "wps_email_headless config key");
        eq(Duration.ofSeconds(30), cfg.wpsEmailTimeout(), "wps_email_timeout_secs config key");
        check(cfg.effectiveWpsEmailLoginOptions() != null, "effective helper options built");
        check(!cfg.wpsEmailCredentials().toString().contains("p@ss word"), "config credentials redact password");

        // Environment-variable references (credentials.<key> style): reference wins over inline values.
        Wps365Config referenced = Wps365Config.fromEnvironment(Map.of(
                "wps_email_env", "MY_WPS_EMAIL", "MY_WPS_EMAIL", "ref@example.test",
                "wps_password_env", "MY_WPS_PASSWORD", "MY_WPS_PASSWORD", "ref-secret-value",
                "wps_email_helper_env", "MY_WPS_HELPER", "MY_WPS_HELPER", "C:/helpers/wps-email-login.mjs",
                "wps_email", "inline-should-lose@example.test"));
        eq("ref@example.test", referenced.wpsEmailCredentials().email(), "email env-ref wins over inline");
        eq("ref-secret-value", referenced.wpsEmailCredentials().password(), "password env-ref");
        eq(Path.of("C:/helpers/wps-email-login.mjs"), referenced.wpsEmailHelper(), "helper env-ref");
        try {
            Wps365Config.fromEnvironment(Map.of("wps_email_env", "WPS365_MISSING_EMAIL_REF_FOR_TEST",
                    "wps_email", "fallback@example.test"));
            throw new AssertionError("missing referenced env var should fail");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("WPS365_MISSING_EMAIL_REF_FOR_TEST"), "missing env-ref names variable: " + e.getMessage());
        }
        try {
            Wps365Config.fromEnvironment(Map.of("wps_email", "x@example.test", "wps_password", "x",
                    "wps_email_timeout_secs", "4"));
            throw new AssertionError("timeout below 5s should fail");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("5 and 900"), "timeout bounds checked: " + e.getMessage());
        }
        // Builder env-ref API reads the real process environment; use a guaranteed-present variable.
        String pathValue = System.getenv("PATH");
        if (pathValue != null && !pathValue.isBlank()) {
            Wps365Config envBuilder = Wps365Config.builder().wpsEmailEnv("PATH").wpsPassword("pw").build();
            eq(pathValue, envBuilder.wpsEmailCredentials().email(), "builder wpsEmailEnv read process env");
        }
    }

    private static void emailAutoLoginAndPrecedence() throws Exception {
        String cookie1 = "wps_sid=email-sid-1; kso_sid=kso-email-1; exp=3600; nexp=3600; csrf=mock";
        String cookie2 = "wps_sid=email-sid-2; kso_sid=kso-email-2; exp=3600; nexp=3600; csrf=mock";
        try (MockWpsServer srv = new MockWpsServer(); FakeEmailHelper helper = new FakeEmailHelper("ok", cookie1, cookie2)) {
            srv.setValidSidForTests("email-sid-1");
            Wps365Config cfg = emailConfig(srv, helper, null);
            Wps365Client client = new Wps365Client(cfg);
            check(client.wpsEmailAutoLoginEnabled(), "email auto login enabled");
            check(client.credentialAutoLoginEnabled(), "credential auto login enabled");
            eq("", client.cookieHeader(), "no cookie before email helper login");
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "identity after email helper auto-login");
            eq(1, helper.count(), "helper invoked once for initial login");
            eq(0, srv.nwafuLogins(), "NWAFU not used when email login succeeds");
            check(client.cookieHeader().contains("wps_sid=email-sid-1"), "helper cookie installed");
            check(client.cookieHeader().contains("kso_sid=kso-email-1"), "helper kso_sid installed");
            List<Object> args = Json.list(helper.lastCall(), "args");
            check(args.contains("--cookie-out"), "helper got --cookie-out");
            check(!args.contains("--headed"), "default headless helper run omits --headed");
            check(!args.contains(FakeEmailHelper.EMAIL), "email not passed in argv");
            check(!args.contains(FakeEmailHelper.PASSWORD), "password not passed in argv");
            eq(FakeEmailHelper.EMAIL, Json.string(helper.lastCall(), "emailEnv"), "email passed via WPS_EMAIL env");
            check(Json.bool(helper.lastCall(), "passwordMatches"), "password passed via WPS_PASSWORD env");
            eq("1", Json.string(helper.lastCall(), "headless"), "WPS_HEADLESS=1");
            eq(2, client.listSpaces().size(), "API works with helper-issued cookie");
            eq(1, helper.count(), "no second helper call for normal API requests");

            // Precedence: explicit cookie wins over email and NWAFU.
            srv.setValidSidForTests("seed-sid");
            Wps365Config cookieWins = srv.config().toBuilder()
                    .wpsEmail(FakeEmailHelper.EMAIL).wpsPassword(FakeEmailHelper.PASSWORD).wpsEmailHelper(helper.path())
                    .nwafuCredentials("20260001", "mock-campus-password", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                    .build();
            new Wps365Client(cookieWins).listSpaces();
            eq(1, helper.count(), "valid cookie suppresses email helper login");
            eq(0, srv.nwafuLogins(), "valid cookie suppresses NWAFU login");

            // No cookie, both email and NWAFU configured: email wins.
            srv.setValidSidForTests("email-sid-2");
            Wps365Config emailWins = emailConfig(srv, helper, null).toBuilder()
                    .nwafuCredentials("20260001", "mock-campus-password", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                    .build();
            Wps365Client emailClient = new Wps365Client(emailWins);
            eq(2, emailClient.listSpaces().size(), "email login succeeds when both credentials configured");
            eq(2, helper.count(), "email helper invoked once for email>NWAFU precedence");
            eq(0, srv.nwafuLogins(), "NWAFU not invoked when email credentials are configured");
            check(emailClient.cookieHeader().contains("wps_sid=email-sid-2"), "second helper cookie installed");
        }
    }

    private static void emailSessionReuseAndSyncRelogin() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-email-sync-");
        Path sessionDir = Files.createTempDirectory("wps365-sdk-email-session-");
        Path sessionFile = sessionDir.resolve("session.json");
        String cookie1 = "wps_sid=email-sid-1; kso_sid=kso-email-1; exp=3600; nexp=3600";
        String cookie2 = "wps_sid=email-sid-2; kso_sid=kso-email-2; exp=3600; nexp=3600";
        try (MockWpsServer srv = new MockWpsServer(); FakeEmailHelper helper = new FakeEmailHelper("ok", cookie1, cookie2)) {
            long g = MockWpsServer.TEAM_GROUP;
            srv.setValidSidForTests("email-sid-1");
            Files.writeString(local.resolve("doc.txt"), "email-v1");
            Wps365Config cfg = emailConfig(srv, helper, sessionFile);
            Wps365Client first = new Wps365Client(cfg);
            SyncOptions opts = SyncOptions.builder().mode(SyncMode.UPLOAD_MIRROR)
                    .conflictPolicy(ConflictPolicy.PREFER_LOCAL).propagateDeletes(false).build();
            SyncReport r1 = new WpsFolderSync(first, g, 0, local).sync(opts);
            eq(1L, r1.uploaded(), "first sync auto-logged in via email helper and uploaded");
            eq(1, helper.count(), "one helper invocation for sync auto-login");
            eq("email-v1", text(srv.content(srv.fileId(g, 0, "doc.txt"))), "email-helper session upload content");
            check(Files.isRegularFile(sessionFile), "email-helper session persisted under stable key");

            // New client loads the saved email session: no helper invocation.
            Wps365Client second = new Wps365Client(cfg);
            eq(2, second.listSpaces().size(), "saved email session reused");
            eq(1, helper.count(), "session-file reuse avoids a new helper login");

            // Expire WPS cookie; email helper issues sid-2 on its second call; sync re-logs in and retries.
            srv.allowOnlySid("email-sid-2");
            srv.expireWpsSession();
            Files.writeString(local.resolve("doc.txt"), "email-v2");
            SyncReport r2 = new WpsFolderSync(second, g, 0, local).sync(opts);
            eq(1L, r2.uploaded(), "sync after expiry re-logged in and uploaded");
            eq(2, helper.count(), "exactly one automatic email re-login");
            check(second.cookieHeader().contains("wps_sid=email-sid-2"), "re-login replaced cookie with helper-issued session");
            eq("email-v2", text(srv.content(srv.fileId(g, 0, "doc.txt"))), "re-logged-in upload content");
        } finally {
            deleteTree(local);
            deleteTree(sessionDir);
        }
    }

    private static void emailHelperFailuresAndDiscovery() throws Exception {
        WpsEmailLoginOptions baseOptions = WpsEmailLoginOptions.builder()
                .helper(null).headless(true).timeout(Duration.ofSeconds(5)).build();
        // Non-zero helper exit: bounded diagnostics, no password/cookie in message, one call only.
        try (FakeEmailHelper helper = new FakeEmailHelper("fail")) {
            WpsEmailLoginClient client = new WpsEmailLoginClient(WpsEmailLoginOptions.builder()
                    .helper(helper.path()).timeout(Duration.ofSeconds(10)).build());
            try {
                client.login(FakeEmailHelper.EMAIL, FakeEmailHelper.PASSWORD);
                throw new AssertionError("failing helper should throw");
            } catch (WpsEmailLoginException e) {
                check(e.getMessage().contains("exit 3"), "non-zero exit reported: " + e.getMessage());
                check(e.getMessage().contains("Geetest rejected"), "stderr tail included: " + e.getMessage());
                check(!e.getMessage().contains(FakeEmailHelper.PASSWORD), "error does not leak password");
            }
            eq(1, helper.count(), "failing helper not retried in a loop");
            check(!Json.list(helper.lastCall(), "args").contains(FakeEmailHelper.PASSWORD), "password not in failing argv");
        }
        // result != ok, invalid JSON, missing cookie output.
        for (String mode : new String[]{"notok", "badjson", "nocookie"}) {
            try (FakeEmailHelper helper = new FakeEmailHelper(mode)) {
                WpsEmailLoginClient client = new WpsEmailLoginClient(WpsEmailLoginOptions.builder()
                        .helper(helper.path()).timeout(Duration.ofSeconds(10)).build());
                try {
                    client.login(FakeEmailHelper.EMAIL, FakeEmailHelper.PASSWORD);
                    throw new AssertionError(mode + " should fail");
                } catch (WpsEmailLoginException e) {
                    check(!e.getMessage().contains(FakeEmailHelper.PASSWORD), mode + " error does not leak password");
                    check(!e.getMessage().contains("wps_sid="), mode + " error does not leak cookie");
                }
                eq(1, helper.count(), mode + " invoked once");
            }
        }
        // Bounded timeout: helper hangs, Java kills it after the configured timeout.
        try (FakeEmailHelper helper = new FakeEmailHelper("timeout")) {
            WpsEmailLoginClient client = new WpsEmailLoginClient(WpsEmailLoginOptions.builder()
                    .helper(helper.path()).timeout(Duration.ofSeconds(5)).build());
            long start = System.nanoTime();
            try {
                client.login(FakeEmailHelper.EMAIL, FakeEmailHelper.PASSWORD);
                throw new AssertionError("hanging helper should time out");
            } catch (WpsEmailLoginException e) {
                long secs = Duration.ofNanos(System.nanoTime() - start).toSeconds();
                check(e.getMessage().contains("timed out after 5s"), "timeout message: " + e.getMessage());
                check(secs >= 4, "waited for timeout: " + secs + "s");
                check(secs <= 20, "timeout bounded: " + secs + "s");
                check(!e.getMessage().contains(FakeEmailHelper.PASSWORD), "timeout error does not leak password");
            }
        }
        // Directory helper path resolves to the entry file.
        try (FakeEmailHelper helper = new FakeEmailHelper("ok")) {
            Path resolved = WpsEmailLoginClient.resolveHelper(helper.path().getParent());
            eq(helper.path().toRealPath(), resolved, "directory helper resolves wps-email-login.mjs");
        }
        // Auto-discovery via cwd ancestors: <cwd>/tools/wps-email-login/wps-email-login.mjs
        Path fakeRoot = Files.createTempDirectory("wps365-helper-discovery-");
        try {
            Path tools = fakeRoot.resolve("tools").resolve("wps-email-login");
            Files.createDirectories(tools);
            Path fake = tools.resolve("wps-email-login.mjs");
            Files.writeString(fake, "// discovery sentinel");
            eq(fake.toAbsolutePath(), WpsEmailLoginClient.resolveHelper(null, fakeRoot),
                    "auto-discovery finds tools/wps-email-login under a cwd ancestor");
            Path defaultResolved = WpsEmailLoginClient.resolveHelper(null);
            check(Files.isRegularFile(defaultResolved), "default auto-discovery resolves the repository helper");
        } finally {
            deleteTree(fakeRoot);
        }
        // Missing explicit helper produces a clear error naming the source.
        try {
            Path missing = Files.createTempDirectory("wps365-missing-helper-").resolve("does-not-exist.mjs");
            WpsEmailLoginClient.resolveHelper(missing);
            throw new AssertionError("missing explicit helper should fail");
        } catch (WpsEmailLoginException e) {
            check(e.getMessage().contains("wps_email_helper"), "missing helper error names config key");
        }
        check(baseOptions.timeout().toSeconds() == 5, "email options builder");
    }
}
