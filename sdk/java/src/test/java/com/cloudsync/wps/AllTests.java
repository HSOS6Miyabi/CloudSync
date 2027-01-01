package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.auth.NwafuCredentials;
import com.cloudsync.wps.auth.NwafuImageCaptcha;
import com.cloudsync.wps.auth.NwafuLoginClient;
import com.cloudsync.wps.auth.NwafuLoginOptions;
import com.cloudsync.wps.auth.NwafuSliderCaptcha;
import com.cloudsync.wps.auth.WpsEmailCredentials;
import com.cloudsync.wps.auth.WpsEmailLoginClient;
import com.cloudsync.wps.auth.WpsEmailLoginOptions;
import com.cloudsync.wps.internal.CookieJar;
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
import java.nio.file.AtomicMoveNotSupportedException;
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
import java.nio.file.StandardCopyOption;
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
        test("checksums: BLAKE3 vectors and streaming local identity", () -> Blake3IdentityTest.run());
        test("checksums: SHA-1-only local path and multi-digest contract", () -> ChecksumsSha1PathTest.run());
        test("auth: islogin, spaces, cookie rotation and invalid-session errors", AllTests::authRefreshAndSpaces);
        test("auth: legacy sessionFile format/reuse/rotation (fake loopback)", AllTests::legacySessionFileReuseAndRotation);
        test("direct: paginated listing, metadata and exact child lookup", AllTests::listingMetadataAndPagination);
        test("direct: closed listing and commit response contracts (pure)", () -> WpsResponseContractsTest.main(new String[0]));
        test("direct: held source byte identity and replay refusal (local)", () -> HeldUploadSourceTest.main(new String[0]));
        test("direct: held storage endpoint and credential boundary (pure)", () -> HeldStoragePolicyTest.main(new String[0]));
        test("direct: held block sequence and byte integrity (local)", () -> HeldBlockSourceTest.main(new String[0]));
        test("direct: bounded control response (loopback)", () -> WpsControlResponseTest.main(new String[0]));
        test("direct: strict JSON lexical grammar and legacy compatibility (pure)", () -> JsonStrictGrammarContract.main(new String[0]));
        test("direct: strict recycle malformed JSON response and one-shot outcome (loopback)", () -> JsonStrictRecycleLoopbackTest.main(new String[0]));
        test("direct: interrupted download retry (loopback)", () -> WpsDownloadCancellationTest.main(new String[0]));
        test("direct: fresh URL retry and Content-Length framing integrity (loopback)", () -> WpsDownloadReliabilityTest.main(new String[0]));
        test("direct: recycle multi-page scan, target qualification and single-shot recover (loopback)", WpsDownloadReliabilityTest::testRecycleScanExpiryDuplicatesAndRecoverOnce);
        test("direct: history short-read shared retry budget and permanent 404 non-retry (loopback)", WpsDownloadReliabilityTest::testHistoryAndVerifiedDownloadShortReadSharedBudget);
        test("direct: current target metadata and atomic download publication (local)", () -> WpsMetadataAtomicTest.main(new String[0]));
        test("direct: mkdir, rename, move, copy, delete", AllTests::directMutations);
        test("direct: raw PUT, multipart update, rapid hit and native block upload", AllTests::uploadModesAndRapidBlock);
        test("direct: commit failure after side effect and interruption (loopback)", () -> WpsCommitNoReplayTest.main(new String[0]));
        test("direct: rapid lookup contract and no blind upload fallback (loopback)", () -> WpsStrictRapidUploadTest.main(new String[0]));
        test("direct: history list, verified download and recover", AllTests::historyFlow);
        test("direct: stale version protection", AllTests::versionConflictProtection);
        test("nio: fixed group create/write/read/move/copy/delete/append/attrs", AllTests::nioFixedGroup);
        test("nio: lexical prefix/suffix roots", () -> com.cloudsync.wps.nio.WpsNioPathPrefixTest.main(new String[0]));
        test("nio: sparse truncate/seek and overflow safety (mock)", () -> WpsNioSparseChannelTest.main(new String[0]));
        test("nio: legacy delete-on-close exact opened object (loopback)", () -> WpsNioDeleteOnCloseTest.main(new String[0]));
        test("nio: root spaces, wps365 URI, authority form and ServiceLoader installation", AllTests::nioRootSpacesAndServiceLoader);
        test("nio: fixed sub-folder root", AllTests::nioFixedSubfolderRoot);
        test("nio: read-only create and truncate options", AllTests::nioReadOnlyOptions);
        test("nio: reject atomic moves before requests", AllTests::nioAtomicMove);
        test("sync: download mirror, idempotence and extraneous deletion", AllTests::syncDownloadMirror);
        test("sync: upload mirror, idempotence and extraneous deletion", AllTests::syncUploadMirror);
        test("sync: two-way changes, deletions, KEEP_BOTH, ERROR and PREFER_REMOTE", AllTests::syncTwoWay);
        test("sync: NEWER_WINS conflict policy", AllTests::syncNewerWins);
        test("sync: reject foreign or unsupported baselines", AllTests::syncStateIdentity);
        test("sync: migrate local baseline identity from SHA-1 to BLAKE3", AllTests::syncBlake3State);
        test("sync: retire only observed double deletions", AllTests::syncDoubleDeletion);
        test("sync: missing and linked local roots", AllTests::syncLocalRoot);
        test("sync: symmetric subtree exclusions", AllTests::syncExcludedTrees);
        test("sync: invalid listing names abort before mutations", AllTests::syncInvalidNames);
        test("sync: stale local downloads and deletes conflict", AllTests::syncStaleLocal);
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
        test("nwafu: image captcha helper contract, switch parsing and config/env switches", AllTests::nwafuImageCaptchaContractAndConfig);
        test("nwafu: image captcha auto-login, fresh-image retry, bounded attempts and wrong-password safety", AllTests::nwafuImageCaptchaLoginRetryFallback);
        test("nwafu: image captcha disabled/missing/failing helper and switch2 regression", AllTests::nwafuImageCaptchaDisabledFailuresSwitch2);
        test("email: config keys, env references, helper options and stable session key", AllTests::emailConfigAndSessionKey);
        test("email: helper auto-login, env-only credentials and cookie > email > NWAFU precedence", AllTests::emailAutoLoginAndPrecedence);
        test("email: session-file reuse and automatic re-login through WpsFolderSync", AllTests::emailSessionReuseAndSyncRelogin);
        test("email: helper failure/timeout diagnostics, auth-safe args and helper discovery", AllTests::emailHelperFailuresAndDiscovery);
        test("audit: CookieJar Max-Age=0 deletion, Json max-depth guard, concurrent refresh dedup & bounded download", AllTests::auditSecurityAndConcurrencyFixes);
        System.out.println();
        System.out.println("Tests run: " + (passed + failed) + ", passed: " + passed + ", failed: " + failed);
        if (failed > 0) System.exit(1);
    }

    // ------------------------------------------------------------- direct API

    private static void legacySessionFileReuseAndRotation() throws Exception {
        Path own = Files.createTempDirectory("wps-sdk-fake-legacy-compat-");
        try (MockWpsServer srv = new MockWpsServer()) {
            Path path = own.resolve("session.json");
            Wps365Config config = srv.config().toBuilder().sessionFile(path).build();
            String hash = Checksums.hex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(config.cookie().getBytes(StandardCharsets.UTF_8)));
            String otherSeed = "wps_sid=synthetic-different-source; exp=3600";
            Files.writeString(path, Json.stringify(Json.obj("sourceCookieHash", hash,
                    "cookie", config.cookie(), "updatedAt", "synthetic-old-format")),
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            Wps365Client first = new Wps365Client(config);
            check(first.cookieHeader().contains("wps_sid=seed-sid"), "matching legacy source reused");
            first.refreshSession();
            eq(1, srv.rotations(), "one fake grant rotation");
            Map<String,Object> saved = Json.parseObject(Files.readString(path));
            eq(hash, Json.string(saved, "sourceCookieHash"), "legacy key unchanged");
            eq(first.cookieHeader(), Json.string(saved, "cookie"), "legacy JSON cookie format retained");
            check(!Json.string(saved, "updatedAt").isEmpty(), "legacy updatedAt retained");
            Wps365Client next = new Wps365Client(config);
            eq(first.cookieHeader(), next.cookieHeader(), "fresh old caller reuses matching legacy session");
            eq(2, next.listSpaces().size(), "fake rotated session usable");
            Wps365Client unrelated = new Wps365Client(config.toBuilder().cookie(otherSeed).build());
            check(unrelated.cookieHeader().contains("synthetic-different-source"), "wrong source not adopted");
        } finally { deleteTree(own); }
    }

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

    private static void nioReadOnlyOptions() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            long id = srv.seedFile(g, 0, "doc", utf8("original"));
            try (var fs = Wps365FileSystems.installDefault(srv.config().toBuilder().groupId(g).build())) {
                for (var option : List.of(StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.CREATE)) {
                    try (var channel = Files.newByteChannel(fs.getPath("/doc"), StandardOpenOption.READ, option)) {
                        eq(8L, channel.size(), "read must ignore " + option);
                    }
                    eq("original", text(srv.content(id)), "close retains original");
                    try (var channel = Files.newByteChannel(fs.getPath("/missing"), option)) {
                        throw new AssertionError(option + " granted write access");
                    } catch (NoSuchFileException expected) {
                        // No WRITE or APPEND: default is READ.
                    }
                }
                try (var channel = Files.newByteChannel(fs.getPath("/doc"), StandardOpenOption.APPEND,
                        StandardOpenOption.TRUNCATE_EXISTING)) {
                    throw new AssertionError("append must not truncate");
                } catch (IllegalArgumentException expected) {
                    // Mutually exclusive options.
                }
                eq(1L, Files.readAttributes(fs.getPath("/doc"), Wps365FileAttributes.class).fver(),
                        "read-only close did not upload a revision");
            }
        }
    }

    private static void nioAtomicMove() throws Exception {
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            long dir = srv.seedFolder(g, 0, "dir");
            long src = srv.seedFile(g, 0, "source", utf8("original"));
            long dst = srv.seedFile(g, dir, "target", utf8("keep"));
            try (var fs = Wps365FileSystems.installDefault(srv.config().toBuilder().groupId(g).build())) {
                int requests = srv.requestLog().size();
                Path source = fs.getPath("/source");
                try {
                    Files.move(source, fs.getPath("/dir/target"), StandardCopyOption.ATOMIC_MOVE,
                            StandardCopyOption.REPLACE_EXISTING);
                    throw new AssertionError("atomic replacement accepted");
                } catch (AtomicMoveNotSupportedException expected) {
                    eq(src, srv.fileId(g, 0, "source"), "source not moved");
                    eq(dst, srv.fileId(g, dir, "target"), "destination not deleted");
                }
                for (String path : List.of("/renamed", "/dir/source", "/dir/renamed")) {
                    try {
                        Files.move(source, fs.getPath(path), StandardCopyOption.ATOMIC_MOVE);
                        throw new AssertionError("atomic path move accepted: " + path);
                    } catch (AtomicMoveNotSupportedException expected) {
                        eq(requests, srv.requestLog().size(), "atomic move rejected before lookup");
                    }
                }
            }
        }
    }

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

    private static Wps365Exception expectSyncFailure(WpsFolderSync sync, SyncOptions options, String why) {
        try {
            sync.sync(options);
            throw new AssertionError(why);
        } catch (Wps365Exception e) {
            return e;
        }
    }

    private static void syncStateIdentity() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-state-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            srv.seedFile(g, 0, "doc", utf8("original"));
            Wps365Client client = new Wps365Client(srv.config());
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            sync.sync(null);
            Path state = local.resolve(".wps365-sync-state.json");
            String original = Files.readString(state);
            int requests = srv.requestLog().size();
            long other = srv.seedFolder(g, 0, "empty");
            Wps365Exception error = expectSyncFailure(new WpsFolderSync(client, g, other, local), null,
                    "retargeted sync accepted the old state");
            check(error.getMessage().contains(state.toString()) && error.getMessage().contains("remove"),
                    "actionable state error: " + error);
            eq("original", Files.readString(local.resolve("doc")), "local copy retained");
            eq(original, Files.readString(state), "foreign state not rewritten");
            for (String field : List.of("version", "group_id", "remote_root_folder_id")) {
                Map<String, Object> header = Json.parseObject(original);
                for (boolean missing : List.of(false, true)) {
                    if (missing) header.remove(field);
                    else header.put(field, Json.longValue(header, field) + 1);
                    String invalid = Json.stringify(header);
                    Files.writeString(state, invalid);
                    expectSyncFailure(sync, null, "accepted invalid " + field);
                    eq(invalid, Files.readString(state), "invalid state left intact");
                }
            }
            eq(requests, srv.requestLog().size(), "state checked before remote requests");
        } finally {
            deleteTree(local);
        }
    }

    private static void syncBlake3State() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-blake3-state-");
        byte[] original = utf8("baseline!");
        byte[] changed = utf8("modified!");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            srv.seedFile(g, 0, "doc", original);
            Wps365Client client = new Wps365Client(srv.config());
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            sync.sync(null);
            Path state = local.resolve(".wps365-sync-state.json");
            Map<String, Object> root = Json.parseObject(Files.readString(state));
            eq(2L, Json.longValue(root, "version"), "new baseline version");
            Map<String, Object> entry = Json.map(Json.map(root.get("entries")).get("doc"));
            eq(Checksums.sha1Hex(original), Json.string(entry, "remoteSha1"), "remote protocol SHA-1 retained");
            eq(Checksums.blake3Hex(original), Json.string(entry, "localBlake3"), "local baseline uses BLAKE3");
            check(!entry.containsKey("localSha1"), "new state does not persist local SHA-1 identity");

            // Emulate a previous SDK's v1 state. It must read the old strong
            // local SHA-1 once, then rewrite the state with a BLAKE3 identity.
            root.put("version", 1L);
            entry.remove("localBlake3");
            entry.remove("legacyLocalSha1");
            entry.put("localSha1", Checksums.sha1Hex(original));
            Files.writeString(state, Json.stringify(root));
            sync.sync(null);
            root = Json.parseObject(Files.readString(state));
            eq(2L, Json.longValue(root, "version"), "legacy state migrated to v2");
            entry = Json.map(Json.map(root.get("entries")).get("doc"));
            eq(Checksums.blake3Hex(original), Json.string(entry, "localBlake3"), "migrated local identity is BLAKE3");
            check(!entry.containsKey("localSha1"), "migrated state no longer stores the old local SHA-1 field");

            long oldMtime = Json.longValue(entry, "localMtime");
            Files.write(local.resolve("doc"), changed);
            Files.setLastModifiedTime(local.resolve("doc"), java.nio.file.attribute.FileTime.fromMillis(oldMtime));
            sync.sync(null);
            eq("modified!", text(srv.content(srv.fileId(g, 0, "doc"))),
                    "same-size/same-mtime local change propagates using BLAKE3 state");
            entry = Json.map(Json.map(Json.parseObject(Files.readString(state)).get("entries")).get("doc"));
            eq(Checksums.blake3Hex(changed), Json.string(entry, "localBlake3"), "updated BLAKE3 baseline");
        } finally {
            deleteTree(local);
        }
    }

    private static Map<String, Object> syncEntries(Path local) throws IOException {
        return Json.map(Json.parseObject(Files.readString(local.resolve(".wps365-sync-state.json"))).get("entries"));
    }

    private static void syncDoubleDeletion() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-retire-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            Wps365Client client = new Wps365Client(srv.config());
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            long doc = srv.seedFile(g, 0, "doc", utf8("restore"));
            long hidden = srv.seedFolder(g, 0, "hidden");
            srv.seedFile(g, hidden, "a", utf8("excluded"));
            long clash = srv.seedFolder(g, 0, "clash");
            long child = srv.seedFile(g, clash, "b", utf8("blocked"));
            sync.sync(null);
            Map<String, Object> before = syncEntries(local);
            Files.delete(local.resolve("doc"));
            client.delete(g, doc);
            deleteTree(local.resolve("hidden"));
            client.delete(g, hidden);
            deleteTree(local.resolve("clash"));
            Files.writeString(local.resolve("clash"), "file vs directory");
            client.delete(g, child);
            SyncOptions opts = SyncOptions.builder().exclude("hidden"::equals).build();
            eq(1L, sync.sync(opts).unresolvedConflicts(), "type conflict reported");
            Files.writeString(local.resolve("doc"), "restore");
            SyncReport restored = sync.sync(opts);
            eq(0L, restored.deletedLocal(), "restored content must not be deleted");
            eq(1L, restored.uploaded(), "restore is new content");
            eq("restore", text(srv.content(srv.fileId(g, 0, "doc"))), "restored bytes uploaded");
            before.remove("doc");
            Map<String, Object> after = syncEntries(local);
            after.remove("doc");
            eq(before, after, "unobserved entries preserved");
        } finally {
            deleteTree(local);
        }
    }

    private static void syncLocalRoot() throws Exception {
        Path dir = Files.createTempDirectory("wps365-sdk-root-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            long doc = srv.seedFile(g, 0, "doc", utf8("original"));
            Path local = dir.resolve("source");
            WpsFolderSync sync = new WpsFolderSync(new Wps365Client(srv.config()), g, 0, local);
            SyncOptions upload = SyncOptions.builder().mode(SyncMode.UPLOAD_MIRROR).build();
            expectSyncFailure(sync, upload, "missing upload source accepted");
            check(Files.notExists(local) && srv.hasNode(doc), "no root creation or remote deletion");

            Path state = dir.resolve("state.json");
            SyncOptions twoWay = SyncOptions.builder().stateFile(state).build();
            eq(1L, sync.sync(twoWay).downloaded(), "first two-way creates local root");
            String before = Files.readString(state);
            Path moved = Files.move(local, dir.resolve("moved"));
            expectSyncFailure(sync, twoWay, "missing source accepted with external baseline");
            check(Files.notExists(local) && srv.hasNode(doc), "external baseline did not propagate deletions");
            eq(before, Files.readString(state), "external baseline retained");
            eq(1L, sync.sync(SyncOptions.builder().mode(SyncMode.DOWNLOAD_MIRROR).build()).downloaded(),
                    "download mirror creates local root");
            deleteTree(local);
            Files.createSymbolicLink(local, moved);
            expectSyncFailure(sync, upload, "symbolic link source accepted as empty");
            check(srv.hasNode(doc), "linked root did not cause remote deletion");
        } finally {
            deleteTree(dir);
        }
    }

    private static void syncExcludedTrees() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-exclude-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            long archive = srv.seedFolder(g, 0, "archive");
            srv.seedFile(g, archive, "notes.txt", utf8("notes"));
            WpsFolderSync sync = new WpsFolderSync(new Wps365Client(srv.config()), g, 0, local);
            sync.sync(null);
            Map<String, Object> before = syncEntries(local);
            Files.createDirectory(local.resolve(".private"));
            Files.writeString(local.resolve(".private/doc"), "mine");
            long dot = srv.seedFolder(g, 0, ".private");
            srv.seedFile(g, dot, "doc", utf8("theirs"));
            SyncReport report = sync.sync(SyncOptions.builder().exclude("archive"::equals).build());
            eq(0L, report.deletedLocal(), "excluded descendants are not remote deletions");
            eq("notes", Files.readString(local.resolve("archive/notes.txt")), "excluded bytes retained");
            eq("mine", Files.readString(local.resolve(".private/doc")), "dot subtree retained");
            eq(before, syncEntries(local), "excluded baseline unchanged");
            check(!report.hasChanges() && report.skipped() > 0, "dot directory reported and skipped");

            long extra = srv.seedFolder(g, 0, "extra");
            long keep = srv.seedFolder(g, extra, "keep");
            sync.sync(SyncOptions.builder().mode(SyncMode.UPLOAD_MIRROR).exclude("extra/keep"::equals).build());
            check(srv.hasNode(keep), "deleting an ancestor must not delete an excluded subtree");
        } finally {
            deleteTree(local);
        }
    }

    private static void syncInvalidNames() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-name-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            Wps365Client client = new Wps365Client(srv.config());
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            long original = srv.seedFile(g, 0, "doc", utf8("original"));
            sync.sync(null);
            Path state = local.resolve(".wps365-sync-state.json");
            String before = Files.readString(state);
            client.delete(g, original);
            Files.createDirectory(local.resolve("pending"));
            for (String name : List.of("", ".", "..", "a/b", "a\\b", "a\0b")) {
                long invalid = srv.seedFolder(g, 0, name);
                eq(name, client.listFiles(g, 0).get(0).name(), "plain listing remains permissive");
                expectSyncFailure(sync, null, "sync skipped invalid folder '" + name + "'");
                eq("original", Files.readString(local.resolve("doc")), "local file retained");
                eq(before, Files.readString(state), "failed scan left baseline intact");
                eq(0L, srv.fileId(g, 0, "pending"), "no mkdir before scan validation");
                client.delete(g, invalid);
            }
            srv.seedFile(g, 0, "", utf8("nameless"));
            Path fresh = local.resolve("fresh");
            expectSyncFailure(new WpsFolderSync(client, g, 0, fresh), null, "nameless file accepted");
            check(Files.notExists(fresh), "invalid listing did not create local root");
        } finally {
            deleteTree(local);
        }
    }

    private static void syncStaleLocal() throws Exception {
        Path local = Files.createTempDirectory("wps365-sdk-stale-");
        try (MockWpsServer srv = new MockWpsServer()) {
            long g = MockWpsServer.TEAM_GROUP;
            Wps365Client client = new Wps365Client(srv.config());
            WpsFolderSync sync = new WpsFolderSync(client, g, 0, local);
            long update = srv.seedFile(g, 0, "update", utf8("base"));
            long remove = srv.seedFile(g, 0, "remove", utf8("base"));
            long touched = srv.seedFile(g, 0, "touched", utf8("base"));
            sync.sync(null);
            Map<String, Object> before = syncEntries(local);
            srv.mutateFile(update, utf8("remote"));
            client.delete(g, remove);
            client.delete(g, touched);
            srv.seedFile(g, 0, "appeared", utf8("new remote"));

            // This remote-only row is visited after the local scan, before reconciliation.
            SyncReport report = sync.sync(SyncOptions.builder().exclude(rel -> {
                if (rel.equals("appeared")) {
                    try {
                        Files.writeString(local.resolve(rel), "mine", StandardOpenOption.CREATE_NEW);
                        for (String name : List.of("update", "remove")) {
                            Path file = local.resolve(name);
                            var mtime = Files.getLastModifiedTime(file);
                            Files.writeString(file, "edit"); // same size and mtime; only the hash differs
                            Files.setLastModifiedTime(file, mtime);
                        }
                        Files.setLastModifiedTime(local.resolve("touched"), java.nio.file.attribute.FileTime.fromMillis(1000));
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }
                return false;
            }).build());
            eq(4L, report.unresolvedConflicts(), "local changes must conflict");
            eq(0L, report.downloaded() + report.deletedLocal(), "no stale actions reported");
            eq("mine", Files.readString(local.resolve("appeared")), "new local file retained");
            eq("edit", Files.readString(local.resolve("update")), "edit not overwritten");
            eq("edit", Files.readString(local.resolve("remove")), "edit not deleted");
            eq("base", Files.readString(local.resolve("touched")), "mtime change not ignored");
            eq(before, syncEntries(local), "conflicted baselines unchanged");
            check(names(local).stream().noneMatch(n -> n.startsWith(".wps-sync-tmp-")), "no temp files left");
            sync.sync(SyncOptions.builder().conflictPolicy(ConflictPolicy.PREFER_LOCAL).build());
            eq("edit", text(srv.content(srv.fileId(g, 0, "remove"))), "fresh pass uploads surviving edit");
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
                // NWAFU_CAPTCHA_* from a live-check shell.
                .solveSliderCaptcha(true).forceCaptcha(false).captchaTrace(false)
                .solveImageCaptcha(true).nwafuCaptchaYoloProvider("auto").nwafuCaptchaYoloCmd(null);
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

    private static NwafuLoginOptions imageOptions(MockWpsServer srv, AtomicLong clock, FakeYoloHelper helper,
                                                  String provider) {
        return nwafuBaseOptions(srv, clock)
                .solveImageCaptcha(true)
                .nwafuCaptchaYoloCmd(helper.path().toString())
                .nwafuCaptchaYoloProvider(provider)
                .build();
    }

    private static void nwafuImageCaptchaContractAndConfig() throws Exception {
        eq(2, NwafuImageCaptcha.parseSwitch("var captchaSwitch = \"2\";"), "captchaSwitch quoted 2");
        eq(1, NwafuImageCaptcha.parseSwitch("var captchaSwitch = '1';"), "captchaSwitch single-quoted 1");
        eq(1, NwafuImageCaptcha.parseSwitch("captchaSwitch=1"), "captchaSwitch unquoted 1");
        eq(2, NwafuImageCaptcha.parseSwitch("captchaSwitch = 2"), "captchaSwitch plain 2");
        eq(2, NwafuImageCaptcha.parseSwitch("captchaSwitch = \"abc\""), "malformed switch defaults to slider");
        eq(2, NwafuImageCaptcha.parseSwitch(null), "missing switch defaults to slider");
        eq(1, NwafuImageCaptcha.parseSwitch("<script>var captchaSwitch = \"1\";</script><form id=\"pwdFromId\"></form>"),
                "switch parsed from a refreshed form page");

        eq("Ab3d", NwafuImageCaptcha.normalizeAnswer(" Ab3d "), "valid 4-char answer keeps case and trims");
        for (String bad : new String[]{"abc", "abcde", "ab-1", "a b c", "", null}) {
            eq(null, NwafuImageCaptcha.normalizeAnswer(bad), "invalid answer rejected: " + bad);
        }
        eq("auto", NwafuImageCaptcha.normalizeProvider(null), "null provider defaults to auto");
        eq("auto", NwafuImageCaptcha.normalizeProvider("  "), "blank provider defaults to auto");
        eq("cpu", NwafuImageCaptcha.normalizeProvider(" CPU "), "provider trimmed/lowercased");
        for (String p : new String[]{"auto", "cpu", "dml", "cuda", "winml"}) {
            eq(p, NwafuImageCaptcha.normalizeProvider(p), "provider accepted: " + p);
        }
        try {
            NwafuImageCaptcha.normalizeProvider("rocm");
            throw new AssertionError("invalid provider should fail");
        } catch (NwafuLoginException e) {
            check(e.getMessage().contains("invalid NWAFU_CAPTCHA_YOLO_PROVIDER"),
                    "invalid provider names the env variable: " + e.getMessage());
        }

        NwafuLoginOptions.CaptchaEnvironment imageOff =
                NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_IMAGE", "off"));
        check(!imageOff.solveImageCaptcha() && imageOff.solveSliderCaptcha(),
                "NWAFU_CAPTCHA_IMAGE=off disables image captcha only");
        for (String value : new String[]{"0", "false", "no", "disabled", "OFF"}) {
            check(!NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_IMAGE", value)).solveImageCaptcha(),
                    "NWAFU_CAPTCHA_IMAGE=" + value + " disables image solving");
        }
        check(NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_IMAGE", "on")).solveImageCaptcha(),
                "NWAFU_CAPTCHA_IMAGE=on keeps image solving enabled");
        NwafuLoginOptions.CaptchaEnvironment imageEnv = NwafuLoginOptions.captchaFromEnv(Map.of(
                "NWAFU_CAPTCHA_YOLO_CMD", " C:/helper/nwafu-captcha-yolo.exe ",
                "NWAFU_CAPTCHA_YOLO_PROVIDER", " CPU "));
        eq("C:/helper/nwafu-captcha-yolo.exe", imageEnv.imageCaptchaYoloCmd(), "helper env trimmed");
        eq("cpu", imageEnv.imageCaptchaYoloProvider(), "provider env normalized");
        check(imageEnv.solveImageCaptcha() && imageEnv.solveSliderCaptcha(), "image and slider default on");
        NwafuLoginOptions.CaptchaEnvironment sliderOffOnly =
                NwafuLoginOptions.captchaFromEnv(Map.of("NWAFU_CAPTCHA_SLIDER", "off"));
        check(!sliderOffOnly.solveSliderCaptcha() && sliderOffOnly.solveImageCaptcha(),
                "NWAFU_CAPTCHA_SLIDER=off leaves image solving enabled");

        NwafuLoginOptions imageTuned = NwafuLoginOptions.builder()
                .solveImageCaptcha(false).nwafuCaptchaYoloCmd("C:/helper/nwafu-captcha-yolo.cmd")
                .nwafuCaptchaYoloProvider("cuda").build();
        check(!imageTuned.solveImageCaptcha() && "cuda".equals(imageTuned.nwafuCaptchaYoloProvider())
                        && "C:/helper/nwafu-captcha-yolo.cmd".equals(imageTuned.nwafuCaptchaYoloCmd()),
                "programmatic image-captcha settings win");
        check("cuda".equals(imageTuned.toBuilder().build().nwafuCaptchaYoloProvider()),
                "NwafuLoginOptions.toBuilder preserves image settings");

        Map<String, Object> env = new java.util.LinkedHashMap<>();
        env.put("nwafuUsername", "20260001");
        env.put("nwafuPassword", "mock-campus-password");
        env.put("nwafuTotpSecret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        env.put("NWAFU_CAPTCHA_IMAGE", "off");
        env.put("NWAFU_CAPTCHA_YOLO_CMD", "C:/helper/nwafu-captcha-yolo.exe");
        env.put("NWAFU_CAPTCHA_YOLO_PROVIDER", "cpu");
        Wps365Config envCfg = Wps365Config.fromEnvironment(env);
        NwafuLoginOptions envOpts = envCfg.effectiveNwafuLoginOptions();
        check(!envOpts.solveImageCaptcha(), "fromEnvironment(Map) NWAFU_CAPTCHA_IMAGE=off reaches login options");
        eq("C:/helper/nwafu-captcha-yolo.exe", envOpts.nwafuCaptchaYoloCmd(), "fromEnvironment(Map) helper path");
        eq("cpu", envOpts.nwafuCaptchaYoloProvider(), "fromEnvironment(Map) provider");

        Wps365Config config = Wps365Config.builder()
                .nwafuCredentials("20260001", "mock-campus-password", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                .solveImageCaptcha(false).nwafuCaptchaYoloCmd("C:/helper/nwafu-captcha-yolo.exe")
                .nwafuCaptchaYoloProvider("dml").build();
        eq("C:/helper/nwafu-captcha-yolo.exe", config.nwafuCaptchaYoloCmd(), "config exposes helper path");
        NwafuLoginOptions configOpts = config.effectiveNwafuLoginOptions();
        check(!configOpts.solveImageCaptcha() && "dml".equals(configOpts.nwafuCaptchaYoloProvider())
                        && "C:/helper/nwafu-captcha-yolo.exe".equals(configOpts.nwafuCaptchaYoloCmd()),
                "Wps365Config builder image-captcha switches reach effective login options");
        NwafuLoginOptions roundOpts = Wps365Config.fromEnvironment(config.toEnvironment()).effectiveNwafuLoginOptions();
        check(!roundOpts.solveImageCaptcha() && "dml".equals(roundOpts.nwafuCaptchaYoloProvider())
                        && "C:/helper/nwafu-captcha-yolo.exe".equals(roundOpts.nwafuCaptchaYoloCmd()),
                "Wps365Config.toEnvironment/fromEnvironment round-trips image-captcha settings");

        String discovered = NwafuImageCaptcha.resolveHelper(null);
        check(Files.isRegularFile(Path.of(discovered)), "bundled native helper auto-discovered: " + discovered);
        check(discovered.endsWith("nwafu-captcha-yolo.exe") || discovered.endsWith("nwafu-captcha-yolo.cmd"),
                "auto-discovery prefers the bundled exe/cmd: " + discovered);
    }

    private static void nwafuImageCaptchaLoginRetryFallback() throws Exception {
        // captchaSwitch=1 + checkNeedCaptcha=true: fetch the image, invoke the
        // one-shot helper once with the documented argv, submit the recognized
        // answer in the password form's captcha field, and re-solve on re-login.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD,
                    imageOptions(srv, clock, helper, "cpu")));
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "image-captcha login identity");
            eq(1, srv.nwafuLogins(), "one WPS login after image captcha");
            eq(1, srv.nwafuPasswordPosts(), "one password POST carrying the image answer");
            eq(List.of(MockWpsServer.NWAFU_IMAGE_ANSWER), srv.nwafuCaptchaFields(),
                    "captcha form field contains the helper's 4-character answer");
            eq(1, srv.nwafuImageFetches(), "one getCaptcha request");
            eq(1, helper.count(), "one one-shot native helper invocation");
            eq(0, srv.nwafuSliderOpens(), "switch=1 did not touch the slider challenge");
            eq(0, srv.nwafuToSliderCalls(), "switch=1 did not open toSliderCaptcha");
            check(srv.nwafuImageAuthCookieSeen(), "getCaptcha shared the CAS JSESSIONID session");
            Map<String, Object> call = helper.lastCall();
            List<Object> args = Json.list(call, "args");
            eq(4, args.size(), "helper argv is image --json --provider <provider>");
            String imageArg = String.valueOf(args.get(0));
            check(imageArg.endsWith(".jpg") && imageArg.contains("nwafu-captcha-image-"),
                    "helper image argument was the private temp JPEG: " + imageArg);
            check(String.valueOf(call.get("imageSha256")).length() == 64,
                    "helper read the temp JPEG while it existed (sha256 recorded)");
            eq("--json", args.get(1), "helper --json flag");
            eq("--provider", args.get(2), "helper --provider flag");
            eq("cpu", args.get(3), "configured provider passed to helper");
            eq("cpu", call.get("provider"), "fake helper saw --provider cpu");
            eq("cpu", call.get("envProvider"), "helper env NWAFU_CAPTCHA_YOLO_PROVIDER matches provider");
            long imageSize = Json.longValue(call, "imageSize");
            check(imageSize > 100, "helper received a non-trivial JPEG (" + imageSize + " bytes)");
            check(!Files.exists(Path.of(imageArg)), "captcha temp image was removed after the one-shot helper exited");
            check(!args.toString().contains(MockWpsServer.NWAFU_PASSWORD), "password not in helper argv");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once after image captcha");
            check(client.cookieHeader().contains("wps_sid=nwafu-sid-1"), "issued WPS session installed");

            srv.expireWpsSession();
            eq(2, client.listSpaces().size(), "listing works after automatic image-captcha re-login");
            eq(2, srv.nwafuLogins(), "exactly one automatic re-login");
            eq(2, srv.nwafuPasswordPosts(), "re-login posted the password once");
            eq(2, srv.nwafuImageFetches(), "re-login fetched a fresh image captcha");
            eq(2, helper.count(), "re-login invoked the helper once more");
            eq(List.of(MockWpsServer.NWAFU_IMAGE_ANSWER, MockWpsServer.NWAFU_IMAGE_ANSWER), srv.nwafuCaptchaFields(),
                    "both password POSTs carried the recognized answer");
            eq(0, srv.nwafuSliderOpens(), "re-login did not touch the slider");
            eq(2, srv.nwafuOtpSubmits(), "fresh TOTP for re-login");
            check(client.cookieHeader().contains("wps_sid=nwafu-sid-2"), "re-login replaced the WPS cookie");
        }

        // A captcha-worded 401 with a refreshed pwdFromId re-parses the rotated
        // switch/execution/salt, downloads a new image (distinct bytes), and
        // succeeds on the second answer within the sliderMaxAttempts budget.
        try (MockWpsServer srv = new MockWpsServer();
             FakeYoloHelper helper = new FakeYoloHelper("success", "wR0n", MockWpsServer.NWAFU_IMAGE_ANSWER)) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD,
                    imageOptions(srv, clock, helper, "auto")));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "login succeeds after a wrong image answer is retried");
            eq(2, srv.nwafuPasswordPosts(), "wrong-answer POST rejected, second POST accepted");
            eq(2, srv.nwafuImageFetches(), "a fresh image captcha was fetched for the retry");
            eq(2, helper.count(), "helper invoked once per fresh image");
            eq(List.of("wR0n", MockWpsServer.NWAFU_IMAGE_ANSWER), srv.nwafuCaptchaFields(),
                    "retry submitted the newly recognized answer");
            List<Map<String, Object>> calls = helper.calls();
            String firstHash = String.valueOf(calls.get(0).get("imageSha256"));
            String secondHash = String.valueOf(calls.get(1).get("imageSha256"));
            check(!firstHash.equals(secondHash), "retry helper received different image bytes");
            eq("auto", calls.get(1).get("provider"), "auto provider passed through");
            eq("e1s2", srv.nwafuLastAcceptedExecution(), "retry used the refreshed execution token");
            eq("fedcba0987654321", srv.nwafuCurrentSalt(), "retry encrypted with the refreshed salt");
            eq(0, srv.nwafuSliderOpens(), "image retry never touched the slider");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once after image retry");
        }

        // The image-captcha retry budget is the existing sliderMaxAttempts:
        // sliderMaxAttempts(2) allows two image/password attempts, then stops.
        try (MockWpsServer srv = new MockWpsServer();
             FakeYoloHelper helper = new FakeYoloHelper("success", "wR0n")) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            NwafuLoginOptions opts = nwafuBaseOptions(srv, clock).sliderMaxAttempts(2)
                    .nwafuCaptchaYoloCmd(helper.path().toString()).nwafuCaptchaYoloProvider("cpu").build();
            try {
                new NwafuLoginClient(opts).login(MockWpsServer.NWAFU_USERNAME,
                        MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("image captcha budget exhaustion should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("attempt 2/2"), "bounded error names image attempts: " + e.getMessage());
                check(e.getMessage().contains("验证码错误"), "bounded error preserves server captcha message: " + e.getMessage());
                check(!e.getMessage().contains(MockWpsServer.NWAFU_PASSWORD), "image error does not leak password");
            }
            eq(0, srv.nwafuLogins(), "no WPS login when image attempts are exhausted");
            eq(2, srv.nwafuPasswordPosts(), "one password POST per image attempt");
            eq(2, srv.nwafuImageFetches(), "one fresh image per attempt");
            eq(2, helper.count(), "one helper invocation per attempt");
            eq(0, srv.nwafuSliderOpens(), "slider unused");
            eq(0, srv.nwafuOtpSubmits(), "no TOTP submitted when image attempts exhausted");
        }

        // checkNeedCaptcha=false but the first password POST rejects with a
        // captcha-worded 401 whose refreshed form declares captchaSwitch=1:
        // the retry reparses switch/execution/salt from the 401, then fetches
        // and solves the image on the new form.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.challengeNwafuImageCaptchaOnPasswordPost();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD,
                    imageOptions(srv, clock, helper, "cpu")));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "login succeeds after refreshed switch=1 captcha retry");
            eq(2, srv.nwafuPasswordPosts(), "first captcha-less POST rejected, second accepted");
            eq(1, srv.nwafuImageFetches(), "image fetched only after the 401 exposed switch=1");
            eq(1, helper.count(), "helper invoked once on the refreshed switch=1 form");
            eq(List.of("", MockWpsServer.NWAFU_IMAGE_ANSWER), srv.nwafuCaptchaFields(),
                    "first POST had an empty captcha field; retry submitted the recognized answer");
            eq("e1s2", srv.nwafuLastAcceptedExecution(), "retry used the rotated execution from the 401 HTML");
            eq("fedcba0987654321", srv.nwafuCurrentSalt(), "retry used the rotated salt from the 401 HTML");
            eq(0, srv.nwafuSliderOpens(), "refreshed switch=1 chose image, not slider");
            eq(1, srv.nwafuOtpSubmits(), "TOTP submitted once");
            eq(2, client.listSpaces().size(), "issued session works");
        }

        // checkNeedCaptcha transient failure (HTTP 503) with switch=1: the
        // password POST's captcha 401 must still drive a fresh image retry.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.failNwafuImageCaptchaPrecheck();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD,
                    imageOptions(srv, clock, helper, "cpu")));
            WpsLoginInfo info = client.authenticate();
            eq(MockWpsServer.USER_ID, info.userId(), "login survives failed precheck with switch=1");
            eq(2, srv.nwafuPasswordPosts(), "captcha-worded 401 after failed precheck retried once");
            eq(1, srv.nwafuImageFetches(), "one image fetched after failed precheck");
            eq(1, helper.count(), "helper invoked once after failed precheck");
            eq(List.of("", MockWpsServer.NWAFU_IMAGE_ANSWER), srv.nwafuCaptchaFields(),
                    "precheck-failure retry submitted the recognized answer");
            eq("e1s2", srv.nwafuLastAcceptedExecution(), "precheck-failure retry used the refreshed execution");
        }

        // Wrong password with a required image captcha: solve it, POST once,
        // never retry a clear wrong-credential error.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            try {
                new NwafuLoginClient(imageOptions(srv, clock, helper, "cpu")).login(MockWpsServer.NWAFU_USERNAME,
                        "wrong-campus-password", MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("wrong password should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("账号或密码错误"), "wrong-password error preserved: " + e.getMessage());
                check(!e.getMessage().contains("wrong-campus-password"), "wrong-password error does not leak password");
            }
            eq(1, srv.nwafuPasswordPosts(), "clear wrong password retried zero times with image captcha");
            eq(1, srv.nwafuImageFetches(), "image solved before the single wrong-password POST");
            eq(1, helper.count(), "helper invoked once before the single wrong-password POST");
            eq(0, srv.nwafuLogins(), "no WPS login for a wrong password");
            eq(0, srv.nwafuOtpSubmits(), "no TOTP submitted for a wrong password");
        }
        // Wrong password while checkNeedCaptcha fails and switch=1: no image is
        // wasted and the wrong-credential error is still not retried.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.failNwafuImageCaptchaPrecheck();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            try {
                new NwafuLoginClient(imageOptions(srv, clock, helper, "cpu")).login(MockWpsServer.NWAFU_USERNAME,
                        "wrong-campus-password", MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("wrong password with failed precheck should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("账号或密码错误"), "wrong-password error preserved after failed precheck");
            }
            eq(1, srv.nwafuPasswordPosts(), "wrong credential retried zero times even after failed precheck");
            eq(0, srv.nwafuImageFetches(), "no image wasted on a clear wrong-password error");
            eq(0, helper.count(), "no helper invocation on a clear wrong-password error");
            eq(0, srv.nwafuLogins(), "no WPS login for wrong password after failed precheck");
        }
    }

    private static void nwafuImageCaptchaDisabledFailuresSwitch2() throws Exception {
        // Programmatic off switch: explicit error, no getCaptcha, helper or POST.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            NwafuLoginOptions disabled = nwafuBaseOptions(srv, clock).solveImageCaptcha(false)
                    .nwafuCaptchaYoloCmd(helper.path().toString()).build();
            try {
                new NwafuLoginClient(disabled).login(MockWpsServer.NWAFU_USERNAME,
                        MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("image captcha disabled should fail when switch=1 requires it");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("image captcha"), "disabled error names image captcha: " + e.getMessage());
                check(e.getMessage().contains("automatic solving is disabled"), "disabled error is explicit: " + e.getMessage());
                check(e.getMessage().contains("NWAFU_CAPTCHA_IMAGE"), "disabled error names the env switch: " + e.getMessage());
                check(!e.getMessage().contains(MockWpsServer.NWAFU_PASSWORD), "disabled error does not leak password");
            }
            eq(0, srv.nwafuPasswordPosts(), "password not posted when image solving is disabled");
            eq(0, srv.nwafuImageFetches(), "no image fetched when solving is disabled");
            eq(0, helper.count(), "helper not invoked when solving is disabled");
            eq(0, srv.nwafuSliderOpens(), "no slider opened when image solving is disabled");
            eq(0, srv.nwafuLogins(), "no WPS login when solving is disabled");
        }

        // NWAFU_CAPTCHA_IMAGE=off through the system-like environment map and
        // a real Wps365Client flow: same clear disabled error.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.requireNwafuImageCaptcha();
            Map<String, Object> env = new java.util.LinkedHashMap<>();
            env.put("WPS365_ACCOUNT_BASE", srv.baseUrl());
            env.put("WPS365_DRIVE_BASE", srv.baseUrl());
            env.put("WPS365_PLUS_BASE", srv.baseUrl());
            env.put("nwafuUsername", MockWpsServer.NWAFU_USERNAME);
            env.put("nwafuPassword", MockWpsServer.NWAFU_PASSWORD);
            env.put("nwafuTotpSecret", MockWpsServer.NWAFU_TOTP_SECRET);
            env.put("nwafuAuthBase", srv.baseUrl());
            env.put("NWAFU_CAPTCHA_IMAGE", "off");
            env.put("NWAFU_CAPTCHA_YOLO_CMD", helper.path().toString());
            Wps365Config cfg = Wps365Config.fromEnvironment(env);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            try {
                new Wps365Client(cfg).authenticate();
                throw new AssertionError("NWAFU_CAPTCHA_IMAGE=off should fail when switch=1 requires it");
            } catch (WpsAuthException e) {
                check(e.getMessage().contains("NWAFU_CAPTCHA_IMAGE") && e.getMessage().contains("disabled"),
                        "env off error is clear: " + e.getMessage());
            }
            eq(0, srv.nwafuPasswordPosts(), "env-off: password not posted");
            eq(0, srv.nwafuImageFetches(), "env-off: no getCaptcha request");
            eq(0, helper.count(), "env-off: helper not invoked");
        }

        // Missing explicit helper path: clear error, no image fetch, no POST.
        try (MockWpsServer srv = new MockWpsServer()) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            String missing = Path.of(System.getProperty("java.io.tmpdir", "."), "no-such-nwafu-yolo-helper.exe").toString();
            NwafuLoginOptions opts = nwafuBaseOptions(srv, clock).solveImageCaptcha(true)
                    .nwafuCaptchaYoloCmd(missing).nwafuCaptchaYoloProvider("cpu").build();
            try {
                new NwafuLoginClient(opts).login(MockWpsServer.NWAFU_USERNAME,
                        MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("missing helper should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("was not found"), "missing helper error is explicit: " + e.getMessage());
                check(e.getMessage().contains("nwafuCaptchaYoloCmd") || e.getMessage().contains("NWAFU_CAPTCHA_YOLO_CMD"),
                        "missing helper error names the configuration: " + e.getMessage());
            }
            eq(0, srv.nwafuPasswordPosts(), "password not posted when helper is missing");
            eq(0, srv.nwafuImageFetches(), "no image fetched when helper is missing");
            eq(0, srv.nwafuLogins(), "no WPS login when helper is missing");
        }

        // Helper non-zero exit, malformed JSON, invalid answer, missing text:
        // each is a clear non-retryable error with no password POST.
        for (String mode : new String[]{"fail", "badjson", "invalid", "missing_text"}) {
            try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper(mode)) {
                srv.requireNwafuImageCaptcha();
                AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
                NwafuLoginClient.resetTotpReplayCacheForTests();
                try {
                    new NwafuLoginClient(imageOptions(srv, clock, helper, "cpu")).login(MockWpsServer.NWAFU_USERNAME,
                            MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                    throw new AssertionError("helper mode " + mode + " should fail");
                } catch (NwafuLoginException e) {
                    String msg = e.getMessage();
                    if (mode.equals("fail")) {
                        check(msg.contains("helper failed (exit 3)") && msg.contains("mock inference error"),
                                "helper exit failure reports exit and stderr: " + msg);
                    } else if (mode.equals("badjson")) {
                        check(msg.contains("decode NWAFU image-captcha helper JSON"), "bad JSON error is clear: " + msg);
                    } else if (mode.equals("invalid")) {
                        check(msg.contains("invalid answer") && msg.contains("ab-1"), "invalid answer error is clear: " + msg);
                    } else {
                        check(msg.contains("missing text"), "missing text error is clear: " + msg);
                    }
                    check(!msg.contains(MockWpsServer.NWAFU_PASSWORD), "helper failure error does not leak password");
                }
                eq(0, srv.nwafuPasswordPosts(), "password not posted after helper mode " + mode);
                eq(1, srv.nwafuImageFetches(), "one image fetched for helper mode " + mode);
                eq(1, helper.count(), "helper invoked once for mode " + mode);
                eq(0, srv.nwafuLogins(), "no WPS login after helper mode " + mode);
            }
        }

        // Invalid provider is rejected before fetching an image or running the helper.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("success")) {
            srv.requireNwafuImageCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            NwafuLoginClient.resetTotpReplayCacheForTests();
            NwafuLoginOptions opts = nwafuBaseOptions(srv, clock).solveImageCaptcha(true)
                    .nwafuCaptchaYoloCmd(helper.path().toString()).nwafuCaptchaYoloProvider("rocm").build();
            try {
                new NwafuLoginClient(opts).login(MockWpsServer.NWAFU_USERNAME,
                        MockWpsServer.NWAFU_PASSWORD, MockWpsServer.NWAFU_TOTP_SECRET);
                throw new AssertionError("invalid provider should fail");
            } catch (NwafuLoginException e) {
                check(e.getMessage().contains("invalid NWAFU_CAPTCHA_YOLO_PROVIDER"),
                        "invalid provider reported before solving: " + e.getMessage());
            }
            eq(0, srv.nwafuImageFetches(), "no image fetched for invalid provider");
            eq(0, helper.count(), "helper not invoked for invalid provider");
            eq(0, srv.nwafuPasswordPosts(), "password not posted for invalid provider");
        }

        // switch2 regression: the slider remains the path for captchaSwitch=2;
        // an unconsumed/broken image helper is never touched.
        try (MockWpsServer srv = new MockWpsServer(); FakeYoloHelper helper = new FakeYoloHelper("fail")) {
            srv.requireNwafuCaptcha();
            AtomicLong clock = new AtomicLong(System.currentTimeMillis() / 1000L);
            Wps365Client client = new Wps365Client(nwafuConfig(srv, clock, MockWpsServer.NWAFU_PASSWORD,
                    imageOptions(srv, clock, helper, "cpu")));
            client.authenticate();
            eq(1, srv.nwafuLogins(), "switch=2 slider login still succeeds");
            eq(1, srv.nwafuSliderOpens(), "switch=2 opened one slider challenge");
            eq(1, srv.nwafuSliderVerifies(), "switch=2 verified one slider signature");
            eq(1, srv.nwafuToSliderCalls(), "switch=2 initialised the slider page");
            eq(0, srv.nwafuSliderRejects(), "switch=2 slider accepted first try");
            eq(0, srv.nwafuImageFetches(), "switch=2 never called getCaptcha");
            eq(0, helper.count(), "switch=2 never invoked the image helper");
            eq(List.of(""), srv.nwafuCaptchaFields(), "switch=2 submits an empty captcha field");
            eq(1, srv.nwafuOtpSubmits(), "switch=2 TOTP submitted once");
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

    private static void auditSecurityAndConcurrencyFixes() throws Exception {
        // 1. CookieJar RFC 6265 Max-Age=0 must delete the cookie rather than storing an empty value.
        CookieJar jar = CookieJar.parse("wps_sid=live; rtk_s=secret; keep=1");
        CookieJar.MergeResult res = jar.merge(List.of("rtk_s=; Path=/; Max-Age=0"));
        check(res.changed(), "Max-Age=0 should report cookie jar changed");
        check(!jar.header().contains("rtk_s="), "Max-Age=0 must delete cookie: " + jar.header());
        check(jar.header().contains("wps_sid=live") && jar.header().contains("keep=1"),
                "unrelated cookies must remain intact");

        // 2. Json parser must reject deeply nested inputs with IllegalArgumentException instead of StackOverflowError.
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 300; i++) deep.append('[');
        for (int i = 0; i < 300; i++) deep.append(']');
        boolean depthRejected = false;
        try {
            Json.parse(deep.toString());
        } catch (IllegalArgumentException e) {
            depthRejected = e.getMessage().contains("depth");
        }
        check(depthRejected, "deeply nested JSON array must throw IllegalArgumentException");

        StringBuilder okDepth = new StringBuilder();
        for (int i = 0; i < 64; i++) okDepth.append("{\"a\":");
        okDepth.append("1");
        for (int i = 0; i < 64; i++) okDepth.append('}');
        check(Json.parseObject(okDepth.toString()).containsKey("a"), "moderate depth JSON must still parse");

        // 3. Concurrent 401 refresh stampede deduplication: 8 parallel callers seeing 401 on a stale
        //    cookie must coalesce into EXACTLY ONE grant_token rotation instead of 8.
        com.sun.net.httpserver.HttpServer authSrv = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        authSrv.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        java.util.concurrent.atomic.AtomicInteger grantCalls = new java.util.concurrent.atomic.AtomicInteger();
        String authBase = "http://127.0.0.1:" + authSrv.getAddress().getPort();
        authSrv.createContext("/api/v3/islogin", ex -> {
            String ck = ex.getRequestHeaders().getFirst("Cookie");
            if (ck != null && ck.contains("wps_sid=fresh-sid")) {
                byte[] ok = utf8("{\"result\":\"ok\",\"userid\":42,\"companyid\":0,\"is_company_account\":false}");
                ex.sendResponseHeaders(200, ok.length);
                try (OutputStream os = ex.getResponseBody()) { os.write(ok); }
            } else {
                byte[] unauth = utf8("{\"result\":\"userNotLogin\",\"msg\":\"expired\"}");
                ex.sendResponseHeaders(401, unauth.length);
                try (OutputStream os = ex.getResponseBody()) { os.write(unauth); }
            }
        });
        authSrv.createContext("/passport/secure/api/grant_token", ex -> {
            grantCalls.incrementAndGet();
            try { Thread.sleep(150); } catch (InterruptedException ignored) {}
            ex.getResponseHeaders().add("Set-Cookie", "wps_sid=fresh-sid; Max-Age=3600; Path=/");
            ex.getResponseHeaders().add("Set-Cookie", "exp=3600; Max-Age=3600; Path=/");
            byte[] ok = utf8("{\"result\":\"ok\"}");
            ex.sendResponseHeaders(200, ok.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(ok); }
        });
        authSrv.start();
        try {
            Wps365Client client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=stale-sid; exp=3600")
                    .driveBase(authBase).accountBase(authBase).plusBase(authBase).build());
            int threads = 8;
            java.util.concurrent.CountDownLatch ready = new java.util.concurrent.CountDownLatch(threads);
            java.util.concurrent.CountDownLatch start = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.atomic.AtomicInteger successes = new java.util.concurrent.atomic.AtomicInteger();
            List<Throwable> errors = java.util.Collections.synchronizedList(new ArrayList<>());
            List<Thread> pool = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                Thread t = new Thread(() -> {
                    ready.countDown();
                    try {
                        start.await();
                        WpsLoginInfo info = client.loginInfo();
                        if (info.userId() == 42L) successes.incrementAndGet();
                    } catch (Throwable err) {
                        errors.add(err);
                    }
                });
                t.start();
                pool.add(t);
            }
            ready.await();
            start.countDown();
            for (Thread t : pool) t.join(15_000);
            check(errors.isEmpty(), "concurrent 401 refresh callers should all succeed, errors=" + errors);
            eq(threads, successes.get(), "all concurrent callers should receive loginInfo");
            eq(1, grantCalls.get(), "concurrent 401 stampede must coalesce into exactly 1 grant_token call");
        } finally {
            authSrv.stop(0);
        }

        // 4. Bounded download handler aborts oversized chunked stream without buffering the full payload.
        com.sun.net.httpserver.HttpServer rawSrv = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        java.util.concurrent.atomic.AtomicInteger downloadHits = new java.util.concurrent.atomic.AtomicInteger();
        int port = rawSrv.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;
        rawSrv.createContext("/api/v5/files/77/metadata", ex -> {
            byte[] resp = utf8("{\"result\":\"ok\",\"fileinfo\":{\"id\":77,\"groupid\":10,\"parentid\":0,"
                    + "\"fname\":\"small.bin\",\"ftype\":\"file\",\"fver\":1,\"fsize\":16,"
                    + "\"fsha\":\"0000000000000000000000000000000000000000\",\"mtime\":1700000000,\"deleted\":false}}");
            ex.sendResponseHeaders(200, resp.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(resp); }
        });
        rawSrv.createContext("/api/v5/groups/10/files/77/download", ex -> {
            byte[] resp = utf8("{\"result\":\"ok\",\"url\":\"" + base + "/blob/77\"}");
            ex.sendResponseHeaders(200, resp.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(resp); }
        });
        rawSrv.createContext("/blob/77", ex -> {
            downloadHits.incrementAndGet();
            // Send chunked (length = 0 in HttpServer means chunked) with 1 MiB > expected 16 bytes!
            ex.sendResponseHeaders(200, 0);
            try (OutputStream os = ex.getResponseBody()) {
                byte[] chunk = new byte[64 * 1024];
                for (int i = 0; i < 16; i++) {
                    os.write(chunk);
                    os.flush();
                }
            } catch (IOException ignored) {
                // Expected: client cancels stream as soon as > 16 bytes arrive!
            }
        });
        rawSrv.start();
        try {
            Wps365Client c = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=test; exp=3600")
                    .driveBase(base).accountBase(base).plusBase(base).build());
            boolean rejected = false;
            try {
                c.downloadFileVerified(10, 77);
            } catch (WpsIntegrityException e) {
                rejected = e.getMessage().contains("size mismatch");
            }
            check(rejected, "oversized chunked download must fail with WpsIntegrityException");
            eq(1, downloadHits.get(), "oversized download mismatch must be fatal (no pointless retries)");
        } finally {
            rawSrv.stop(0);
        }
    }
}
