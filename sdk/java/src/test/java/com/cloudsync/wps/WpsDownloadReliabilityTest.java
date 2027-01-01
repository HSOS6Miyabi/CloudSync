package com.cloudsync.wps;

import com.cloudsync.wps.model.WpsRecycleEntry;
import com.cloudsync.wps.model.WpsRecycleScan;
import com.cloudsync.wps.model.WpsRecycleTarget;
import com.sun.net.httpserver.HttpServer;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class WpsDownloadReliabilityTest {
    public static void main(String[] args) throws Exception {
        testRecyclePages();
        WpsRecycleOffsetContractTest.main(new String[0]);
        testRecycleScanExpiryDuplicatesAndRecoverOnce();
        testFreshSignedUrlOnRetry();
        testMalformedAndDuplicateContentLengthRejected();
        testChunkedWithoutContentLengthAllowed();
        testHistoryDownloadRefreshesSignedUrlAndAcceptsUppercaseSha1();
        testHistoryAndVerifiedDownloadShortReadSharedBudget();
        testBatchOperationSpecificStatusesAndCrossSdkDecimalIds();
    }

    private static void testRecyclePages() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
        var calls = new AtomicInteger();
        server.createContext("/api/v5/recycles", e -> {
            try (e) {
                calls.incrementAndGet();
                String reply = switch (e.getRequestMethod() + " " + e.getRequestURI()) {
                    case "GET /api/v5/recycles?corpid=7&offset=20&count=20&withgroup=true" ->
                            "{\"result\":\"ok\",\"expire\":30,\"recycles\":[{\"opaque\":\"001\"}]}";
                    case "GET /api/v5/recycles?offset=0&count=20&withgroup=true" ->
                            "{\"result\":\"ok\",\"recycles\":[]}";
                    case "GET /api/v5/recycles?offset=1&count=20&withgroup=true" -> "{\"result\":\"ok\"}";
                    default -> "{\"result\":\"ok\",\"recycles\":[null]}";
                };
                byte[] body = reply.getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type", "application/json");
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            var client = new Wps365Client(Wps365Config.builder().cookie("wps_sid=synthetic-java-test")
                    .driveBase(base).accountBase(base).plusBase(base).build());
            var page = client.listRecyclesPage(7L, 20, 20);
            if (((Number) page.get("expire")).intValue() != 30 ||
                    !java.util.List.of(java.util.Map.of("opaque", "001")).equals(page.get("recycles"))) {
                throw new AssertionError("recycle metadata lost");
            }
            if (!java.util.List.of().equals(client.listRecyclesPage(null, 0, 20).get("recycles"))) {
                throw new AssertionError("expected empty recycle page");
            }
            for (int offset : new int[]{1, 2}) {
                try {
                    client.listRecyclesPage(null, offset, 20);
                    throw new AssertionError("invalid page accepted");
                } catch (WpsApiException expected) { }
            }
            try {
                client.listRecyclesPage(0L, 0, 20);
                throw new AssertionError("zero company id accepted");
            } catch (IllegalArgumentException expected) { }
            if (calls.get() != 4) throw new AssertionError("unexpected recycle requests");
        } finally {
            server.stop(0);
        }
    }

    private static void testFreshSignedUrlOnRetry() throws Exception {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0), 4);
        var urlCalls = new AtomicInteger();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();

        server.createContext("/api/v5/groups/10/files/20/download", e -> {
            try (e) {
                int call = urlCalls.incrementAndGet();
                String target = call == 1 ? base + "/storage/expired" : base + "/storage/fresh";
                byte[] body = ("{\"result\":\"ok\",\"url\":\"" + target + "\"}").getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type", "application/json");
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.createContext("/storage/expired", e -> {
            try (e) {
                byte[] body = "expired".getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(403, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.createContext("/storage/fresh", e -> {
            try (e) {
                byte[] body = "fresh-payload".getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-compat-test")
                    .driveBase(base).accountBase(base).plusBase(base)
                    .downloadTimeout(Duration.ofSeconds(5))
                    .build());
            byte[] got = client.downloadFile(10L, 20L);
            if (!"fresh-payload".equals(new String(got, StandardCharsets.UTF_8))) {
                throw new AssertionError("unexpected payload after fresh URL retry");
            }
            if (urlCalls.get() != 2) {
                throw new AssertionError("expected 2 download URL requests on retry, got " + urlCalls.get());
            }
        } finally {
            server.stop(0);
        }
    }

    private static void testMalformedAndDuplicateContentLengthRejected() throws Exception {
        String[] badHeaderBlocks = new String[]{
                "Content-Length: not-a-number\r\n",
                "Content-Length: 5\r\nContent-Length: 6\r\n",
                "Content-Length: 5\r\nContent-Length: 5\r\n",
                "Content-Length: +5\r\n",
                "Content-Length: -0\r\n"
        };
        for (String headerBlock : badHeaderBlocks) {
            try (ServerSocket ss = new ServerSocket(0, 4, InetAddress.getByAddress(new byte[]{127, 0, 0, 1}))) {
                int port = ss.getLocalPort();
                Thread serverThread = new Thread(() -> {
                    for (int i = 0; i < 3; i++) {
                        try (Socket s = ss.accept()) {
                            BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
                            String line;
                            while ((line = r.readLine()) != null && !line.isEmpty()) {
                                // consume headers
                            }
                            OutputStream out = s.getOutputStream();
                            String resp = "HTTP/1.1 200 OK\r\n" + headerBlock + "Connection: close\r\n\r\nhello";
                            out.write(resp.getBytes(StandardCharsets.US_ASCII));
                            out.flush();
                        } catch (Exception ignored) {
                            break;
                        }
                    }
                });
                serverThread.setDaemon(true);
                serverThread.start();

                String base = "http://127.0.0.1:" + port;
                var client = new Wps365Client(Wps365Config.builder()
                        .cookie("wps_sid=synthetic-java-compat-test")
                        .driveBase(base).accountBase(base).plusBase(base)
                        .downloadTimeout(Duration.ofSeconds(5))
                        .build());
                try {
                    client.downloadFromUrl(base + "/bad-cl");
                    throw new AssertionError("expected failure for header block: " + headerBlock);
                } catch (Wps365Exception expected) {
                    // Must fail cleanly via Wps365Exception / WpsIntegrityException (not NumberFormatException)
                }
            }
        }
    }

    private static void testChunkedWithoutContentLengthAllowed() throws Exception {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0), 2);
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/chunked", e -> {
            try (e) {
                byte[] body = "chunked-ok".getBytes(StandardCharsets.UTF_8);
                // 0 forces chunked transfer encoding without Content-Length
                e.sendResponseHeaders(200, 0);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-compat-test")
                    .driveBase(base).accountBase(base).plusBase(base)
                    .downloadTimeout(Duration.ofSeconds(5))
                    .build());
            byte[] got = client.downloadFromUrl(base + "/chunked");
            if (!"chunked-ok".equals(new String(got, StandardCharsets.UTF_8))) {
                throw new AssertionError("chunked response without Content-Length must succeed");
            }
        } finally {
            server.stop(0);
        }
    }

    private static void testHistoryDownloadRefreshesSignedUrlAndAcceptsUppercaseSha1() throws Exception {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0), 6);
        var histUrlCalls = new AtomicInteger();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        String upperSha1 = "AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D"; // SHA-1("hello")

        server.createContext("/api/v3/files/200/histories", e -> {
            try (e) {
                String path = e.getRequestURI().getPath();
                if (path.endsWith("/77/download")) {
                    int call = histUrlCalls.incrementAndGet();
                    String target = call == 1 ? base + "/storage/hist-expired" : base + "/storage/hist-fresh";
                    byte[] body = ("{\"result\":\"ok\",\"fileinfo\":{\"url\":\"" + target + "\"}}").getBytes(StandardCharsets.UTF_8);
                    e.getResponseHeaders().add("Content-Type", "application/json");
                    e.sendResponseHeaders(200, body.length);
                    e.getResponseBody().write(body);
                } else {
                    byte[] body = ("{\"result\":\"ok\",\"histories\":[{\"id\":77,\"fileid\":200,\"groupid\":100,\"fname\":\"doc.txt\",\"fsize\":5,\"fver\":2,\"fsha\":\""
                            + upperSha1 + "\",\"ctime\":1700000000,\"mtime\":1700000000}]}").getBytes(StandardCharsets.UTF_8);
                    e.getResponseHeaders().add("Content-Type", "application/json");
                    e.sendResponseHeaders(200, body.length);
                    e.getResponseBody().write(body);
                }
            }
        });
        server.createContext("/storage/hist-expired", e -> {
            try (e) {
                byte[] body = "expired".getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(403, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.createContext("/storage/hist-fresh", e -> {
            try (e) {
                byte[] body = "hello".getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-compat-test")
                    .driveBase(base).accountBase(base).plusBase(base)
                    .downloadTimeout(Duration.ofSeconds(5))
                    .build());
            byte[] got = client.downloadHistory(100L, 200L, 77L);
            if (!"hello".equals(new String(got, StandardCharsets.UTF_8))) {
                throw new AssertionError("unexpected history payload");
            }
            if (histUrlCalls.get() != 2) {
                throw new AssertionError("expected 2 history download URL calls on retry, got " + histUrlCalls.get());
            }
        } finally {
            server.stop(0);
        }
    }

    private static void testBatchOperationSpecificStatusesAndCrossSdkDecimalIds() throws Exception {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0), 6);
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        final AtomicReference<String> nextFields = new AtomicReference<>("\"status\":\"moved\"");

        server.createContext("/api/v3/groups/100/files/batch/", e -> {
            try (e) {
                byte[] body = ("{\"result\":\"ok\",\"fileinfo\":[{\"id\":200," + nextFields.get() + "}]}").getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type", "application/json");
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.createContext("/api/v5/files/9007199254740991/metadata", e -> {
            try (e) {
                // Exact same 64-bit decimal string identity vector as Rust cross_sdk_serialization test
                String json = "{\"result\":\"ok\",\"fileinfo\":{\"fileid\":\"9007199254740991\",\"groupid\":\"1000000000001\",\"parentid\":\"2000000000002\",\"fname\":\"cross-sdk-vector.txt\",\"fsize\":5,\"ftype\":\"file\",\"ctime\":1700000000,\"mtime\":1700000123,\"fver\":3,\"fsha\":\"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d\",\"deleted\":false}}";
                byte[] body = json.getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type", "application/json");
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-compat-test")
                    .driveBase(base).accountBase(base).plusBase(base)
                    .build());

            nextFields.set("\"status\":\"moved\"");
            client.move(100L, 200L, 100L, 300L);
            try {
                client.delete(100L, 200L);
                throw new AssertionError("delete must reject 'moved' status");
            } catch (WpsApiException expected) {
                // expected
            }

            nextFields.set("\"status\":\"copied\"");
            client.copy(100L, 200L, 100L, 300L);
            try {
                client.move(100L, 200L, 100L, 300L);
                throw new AssertionError("move must reject 'copied' status");
            } catch (WpsApiException expected) {
                // expected
            }

            nextFields.set("\"status\":\"deleted\"");
            client.delete(100L, 200L);
            try {
                client.move(100L, 200L, 100L, 300L);
                throw new AssertionError("move must reject 'deleted' status");
            } catch (WpsApiException expected) {
                // expected
            }

            nextFields.set("\"result\":\"OK\",\"status\":\"moved\",\"state\":\"succeeded\"");
            client.move(100L, 200L, 100L, 300L);
            nextFields.set("\"result\":null,\"status\":\"\",\"state\":\"moved\"");
            client.move(100L, 200L, 100L, 300L);
            for (String aliases : new String[]{
                    "\"result\":\"moved\",\"status\":\"failed\"",
                    "\"result\":\"moved\",\"state\":\"deleted\"",
                    "\"result\":\"ok\",\"status\":\"moved\",\"state\":\"copied\"",
                    "\"result\":\"moved\",\"status\":{}",
                    "\"status\":\"moved\",\"success\":\"bad\"",
                    "\"status\":\"moved\",\"code\":\"bad\""
            }) {
                nextFields.set(aliases);
                try {
                    client.move(100L, 200L, 100L, 300L);
                    throw new AssertionError("contradictory or malformed status must fail");
                } catch (WpsApiException expected) {
                    // expected
                }
            }

            var meta = client.getMetadata(9_007_199_254_740_991L);
            if (meta.id() != 9_007_199_254_740_991L
                    || meta.groupId() != 1_000_000_000_001L
                    || meta.parentId() != 2_000_000_000_002L
                    || !"cross-sdk-vector.txt".equals(meta.name())
                    || meta.fver() != 3L) {
                throw new AssertionError("cross-SDK 64-bit string ID vector mismatch: " + meta);
            }
        } finally {
            server.stop(0);
        }
    }

    static void testRecycleScanExpiryDuplicatesAndRecoverOnce() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 8);
        var listCalls = new AtomicInteger();
        var recoverCalls = new AtomicInteger();
        var capturedRecoverBody = new AtomicReference<>("");
        var recoverReplyStatus = new AtomicInteger(200);
        var recoverReplyBody = new AtomicReference<>(
                "{\"result\":\"ok\",\"recover_trace\":\"trace-java-001\",\"fileinfo\":[{\"id\":9007199254740991,\"status\":\"recovered\"}]}");
        String shaOk = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";

        server.createContext("/api/v5/recycles", e -> {
            try (e) {
                listCalls.incrementAndGet();
                String reply = switch (e.getRequestMethod() + " " + e.getRequestURI()) {
                    case "GET /api/v5/recycles?corpid=42&offset=0&count=2&withgroup=true" ->
                            "{\"result\":\"ok\",\"expire\":30,\"audit_tag\":\"page-0\",\"recycles\":["
                                    + "{\"fileid\":\"9007199254740991\",\"groupid\":\"1000000000001\",\"parentid\":300,\"fname\":\"report.txt\",\"ftype\":\"file\",\"fver\":3,\"fsize\":5,\"fsha\":\"" + shaOk + "\",\"ctime\":1699990000,\"mtime\":1699999900,\"deleted\":true,\"operator\":{\"id\":9,\"name\":\"alice\"}},"
                                    + "{\"fileid\":202,\"groupid\":100,\"parentid\":300,\"fname\":\"expired-window.txt\",\"ftype\":\"file\",\"fver\":1,\"fsize\":5,\"fsha\":\"" + shaOk + "\",\"mtime\":1697000000,\"deleted\":true}"
                                    + "]}";
                    case "GET /api/v5/recycles?corpid=42&offset=2&count=2&withgroup=true" ->
                            "{\"result\":\"ok\",\"expire\":30,\"audit_tag\":\"page-1\",\"recycles\":["
                                    + "{\"id\":\"rec-dup-a\",\"fileid\":203,\"groupid\":100,\"parentid\":300,\"fname\":\"dup.txt\",\"ftype\":\"file\",\"fver\":2,\"fsize\":5,\"fsha\":\"" + shaOk + "\",\"mtime\":1699999800,\"deleted\":true},"
                                    + "{\"fileid\":204,\"groupid\":100,\"parentid\":300,\"fname\":\"expired-rem.txt\",\"ftype\":\"file\",\"fver\":1,\"fsize\":5,\"fsha\":\"" + shaOk + "\",\"remainingDays\":0,\"mtime\":1699999950,\"deleted\":true}"
                                    + "]}";
                    case "GET /api/v5/recycles?corpid=42&offset=4&count=2&withgroup=true" ->
                            "{\"result\":\"ok\",\"expire\":30,\"audit_tag\":\"page-2\",\"recycles\":["
                                    + "{\"id\":\"rec-dup-b\",\"fileid\":203,\"groupid\":100,\"parentid\":300,\"fname\":\"dup.txt\",\"ftype\":\"file\",\"fver\":4,\"fsize\":5,\"fsha\":\"" + shaOk + "\",\"mtime\":1699999850,\"deleted\":true}"
                                    + "]}";
                    default -> "{\"result\":\"unexpected\"}";
                };
                byte[] body = reply.getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type", "application/json");
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            }
        });
        server.createContext("/api/v3/recycles/batch/recover", e -> {
            try (e) {
                recoverCalls.incrementAndGet();
                capturedRecoverBody.set(new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                byte[] body = recoverReplyBody.get().getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type", "application/json");
                e.sendResponseHeaders(recoverReplyStatus.get(), body.length);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-recycle-test")
                    .driveBase(base).accountBase(base).plusBase(base)
                    .maxTransientRetries(4)
                    .retryBaseMillis(10)
                    .build());

            WpsRecycleScan scan = client.scanRecycles(42L, 2, 10, 1_700_000_000L);
            if (listCalls.get() != 3 || !scan.terminal() || scan.expire() == null || scan.expire() != 30L) {
                throw new AssertionError("unexpected recycle scan metadata");
            }
            if (scan.pages().size() != 3 || !"page-0".equals(scan.pages().get(0).get("audit_tag"))) {
                throw new AssertionError("raw recycle page metadata not retained");
            }
            if (scan.entries().size() != 5 || scan.activeEntries().size() != 1
                    || scan.expiredEntries().size() != 2 || scan.duplicateEntries().size() != 2) {
                throw new AssertionError("unexpected active/expired/duplicate classification: " + scan);
            }
            WpsRecycleEntry qualified = scan.findUniqueRecoverable(new WpsRecycleTarget(
                    1_000_000_000_001L, 9_007_199_254_740_991L, 300L, "report.txt", "file", 3L, 5L, shaOk.toUpperCase()));
            if (!"alice".equals(((java.util.Map<?, ?>) qualified.raw().get("operator")).get("name"))) {
                throw new AssertionError("raw entry nested metadata not retained");
            }

            // Missing, expired, duplicate, and mismatched targets must all fail closed.
            for (WpsRecycleTarget badTarget : new WpsRecycleTarget[]{
                    new WpsRecycleTarget(100L, 999L, 300L, "report.txt", "file", 3L, 5L, shaOk),
                    new WpsRecycleTarget(100L, 202L, 300L, "expired-window.txt", "file", 1L, 5L, shaOk),
                    new WpsRecycleTarget(100L, 204L, 300L, "expired-rem.txt", "file", 1L, 5L, shaOk),
                    new WpsRecycleTarget(100L, 203L, 300L, "dup.txt", "file", 2L, 5L, shaOk),
                    new WpsRecycleTarget(1_000_000_000_001L, 9_007_199_254_740_991L, 300L, "report.txt", "file", 99L, 5L, shaOk),
                    new WpsRecycleTarget(1_000_000_000_001L, 9_007_199_254_740_991L, 300L, "report.txt", "file", 3L, 5L, "0000000000000000000000000000000000000000")
            }) {
                try {
                    scan.findUniqueRecoverable(badTarget);
                    throw new AssertionError("expected qualification failure for " + badTarget);
                } catch (WpsApiException expected) {
                    // expected
                }
            }

            // Single-shot recover verifies native payload and retains raw response.
            var ack = client.recoverRecycleEntryOnce(qualified);
            if (recoverCalls.get() != 1 || !"trace-java-001".equals(ack.get("recover_trace"))) {
                throw new AssertionError("unexpected recover acknowledgement: " + ack);
            }
            if (!"{\"fileids\":[9007199254740991],\"groupids\":[]}".equals(capturedRecoverBody.get())) {
                throw new AssertionError("unexpected native recover request body: " + capturedRecoverBody.get());
            }

            // Expired/duplicate entries and duplicate batch pairs must fail locally with 0 HTTP calls.
            try {
                client.recoverRecycleEntryOnce(scan.expiredEntries().get(0));
                throw new AssertionError("expired entry recover must fail");
            } catch (WpsApiException expected) { }
            try {
                client.recoverRecycleEntryOnce(scan.duplicateEntries().get(0));
                throw new AssertionError("duplicate entry recover must fail");
            } catch (WpsApiException expected) { }
            try {
                client.recoverRecycleEntriesOnce(new long[]{100L, 100L}, new long[]{200L, 200L});
                throw new AssertionError("duplicate batch pair must fail");
            } catch (IllegalArgumentException expected) { }
            if (recoverCalls.get() != 1) {
                throw new AssertionError("local validation failures must not emit network calls");
            }

            // Single-shot no-replay verification on 403 fileTaskDuplicated, 503, duplicate JSON keys, and partial failures.
            int[][] statusAndBodies = new int[][]{
                    {403, 0}, {503, 1}, {200, 2}, {200, 3}, {200, 4}, {200, 5}, {200, 6}, {200, 7}
            };
            String[] bodies = new String[]{
                    "{\"result\":\"fileTaskDuplicated\",\"msg\":\"busy\"}",
                    "{\"result\":\"serviceUnavailable\",\"msg\":\"busy\"}",
                    "{\"result\":\"fileTaskDuplicated\",\"result\":\"ok\"}",
                    "{\"result\":\"ok\",\"failed\":[200]}",
                    "{\"result\":\"ok\",\"failed\":{}}",
                    "{\"result\":\"ok\",\"fileinfo\":[{\"id\":200,\"status\":\"failed\"}]}",
                    "{\"result\":\"ok\",\"fileinfo\":[{\"id\":999,\"status\":\"recovered\"}]}",
                    "{\"result\":\"ok\",\"faillist\":[{\"fileid\":200,\"fname\":\"\",\"msg\":\"文件(夹)不存在\",\"result\":\"fileNotExists\"}]}"
            };
            for (int[] pair : statusAndBodies) {
                recoverCalls.set(0);
                recoverReplyStatus.set(pair[0]);
                recoverReplyBody.set(bodies[pair[1]]);
                try {
                    client.recoverRecycleEntriesOnce(new long[]{100L}, new long[]{200L});
                    throw new AssertionError("expected failure for recover response: " + bodies[pair[1]]);
                } catch (WpsApiException expected) {
                    if (recoverCalls.get() != 1) {
                        throw new AssertionError("recoverRecycleEntriesOnce must never replay; calls=" + recoverCalls.get());
                    }
                }
            }
        } finally {
            server.stop(0);
        }

        // Malformed recycle listing payloads (duplicate keys, negative expire, oversized page, contradictory flags).
        String[] badRecyclePages = new String[]{
                "{\"result\":\"error\",\"result\":\"ok\",\"recycles\":[]}",
                "{\"result\":\"ok\",\"recycles\":[{\"fileid\":1,\"fileid\":2}]}",
                "{\"result\":\"ok\",\"expire\":-1,\"recycles\":[]}",
                "{\"result\":\"ok\",\"recycles\":[{},{},{}]}",
                "{\"result\":\"ok\",\"has_more\":true,\"recycles\":[]}",
                "{\"result\":\"ok\",\"recycles\":[{\"fileid\":10,\"fileId\":11,\"groupid\":1}]}"
        };
        for (String badPage : badRecyclePages) {
            var badSrv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 2);
            badSrv.createContext("/api/v5/recycles", e -> {
                try (e) {
                    byte[] body = badPage.getBytes(StandardCharsets.UTF_8);
                    e.getResponseHeaders().add("Content-Type", "application/json");
                    e.sendResponseHeaders(200, body.length);
                    e.getResponseBody().write(body);
                }
            });
            badSrv.start();
            try {
                String base = "http://127.0.0.1:" + badSrv.getAddress().getPort();
                var client = new Wps365Client(Wps365Config.builder()
                        .cookie("wps_sid=synthetic-java-bad-recycle")
                        .driveBase(base).accountBase(base).plusBase(base)
                        .build());
                try {
                    client.scanRecycles(null, 2, 4, 1_700_000_000L);
                    throw new AssertionError("expected failure for malformed recycle page: " + badPage);
                } catch (WpsApiException expected) { }
            } finally {
                badSrv.stop(0);
            }
        }
    }

    static void testHistoryAndVerifiedDownloadShortReadSharedBudget() throws Exception {
        String shaHello = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
        // Case 1 & 2: Omitted Content-Length short read (2 bytes instead of 5) shares 3-ticket retry budget.
        for (boolean thirdSucceeds : new boolean[]{true, false}) {
            var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 6);
            var urlCalls = new AtomicInteger();
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            server.createContext("/api/v3/files/200/histories", e -> {
                try (e) {
                    if (e.getRequestURI().getPath().endsWith("/77/download")) {
                        int n = urlCalls.incrementAndGet();
                        String target = (thirdSucceeds && n >= 3) ? base + "/blob/full" : base + "/blob/short";
                        byte[] body = ("{\"result\":\"ok\",\"fileinfo\":{\"url\":\"" + target + "\"}}").getBytes(StandardCharsets.UTF_8);
                        e.getResponseHeaders().add("Content-Type", "application/json");
                        e.sendResponseHeaders(200, body.length);
                        e.getResponseBody().write(body);
                    } else {
                        byte[] body = ("{\"result\":\"ok\",\"histories\":[{\"id\":77,\"fileid\":200,\"groupid\":100,\"fname\":\"doc.txt\",\"fsize\":5,\"fver\":2,\"fsha\":\""
                                + shaHello + "\",\"ctime\":1700000000,\"mtime\":1700000000}]}").getBytes(StandardCharsets.UTF_8);
                        e.getResponseHeaders().add("Content-Type", "application/json");
                        e.sendResponseHeaders(200, body.length);
                        e.getResponseBody().write(body);
                    }
                }
            });
            server.createContext("/blob/short", e -> {
                try (e) {
                    byte[] body = "he".getBytes(StandardCharsets.UTF_8);
                    e.sendResponseHeaders(200, 0); // chunked without Content-Length
                    e.getResponseBody().write(body);
                }
            });
            server.createContext("/blob/full", e -> {
                try (e) {
                    byte[] body = "hello".getBytes(StandardCharsets.UTF_8);
                    e.sendResponseHeaders(200, 0); // chunked without Content-Length
                    e.getResponseBody().write(body);
                }
            });
            server.start();
            try {
                var client = new Wps365Client(Wps365Config.builder()
                        .cookie("wps_sid=synthetic-java-short-read")
                        .driveBase(base).accountBase(base).plusBase(base)
                        .downloadTimeout(Duration.ofSeconds(5))
                        .build());
                if (thirdSucceeds) {
                    byte[] got = client.downloadHistory(100L, 200L, 77L);
                    if (!"hello".equals(new String(got, StandardCharsets.UTF_8)) || urlCalls.get() != 3) {
                        throw new AssertionError("expected 3 ticket attempts on short read recovery, got " + urlCalls.get());
                    }
                } else {
                    try {
                        client.downloadHistory(100L, 200L, 77L);
                        throw new AssertionError("3 consecutive short reads must fail");
                    } catch (WpsIntegrityException expected) {
                        if (urlCalls.get() != 3) {
                            throw new AssertionError("expected 3 ticket attempts before failing, got " + urlCalls.get());
                        }
                    }
                }
            } finally {
                server.stop(0);
            }
        }

        // Case 3: Permanent HTTP 404 on history storage fails immediately on attempt 1 without wasting tickets.
        var srv404 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
        var calls404 = new AtomicInteger();
        String base404 = "http://127.0.0.1:" + srv404.getAddress().getPort();
        srv404.createContext("/api/v3/files/200/histories", e -> {
            try (e) {
                if (e.getRequestURI().getPath().endsWith("/77/download")) {
                    calls404.incrementAndGet();
                    byte[] body = ("{\"result\":\"ok\",\"fileinfo\":{\"url\":\"" + base404 + "/blob/missing\"}}").getBytes(StandardCharsets.UTF_8);
                    e.getResponseHeaders().add("Content-Type", "application/json");
                    e.sendResponseHeaders(200, body.length);
                    e.getResponseBody().write(body);
                } else {
                    byte[] body = ("{\"result\":\"ok\",\"histories\":[{\"id\":77,\"fileid\":200,\"groupid\":100,\"fname\":\"doc.txt\",\"fsize\":5,\"fver\":2,\"fsha\":\""
                            + shaHello + "\",\"ctime\":1700000000,\"mtime\":1700000000}]}").getBytes(StandardCharsets.UTF_8);
                    e.getResponseHeaders().add("Content-Type", "application/json");
                    e.sendResponseHeaders(200, body.length);
                    e.getResponseBody().write(body);
                }
            }
        });
        srv404.createContext("/blob/missing", e -> {
            try (e) {
                byte[] body = "gone".getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(404, body.length);
                e.getResponseBody().write(body);
            }
        });
        srv404.start();
        try {
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-hist-404")
                    .driveBase(base404).accountBase(base404).plusBase(base404)
                    .downloadTimeout(Duration.ofSeconds(5))
                    .build());
            try {
                client.downloadHistory(100L, 200L, 77L);
                throw new AssertionError("expected 404 failure");
            } catch (WpsApiException expected) {
                if (calls404.get() != 1) {
                    throw new AssertionError("permanent 404 on history storage must not retry, got calls=" + calls404.get());
                }
            }
        } finally {
            srv404.stop(0);
        }
    }
}
