package com.cloudsync.wps;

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
        testFreshSignedUrlOnRetry();
        testMalformedAndDuplicateContentLengthRejected();
        testChunkedWithoutContentLengthAllowed();
        testHistoryDownloadRefreshesSignedUrlAndAcceptsUppercaseSha1();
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
                    "\"result\":\"moved\",\"status\":{}"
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
}
