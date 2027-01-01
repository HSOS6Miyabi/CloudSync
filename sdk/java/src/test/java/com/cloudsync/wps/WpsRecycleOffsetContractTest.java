package com.cloudsync.wps;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

public final class WpsRecycleOffsetContractTest {
    public static void main(String[] args) throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 2);
        var calls = new AtomicInteger();
        server.createContext("/api/v5/recycles", exchange -> {
            try (exchange) {
                calls.incrementAndGet();
                byte[] body = ("{\"result\":\"ok\",\"next_offset\":2147483648,\"recycles\":["
                        + "{\"fileid\":1,\"groupid\":2,\"parentid\":0,\"fname\":\"owned-synthetic\","
                        + "\"ftype\":\"file\",\"fver\":1,\"fsize\":0,\"deleted\":true}]}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            var client = new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-java-offset-contract")
                    .driveBase(base).accountBase(base).plusBase(base).build());
            try {
                client.scanRecycles(null, 1, 4, 1_700_000_000L);
                throw new AssertionError("out-of-range provider offset accepted");
            } catch (WpsApiException expected) {
                if (!"invalidResponse".equals(expected.result())) throw new AssertionError("wrong typed result", expected);
                if (calls.get() != 1) throw new AssertionError("unexpected follow-up request");
            }
            System.out.println("PASS typed recycle offset overflow refusal/no follow-up");
        } finally { server.stop(0); }
    }
}
