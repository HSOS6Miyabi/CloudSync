package com.cloudsync.wps;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.Arrays;

public final class WpsControlResponseTest {
    private static void require(boolean value, String why) { if(!value) throw new AssertionError(why); }
    public static void main(String[] args) throws Exception {
        var address = InetAddress.getByAddress(new byte[]{127,0,0,1});
        var server = HttpServer.create(new InetSocketAddress(address, 0), 1);
        byte[] exact = new byte[4096];
        Arrays.fill(exact,(byte)73);
        server.createContext("/exact", e -> {
            try(e) { e.sendResponseHeaders(200, exact.length); e.getResponseBody().write(exact); }
        });
        server.createContext("/extra", e -> {
            try(e) {
                e.sendResponseHeaders(200, 0);
                e.getResponseBody().write(exact);
                e.getResponseBody().flush();
                e.getResponseBody().write(0);
            } catch(IOException expectedClientCancellation) { }
        });
        server.start();
        try {
            URI base = URI.create("http://127.0.0.1:"+server.getAddress().getPort());
            var client = HttpClient.newBuilder().proxy(ProxySelector.of(null))
                .connectTimeout(Duration.ofSeconds(2)).followRedirects(HttpClient.Redirect.NEVER).build();
            var exactRequest = HttpRequest.newBuilder(base.resolve("/exact")).timeout(Duration.ofSeconds(3)).build();
            require(Arrays.equals(exact,client.send(exactRequest,WpsControlResponse.handler(4096)).body()), "exact budget must succeed");
            for(String path : new String[]{"/exact","/extra"}) {
                boolean rejected=false;
                int budget=path.equals("/exact")?4095:4096;
                try {
                    client.send(HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(3)).build(),
                        WpsControlResponse.handler(budget));
                } catch(IOException e) {
                    for(Throwable t=e;t!=null;t=t.getCause())
                        if("WPS control response exceeded byte budget".equals(t.getMessage())) rejected=true;
                }
                require(rejected,"oversize body must fail without an accepted partial result");
            }
            require(Arrays.equals(exact,client.send(exactRequest,WpsControlResponse.handler(4096)).body()), "fresh request after cancellation");
            System.out.println("PASS exact limit, declared oversize, chunked oversize, fresh request");
        } finally { server.stop(0); }
    }
}