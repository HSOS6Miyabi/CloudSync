package com.cloudsync.wps;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Fabricated loopback-only strict GET/recover lexical response contract. */
public final class JsonStrictRecycleLoopbackTest {
    private static void require(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
    }
    public static void main(String[] args) throws Exception {
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),2);
        var gets=new AtomicInteger(); var posts=new AtomicInteger();
        var getBody=new AtomicReference<String>(); var postBody=new AtomicReference<String>();
        server.createContext("/api/v5/recycles", e -> {
            try(e) {
                gets.incrementAndGet();
                byte[] body=getBody.get().getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type","application/json");
                e.sendResponseHeaders(200,body.length);
                e.getResponseBody().write(body);
            }
        });
        server.createContext("/api/v3/recycles/batch/recover",e -> {
            try(e) {
                posts.incrementAndGet();
                e.getRequestBody().readAllBytes(); // generated request, no real mutation
                byte[] body=postBody.get().getBytes(StandardCharsets.UTF_8);
                e.getResponseHeaders().add("Content-Type","application/json");
                e.sendResponseHeaders(200,body.length);
                e.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            String base="http://127.0.0.1:"+server.getAddress().getPort();
            var client=new Wps365Client(Wps365Config.builder()
                    .cookie("wps_sid=synthetic-strict-grammar")
                    .driveBase(base).accountBase(base).plusBase(base)
                    .maxTransientRetries(3).retryBaseMillis(10).build());
            String validGet="{\"result\":\"ok\",\"recycles\":[]";
            String validPost="{\"result\":\"ok\",\"fileinfo\":[{\"id\":200,\"status\":\"recovered\"}]";
            getBody.set(validGet+"}");postBody.set(validPost+"}");
            require(client.scanRecycles(null,2,4,1_700_000_000L).terminal(),"valid strict GET terminal");
            require("ok".equals(client.recoverRecycleEntriesOnce(new long[]{100},new long[]{200}).get("result")),"valid one-shot recover");
            require(gets.get()==1&&posts.get()==1,"one call each valid");
            int rejected=0;
            String[] syntax={",\"extension\":+1",",\"extension\":\"a\n b\"",",\"extension\":\"\\u+001\""};
            for(String extra:syntax){
                gets.set(0);posts.set(0);
                getBody.set(validGet+extra+"}");postBody.set(validPost+extra+"}");
                try {
                    client.scanRecycles(null,2,4,1_700_000_000L);
                    throw new AssertionError("malformed strict GET accepted");
                } catch(WpsApiException ex){
                    require("unexpectedResponse".equals(ex.result()),"typed malformed read result: "+ex.result());rejected++;
                }
                try {
                    client.recoverRecycleEntriesOnce(new long[]{100},new long[]{200});
                    throw new AssertionError("malformed strict POST accepted");
                } catch(WpsApiException ex){
                    require("recycleRecoverOutcomeUnverified".equals(ex.result()),"typed ambiguous commit result: "+ex.result());rejected++;
                }
                require(gets.get()==1&&posts.get()==1,"no read or mutation replay");
            }
            System.out.printf("strict loopback valid=2 malformed_rejected=%d exactly_one_request=true%n",rejected);
            require(rejected==6,"all malformed replies rejected");
        } finally { server.stop(0); }
    }
}
