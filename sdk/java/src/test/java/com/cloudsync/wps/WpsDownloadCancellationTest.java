package com.cloudsync.wps;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicBoolean;

public final class WpsDownloadCancellationTest {
    public static void main(String[] args) throws Exception {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127,0,0,1}),0),1);
        var requests = new AtomicInteger();
        server.createContext("/retry", e -> { try(e) {
            requests.incrementAndGet();
            e.sendResponseHeaders(503,-1);
        }});
        server.start();
        try {
            String base="http://127.0.0.1:"+server.getAddress().getPort();
            var client=new Wps365Client(Wps365Config.builder().cookie("synthetic_mock=only")
                .driveBase(base).accountBase(base).plusBase(base)
                .downloadTimeout(Duration.ofSeconds(2)).build());
            var error=new AtomicReference<Throwable>();
            var wasInterrupted=new AtomicBoolean();
            Thread t=new Thread(()->{try{client.downloadFromUrl(base+"/retry");}catch(Throwable e){error.set(e);}
                finally{wasInterrupted.set(Thread.currentThread().isInterrupted());}});
            t.start();
            long end=System.nanoTime()+Duration.ofSeconds(3).toNanos();
            boolean observed=false;
            while(t.isAlive()&&System.nanoTime()<end){
                for(var f:t.getStackTrace()) if(f.getClassName().equals("com.cloudsync.wps.Wps365Client")&&
                    f.getMethodName().equals("sleepQuietly")) observed=true;
                if(observed)break;
                Thread.sleep(1);
            }
            t.interrupt(); t.join(3000);
            if(!observed || t.isAlive() || requests.get()!=1 || !wasInterrupted.get() ||
                !(error.get() instanceof Wps365Exception) ||
                !"Interrupted while waiting to retry WPS download".equals(error.get().getMessage()))
                throw new AssertionError("download retry cancellation must terminate in the waiting stage, preserve the interrupt, and not issue another request");
            System.out.println("PASS observed retry wait, direct cancellation, preserved interrupt, exactly one loopback request");
        } finally {server.stop(0);}
    }
}