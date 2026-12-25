// Detached synthetic test only. Requires explicit isolated benchmark owner.
package com.cloudsync.wps;

import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class MultipartSnapshotPublisherTest {
    private static volatile Object blackhole;
    private static final String BOUNDARY="----SyntheticMultipartSnapshot";
    private static final String FILENAME="synthetic-\"quoted\r\n-文件.bin";
    private static final Map<String,Object> FORM=new LinkedHashMap<>();
    static {
        FORM.put("token","synthetic-only");
        FORM.put("key\"quoted","中文-fixture");
        FORM.put("part",7);
    }
    private static void require(boolean ok,String what){if(!ok)throw new AssertionError(what);}
    private static Method method(String name)throws Exception{
        Method m=Wps365Client.class.getDeclaredMethod(name,Map.class,String.class,String.class,byte[].class,String.class);
        m.setAccessible(true);
        return m;
    }
    private static byte[] oldFrame(Method old,byte[] bytes)throws Exception{
        return (byte[])old.invoke(null,FORM,"file",FILENAME,bytes,BOUNDARY);
    }
    private static HttpRequest.BodyPublisher legacyPublisher(Method old,byte[] bytes)throws Exception{
        return HttpRequest.BodyPublishers.ofByteArray(oldFrame(old,bytes));
    }
    private static HttpRequest.BodyPublisher snapshotPublisher(Method next,byte[] bytes)throws Exception{
        return (HttpRequest.BodyPublisher)next.invoke(null,FORM,"file",FILENAME,bytes,BOUNDARY);
    }
    private static void checkExactPublisher(HttpRequest.BodyPublisher p,byte[] expected)throws Exception{
        require(p.contentLength()==expected.length,"multipart length differs");
        AtomicReference<Throwable> failure=new AtomicReference<>();
        CountDownLatch end=new CountDownLatch(1);
        int[] offset={0};
        p.subscribe(new Flow.Subscriber<ByteBuffer>(){
            private Flow.Subscription subscription;
            public void onSubscribe(Flow.Subscription s){subscription=s;s.request(Long.MAX_VALUE);}
            public void onNext(ByteBuffer item){
                try{
                    int n=item.remaining();
                    require(n<=expected.length-offset[0],"body exceeds expected length");
                    ByteBuffer want=ByteBuffer.wrap(expected,offset[0],n).slice();
                    require(item.duplicate().mismatch(want)==-1,"multipart exact byte differs at offset "+offset[0]);
                    offset[0]+=n;
                }catch(Throwable t){failure.set(t);subscription.cancel();end.countDown();}
            }
            public void onError(Throwable t){failure.set(t);end.countDown();}
            public void onComplete(){end.countDown();}
        });
        require(end.await(10,TimeUnit.SECONDS),"publisher did not complete");
        if(failure.get()!=null)throw new AssertionError("publisher failed",failure.get());
        require(offset[0]==expected.length,"multipart body length differs");
    }
    private static byte[] payload(int size){
        byte[] out=new byte[size];for(int i=0;i<size;i++)out[i]=(byte)((i*31L+7)%251);return out;
    }
    private static long median(long[] values){long[] copy=values.clone();Arrays.sort(copy);return copy[copy.length/2];}
    private static long[] sample(com.sun.management.ThreadMXBean meter,Method old,Method next,byte[] data,boolean optimized)throws Exception{
        long thread=Thread.currentThread().getId();
        long before=meter.getThreadAllocatedBytes(thread),start=System.nanoTime();
        blackhole=optimized?snapshotPublisher(next,data):legacyPublisher(old,data);
        long elapsed=System.nanoTime()-start,allocated=meter.getThreadAllocatedBytes(thread)-before;
        require(allocated>=0,"allocation counter unavailable");
        return new long[]{allocated,elapsed};
    }
    private static void benchmark(com.sun.management.ThreadMXBean meter,Method old,Method next,int size)throws Exception{
        byte[] source=payload(size),expected=oldFrame(old,source);
        HttpRequest.BodyPublisher snapshot=snapshotPublisher(next,source);
        // The old materialized multipart kept a private copy before send.
        // Mutating the caller array after construction must not alter the new publisher.
        source[0]^=1;
        checkExactPublisher(snapshot,expected);
        checkExactPublisher(snapshot,expected); // repeatable subscription, not actual HTTP retry.
        source[0]^=1;
        checkExactPublisher(legacyPublisher(old,source),expected);
        blackhole=null;
        for(int i=0;i<2;i++){sample(meter,old,next,source,false);sample(meter,old,next,source,true);}
        long[] oldAlloc=new long[5],newAlloc=new long[5],oldTime=new long[5],newTime=new long[5];
        for(int i=0;i<5;i++){
            // Alternate order to reduce systematic warm/cache bias.
            long[] a,b;
            if((i&1)==0){a=sample(meter,old,next,source,false);b=sample(meter,old,next,source,true);}
            else{b=sample(meter,old,next,source,true);a=sample(meter,old,next,source,false);}
            oldAlloc[i]=a[0];oldTime[i]=a[1];newAlloc[i]=b[0];newTime[i]=b[1];
        }
        long oldBytes=median(oldAlloc),newBytes=median(newAlloc);
        // Only allocation is asserted. CPU timing is reported, not a network or throughput claim.
        require(newBytes<=oldBytes-size/2,"expected at least half one payload of allocation saved");
        System.out.printf("synthetic_multipart_snapshot size=%d baseline_alloc=%d candidate_alloc=%d baseline_construct_median_ns=%d candidate_construct_median_ns=%d%n",
                size,oldBytes,newBytes,median(oldTime),median(newTime));
        blackhole=null;
    }
    public static void main(String[] args)throws Exception{
        require("1".equals(System.getenv("CS_SYNTHETIC_MULTIPART_BENCH")),"mandatory isolated synthetic benchmark flag");
        var base=ManagementFactory.getThreadMXBean();
        require(base instanceof com.sun.management.ThreadMXBean,"thread allocation counter unavailable");
        var meter=(com.sun.management.ThreadMXBean)base;
        require(meter.isThreadAllocatedMemorySupported(),"thread allocation counter unsupported");
        if(!meter.isThreadAllocatedMemoryEnabled())meter.setThreadAllocatedMemoryEnabled(true);
        Method old=method("buildMultipart"),next=method("snapshotMultipart");
        benchmark(meter,old,next,8*1024*1024);
        benchmark(meter,old,next,24*1024*1024);
        System.out.println("PASS exact multipart framing, private snapshot, repeatability and local allocation");
    }
}