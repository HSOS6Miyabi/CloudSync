package com.cloudsync.wps.nio;

import com.sun.management.ThreadMXBean;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;

public final class WpsNioOwnedBufferBenchmark {
    private static volatile Wps365ByteChannel sink;
    private static Wps365ByteChannel construct(byte[] data,boolean owned){
        return owned ? Wps365ByteChannel.fromOwnedInitial(null,null,null,null,data,true,false,false,false,false)
                : new Wps365ByteChannel(null,null,null,null,data,true,false,false,false,false);
    }
    private static void require(boolean ok,String why){if(!ok)throw new AssertionError(why);}
    private static byte[] content(Wps365ByteChannel channel)throws Exception{
        var digest=MessageDigest.getInstance("SHA-256");
        var buf=ByteBuffer.allocate(64*1024);
        int n;
        while((n=channel.read(buf))!=-1){
            require(n>0,"progress");
            digest.update(buf.array(),0,n);buf.clear();
        }
        return digest.digest();
    }
    private static long[] measure(ThreadMXBean bean,long tid,byte[] data,boolean owned,byte[] expected)throws Exception{
        long bytes=bean.getThreadAllocatedBytes(tid),start=System.nanoTime();
        var channel=construct(data,owned);sink=channel;
        long nanos=System.nanoTime()-start,allocated=bean.getThreadAllocatedBytes(tid)-bytes;
        require(channel.size()==data.length&&channel.position()==0,"constructor state");
        require(Arrays.equals(content(channel),expected),"constructor bytes differ");
        channel.close();sink=null;return new long[]{allocated,nanos};
    }
    public static void main(String[] args)throws Exception{
        byte[] input=new byte[128];input[0]=7;
        var normal=construct(input,false);input[0]=99;
        var buf=ByteBuffer.allocate(1);
        require(normal.read(buf)==1&&buf.array()[0]==7,"legacy constructor defensive copy changed");
        normal.close();
        var empty=construct(new byte[0],true);
        require(empty.size()==0&&empty.read(ByteBuffer.allocate(1))==-1,"empty owned channel");empty.close();
        var small=construct(new byte[]{1,2,3},true);
        require(small.size()==3&&Arrays.equals(content(small),MessageDigest.getInstance("SHA-256").digest(new byte[]{1,2,3})),"small owned channel");
        small.close();
        ThreadMXBean bean=(ThreadMXBean)ManagementFactory.getThreadMXBean();
        require(bean.isThreadAllocatedMemorySupported(),"allocation counter unavailable");
        bean.setThreadAllocatedMemoryEnabled(true);
        long tid=Thread.currentThread().getId();
        for(int size:new int[]{8*1024*1024,24*1024*1024}){
            byte[] data=new byte[size];for(int i=0;i<data.length;i++)data[i]=(byte)(i*31);
            byte[] expected=MessageDigest.getInstance("SHA-256").digest(data);
            measure(bean,tid,data,false,expected);measure(bean,tid,data,true,expected);
            long[] oldBytes=new long[5],newBytes=new long[5],oldNs=new long[5],newNs=new long[5];
            for(int i=0;i<5;i++){
                long[] old,newer;
                if((i&1)==0){old=measure(bean,tid,data,false,expected);newer=measure(bean,tid,data,true,expected);}
                else{newer=measure(bean,tid,data,true,expected);old=measure(bean,tid,data,false,expected);}
                oldBytes[i]=old[0];oldNs[i]=old[1];newBytes[i]=newer[0];newNs[i]=newer[1];
            }
            Arrays.sort(oldBytes);Arrays.sort(newBytes);Arrays.sort(oldNs);Arrays.sort(newNs);
            require(oldBytes[2]-newBytes[2]>=size*9L/10,"expected full array allocation avoided");
            System.out.println("NIO owned initial bytes="+size+" legacyAllocated="+oldBytes[2]+" ownedAllocated="+newBytes[2]
                    +" legacyNs="+oldNs[2]+" ownedNs="+newNs[2]);
        }
    }
}
