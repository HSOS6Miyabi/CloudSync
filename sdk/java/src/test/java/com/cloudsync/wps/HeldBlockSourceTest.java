package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;

public final class HeldBlockSourceTest {
    private static void require(boolean ok,String why){if(!ok)throw new AssertionError(why);}
    @FunctionalInterface interface Io { void run() throws IOException; }
    private static void rejects(Io f)throws IOException{
        try{f.run();}catch(IOException expected){return;}
        throw new AssertionError("invalid block state accepted");
    }
    public static void main(String[] args)throws Exception{
        var path=Files.createTempFile("own-held-block-", ".bin");
        byte[] data=new byte[96256];for(int i=0;i<data.length;i++)data[i]=(byte)(i*31);
        Files.write(path,data);
        try(var held=HeldUploadSource.open(path,HeldUploadSourceTest.attrs(path))){
            var sequence=held.blockSequence();
            rejects(()->sequence.part(1,10));
            rejects(()->sequence.part(0,0));
            rejects(()->sequence.part(0,Long.MAX_VALUE));
            rejects(()->held.publisher());
            var first=sequence.part(0,32768);
            rejects(()->sequence.part(32768,32768));
            rejects(()->sequence.accept(first));
            rejects(sequence::requireVerified);
            var body=first.publisher();
            require(body.contentLength()==32768,"exact bounded part size");
            var delivered=HeldUploadSourceTest.consume(body);
            require(!delivered.failed()&&delivered.bytes()==32768&&
                delivered.sha1().equals(Checksums.sha1Hex(Arrays.copyOfRange(data,0,32768))),"first exact delivered bytes");
            require(first.md5().equalsIgnoreCase(Checksums.md5Hex(Arrays.copyOfRange(data,0,32768))),"first MD5");
            require(HeldUploadSourceTest.consume(body).failed(),"part replay refused");
            sequence.accept(first);
            rejects(()->sequence.part(0,10));
            long offset=32768;
            while(offset<data.length){
                int len=(int)Math.min(32768,data.length-offset);
                var part=sequence.part(offset,len);
                var actual=HeldUploadSourceTest.consume(part.publisher());
                require(!actual.failed()&&actual.bytes()==len&&actual.sha1().equals(Checksums.sha1Hex(
                    Arrays.copyOfRange(data,(int)offset,(int)offset+len))),"next exact delivered bytes");
                sequence.accept(part);offset+=len;
            }
            sequence.requireVerified();
        }
        System.out.println("PASS sequential held blocks, exact lengths and MD5/SHA1, replay/out-of-order/incomplete/overflow refused");
    }
}