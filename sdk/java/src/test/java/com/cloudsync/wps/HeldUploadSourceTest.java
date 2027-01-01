package com.cloudsync.wps;
import com.cloudsync.wps.internal.Checksums;
import java.io.IOException;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.security.MessageDigest;
public final class HeldUploadSourceTest {
    static void require(boolean ok,String msg){if(!ok)throw new AssertionError(msg);}
    record Delivery(long bytes,String sha1,boolean failed){}
    static Delivery consume(HttpRequest.BodyPublisher body)throws Exception{
        CompletableFuture<Delivery> future=new CompletableFuture<>();
        var digest=MessageDigest.getInstance("SHA-1");
        body.subscribe(new Flow.Subscriber<ByteBuffer>(){
            long count;
            public void onSubscribe(Flow.Subscription s){s.request(Long.MAX_VALUE);}
            public void onNext(ByteBuffer b){count+=b.remaining();digest.update(b.asReadOnlyBuffer());}
            public void onError(Throwable t){future.complete(new Delivery(count,Checksums.hex(digest.digest()),true));}
            public void onComplete(){future.complete(new Delivery(count,Checksums.hex(digest.digest()),false));}
        });
        return future.get(10,TimeUnit.SECONDS);
    }
    static BasicFileAttributes attrs(Path p)throws IOException{return Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);}
    public static void main(String[] args)throws Exception{
        // The hex mapping is a public wire-format helper. Cover every byte,
        // including negative signed Java bytes, and the empty input.
        byte[] alphabet = new byte[256];
        for(int i=0;i<alphabet.length;i++)alphabet[i]=(byte)i;
        require(Checksums.hex(alphabet).equals(java.util.HexFormat.of().formatHex(alphabet)),"all-byte lowercase hex");
        require(Checksums.hex(new byte[0]).equals(""),"empty hex");
        Path p=Files.createTempFile("owned-held-source-test-", ".bin");
        Path cleanupPath=p;
        try {
            byte[] original=new byte[96256];for(int i=0;i<original.length;i++)original[i]=(byte)(i*31);
            Files.write(p,original);var before=attrs(p);require(HeldUploadSource.supportsIdentity(before),"ordinary local held identity support");
            try(HeldUploadSource held=HeldUploadSource.open(p,before)){
                require(held.digests().sha1().equals(Checksums.sha1Hex(original)),"same held hash");
                var publisher=held.publisher();require(publisher.contentLength()==original.length,"exact length");
                var outcome=consume(publisher);require(!outcome.failed&&outcome.bytes==original.length&&outcome.sha1.equals(Checksums.sha1Hex(original)),"actual delivered bytes");
                held.requireVerified();require(consume(publisher).failed,"second subscription refused");
                if(HeldUploadSource.windows()){
                    boolean writeDenied=false,renameDenied=false;
                    try{Files.write(p,new byte[]{1,2,3});}catch(java.nio.file.FileSystemException expected){writeDenied=true;}
                    try{cleanupPath=Files.move(p,p.resolveSibling(p.getFileName()+".rename-probe"));}catch(java.nio.file.FileSystemException expected){renameDenied=true;}
                    require(writeDenied&&renameDenied,"actual Windows held sharing denies writer and rename");
                }
            }
            // Windows holds deny-write/delete, so an ordinary writer cannot
            // perform the same-metadata mutation. Other supported platforms
            // exercise the transmitted SHA-1 mismatch branch independently.
            if(!HeldUploadSource.windows()){
            Files.write(p,original);before=attrs(p);
            try(HeldUploadSource held=HeldUploadSource.open(p,before)){
                byte[] changed=original.clone();changed[0]^=127;Files.write(p,changed);
                Files.setLastModifiedTime(p,before.lastModifiedTime());var after=attrs(p);
                require(after.size()==before.size()&&after.fileKey().equals(before.fileKey())&&after.lastModifiedTime().equals(before.lastModifiedTime()),"same-size/time mutation fixture");
                var outcome=consume(held.publisher());require(outcome.failed,"changed sent bytes rejected even with same metadata");
                try{held.requireVerified();throw new AssertionError("changed bytes verified");}catch(IOException expected){}
            }
            }
        } finally {
            // Only the generated fixture (or its actual moved destination).
            Files.deleteIfExists(cleanupPath);
        }
        System.out.println("PASS held source same-channel bytes, length, replay refusal, platform identity protection");
    }
}