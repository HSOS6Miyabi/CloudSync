package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.commons.codec.digest.Blake3;

/** One ordinary held local source; digest and request bytes read the same channel. */
final class HeldUploadSource implements AutoCloseable {
    // Hashing and HTTP body reads have independent bounded buffer sizes.
    // The read bound is a per-stream read, not a block or network packet size.
    private static final int HASH_BUFFER_BYTES = 256 * 1024;
    private static final long BODY_READ_BYTES = 64 * 1024L;
    private final Path path;
    private final BasicFileAttributes expected;
    private final FileChannel channel;
    private final Checksums.Digests digests;
    private final AtomicBoolean subscribed=new AtomicBoolean();
    private volatile boolean verified;

    static HeldUploadSource open(Path path,BasicFileAttributes attrs)throws IOException{
        return open(path,attrs,true,true);
    }
    static HeldUploadSource open(Path path,BasicFileAttributes attrs,boolean includeMd5)throws IOException{
        return open(path,attrs,includeMd5,true);
    }
    static HeldUploadSource open(Path path,BasicFileAttributes attrs,boolean includeMd5,boolean includeSha256)throws IOException{
        if(!supportsIdentity(attrs))throw new IOException("Upload source identity unavailable");
        // Windows public JDK extension supplies actual deny-write/delete
        // sharing on this held channel even when BasicFileAttributes.fileKey
        // is unavailable. Unsupported options fail closed, never reopen.
        FileChannel channel=windows()
                ?FileChannel.open(path,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS,
                    com.sun.nio.file.ExtendedOpenOption.NOSHARE_WRITE,com.sun.nio.file.ExtendedOpenOption.NOSHARE_DELETE)
                :FileChannel.open(path,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS);
        try{return new HeldUploadSource(path,attrs,channel,includeMd5,includeSha256);}
        catch(IOException|RuntimeException e){channel.close();throw e;}
    }
    private HeldUploadSource(Path path,BasicFileAttributes expected,FileChannel channel,boolean includeMd5,boolean includeSha256)throws IOException{
        this.path=path;this.expected=expected;this.channel=channel;
        recheck();
        MessageDigest md5=includeMd5?digest("MD5"):null,sha1=digest("SHA-1"),sha256=includeSha256?digest("SHA-256"):null;
        Blake3 blake3=Blake3.initHash();
        ByteBuffer buffer=ByteBuffer.allocate(HASH_BUFFER_BYTES);long offset=0;
        while(offset<expected.size()){
            buffer.clear();buffer.limit((int)Math.min(buffer.capacity(),expected.size()-offset));
            int count=channel.read(buffer,offset);
            if(count<=0)throw new IOException("Held upload source ended during hashing");
            offset+=count;buffer.flip();
            // Each MessageDigest advances its input buffer position. Keep MD5
            // conditional because it is only needed by rapid lookup. BLAKE3
            // is the local byte-integrity identity for later body verification.
            if(md5!=null)md5.update(buffer.asReadOnlyBuffer());
            sha1.update(buffer.asReadOnlyBuffer());if(sha256!=null)sha256.update(buffer.asReadOnlyBuffer());
            blake3.update(buffer.array(),buffer.arrayOffset(),buffer.limit());
        }
        recheck();
        this.digests=new Checksums.Digests(md5==null?"":Checksums.hex(md5.digest()),Checksums.hex(sha1.digest()),
                sha256==null?"":Checksums.hex(sha256.digest()),finish(blake3));
    }
    static boolean windows(){return System.getProperty("os.name","").startsWith("Windows");}
    static boolean supportsIdentity(BasicFileAttributes attrs){
        return attrs.isRegularFile()&&attrs.size()>0&&(windows()||attrs.fileKey()!=null);
    }
    private static MessageDigest digest(String algorithm){
        try{return MessageDigest.getInstance(algorithm);}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException("JDK missing required digest",e);}
    }
    private static String finish(Blake3 blake3){byte[] out=new byte[32];blake3.doFinalize(out);return Checksums.hex(out);}
    long size(){return expected.size();}
    Checksums.Digests digests(){return digests;}
    void recheck()throws IOException{
        BasicFileAttributes now=Files.readAttributes(path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!now.isRegularFile()||(expected.fileKey()!=null&&!Objects.equals(expected.fileKey(),now.fileKey()))||now.size()!=expected.size()||
                !Objects.equals(expected.lastModifiedTime(),now.lastModifiedTime())||channel.size()!=expected.size())
            throw new IOException("Held upload source identity or size changed");
    }
    HttpRequest.BodyPublisher publisher()throws IOException{
        recheck();
        if(subscribed.get())throw new IOException("Held source already assigned");
        var stream=HttpRequest.BodyPublishers.ofInputStream(()->{
            if(!subscribed.compareAndSet(false,true))return null; // never replay the same held source
            return new InputStream(){
                private long offset;
                private final Blake3 sent=Blake3.initHash();
                private boolean closed;
                @Override public int read()throws IOException{
                    byte[] one=new byte[1];int n=read(one,0,1);return n<0?-1:one[0]&255;
                }
                @Override public int read(byte[] dst,int start,int length)throws IOException{
                    Objects.checkFromIndexSize(start,length,dst.length);
                    if(closed)throw new IOException("Held upload stream closed");
                    if(length==0)return 0;
                    if(offset==size())return -1;
                    int requested=(int)Math.min(Math.min(length,BODY_READ_BYTES),size()-offset);
                    int n=channel.read(ByteBuffer.wrap(dst,start,requested),offset);
                    if(n<=0)throw new IOException("Held upload stream ended early");
                    sent.update(dst,start,n);offset+=n;
                    if(offset==size()){
                        if(!finish(sent).equalsIgnoreCase(digests.blake3()))
                            throw new IOException("Held upload bytes changed before commit");
                        recheck();
                        // Local transmitted-body verification only. The caller
                        // still checks the provider receipt before committing.
                        verified=true;
                    }
                    return n;
                }
                @Override public void close(){closed=true;}
            };
        });
        return HttpRequest.BodyPublishers.fromPublisher(stream,size());
    }
    void requireVerified()throws IOException{
        if(!verified)throw new IOException("Held upload was not fully verified");
        recheck();
    }
    BlockSequence blockSequence()throws IOException{
        recheck();
        if(!subscribed.compareAndSet(false,true))throw new IOException("Held source already assigned");
        return new BlockSequence();
    }
    final class BlockSequence{
        private final Blake3 whole=Blake3.initHash();
        private final ByteBuffer hashBuffer=ByteBuffer.allocate(HASH_BUFFER_BYTES);
        private long next;
        // Exactly one numbered part can be pending. The whole SHA-1 is
        // updated in body order, so parallel or replayed subscriptions here
        // would corrupt the verification and must not be enabled implicitly.
        private BlockPart pending;
        BlockPart part(long offset,long length)throws IOException{
            if(pending!=null||offset!=next||length<=0||length>size()-offset)
                throw new IOException("Invalid held block order or range");
            recheck();
            MessageDigest md5=digest("MD5");
            long read=0;
            while(read<length){
                if(Thread.currentThread().isInterrupted())throw new IOException("Held block hashing interrupted");
                hashBuffer.clear();hashBuffer.limit((int)Math.min(hashBuffer.capacity(),length-read));
                int n=channel.read(hashBuffer,offset+read);
                if(n<=0)throw new IOException("Held block ended while hashing");
                read+=n;hashBuffer.flip();md5.update(hashBuffer);
            }
            recheck();
            pending=new BlockPart(offset,length,Checksums.hex(md5.digest()));
            return pending;
        }
        final class BlockPart{
            private final long offset,length;
            private final String md5;
            private final AtomicBoolean used=new AtomicBoolean();
            private volatile boolean verified;
            BlockPart(long offset,long length,String md5){this.offset=offset;this.length=length;this.md5=md5;}
            String md5(){return md5;}
            HttpRequest.BodyPublisher publisher()throws IOException{
                recheck();
                var body=HttpRequest.BodyPublishers.ofInputStream(()->{
                    if(!used.compareAndSet(false,true))return null;
                    return new InputStream(){
                        private final MessageDigest sent=digest("MD5");
                        private long read;
                        private boolean closed;
                        @Override public int read()throws IOException{
                            byte[] one=new byte[1];int n=read(one,0,1);return n<0?-1:one[0]&255;
                        }
                        @Override public int read(byte[] dst,int start,int count)throws IOException{
                            Objects.checkFromIndexSize(start,count,dst.length);
                            if(closed)throw new IOException("Held block stream closed");
                            if(count==0)return 0;
                            if(read==length)return -1;
                            int requested=(int)Math.min(Math.min(count,BODY_READ_BYTES),length-read);
                            int n=channel.read(ByteBuffer.wrap(dst,start,requested),offset+read);
                            if(n<=0)throw new IOException("Held block ended during upload");
                            sent.update(dst,start,n);whole.update(dst,start,n);read+=n;
                            if(read==length){
                                if(!Checksums.hex(sent.digest()).equalsIgnoreCase(md5))
                                    throw new IOException("Held block bytes changed before merge");
                                recheck();verified=true;
                            }
                            return n;
                        }
                        @Override public void close(){closed=true;}
                    };
                });
                return HttpRequest.BodyPublishers.fromPublisher(body,length);
            }
        }
        // Advance only after the caller accepted the matching part receipt.
        // The body-side digest alone cannot acknowledge remote storage.
        void accept(BlockPart part)throws IOException{
            if(part!=pending||!part.verified)throw new IOException("Held block was not fully verified");
            recheck();next+=part.length;pending=null;
        }
        void requireVerified()throws IOException{
            if(pending!=null||next!=size()||!finish(whole).equalsIgnoreCase(digests.blake3()))
                throw new IOException("Held block sequence did not match original bytes");
            recheck();
        }
    }
    @Override public void close()throws IOException{channel.close();}
}
