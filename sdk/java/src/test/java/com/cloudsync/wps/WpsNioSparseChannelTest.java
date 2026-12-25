package com.cloudsync.wps;
import com.cloudsync.wps.nio.Wps365FileSystems;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.io.IOException;
import java.util.Arrays;
public final class WpsNioSparseChannelTest {
    private static void require(boolean ok,String label){if(!ok)throw new AssertionError(label);}
    public static void main(String[] args)throws Exception {
        try(MockWpsServer server=new MockWpsServer()){
            var config=server.config().toBuilder().groupId(MockWpsServer.TEAM_GROUP).build();
            try(var fs=Wps365FileSystems.installDefault(config)){
                var path=fs.getPath("/sparse-existing.bin");
                Files.write(path,new byte[]{1,2,3,4,5,6});
                try(SeekableByteChannel channel=Files.newByteChannel(path,StandardOpenOption.READ,StandardOpenOption.WRITE)){
                    channel.truncate(2);channel.position(5);
                    require(channel.write(ByteBuffer.wrap(new byte[]{9}))==1,"exact write length");
                    require(channel.size()==6&&channel.position()==6,"size and position");
                }
                require(Arrays.equals(Files.readAllBytes(path),new byte[]{1,2,0,0,0,9}),"truncate then sparse write must zero old tail");
                var fresh=fs.getPath("/sparse-fresh.bin");
                try(SeekableByteChannel channel=Files.newByteChannel(fresh,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
                    channel.position(3);channel.write(ByteBuffer.wrap(new byte[]{7}));
                }
                require(Arrays.equals(Files.readAllBytes(fresh),new byte[]{0,0,0,7}),"fresh sparse write zero gap");
                try(SeekableByteChannel channel=Files.newByteChannel(path,StandardOpenOption.READ,StandardOpenOption.WRITE)){
                    long original=channel.size();
                    channel.position(Integer.MAX_VALUE);
                    ByteBuffer two=ByteBuffer.wrap(new byte[]{1,2});
                    try{channel.write(two);throw new AssertionError("overflow write accepted");}catch(IOException expected){}
                    require(two.position()==0&&channel.position()==Integer.MAX_VALUE&&channel.size()==original,"overflow refusal leaves buffer/channel unchanged");
                    channel.position(Integer.MAX_VALUE-8L);
                    ByteBuffer one=ByteBuffer.wrap(new byte[]{1});
                    try{channel.write(one);throw new AssertionError("array-bound write accepted");}catch(IOException expected){}
                    require(one.position()==0&&channel.size()==original,"array bound fails before allocation");
                }
                require(Arrays.equals(Files.readAllBytes(path),new byte[]{1,2,0,0,0,9}),"failed writes never alter remote bytes");
            }
        }
        System.out.println("PASS Java NIO sparse/overflow contract");
    }
}