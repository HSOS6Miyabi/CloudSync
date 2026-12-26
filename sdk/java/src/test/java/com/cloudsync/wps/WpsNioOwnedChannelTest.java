package com.cloudsync.wps;

import com.cloudsync.wps.nio.Wps365FileSystems;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.NonWritableChannelException;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Set;

/** The actual provider path with initial source >=32, owned loopback only. */
public final class WpsNioOwnedChannelTest {
    private static void require(boolean ok,String why){if(!ok)throw new AssertionError(why);}
    public static void main(String[] args)throws Exception{
        byte[] original=new byte[128];
        for(int i=0;i<original.length;i++)original[i]=(byte)(i+1);
        try(var server=new MockWpsServer()){
            var config=server.config().toBuilder().groupId(MockWpsServer.TEAM_GROUP).build();
            try(var fs=Wps365FileSystems.installDefault(config)){
                var path=fs.getPath("/own-large-channel.bin");
                Files.write(path,original);
                int before=server.commitCalls.get();
                try(var old=Files.newByteChannel(path,StandardOpenOption.READ)){
                    require(old.size()==128&&old.position()==0,"large source shape");
                    try{old.write(ByteBuffer.wrap(new byte[]{5}));throw new AssertionError("readonly write accepted");}
                    catch(NonWritableChannelException expected){}
                    try(var edit=Files.newByteChannel(path,StandardOpenOption.READ,StandardOpenOption.WRITE)){
                        edit.truncate(40);edit.position(80);
                        require(edit.write(ByteBuffer.wrap(new byte[]{9,8,7}))==3,"exact sparse write");
                        require(edit.size()==83&&edit.position()==83,"written channel shape");
                    }
                    require(server.commitCalls.get()==before+1,"one close commit");
                    var previous=ByteBuffer.allocate(original.length);
                    while(previous.hasRemaining()){
                        require(old.read(previous)>0,"old snapshot ended early");
                    }
                    require(Arrays.equals(original,previous.array()),"other open channel snapshot was modified");
                    require(old.read(ByteBuffer.allocate(1))==-1,"old snapshot EOF");
                }
                var expect=Arrays.copyOf(original,83);
                Arrays.fill(expect,40,80,(byte)0);
                expect[80]=9;expect[81]=8;expect[82]=7;
                require(Arrays.equals(expect,Files.readAllBytes(path)),"sparse rewrite bytes differ");
                var ro=Files.newByteChannel(path,Set.of(StandardOpenOption.READ,StandardOpenOption.DELETE_ON_CLOSE));
                require(ro.size()==83,"large read-only delete case");
                try{ro.close();throw new AssertionError("readonly DELETE_ON_CLOSE accepted");}
                catch(IOException expected){}
                require(Files.exists(path)&&!ro.isOpen(),"readonly deletion changed source");
                try{ro.read(ByteBuffer.allocate(1));throw new AssertionError("closed read accepted");}
                catch(ClosedChannelException expected){}
                try(var writable=Files.newByteChannel(path,Set.of(StandardOpenOption.WRITE,StandardOpenOption.DELETE_ON_CLOSE))){
                    require(writable.size()==83,"large writable delete case");
                }
                require(!Files.exists(path),"legacy writable close deletion changed");
                var replacement=fs.getPath("/own-large-replacement.bin");
                Files.write(replacement,original);
                var hold=Files.newByteChannel(replacement,Set.of(StandardOpenOption.WRITE,StandardOpenOption.DELETE_ON_CLOSE));
                Files.delete(replacement);
                byte[] different=new byte[128];Arrays.fill(different,(byte)77);
                Files.write(replacement,different);
                try{hold.close();}catch(IOException missingOld){/* old object may already be absent */}
                require(Arrays.equals(different,Files.readAllBytes(replacement)),"different replacement ID lost");
            }
        }
        System.out.println("PASS Java NIO owned large read/write snapshot,sparse,readonly/writable close,replacement identity");
    }
}
