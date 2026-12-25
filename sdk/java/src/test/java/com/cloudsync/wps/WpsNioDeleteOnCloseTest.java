package com.cloudsync.wps;

import com.cloudsync.wps.nio.Wps365FileSystems;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.nio.ByteBuffer;
import java.io.IOException;
import java.util.Set;

/** Actual old NIO behavior against an owned loopback mock only. */
public final class WpsNioDeleteOnCloseTest {
    static void require(boolean ok,String why){if(!ok)throw new AssertionError(why);}
    public static void main(String[] args)throws Exception{
        try(var srv=new MockWpsServer()){
            var cfg=srv.config().toBuilder().groupId(MockWpsServer.TEAM_GROUP).build();
            try(var fs=Wps365FileSystems.installDefault(cfg)){
                var old=fs.getPath("/owned-doc-old.bin");
                Files.writeString(old,"old");
                var read=Files.newByteChannel(old,Set.of(StandardOpenOption.READ,StandardOpenOption.DELETE_ON_CLOSE));
                require(read.read(ByteBuffer.allocate(3))==3,"legacy read opens");
                boolean denied=false;
                try{read.close();}catch(IOException expected){denied=true;}
                require(denied&&Files.exists(old),"legacy read-only close rejects and retains file");
                try(var w=Files.newByteChannel(old,Set.of(StandardOpenOption.WRITE,StandardOpenOption.DELETE_ON_CLOSE))){}
                require(!Files.exists(old),"legacy writable close deletes opened exact object");
                var fresh=fs.getPath("/owned-doc-new.bin");
                try(var w=Files.newByteChannel(fresh,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,StandardOpenOption.DELETE_ON_CLOSE))){
                    w.write(ByteBuffer.wrap(new byte[]{1,2,3}));
                }
                require(!Files.exists(fresh),"legacy created/uploaded object removed on close");
                var replaced=fs.getPath("/owned-replaced.bin");
                Files.writeString(replaced,"first");
                var hold=Files.newByteChannel(replaced,Set.of(StandardOpenOption.WRITE,StandardOpenOption.DELETE_ON_CLOSE));
                Files.delete(replaced); Files.writeString(replaced,"replacement");
                try{hold.close();}catch(IOException missingOld){/* the original object may already be absent */}
                require("replacement".equals(Files.readString(replaced)),"different replacement ID is not deleted");
            }
        }
        System.out.println("PASS legacy writable/create delete-on-close, readonly close error, different-ID replacement retained");
    }
}
