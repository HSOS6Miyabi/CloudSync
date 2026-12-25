package com.cloudsync.wps;

import com.cloudsync.wps.internal.Checksums;
import com.cloudsync.wps.model.WpsFile;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

public final class WpsMetadataAtomicTest {
    private static void require(boolean value,String why){if(!value)throw new AssertionError(why);}
    private static void rejects(Runnable action){
        try{action.run();}catch(Wps365Exception expected){return;}
        throw new AssertionError("unqualified metadata or write was accepted");
    }
    private static Map<String,Object> metadata(WpsFile f){
        var m=new LinkedHashMap<String,Object>();
        m.put("fileid",Long.toString(f.id()));m.put("groupid",Long.toString(f.groupId()));
        m.put("parentid",Long.toString(f.parentId()));m.put("fver",Long.toString(f.fver()));
        m.put("fname",f.name());m.put("fsize",f.size());m.put("fsha",f.sha1());
        m.put("ftype","file");m.put("deleted",false);return m;
    }
    public static void main(String[] args)throws Exception{
        byte[] original={1,2,3,4}, updated={5,6,7,8};
        WpsFile f=new WpsFile(7,9,0,"owned.bin",4,"file",1,1,2,Checksums.sha1Hex(original),false);
        var m=metadata(f);
        WpsResponseContracts.metadataIdentity(m,7);
        rejects(()->WpsResponseContracts.metadataIdentity(m,8));
        for(var bad:Map.of("fileid","-1","groupid","10","parentid","1","fver","3","fname","renamed.bin",
                "fsize",5,"fsha",Checksums.sha1Hex(updated),"ftype","shortcut","deleted",true).entrySet()){
            var changed=new LinkedHashMap<>(m);changed.put(bad.getKey(),bad.getValue());
            rejects(()->WpsResponseContracts.verifyUpdate(changed,f));
        }
        var alias=new LinkedHashMap<>(m);alias.put("id",8);
        rejects(()->WpsResponseContracts.metadataIdentity(alias,7));
        var absent=new LinkedHashMap<>(m);absent.remove("deleted");
        rejects(()->WpsResponseContracts.verifyUpdate(absent,f));
        WpsResponseContracts.admitUpdate(9,0,"owned.bin",f);
        rejects(()->WpsResponseContracts.admitUpdate(10,0,"owned.bin",f));
        rejects(()->WpsResponseContracts.admitUpdate(9,1,"owned.bin",f));
        rejects(()->WpsResponseContracts.admitUpdate(9,0,"renamed.bin",f));
        WpsResponseContracts.verifyUpdate(m,f);
        Wps365Client.verifyDownloadedBytes(f,original);
        rejects(()->Wps365Client.verifyDownloadedBytes(f,updated));

        var dir=Files.createTempDirectory("owned-wps-atomic-");
        var out=dir.resolve("output.bin");
        Files.write(out,original);
        Wps365Client.writeAtomically(out,updated);
        require(Arrays.equals(Files.readAllBytes(out),updated),"intentional replace succeeded");
        var attempts=new java.util.concurrent.atomic.AtomicInteger();
        Wps365Client.writeAtomically(out,original,(from,to,options)->{
            int attempt=attempts.incrementAndGet();
            require(Arrays.asList(options).contains(java.nio.file.StandardCopyOption.REPLACE_EXISTING),"replace option required");
            if(attempt==1){
                require(Arrays.asList(options).contains(java.nio.file.StandardCopyOption.ATOMIC_MOVE),"atomic first");
                throw new java.nio.file.AtomicMoveNotSupportedException(from.toString(),to.toString(),"synthetic unsupported move");
            }
            require(attempt==2&&!Arrays.asList(options).contains(java.nio.file.StandardCopyOption.ATOMIC_MOVE),"legacy fallback once");
            return Files.move(from,to,options);
        });
        require(attempts.get()==2&&Arrays.equals(Files.readAllBytes(out),original),"legacy unsupported-atomic fallback publishes exact bytes");
        attempts.set(0);
        rejects(()->Wps365Client.writeAtomically(out,updated,(from,to,options)->{
            attempts.incrementAndGet(); throw new java.io.IOException("synthetic generic I/O failure");
        }));
        require(attempts.get()==1&&Arrays.equals(Files.readAllBytes(out),original),"generic failure must not replay replacement");
        var blocked=Files.createDirectory(dir.resolve("blocked"));
        Files.write(blocked.resolve("keep.bin"),original);
        rejects(()->Wps365Client.writeAtomically(blocked,updated));
        require(Arrays.equals(Files.readAllBytes(blocked.resolve("keep.bin")),original),"blocked replacement preserves existing directory");
        try(var files=Files.list(dir)){require(files.noneMatch(p->p.getFileName().toString().contains(".wps-tmp-")),"no owned temp residue");}
        try(var server=new MockWpsServer()){
            var client=new Wps365Client(server.config());
            client.authenticate();
            long group=MockWpsServer.TEAM_GROUP;
            var file=client.uploadFile(group,0,"own-witness.bin",original);
            client.downloadFileVerified(group,file.id(),out);
            require(Arrays.equals(Files.readAllBytes(out),original),"strict Path download verified actual metadata and bytes");
            server.denyMetadata=true;
            client.downloadFile(group,file.id(),out);
            require(Arrays.equals(Files.readAllBytes(out),original),"legacy download-only permission Path still works");
            rejects(()->client.downloadFileVerified(group,file.id(),out));
            require(Arrays.equals(Files.readAllBytes(out),original),"strict denial retains previous output");
        }
        System.out.println("PASS metadata identity/alias/scope/live/version/size/hash, wrong bytes refused, atomic replacement and blocked target cleanup, actual Path readback");
    }
}