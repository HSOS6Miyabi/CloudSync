package com.cloudsync.wps;

import java.nio.file.Files;
import java.util.Arrays;

public final class WpsStrictRapidUploadTest {
    public static void main(String[] args)throws Exception {
        byte[] bytes={2,4,6,8};
        for(boolean held:new boolean[]{false,true}){
            for(int fault:new int[]{0,1,2,3,401,503,-1}){
                try(var server=new MockWpsServer()){
                    if(fault==-1)server.seedRapid(bytes);else server.rapidLookupFault=fault;
                    var client=new Wps365Client(server.config());client.authenticate();
                    var input=Files.createTempFile("own-java-rapid-fixture-",".bin");
                    try{
                        Files.write(input,bytes);
                        boolean accepted=false,blocked=false;
                        try{
                            var file=held?client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-rapid-fixture.bin",input)
                                    :client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-rapid-fixture.bin",bytes);
                            if(!Arrays.equals(bytes,server.content(file.id())))throw new AssertionError("fixture bytes differ");
                            accepted=true;
                        } catch(WpsApiException e){blocked="rapidLookupUnverified".equals(e.result());}
                        int expectedCommit=(fault==0||fault==-1)?1:0;
                        int expectedPut=fault==0?1:0;
                        long creates=server.requestLog().stream().filter(x->x.equals("PUT /api/v5/files/upload/create_update")).count();
                        if(server.rapidLookups.get()!=1||server.commitCalls.get()!=expectedCommit||
                                creates!=expectedCommit||server.rapidContextTickets.get()!=expectedCommit||server.storageRequests.get()!=expectedPut||accepted!=(expectedCommit==1)||blocked!=(expectedCommit==0))
                            throw new AssertionError("strict rapid branch or mutation count differs");
                    } finally { Files.deleteIfExists(input); }
                }
            }
        }
        // Explicit opt out does not affect the legacy default or public probe.
        for(boolean held:new boolean[]{false,true}){
            for(boolean block:new boolean[]{false,true}){
                byte[] data=block?new byte[]{0,1,2,3,4,5,6,7,8,9}:bytes;
                try(var server=new MockWpsServer()){
                    server.seedRapid(data);
                    var config=server.config().toBuilder().blockThresholdBytes(10).blockPartSize(4).build();
                    var client=new Wps365Client(config,false);client.authenticate();
                    var input=Files.createTempFile("own-java-rapid-disabled-",".bin");
                    try{
                        Files.write(input,data);
                        var file=held?client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-disabled.bin",input)
                                :client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-disabled.bin",data);
                        if(!Arrays.equals(data,server.content(file.id())) ||
                                server.rapidLookups.get()!=0 || server.rapidContextTickets.get()!=0 ||
                                server.blockMerges.get()!=(block?1:0) || server.rawPutUploads.get()!=(block?0:1) ||
                                server.storageRequestsHadCookie())throw new AssertionError("disabled rapid ordinary transfer differs");
                        if(!block && server.commitCalls.get()!=1)throw new AssertionError("disabled direct commit count");
                    }finally{Files.deleteIfExists(input);}
                }
            }
        }
        try(var server=new MockWpsServer()){
            server.seedRapid(bytes);
            var client=new Wps365Client(server.config(),false);client.authenticate();
            client.rapidUploadLookup(4,"dummy","dummy","dummy");
            if(server.rapidLookups.get()!=1||server.commitCalls.get()!=0||server.storageRequests.get()!=0)
                throw new AssertionError("disabled client changed explicit public lookup");
        }
        // Old constructor stays rapid-enabled for both sources, including
        // explicit misses followed by the existing ordinary block route.
        for(boolean held:new boolean[]{false,true}){
            byte[] data={0,1,2,3,4,5,6,7,8,9};
            try(var server=new MockWpsServer()){
                var config=server.config().toBuilder().blockThresholdBytes(10).blockPartSize(4).build();
                var client=new Wps365Client(config);client.authenticate();
                var input=Files.createTempFile("own-java-legacy-block-",".bin");
                try{
                    Files.write(input,data);
                    var file=held?client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-legacy-block.bin",input)
                            :client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-legacy-block.bin",data);
                    if(!Arrays.equals(data,server.content(file.id()))||server.rapidLookups.get()!=1||
                            server.blockMerges.get()!=1||server.rawPutUploads.get()!=0||server.storageRequestsHadCookie())
                        throw new AssertionError("legacy constructor block route changed");
                }finally{Files.deleteIfExists(input);}
            }
        }
        // Explicit true has the same cached-hit result as the legacy constructor.
        try(var server=new MockWpsServer()){
            server.seedRapid(bytes);
            var client=new Wps365Client(server.config(),true);client.authenticate();
            var file=client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-explicit-enabled.bin",bytes);
            if(!Arrays.equals(bytes,server.content(file.id()))||server.rapidLookups.get()!=1||
                    server.rapidContextTickets.get()!=1||server.commitCalls.get()!=1||server.storageRequests.get()!=0)
                throw new AssertionError("explicit true differs from default");
        }
        // Real byte-array multipart update through the already optimized
        // snapshot publisher, both legacy default and explicit opt-out.
        for(boolean enabled:new boolean[]{true,false}){
            try(var server=new MockWpsServer()){
                var client=enabled?new Wps365Client(server.config()):new Wps365Client(server.config(),false);
                client.authenticate();
                var first=client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-merged-update.bin",bytes);
                byte[] updated={9,7,5,3,1};
                var second=client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-merged-update.bin",updated);
                if(first.id()!=second.id()||second.fver()<=first.fver()||!Arrays.equals(updated,server.content(second.id()))||
                        server.rapidLookups.get()!=(enabled?1:0)||server.rapidContextTickets.get()!=(enabled?1:0)||
                        server.rawPutUploads.get()!=1||server.multipartUploads.get()!=1||
                        server.commitCalls.get()!=2||server.storageRequestsHadCookie())
                    throw new AssertionError("merged rapid setting/multipart update changed");
            }
        }
        // Public Optional probe explicitly retains historical best-effort contract.
        try(var server=new MockWpsServer()){
            server.rapidLookupFault=503;
            var client=new Wps365Client(server.config());client.authenticate();
            if(client.rapidUploadLookup(4,"dummy","dummy","dummy").isPresent())throw new AssertionError("public probe changed");
            if(server.commitCalls.get()!=0||server.storageRequests.get()!=0)throw new AssertionError("public probe mutated");
        }
    }
}
