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
                                creates!=expectedCommit||server.storageRequests.get()!=expectedPut||accepted!=(expectedCommit==1)||blocked!=(expectedCommit==0))
                            throw new AssertionError("strict rapid branch or mutation count differs");
                    } finally { Files.deleteIfExists(input); }
                }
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
