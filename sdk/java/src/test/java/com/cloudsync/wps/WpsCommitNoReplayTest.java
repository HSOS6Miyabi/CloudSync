package com.cloudsync.wps;

import java.util.Arrays;

public final class WpsCommitNoReplayTest {
    public static void main(String[] args)throws Exception {
        int bad=0;
        for(int status:new int[]{503,429,307,401}){
            try(var server=new MockWpsServer()){
                server.failFirstCommitAfterMutationStatus=status;
                var cfg=server.config().toBuilder().retryBaseMillis(0).maxTransientRetries(2).build();
                var client=new Wps365Client(cfg);client.authenticate();
                long group=MockWpsServer.TEAM_GROUP;
                byte[] bytes={1,3,5,7};
                boolean unknown=false;
                try{client.uploadFile(group,0,"own-commit-test.bin",bytes);}
                catch(WpsApiException e){unknown="commitOutcomeUnverified".equals(e.result())&&e.httpStatus()==status;}
                var observed=client.findChild(group,0,"own-commit-test.bin").orElseThrow();
                boolean exact=Arrays.equals(bytes,server.content(observed.id()));
                int calls=server.commitCalls.get();
                System.out.printf("status=%d commits=%d observedVersion=%d bytesMatch=%s unknown=%s%n",status,calls,observed.fver(),exact,unknown);
                if(calls!=1||observed.fver()!=1||!exact||!unknown)bad++;
            }
        }
        try(var server=new MockWpsServer()){
            server.holdFirstCommitAfterMutation=true;
            var client=new Wps365Client(server.config());client.authenticate();
            var failure=new java.util.concurrent.atomic.AtomicReference<Throwable>();
            var interrupted=new java.util.concurrent.atomic.AtomicBoolean();
            long group=MockWpsServer.TEAM_GROUP;
            byte[] bytes={2,4,6,8};
            Thread t=new Thread(()->{
                try{client.uploadFile(group,0,"own-interrupted-commit.bin",bytes);}
                catch(Throwable e){failure.set(e);}
                finally{interrupted.set(Thread.currentThread().isInterrupted());}
            });
            t.start();
            boolean applied=server.commitApplied.await(3,java.util.concurrent.TimeUnit.SECONDS);
            t.interrupt();t.join(3000);server.releaseCommit.countDown();
            if(t.isAlive())throw new AssertionError("interrupted commit did not terminate");
            boolean unknown=failure.get() instanceof WpsApiException e&&"commitOutcomeUnverified".equals(e.result())&&e.httpStatus()==0;
            var observed=client.findChild(group,0,"own-interrupted-commit.bin").orElseThrow();
            boolean exact=Arrays.equals(bytes,server.content(observed.id()));
            System.out.printf("interruptedAfterCommit=%s commits=%d observedVersion=%d bytesMatch=%s unknown=%s interrupt=%s%n",
                applied,server.commitCalls.get(),observed.fver(),exact,unknown,interrupted.get());
            if(!applied||server.commitCalls.get()!=1||observed.fver()!=1||!exact||!unknown||!interrupted.get())bad++;
        }
        if(bad!=0)throw new AssertionError("ambiguous commit must not replay");
        System.out.println("PASS post-mutation ambiguous replies and interruption, one commit each, exact bytes preserved, outcome unverified");
    }
}