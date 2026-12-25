package com.cloudsync.wps;
import com.cloudsync.wps.internal.Json;
import com.cloudsync.wps.model.WpsFile;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
public final class WpsResponseContractsTest {
 private static int checks;
 private static void check(boolean ok){++checks;if(!ok)throw new AssertionError("contract check "+checks);}
 private static void rejects(Runnable r){++checks;try{r.run();}catch(WpsApiException e){return;}throw new AssertionError("expected rejection "+checks);}
 private static final String SHA="0123456789abcdef0123456789abcdef01234567";
 private static Map<String,Object> info(){return Json.obj("fileid","17","fver","23","groupid","9","parentid","0","fname","own.bin","fsha",SHA);}
 private static Map<String,Object> with(String k,Object v){Map<String,Object> m=new LinkedHashMap<>(info());m.put(k,v);return m;}
 private static WpsResponseContracts.CommitIdentity top(Map<String,Object> m){return WpsResponseContracts.commitIdentity(Json.obj("result","ok","fileinfo",m));}
 public static void main(String[] args)throws Exception{
  var i=top(info());check(i.id()==17&&i.version()==23&&i.group()==9&&i.parent()==0&&i.size()==null);
  check(WpsResponseContracts.commitIdentity(Json.obj("result",Json.obj("fileinfo",info()))).id()==17);
  check(WpsResponseContracts.commitIdentity(Json.obj("data",info())).id()==17);
  check(WpsResponseContracts.commitIdentity(info()).id()==17);
  rejects(()->WpsResponseContracts.commitIdentity(Json.obj("fileinfo",info(),"data",info())));
  rejects(()->WpsResponseContracts.commitIdentity(with("fileinfo",info())));
  var partial=top(Json.obj("fileid","17","fver","23"));
  check(partial.needsMetadata());WpsResponseContracts.verify(partial,9,0,"own.bin",42,SHA,null);
  rejects(()->WpsResponseContracts.confirmedFile(partial));
  rejects(()->top(Json.obj("fileid","17")));
  rejects(()->top(Json.obj("fileid","17","fver","23","fname",null)));
  rejects(()->WpsResponseContracts.verify(top(Json.obj("fileid","17","fver","23","groupid","10")),9,0,"own.bin",42,SHA,null));
  WpsResponseContracts.verify(i,9,0,"own.bin",42,SHA,null);
  rejects(()->WpsResponseContracts.confirmedFile(i));
  var complete=top(with("fsize",42L));WpsResponseContracts.verify(complete,9,0,"own.bin",42,SHA,null);check(WpsResponseContracts.confirmedFile(complete).size()==42);
  var zero=top(with("fsize",0L));WpsResponseContracts.verify(zero,9,0,"own.bin",0,SHA,null);check(WpsResponseContracts.confirmedFile(zero).size()==0);
  rejects(()->WpsResponseContracts.verify(zero,9,0,"own.bin",42,SHA,null));
  rejects(()->WpsResponseContracts.commitIdentity(Json.obj("result","ok")));
  rejects(()->WpsResponseContracts.commitIdentity(Json.obj("fileinfo",info(),"result",Json.obj("fileinfo",info()))));
  rejects(()->WpsResponseContracts.commitIdentity(Json.obj("result",Json.obj("fileinfo","invalid"))));
  rejects(()->top(with("fileid","0")));rejects(()->top(with("fver",0L)));rejects(()->top(with("fileid",17.0)));rejects(()->top(with("fileid","017")));
  rejects(()->top(with("fileid","9223372036854775808")));rejects(()->top(with("parentid",-1L)));rejects(()->top(with("id",18L)));
  rejects(()->top(with("fsha","not-sha1")));rejects(()->top(with("ftype","folder")));rejects(()->top(with("deleted",true)));
  rejects(()->WpsResponseContracts.verify(complete,10,0,"own.bin",42,SHA,null));rejects(()->WpsResponseContracts.verify(complete,9,1,"own.bin",42,SHA,null));
  rejects(()->WpsResponseContracts.verify(complete,9,0,"wrong.bin",42,SHA,null));rejects(()->WpsResponseContracts.verify(complete,9,0,"own.bin",42,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",null));
  WpsResponseContracts.verify(complete,9,0,"own.bin",42,SHA,new WpsFile(17,9,0,"own.bin",42,"file",0,0,22,SHA,false));
  rejects(()->WpsResponseContracts.verify(complete,9,0,"own.bin",42,SHA,new WpsFile(18,9,0,"own.bin",42,"file",0,0,22,SHA,false)));
  rejects(()->WpsResponseContracts.verify(complete,9,0,"own.bin",42,SHA,new WpsFile(17,9,0,"own.bin",42,"file",0,0,23,SHA,false)));
  check(WpsResponseContracts.listing(Json.obj("files",List.of(),"next_offset",-1L)).next()==-1L);
  check(WpsResponseContracts.listing(Json.obj("files",List.of(info()),"next_offset","2")).files().size()==1);
  rejects(()->WpsResponseContracts.listing(Json.obj("next_offset",-1L)));rejects(()->WpsResponseContracts.listing(Json.obj("files","bad","next_offset",-1L)));
  check(WpsResponseContracts.listing(Json.obj("files",List.of()),false).next()==-1L);
  rejects(()->WpsResponseContracts.listing(Json.obj("files",List.of())));rejects(()->WpsResponseContracts.listing(Json.obj("files",List.of(),"next_offset",-2L)));
  rejects(()->WpsResponseContracts.listing(Json.obj("files",List.of(),"next_offset",-1.2)));rejects(()->WpsResponseContracts.listing(Json.obj("files",List.of(),"next_offset","-01")));
  var observed=new LinkedHashMap<Long,Map<String,Object>>();
  WpsResponseContracts.verifyListedScope(info(),9,0,observed);
  WpsResponseContracts.verifyListedScope(info(),9,0,observed);
  rejects(()->WpsResponseContracts.verifyListedScope(with("fname","different"),9,0,observed));
  rejects(()->WpsResponseContracts.verifyListedScope(with("groupid",10L),9,0,new LinkedHashMap<>()));
  rejects(()->WpsResponseContracts.verifyListedScope(with("parentid",1L),9,0,new LinkedHashMap<>()));
  rejects(()->WpsResponseContracts.verifyListedScope(with("group_id",10L),9,0,new LinkedHashMap<>()));
  WpsResponseContracts.verifyListedScope(Json.obj("fileid",88L),9,0,new LinkedHashMap<>());
  check(WpsResponseContracts.listedObject(info())!=null);rejects(()->WpsResponseContracts.listedObject("bad"));rejects(()->WpsResponseContracts.listedObject(Json.obj("id",0L)));rejects(()->WpsResponseContracts.listedObject(Json.obj("id",1L,"fileid",2L)));
  byte[] owned={3,7,9,11};
  try(var srv=new MockWpsServer()){
   srv.partialCommitReceipt=1;
   var client=new Wps365Client(srv.config());client.authenticate();
   var uploaded=client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-partial.bin",owned);
   check(uploaded.id()>0&&uploaded.fver()>0&&uploaded.size()==owned.length&&srv.commitCalls.get()==1);
   check(java.util.Arrays.equals(srv.content(uploaded.id()),owned));
   srv.omitTerminalOffset=true;
   check(client.listFiles(MockWpsServer.TEAM_GROUP,0).stream().anyMatch(f->f.id()==uploaded.id()));
   rejects(()->client.listFilesVerified(MockWpsServer.TEAM_GROUP,0));
   byte[] updated={19,23,29};
   var legacy=client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-partial.bin",updated);
   check(legacy.id()==uploaded.id()&&legacy.fver()>uploaded.fver()&&java.util.Arrays.equals(srv.content(legacy.id()),updated));
   int beforeAbsent=srv.commitCalls.get();
   rejects(()->client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-absent.bin",owned));
   check(srv.commitCalls.get()==beforeAbsent);
   try(var fs=com.cloudsync.wps.nio.Wps365FileSystems.installDefault(srv.config().toBuilder().groupId(MockWpsServer.TEAM_GROUP).build())){
    var path=fs.getPath("/own-partial.bin");
    check(java.nio.file.Files.exists(path));
    boolean refused=false;try{java.nio.file.Files.delete(path);}catch(java.io.IOException expected){refused=true;}
    check(refused&&java.nio.file.Files.exists(path));
   }
  }
  try(var srv=new MockWpsServer()){
   srv.partialCommitReceipt=2;
   var client=new Wps365Client(srv.config());client.authenticate();
   rejects(()->client.uploadFile(MockWpsServer.TEAM_GROUP,0,"own-partial-mismatch.bin",owned));
   check(srv.commitCalls.get()==1);
  }
  System.out.println("PASS Java WPS response contracts: "+checks+" checks");
 }
}