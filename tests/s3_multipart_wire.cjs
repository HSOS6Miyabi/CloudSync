// Loopback S3 protocol fixture, ordinary Direct CLI only. No real AWS endpoint.
const http=require("node:http"), fs=require("node:fs"), path=require("node:path"), os=require("node:os"),
 crypto=require("node:crypto"), {spawn}=require("node:child_process"), assert=require("node:assert/strict");
// Pure assertions can be verified without a server, CLI or any network.
function assertFailedTransfer(t){
  assert(Number.isInteger(t.exit)&&t.exit!==0,"faulted CLI must report failure");
  assert(t.failedParts.length>0,"designated part must reach fixture");
  assert(t.failedParts.every(x=>x.key===t.key&&x.part===2));
  assert(t.failedParts.every(f=>t.aborted.some(a=>a.key===f.key&&a.uploadId===f.uploadId)),"every failed upload must have a matching abort receipt");
  assert.equal(t.pending,0,"failed multipart state remains");
  assert.equal(t.inFlight,0);
  assert.equal(t.completed,0,"faulted transfer unexpectedly completed");
  assert(t.oldPreserved,"old object changed after failed upload");
  assert(t.peak>=1&&t.peak<=t.parallel,"failed transfer exceeded in-flight bound");
}
function assertParallel(peak,limit){assert.equal(peak,limit,"real overlapping part requests did not match requested concurrency");}
if(process.argv[2]==="--self-test"){
  const key="synthetic",f={key,part:2,uploadId:"a"},seen={exit:1,failedParts:[f],aborted:[{key,uploadId:"a"}],pending:0,inFlight:0,completed:0,oldPreserved:true,peak:2,parallel:2,key};
  assertFailedTransfer(seen);assertParallel(1,1);assertParallel(2,2);
  for(const change of [{exit:0},{exit:null},{failedParts:[]},{failedParts:[{...f,part:1}]},{failedParts:[f,{...f,uploadId:"b"}]},{aborted:[]},{pending:1},{inFlight:1},{completed:1},{oldPreserved:false},{peak:0},{peak:3}])assert.throws(()=>assertFailedTransfer({...seen,...change}));
  assert.throws(()=>assertParallel(1,2));assert.throws(()=>assertParallel(3,2));
  console.log("PASS pure receipt contracts: 17 cases, no CLI or listener");process.exit(0);
}
assert.equal(process.argv.length,4,"Usage: node s3_multipart_wire.cjs <fixed-cli> <sha256>");
const cli=path.resolve(process.argv[2]), expectedSha=process.argv[3].toLowerCase();
assert(/^[0-9a-f]{64}$/.test(expectedSha),"Expected fixed CLI SHA256");
assert.equal(crypto.createHash("sha256").update(fs.readFileSync(cli)).digest("hex"),expectedSha);
const base=fs.mkdtempSync(path.join(os.tmpdir(),"dot-cs-s3-direct-")), source=path.join(base,"source");
fs.mkdirSync(source);
const bucket="cloudsync-test", entries=new Map(), pending=new Map(), completed=[], errors=[];
const aborted=[], failedParts=[];
let inFlight=0, peak=0, failPart=null, responseHoldMs=0;
function md5(b){return crypto.createHash("md5").update(b).digest("hex")}
function esc(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;")}
function xml(r,s,status=200){r.writeHead(status,{"Content-Type":"application/xml","Content-Length":Buffer.byteLength(s)});r.end(s)}
function err(r,status,code){xml(r,"<Error><Code>"+code+"</Code><Message>synthetic S3 fixture</Message></Error>",status)}
function record(buf,etag=md5(buf)){return {buf,etag,date:new Date().toISOString()}}
function hdr(v){return {"ETag":"\""+v.etag+"\"","Content-Length":v.buf.length,"Last-Modified":new Date(v.date).toUTCString(),"Accept-Ranges":"bytes","Content-Type":"application/octet-stream"}}
async function body(req){const a=[];let n=0;for await(const b of req){n+=b.length;if(n>16*1024*1024)throw Error("fixture request exceeds 16 MiB");a.push(b)}return Buffer.concat(a)}
const server=http.createServer(async(q,r)=>{
 try {
 const url=new URL(q.url,"http://127.0.0.1"), [b,...pieces]=url.pathname.slice(1).split("/"), key=pieces.map(decodeURIComponent).join("/"), p=url.searchParams;
 if(b!==bucket||!String(q.headers.authorization||"").includes("Credential=test/")){errors.push("unexpected bucket/authorization");return err(r,403,"AccessDenied")}
 if(q.method==="HEAD"&&!key){r.writeHead(200);return r.end()}
 if(q.method==="GET"&&!key){
   const prefix=p.get("prefix")||"", delimiter=p.get("delimiter")||"", contents=[], prefixes=new Set();
   for(const [k,v] of [...entries].sort((a,b)=>a[0].localeCompare(b[0]))){if(!k.startsWith(prefix))continue;
      const rest=k.slice(prefix.length), at=delimiter?rest.indexOf(delimiter):-1;
      if(at>=0){prefixes.add(prefix+rest.slice(0,at+delimiter.length));continue}
      contents.push("<Contents><Key>"+esc(k)+"</Key><LastModified>"+v.date+"</LastModified><ETag>\""+v.etag+"\"</ETag><Size>"+v.buf.length+"</Size><StorageClass>STANDARD</StorageClass></Contents>");
   }
   return xml(r,'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>'+bucket+'</Name><Prefix>'+esc(prefix)+'</Prefix><KeyCount>'+(contents.length+prefixes.size)+'</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>'+contents.join("")+[...prefixes].map(x=>"<CommonPrefixes><Prefix>"+esc(x)+"</Prefix></CommonPrefixes>").join("")+'</ListBucketResult>');
 }
 if(q.method==="POST"&&p.has("uploads")&&key){const id=crypto.randomUUID();pending.set(id,{key,parts:new Map()});return xml(r,"<InitiateMultipartUploadResult><Bucket>"+bucket+"</Bucket><Key>"+esc(key)+"</Key><UploadId>"+id+"</UploadId></InitiateMultipartUploadResult>")}
 if(q.method==="PUT"&&p.has("partNumber")&&p.has("uploadId")){
   const u=pending.get(p.get("uploadId")), i=Number(p.get("partNumber"));assert(u&&u.key===key&&Number.isInteger(i)&&i>0);
   inFlight++; peak=Math.max(peak,inFlight);
   try {
     const bytes=await body(q);
     if(responseHoldMs)await new Promise(resolve=>setTimeout(resolve,responseHoldMs));
     if(failPart && key===failPart.key && i===failPart.part){
       failedParts.push({key,part:i,size:bytes.length,uploadId:p.get("uploadId")});
       return err(r,400,"InvalidPart");
     }
     const e=md5(bytes);const old=u.parts.get(i);if(old)assert(old.bytes.equals(bytes),"part retry changed bytes");u.parts.set(i,{bytes,e});r.writeHead(200,{"ETag":"\""+e+"\""});return r.end()
   } finally {inFlight--;}
 }
 if(q.method==="POST"&&p.has("uploadId")){
   const u=pending.get(p.get("uploadId"));assert(u&&u.key===key);
   const msg=(await body(q)).toString(), matches=[...msg.matchAll(/<PartNumber>(\d+)<\/PartNumber>[\s\S]*?<ETag>([^<]+)<\/ETag>/g)];
   assert.equal(matches.length,u.parts.size);
   const parts=[...u.parts].sort((a,b)=>a[0]-b[0]);
   for(let j=0;j<parts.length;j++){const [part,v]=parts[j];assert.equal(Number(matches[j][1]),part);assert(matches[j][2].includes(v.e))}
   const full=Buffer.concat(parts.map(x=>x[1].bytes)), etag=md5(Buffer.concat(parts.map(x=>Buffer.from(x[1].e,"hex"))));
   const composite=etag+"-"+parts.length;entries.set(key,record(full,composite));completed.push({key,sizes:parts.map(x=>x[1].bytes.length),etag:composite});pending.delete(p.get("uploadId"));
   return xml(r,"<CompleteMultipartUploadResult><Bucket>"+bucket+"</Bucket><Key>"+esc(key)+"</Key><ETag>\""+composite+"\"</ETag></CompleteMultipartUploadResult>")
 }
 if(q.method==="DELETE"&&p.has("uploadId")){
   const id=p.get("uploadId"), u=pending.get(id);
   if(u){assert.equal(u.key,key);aborted.push({key,uploadId:id});pending.delete(id);}
   r.writeHead(204);return r.end()
 }
 if(q.method==="PUT"&&key){
   if(q.headers["x-amz-copy-source"]){const full=decodeURIComponent(q.headers["x-amz-copy-source"]).replace(/^\//,"");assert(full.startsWith(bucket+"/")); const old=entries.get(full.slice(bucket.length+1));if(!old)return err(r,404,"NoSuchKey");entries.set(key,old);return xml(r,"<CopyObjectResult><LastModified>"+old.date+"</LastModified><ETag>\""+old.etag+"\"</ETag></CopyObjectResult>")}
   const bytes=await body(q);const v=record(bytes);entries.set(key,v);r.writeHead(200,{"ETag":"\""+v.etag+"\""});return r.end()
 }
 if(q.method==="DELETE"&&key){entries.delete(key);r.writeHead(204);return r.end()}
 if((q.method==="GET"||q.method==="HEAD")&&key){const v=entries.get(key);if(!v)return err(r,404,"NoSuchKey");let h=hdr(v);if(q.method==="HEAD"){r.writeHead(200,h);return r.end()}
   let out=v.buf, status=200; if(q.headers.range){const m=/^bytes=(\d+)-(\d*)$/.exec(q.headers.range);assert(m);const a=Number(m[1]),b=m[2]?Math.min(Number(m[2]),out.length-1):out.length-1;if(a>b)return err(r,416,"InvalidRange");h["Content-Range"]="bytes "+a+"-"+b+"/"+out.length;out=out.subarray(a,b+1);h["Content-Length"]=out.length;status=206}
   r.writeHead(status,h);return r.end(out)
 }
 errors.push(q.method+" unsupported operation "+(key?"object":"bucket"));err(r,501,"NotImplemented");
 }catch(ex){errors.push(String(ex.message));if(!r.headersSent)err(r,500,"InternalError");else r.destroy()}
});
 function run(args,{allowFailure=false}={}){
   const env={};for(const k of ["SystemRoot","WINDIR","PATH","PATHEXT","ComSpec"]){if(process.env[k]!==undefined)env[k]=process.env[k]}
   const profile=path.join(base,"profile");fs.mkdirSync(profile,{recursive:true});
   const appdata=path.join(profile,"AppData"), local=path.join(appdata,"Local"), roaming=path.join(appdata,"Roaming");
   fs.mkdirSync(local,{recursive:true});fs.mkdirSync(roaming,{recursive:true});
   Object.assign(env,{USERPROFILE:profile,HOME:profile,LOCALAPPDATA:local,APPDATA:roaming,TEMP:base,TMP:base,AWS_EC2_METADATA_DISABLED:"true",NO_PROXY:"127.0.0.1"});
   return new Promise((resolve,reject)=>{
     const child=spawn(cli,args,{env,windowsHide:true,stdio:["ignore","pipe","pipe"]});
     child.stdout.resume();child.stderr.resume();
     const timeout=setTimeout(()=>{child.kill();reject(Error("synthetic CLI timed out"));},120000);
     child.on("error",()=>{clearTimeout(timeout);reject(Error("synthetic CLI start failed"))});
     child.on("close",(n,signal)=>{clearTimeout(timeout);if(signal||n===null)reject(Error("synthetic CLI interrupted"));else if(n===0||allowFailure)resolve(n);else reject(Error("synthetic CLI exit "+n))})
   })
 }
(async()=>{try{
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));const address="http://127.0.0.1:"+server.address().port, config=path.join(base,"synthetic.json");
 fs.writeFileSync(config,JSON.stringify({backend:"s3",options:{endpoint:address,enable_virtual_host_style:"false",bucket,access_key_id:"test",secret_access_key:"test",disable_config_load:"true",root:"/direct",multipart_part_mib:"5",multipart_concurrency:"3"}}));
 const args=["direct","--root",source,"--state",path.join(base,"state"),"--storage",config,"--once","--delete-remote"];
 fs.writeFileSync(path.join(source,"sample"),"version one");await run([...args,"--initialize"]);
 assert.equal(entries.get("direct/files/sample").buf.toString(),"version one");
 const bytes=crypto.randomBytes(12*1024*1024+13);
 const settings=JSON.parse(fs.readFileSync(config,"utf8"));
 settings.options.multipart_concurrency="1";
 fs.writeFileSync(config,JSON.stringify(settings));
 peak=0;fs.writeFileSync(path.join(source,"large.bin"),bytes);await run(args);
 const large=entries.get("direct/files/large.bin");assert(large.buf.equals(bytes));
 const upload=completed.find(c=>c.key.endsWith("large.bin"));assert(upload);
 assert.deepEqual(upload.sizes,[5*1024*1024,5*1024*1024,2*1024*1024+13]);assert(large.etag.endsWith("-3"));
 assertParallel(peak,1);assert.equal(inFlight,0);assert.equal(pending.size,0);
 const objectKey="direct/files/large.bin",parallelBytes=crypto.randomBytes(bytes.length);
 settings.options.multipart_concurrency="2";fs.writeFileSync(config,JSON.stringify(settings));
 // Holding the response briefly measures actual overlapping outstanding requests,
 // rather than counting parts or relying on likely network timing.
 responseHoldMs=400;peak=0;fs.writeFileSync(path.join(source,"large.bin"),parallelBytes);
 const parallelStart=completed.length;await run(args);
 assert.equal(completed.length,parallelStart+1);assert.equal(completed.at(-1).key,objectKey);
 assert.deepEqual(completed.at(-1).sizes,[5*1024*1024,5*1024*1024,2*1024*1024+13]);
 assert(entries.get(objectKey).buf.equals(parallelBytes));assertParallel(peak,2);
 assert.equal(inFlight,0);assert.equal(pending.size,0);
 const newBytes=crypto.randomBytes(bytes.length);
 const beforeCompleted=completed.length,beforeAbort=aborted.length;
 failPart={key:objectKey,part:2};peak=0;fs.writeFileSync(path.join(source,"large.bin"),newBytes);
 const failedExit=await run(args,{allowFailure:true});failPart=null;
 // Client exit and server completion are different clocks: the fixture
 // deliberately holds part responses for 400 ms to test real overlap.
 // Confirm the abort and old object *immediately*; a late handler may only
 // drain, not create any new pending/completed state or change old bytes.
 assert(Number.isInteger(failedExit)&&failedExit!==0,"faulted CLI must report failure immediately");
 assert(failedParts.length>0&&failedParts.every(x=>x.key===objectKey&&x.part===2));
 assert(failedParts.every(f=>aborted.slice(beforeAbort).some(a=>a.uploadId===f.uploadId&&a.key===f.key)),"immediate abort receipt missing");
 assert.equal(pending.size,0,"pending multipart state remains at CLI exit");
 assert.equal(completed.length,beforeCompleted,"unexpected completion at CLI exit");
 const oldPreservedAtExit=entries.get(objectKey)?.buf.equals(parallelBytes)===true;
 assert(oldPreservedAtExit,"old object changed at CLI exit");
 const deadline=performance.now()+2000;
 while(inFlight>0&&performance.now()<deadline){await new Promise(resolve=>setTimeout(resolve,Math.min(20,Math.max(1,deadline-performance.now()))));}
 assert.equal(inFlight,0,"synthetic server handlers did not drain within 2 seconds");
 assertFailedTransfer({exit:failedExit,failedParts,aborted:aborted.slice(beforeAbort),key:objectKey,pending:pending.size,inFlight,completed:completed.length-beforeCompleted,oldPreserved:oldPreservedAtExit&&entries.get(objectKey)?.buf.equals(parallelBytes)===true,peak,parallel:2});
 const failedPeak=peak;peak=0;await run(args);
 assert(entries.get(objectKey).buf.equals(newBytes),"retry did not publish exact new bytes");
 assert.deepEqual(completed.at(-1).sizes,[5*1024*1024,5*1024*1024,2*1024*1024+13]);
 assert.equal(pending.size,0);assert.equal(inFlight,0);assertParallel(peak,2);responseHoldMs=0;
 console.log("multipart fixture: single peak=1; parallel peak=2; failure peak="+failedPeak+"; retry peak="+peak+"; failed CLI exit="+failedExit+"; matched abort=true");
 fs.writeFileSync(path.join(source,"sample"),"version two");await run(args);assert.equal(entries.get("direct/files/sample").buf.toString(),"version two");
 fs.unlinkSync(path.join(source,"sample"));fs.unlinkSync(path.join(source,"large.bin"));await run(args);assert(!entries.has("direct/files/sample")&&!entries.has("direct/files/large.bin"));
 assert.equal(errors.length,0);assert.equal(pending.size,0);
 console.log("PASS Direct S3 physical files / native multipart:",JSON.stringify(upload.sizes),"actual bytes",bytes.length,"ETag",large.etag,"fixture",base);
 }catch(e){console.error("FAIL",e.message,"protocol",errors,"fixture",base);process.exitCode=1}
 finally{server.closeAllConnections();server.close()}})();