"""Owned Direct final digest regression: quoted metadata-only stale tag, changed bytes after first verification.
Usage: script.py exact-exe sha256 new-dir h2 owned-cert-dir (ca.pem,leaf.pem,leaf.key) protected|baseline-negative.
Never use a real storage URL or credentials.
"""
import xml.etree.ElementTree as ET
import traceback,os,sys,json,hashlib,subprocess,threading,time,datetime,socket,asyncio,sqlite3,contextlib,shutil,uuid
from pathlib import Path
from wsgidav.wsgidav_app import WsgiDAVApp
from hypercorn.config import Config
from hypercorn.asyncio import serve
BASE=Path(sys.argv[3]).resolve(); BASE.mkdir(exist_ok=False); EXE=Path(sys.argv[1]).resolve()
h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert h(EXE)==sys.argv[2].lower()
# Exact own subprocesses use no ambient profile or credentials.
win=Path(os.environ['SystemRoot']).resolve(strict=True)
assert str(win).lower()==r'c:\windows'
for leaf in ('profile','profile/local','profile/roaming','temp'):(BASE/leaf).mkdir()
ENV={'SystemRoot':str(win),'WINDIR':str(win),'SYSTEMDRIVE':'C:','PATH':str(win/'System32')+';'+str(win),'USERPROFILE':str(BASE/'profile'),'HOME':str(BASE/'profile'),'APPDATA':str(BASE/'profile/roaming'),'LOCALAPPDATA':str(BASE/'profile/local'),'TEMP':str(BASE/'temp'),'TMP':str(BASE/'temp'),'NO_PROXY':'127.0.0.1,localhost','no_proxy':'127.0.0.1,localhost','CLOUDSYNC_USN_ACCESS':'off','AWS_EC2_METADATA_DISABLED':'true'}
cap=subprocess.run([str(EXE),'transport-capabilities'],env=ENV,capture_output=True,timeout=15,check=True)
mode=sys.argv[4]; assert mode=='h2'; expectation=sys.argv[6]; assert expectation in ('protected','baseline-negative')
assert mode!='h3' or json.loads(cap.stdout).get('webdav_http3') is True, 'H3 not compiled; no server launched'
root=BASE/'remote';root.mkdir();(root/'direct').mkdir()
prior=Path(sys.argv[5]).resolve(strict=True); ca=prior/'ca.pem';cert=prior/'leaf.pem';key=prior/'leaf.key'
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if mode=='h3' else socket.SOCK_STREAM) as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
app=WsgiDAVApp(dict(provider_mapping={'/':str(root)},http_authenticator={'domain_controller':None},simple_dc={'user_mapping':{'*':{'fixture':{'password':'fixture-only-pass','roles':['admin']}}}},verbose=0))

# Test-only response adapter: WsgiDAV's real HTTP ETag is quoted but its DAV
# property is unquoted. Quote ONLY this exact owned target property to exercise
# the product's syntactic shortcut; the metadata-only value is deliberately
# unchanged after a same-size/same-mtime overwrite. No real provider modified.
target_path='/direct/files/sample';target=root/'direct/files/sample'
sha=lambda b:hashlib.sha256(b).hexdigest()
old,desired,foreign=[bytes((i+seed)%251 for i in range(2048)) for seed in (7,37,71)]
fault={'armed':False,'move':False,'first_get':False,'mutated':False}
requests=[];proof=[];ET.register_namespace('D','DAV:')
def materialize(environ):
 response={}
 def capture(status,headers,exc_info=None):response.update(status=status,headers=list(headers));return lambda data:None
 reply=app(environ,capture)
 try:body=b''.join(reply)
 finally:
  if hasattr(reply,'close'):reply.close()
 return response,body
def observed_app(environ,start_response):
 method=environ['REQUEST_METHOD'];path=environ['PATH_INFO'];requests.append((method,path))
 if method=='MOVE' and path.startswith('/direct/files/.cloudsync-upload-') and fault['armed']:
  response,body=materialize(environ);assert response['status'].startswith('204') and target.read_bytes()==desired
  fault['move']=True;proof.append(dict(event='actual_move_complete',status=response['status'],sha256=sha(target.read_bytes())))
  start_response(response['status'],response['headers']);return [body]
 if path==target_path and method=='GET':
  response,body=materialize(environ);assert response['status'].startswith('200') and len(body)==2048
  if fault['move']:
   proof.append(dict(event='target_get',sha256=sha(body),if_match=environ.get('HTTP_IF_MATCH'),http_etag=next((v for k,v in response['headers'] if k.lower()=='etag'),None)))
   fault['first_get']=True
  start_response(response['status'],response['headers']);return [body]
 if path==target_path and method=='PROPFIND':
  response,body=materialize(environ)
  if response['status'].startswith('207'):
   xml=ET.fromstring(body);tag=xml.find('.//{DAV:}getetag')
   assert tag is not None and tag.text and not tag.text.startswith('"')
   raw_tag=tag.text;tag.text='"'+raw_tag+'"'
   body=ET.tostring(xml,encoding='utf-8',xml_declaration=True)
   response['headers']=[(k,v) for k,v in response['headers'] if k.lower()!='content-length']+[('Content-Length',str(len(body)))]
   if fault['move']:
    proof.append(dict(event='quoted_propfind',tag=tag.text,after_first_get=fault['first_get'],after_mutation=fault['mutated']))
    if fault['first_get'] and not fault['mutated']:
     # This PROPFIND already materialized the first read's closing snapshot.
     # Replace the owned target before delivering it, keeping mtime/size+tag.
     assert target.read_bytes()==desired
     st=target.stat();target.write_bytes(foreign);os.utime(target,ns=(st.st_atime_ns,st.st_mtime_ns));now=target.stat()
     assert now.st_mtime_ns==st.st_mtime_ns and now.st_size==st.st_size
     fault['mutated']=True;proof.append(dict(event='foreign_same_size_same_mtime_after_first_digest',old_sha256=sha(desired),new_sha256=sha(foreign),mtime_ns=now.st_mtime_ns,size=now.st_size,already_materialized_tag=tag.text))
  start_response(response['status'],response['headers']);return [body]
 return app(environ,start_response)
cfg=Config();cfg.bind=[] if mode=='h3' else [f'127.0.0.1:{port}'];cfg.quic_bind=[f'127.0.0.1:{port}'] if mode=='h3' else [];cfg.certfile=str(cert);cfg.keyfile=str(key);cfg.alpn_protocols=[{'h1':'http/1.1','h2':'h2','h3':'h3'}[mode]];cfg.accesslog=str(BASE/'access.log');cfg.errorlog=str(BASE/'error.log');cfg.access_log_format='%(m)s %(U)s %(H)s %(s)s'
ctl={};ready=threading.Event();errs=[]
async def server():
 ctl['loop']=asyncio.get_running_loop();ctl['done']=asyncio.Event();ready.set()
 await serve(observed_app,cfg,shutdown_trigger=ctl['done'].wait,mode='wsgi')
def worker():
 try:asyncio.run(server())
 except Exception as e:errs.append(repr(e))
t=threading.Thread(target=worker,daemon=True);t.start();assert ready.wait(5)
logs=[]
def run(tag,*args,expect=0):
 p=subprocess.run([str(EXE),*map(str,args)],env=ENV,capture_output=True,timeout=120)
 f=BASE/(tag+'.log');f.write_bytes(p.stdout+b'\n--- STDERR ---\n'+p.stderr);logs.append(dict(tag=tag,exit=p.returncode,sha256=h(f)));print(tag,p.returncode,flush=True)
 if p.returncode!=expect:raise RuntimeError(f'{tag}: {p.returncode}')
def conf(name):
 p=BASE/(name+'.json');p.write_text(json.dumps(dict(backend='webdav',options=dict(endpoint=f'https://127.0.0.1:{port}',root='/'+name,username='fixture',password='fixture-only-pass',http2_enabled='true' if mode=='h2' else 'false',http3_enabled='true' if mode=='h3' else 'false',http_strict='true',tls_ca_file=str(ca)),credentials={})));return p
def snapshot(db):
 dest=BASE/'diagnostic-copies'/uuid.uuid4().hex;dest.mkdir(parents=True)
 for p in (db,db.with_name(db.name+'-wal')):
  if p.is_file():shutil.copyfile(p,dest/p.name)
 with contextlib.closing(sqlite3.connect((dest/db.name).resolve().as_uri()+'?mode=ro',uri=True)) as c:
  table=c.execute("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='direct_webdav_move_v1')").fetchone()[0]
  return dict(baseline=c.execute('SELECT path,entry,stamp FROM direct_files ORDER BY path').fetchall(),pending=c.execute('SELECT path FROM client_pending ORDER BY path').fetchall(),dirty=c.execute('SELECT shard FROM direct_dirty ORDER BY shard').fetchall(),attempts=c.execute('SELECT * FROM direct_webdav_move_v1').fetchall() if table else [],marker=c.execute("SELECT value FROM meta WHERE key='direct_webdav_move_required_v1'").fetchall())

result={}
try:
 time.sleep(.7);assert t.is_alive() and not errs
 source=BASE/'source';source.mkdir();f=source/'sample';f.write_bytes(old)
 db=BASE/'state'/'direct.db';args=['direct','--root',source,'--state',BASE/'state','--storage',conf('direct'),'--once']
 run('initialize',*args,'--initialize');assert target.read_bytes()==old
 before=snapshot(db);assert before['attempts']==[] and before['marker']==[]
 f.write_bytes(desired);fault['armed']=True
 run('same-tag-foreign-after-first-read',*args,expect=1 if expectation=='protected' else 0)
 fault['armed']=False
 assert fault['move'] and fault['first_get'] and fault['mutated']
 after=snapshot(db);assert target.read_bytes()==foreign and f.read_bytes()==desired
 gets=[r for r in proof if r['event']=='target_get']
 tags=[r['tag'] for r in proof if r['event']=='quoted_propfind']
 assert len(tags)>=3 and len(set(tags))==1 and tags[0].startswith('"') and tags[0].endswith('"')
 assert gets[0]['sha256']==sha(desired)
 if expectation=='protected':
  assert len(gets)==2 and gets[1]['sha256']==sha(foreign) and after['baseline']==before['baseline'] and len(after['attempts'])==1 and len(after['marker'])==1 and any(x[0]=='sample' for x in after['pending'])
  n=len(requests);run('held-reopen',*args,expect=1);assert len(requests)==n and snapshot(db)==after and target.read_bytes()==foreign
  result.update(status='PASS_PROTECTIVE_FINAL_DIGEST',reconnect_zero_http=True)
 else:
  assert len(gets)==1 and after['baseline']!=before['baseline'] and after['attempts']==[] and after['marker']==[] and after['pending']==[]
  result.update(status='REPRODUCED_BASELINE_UNSAFE_STAT_ACK',baseline_advanced_despite_foreign=True)
 result.update(initial_ordinary_success=True,same_metadata_tag_collision=True,target_get_count=len(gets),target_foreign_sha256=sha(foreign),local_desired_sha256=sha(desired))
except Exception as e:result.update(status='HOLD',reason=repr(e),traceback=traceback.format_exc())
finally:ctl['loop'].call_soon_threadsafe(ctl['done'].set);t.join(10)
result.update(server_natural_shutdown=not t.is_alive() and not errs,server_errors=errs,wsgi_count=len(requests))
if (BASE/'access.log').is_file():
 rows=(BASE/'access.log').read_text().splitlines();result.update(access_count=len(rows),numeric_status_count=sum(l.split()[-1].isdigit() for l in rows),all_h2=all(' 2 ' in l for l in rows),access_sha256=h(BASE/'access.log'))
 if result.get('numeric_status_count')!=len(requests) or not result['all_h2']:result['status']='HOLD_WIRE_CENSUS'
else:result['status']='HOLD_MISSING_ACCESS'
receipt=dict(exe_sha256=h(EXE),runner_sha256=h(Path(__file__)),expectation=expectation,result=result,proof=proof,logs=logs,scope='Owned synthetic WsgiDAV; test-only quoting of exact target DAV property. Actual provider bytes and metadata; no general provider/conditional authority.',utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
p=BASE/'receipt.json';p.write_text(json.dumps(receipt,indent=2));print(json.dumps(receipt,indent=2));print('receipt',h(p),p.stat().st_size)
sys.exit(0 if result['status'] in ('PASS_PROTECTIVE_FINAL_DIGEST','REPRODUCED_BASELINE_UNSAFE_STAT_ACK') and result['server_natural_shutdown'] else 1)
