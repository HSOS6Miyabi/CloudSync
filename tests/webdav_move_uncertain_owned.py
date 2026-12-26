"""Owned loopback negative reproduction: exit 0 means unsafe replay reproduced, NOT a product pass.
Usage: script.py exact-exe sha256 new-dir h1|h2|h3 owned-cert-dir (ca.pem,leaf.pem,leaf.key).
Never use a real storage URL or credentials.
"""
import os,sys,json,hashlib,subprocess,threading,time,datetime,socket,asyncio,sqlite3,contextlib,shutil,uuid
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
mode=sys.argv[4]; assert mode in ('h1','h2','h3')
assert mode!='h3' or json.loads(cap.stdout).get('webdav_http3') is True, 'H3 not compiled; no server launched'
root=BASE/'remote';root.mkdir();(root/'direct').mkdir();(root/'probe').mkdir()
prior=Path(sys.argv[5]).resolve(strict=True); ca=prior/'ca.pem';cert=prior/'leaf.pem';key=prior/'leaf.key'
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if mode=='h3' else socket.SOCK_STREAM) as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
app=WsgiDAVApp(dict(provider_mapping={'/':str(root)},http_authenticator={'domain_controller':None},simple_dc={'user_mapping':{'*':{'fixture':{'password':'fixture-only-pass','roles':['admin']}}}},verbose=0))
large_length=8*1024*1024+77
fault={'mode':None};move_events=[];large_calls=[]
def observed_app(environ,start_response):
 method=environ['REQUEST_METHOD'];path=environ['PATH_INFO'];length=int(environ.get('CONTENT_LENGTH') or 0)
 if method=='PUT' and '/files/.cloudsync-upload-' in path and length==large_length:
  large_calls.append(dict(path=path,length=length,if_none_match=environ.get('HTTP_IF_NONE_MATCH'),wire=environ.get('SERVER_PROTOCOL'),fault=fault['mode']))
 if method=='MOVE' and '/files/.cloudsync-upload-' in path and fault['mode']:
  row=dict(path=path,wire=environ.get('SERVER_PROTOCOL'),mode=fault['mode']);move_events.append(row)
  if fault['mode']=='hide_success':
   actual={}
   def capture(status,headers,exc_info=None):actual['status']=status;return lambda data:None
   reply=app(environ,capture)
   try:body=b''.join(reply)
   finally:
    if hasattr(reply,'close'):reply.close()
   assert actual['status'].startswith('204'),actual
   row['actual_provider_status']=actual['status'];row['actual_body_sha256']=hashlib.sha256(body).hexdigest()
  body=b'Owned fixture withheld MOVE completion';start_response('503 Service Unavailable',[('Content-Length',str(len(body)))]);return [body]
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
  return dict(baseline=c.execute('SELECT path,entry,stamp FROM direct_files ORDER BY path').fetchall(),pending=c.execute('SELECT path FROM client_pending ORDER BY path').fetchall(),dirty=c.execute('SELECT shard FROM direct_dirty ORDER BY shard').fetchall())
result={}
try:
 time.sleep(.7);assert t.is_alive() and not errs
 source=BASE/'source';source.mkdir();f=source/'sample';old=b'owned initial';f.write_bytes(old);neighbor=source/'neighbor';neighbor.write_bytes(b'owned neighbor')
 args=['direct','--root',source,'--state',BASE/'state','--storage',conf('direct'),'--once'];run('initial',*args,'--initialize')
 target=root/'direct/files/sample';assert target.read_bytes()==old and (root/'direct/files/neighbor').read_bytes()==b'owned neighbor'
 baseline=snapshot(BASE/'state/direct.db');meta={str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}
 payload=(bytes(range(251))*(large_length//251+1))[:large_length];f.write_bytes(payload)
 fault['mode']='reject_before';run('move-reject-before-provider',*args,expect=1);fault['mode']=None
 assert len(move_events)==1 and move_events[-1]['mode']=='reject_before';assert target.read_bytes()==old
 stage=root/move_events[-1]['path'].lstrip('/');assert stage.read_bytes()==payload
 after_reject=snapshot(BASE/'state/direct.db');assert after_reject['baseline']==baseline['baseline'] and any(x[0]=='sample' for x in after_reject['pending']);assert {str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}==meta
 result['pre_provider_reject_preserved_target_stage_pending']=True
 run('ordinary-reconnect-after-no-commit',*args);assert target.read_bytes()==payload and stage.read_bytes()==payload
 result['ordinary_reconnect_after_no_commit_exact']=True
 baseline=snapshot(BASE/'state/direct.db');meta={str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}
 new=(bytes(range(250,-1,-1))*(large_length//251+1))[:large_length];f.write_bytes(new)
 fault['mode']='hide_success';run('move-committed-response-hidden',*args,expect=1);fault['mode']=None
 assert len(move_events)==2 and move_events[-1]['actual_provider_status'].startswith('204');assert target.read_bytes()==new
 stage2=root/move_events[-1]['path'].lstrip('/');assert not stage2.exists()
 after_uncertain=snapshot(BASE/'state/direct.db');assert after_uncertain['baseline']==baseline['baseline'] and any(x[0]=='sample' for x in after_uncertain['pending']);assert {str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}==meta
 result['actual_move_committed_hidden_response']=True
 external=b'owned third-party revision after hidden successful move';target.write_bytes(external);assert target.read_bytes()==external
 # Ordinary default explicitly no mtime guard: test only these wholly owned bytes.
 run('default-reconnect-after-external-revision',*args)
 final=snapshot(BASE/'state/direct.db');result.update(status='UNSAFE_DEFAULT_REPLAY_REPRODUCED' if target.read_bytes()==new else 'HOLD_DIFFERENT_OUTCOME',external_revision_overwritten=target.read_bytes()==new,local_revision_unchanged=f.read_bytes()==new,neighbor_preserved=(root/'direct/files/neighbor').read_bytes()==b'owned neighbor',baseline_advanced=final['baseline']!=baseline['baseline'],original_failed_stage_preserved=stage.read_bytes()==payload)
except Exception as e:result=dict(status='HOLD',reason=repr(e),partial=result)
finally:ctl['loop'].call_soon_threadsafe(ctl['done'].set);t.join(10)
result.update(server_natural_shutdown=not t.is_alive() and not errs,server_errors=errs)
if (BASE/'access.log').exists():
 wire=(BASE/'access.log').read_text().splitlines();result.update(wire_count=len(wire),all_wire_expected=bool(wire) and all((' '+{'h1':'1.1','h2':'2','h3':'3'}[mode]+' ' in line) for line in wire),wire_sha=h(BASE/'access.log'))
 if result['status']=='PASS' and not result['all_wire_expected']:result['status']='HOLD_WIRE_VERSION'
receipt=dict(exe_sha256=h(EXE),baseline='exact SHA supplied for candidate; check source binding separately',mode=mode,result=result,large_calls=large_calls,move_events=move_events,logs=logs,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
(BASE/'receipt.json').write_text(json.dumps(receipt,indent=2));print(receipt,flush=True)

if result['status']!='UNSAFE_DEFAULT_REPLAY_REPRODUCED' or not result['server_natural_shutdown']:sys.exit(1)
