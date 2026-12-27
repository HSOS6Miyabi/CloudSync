"""Owned loopback Direct MOVE guard regression: exit 0 requires all protection and ordinary retry cases.
Usage: script.py exact-exe sha256 new-dir h1|h2|h3 owned-cert-dir (ca.pem,leaf.pem,leaf.key).
Never use a real storage URL or credentials.
"""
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
mode=sys.argv[4]; assert mode in ('h1','h2','h3')
assert mode!='h3' or json.loads(cap.stdout).get('webdav_http3') is True, 'H3 not compiled; no server launched'
root=BASE/'remote';root.mkdir();(root/'direct').mkdir();(root/'changed').mkdir();(root/'probe').mkdir();(root/'type-change').mkdir();(root/'continuous').mkdir()
prior=Path(sys.argv[5]).resolve(strict=True); ca=prior/'ca.pem';cert=prior/'leaf.pem';key=prior/'leaf.key'
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if mode=='h3' else socket.SOCK_STREAM) as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
app=WsgiDAVApp(dict(provider_mapping={'/':str(root)},http_authenticator={'domain_controller':None},simple_dc={'user_mapping':{'*':{'fixture':{'password':'fixture-only-pass','roles':['admin']}}}},verbose=0))
large_length=8*1024*1024+77
fault={'mode':None};move_events=[];large_calls=[];requests=[];external_large=b'Z'*large_length
def observed_app(environ,start_response):
 method=environ['REQUEST_METHOD'];path=environ['PATH_INFO'];length=int(environ.get('CONTENT_LENGTH') or 0);requests.append((method,path))
 if method=='PUT' and '/files/.cloudsync-upload-' in path and length==large_length:
  large_calls.append(dict(path=path,length=length,if_none_match=environ.get('HTTP_IF_NONE_MATCH'),wire=environ.get('SERVER_PROTOCOL'),fault=fault['mode']))
  if fault['mode']=='stage_reject':
   partial=environ['wsgi.input'].read(128*1024);assert len(partial)==128*1024
   body=b'Owned pre-MOVE stage rejection';start_response('503 Service Unavailable',[('Content-Length',str(len(body)))]);return [body]
 if method=='MOVE' and '/files/.cloudsync-upload-' in path and fault['mode'] in ('hide_success','change_after_complete'):
  row=dict(path=path,wire=environ.get('SERVER_PROTOCOL'),mode=fault['mode']);move_events.append(row)
  actual={}
  def capture(status,headers,exc_info=None):actual['status']=status;actual['headers']=headers;return lambda data:None
  reply=app(environ,capture)
  try:body=b''.join(reply)
  finally:
   if hasattr(reply,'close'):reply.close()
  assert actual['status'].startswith('204'),actual
  row['actual_provider_status']=actual['status']
  if fault['mode']=='change_after_complete':
   assert path.startswith('/changed/files/')
   (root/'changed/files/sample').write_bytes(external_large)
   start_response(actual['status'],actual['headers']);return [body]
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
  table=c.execute("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='direct_webdav_move_v1')").fetchone()[0]
  return dict(baseline=c.execute('SELECT path,entry,stamp FROM direct_files ORDER BY path').fetchall(),pending=c.execute('SELECT path FROM client_pending ORDER BY path').fetchall(),dirty=c.execute('SELECT shard FROM direct_dirty ORDER BY shard').fetchall(),attempts=c.execute('SELECT * FROM direct_webdav_move_v1').fetchall() if table else [],marker=c.execute("SELECT value FROM meta WHERE key='direct_webdav_move_required_v1'").fetchall())
result={}
try:
 time.sleep(.7);assert t.is_alive() and not errs
 source=BASE/'source';source.mkdir();f=source/'sample';old=b'owned initial';f.write_bytes(old);(source/'neighbor').write_bytes(b'owned neighbor')
 args=['direct','--root',source,'--state',BASE/'state','--storage',conf('direct'),'--once'];run('initial',*args,'--initialize')
 target=root/'direct/files/sample';db=BASE/'state/direct.db';assert target.read_bytes()==old
 baseline=snapshot(db);assert baseline['attempts']==[] and baseline['marker']==[];meta={str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}
 payload=(bytes(range(251))*(large_length//251+1))[:large_length];f.write_bytes(payload)
 prior=target.stat();foreign=bytes([old[0]^1])+old[1:];target.write_bytes(foreign)
 os.utime(target,ns=(prior.st_atime_ns,prior.st_mtime_ns))
 count=len(requests);run('prior-content-conflict',*args,expect=1)
 assert b'Direct remote content conflict: sample' in (BASE/'prior-content-conflict.log').read_bytes()
 assert not any(m in ('PUT','MOVE','DELETE','MKCOL','COPY','PROPPATCH') and p.startswith('/direct/files/') for m,p in requests[count:])
 held=snapshot(db);assert held['baseline']==baseline['baseline'] and held['attempts']==[] and held['marker']==[]
 assert any(x[0]=='sample' for x in held['pending']) and target.read_bytes()==foreign and f.read_bytes()==payload
 target.write_bytes(old);os.utime(target,ns=(prior.st_atime_ns,prior.st_mtime_ns))
 result['prior_same_stat_conflict_before_stage']=True
 count=len(requests);fault['mode']='stage_reject';run('pre-MOVE-stage-failure',*args,expect=1);fault['mode']=None
 assert not any(m=='MOVE' and '/files/' in p for m,p in requests[count:]) and len(move_events)==0 and target.read_bytes()==old
 after_stage=snapshot(db);assert after_stage['baseline']==baseline['baseline'] and after_stage['attempts']==[] and after_stage['marker']==[] and any(x[0]=='sample' for x in after_stage['pending'])
 assert {str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}==meta
 run('ordinary-no-MOVE-reconnect',*args);assert target.read_bytes()==payload and snapshot(db)['attempts']==[] and snapshot(db)['marker']==[]
 result['normal_initial_and_proven_no_move_retry']=True
 baseline=snapshot(db);meta={str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}
 new=(bytes(range(250,-1,-1))*(large_length//251+1))[:large_length];f.write_bytes(new)
 fault['mode']='hide_success';run('move-committed-response-hidden',*args,expect=1);fault['mode']=None
 assert len(move_events)==1 and move_events[-1]['actual_provider_status'].startswith('204');assert target.read_bytes()==new
 after=snapshot(db);assert after['baseline']==baseline['baseline'] and any(x[0]=='sample' for x in after['pending']) and len(after['attempts'])==1 and len(after['marker'])==1
 assert after['attempts'][0][0]==after['marker'][0][0] and after['attempts'][0][1]=='sample' and after['attempts'][0][7]==move_events[-1]['path'].removeprefix('/direct/')
 assert {str(p.relative_to(root)):h(p) for p in (root/'direct/.cloudsync-direct/index').glob('*.sqlite')}==meta
 external=b'owned independent external revision';target.write_bytes(external);assert target.read_bytes()==external
 # Exclusions cannot silently clear the uncertain intent or allow another MOVE.
 (BASE/'state'/'exclusions.manual.txt').write_text('path:sample\n')
 for label in ('reconnect-excluded','reconnect-selected'):
  count=len(requests);run(label,*args,expect=1);assert len(requests)==count and snapshot(db)==after
  assert target.read_bytes()==external and f.read_bytes()==new and (root/'direct/files/neighbor').read_bytes()==b'owned neighbor'
  (BASE/'state'/'exclusions.manual.txt').write_text('')
 result['hidden_completed_move_no_replay_both_versions']=True
 # Separate owned workspace: provider really returned success but a foreign
 # same-size revision appears before the caller receives it. Do not acknowledge.
 source2=BASE/'source-changed';source2.mkdir();f2=source2/'sample';f2.write_bytes(old);db2=BASE/'state-changed'/'direct.db';args2=['direct','--root',source2,'--state',BASE/'state-changed','--storage',conf('changed'),'--once'];run('changed-initialize',*args2,'--initialize');before2=snapshot(db2);f2.write_bytes(payload)
 fault['mode']='change_after_complete';run('confirmed-move-foreign-same-size',*args2,expect=1);fault['mode']=None
 assert (root/'changed/files/sample').read_bytes()==external_large and f2.read_bytes()==payload
 after2=snapshot(db2);assert after2['baseline']==before2['baseline'] and len(after2['attempts'])==1 and len(after2['marker'])==1 and any(x[0]=='sample' for x in after2['pending'])
 count=len(requests);run('changed-reconnect',*args2,expect=1);assert len(requests)==count and snapshot(db2)==after2 and (root/'changed/files/sample').read_bytes()==external_large
 # Independent selected directory replacement, even with delete enabled:
 # local old tree is moved outside selected source; remote tree is never touched.
 source3=BASE/'source-type-change';source3.mkdir();tree=source3/'tree';tree.mkdir()
 (tree/'child').write_bytes(b'owned old child');(tree/'nested').mkdir();(tree/'nested'/'leaf').write_bytes(b'owned old leaf')
 (source3/'neighbor').write_bytes(b'owned type neighbor')
 db3=BASE/'state-type-change'/'direct.db';args3=['direct','--root',source3,'--state',BASE/'state-type-change','--storage',conf('type-change'),'--delete-remote','--once']
 run('type-change-initialize',*args3,'--initialize')
 remote3=root/'type-change/files';old_tree=remote3/'tree'
 def tree_census(path):
  return sorted((p.relative_to(path).as_posix(),'dir' if p.is_dir() else h(p)) for p in path.rglob('*'))
 before3=snapshot(db3);before_tree=tree_census(remote3)
 assert old_tree.is_dir() and (old_tree/'child').read_bytes()==b'owned old child' and (old_tree/'nested'/'leaf').read_bytes()==b'owned old leaf'
 assert before3['attempts']==[] and before3['marker']==[]
 tree.rename(BASE/'retained-local-type-tree');tree.write_bytes(b'owned replacement')
 count=len(requests);run('type-change-held',*args3,expect=1)
 assert b'Direct WebDAV directory-to-file type change unresolved' in (BASE/'type-change-held.log').read_bytes()
 data_mutations=[(m,p) for m,p in requests[count:] if p.startswith('/type-change/files') and m in ('PUT','MOVE','DELETE','MKCOL','COPY','PROPPATCH')]
 assert data_mutations==[] and tree_census(remote3)==before_tree and tree.read_bytes()==b'owned replacement'
 after3=snapshot(db3);assert after3['baseline']==before3['baseline'] and after3['attempts']==[] and after3['marker']==[]
 assert any(x[0]=='tree' for x in after3['pending'])
 result['webdav_directory_type_change_retains_tree_no_data_writes']=True
 # Continuous worker enters a stop-only hold on unknown MOVE, without
 # consuming the already queued manual request or starting another pass.
 source4=BASE/'source-continuous';source4.mkdir();f4=source4/'sample';f4.write_bytes(old)
 state4=BASE/'state-continuous';db4=state4/'direct.db';args4=['direct','--root',source4,'--state',state4,'--storage',conf('continuous')]
 run('continuous-initialize',*args4,'--once','--initialize')
 before4=snapshot(db4);f4.write_bytes(payload)
 marker=state4/'sync.request';marker.write_bytes(b'37')
 continuous_log=BASE/'continuous-worker.log';stop=state4/'stop.request';fault['mode']='hide_success'
 with continuous_log.open('wb') as stream:
  proc=subprocess.Popen([str(EXE),*map(str,args4),'--interval','1'],env=ENV,stdout=stream,stderr=subprocess.STDOUT)
  continuous_evidence=dict(pid=proc.pid,started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
  try:
   deadline=time.monotonic()+90
   while time.monotonic()<deadline and proc.poll() is None:
    if b'SYNC ERROR WEBDAV_MOVE_UNRESOLVED:' in continuous_log.read_bytes():break
    time.sleep(.1)
   assert proc.poll() is None and b'SYNC ERROR WEBDAV_MOVE_UNRESOLVED:' in continuous_log.read_bytes()
   fault['mode']=None;count=len(requests);continuous_evidence['requests_at_hold']=count
   target4=root/'continuous/files/sample';assert target4.read_bytes()==payload
   target4.write_bytes(external)
   time.sleep(2.5)
   raw=continuous_log.read_bytes()
   assert raw.count(b'SYNC START')==1 and raw.count(b'SYNC ERROR')==1 and raw.count(b'SYNC STATUS {"state":"permanent-error","reason":"WEBDAV_MOVE_UNRESOLVED"}')==1
   assert len(requests)==count and marker.read_bytes()==b'37' and target4.read_bytes()==external
   continuous_evidence['requests_after_wait']=len(requests);continuous_evidence['manual_marker_hex']=marker.read_bytes().hex();continuous_evidence['sync_starts']=raw.count(b'SYNC START');continuous_evidence['sync_errors']=raw.count(b'SYNC ERROR')
  finally:
   stop.write_bytes(b'0');proc.wait(timeout=10)
 assert proc.returncode==0 and marker.read_bytes()==b'37' and not stop.exists()
 continuous_evidence.update(natural_exit=proc.returncode,stop_consumed=not stop.exists(),finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 logs.append(dict(tag='continuous-worker',exit=proc.returncode,sha256=h(continuous_log)))
 after4=snapshot(db4);assert after4['baseline']==before4['baseline'] and len(after4['attempts'])==1 and len(after4['marker'])==1
 count=len(requests);run('continuous-held-reopen',*args4,'--once',expect=1)
 assert len(requests)==count and marker.read_bytes()==b'37' and snapshot(db4)==after4 and target4.read_bytes()==external
 continuous_evidence.update(requests_at_reopen=count,requests_after_reopen=len(requests));result['continuous_worker_evidence']=continuous_evidence
 result['continuous_stop_only_hold_manual_request_preserved']=True
 result.update(status='PASS_PROTECTIVE_GUARD',confirmed_move_foreign_same_size_not_acknowledged=True,foreign_reconnect_no_remote_io=True)
except Exception as e:result=dict(status='HOLD',reason=repr(e),traceback=traceback.format_exc(),partial=result)
finally:ctl['loop'].call_soon_threadsafe(ctl['done'].set);t.join(10)
result.update(server_natural_shutdown=not t.is_alive() and not errs,server_errors=errs)
result['wsgi_request_count']=len(requests)
if (BASE/'access.log').is_file():
 wire=(BASE/'access.log').read_text().splitlines();result.update(wire_count=len(wire),all_wire_expected=bool(wire) and all((' '+{'h1':'1.1','h2':'2','h3':'3'}[mode]+' ' in line) for line in wire),wire_sha=h(BASE/'access.log'))
 if result['status']=='PASS_PROTECTIVE_GUARD' and not result['all_wire_expected']:result['status']='HOLD_WIRE_VERSION'
 # H3 stream abort can lack a completed access-log row; never infer one.
 if result['status']=='PASS_PROTECTIVE_GUARD' and mode!='h3' and len(wire)!=len(requests):result['status']='HOLD_HTTP_CENSUS'
elif result['status']=='PASS_PROTECTIVE_GUARD':result['status']='HOLD_MISSING_ACCESS_LOG'
receipt=dict(exe_sha256=h(EXE),baseline='exact SHA supplied for candidate; check source binding separately',mode=mode,result=result,large_calls=large_calls,move_events=move_events,logs=logs,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
(BASE/'receipt.json').write_text(json.dumps(receipt,indent=2));print(receipt,flush=True)

if result['status']!='PASS_PROTECTIVE_GUARD' or not result['server_natural_shutdown']:sys.exit(1)
