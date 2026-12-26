import sys,os,json,hashlib,threading,asyncio,socket,time,datetime,ssl
from pathlib import Path
from wsgidav.wsgidav_app import WsgiDAVApp
from hypercorn.config import Config
from hypercorn.asyncio import serve
import httpx,ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
BASE=Path(sys.argv[1]).resolve();BASE.mkdir(exist_ok=False);root=BASE/'owned';root.mkdir()
ca=BASE/'fixture-ca.pem';cert=BASE/'fixture-leaf.pem';key=BASE/'fixture-leaf.key';now=datetime.datetime.now(datetime.timezone.utc)
ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048);ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Owned fixture CA')]);ski=x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
ca_cert=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(hours=2)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(ski,critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),critical=False).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True).sign(ca_key,hashes.SHA256())
leaf_key=rsa.generate_private_key(public_exponent=65537,key_size=2048);leaf_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'127.0.0.1')]);leaf=x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False).add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),critical=False).add_extension(x509.KeyUsage(True,False,True,False,False,False,False,False,False),critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(ca_key,hashes.SHA256())
ca.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM));cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM));key.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))

with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
app=WsgiDAVApp(dict(provider_mapping={'/':str(root)},http_authenticator={'domain_controller':None},simple_dc={'user_mapping':{'*':{'fixture':{'password':'fixture-only-pass','roles':['admin']}}}},verbose=0));records=[];wire=[]
def observed_app(env,start):
 def capture(status,headers,exc=None):
  if env['REQUEST_METHOD']=='MOVE':wire.append(dict(method='MOVE',wire=env.get('SERVER_PROTOCOL'),if_present=bool(env.get('HTTP_IF')),if_match_present=bool(env.get('HTTP_IF_MATCH')),overwrite=env.get('HTTP_OVERWRITE'),status=status))
  return start(status,headers,exc)
 return app(env,capture)
cfg=Config();cfg.bind=[f'127.0.0.1:{port}'];cfg.certfile=str(cert);cfg.keyfile=str(key);cfg.alpn_protocols=['h2'];cfg.accesslog=str(BASE/'access.log');cfg.errorlog=str(BASE/'error.log');cfg.access_log_format='%(m)s %(U)s %(H)s %(s)s';ctl={};ready=threading.Event();errors=[]
async def server():
 ctl['loop']=asyncio.get_running_loop();ctl['done']=asyncio.Event();ready.set();await serve(observed_app,cfg,shutdown_trigger=ctl['done'].wait,mode='wsgi')
def worker():
 try:asyncio.run(server())
 except Exception as e:errors.append(repr(e))
t=threading.Thread(target=worker,daemon=True);t.start();assert ready.wait(5)
url=f'https://127.0.0.1:{port}';result={}
try:
 time.sleep(.6);assert t.is_alive() and not errors
 ctx=ssl.create_default_context(cafile=str(ca))
 with httpx.Client(http2=True,verify=ctx,trust_env=False,auth=('fixture','fixture-only-pass'),timeout=15,follow_redirects=False) as client:
  def etag(name):
   r=client.head(url+'/'+name);assert r.status_code==200 and r.http_version=='HTTP/2';tag=r.headers['etag'];assert tag.startswith('"') and tag.endswith('"') and not tag.startswith('W/');return tag
  def set_file(name,data):(root/name).write_bytes(data)
  def remove_owned(name):
   p=root/name
   if p.exists():p.unlink()
  def move(label,headers,expected_status,expected_source,expected_target):
   r=client.request('MOVE',url+'/stage',headers={'Destination':url+'/target',**headers});assert r.http_version=='HTTP/2';src=(root/'stage').read_bytes() if (root/'stage').exists() else None;dst=(root/'target').read_bytes() if (root/'target').exists() else None
   records.append(dict(label=label,expected_status=expected_status,status=r.status_code,source_expected=src==expected_source,target_expected=dst==expected_target,stage_sha=None if src is None else hashlib.sha256(src).hexdigest(),target_sha=None if dst is None else hashlib.sha256(dst).hexdigest()))
  source=b'owned stage bytes';prior=b'prior owned target';external=b'external owned revision distinct length'
  set_file('stage',source);set_file('target',prior);old=etag('target');stage_etag=etag('stage');set_file('target',external);current=etag('target');assert old!=current
  move('stale-destination-tagged-if',{'Overwrite':'T','If':f'<{url}/stage> ([{stage_etag}]) <{url}/target> ([{old}])'},412,source,external)
  set_file('stage',source);set_file('target',external);stage_etag=etag('stage');current=etag('target')
  move('current-source-and-destination-tagged-if',{'Overwrite':'T','If':f'<{url}/stage> ([{stage_etag}]) <{url}/target> ([{current}])'},204,None,source)
  set_file('stage',source);set_file('target',external)
  move('existing-overwrite-false',{'Overwrite':'F'},412,source,external)
  set_file('stage',source);remove_owned('target')
  move('absent-overwrite-false',{'Overwrite':'F'},201,None,source)
  set_file('stage',source);set_file('target',external);old_stage=etag('stage');set_file('stage',source+b'changed');assert etag('stage')!=old_stage
  move('stale-source-if-match',{'Overwrite':'T','If-Match':old_stage},412,source+b'changed',external)
 result['all_expected']=all(v['expected_status']==v['status'] and v['source_expected'] and v['target_expected'] for v in records);result['status']='PASS_QUALIFIED_FIXTURE_ONLY' if result['all_expected'] else 'HOLD_UNQUALIFIED'
except Exception as e:result.update(status='HOLD',error=repr(e))
finally:ctl['loop'].call_soon_threadsafe(ctl['done'].set);t.join(10);result['natural_shutdown']=not t.is_alive() and not errors;result['errors']=errors
receipt=dict(result=result,records=records,wire=wire,scope='owned synthetic WebDAV strict H2 only, no product/actual provider qualification',utc=datetime.datetime.now(datetime.timezone.utc).isoformat());p=BASE/'receipt.json';p.write_text(json.dumps(receipt,indent=2));print(receipt);print('receipt',hashlib.sha256(p.read_bytes()).hexdigest(),p.stat().st_size);sys.exit(0 if result.get('all_expected') and result['natural_shutdown'] else 1)