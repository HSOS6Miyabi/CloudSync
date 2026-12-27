"""Owned loopback Direct WebDAV dual-protocol (HTTP/2 & HTTP/3) regression & general matrix:
exit 0 requires strict wire-version negotiation (no fallback counted as h3), CA trust gates,
MOVE conditional failure & lost-response protective holds, full-byte final digest verification,
and (unless --guard-only is passed) the complete Direct bidirectional general matrix.

Usage: script.py exact-exe sha256 new-dir h1|h2|h3 owned-cert-dir [--guard-only] [--unqualified-bidir-hold]
Never use a real storage URL or credentials.
"""
import xml.etree.ElementTree as ET
import traceback, os, sys, json, hashlib, subprocess, threading, time, datetime, socket, asyncio, sqlite3, contextlib, shutil, uuid
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from wsgidav.wsgidav_app import WsgiDAVApp
from hypercorn.config import Config
from hypercorn.asyncio import serve

ET.register_namespace('D', 'DAV:')

BASE = Path(sys.argv[3]).resolve()
BASE.mkdir(exist_ok=False)
EXE = Path(sys.argv[1]).resolve()
GUARD_ONLY = '--guard-only' in sys.argv[6:]
UNQUALIFIED_BIDIR_HOLD = '--unqualified-bidir-hold' in sys.argv[6:]
UNQUALIFIED_BIDIR_ONLY = '--unqualified-bidir-hold-only' in sys.argv[6:]
assert not UNQUALIFIED_BIDIR_ONLY or UNQUALIFIED_BIDIR_HOLD, 'explicit narrow hold scope required'
assert not UNQUALIFIED_BIDIR_HOLD or (GUARD_ONLY and sys.argv[4] == 'h2'), 'explicit H2 guard-only scope required'
F0_MATRIX_EXE = next((Path(a.split('=', 1)[1]).resolve() for a in sys.argv[6:] if a.startswith('--f0-matrix-exe=')), None)
h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
sha_bytes = lambda b: hashlib.sha256(b).hexdigest()

assert h(EXE) == sys.argv[2].lower(), f'EXE SHA-256 mismatch: {h(EXE)} != {sys.argv[2].lower()}'

win = Path(os.environ['SystemRoot']).resolve(strict=True)
assert str(win).lower() == r'c:\windows'
for leaf in ('profile', 'profile/local', 'profile/roaming', 'temp'):
    (BASE / leaf).mkdir()

ENV = {
    'SystemRoot': str(win),
    'WINDIR': str(win),
    'SYSTEMDRIVE': 'C:',
    'PATH': str(win / 'System32') + ';' + str(win),
    'USERPROFILE': str(BASE / 'profile'),
    'HOME': str(BASE / 'profile'),
    'APPDATA': str(BASE / 'profile/roaming'),
    'LOCALAPPDATA': str(BASE / 'profile/local'),
    'TEMP': str(BASE / 'temp'),
    'TMP': str(BASE / 'temp'),
    'NO_PROXY': '127.0.0.1,localhost',
    'no_proxy': '127.0.0.1,localhost',
    'CLOUDSYNC_USN_ACCESS': 'off',
    'AWS_EC2_METADATA_DISABLED': 'true',
}

cap_proc = subprocess.run([str(EXE), 'transport-capabilities'], env=ENV, capture_output=True, timeout=15, check=True)
CAP = json.loads(cap_proc.stdout)
mode = sys.argv[4]
assert mode in ('h1', 'h2', 'h3')
assert mode != 'h3' or CAP.get('webdav_http3') is True, 'H3 not compiled; no server launched'

EXPECTED_ACTUAL = {'h1': 'http/1.1', 'h2': 'h2', 'h3': 'h3'}[mode]
EXPECTED_WSGI_PROTO = {'h1': 'HTTP/1.1', 'h2': 'HTTP/2', 'h3': 'HTTP/3'}[mode]
EXPECTED_ACCESS_PROTO = {'h1': '1.1', 'h2': '2', 'h3': '3'}[mode]

root = BASE / 'remote'
root.mkdir()
for sub in ('direct', 'changed', 'probe', 'probe-wrong', 'type-change', 'continuous', 'cond412', 'additions412', 'digest-tag', 'bidir', 'f0-matrix'):
    (root / sub).mkdir()

prior_certs = Path(sys.argv[5]).resolve(strict=True)
ca = prior_certs / 'ca.pem'
cert = prior_certs / 'leaf.pem'
key = prior_certs / 'leaf.key'
assert ca.is_file() and cert.is_file() and key.is_file()

def generate_untrusted_ca(dest: Path) -> Path:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Owned Untrusted Wrong WebDAV CA')])
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=4))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    dest.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    return dest

wrong_ca = generate_untrusted_ca(BASE / 'wrong-ca.pem')

sock_kind = socket.SOCK_DGRAM if mode == 'h3' else socket.SOCK_STREAM
owned_socket = socket.socket(socket.AF_INET, sock_kind)
owned_socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
owned_socket.set_inheritable(False)
owned_socket.bind(('127.0.0.1', 0))
owned_socket.setblocking(False)
bound = owned_socket.getsockname()
port = bound[1]
if mode != 'h3':
    owned_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

ready = threading.Event()

class OwnedConfig(Config):
    socket_given = False
    def _create_sockets(self, binds, type_=socket.SOCK_STREAM):
        if not binds:
            return []
        assert binds == ['127.0.0.1:0'] and type_ == sock_kind and not self.socket_given
        self.socket_given = True
        return [owned_socket]
    def create_sockets(self):
        assert not self.socket_given
        res = super().create_sockets()
        expected_socks = res.quic_sockets if mode == 'h3' else res.secure_sockets
        other_socks = res.secure_sockets if mode == 'h3' else res.quic_sockets
        assert self.socket_given and expected_socks == [owned_socket] and not res.insecure_sockets and not other_socks
        ready.set()
        return res

app = WsgiDAVApp(dict(
    provider_mapping={'/': str(root)},
    http_authenticator={'domain_controller': None},
    simple_dc={'user_mapping': {'*': {'fixture': {'password': 'fixture-only-pass', 'roles': ['admin']}}}},
    verbose=0,
))

large_length = 8 * 1024 * 1024 + 77
fault = {'mode': None, 'digest_armed': False, 'digest_moved': False, 'digest_first_get': False, 'digest_mutated': False}
move_events = []
large_calls = []
requests = []
requests_detail = []
digest_proof = []
external_large = b'Z' * large_length
digest_old, digest_desired, digest_foreign = [bytes((i + seed) % 251 for i in range(2048)) for seed in (7, 37, 71)]
digest_target_url_path = '/digest-tag/files/sample'
digest_target_file = root / 'digest-tag/files/sample'

def materialize_wsgi(environ):
    resp = {}
    def capture(status, headers, exc_info=None):
        resp.update(status=status, headers=list(headers))
        return lambda data: None
    reply = app(environ, capture)
    try:
        body = b''.join(reply)
    finally:
        if hasattr(reply, 'close'):
            reply.close()
    return resp, body

def observed_app(environ, start_response):
    method = environ['REQUEST_METHOD']
    path = environ['PATH_INFO']
    proto = environ.get('SERVER_PROTOCOL')
    length = int(environ.get('CONTENT_LENGTH') or 0)
    requests.append((method, path))
    # WSGI carries UTF-8 URL bytes through latin-1, while Hypercorn logs
    # the decoded URL. Preserve the request path used by the actual app.
    try:
        access_path = path.encode('latin-1').decode('utf-8')
    except UnicodeError:
        access_path = path
    detail = dict(method=method, path=access_path, wire=proto)
    if UNQUALIFIED_BIDIR_HOLD and method in ('MOVE', 'COPY'):
        detail['destination_path'] = urlsplit(environ.get('HTTP_DESTINATION', '')).path
        detail['overwrite'] = environ.get('HTTP_OVERWRITE')
    requests_detail.append(detail)

    if method == 'OPTIONS':
        resp, body = materialize_wsgi(environ)
        headers = list(resp['headers']) + [('x-cloudsync-empty-collection', '1')]
        start_response(resp['status'], headers)
        return [body]
    if method == 'CLOUDSYNC-REMOVE-EMPTY-COLLECTION':
        rel = path.strip('/')
        target_dir = (root / rel).resolve()
        if str(target_dir).startswith(str(root.resolve())) and target_dir != root.resolve() and target_dir.is_dir() and not any(target_dir.iterdir()):
            target_dir.rmdir()
            start_response('204 No Content', [('x-cloudsync-empty-collection', '1'), ('Content-Length', '0')])
            return [b'']
        start_response('409 Conflict', [('x-cloudsync-empty-collection', '1'), ('Content-Length', '0')])
        return [b'']

    if method == 'PUT' and '/files/.cloudsync-upload-' in path and length == large_length:
        large_calls.append(dict(path=path, length=length, if_none_match=environ.get('HTTP_IF_NONE_MATCH'), wire=proto, fault=fault['mode']))
        if fault['mode'] == 'stage_reject':
            partial = environ['wsgi.input'].read(128 * 1024)
            assert len(partial) == 128 * 1024
            body = b'Owned pre-MOVE stage rejection'
            start_response('503 Service Unavailable', [('Content-Length', str(len(body)))])
            return [body]

    if method == 'MOVE' and path.startswith('/additions412/files/.cloudsync-upload-') and fault['mode'] == 'plant_overwrite_f_race':
        assert environ.get('HTTP_OVERWRITE') == 'F', f"expected Overwrite: F, got {environ.get('HTTP_OVERWRITE')}"
        (root / 'additions412/files/race.txt').write_bytes(b'concurrent-remote-peer-won-race')
        actual, body = materialize_wsgi(environ)
        assert actual['status'].startswith('412'), f"expected WsgiDAV native 412 on Overwrite: F collision, got {actual}"
        move_events.append(dict(path=path, wire=proto, mode='plant_overwrite_f_race', overwrite='F', actual_provider_status=actual['status']))
        start_response(actual['status'], actual['headers'])
        return [body]

    if method == 'MOVE' and path.startswith('/cond412/files/.cloudsync-upload-') and fault['mode'] == 'move_412':
        move_events.append(dict(path=path, wire=proto, mode='move_412', actual_provider_status='412 Precondition Failed'))
        body = b'Owned MOVE 412 precondition failed before target overwrite'
        start_response('412 Precondition Failed', [('Content-Length', str(len(body)))])
        return [body]

    if method == 'MOVE' and '/files/.cloudsync-upload-' in path and fault['mode'] in ('hide_success', 'change_after_complete'):
        row = dict(path=path, wire=proto, mode=fault['mode'])
        move_events.append(row)
        actual, body = materialize_wsgi(environ)
        assert actual['status'].startswith('204'), actual
        row['actual_provider_status'] = actual['status']
        if fault['mode'] == 'change_after_complete':
            assert path.startswith('/changed/files/')
            (root / 'changed/files/sample').write_bytes(external_large)
            start_response(actual['status'], actual['headers'])
            return [body]
        body = b'Owned fixture withheld MOVE completion'
        start_response('503 Service Unavailable', [('Content-Length', str(len(body)))])
        return [body]

    if fault['digest_armed']:
        if method == 'MOVE' and path.startswith('/digest-tag/files/.cloudsync-upload-'):
            resp, body = materialize_wsgi(environ)
            assert resp['status'].startswith('204') and digest_target_file.read_bytes() == digest_desired
            fault['digest_moved'] = True
            digest_proof.append(dict(event='actual_move_complete', status=resp['status'], wire=proto, sha256=sha_bytes(digest_target_file.read_bytes())))
            start_response(resp['status'], resp['headers'])
            return [body]
        if path == digest_target_url_path and method == 'GET':
            resp, body = materialize_wsgi(environ)
            assert resp['status'].startswith('200') and len(body) == 2048
            if fault['digest_moved']:
                digest_proof.append(dict(event='target_get', wire=proto, sha256=sha_bytes(body), if_match=environ.get('HTTP_IF_MATCH')))
                fault['digest_first_get'] = True
            start_response(resp['status'], resp['headers'])
            return [body]
        if path == digest_target_url_path and method == 'PROPFIND':
            resp, body = materialize_wsgi(environ)
            if resp['status'].startswith('207'):
                xml = ET.fromstring(body)
                tag = xml.find('.//{DAV:}getetag')
                assert tag is not None and tag.text
                raw_tag = tag.text.strip('"')
                tag.text = '"' + raw_tag + '"'
                body = ET.tostring(xml, encoding='utf-8', xml_declaration=True)
                resp['headers'] = [(k, v) for k, v in resp['headers'] if k.lower() != 'content-length'] + [('Content-Length', str(len(body)))]
                if fault['digest_moved']:
                    digest_proof.append(dict(event='quoted_propfind', wire=proto, tag=tag.text, after_first_get=fault['digest_first_get'], after_mutation=fault['digest_mutated']))
                    if fault['digest_first_get'] and not fault['digest_mutated']:
                        assert digest_target_file.read_bytes() == digest_desired
                        st = digest_target_file.stat()
                        digest_target_file.write_bytes(digest_foreign)
                        os.utime(digest_target_file, ns=(st.st_atime_ns, st.st_mtime_ns))
                        now_st = digest_target_file.stat()
                        assert now_st.st_mtime_ns == st.st_mtime_ns and now_st.st_size == st.st_size
                        fault['digest_mutated'] = True
                        digest_proof.append(dict(event='foreign_same_size_same_mtime_after_first_digest', old_sha256=sha_bytes(digest_desired), new_sha256=sha_bytes(digest_foreign)))
            start_response(resp['status'], resp['headers'])
            return [body]

    return app(environ, start_response)

cfg = OwnedConfig()
cfg.bind = [] if mode == 'h3' else ['127.0.0.1:0']
cfg.quic_bind = ['127.0.0.1:0'] if mode == 'h3' else []
cfg.insecure_bind = []
cfg.workers = 1
cfg.keep_alive_max_requests = 100000
cfg.certfile = str(cert)
cfg.keyfile = str(key)
cfg.alpn_protocols = [{'h1': 'http/1.1', 'h2': 'h2', 'h3': 'h3'}[mode]]
cfg.accesslog = str(BASE / 'access.log')
cfg.errorlog = str(BASE / 'error.log')
cfg.access_log_format = '%(m)s %(U)s %(H)s %(s)s'

ctl = {}
errs = []
async def server():
    ctl['loop'] = asyncio.get_running_loop()
    ctl['done'] = asyncio.Event()
    await serve(observed_app, cfg, shutdown_trigger=ctl['done'].wait, mode='wsgi')

def worker():
    try:
        asyncio.run(server())
    except Exception as e:
        errs.append(repr(e))

t = threading.Thread(target=worker, daemon=False)
t.start()
assert ready.wait(5), 'server socket handoff deadline exceeded'

logs = []
negotiated_events = []

def parse_webdav_http_events(stdout_bytes: bytes):
    events = []
    for line in stdout_bytes.decode('utf-8', errors='replace').splitlines():
        if line.startswith('WEBDAV HTTP '):
            events.append(json.loads(line[len('WEBDAV HTTP '):]))
    return events

def validate_access_log_census(requests_detail, access_lines, expected_proto, allow_h2_aborted=False):
    """Match Hypercorn access rows to observed WSGI calls, allowing only proven H2 abort rows."""
    import re
    access = []
    row_re = re.compile(r'^\[.*\] \[\d+\] \[INFO\] (\S+) (.+) (\S+) (\S+)$')
    for number, line in enumerate(access_lines, 1):
        match = row_re.fullmatch(line)
        assert match is not None, f'access log line {number} has an unexpected format: {line!r}'
        method, path, proto, status = match.groups()
        assert proto == expected_proto, f'access log line {number} used wire protocol {proto!r}, expected {expected_proto!r}'
        access.append((method, path, status))

    requested = {}
    for row in requests_detail:
        assert row.get('wire') == {'1.1': 'HTTP/1.1', '2': 'HTTP/2', '3': 'HTTP/3'}[expected_proto], row
        key = (row['method'], row['path'])
        requested[key] = requested.get(key, 0) + 1

    logged = {}
    statuses = {}
    for method, path, status in access:
        key = (method, path)
        logged[key] = logged.get(key, 0) + 1
        statuses.setdefault(key, []).append(status)

    aborted_extras = 0
    for key in set(requested) | set(logged):
        request_count = requested.get(key, 0)
        logged_count = logged.get(key, 0)
        status_rows = statuses.get(key, [])
        dash_count = status_rows.count('-')
        extra_count = logged_count - request_count
        if extra_count == 0 and dash_count == 0:
            continue
        assert allow_h2_aborted, f'access/WSGI census mismatch for {key!r}: {logged_count} access rows, {request_count} WSGI calls'
        assert extra_count > 0 and extra_count == dash_count, (
            f'only excess aborted rows may be excluded for {key!r}: {logged_count} access rows, '
            f'{request_count} WSGI calls, {dash_count} aborted rows'
        )
        assert '204' in status_rows, f'aborted access row for {key!r} lacks its matching 204 completion'
        aborted_extras += extra_count

    return dict(access_count=len(access), wsgi_count=len(requests_detail), aborted_extra_count=aborted_extras)

def run(tag, *args, expect=0, check_primary_protocol=True):
    p = subprocess.run([str(EXE), *map(str, args)], env=ENV, capture_output=True, timeout=180)
    f = BASE / (tag + '.log')
    f.write_bytes(p.stdout + b'\n--- STDERR ---\n' + p.stderr)
    evts = parse_webdav_http_events(p.stdout)
    if check_primary_protocol:
        for ev in evts:
            assert ev.get('actual') == EXPECTED_ACTUAL and ev.get('fallback') is False, f'{tag}: unexpected protocol event {ev}'
        negotiated_events.extend(evts)
    logs.append(dict(tag=tag, exit=p.returncode, sha256=h(f), webdav_http_events=evts))
    print(tag, p.returncode, flush=True)
    if p.returncode != expect:
        raise RuntimeError(f'{tag}: expected {expect}, got {p.returncode}: {(p.stdout + p.stderr).decode("utf-8", errors="replace")[-1200:]}')
    return p

def conf(name, *, ca_path=None, h2_opt=None, h3_opt=None, strict_opt='true', endpoint_port=None, config_tag=None):
    use_ca = ca if ca_path is None else ca_path
    use_h2 = ('true' if mode == 'h2' else 'false') if h2_opt is None else h2_opt
    use_h3 = ('true' if mode == 'h3' else 'false') if h3_opt is None else h3_opt
    use_port = port if endpoint_port is None else endpoint_port
    fname = (config_tag or name) + '.json'
    p = BASE / fname
    opts = dict(
        endpoint=f'https://127.0.0.1:{use_port}',
        root='/' + name,
        username='fixture',
        password='fixture-only-pass',
        http2_enabled=use_h2,
        http3_enabled=use_h3,
        http_strict=strict_opt,
    )
    if use_ca:
        opts['tls_ca_file'] = str(use_ca)
    p.write_text(json.dumps(dict(backend='webdav', options=opts, credentials={})))
    return p

def snapshot(db):
    dest = BASE / 'diagnostic-copies' / uuid.uuid4().hex
    dest.mkdir(parents=True)
    for p in (db, db.with_name(db.name + '-wal')):
        if p.is_file():
            shutil.copyfile(p, dest / p.name)
    with contextlib.closing(sqlite3.connect((dest / db.name).resolve().as_uri() + '?mode=ro', uri=True)) as c:
        table = c.execute("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='direct_webdav_move_v1')").fetchone()[0]
        return dict(
            baseline=c.execute('SELECT path,entry,stamp FROM direct_files ORDER BY path').fetchall(),
            pending=c.execute('SELECT path FROM client_pending ORDER BY path').fetchall(),
            dirty=c.execute('SELECT shard FROM direct_dirty ORDER BY shard').fetchall(),
            attempts=c.execute('SELECT * FROM direct_webdav_move_v1').fetchall() if table else [],
            marker=c.execute("SELECT value FROM meta WHERE key='direct_webdav_move_required_v1'").fetchall(),
        )

def verify_h3_no_fallback_against_tcp_h2_only():
    aux_root = BASE / 'aux-h2-only-remote'
    (aux_root / 'probe').mkdir(parents=True)
    aux_app = WsgiDAVApp(dict(
        provider_mapping={'/': str(aux_root)},
        http_authenticator={'domain_controller': None},
        simple_dc={'user_mapping': {'*': {'fixture': {'password': 'fixture-only-pass', 'roles': ['admin']}}}},
        verbose=0,
    ))
    aux_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    aux_sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    aux_sock.set_inheritable(False)
    aux_sock.bind(('127.0.0.1', 0))
    aux_sock.setblocking(False)
    aux_port = aux_sock.getsockname()[1]
    aux_ready = threading.Event()
    class AuxCfg(Config):
        given = False
        def _create_sockets(self, binds, type_=socket.SOCK_STREAM):
            if not binds:
                return []
            self.given = True
            return [aux_sock]
        def create_sockets(self):
            r = super().create_sockets()
            aux_ready.set()
            return r
    acfg = AuxCfg()
    acfg.bind = ['127.0.0.1:0']
    acfg.quic_bind = []
    acfg.insecure_bind = []
    acfg.certfile = str(cert)
    acfg.keyfile = str(key)
    acfg.alpn_protocols = ['h2']
    actl = {}
    async def run_aux():
        actl['loop'] = asyncio.get_running_loop()
        actl['done'] = asyncio.Event()
        await serve(aux_app, acfg, shutdown_trigger=actl['done'].wait, mode='wsgi')
    at = threading.Thread(target=lambda: asyncio.run(run_aux()), daemon=False)
    at.start()
    assert aux_ready.wait(5)
    try:
        time.sleep(0.3)
        strict_h3_cfg = conf('probe', h2_opt='false', h3_opt='true', strict_opt='true', endpoint_port=aux_port, config_tag='aux-strict-h3-on-h2only')
        p_strict = run('h3-strict-refuses-h2-fallback', 'storage-test', '--storage', strict_h3_cfg, '--write', expect=1, check_primary_protocol=False)
        assert parse_webdav_http_events(p_strict.stdout) == []

        fallback_cfg = conf('probe', h2_opt='true', h3_opt='true', strict_opt='false', endpoint_port=aux_port, config_tag='aux-fallback-h2-reported')
        p_fb = run('h3-fallback-explicitly-marked-not-h3', 'storage-test', '--storage', fallback_cfg, '--write', expect=0, check_primary_protocol=False)
        fb_events = parse_webdav_http_events(p_fb.stdout)
        assert len(fb_events) >= 1 and all(e['actual'] == 'h2' and e['fallback'] is True and e['actual'] != 'h3' for e in fb_events), fb_events
        return dict(strict_h3_on_h2_only_rejected=True, fallback_reported_as_h2_not_h3=True, fallback_events=fb_events)
    finally:
        if 'loop' in actl and 'done' in actl:
            actl['loop'].call_soon_threadsafe(actl['done'].set)
        at.join(10)
        aux_sock.close()

def run_native_overwrite_f_move_412_check():
    """Exercise real WsgiDAV RFC 4918 412 Precondition Failed on MOVE Overwrite: F (--sync-additions race) over both H2 and H3."""
    src_add = BASE / 'source-additions412'
    src_add.mkdir()
    state_add = BASE / 'state-additions412'
    db_add = state_add / 'direct.db'
    args_add = ['direct', '--root', src_add, '--state', state_add, '--storage', conf('additions412'), '--sync-additions', '--once']
    run('additions412-init', *args_add, '--initialize')
    before_add = snapshot(db_add)
    (src_add / 'race.txt').write_bytes(b'local-addition-contender')
    fault['mode'] = 'plant_overwrite_f_race'
    run('additions412-native-wsgidav-412', *args_add, expect=1)
    fault['mode'] = None
    assert (root / 'additions412/files/race.txt').read_bytes() == b'concurrent-remote-peer-won-race'
    assert (src_add / 'race.txt').read_bytes() == b'local-addition-contender'
    after_add = snapshot(db_add)
    assert after_add['baseline'] == before_add['baseline'] and len(after_add['attempts']) == 1 and len(after_add['marker']) == 1
    stage_rel = after_add['attempts'][0][7]
    assert (root / 'additions412' / stage_rel).read_bytes() == b'local-addition-contender'
    count = len(requests)
    run('additions412-held-reopen', *args_add, expect=1)
    assert len(requests) == count and (root / 'additions412/files/race.txt').read_bytes() == b'concurrent-remote-peer-won-race'
    return dict(native_wsgidav_overwrite_f_move_412_hold=True)

def run_unqualified_bidirectional_hold():
    # One new, exact generic WsgiDAV scope. This implementation is known not
    # to qualify atomic destination replacement or same-stat strong versions.
    # Exercise only the distinct protective behavior, not the accepted F0 matrix.
    local = BASE / 'unqualified-bidir-local'
    state = BASE / 'unqualified-bidir-state'
    remote = root / 'unqualified-bidir'
    local.mkdir()
    remote.mkdir()
    config = conf('unqualified-bidir', config_tag='unqualified-bidir-storage')
    args = ('direct', '--root', local, '--state', state, '--storage', config,
            '--sync-bidirectional', '--once')
    update = 'a-existing-update.txt'
    delete = 'b-existing-delete.txt'
    neighbor = 'z-independent-neighbor.txt'
    old_update = b'owned previous update'
    old_delete = b'owned previous delete'
    new_update = b'owned new local update'
    nearby = b'owned independent neighbor'
    (local / update).write_bytes(old_update)
    (local / delete).write_bytes(old_delete)
    run('unqualified-bidir-init', *args, '--initialize')
    files = remote / 'files'
    assert (files / update).read_bytes() == old_update
    assert (files / delete).read_bytes() == old_delete

    def baseline():
        db = state / 'direct.db'
        # SQLite mode=ro can create zero-length WAL and SHM beside a
        # read-only connection. Always inspect an owned diagnostic copy,
        # never the actual Direct index which the next process must open.
        dest = BASE / 'diagnostic-copies' / uuid.uuid4().hex
        dest.mkdir(parents=True)
        original = (db, db.with_name(db.name + '-wal'), db.with_name(db.name + '-shm'))
        pin = lambda: {p.name: (p.stat().st_size, h(p)) for p in original if p.is_file()}
        before = pin()
        for p in original[:2]:
            if p.is_file():
                shutil.copyfile(p, dest / p.name)
        with contextlib.closing(sqlite3.connect((dest / db.name).resolve().as_uri() + '?mode=ro', uri=True)) as c:
            rows = dict((r[0], tuple(r[1:])) for r in c.execute(
                'SELECT path,size,digest,strong_etag FROM direct_bidirectional_baseline_v1'))
            journal = c.execute(
                'SELECT path,action,state FROM direct_bidirectional_journal_v1').fetchall()
        assert pin() == before, "diagnostic snapshot must not touch original index or sidecars"
        return rows, journal
    before, _ = baseline()
    assert update in before and delete in before and neighbor not in before
    (local / update).write_bytes(new_update)
    (local / delete).unlink()
    (local / neighbor).write_bytes(nearby)
    request_start = len(requests_detail)
    held = run('unqualified-bidir-held-with-independent-work',
               *args, '--delete-local', '--delete-remote')
    assert b'webdav_atomic_replacement_unsupported' in held.stdout
    assert b'webdav_delete_version_unqualified' in held.stdout
    assert (files / update).read_bytes() == old_update
    assert (files / delete).read_bytes() == old_delete
    assert (local / update).read_bytes() == new_update
    assert not (local / delete).exists()
    assert (local / neighbor).read_bytes() == nearby
    assert (files / neighbor).read_bytes() == nearby
    after, journal = baseline()
    assert after[update] == before[update] and after[delete] == before[delete]
    assert after[neighbor][0] == len(nearby)
    for expected in ((update, 'PUSH_UPDATE', 'CONFLICT_HELD'),
                     (delete, 'DELETE_REMOTE', 'CONFLICT_HELD'),
                     (neighbor, 'PUSH_CREATE', 'SETTLED')):
        assert journal.count(expected) == 1, expected
    assert not any(row[2] == 'PENDING' for row in journal)

    # Actual WSGI requests on the same strict H2 server are counted into
    # the complete telemetry census. No final mutation to either prior path,
    # including a staged MOVE/COPY destination, and no archive object.
    seen = requests_detail[request_start:]
    target_prefix = '/unqualified-bidir/files/'
    prior_paths = {target_prefix + update, target_prefix + delete}
    writes = [r for r in seen if r['method'] in ('PUT', 'DELETE', 'MOVE', 'COPY')]
    assert not any(r['path'] in prior_paths or r.get('destination_path') in prior_paths for r in writes)
    archive = remote / '.cloudsync-direct' / 'bidirectional-archive'
    assert not archive.exists() or not any(p.is_file() for p in archive.rglob('*'))
    assert not any('/bidirectional-archive/' in r['path'] or
                   '/bidirectional-archive/' in r.get('destination_path', '') for r in writes)
    neighbor_moves = [r for r in writes if r['method'] == 'MOVE' and
                      r.get('destination_path') == target_prefix + neighbor]
    assert len(neighbor_moves) == 1 and neighbor_moves[0].get('overwrite') == 'F'
    assert all(r['wire'] == EXPECTED_WSGI_PROTO for r in seen)
    return dict(prior_remote_bytes_preserved=True, local_intentions_preserved=True,
                prior_baselines_unchanged=True, both_conflict_held=True,
                no_archive_or_prior_target_mutation=True, independent_neighbor_settled=True,
                neighbor_overwrite_f=True, pending_count=0, wsgi_requests_delta=len(seen))


def run_general_bidirectional_matrix():
    b_local = BASE / 'bidir-local'
    b_state = BASE / 'bidir-state'
    b_remote = root / 'bidir'
    b_rfiles = b_remote / 'files'
    b_local_arch = b_local / '.cloudsync-work' / 'bidirectional-archive'
    b_remote_arch = b_remote / '.cloudsync-direct' / 'bidirectional-archive'
    b_local.mkdir()
    b_cfg = conf('bidir', config_tag='bidir-main')
    base_args = ['direct', '--root', b_local, '--state', b_state, '--storage', b_cfg, '--sync-bidirectional']

    matrix = {}

    # 1. Initialize & Two-way additions (ASCII + Chinese paths)
    (b_local / 'alpha').mkdir()
    (b_local / '中文协作').mkdir()
    l_init_a = b'local-alpha-v1-\xe4\xb8\xad\xe6\x96\x87'
    l_init_zh = '本地初始文档内容-Wave29'.encode('utf-8')
    (b_local / 'alpha/from_local.txt').write_bytes(l_init_a)
    (b_local / '中文协作/本地新增.txt').write_bytes(l_init_zh)
    run('bidir-01-init', *base_args, '--once', '--initialize')
    assert (b_rfiles / 'alpha/from_local.txt').read_bytes() == l_init_a
    assert (b_rfiles / '中文协作/本地新增.txt').read_bytes() == l_init_zh

    (b_rfiles / 'beta').mkdir(parents=True, exist_ok=True)
    r_add_b = b'remote-beta-v1-payload'
    r_add_zh = '远端新增文档内容-Wave29'.encode('utf-8')
    (b_rfiles / 'beta/from_remote.txt').write_bytes(r_add_b)
    (b_rfiles / '中文协作/远端新增.txt').write_bytes(r_add_zh)
    (b_local / 'alpha/second_local.txt').write_bytes(b'second-local-v1')
    run('bidir-02-two-way-add', *base_args, '--once')
    assert (b_local / 'beta/from_remote.txt').read_bytes() == r_add_b
    assert (b_local / '中文协作/远端新增.txt').read_bytes() == r_add_zh
    assert (b_rfiles / 'alpha/second_local.txt').read_bytes() == b'second-local-v1'
    matrix['two_way_additions_readback'] = True

    # 2. Same-size + same-timestamp different-content in-place updates in BOTH directions + dual archive readback
    lf_target = b_local / 'alpha/second_local.txt'
    lf_stat = lf_target.stat()
    lf_updated = b'SECOND-LOCAL-V2'
    assert len(lf_updated) == lf_stat.st_size
    with lf_target.open('r+b') as fp:
        fp.seek(0)
        fp.write(lf_updated)
        fp.flush()
        os.fsync(fp.fileno())
    os.utime(lf_target, ns=(lf_stat.st_atime_ns, lf_stat.st_mtime_ns))
    assert lf_target.stat().st_mtime_ns == lf_stat.st_mtime_ns and lf_target.stat().st_size == lf_stat.st_size

    rf_target = b_rfiles / 'beta/from_remote.txt'
    rf_stat = rf_target.stat()
    rf_updated = b'REMOTE-BETA-V2-PAYLOAD'
    assert len(rf_updated) == rf_stat.st_size
    with rf_target.open('r+b') as fp:
        fp.seek(0)
        fp.write(rf_updated)
        fp.flush()
        os.fsync(fp.fileno())
    os.utime(rf_target, ns=(rf_stat.st_atime_ns, rf_stat.st_mtime_ns))
    assert rf_target.stat().st_mtime_ns == rf_stat.st_mtime_ns and rf_target.stat().st_size == rf_stat.st_size

    run('bidir-03-same-stat-diff-content', *base_args, '--once')
    assert (b_rfiles / 'alpha/second_local.txt').read_bytes() == lf_updated
    assert (b_local / 'beta/from_remote.txt').read_bytes() == rf_updated
    local_prev_archives = [p.read_bytes() for p in b_local_arch.glob('previous-*')] if b_local_arch.is_dir() else []
    assert r_add_b in local_prev_archives, 'missing local previous-* archive for remote->local same-stat update'
    remote_prev_archives = [p.read_bytes() for p in b_remote_arch.glob('previous-*')] if b_remote_arch.is_dir() else []
    assert b'second-local-v1' in remote_prev_archives, 'missing remote previous-* archive for local->remote same-stat update'
    matrix['same_size_same_timestamp_diff_content_and_dual_archive'] = True

    # 3. 1-to-1 Renames (both directions) + readback & old-path removal
    (b_local / 'alpha/second_local.txt').rename(b_local / 'alpha/renamed_local.txt')
    (b_rfiles / 'beta/from_remote.txt').rename(b_rfiles / 'beta/renamed_remote.txt')
    run('bidir-04-two-way-rename', *base_args, '--delete-local', '--delete-remote', '--once')
    assert not (b_local / 'alpha/second_local.txt').exists() and not (b_rfiles / 'alpha/second_local.txt').exists()
    assert not (b_local / 'beta/from_remote.txt').exists() and not (b_rfiles / 'beta/from_remote.txt').exists()
    assert (b_local / 'alpha/renamed_local.txt').read_bytes() == lf_updated
    assert (b_rfiles / 'alpha/renamed_local.txt').read_bytes() == lf_updated
    assert (b_local / 'beta/renamed_remote.txt').read_bytes() == rf_updated
    assert (b_rfiles / 'beta/renamed_remote.txt').read_bytes() == rf_updated
    matrix['two_way_rename_readback'] = True

    # 4. Bidirectional Delete Switches (OFF preserves peer; ON deletes & archives on BOTH ends)
    (b_local / 'del_box').mkdir()
    del_l_bytes = b'delete-from-local-archive-verify'
    del_r_bytes = b'delete-from-remote-archive-verify'
    (b_local / 'del_box/rm_by_local.txt').write_bytes(del_l_bytes)
    (b_local / 'del_box/rm_by_remote.txt').write_bytes(del_r_bytes)
    run('bidir-05-delete-seed', *base_args, '--once')
    assert (b_rfiles / 'del_box/rm_by_local.txt').read_bytes() == del_l_bytes
    assert (b_rfiles / 'del_box/rm_by_remote.txt').read_bytes() == del_r_bytes

    (b_local / 'del_box/rm_by_local.txt').unlink()
    (b_rfiles / 'del_box/rm_by_remote.txt').unlink()
    run('bidir-06-delete-switches-off', *base_args, '--once')
    assert not (b_local / 'del_box/rm_by_local.txt').exists()
    assert (b_rfiles / 'del_box/rm_by_local.txt').read_bytes() == del_l_bytes
    assert not (b_rfiles / 'del_box/rm_by_remote.txt').exists()
    assert (b_local / 'del_box/rm_by_remote.txt').read_bytes() == del_r_bytes

    run('bidir-07-delete-switches-on', *base_args, '--delete-local', '--delete-remote', '--once')
    assert not (b_local / 'del_box/rm_by_local.txt').exists() and not (b_rfiles / 'del_box/rm_by_local.txt').exists()
    assert not (b_local / 'del_box/rm_by_remote.txt').exists() and not (b_rfiles / 'del_box/rm_by_remote.txt').exists()
    local_del_archives = [p.read_bytes() for p in b_local_arch.glob('deleted-*')] if b_local_arch.is_dir() else []
    remote_del_archives = [p.read_bytes() for p in b_remote_arch.glob('deleted-*')] if b_remote_arch.is_dir() else []
    assert del_r_bytes in local_del_archives, 'missing local deleted-* archive'
    assert del_l_bytes in remote_del_archives, 'missing remote deleted-* archive'
    if (b_local / 'del_box').exists():
        (b_local / 'del_box').rmdir()
        run('bidir-07b-empty-dir-delete', *base_args, '--delete-local', '--delete-remote', '--once')
    assert not (b_local / 'del_box').exists() and not (b_rfiles / 'del_box').exists()
    matrix['delete_switches_and_dual_archive_readback'] = True

    # 5. Conflict preservation (default preserved_both) & Conflict copy (--conflict-copy)
    (b_local / 'conflict').mkdir()
    (b_local / 'conflict/doc.txt').write_bytes(b'conflict-base-v0')
    run('bidir-08-conflict-seed', *base_args, '--once')
    c_local_v1 = b'conflict-local-edit-v1'
    c_remote_v1 = b'conflict-remote-edit-v1'
    (b_local / 'conflict/doc.txt').write_bytes(c_local_v1)
    (b_rfiles / 'conflict/doc.txt').write_bytes(c_remote_v1)
    p_hold = run('bidir-09-conflict-preserve-both', *base_args, '--once')
    assert b'preserved_both' in p_hold.stdout
    assert (b_local / 'conflict/doc.txt').read_bytes() == c_local_v1
    assert (b_rfiles / 'conflict/doc.txt').read_bytes() == c_remote_v1

    p_cc = run('bidir-10-conflict-copy', *base_args, '--conflict-copy', '--once')
    assert b'conflict_copy' in p_cc.stdout
    assert (b_local / 'conflict/doc.txt').read_bytes() == c_local_v1
    assert (b_rfiles / 'conflict/doc.txt').read_bytes() == c_local_v1
    cc_local_files = list((b_local / 'conflict').glob('doc.conflict-remote-*.txt'))
    assert len(cc_local_files) == 1
    cc_name = cc_local_files[0].name
    assert (b_local / 'conflict' / cc_name).read_bytes() == c_remote_v1
    assert (b_rfiles / 'conflict' / cc_name).read_bytes() == c_remote_v1
    matrix['conflict_preserved_both_and_conflict_copy_readback'] = cc_name

    # 6. >300 directories pagination (PAGE_SIZE=256 + single-use continuation) & Chinese search + selective sync enforcement
    for i in range(1, 171):
        (b_local / f'分页目录-{i:03d}').mkdir(exist_ok=True)
    for i in range(151, 316):
        (b_rfiles / f'分页目录-{i:03d}').mkdir(parents=True, exist_ok=True)
    (b_local / '分页目录-010/研发中心_中文检索专项目录').mkdir(parents=True, exist_ok=True)
    (b_rfiles / '分页目录-280/归档中心_中文检索专项目录').mkdir(parents=True, exist_ok=True)
    (b_local / '受控排除目录').mkdir(exist_ok=True)
    (b_local / '受控排除目录/secret_local.txt').write_bytes(b'excluded-local-stay-only-local')
    (b_rfiles / '受控排除目录').mkdir(parents=True, exist_ok=True)
    (b_rfiles / '受控排除目录/secret_remote.txt').write_bytes(b'excluded-remote-stay-only-remote')

    sel_proc = subprocess.Popen(
        [str(EXE), 'direct-select', '--root', str(b_local), '--state', str(b_state), '--storage', str(b_cfg), 'serve'],
        env=ENV,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    def rpc(payload):
        sel_proc.stdin.write((json.dumps(payload, ensure_ascii=False) + '\n').encode('utf-8'))
        sel_proc.stdin.flush()
        while True:
            line = sel_proc.stdout.readline()
            assert line, f'EOF from direct-select serve: {sel_proc.stderr.read()}'
            text = line.decode('utf-8').strip()
            if text.startswith('WEBDAV HTTP '):
                ev = json.loads(text[len('WEBDAV HTTP '):])
                assert ev.get('actual') == EXPECTED_ACTUAL and ev.get('fallback') is False, f'direct-select serve unexpected protocol event: {ev}'
                negotiated_events.append(ev)
                continue
            return json.loads(text)

    hello = rpc({'op': 'hello'})
    assert hello['ok'] is True
    binding = hello['value']['binding']
    root_cursor = hello['value']['root']['cursor']
    rev0 = hello['value']['revision']

    page1 = rpc({'op': 'load', 'binding': binding, 'query': {'parent_cursor': root_cursor, 'continuation': '', 'search': ''}})
    assert page1['ok'] is True and len(page1['value']['entries']) == 256 and page1['value']['continuation'] != ''
    cont_token = page1['value']['continuation']

    page2 = rpc({'op': 'load', 'binding': binding, 'query': {'parent_cursor': root_cursor, 'continuation': cont_token, 'search': ''}})
    assert page2['ok'] is True and page2['value']['continuation'] == ''
    total_root_dirs = len(page1['value']['entries']) + len(page2['value']['entries'])
    assert total_root_dirs >= 318, f'expected >300 directories, got {total_root_dirs}'

    replay = rpc({'op': 'load', 'binding': binding, 'query': {'parent_cursor': root_cursor, 'continuation': cont_token, 'search': ''}})
    assert replay['ok'] is False

    zh_hits = []
    zh_cont = ''
    while True:
        sp = rpc({'op': 'load', 'binding': binding, 'query': {'parent_cursor': root_cursor, 'continuation': zh_cont, 'search': '中文检索专项', 'page_size': 16}})
        assert sp['ok'] is True
        zh_hits.extend(sp['value']['entries'])
        zh_cont = sp['value']['continuation']
        if not zh_cont:
            break
    zh_rels = sorted(e['relative'] for e in zh_hits)
    assert zh_rels == ['分页目录-010/研发中心_中文检索专项目录', '分页目录-280/归档中心_中文检索专项目录'], zh_rels

    sel_override = {'mode': 'overrides', 'value': {'default_include': True, 'prefix': [['受控排除目录', False]]}}
    prev_resp = rpc({'op': 'preview', 'binding': binding, 'expected_revision': rev0, 'selection': sel_override})
    assert prev_resp['ok'] is True
    commit_resp = rpc({'op': 'commit', 'binding': binding, 'expected_revision': rev0, 'selection': sel_override})
    assert commit_resp['ok'] is True and commit_resp['value']['result'] == 'committed'
    rev1 = int(commit_resp['value']['revision'])
    sel_proc.stdin.close()
    assert sel_proc.wait(timeout=15) == 0

    (b_local / 'alpha/included_after_select.txt').write_bytes(b'included-synced')
    run('bidir-11-selective-sync-enforced', *base_args, '--once')
    assert (b_rfiles / 'alpha/included_after_select.txt').read_bytes() == b'included-synced'
    assert not (b_rfiles / '受控排除目录/secret_local.txt').exists()
    assert not (b_local / '受控排除目录/secret_remote.txt').exists()
    assert (b_local / '受控排除目录/secret_local.txt').read_bytes() == b'excluded-local-stay-only-local'
    assert (b_rfiles / '受控排除目录/secret_remote.txt').read_bytes() == b'excluded-remote-stay-only-remote'

    (b_local / '受控排除目录/secret_local.txt').unlink()
    (b_rfiles / '受控排除目录/secret_remote.txt').unlink()
    for d in list(b_local.glob('分页目录-*')) + list(b_rfiles.glob('分页目录-*')):
        shutil.rmtree(d, ignore_errors=True)
    run('bidir-12-select-reset-all', 'direct-select', '--root', b_local, '--state', b_state, '--storage', b_cfg, 'apply', '--expected-revision', str(rev1), '--all')
    matrix['pagination_over_300_dirs_and_chinese_search'] = dict(total_root_dirs=total_root_dirs, chinese_hits=zh_rels)

    # 7. Pause & Resume in continuous watch mode (--interval 1)
    pause_log = BASE / 'bidir-pause-worker.log'
    pause_req = b_state / 'pause.request'
    stop_req = b_state / 'stop.request'
    with pause_log.open('wb') as stream:
        wproc = subprocess.Popen([str(EXE), *map(str, base_args), '--interval', '1'], env=ENV, stdout=stream, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and wproc.poll() is None:
                if b'SYNC SUMMARY' in pause_log.read_bytes():
                    break
                time.sleep(0.1)
            assert wproc.poll() is None and b'SYNC SUMMARY' in pause_log.read_bytes()

            pause_req.write_bytes(b'0')
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and wproc.poll() is None:
                if b'SYNC PAUSED' in pause_log.read_bytes():
                    break
                time.sleep(0.1)
            assert wproc.poll() is None and b'SYNC PAUSED' in pause_log.read_bytes()

            (b_local / 'pause_dir').mkdir(exist_ok=True)
            (b_rfiles / 'pause_dir').mkdir(parents=True, exist_ok=True)
            (b_local / 'pause_dir/while_paused_local.txt').write_bytes(b'paused-local-payload')
            (b_rfiles / 'pause_dir/while_paused_remote.txt').write_bytes(b'paused-remote-payload')
            time.sleep(2.2)
            assert not (b_rfiles / 'pause_dir/while_paused_local.txt').exists()
            assert not (b_local / 'pause_dir/while_paused_remote.txt').exists()

            summaries_before = pause_log.read_bytes().count(b'SYNC SUMMARY')
            pause_req.unlink()
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and wproc.poll() is None:
                raw = pause_log.read_bytes()
                if b'SYNC RESUMED' in raw and raw.count(b'SYNC SUMMARY') > summaries_before:
                    if (b_rfiles / 'pause_dir/while_paused_local.txt').exists() and (b_local / 'pause_dir/while_paused_remote.txt').exists():
                        break
                time.sleep(0.15)
            assert (b_rfiles / 'pause_dir/while_paused_local.txt').read_bytes() == b'paused-local-payload'
            assert (b_local / 'pause_dir/while_paused_remote.txt').read_bytes() == b'paused-remote-payload'
        finally:
            stop_req.write_bytes(b'0')
            wproc.wait(timeout=15)
    assert wproc.returncode == 0 and not stop_req.exists()
    evts = parse_webdav_http_events(pause_log.read_bytes())
    for ev in evts:
        assert ev.get('actual') == EXPECTED_ACTUAL and ev.get('fallback') is False
    logs.append(dict(tag='bidir-13-pause-resume-worker', exit=wproc.returncode, sha256=h(pause_log), webdav_http_events=evts))
    matrix['pause_and_resume_readback'] = True

    # 8. Post-crash durable journal recovery (both SETTLED mid-swap & ROLLED_BACK interrupted stage)
    crash_rel = 'crash_recovery/target.txt'
    (b_local / 'crash_recovery').mkdir(exist_ok=True)
    c_v1 = b'crash-initial-v1-bytes'
    c_v2 = b'crash-remote-v2-bytes-longer'
    c_v3 = b'crash-remote-v3-bytes-final-converge'
    (b_local / crash_rel).write_bytes(c_v1)
    run('bidir-14-crash-seed', *base_args, '--once')
    assert (b_rfiles / crash_rel).read_bytes() == c_v1

    bdb = b_state / 'direct.db'
    with contextlib.closing(sqlite3.connect(bdb)) as conn:
        v1_size, v1_b3 = conn.execute(
            'SELECT size, digest FROM direct_bidirectional_baseline_v1 WHERE path=?', (crash_rel,)
        ).fetchone()
    assert v1_size == len(c_v1)

    (b_local / 'crash_recovery/donor_v2.txt').write_bytes(c_v2)
    (b_local / 'crash_recovery/donor_v3.txt').write_bytes(c_v3)
    run('bidir-15-crash-donors', *base_args, '--once')
    with contextlib.closing(sqlite3.connect(bdb)) as conn:
        v2_size, v2_b3 = conn.execute(
            'SELECT size, digest FROM direct_bidirectional_baseline_v1 WHERE path=?', ('crash_recovery/donor_v2.txt',)
        ).fetchone()
        v3_size, v3_b3 = conn.execute(
            'SELECT size, digest FROM direct_bidirectional_baseline_v1 WHERE path=?', ('crash_recovery/donor_v3.txt',)
        ).fetchone()

    op_a = '000000000000000000000000000000a1'
    b_local_arch.mkdir(parents=True, exist_ok=True)
    (b_rfiles / crash_rel).write_bytes(c_v2)
    (b_local / crash_rel).rename(b_local_arch / f'previous-{op_a}')
    (b_local / '.cloudsync-work' / f'bidir-stage-{op_a}').write_bytes(c_v2)
    with contextlib.closing(sqlite3.connect(bdb)) as conn:
        conn.execute(
            "INSERT INTO direct_bidirectional_journal_v1(op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state) VALUES(?,?,?,?,?,?,?,NULL,'PENDING')",
            (op_a, crash_rel, 'PULL_UPDATE', v1_size, v1_b3, v2_size, v2_b3),
        )
        conn.commit()
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE);')
    for sidecar in (b_state / 'direct.db-wal', b_state / 'direct.db-shm'):
        if sidecar.exists() and sidecar.stat().st_size == 0:
            sidecar.unlink()

    p_rec_a = run('bidir-16-crash-recover-settled', *base_args, '--once')
    assert b'SYNC BIDIRECTIONAL RECOVERY' in p_rec_a.stdout and b'"outcome":"SETTLED"' in p_rec_a.stdout
    assert (b_local / crash_rel).read_bytes() == c_v2
    assert (b_rfiles / crash_rel).read_bytes() == c_v2
    assert (b_local_arch / f'previous-{op_a}').read_bytes() == c_v1
    assert not (b_local / '.cloudsync-work' / f'bidir-stage-{op_a}').exists()

    op_b = '000000000000000000000000000000b2'
    (b_rfiles / crash_rel).write_bytes(c_v3)
    (b_local / '.cloudsync-work' / f'bidir-stage-{op_b}').write_bytes(b'partial-corrupted-stage')
    with contextlib.closing(sqlite3.connect(bdb)) as conn:
        conn.execute(
            "INSERT INTO direct_bidirectional_journal_v1(op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state) VALUES(?,?,?,?,?,?,?,NULL,'PENDING')",
            (op_b, crash_rel, 'PULL_UPDATE', v2_size, v2_b3, v3_size, v3_b3),
        )
        conn.commit()
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE);')
    for sidecar in (b_state / 'direct.db-wal', b_state / 'direct.db-shm'):
        if sidecar.exists() and sidecar.stat().st_size == 0:
            sidecar.unlink()

    p_rec_b = run('bidir-17-crash-recover-rollback-and-converge', *base_args, '--once')
    assert b'SYNC BIDIRECTIONAL RECOVERY' in p_rec_b.stdout and b'"outcome":"ROLLED_BACK"' in p_rec_b.stdout
    assert (b_local_arch / f'retained-{op_b}').read_bytes() == b'partial-corrupted-stage'
    assert (b_local / crash_rel).read_bytes() == c_v3
    assert (b_rfiles / crash_rel).read_bytes() == c_v3
    matrix['crash_journal_recovery_settled_and_rolled_back'] = True
    return matrix

class _NarrowScopeComplete(Exception):
    """Skip already accepted guard scope after executing the narrow actual case."""

result = {}
try:
    time.sleep(0.5)
    assert t.is_alive() and not errs
    if UNQUALIFIED_BIDIR_ONLY:
        result['unqualified_bidirectional_hold'] = run_unqualified_bidirectional_hold()
        result.update(status='PASS_PROTECTIVE_GUARD', scope='unqualified-bidir-hold-only',
                      guard_only=True, negotiated_event_count=len(negotiated_events))
        raise _NarrowScopeComplete()

    wrong_probe_cfg = conf('probe-wrong', ca_path=wrong_ca, config_tag='probe-wrong-ca')
    p_wrong_probe = run('ca-wrong-storage-test-rejected', 'storage-test', '--storage', wrong_probe_cfg, '--write', expect=1, check_primary_protocol=False)
    assert parse_webdav_http_events(p_wrong_probe.stdout) == []
    assert not any((root / 'probe-wrong').iterdir())

    wrong_src = BASE / 'source-wrong-ca'
    wrong_src.mkdir()
    (wrong_src / 'sample').write_bytes(b'never-uploaded')
    p_wrong_direct = run('ca-wrong-direct-init-rejected', 'direct', '--root', wrong_src, '--state', BASE / 'state-wrong-ca', '--storage', wrong_probe_cfg, '--once', '--initialize', expect=1, check_primary_protocol=False)
    assert parse_webdav_http_events(p_wrong_direct.stdout) == []
    assert not any((root / 'probe-wrong').iterdir())

    p_ok_probe = run('ca-correct-storage-test-write', 'storage-test', '--storage', conf('probe'), '--write', expect=0)
    ok_evts = parse_webdav_http_events(p_ok_probe.stdout)
    assert len(ok_evts) >= 1 and all(e['actual'] == EXPECTED_ACTUAL and e['fallback'] is False for e in ok_evts)

    if not CAP.get('webdav_http3'):
        unavail_h3_cfg = conf('probe', h2_opt='false', h3_opt='true', config_tag='probe-unavail-h3')
        p_unavail = run('default-build-rejects-h3-option', 'storage-test', '--storage', unavail_h3_cfg, expect=1, check_primary_protocol=False)
        assert b'WebDAV HTTP/3 is unavailable in this build' in (p_unavail.stdout + p_unavail.stderr)
        result['default_build_h3_unavailable_gate'] = True
    elif mode == 'h3':
        result['h3_no_fallback_proof'] = verify_h3_no_fallback_against_tcp_h2_only()

    result['ca_correct_and_wrong_verified'] = True
    result.update(run_native_overwrite_f_move_412_check())

    source = BASE / 'source'
    source.mkdir()
    f = source / 'sample'
    old = b'owned initial'
    f.write_bytes(old)
    (source / 'neighbor').write_bytes(b'owned neighbor')
    args = ['direct', '--root', source, '--state', BASE / 'state', '--storage', conf('direct'), '--once']
    run('initial', *args, '--initialize')
    target = root / 'direct/files/sample'
    db = BASE / 'state/direct.db'
    assert target.read_bytes() == old
    baseline = snapshot(db)
    assert baseline['attempts'] == [] and baseline['marker'] == []
    meta = {str(p.relative_to(root)): h(p) for p in (root / 'direct/.cloudsync-direct/index').glob('*.sqlite')}

    payload = (bytes(range(251)) * (large_length // 251 + 1))[:large_length]
    f.write_bytes(payload)
    prior = target.stat()
    foreign = bytes([old[0] ^ 1]) + old[1:]
    target.write_bytes(foreign)
    os.utime(target, ns=(prior.st_atime_ns, prior.st_mtime_ns))
    count = len(requests)
    run('prior-content-conflict', *args, expect=1)
    assert b'Direct remote content conflict: sample' in (BASE / 'prior-content-conflict.log').read_bytes()
    assert not any(m in ('PUT', 'MOVE', 'DELETE', 'MKCOL', 'COPY', 'PROPPATCH') and p.startswith('/direct/files/') for m, p in requests[count:])
    held = snapshot(db)
    assert held['baseline'] == baseline['baseline'] and held['attempts'] == [] and held['marker'] == []
    assert any(x[0] == 'sample' for x in held['pending']) and target.read_bytes() == foreign and f.read_bytes() == payload
    target.write_bytes(old)
    os.utime(target, ns=(prior.st_atime_ns, prior.st_mtime_ns))
    result['prior_same_stat_conflict_before_stage'] = True

    count = len(requests)
    moves_before_stage = len(move_events)
    fault['mode'] = 'stage_reject'
    run('pre-MOVE-stage-failure', *args, expect=1)
    fault['mode'] = None
    assert not any(m == 'MOVE' and '/files/' in p for m, p in requests[count:]) and len(move_events) == moves_before_stage and target.read_bytes() == old
    after_stage = snapshot(db)
    assert after_stage['baseline'] == baseline['baseline'] and after_stage['attempts'] == [] and after_stage['marker'] == [] and any(x[0] == 'sample' for x in after_stage['pending'])
    assert {str(p.relative_to(root)): h(p) for p in (root / 'direct/.cloudsync-direct/index').glob('*.sqlite')} == meta
    run('ordinary-no-MOVE-reconnect', *args)
    assert target.read_bytes() == payload and snapshot(db)['attempts'] == [] and snapshot(db)['marker'] == []
    result['normal_initial_and_proven_no_move_retry'] = True

    baseline = snapshot(db)
    meta = {str(p.relative_to(root)): h(p) for p in (root / 'direct/.cloudsync-direct/index').glob('*.sqlite')}
    new = (bytes(range(250, -1, -1)) * (large_length // 251 + 1))[:large_length]
    f.write_bytes(new)
    moves_before_hide = len(move_events)
    fault['mode'] = 'hide_success'
    run('move-committed-response-hidden', *args, expect=1)
    fault['mode'] = None
    assert len(move_events) == moves_before_hide + 1 and move_events[-1]['actual_provider_status'].startswith('204')
    assert target.read_bytes() == new
    after = snapshot(db)
    assert after['baseline'] == baseline['baseline'] and any(x[0] == 'sample' for x in after['pending']) and len(after['attempts']) == 1 and len(after['marker']) == 1
    assert after['attempts'][0][0] == after['marker'][0][0] and after['attempts'][0][1] == 'sample' and after['attempts'][0][7] == move_events[-1]['path'].removeprefix('/direct/')
    assert {str(p.relative_to(root)): h(p) for p in (root / 'direct/.cloudsync-direct/index').glob('*.sqlite')} == meta
    external = b'owned independent external revision'
    target.write_bytes(external)
    assert target.read_bytes() == external
    (BASE / 'state' / 'exclusions.manual.txt').write_text('path:sample\n')
    for label in ('reconnect-excluded', 'reconnect-selected'):
        count = len(requests)
        run(label, *args, expect=1)
        assert len(requests) == count and snapshot(db) == after
        assert target.read_bytes() == external and f.read_bytes() == new and (root / 'direct/files/neighbor').read_bytes() == b'owned neighbor'
        (BASE / 'state' / 'exclusions.manual.txt').write_text('')
    result['hidden_completed_move_no_replay_both_versions'] = True

    src_c412 = BASE / 'source-cond412'
    src_c412.mkdir()
    (src_c412 / 'sample').write_bytes(old)
    db_c412 = BASE / 'state-cond412' / 'direct.db'
    args_c412 = ['direct', '--root', src_c412, '--state', BASE / 'state-cond412', '--storage', conf('cond412'), '--once']
    run('cond412-initialize', *args_c412, '--initialize')
    before_c412 = snapshot(db_c412)
    (src_c412 / 'sample').write_bytes(b'cond412-candidate-update')
    fault['mode'] = 'move_412'
    run('cond412-move-rejected', *args_c412, expect=1)
    fault['mode'] = None
    assert (root / 'cond412/files/sample').read_bytes() == old
    after_c412 = snapshot(db_c412)
    assert after_c412['baseline'] == before_c412['baseline'] and len(after_c412['attempts']) == 1 and len(after_c412['marker']) == 1
    count = len(requests)
    run('cond412-held-reopen', *args_c412, expect=1)
    assert len(requests) == count and (root / 'cond412/files/sample').read_bytes() == old
    result['move_412_condition_failure_protective_hold'] = True

    source2 = BASE / 'source-changed'
    source2.mkdir()
    f2 = source2 / 'sample'
    f2.write_bytes(old)
    db2 = BASE / 'state-changed' / 'direct.db'
    args2 = ['direct', '--root', source2, '--state', BASE / 'state-changed', '--storage', conf('changed'), '--once']
    run('changed-initialize', *args2, '--initialize')
    before2 = snapshot(db2)
    f2.write_bytes(payload)
    fault['mode'] = 'change_after_complete'
    run('confirmed-move-foreign-same-size', *args2, expect=1)
    fault['mode'] = None
    assert (root / 'changed/files/sample').read_bytes() == external_large and f2.read_bytes() == payload
    after2 = snapshot(db2)
    assert after2['baseline'] == before2['baseline'] and len(after2['attempts']) == 1 and len(after2['marker']) == 1 and any(x[0] == 'sample' for x in after2['pending'])
    count = len(requests)
    run('changed-reconnect', *args2, expect=1)
    assert len(requests) == count and snapshot(db2) == after2 and (root / 'changed/files/sample').read_bytes() == external_large

    src_dt = BASE / 'source-digest-tag'
    src_dt.mkdir()
    (src_dt / 'sample').write_bytes(digest_old)
    db_dt = BASE / 'state-digest-tag' / 'direct.db'
    args_dt = ['direct', '--root', src_dt, '--state', BASE / 'state-digest-tag', '--storage', conf('digest-tag'), '--once']
    run('digest-tag-init', *args_dt, '--initialize')
    before_dt = snapshot(db_dt)
    (src_dt / 'sample').write_bytes(digest_desired)
    fault['digest_armed'] = True
    run('digest-tag-quoted-stale-etag-foreign-mutation', *args_dt, expect=1)
    fault['digest_armed'] = False
    assert fault['digest_moved'] and fault['digest_first_get'] and fault['digest_mutated']
    dt_gets = [r for r in digest_proof if r['event'] == 'target_get']
    dt_tags = [r['tag'] for r in digest_proof if r['event'] == 'quoted_propfind']
    assert len(dt_tags) >= 3 and len(set(dt_tags)) == 1 and dt_tags[0].startswith('"') and dt_tags[0].endswith('"')
    assert len(dt_gets) == 2 and dt_gets[0]['sha256'] == sha_bytes(digest_desired) and dt_gets[1]['sha256'] == sha_bytes(digest_foreign)
    after_dt = snapshot(db_dt)
    assert after_dt['baseline'] == before_dt['baseline'] and len(after_dt['attempts']) == 1 and len(after_dt['marker']) == 1
    assert digest_target_file.read_bytes() == digest_foreign and (src_dt / 'sample').read_bytes() == digest_desired
    count = len(requests)
    run('digest-tag-held-reopen', *args_dt, expect=1)
    assert len(requests) == count and snapshot(db_dt) == after_dt
    result['final_digest_quoted_stale_etag_verified'] = True

    source3 = BASE / 'source-type-change'
    source3.mkdir()
    tree = source3 / 'tree'
    tree.mkdir()
    (tree / 'child').write_bytes(b'owned old child')
    (tree / 'nested').mkdir()
    (tree / 'nested' / 'leaf').write_bytes(b'owned old leaf')
    (source3 / 'neighbor').write_bytes(b'owned type neighbor')
    db3 = BASE / 'state-type-change' / 'direct.db'
    args3 = ['direct', '--root', source3, '--state', BASE / 'state-type-change', '--storage', conf('type-change'), '--delete-remote', '--once']
    run('type-change-initialize', *args3, '--initialize')
    remote3 = root / 'type-change/files'
    old_tree = remote3 / 'tree'
    def tree_census(path):
        return sorted((p.relative_to(path).as_posix(), 'dir' if p.is_dir() else h(p)) for p in path.rglob('*'))
    before3 = snapshot(db3)
    before_tree = tree_census(remote3)
    assert old_tree.is_dir() and (old_tree / 'child').read_bytes() == b'owned old child' and (old_tree / 'nested' / 'leaf').read_bytes() == b'owned old leaf'
    tree.rename(BASE / 'retained-local-type-tree')
    tree.write_bytes(b'owned replacement')
    count = len(requests)
    run('type-change-held', *args3, expect=1)
    assert b'Direct WebDAV directory-to-file type change unresolved' in (BASE / 'type-change-held.log').read_bytes()
    data_mutations = [(m, p) for m, p in requests[count:] if p.startswith('/type-change/files') and m in ('PUT', 'MOVE', 'DELETE', 'MKCOL', 'COPY', 'PROPPATCH')]
    assert data_mutations == [] and tree_census(remote3) == before_tree and tree.read_bytes() == b'owned replacement'
    after3 = snapshot(db3)
    assert after3['baseline'] == before3['baseline'] and after3['attempts'] == [] and after3['marker'] == []
    assert any(x[0] == 'tree' for x in after3['pending'])
    result['webdav_directory_type_change_retains_tree_no_data_writes'] = True

    source4 = BASE / 'source-continuous'
    source4.mkdir()
    f4 = source4 / 'sample'
    f4.write_bytes(old)
    state4 = BASE / 'state-continuous'
    db4 = state4 / 'direct.db'
    args4 = ['direct', '--root', source4, '--state', state4, '--storage', conf('continuous')]
    run('continuous-initialize', *args4, '--once', '--initialize')
    before4 = snapshot(db4)
    f4.write_bytes(payload)
    marker = state4 / 'sync.request'
    marker.write_bytes(b'37')
    continuous_log = BASE / 'continuous-worker.log'
    stop = state4 / 'stop.request'
    fault['mode'] = 'hide_success'
    with continuous_log.open('wb') as stream:
        proc = subprocess.Popen([str(EXE), *map(str, args4), '--interval', '1'], env=ENV, stdout=stream, stderr=subprocess.STDOUT)
        continuous_evidence = dict(pid=proc.pid, started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and proc.poll() is None:
                if b'SYNC ERROR WEBDAV_MOVE_UNRESOLVED:' in continuous_log.read_bytes():
                    break
                time.sleep(0.1)
            assert proc.poll() is None and b'SYNC ERROR WEBDAV_MOVE_UNRESOLVED:' in continuous_log.read_bytes()
            fault['mode'] = None
            count = len(requests)
            continuous_evidence['requests_at_hold'] = count
            target4 = root / 'continuous/files/sample'
            assert target4.read_bytes() == payload
            target4.write_bytes(external)
            time.sleep(2.5)
            raw = continuous_log.read_bytes()
            assert raw.count(b'SYNC START') == 1 and raw.count(b'SYNC ERROR') == 1 and raw.count(b'SYNC STATUS {"state":"permanent-error","reason":"WEBDAV_MOVE_UNRESOLVED"}') == 1
            assert len(requests) == count and marker.read_bytes() == b'37' and target4.read_bytes() == external
            continuous_evidence['requests_after_wait'] = len(requests)
            continuous_evidence['manual_marker_hex'] = marker.read_bytes().hex()
        finally:
            stop.write_bytes(b'0')
            proc.wait(timeout=10)
    assert proc.returncode == 0 and marker.read_bytes() == b'37' and not stop.exists()
    continuous_evidence.update(natural_exit=proc.returncode, stop_consumed=not stop.exists(), finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    logs.append(dict(tag='continuous-worker', exit=proc.returncode, sha256=h(continuous_log)))
    after4 = snapshot(db4)
    assert after4['baseline'] == before4['baseline'] and len(after4['attempts']) == 1 and len(after4['marker']) == 1
    count = len(requests)
    run('continuous-held-reopen', *args4, '--once', expect=1)
    assert len(requests) == count and marker.read_bytes() == b'37' and snapshot(db4) == after4 and target4.read_bytes() == external
    continuous_evidence.update(requests_at_reopen=count, requests_after_reopen=len(requests))
    result['continuous_worker_evidence'] = continuous_evidence
    result['continuous_stop_only_hold_manual_request_preserved'] = True

    if UNQUALIFIED_BIDIR_HOLD:
        result['unqualified_bidirectional_hold'] = run_unqualified_bidirectional_hold()

    if not GUARD_ONLY:
        result['general_bidirectional_matrix'] = run_general_bidirectional_matrix()
        if F0_MATRIX_EXE is not None:
            assert F0_MATRIX_EXE.is_file(), f'missing F0 matrix test binary: {F0_MATRIX_EXE}'
            f0_cfg = conf('f0-matrix', config_tag='f0-matrix-storage')
            f0_receipt_path = BASE / f'f0-universal-matrix-{mode}.json'
            f0_env = dict(
                ENV,
                W29_DIRECT_STORAGE_CONFIG=str(f0_cfg),
                W29_DIRECT_CLOUDSYNC_BIN=str(EXE),
                W29_DIRECT_BACKEND_LABEL=f'webdav-{mode}',
                W29_DIRECT_RECEIPT_OUT=str(f0_receipt_path),
            )
            reqs_before_f0 = len(requests)
            f0_proc = subprocess.run(
                [str(F0_MATRIX_EXE), 'w29_direct_external_storage_universal_matrix', '--ignored', '--exact', '--nocapture'],
                env=f0_env,
                capture_output=True,
                timeout=360,
            )
            f0_log = BASE / f'f0-universal-matrix-{mode}.log'
            f0_log.write_bytes(f0_proc.stdout + b'\n--- STDERR ---\n' + f0_proc.stderr)
            if f0_proc.returncode != 0:
                raise RuntimeError(
                    f'f0 universal matrix ({mode}) failed ({f0_proc.returncode}): '
                    + (f0_proc.stdout + f0_proc.stderr).decode('utf-8', errors='replace')[-2000:]
                )
            f0_evts = parse_webdav_http_events(f0_proc.stdout + b'\n' + f0_proc.stderr)
            for ev in f0_evts:
                assert ev.get('actual') == EXPECTED_ACTUAL and ev.get('fallback') is False, f'f0 matrix unexpected protocol event: {ev}'
            negotiated_events.extend(f0_evts)
            f0_receipt = json.loads(f0_receipt_path.read_text(encoding='utf-8'))
            assert f0_receipt.get('total_stages') == 8 and f0_receipt.get('passed_stages') == 8, f0_receipt
            assert len(requests) > reqs_before_f0
            logs.append(dict(tag=f'f0-universal-matrix-{mode}', exit=f0_proc.returncode, sha256=h(f0_log), webdav_http_events=len(f0_evts)))
            result['f0_universal_matrix'] = dict(
                backend_label=f0_receipt['backend_label'],
                total_stages=f0_receipt['total_stages'],
                passed_stages=f0_receipt['passed_stages'],
                wsgi_requests_delta=len(requests) - reqs_before_f0,
                receipt_sha256=h(f0_receipt_path),
                stages=f0_receipt['stages'],
            )

    result.update(
        status='PASS_PROTECTIVE_GUARD',
        guard_only=GUARD_ONLY,
        confirmed_move_foreign_same_size_not_acknowledged=True,
        foreign_reconnect_no_remote_io=True,
        negotiated_event_count=len(negotiated_events),
    )
except _NarrowScopeComplete:
    pass
except Exception as e:
    result = dict(status='HOLD', reason=repr(e), traceback=traceback.format_exc(), partial=result)
finally:
    if 'loop' in ctl and 'done' in ctl:
        try:
            ctl['loop'].call_soon_threadsafe(ctl['done'].set)
        except RuntimeError:
            pass
    t.join(15)
    owned_socket.close()

result.update(server_natural_shutdown=not t.is_alive() and not errs and owned_socket.fileno() == -1, server_errors=errs)
result['wsgi_request_count'] = len(requests)
result['all_wsgi_wire_expected'] = bool(requests_detail) and all(r['wire'] == EXPECTED_WSGI_PROTO for r in requests_detail)
if result.get('status') == 'PASS_PROTECTIVE_GUARD' and not result['all_wsgi_wire_expected']:
    result['status'] = 'HOLD_WSGI_WIRE_VERSION'

if (BASE / 'access.log').is_file():
    wire = (BASE / 'access.log').read_text(encoding='utf-8').splitlines()
    result.update(wire_count=len(wire), wire_sha=h(BASE / 'access.log'))
    if mode != 'h3':
        try:
            census = validate_access_log_census(
                requests_detail,
                wire,
                EXPECTED_ACCESS_PROTO,
                allow_h2_aborted=(mode == 'h2'),
            )
            result['http_census'] = census
            result['all_wire_expected'] = True
        except AssertionError as exc:
            result['all_wire_expected'] = False if 'wire protocol' in str(exc) else bool(wire) and all((' ' + EXPECTED_ACCESS_PROTO + ' ' in line) for line in wire)
            result['http_census_error'] = str(exc)
    else:
        result['all_wire_expected'] = bool(wire) and all((' ' + EXPECTED_ACCESS_PROTO + ' ' in line) for line in wire)
    if result['status'] == 'PASS_PROTECTIVE_GUARD' and not result['all_wire_expected']:
        result['status'] = 'HOLD_WIRE_VERSION'
    if result['status'] == 'PASS_PROTECTIVE_GUARD' and mode != 'h3' and 'http_census' not in result:
        result['status'] = 'HOLD_HTTP_CENSUS'
elif result['status'] == 'PASS_PROTECTIVE_GUARD':
    result['status'] = 'HOLD_MISSING_ACCESS_LOG'

receipt = dict(
    exe_sha256=h(EXE),
    transport_capabilities=CAP,
    mode=mode,
    expected_wire_protocol=EXPECTED_WSGI_PROTO,
    result=result,
    large_calls=large_calls,
    move_events=move_events,
    digest_proof_count=len(digest_proof),
    logs=logs,
    utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
)
(BASE / 'receipt.json').write_text(json.dumps(receipt, indent=2, ensure_ascii=False), encoding='utf-8')
print(json.dumps({'mode': mode, 'status': result['status'], 'wsgi_requests': len(requests), 'all_wire_expected': result.get('all_wire_expected')}, ensure_ascii=False), flush=True)

if result['status'] != 'PASS_PROTECTIVE_GUARD' or not result['server_natural_shutdown']:
    sys.exit(1)
