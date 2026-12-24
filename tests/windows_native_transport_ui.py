"""Real native GUI transport fixtures; requires a developer-test GUI build.
No live credentials, external network, certificate installation or global trust changes.
Pass a staged directory containing CloudSyncDesktop.exe and exact companion cloudsync.exe.
"""
from argparse import ArgumentParser
from pathlib import Path
from datetime import datetime, timedelta, timezone
import contextlib
import hashlib
import ipaddress
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import uuid

TOKEN_WEB = "cloudsync-ui-fixture-token"
TOKEN_FTPS = "cloudsync-ui-ftps-token"
PAYLOAD = b"cloudsync-first-use-real-file\n"

def loopback_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def runtime_environment():
    # Only local Windows runtime metadata and explicitly synthesized fixture
    # variables may reach developer test children, never arbitrary credentials.
    names = ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA",
             "USERPROFILE", "PROGRAMDATA", "ProgramFiles", "ProgramFiles(x86)",
             "CommonProgramFiles", "CommonProgramFiles(x86)", "HOMEDRIVE", "HOMEPATH",
             "SystemDrive", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE",
             "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS", "PATHEXT", "PUBLIC", "ProgramW6432")
    return {name: os.environ[name] for name in names if name in os.environ}

def gui_run(gui, result_dir, prefix, flag, env_extra):
    profile = prefix + uuid.uuid4().hex[:12]
    result = result_dir / (profile + "-result.txt")
    env = dict(runtime_environment(), CLOUDSYNC_UI_TEST_RESULT=str(result), CLOUDSYNC_UI_LANGUAGE="zh-CN")
    env.update(env_extra)
    # Native developer-only test profiles create and own their own temp roots.
    run = subprocess.run([str(gui), "--profile", profile, flag], env=env, timeout=120)
    message = result.read_text(encoding="utf-8") if result.is_file() else "NO RESULT"
    assert run.returncode == 0 and message.startswith("PASS:"), (profile, run.returncode, message)
    print(message.strip(), flush=True)

@contextlib.contextmanager
def ordinary_webdav(cli, base):
    root = base / "server-root"
    (root / "native-ui").mkdir(parents=True)
    state = base / "state"
    port = loopback_port()
    safe = {name: os.environ[name] for name in ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP") if name in os.environ}
    safe.update(LOCALAPPDATA=str(base / "appdata"), USERPROFILE=str(base / "profile"))
    (base / "appdata").mkdir()
    (base / "profile").mkdir()
    with (base / "synthetic-server.log").open("wb") as log:
        p = subprocess.Popen([str(cli), "server", "--root", str(root), "--state", str(state),
                              "--listen", f"127.0.0.1:{port}", "--token", TOKEN_WEB], env=safe,
                             creationflags=subprocess.CREATE_NO_WINDOW, stdout=log, stderr=log)
        try:
            for _ in range(100):
                if p.poll() is not None:
                    raise RuntimeError("synthetic server exited")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("synthetic server not ready")
            yield f"http://127.0.0.1:{port}/dav/native-ui", root / "native-ui"
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=10)

def webdav_test(gui, cli, base, expected):
    probe = subprocess.run([str(cli), "transport-capabilities"], capture_output=True, timeout=5, env=runtime_environment())
    if expected == "unknown":
        assert probe.returncode != 0
        flag = "--first-use-webdav-ui-test"
    else:
        assert probe.returncode == 0
        def unique_fields(pairs):
            fields = dict(pairs)
            assert len(fields) == len(pairs), "Duplicate transport capability field"
            return fields

        cap = json.loads(probe.stdout, object_pairs_hook=unique_fields)
        protocols = {"webdav_http2", "webdav_http3"}
        with_ca = protocols | {"webdav_tls_ca"}
        managed = {"managed_local_manual", "managed_local_sync_once", "managed_local_continuous_auto"}
        current = with_ca | managed
        assert isinstance(cap, dict) and set(cap) in (protocols, with_ca, current)
        assert all(type(value) is bool for value in cap.values())
        assert cap["webdav_http2"] is True and cap["webdav_http3"] is (expected == "true")
        if set(cap) == current:
            # This native Windows test must exercise the actual companion ABI;
            # the current CLI implements manual and one-shot managed Local,
            # not continuous background managed synchronization.
            assert cap["webdav_tls_ca"] is True
            assert cap["managed_local_manual"] is True
            assert cap["managed_local_sync_once"] is True
            assert cap["managed_local_continuous_auto"] is False
        flag = "--first-use-webdav-capability-test"
    with ordinary_webdav(cli, base) as (endpoint, remote):
        gui_run(gui, base, "dot-first-use-test-webdav-", flag,
                {"CLOUDSYNC_WEBDAV_UI_ENDPOINT": endpoint, "CLOUDSYNC_WEBDAV_EXPECT_H3": expected})
        assert (remote / "files" / "first.txt").read_bytes() == PAYLOAD
        assert not (remote / "files" / ".cloudsync-work").exists()

def certificates(base):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    now = datetime.now(timezone.utc)
    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    def builder(subject, issuer, pub):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
                .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=2))
                .not_valid_after(now+timedelta(days=1)))
    def ca(label):
        k = key()
        n = name(label)
        c = (builder(n, n, k.public_key()).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                            encipher_only=False, decipher_only=False), critical=True).sign(k, hashes.SHA256()))
        return k, c
    issuer, trusted = ca("Synthetic isolated FTPS CA")
    _, wrong = ca("Unrelated synthetic isolated FTPS CA")
    (base / "trust.pem").write_bytes(trusted.public_bytes(serialization.Encoding.PEM))
    (base / "wrong-trust.pem").write_bytes(wrong.public_bytes(serialization.Encoding.PEM))
    for filename, ip in (("valid-host", "127.0.0.1"), ("wrong-host", "127.0.0.2")):
        k = key()
        cert = (builder(name("Synthetic FTPS loopback"), trusted.subject, k.public_key())
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(issuer, hashes.SHA256()))
        (base / (filename + ".pem")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (base / (filename + ".key")).write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

@contextlib.contextmanager
def ftps_server(base, certname):
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import TLS_FTPHandler
    from pyftpdlib.servers import FTPServer
    root = base / ("server-" + certname)
    (root / "positive").mkdir(parents=True)
    (root / "negative").mkdir()
    auth = DummyAuthorizer()
    auth.add_user("cloudsync", TOKEN_FTPS, str(root), perm="elradfmwMT")
    class Handler(TLS_FTPHandler):
        authorizer = auth
        certfile = str(base / (certname + ".pem"))
        keyfile = str(base / (certname + ".key"))
        tls_control_required = True
        tls_data_required = True
    server = FTPServer(("127.0.0.1", 0), Handler)
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=lambda: server.serve_forever(timeout=.1, blocking=True, handle_exit=False), daemon=True)
    thread.start()
    try:
        yield f"ftps://127.0.0.1:{port}", root
    finally:
        server.close_all()
        thread.join(timeout=3)

def ftps_test(gui, base):
    certificates(base)
    with ftps_server(base, "valid-host") as (endpoint, root):
        gui_run(gui, base, "dot-first-use-test-ftps-", "--first-use-ftps-ca-test",
                {"CLOUDSYNC_FTPS_UI_ENDPOINT": endpoint, "CLOUDSYNC_FTPS_UI_CA": str(base/"trust.pem")})
        assert (root/"positive"/"files"/"first.txt").read_bytes() == PAYLOAD
        assert not (root/"positive"/"files"/".cloudsync-work").exists()
        gui_run(gui, base, "dot-first-use-test-ftps-", "--first-use-ftps-ca-failure-test",
                {"CLOUDSYNC_FTPS_UI_ENDPOINT": endpoint, "CLOUDSYNC_FTPS_UI_CA": str(base/"wrong-trust.pem"), "CLOUDSYNC_FTPS_UI_EXPECT_CERT_ERROR": "untrusted-root"})
        assert not list((root/"negative").iterdir())
    with ftps_server(base, "wrong-host") as (endpoint, root):
        gui_run(gui, base, "dot-first-use-test-ftps-", "--first-use-ftps-ca-failure-test",
                {"CLOUDSYNC_FTPS_UI_ENDPOINT": endpoint, "CLOUDSYNC_FTPS_UI_CA": str(base/"trust.pem"), "CLOUDSYNC_FTPS_UI_EXPECT_CERT_ERROR": "host-mismatch"})
        assert not list((root/"negative").iterdir())

if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--case", choices=("webdav", "ftps"), required=True)
    parser.add_argument("--gui-name", default="CloudSyncDesktop.exe", help="fixed executable basename in stage")
    parser.add_argument("--expected-h3", choices=("true", "false", "unknown"), default="false")
    args = parser.parse_args()
    if Path(args.gui_name).name != args.gui_name or not args.gui_name.lower().endswith(".exe"):
        parser.error("gui-name must be an executable basename")
    gui = (args.stage / args.gui_name).resolve(strict=True)
    cli = (args.stage / "cloudsync.exe").resolve(strict=True)
    print("GUI", hashlib.sha256(gui.read_bytes()).hexdigest(), flush=True)
    print("CLI", hashlib.sha256(cli.read_bytes()).hexdigest(), flush=True)
    base = Path(tempfile.mkdtemp(prefix="dot-cs-native-transport-")).resolve()
    print("Isolated fixture", base, flush=True)
    if args.case == "webdav":
        webdav_test(gui, cli, base, args.expected_h3)
    else:
        ftps_test(gui, base)