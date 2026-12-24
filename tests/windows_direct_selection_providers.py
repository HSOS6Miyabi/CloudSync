"""Run the actual ordinary Direct selection helper against isolated real providers.
All services bind loopback; only synthetic credentials/keys are generated. The
helper itself receives no provider credentials or network endpoint. Retains
small synthetic evidence roots; no real configuration, key or remote files.
"""
import argparse
import asyncio
import datetime as dt
import ipaddress
import logging
import json
import os
from pathlib import Path
import queue
import subprocess
import shutil
import tempfile
import threading
import uuid
from contextlib import contextmanager
import importlib.util
_helper_path = Path(__file__).resolve().with_name("windows_direct_selection_product.py")
_spec = importlib.util.spec_from_file_location("direct_selection_fixture_helper", _helper_path)
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)
Helper, inventory, sha = _fixture.Helper, _fixture.inventory, _fixture.sha


def physical(server):
    def read(path):
        file = server / path
        return file.read_bytes() if file.is_file() else None
    def write(path, data):
        file = server / path
        assert file.parent.is_dir() and not file.exists()
        file.write_bytes(data)
    return read, write


@contextmanager
def webdav(base):
    from cheroot import wsgi
    from wsgidav.wsgidav_app import WsgiDAVApp
    data = base / "server"
    root = data / "direct"
    root.mkdir(parents=True)
    app = WsgiDAVApp({"provider_mapping": {"/": str(data)}, "simple_dc": {"user_mapping": {"*": {"cloudsync": {"password": "fixture-only"}}}},
                     "http_authenticator": {"accept_basic": True, "accept_digest": False, "default_to_digest": False}, "verbose": 1})
    server = wsgi.Server(("127.0.0.1", 0), app)
    server.prepare()
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    try:
        read, write = physical(root)
        yield {"endpoint": f"http://127.0.0.1:{port}", "root": "/direct", "username": "cloudsync", "password": "fixture-only"}, {}, read, write
    finally:
        server.stop()
        thread.join(timeout=10)


@contextmanager
def s3(base):
    from moto.server import ThreadedMotoServer
    import boto3
    from botocore.config import Config
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    try:
        host, port = server.get_host_and_port()
        assert host == "127.0.0.1"
        endpoint, bucket = f"http://{host}:{port}", "cloudsync-fixture"
        client = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id="fixture", aws_secret_access_key="fixture",
                              config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
        client.create_bucket(Bucket=bucket)
        def read(path):
            try:
                return client.get_object(Bucket=bucket, Key="direct/" + path)["Body"].read()
            except client.exceptions.NoSuchKey:
                return None
        def write(path, data):
            assert read(path) is None
            client.put_object(Bucket=bucket, Key="direct/" + path, Body=data)
        child = {"AWS_EC2_METADATA_DISABLED": "true", "AWS_DEFAULT_REGION": "us-east-1"}
        for name in ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
            empty = base / name
            empty.write_text("", encoding="utf-8")
            child[name] = str(empty)
        yield {"endpoint": endpoint, "enable_virtual_host_style": "false", "bucket": bucket, "root": "/direct", "access_key_id": "fixture", "secret_access_key": "fixture", "disable_config_load": "true"}, child, read, write
    finally:
        server.stop()


def certificates(base):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CloudSync selector isolated CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=2))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True).sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=2))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).sign(ca_key, hashes.SHA256()))
    ca_path, cert_path, key_path = base / "fixture-ca.pem", base / "fixture-server.pem", base / "fixture-server.key"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca_path, cert_path, key_path


@contextmanager
def ftp(base, tls=False):
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
    from pyftpdlib.servers import FTPServer
    data, root = base / "server", base / "server/direct"
    root.mkdir(parents=True)
    auth = DummyAuthorizer()
    auth.add_user("cloudsync", "fixture-only", str(data), perm="elradfmwMT")
    if tls:
        ca, cert, key = certificates(base)
        class Handler(TLS_FTPHandler):
            certfile = str(cert)
            keyfile = str(key)
            tls_control_required = True
            tls_data_required = True
    else:
        class Handler(FTPHandler):
            pass
    Handler.authorizer = auth
    server = FTPServer(("127.0.0.1", 0), Handler)
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=lambda: server.serve_forever(timeout=.1, blocking=True, handle_exit=False), daemon=True)
    thread.start()
    try:
        scheme = "ftps" if tls else "ftp"
        opts = {"endpoint": f"{scheme}://127.0.0.1:{port}", "user": "cloudsync", "password": "fixture-only", "root": "/direct"}
        extra = {}
        if tls:
            opts["tls_ca_file"] = str(ca)
            extra["SSL_CERT_FILE"] = str(ca)
        read, write = physical(root)
        yield opts, extra, read, write
    finally:
        server.close_all()
        thread.join(timeout=10)


@contextmanager
def sftp(base):
    import asyncssh
    data, root = base / "server", base / "server/direct"
    root.mkdir(parents=True)
    keys = [asyncssh.generate_private_key("ssh-ed25519"), asyncssh.generate_private_key("ecdsa-sha2-nistp256"), asyncssh.generate_private_key("ssh-rsa", key_size=3072)]
    user, password = "cs-selector-" + uuid.uuid4().hex[:8], uuid.uuid4().hex
    class Server(asyncssh.SSHServer):
        def begin_auth(self, username): return True
        def password_auth_supported(self): return True
        def validate_password(self, username, candidate): return username == user and candidate == password
        def connection_requested(self, *args): return False
        def server_requested(self, *args): return False
        def unix_connection_requested(self, *args): return False
        def unix_server_requested(self, *args): return False
    class FilesOnly(asyncssh.SFTPServer):
        def __init__(self, channel):
            assert channel.get_extra_info("username") == user
            super().__init__(channel, chroot=str(data))
        def symlink(self, *args): raise asyncssh.SFTPPermissionDenied("fixture links disabled")
        def link(self, *args): raise asyncssh.SFTPPermissionDenied("fixture links disabled")
    ready, stop = queue.Queue(), threading.Event()
    async def serve():
        try:
            listener = await asyncssh.create_server(Server, "127.0.0.1", 0, server_host_keys=keys, sftp_factory=FilesOnly, allow_scp=False)
            ready.put(listener.get_port())
            while not stop.is_set():
                await asyncio.sleep(.05)
            listener.close()
            await listener.wait_closed()
        except BaseException as exc:
            ready.put(exc)
    thread = threading.Thread(target=lambda: asyncio.run(serve()), daemon=True)
    thread.start()
    try:
        port = ready.get(timeout=20)
        if isinstance(port, BaseException):
            raise RuntimeError("isolated SFTP fixture failed") from None
        known = base / "known_hosts"
        known.write_text("".join(f"[127.0.0.1]:{port} " + host.export_public_key("openssh").decode().strip() + "\n" for host in keys), encoding="utf-8")
        read, write = physical(root)
        yield {"endpoint": f"sftp://127.0.0.1:{port}", "root": "/direct", "user": user, "password": password, "known_hosts": str(known)}, {}, read, write
    finally:
        stop.set()
        thread.join(timeout=10)


def test_provider(cli, base, backend, service):
    root, appdata = base / "root", base / "appdata"
    root.mkdir(); appdata.mkdir()
    index = root / ".cloudsync-work/index"
    profile = "dot-provider-selector-" + uuid.uuid4().hex[:12]
    env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "APPDATA", "USERPROFILE", "SYSTEMDRIVE") if name in os.environ}
    env["LOCALAPPDATA"] = str(appdata)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    config = base / "storage.json"
    for name in ("excluded", "included", "other"):
        (root / name).mkdir()
    (root / "excluded/original.txt").write_bytes(b"original protected")
    (root / "included/sample.txt").write_bytes(b"original selected")
    with service as (options, extra_env, read, write):
        config.write_text(json.dumps({"backend": backend, "options": options, "credentials": {}}), encoding="utf-8")
        def sync(initialize=False):
            args = [str(cli), "--desktop-profile", profile, "direct", "--root", str(root), "--state", str(index), "--storage", str(config), "--once", "--delete-remote"]
            if initialize: args.append("--initialize")
            result = subprocess.run(args, env=dict(env, **extra_env), capture_output=True, timeout=90)
            if result.returncode or b"SYNC SUMMARY" not in result.stdout:
                diagnostic = result.stderr.decode("utf-8", errors="replace")[:1200]
                for field in ("password", "secret_access_key", "access_key_id", "user", "username"):
                    if options.get(field): diagnostic = diagnostic.replace(options[field], "[synthetic fixture credential]")
                raise AssertionError(f"actual {backend} sync failed (exit {result.returncode}): {diagnostic}")
        sync(True)
        assert read("files/excluded/original.txt") == b"original protected" and read("files/included/sample.txt") == b"original selected"
        write("files/excluded/foreign.txt", b"foreign remote bytes")
        before = inventory(index)
        proposal = {"mode": "overrides", "value": {"default_include": True, "prefix": [["excluded", False]]}}
        for save in (False, True):
            helper = Helper(cli, profile, env)
            hello = helper.call({"op": "hello"})
            assert hello["binding"]["backend"] == "direct" and hello["revision"] == "0"
            page = helper.call({"op": "load", "binding": hello["binding"], "query": {"parent_cursor": hello["root"]["cursor"], "continuation": "", "search": ""}})
            assert {n["relative"] for n in page["entries"]} == {"excluded", "included", "other"}
            message = {"binding": hello["binding"], "expected_revision": "0", "selection": proposal}
            assert helper.call({"op": "preview", **message})["added_or_changed"] == 1
            if save:
                assert helper.call({"op": "commit", **message}) == {"result": "committed", "revision": "1"}
            else:
                helper.call({"op": "cancel"})
            helper.finish()
            after = inventory(index)
            assert len(after) == len(before) + int(save) and all(item in after for item in before)
        helper = Helper(cli, profile, env)
        hello = helper.call({"op": "hello"})
        assert hello["revision"] == "1" and hello["selection"] == proposal
        helper.call({"op": "cancel"}); helper.finish()
        (root / "excluded/original.txt").unlink()
        (root / "excluded/local-new.txt").write_bytes(b"must stay local")
        (root / "included/sample.txt").write_bytes(b"new selected bytes")
        sync()
        assert read("files/excluded/original.txt") == b"original protected"
        assert read("files/excluded/foreign.txt") == b"foreign remote bytes"
        assert read("files/excluded/local-new.txt") is None
        assert (root / "excluded/local-new.txt").read_bytes() == b"must stay local"
        assert read("files/included/sample.txt") == b"new selected bytes"
        print(f"PASS {backend}: actual isolated provider+Direct registered index, reviewed selection, excluded original/foreign retained and selected bytes transferred", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--backend", nargs="+", choices=("webdav", "s3", "ftp", "ftps", "sftp"), required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    assert sha(cli) == args.sha.upper()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    logging.getLogger("pyftpdlib").setLevel(logging.WARNING)
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    base = Path(tempfile.mkdtemp(prefix="dot-cs-direct-selector-provider-")).resolve()
    empty = base / "empty-aws-config"
    empty.write_text("", encoding="utf-8")
    os.environ["AWS_CONFIG_FILE"] = str(empty)
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = str(empty)
    for backend in args.backend:
        assert shutil.disk_usage(base).free > 9 * 1024**3, "disk stop threshold reached"
        path = base / backend
        path.mkdir()
        service = {"webdav": webdav, "s3": s3, "ftp": ftp, "ftps": lambda p: ftp(p, True), "sftp": sftp}[backend](path)
        test_provider(cli, path, backend, service)
    print("Synthetic provider evidence:", base, flush=True)


if __name__ == "__main__":
    main()
