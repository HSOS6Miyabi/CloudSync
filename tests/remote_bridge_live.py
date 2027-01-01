"""Opt-in live end-to-end tests for CloudSync direct-storage mounts.

Starts real loopback protocol servers, mounts the configured storage backend
through the WinFsp helper (`cloudsync mount --storage <cfg> <drive>:`), and
exercises listing, stat, write, overwrite, range reads, mkdir, rename/move,
delete and the VFS read cache.  Nothing here runs in the normal test suite:
the script is opt-in and needs local server tooling plus an installed WinFsp.

Requirements (on Windows):
  * a built ``cloudsync.exe`` and ``cloudsync-mount-helper.exe`` beside it
    (for example ``target/debug`` or ``target/release``);
  * a Python environment with ``wsgidav``, ``cheroot``, ``pyftpdlib``,
    ``paramiko``, ``moto[server]`` and ``boto3`` installed;
  * ``rclone`` (used as the real loopback SFTP server) and ``ssh-keygen``;
  * a free drive letter (``--drive G:`` by default) and WinFsp.

Usage:
  set CLOUDSYNC_LIVE_REMOTE_MOUNT=1
  python tests\\remote_bridge_live.py --exe target\\release\\cloudsync.exe

The default backend list is ``webdav,ftp,sftp,s3,ftps``; use ``--backends``
to run a subset. Set ``CLOUDSYNC_LIVE_DEBUG_FTP=1`` to capture pyftpdlib's
DEBUG log (every command + TLS/data-channel transition) for FTPS diagnosis.

Every server uses a temporary directory and random port. Configs contain only
disposable test credentials; nothing is written to the repository. Servers,
mounts and temporary directories are always removed at the end.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

USER = "cloudsync"
PASSWORD = "cloudsync-live-test-password"
ROOT_NAME = "files"
BIG_SIZE = 4 * 1024 * 1024 + 12345


def log(msg: str) -> None:
    print(msg, flush=True)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"server did not listen on port {port}")


def wait_gone(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                time.sleep(0.1)
        except OSError:
            return


# --------------------------------------------------------------------------
# Server child modes (spawned as `python remote_bridge_live.py --serve-...`).
# --------------------------------------------------------------------------
def serve_webdav(root: str, port: int) -> None:
    from wsgidav.wsgidav_app import WsgiDAVApp
    from cheroot import wsgi

    config = {
        "host": "127.0.0.1",
        "port": port,
        "provider_mapping": {"/": root},
        "http_authenticator": {
            "domain_controller": None,
            "accept_basic": True,
            "accept_digest": False,
            "default_to_digest": False,
        },
        "simple_dc": {"user_mapping": {"*": {USER: {"password": PASSWORD}}}},
        "verbose": 1,
        "logging": {"enable_loggers": ["wsgidav"]},
        "dir_browser": {"enable": False},
    }
    app = WsgiDAVApp(config)
    server = wsgi.Server(("127.0.0.1", port), app, server_name="cloudsync-live-wsgidav")
    server.start()


def serve_ftp(root: str, port: int, cert: str | None, key: str | None) -> None:
    import logging
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer

    # pyftpdlib's INFO log only records a subset of commands (MKD/RNFR/RNTO/
    # DELE/...), so a stalled upload shows no APPE or PASV at all.  Enable its
    # DEBUG log when diagnosing protocol/TLS stalls (opt-in, noisy).
    if os.environ.get("CLOUDSYNC_LIVE_DEBUG_FTP") == "1":
        logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(levelname)s %(message)s",
                            stream=sys.stdout, force=True)
    auth = DummyAuthorizer()
    auth.add_user(USER, PASSWORD, root, perm="elradfmwMT")
    if cert:
        # pyftpdlib exposes the TLS handler only when pyOpenSSL is installed.
        from pyftpdlib.handlers import TLS_FTPHandler
        handler = TLS_FTPHandler
    else:
        handler = FTPHandler
    handler.authorizer = auth
    handler.passive_ports = range(50000, 51000)
    if cert:
        handler.certfile = cert
        handler.keyfile = key
        handler.tls_control_required = True
        handler.tls_data_required = True
    FTPServer(("127.0.0.1", port), handler).serve_forever()


def run_server_child(argv: list[str]) -> int:
    mode = argv[0]
    if mode == "webdav":
        serve_webdav(argv[1], int(argv[2]))
    elif mode == "ftp":
        serve_ftp(argv[1], int(argv[2]), None, None)
    elif mode == "ftps":
        serve_ftp(argv[1], int(argv[2]), argv[3], argv[4])
    else:
        raise SystemExit(f"unknown server mode {mode}")
    return 0


class Servers:
    """Spawn and tear down loopback servers for one backend."""

    def __init__(self, work: Path):
        self.work = work
        self.procs: list[subprocess.Popen] = []
        self.cleanup_paths: list[Path] = []
        self.cleanups: list = []

    def spawn(self, args: list[str], log_path: Path) -> subprocess.Popen:
        logf = open(log_path, "wb")
        self.cleanup_paths.append(log_path)
        proc = subprocess.Popen(args, stdout=logf, stderr=logf)
        self.procs.append(proc)
        return proc

    def close(self) -> None:
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
        self.procs.clear()
        self.cleanup_paths.clear()
        for fn in reversed(self.cleanups):
            with contextlib.suppress(Exception):
                fn()
        self.cleanups.clear()


def py_server(work: Path, servers: Servers, mode: str, extra: list[str] | None = None):
    port = free_port()
    args = [sys.executable, str(Path(__file__).resolve()), f"--serve-{mode}", str(work), str(port)]
    args += extra or []
    prog = servers.spawn(args, work / f"{mode}.server.log")
    wait_port(port, prog)
    return port


def make_ftps_cert(work: Path) -> tuple[Path, Path, Path]:
    """Build a throwaway CA + loopback server certificate with `cryptography`.

    (The OpenSSL binary found on some Windows hosts ships with a broken
    compiled-in openssl.cnf path, so the harness does not depend on it.)"""
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CloudSync Live FTPS CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(server_name).issuer_name(ca_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                       critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_der, ca_cert_path = work / "ca.cer", work / "ca.crt"
    key_path, cert_path = work / "server.key", work / "server.crt"
    ca_der.write_bytes(ca_cert.public_bytes(serialization.Encoding.DER))
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return ca_der, cert_path, key_path


def trust_ftps_ca(ca_cert: Path, servers: Servers) -> None:
    """Temporarily trust the test CA for the current Windows user.

    native-tls on Windows validates FTPS certificates through the OS store,
    so a self-signed loopback CA has to be imported for the run (and removed
    again in cleanup)."""
    # `certutil -user -addstore Root` pops an interactive security-warning
    # dialog on Windows; the machine store (elevated shell) imports silently.
    is_admin = subprocess.run(["powershell", "-NoProfile", "-Command",
                               "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
                               ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"],
                              capture_output=True, text=True).stdout.strip().lower() == "true"
    scope = [] if is_admin else ["-user"]
    add = subprocess.run(["certutil", *scope, "-addstore", "-f", "Root", str(ca_cert)],
                         capture_output=True, text=True, timeout=45)
    if add.returncode != 0:
        raise RuntimeError(f"could not trust temporary FTPS CA: {add.stdout} {add.stderr}")
    import hashlib
    thumb = hashlib.sha1(ca_cert.read_bytes()).hexdigest().upper()

    def remove() -> None:
        subprocess.run(["certutil", *scope, "-delstore", "Root", thumb],
                       capture_output=True, text=True, timeout=60)

    servers.cleanups.append(remove)


# --------------------------------------------------------------------------
# Backend setups. Each returns (config dict, remote_root_dir_or_None).
# --------------------------------------------------------------------------
def start_backend(backend: str, work: Path, servers: Servers):
    remote = work / "remote"
    remote.mkdir()
    if backend == "webdav":
        root = remote / "webdav"
        root.mkdir()
        port = py_server(root, servers, "webdav")
        cfg = {"backend": "webdav", "processor_family":"cloudsync", "options": {
            "endpoint": f"http://127.0.0.1:{port}", "username": USER, "password": PASSWORD,
            "root": "/"}}
        return cfg, root
    if backend == "ftp":
        root = remote / "ftp"
        root.mkdir()
        port = py_server(root, servers, "ftp")
        cfg = {"backend": "ftp", "processor_family":"cloudsync", "options": {
            "endpoint": f"ftp://127.0.0.1:{port}", "user": USER, "password": PASSWORD, "root": "/"}}
        return cfg, root
    if backend == "ftps":
        root = remote / "ftps"
        root.mkdir()
        ca, cert, key = make_ftps_cert(work)
        trust_ftps_ca(ca, servers)
        port = py_server(root, servers, "ftps", [str(cert), str(key)])
        cfg = {"backend": "ftps", "processor_family":"cloudsync", "options": {
            "endpoint": f"ftps://127.0.0.1:{port}", "user": USER, "password": PASSWORD, "root": "/"}}
        return cfg, root
    if backend == "sftp":
        root = remote / "sftp"
        root.mkdir()
        hostkey = work / "hostkey"
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(hostkey)], check=True)
        pub = hostkey.with_suffix(".pub").read_text().split()
        port = free_port()
        known = work / "known_hosts"
        known.write_text(f"[127.0.0.1]:{port} {pub[0]} {pub[1]}\n")
        prog = servers.spawn(["rclone", "serve", "sftp", str(root), "--addr", f"127.0.0.1:{port}",
                              "--user", USER, "--pass", PASSWORD, "--key", str(hostkey)],
                             work / "sftp.server.log")
        wait_port(port, prog)
        cfg = {"backend": "sftp", "processor_family":"cloudsync", "options": {
            "endpoint": f"sftp://127.0.0.1:{port}", "known_hosts": str(known),
            "user": USER, "password": PASSWORD, "root": "/"}}
        return cfg, root
    if backend == "s3":
        port = free_port()
        moto = Path(sys.executable).with_name("moto_server.exe")
        prog = servers.spawn([str(moto), "-H", "127.0.0.1", "-p", str(port)], work / "s3.server.log")
        wait_port(port, prog)
        import boto3
        endpoint = f"http://127.0.0.1:{port}"
        client = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                              aws_access_key_id="test", aws_secret_access_key="test")
        bucket = "cloudsync-live"
        client.create_bucket(Bucket=bucket)
        cfg = {"backend": "s3", "processor_family":"cloudsync", "options": {
            "endpoint": endpoint, "bucket": bucket, "region": "us-east-1",
            "access_key_id": "test", "secret_access_key": "test",
            "enable_virtual_host_style": "false", "disable_config_load": "true",
            "root": "/s3-root", "multipart_part_mib": "5", "multipart_concurrency": "2"}}
        return cfg, None
    raise SystemExit(f"unknown backend {backend}")


# --------------------------------------------------------------------------
# Storage-server side inspection (independent of the mount path).
# --------------------------------------------------------------------------
def server_read(backend: str, root: Path | None, cfg: dict, rel: str):
    if backend != "s3":
        p = root / ROOT_NAME / rel
        return p.read_bytes() if p.is_file() else None
    import boto3
    from botocore.exceptions import ClientError
    client = boto3.client("s3", endpoint_url=cfg["options"]["endpoint"], region_name="us-east-1",
                          aws_access_key_id="test", aws_secret_access_key="test")
    key = cfg["options"]["root"].strip("/") + "/" + ROOT_NAME + "/" + rel
    try:
        return client.get_object(Bucket=cfg["options"]["bucket"], Key=key)["Body"].read()
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404", "NoSuchBucket"):
            return None
        raise


def server_list(backend: str, root: Path | None, cfg: dict):
    if backend != "s3":
        base = root / ROOT_NAME
        if not base.exists():
            return []
        return sorted(p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file())
    import boto3
    client = boto3.client("s3", endpoint_url=cfg["options"]["endpoint"], region_name="us-east-1",
                          aws_access_key_id="test", aws_secret_access_key="test")
    prefix = cfg["options"]["root"].strip("/") + "/" + ROOT_NAME + "/"
    out = []
    token = None
    while True:
        kw = {"Bucket": cfg["options"]["bucket"], "Prefix": prefix}
        if token:
            kw["ContinuationToken"] = token
        res = client.list_objects_v2(**kw)
        out += [o["Key"][len(prefix):] for o in res.get("Contents", []) if not o["Key"].endswith("/")]
        if not res.get("IsTruncated"):
            break
        token = res.get("NextContinuationToken")
    return sorted(out)


# --------------------------------------------------------------------------
# Mount and Windows-drive exercise.
# --------------------------------------------------------------------------
def run(exe: Path, args: list[str], env: dict, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run([str(exe), *args], env=env, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {args}\nstdout: {proc.stdout}\nstderr: {proc.stderr}")
    return proc


def sleep_until(fn, timeout: float = 15.0, what: str = "condition"):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            if fn():
                return
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(0.15)
    raise AssertionError(f"timed out waiting for {what}" + (f": {last}" if last else ""))


def http_bridge(base: str, token: str | None, path: str, *, payload=None, data: bytes | None = None,
                method: str = "POST", raw: bool = False):
    """One HTTP request to the direct-storage bridge (never logs the token)."""
    headers = {"X-CloudSync-VFS-Token": token or ""}
    body = data
    if payload is not None:
        body = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=40) as resp:
            content = resp.read()
            if raw:
                return resp.status, content
            return resp.status, json.loads(content) if content else None
    except urllib.error.HTTPError as e:
        content = e.read()
        if raw:
            return e.code, content
        try:
            return e.code, json.loads(content)
        except Exception:  # noqa: BLE001
            return e.code, content


def exercise_bridge_http(work: Path) -> list[str]:
    """Verify the loopback direct-storage bridge protocol directly (bypassing WinFsp).

    Uses CLOUDSYNC_MOUNT_BRIDGE_INFO, which the CLI writes for the live bridge
    started for this mount. All checks are authenticated with the per-mount
    token except the explicit 401 check."""
    info_path = work / "bridge.json"
    sleep_until(lambda: info_path.is_file() and info_path.stat().st_size > 0, what="bridge info file")
    info = json.loads(info_path.read_text())
    base, token = info["endpoint"], info["token"]
    checks: list[str] = []
    def expect(cond: bool, what: str) -> None:
        if not cond:
            raise AssertionError(f"bridge protocol: {what}")

    status, _ = http_bridge(base, None, "/vfs/list", payload={"path": "."})
    expect(status == 401, f"missing token should be 401, got {status}")
    checks.append("auth-401-without-token")

    status, root = http_bridge(base, token, "/vfs/stat", payload={"path": "."})
    expect(status == 200 and root.get("is_dir") is True, f"stat root: {status} {root}")
    status, listing = http_bridge(base, token, "/vfs/list", payload={"path": "."})
    expect(status == 200 and listing.get("entries") == [], f"initial list: {status} {listing}")
    checks += ["stat-root-dir", "list-empty-root"]

    payload = os.urandom(300 * 1024 + 17)
    status, _ = http_bridge(base, token, "/vfs/write?path=bridge.bin&size=" + str(len(payload)),
                            data=payload, method="PUT")
    expect(status == 200, f"binary write: {status}")
    status, st = http_bridge(base, token, "/vfs/stat", payload={"path": "bridge.bin"})
    expect(status == 200 and st.get("size") == len(payload) and st.get("is_dir") is False, f"stat written file: {status} {st}")
    status, part = http_bridge(base, token, f"/vfs/read?path=bridge.bin&offset=1000&length=777", raw=True, method="GET")
    expect(status == 200 and part == payload[1000:1777], f"range read: {status} len={len(part)}")
    status, full = http_bridge(base, token, "/vfs/read?path=bridge.bin", raw=True, method="GET")
    expect(status == 200 and full == payload, f"full read: {status} len={len(full)}")
    status, eof = http_bridge(base, token, f"/vfs/read?path=bridge.bin&offset={len(payload) + 10}&length=10", raw=True, method="GET")
    expect(status == 200 and eof == b"", f"read past EOF: {status} len={len(eof)}")
    status, _ = http_bridge(base, token, "/vfs/write?path=bridge.bin&size=3", data=b"abc", method="PUT")
    expect(status == 409, f"write without overwrite should conflict, got {status}")
    second = os.urandom(1024)
    status, _ = http_bridge(base, token, "/vfs/write?path=bridge.bin&overwrite=true&size=" + str(len(second)),
                            data=second, method="PUT")
    expect(status == 200, f"overwrite: {status}")
    status, got = http_bridge(base, token, "/vfs/read?path=bridge.bin", raw=True, method="GET")
    expect(status == 200 and got == second, "overwrite content mismatch")
    checks += ["write-300k", "stat-size", "range-read", "full-read-sha", "read-past-eof", "conflict-409", "overwrite"]

    status, _ = http_bridge(base, token, "/vfs/mkdir", payload={"path": "bridge-dir"})
    expect(status == 200, f"mkdir: {status}")
    status, st = http_bridge(base, token, "/vfs/stat", payload={"path": "bridge-dir"})
    expect(status == 200 and st.get("is_dir") is True, f"stat empty dir: {status} {st}")
    status, child = http_bridge(base, token, "/vfs/read?path=bridge-dir", raw=True, method="GET")
    expect(status == 400, f"read directory should be 400, got {status}")
    status, _ = http_bridge(base, token, "/vfs/write?path=bridge-dir%2Fnested.txt&size=6", data=b"nested", method="PUT")
    expect(status == 200, f"nested write: {status}")
    status, listing = http_bridge(base, token, "/vfs/list", payload={"path": "."})
    names = {e["name"]: e for e in listing.get("entries", [])}
    expect(set(names) == {"bridge.bin", "bridge-dir"} and names["bridge-dir"]["is_dir"] is True, f"root listing: {listing}")
    status, listing = http_bridge(base, token, "/vfs/list", payload={"path": "bridge-dir"})
    expect(status == 200 and [e["name"] for e in listing.get("entries", [])] == ["nested.txt"], f"dir listing: {status} {listing}")
    checks += ["mkdir", "stat-empty-dir", "read-dir-400", "nested-write", "list-root-and-dir"]

    status, _ = http_bridge(base, token, "/vfs/rename", payload={"old": "bridge-dir/nested.txt", "new": "bridge-moved.txt"})
    expect(status == 200, f"rename file: {status}")
    status, _ = http_bridge(base, token, "/vfs/stat", payload={"path": "bridge-dir/nested.txt"})
    expect(status == 404, f"renamed source should be 404, got {status}")
    status, got = http_bridge(base, token, "/vfs/read?path=bridge-moved.txt", raw=True, method="GET")
    expect(status == 200 and got == b"nested", "renamed file content mismatch")
    status, _ = http_bridge(base, token, "/vfs/rename", payload={"old": "bridge-dir", "new": "bridge-dir2"})
    expect(status == 200, f"rename dir: {status}")
    status, st = http_bridge(base, token, "/vfs/stat", payload={"path": "bridge-dir2"})
    expect(status == 200 and st.get("is_dir") is True, f"renamed dir stat: {status} {st}")
    status, _ = http_bridge(base, token, "/vfs/write?path=bridge-dir2%2Fchild.txt&size=5", data=b"child", method="PUT")
    expect(status == 200, f"write child: {status}")
    status, _ = http_bridge(base, token, "/vfs/remove", payload={"path": "bridge-dir2"})
    expect(status == 200, f"recursive dir remove: {status}")
    for p in ("bridge-dir2", "bridge-dir2/child.txt"):
        status, _ = http_bridge(base, token, "/vfs/stat", payload={"path": p})
        expect(status == 404, f"{p} should be gone, got {status}")
    status, _ = http_bridge(base, token, "/vfs/remove", payload={"path": "bridge.bin"})
    expect(status == 200, f"remove file: {status}")
    status, _ = http_bridge(base, token, "/vfs/remove", payload={"path": "bridge-moved.txt"})
    expect(status == 200, f"remove moved file: {status}")
    status, _ = http_bridge(base, token, "/vfs/stat", payload={"path": "../escape"})
    expect(status == 400, f"traversal should be 400, got {status}")
    status, _ = http_bridge(base, token, "/vfs/close", payload={})
    expect(status == 200, f"close: {status}")
    status, listing = http_bridge(base, token, "/vfs/list", payload={"path": "."})
    expect(status == 200 and listing.get("entries") == [], f"root should be empty again: {listing}")
    checks += ["rename-file", "rename-dir", "recursive-remove-dir", "remove-file", "traversal-400", "close", "final-empty-root"]
    return checks


def cmdline_contains(pid: int, needle: str) -> bool:
    ps = (f"Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\" | Select-Object -ExpandProperty CommandLine")
    proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
    return needle.lower() in (proc.stdout or "").lower()


def exercise_drive(exe: Path, drive: str, env: dict, work: Path, cache: Path, backend: str,
                   root: Path | None, cfg: dict) -> list[str]:
    """Run the user-visible operations through the mounted drive.

    Returns the list of checks performed (for the evidence summary)."""
    checks: list[str] = []
    base = Path(f"{drive}:\\")
    verbose = os.environ.get("CLOUDSYNC_LIVE_VERBOSE") == "1"

    def step(name: str) -> None:
        if verbose:
            log(f"  [{time.strftime('%H:%M:%S')}] {name}")

    def drive_path(rel: str) -> Path:
        return base / rel.replace("/", "\\")

    def read_drive(rel: str) -> bytes:
        with open(drive_path(rel), "rb") as f:
            return f.read()

    def write_drive(rel: str, data: bytes) -> None:
        p = drive_path(rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def wait_remote(rel: str, expected: bytes, what: str) -> None:
        sleep_until(lambda: server_read(backend, root, cfg, rel) == expected, what=f"server-side {what} ({rel})")

    def check(cond: bool, what: str) -> None:
        if not cond:
            raise AssertionError(what)

    sleep_until(lambda: base.exists(), what=f"mounted drive {drive}: to appear")
    step("drive appeared")
    check(list(base.iterdir()) == [], f"new mount root should be empty, got {list(base.iterdir())}")
    checks.append("list-empty-root")

    # mkdir + write + stat + read
    (base / "dir1").mkdir()
    step("mkdir dir1")
    checks.append("mkdir")
    write_drive("dir1/hello.txt", b"hello " + backend.encode())
    step("wrote hello.txt")
    wait_remote("dir1/hello.txt", b"hello " + backend.encode(), "write")
    st = os.stat(drive_path("dir1/hello.txt"))
    check(st.st_size == len(b"hello " + backend.encode()), f"stat size wrong: {st.st_size}")
    check(read_drive("dir1/hello.txt") == b"hello " + backend.encode(), "read-back mismatch")
    checks += ["write", "stat-size", "read-back"]

    # overwrite with a different length; read via the drive and from server
    second = b"version two " + bytes(range(32)) * 2
    write_drive("dir1/hello.txt", second)
    step("overwrote hello.txt")
    wait_remote("dir1/hello.txt", second, "overwrite")
    check(read_drive("dir1/hello.txt") == second, "overwrite read-back mismatch")
    checks += ["overwrite", "overwrite-read-back"]

    # large file: whole read crosses the 4MiB read chunk default; seek read tests range reads
    chunks: list[bytes] = []
    digest = hashlib.sha256(b"seed").digest()
    total = 0
    while total < BIG_SIZE:
        chunks.append(digest)
        total += len(digest)
        digest = hashlib.sha256(digest).digest()
    big = b"".join(chunks)[:BIG_SIZE]
    big_sha = hashlib.sha256(big).hexdigest()
    write_drive("dir1/big.bin", big)
    step("wrote big.bin")
    wait_remote("dir1/big.bin", big, "large write")
    got = read_drive("dir1/big.bin")
    step("read big.bin")
    check(len(got) == BIG_SIZE and hashlib.sha256(got).hexdigest() == big_sha, "large whole-file read mismatch")
    checks += [f"write-large({BIG_SIZE})", "read-large-sha256"]
    with open(drive_path("dir1/big.bin"), "rb") as f:
        f.seek(1_500_000)
        part = f.read(7777)
        f.seek(BIG_SIZE - 100)
        tail = f.read(500)
    check(part == big[1_500_000:1_500_000 + 7777], "mid-file range read mismatch")
    check(tail == big[BIG_SIZE - 100:], "tail range read mismatch")
    checks += ["range-read-mid", "range-read-tail"]

    # cache: full cache mode should have materialised the big file's blocks on disk
    cached = [p for p in cache.rglob("*") if p.is_file() and p.stat().st_size > 0]
    step("checked cache")
    check(len(cached) > 0, f"expected VFS cache files under {cache}")
    cache_bytes = sum(p.stat().st_size for p in cached)
    checks.append(f"cache-populated(files={len(cached)},bytes={cache_bytes})")

    # cache invalidation on overwrite
    third = b"cached version three"
    write_drive("dir1/hello.txt", third)
    step("third write hello.txt")
    wait_remote("dir1/hello.txt", third, "third write")
    check(read_drive("dir1/hello.txt") == third, "read after cached overwrite returned stale data")
    checks.append("cache-invalidation-after-overwrite")

    # root-level file and nested mkdir
    write_drive("root.txt", b"root file")
    step("wrote root.txt")
    wait_remote("root.txt", b"root file", "root write")
    (base / "dir2").mkdir()
    (base / "dir2" / "sub").mkdir()
    checks += ["write-root", "mkdir-nested"]

    # file rename in place
    os.rename(drive_path("dir1/hello.txt"), drive_path("dir1/renamed.txt"))
    step("renamed file")
    wait_remote("dir1/renamed.txt", third, "file rename")
    sleep_until(lambda: server_read(backend, root, cfg, "dir1/hello.txt") is None, what="old name removed after rename")
    check(read_drive("dir1/renamed.txt") == third, "renamed file content mismatch")
    checks += ["rename-file"]

    # file move across directories
    os.rename(drive_path("dir1/renamed.txt"), drive_path("dir2/sub/moved.txt"))
    step("moved file")
    wait_remote("dir2/sub/moved.txt", third, "file move")
    sleep_until(lambda: server_read(backend, root, cfg, "dir1/renamed.txt") is None, what="old name removed after move")
    check(read_drive("dir2/sub/moved.txt") == third, "moved file content mismatch")
    checks += ["move-file"]

    # directory rename then directory move
    os.rename(drive_path("dir2/sub"), drive_path("dir2/sub2"))
    step("renamed dir")
    sleep_until(lambda: server_read(backend, root, cfg, "dir2/sub2/moved.txt") == third, what="directory rename")
    check(server_read(backend, root, cfg, "dir2/sub/moved.txt") is None, "old directory name still present after rename")
    checks.append("rename-dir")
    os.rename(drive_path("dir2/sub2"), drive_path("moved-dir"))
    step("moved dir")
    sleep_until(lambda: server_read(backend, root, cfg, "moved-dir/moved.txt") == third, what="directory move")
    check(server_read(backend, root, cfg, "dir2/sub2/moved.txt") is None, "old directory name still present after move")
    check(read_drive("moved-dir/moved.txt") == third, "file inside moved directory unreadable")
    checks.append("move-dir")

    # delete file + empty dir + non-empty dir
    os.remove(drive_path("moved-dir/moved.txt"))
    step("removed file")
    sleep_until(lambda: server_read(backend, root, cfg, "moved-dir/moved.txt") is None, what="file delete")
    checks.append("delete-file")
    try:
        os.rmdir(drive_path("moved-dir"))
        checks.append("delete-empty-dir")
    except OSError as e:  # fall back to cmd like the docs recommend for some WinFsp paths
        proc = subprocess.run(["cmd", "/c", "rd", str(drive_path("moved-dir"))], capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(f"rmdir failed: {e}; cmd rd failed: {proc.stderr}") from e
        checks.append("delete-empty-dir(cmd)")

    # directory tree delete with contents (root.txt stays)
    write_drive("tree/a.txt", b"tree-a")
    step("wrote tree/a.txt")
    write_drive("tree/nested/b.txt", b"tree-b")
    wait_remote("tree/nested/b.txt", b"tree-b", "delete tree setup")
    try:
        shutil.rmtree(drive_path("tree"))
        checks.append("delete-tree")
    except OSError:
        proc = subprocess.run(["cmd", "/c", "rd", "/s", "/q", str(drive_path("tree"))], capture_output=True, text=True)
        if proc.returncode != 0:
            raise
        checks.append("delete-tree(cmd)")

    # final server-side view: what must be left is root.txt, dir1/big.bin and dir2
    expected_files = sorted(["root.txt", "dir1/big.bin"])
    sleep_until(lambda: server_list(backend, root, cfg) == expected_files,
                what=f"final server file set {expected_files}, got {server_list(backend, root, cfg)}")
    check(server_read(backend, root, cfg, "root.txt") == b"root file", "final root.txt mismatch")
    check(server_read(backend, root, cfg, "dir1/big.bin") == big, "final big.bin mismatch")
    checks.append("final-server-tree")
    return checks


def run_backend(exe: Path, backend: str, drive: str) -> dict:
    work = Path(tempfile.mkdtemp(prefix=f"cloudsync-live-{backend}-"))
    state = work / "state"
    cache = work / "cache"
    env = os.environ.copy()
    env["CLOUDSYNC_MOUNT_STATE_DIR"] = str(state)
    env["CLOUDSYNC_MOUNT_BRIDGE_INFO"] = str(work / "bridge.json")
    servers = Servers(work)
    result = {"backend": backend, "ok": False, "checks": [], "error": None}
    mounted = False
    cert_thumbprint = None
    try:
        cfg, root = start_backend(backend, work, servers)
        cfg_path = work / "storage.json"
        cfg_path.write_text(json.dumps(cfg))
        # dry-run first: validates the config mapping and reports the profile
        dry = run(exe, ["mount", "--storage", str(cfg_path), f"{drive}:", "--dry-run", "--json"], env)
        info = json.loads(dry.stdout)
        check = info.get("ok") is True and info.get("backend") == "direct" and info.get("profile") == "cloud"
        if not check:
            raise AssertionError(f"unexpected dry-run result: {dry.stdout}")
        result["checks"].append(f"dry-run(profile={info['profile']},driver={info['capabilities']['driver']})")

        mount_args = ["mount", "--storage", str(cfg_path), f"{drive}:", "--background", "--json",
                      "--vfs-cache-dir", str(cache), "--vfs-cache-max-size", "64Mi"]
        proc = run(exe, mount_args, env, timeout=90)
        mount_info = json.loads(proc.stdout)
        if not mount_info.get("ok"):
            raise AssertionError(f"mount failed: {proc.stdout} {proc.stderr}")
        mounted = True
        mount = mount_info["mount"]
        result["mount"] = {k: mount.get(k) for k in ("mountpoint", "backend", "driver", "profile", "cache_mode", "network_mode", "read_only", "pid", "daemon_pid")}
        result["checks"].append("mount-background-json")

        result["checks"] += exercise_bridge_http(work)
        result["checks"].append("bridge-http-protocol")

        checks = exercise_drive(exe, drive, env, work, cache, backend, root, cfg)
        result["checks"] += checks

        # mount-status while mounted
        status = json.loads(run(exe, ["mount-status", "--json"], env).stdout)
        mine = [m for m in status.get("mounts", []) if str(m.get("mountpoint", "")).upper() == f"{drive}:".upper()]
        if len(mine) != 1 or mine[0].get("state") != "mounted":
            raise AssertionError(f"mount-status does not report the live mount: {status}")
        result["checks"].append("mount-status-mounted")

        unmount = json.loads(run(exe, ["unmount", f"{drive}:", "--json"], env).stdout)
        if not unmount.get("ok"):
            raise AssertionError(f"unmount failed: {unmount}")
        mounted = False
        sleep_until(lambda: not os.path.exists(f"{drive}:\\"), what="drive letter to disappear after unmount")
        status = json.loads(run(exe, ["mount-status", "--json"], env).stdout)
        if any(str(m.get("mountpoint", "")).upper() == f"{drive}:".upper() for m in status.get("mounts", [])):
            raise AssertionError(f"mount still registered after unmount: {status}")
        result["checks"].append("unmount-json-and-status-empty")
        result["ok"] = True
    except Exception as e:  # noqa: BLE001
        result["error"] = f"{type(e).__name__}: {e}"
        result["traceback"] = traceback.format_exc()[-4000:]
        try:
            for name in ("webdav.server.log", "ftp.server.log", "ftps.server.log", "sftp.server.log", "s3.server.log"):
                p = work / name
                if p.exists():
                    tail = p.read_text(errors="replace")[-2500:]
                    result.setdefault("server_log_tail", {})[name] = tail
            if state.exists():
                for p in state.iterdir():
                    if p.suffix == ".log":
                        result.setdefault("mount_log_tail", {})[p.name] = p.read_text(errors="replace")[-4000:]
        except Exception:  # noqa: BLE001
            pass
        if mounted:
            with contextlib.suppress(Exception):
                run(exe, ["unmount", f"{drive}:", "--json"], env, timeout=40)
                mounted = False
        with contextlib.suppress(Exception):
            time.sleep(0.5)
            if os.path.exists(f"{drive}:\\"):
                with contextlib.suppress(Exception):
                    run(exe, ["unmount", f"{drive}:", "--json"], env, timeout=40)
    finally:
        servers.close()
        if result["ok"] and not os.environ.get("CLOUDSYNC_LIVE_KEEP"):
            with contextlib.suppress(OSError):
                shutil.rmtree(work)
        else:
            result["work_dir"] = str(work)
    return result


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0].startswith("--serve-"):
        return run_server_child([argv[0][len("--serve-"):], *argv[1:]])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exe", default=str(Path(__file__).resolve().parents[1] / "target" / "release" / "cloudsync.exe"))
    parser.add_argument("--backends", default="webdav,ftp,sftp,s3,ftps")
    parser.add_argument("--drive", default="G:")
    parser.add_argument("--json-out")
    parser.add_argument("--force", action="store_true", help="run without CLOUDSYNC_LIVE_REMOTE_MOUNT=1")
    args = parser.parse_args(argv)
    if not args.force and os.environ.get("CLOUDSYNC_LIVE_REMOTE_MOUNT") != "1":
        log("skipped: set CLOUDSYNC_LIVE_REMOTE_MOUNT=1 to run the live direct-storage mount tests")
        return 0
    exe = Path(args.exe).resolve()
    if not exe.is_file():
        raise SystemExit(f"missing executable {exe}")
    drive = args.drive.rstrip(":")
    if os.path.exists(f"{drive}:\\"):
        raise SystemExit(f"drive {drive}: is already in use; choose another with --drive")
    results = []
    for backend in [b.strip() for b in args.backends.split(",") if b.strip()]:
        log(f"=== {backend} ===")
        started = time.time()
        res = run_backend(exe, backend, drive)
        res["seconds"] = round(time.time() - started, 1)
        results.append(res)
        if res["ok"]:
            log(f"PASS {backend} in {res['seconds']}s: {', '.join(res['checks'])}")
        else:
            log(f"FAIL {backend} in {res['seconds']}s: {res['error']}")
            for k, v in res.get("mount_log_tail", {}).items():
                log(f"--- mount log tail {k} ---\n{v}")
            for k, v in res.get("server_log_tail", {}).items():
                log(f"--- server log tail {k} ---\n{v}")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2))
    failed = [r for r in results if not r["ok"]]
    log(f"{len(results) - len(failed)}/{len(results)} backends passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
