"""Verify direct mirroring and Restic over loopback storage protocols."""
import contextlib
import json
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import boto3
from botocore.exceptions import ClientError

EXE = str(Path(sys.argv[1]).resolve())
ENV = dict(os.environ, RESTIC_PASSWORD="cloudsync-integration-password",
           AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test",
           AWS_DEFAULT_REGION="us-east-1")
USER = "cloudsync"
PASSWORD = "test-password"

def run(*args, **kw):
    subprocess.run([str(a) for a in args], env=ENV, check=True, timeout=180, **kw)

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

@contextlib.contextmanager
def serve(directory, args, p):
    logfile = directory / "server.log"
    with logfile.open("wb") as log:
        proc = subprocess.Popen([str(a) for a in args], stdout=log, stderr=log, env=ENV)
        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError(f"server exited {proc.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1", p), timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("server not ready")
            yield
        except BaseException:
            print(logfile.read_text(errors="replace")[-10000:], file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

def exercise(directory, backend, options, read, head=None):
    def config(name):
        path = directory / (name + ".json")
        path.write_text(json.dumps({"backend": backend,
            "options": dict(options, root="/" + name)}))
        return path
    source = directory / "source"
    source.mkdir()
    f = source / "sample"
    f.write_bytes(b"version one")
    (source / "skip.tmp").write_text("temporary")
    args = (EXE, "direct", "--root", source, "--state", directory / "state",
            "--storage", config("direct"), "--once")
    run(EXE, "storage-test", "--storage", config("direct"), "--write")
    run(*args, "--initialize", "--delete-remote")
    assert read("direct/files/sample") == b"version one"
    assert read("direct/files/skip.tmp") is None
    if backend == "s3":
        # The configured native S3 part size changes the actual server
        # multipart boundaries without changing the storage identity.
        payload = os.urandom(12 * 1024 * 1024 + 13)
        config_path = directory / "direct.json"
        settings = json.loads(config_path.read_text())
        original_part_size = settings["options"].get("multipart_part_mib")
        for part_size, expected_parts in ((5, 3), (8, 2), (16, 1)):
            settings["options"]["multipart_part_mib"] = str(part_size)
            config_path.write_text(json.dumps(settings))
            large = source / f"large-{part_size}.bin"
            large.write_bytes(payload)
            run(*args, "--delete-remote")
            remote_path = "direct/files/" + large.name
            assert read(remote_path) == payload
            etag = head(remote_path)["ETag"].strip('"')
            if expected_parts == 1:
                assert etag == hashlib.md5(payload, usedforsecurity=False).hexdigest()
            else:
                assert etag.endswith(f"-{expected_parts}")
            large.unlink()
        if original_part_size is None:
            settings["options"].pop("multipart_part_mib", None)
        else:
            settings["options"]["multipart_part_mib"] = original_part_size
        config_path.write_text(json.dumps(settings))
    f.write_bytes(b"version two")
    run(*args, "--delete-remote")
    assert read("direct/files/sample") == b"version two"
    f.unlink()
    run(*args, "--delete-remote")
    assert read("direct/files/sample") is None
    f.write_bytes(b"restic payload")
    base = (EXE, "restic", "--storage", config("repository"))
    run(*base, "init")
    run(*base, "backup", "--root", source, "--state", directory / "restic-state", "--label", "integration")
    for _ in range(3 if backend in ("ftp", "ftps") else 1):
        run(*base, "check", "--read-data")
    output = directory / "export"
    run(*base, "export", "--snapshot", "latest", "--path", "workspace/sample", "--output", output)
    assert output.read_bytes() == b"restic payload"
    subprocess.run(["cargo", "test", "--locked", "--release", "--test", "storage_mutex", "--", "--nocapture"],
                   env=dict(ENV, CLOUDSYNC_MUTEX_TEST_CONFIG=str(config("mutex"))),
                   check=True, timeout=600)
    print("PASS", backend, flush=True)

def test(directory, backend):
    p = port()
    address = f"127.0.0.1:{p}"
    root = directory / "remote"
    root.mkdir()
    for name in ("direct", "repository", "mutex"):
        (root / name).mkdir()
    def read(path):
        f = root / path
        return f.read_bytes() if f.is_file() else None
    opts = {"user": USER, "password": PASSWORD}
    ca = None
    if backend == "s3":
        args = [str(Path(sys.executable).parent / "moto_server"), "-H", "127.0.0.1", "-p", str(p)]
        opts = {"endpoint": f"http://{address}", "enable_virtual_host_style": "false",
                "bucket": "cloudsync-test", "access_key_id": "test", "secret_access_key": "test",
                "disable_config_load": "true", "multipart_part_mib": "5", "multipart_concurrency": "3"}
    elif backend == "webdav":
        args = ["rclone", "serve", "webdav", root, "--addr", address, "--user", USER, "--pass", PASSWORD]
        opts = {"endpoint": f"http://{address}", "username": USER, "password": PASSWORD}
    elif backend == "sftp":
        hostkey = directory / "hostkey"
        run("ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", hostkey)
        pub = hostkey.with_suffix(".pub").read_text().split()
        known = directory / "known_hosts"
        known.write_text(f"[127.0.0.1]:{p} {pub[0]} {pub[1]}\n")
        args = ["rclone", "serve", "sftp", root, "--addr", address, "--user", USER, "--pass", PASSWORD, "--key", hostkey]
        opts.update(endpoint=f"sftp://{address}", known_hosts=str(known))
    else:
        script = directory / "ftp.py"
        script.write_text("""
import sys
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
from pyftpdlib.servers import FTPServer
auth = DummyAuthorizer()
auth.add_user(sys.argv[3], sys.argv[4], sys.argv[1], perm="elradfmwMT")
handler = TLS_FTPHandler if len(sys.argv) > 5 else FTPHandler
handler.authorizer = auth
if len(sys.argv) > 5:
    handler.certfile = sys.argv[5]
    handler.keyfile = sys.argv[6]
    handler.tls_control_required = True
    handler.tls_data_required = True
FTPServer(("127.0.0.1", int(sys.argv[2])), handler).serve_forever()
""")
        args = [sys.executable, script, root, p, USER, PASSWORD]
        opts["endpoint"] = f"{backend}://{address}"
        if backend == "ftps":
            cert = directory / "certificate.crt"
            key = directory / "certificate.key"
            ca_cert = directory / "ca.crt"
            ca_key = directory / "ca.key"
            csr = directory / "server.csr"
            extensions = directory / "server.ext"
            extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                                  "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                  "extendedKeyUsage=serverAuth\n"
                                  "subjectAltName=IP:127.0.0.1\n")
            run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                "-subj", "/CN=CloudSync CI FTPS CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", ca_key, "-out", ca_cert)
            run("openssl", "req", "-nodes", "-newkey", "rsa:2048",
                "-subj", "/CN=127.0.0.1", "-keyout", key, "-out", csr)
            run("openssl", "x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                "-CAcreateserial", "-days", "1", "-extfile", extensions, "-out", cert)
            ca = Path("/usr/local/share/ca-certificates/cloudsync-ci-ftps.crt")
            run("sudo", "cp", ca_cert, ca)
            run("sudo", "update-ca-certificates")
            args.extend((cert, key))
    try:
        with serve(directory, args, p):
            if backend == "s3":
                client = boto3.client("s3", endpoint_url=opts["endpoint"], region_name="us-east-1",
                                      aws_access_key_id="test", aws_secret_access_key="test")
                client.create_bucket(Bucket=opts["bucket"])
                def read(path):
                    try:
                        return client.get_object(Bucket=opts["bucket"], Key=path)["Body"].read()
                    except ClientError as e:
                        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
                            return None
                        raise
                def head(path):
                    return client.head_object(Bucket=opts["bucket"], Key=path)
                exercise(directory, backend, opts, read, head)
                # Check real virtual-host requests through a local DNS alias.
                # The runner is isolated; restore its hosts file after the test.
                host = "s3.cloudsync.test"
                bucket_host = opts["bucket"] + "." + host
                hosts = Path("/etc/hosts")
                original = hosts.read_bytes()
                if os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
                    subprocess.run(["sudo", "tee", "-a", str(hosts)],
                                   input=f"\n127.0.0.1 {host} {bucket_host}\n".encode(),
                                   stdout=subprocess.DEVNULL, check=True)
                    try:
                        env = dict(ENV)
                        bypass = ",".join(filter(None, [env.get("NO_PROXY", ""), host, bucket_host]))
                        env.update(NO_PROXY=bypass, no_proxy=bypass)
                        virtual = directory / "virtual.json"
                        virtual.write_text(json.dumps({"backend": "s3", "options": dict(
                            opts, endpoint=f"http://{host}:{p}", enable_virtual_host_style="true",
                            root="/virtual")}))
                        subprocess.run([EXE, "storage-test", "--storage", str(virtual), "--write"],
                                       env=env, check=True, timeout=180)
                    finally:
                        subprocess.run(["sudo", "tee", str(hosts)], input=original,
                                       stdout=subprocess.DEVNULL, check=True)
            else:
                exercise(directory, backend, opts, read)
    finally:
        if ca:
            run("sudo", "rm", "-f", ca)
            run("sudo", "update-ca-certificates")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="cloudsync-protocols-") as t:
        for backend in sys.argv[2:] or ["s3", "webdav", "sftp", "ftp", "ftps"]:
            directory = Path(t) / backend
            directory.mkdir()
            test(directory, backend)
