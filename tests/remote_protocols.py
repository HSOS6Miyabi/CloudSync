"""Verify direct mirroring and Restic over loopback storage protocols."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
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
SUPPORTED_BACKENDS = ("s3", "webdav", "sftp", "ftp", "ftps")


def selected_backends(arguments):
    selected = tuple(arguments) or SUPPORTED_BACKENDS
    if any(backend not in SUPPORTED_BACKENDS for backend in selected):
        raise SystemExit("Unsupported protocol fixture backend; use s3, webdav, sftp, ftp or ftps")
    if len(set(selected)) != len(selected):
        raise SystemExit("Duplicate protocol fixture backend")
    return selected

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
    large = None
    if backend == "s3":
        # A 12 MiB object must use three S3 parts with the 5 MiB setting.
        # Validate the object contents and the server's multipart ETag.
        payload = os.urandom(12 * 1024 * 1024 + 13)
        large = source / "large.bin"
        large.write_bytes(payload)
        run(*args, "--delete-remote")
        assert read("direct/files/large.bin") == payload
        assert head("direct/files/large.bin")["ETag"].strip('"').endswith("-3")
    # The POSIX SFTP backend can create ordinary files but cannot authorize an
    # existing-target replacement without a verified native extension. Keep
    # its known v1 while testing delete; other backends retain positive v2.
    sftp_posix_hold = backend == "sftp"
    if sftp_posix_hold:
        assert os.name == "posix", "SFTP native replacement needs a separate qualified fixture"
    else:
        f.write_bytes(b"version two")
        run(*args, "--delete-remote")
        assert read("direct/files/sample") == b"version two"
    prior_bytes = b"version one" if sftp_posix_hold else b"version two"
    # Keep multipart data present until the positive update completes; otherwise
    # an unsupported POSIX deletion would hide the ordinary update coverage.
    @contextlib.contextmanager
    def direct_snapshot():
        # Every caller follows a naturally exited CLI. A plain SQLite mode=ro
        # open of the original WAL-mode DB can itself create persistent WAL/SHM
        # metadata, changing the next Direct preflight. Never open it in SQLite.
        original = directory / "state" / "direct.db"
        def require_clean_main():
            parent = original.parent.lstat()
            assert stat.S_ISDIR(parent.st_mode) and not getattr(parent, "st_file_attributes", 0) & 0x400
            for suffix in ("-wal", "-shm", "-journal"):
                try:
                    original.with_name(original.name + suffix).lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise AssertionError("HOLD: original Direct index has recovery sidecar; preserve all")
            m = original.lstat()
            assert stat.S_ISREG(m.st_mode) and not getattr(m, "st_file_attributes", 0) & 0x400
            assert m.st_nlink == 1 and 0 < m.st_size <= 16 * 1024 * 1024
            return (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns)
        def read_main(expected):
            assert require_clean_main() == expected
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(original, flags)
            with os.fdopen(fd, "rb") as file:
                m = os.fstat(file.fileno())
                assert stat.S_ISREG(m.st_mode)
                assert (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns) == expected
                raw = file.read(expected[2] + 1)
            assert len(raw) == expected[2] and require_clean_main() == expected
            return raw
        identity = require_clean_main()
        raw = read_main(identity)
        pin = hashlib.sha256(raw).digest()
        with tempfile.TemporaryDirectory(prefix="direct-state-readback-", dir=directory) as private:
            snapshot = Path(private) / "direct.db"
            with snapshot.open("xb") as copy:
                copy.write(raw)
            assert hashlib.sha256(snapshot.read_bytes()).digest() == pin
            # Immutable is used only on the exact private checkpointed copy.
            # The original must have positive sidecar absence, not an ignored WAL.
            try:
                with contextlib.closing(sqlite3.connect(snapshot.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                    yield db
            finally:
                assert hashlib.sha256(snapshot.read_bytes()).digest() == pin
                assert hashlib.sha256(read_main(identity)).digest() == pin
                assert not any(os.path.lexists(snapshot.with_name(snapshot.name + suffix))
                               for suffix in ("-wal", "-shm", "-journal"))

    def direct_state():
        with direct_snapshot() as db:
            baseline = db.execute("SELECT path,shard,entry,stamp FROM direct_files ORDER BY path").fetchall()
            pending = db.execute("SELECT path FROM client_pending ORDER BY path").fetchall()
        return baseline, pending

    baseline, pending = direct_state()
    removed = {"sample"}
    assert not pending
    assert "sample" in {row[0] for row in baseline}
    f.unlink()
    if large is not None:
        assert "large.bin" in {row[0] for row in baseline}
        large.unlink()
        removed.add("large.bin")
    # This exact matrix contains remote providers only, not Windows Local.
    # remote_store::direct_prepare_delete qualifies only Windows Local today;
    # all five remote backends must refuse on every OS. New providers need an
    # explicit test contract rather than inheriting an assumed capability.
    assert backend in {"ftp", "ftps", "sftp", "s3", "webdav"}
    refusal = "Direct identity-bound delete unavailable for this backend; preserve object and pending baseline"
    for _ in range(2):
        result = subprocess.run([str(a) for a in (*args, "--delete-remote")],
                                env=ENV, capture_output=True, text=True, timeout=180)
        assert result.returncode == 1
        if ("Error: " + refusal) not in result.stderr.splitlines():
            # Classify only known fixed text and bounded metadata for this owned
            # fixture. Preserve the strict existing acceptance; do not print raw
            # stdout/stderr, endpoint, token, provider body or filesystem path.
            def stream_flags(text):
                lines = text.splitlines()
                return {"lines": min(len(lines), 255),
                        "exact_error": ("Error: " + refusal) in lines,
                        "exact_reason": refusal in lines,
                        "reason_contains": refusal in text,
                        "identity_hold_contains": "Direct identity-bound delete unavailable" in text,
                        "has_error_prefix": any(line.startswith("Error: ") for line in lines),
                        "has_ansi": "\x1b" in text}
            print("REFUSAL_DIAGNOSTIC", json.dumps({"stdout": stream_flags(result.stdout),
                                                    "stderr": stream_flags(result.stderr)}, sort_keys=True), flush=True)
        assert ("Error: " + refusal) in result.stderr.splitlines()
        assert read("direct/files/sample") == prior_bytes
        if large is not None:
            assert read("direct/files/large.bin") == payload
            assert head("direct/files/large.bin")["ETag"].strip('"').endswith("-3")
        after, pending = direct_state()
        assert after == baseline
        assert removed == {row[0] for row in pending}
    print("EXPECTED HOLD: identity-bound remote deletion is not qualified for this remote provider", backend, flush=True)
    if sftp_posix_hold:
        # A known refused deletion never changed the remote v1. Re-observe
        # the original bytes locally, clearing only that pending absence.
        f.write_bytes(prior_bytes)
        run(*args, "--delete-remote")
        assert read("direct/files/sample") == prior_bytes
        assert direct_state() == (baseline, [])
        # Now attempt a distinct intended replacement exactly once. It must
        # not silently publish via ordinary rename on an unqualified backend.
        f.write_bytes(b"version two")
        result = subprocess.run([str(a) for a in (*args, "--delete-remote")],
                                env=ENV, capture_output=True, text=True, timeout=180)
        lines = result.stderr.splitlines()
        assert result.returncode == 1
        assert "Error: owned replacement pending; existing and candidate bytes retained" in lines
        assert "Caused by:" in lines
        assert "    SFTP provider replacement requires verified native extension; old target and stage preserved" in lines
        assert f.read_bytes() == b"version two"
        assert read("direct/files/sample") == prior_bytes
        assert direct_state() == (baseline, [("sample",)])
        with direct_snapshot() as db:
            jobs = db.execute("SELECT id,target,archive,old_hash,old_size,new_hash,new_size,committed FROM direct_history_jobs WHERE target='files/sample' ORDER BY id").fetchall()
            observed = db.execute("SELECT entry FROM client_entries WHERE scope=2 AND path='sample'").fetchone()
        assert len(jobs) == 1 and observed is not None
        job_id, target, archive, old_hash, old_size, new_hash, new_size, committed = jobs[0]
        assert len(job_id) == 32 and all(c in "0123456789abcdef" for c in job_id)
        assert target == "files/sample" and archive == f".cloudsync-direct/history/{job_id}.bin"
        old_entry = json.loads(next(row[2] for row in baseline if row[0] == "sample"))
        new_entry = json.loads(observed[0])
        assert old_entry["kind"] == new_entry["kind"] == "file"
        assert (old_hash, old_size) == (old_entry["hash"], len(prior_bytes))
        assert (new_hash, new_size) == (new_entry["hash"], len(b"version two"))
        assert old_hash != new_hash and committed == 0
        assert all(len(h) == 64 and all(c in "0123456789abcdef" for c in h) for h in (old_hash, new_hash))
        assert new_entry["size"] == new_size and old_entry["size"] == old_size
        stage = directory / "remote" / "direct" / "files" / f".cloudsync-upload-{job_id}"
        assert stage.is_file() and not stage.is_symlink()
        assert read(f"direct/files/.cloudsync-upload-{job_id}") == b"version two"
        assert not os.path.lexists(directory / "remote" / "direct" / archive)
        print("EXPECTED HOLD: SFTP POSIX replacement unqualified; old, staged new and pending retained", flush=True)
        # No Direct replay after the staged replacement. Restic below is a
        # separate repository/state, still required to round-trip its bytes.
    restic_source = source
    if sftp_posix_hold:
        # Keep the exact local v2 witness unchanged even during the separate
        # Restic positive round-trip. Only the newly owned Restic root changes.
        restic_source = directory / "restic-source"
        restic_source.mkdir()
    (restic_source / "sample").write_bytes(b"restic payload")
    base = (EXE, "restic", "--storage", config("repository"))
    run(*base, "init")
    restic_state = directory / "restic-state"
    if backend == "ftps":
        # The repository was just created in this owned loopback fixture.
        # TLS backup deliberately refuses an unbound state, so perform its
        # normal explicit first-time binding, never legacy revalidation.
        assert not os.path.lexists(restic_state)
        def profile(*args):
            result = subprocess.run([str(a) for a in (*base, *args)], env=ENV,
                                    check=True, timeout=180, stdout=subprocess.PIPE)
            value = json.loads(result.stdout)
            assert isinstance(value, dict) and set(value) == {"repository", "destination", "trust"}
            def hex64(v):
                return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)
            assert hex64(value["repository"]) and hex64(value["destination"])
            trust = value["trust"]
            assert isinstance(trust, str) and trust.startswith("cs-trust-v1:") and hex64(trust.removeprefix("cs-trust-v1:"))
            return value
        observed = profile("backup-profile-inspect")
        bound = profile("bind-backup-profile", "--root", restic_source, "--state", restic_state,
                        "--expected-repository", observed["repository"])
        assert bound == observed
        marker = restic_state / "restic-backup-trust.v1"
        expected_marker = ("version=1\ndestination={destination}\nrepository={repository}\ntrust={trust}\n"
                           .format(**observed).encode("ascii"))
        def verify_marker():
            meta = marker.lstat()
            assert stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
            assert not getattr(meta, "st_file_attributes", 0) & 0x400
            assert meta.st_size == len(expected_marker)
            assert marker.read_bytes() == expected_marker
        verify_marker()
        print("FTPS BACKUP PROFILE BOUND: exact authenticated repository and TLS trust", flush=True)
    run(*base, "backup", "--root", restic_source, "--state", restic_state, "--label", "integration")
    if backend == "ftps":
        verify_marker()
    for _ in range(3 if backend in ("ftp", "ftps") else 1):
        run(*base, "check", "--read-data")
    output = directory / "export"
    run(*base, "export", "--snapshot", "latest", "--path", "workspace/sample", "--output", output)
    assert output.read_bytes() == b"restic payload"
    # The Rust test sets this child-only mode itself. An inherited mode would
    # bypass the parent process-boundary assertions.
    mutex_env = dict(ENV, CLOUDSYNC_MUTEX_TEST_CONFIG=str(config("mutex")))
    mutex_env.pop("CLOUDSYNC_LOCK_PROCESS_MODE", None)
    if backend == "ftps":
        # Cargo's own TLS certificate probe may populate SSL_CERT_FILE/DIR
        # differently from the fixture CLI. Build the same single test target
        # once, then run its exact compiler-reported executable directly.
        ca_file = Path(options["tls_ca_file"])
        ca_meta = ca_file.lstat()
        assert ca_file.is_absolute() and ca_file == ca_file.resolve()
        assert ca_file.parent == directory.resolve() and ca_file.name == "ca.crt"
        assert stat.S_ISREG(ca_meta.st_mode) and ca_meta.st_nlink == 1
        assert 0 < ca_meta.st_size <= 1024 * 1024
        ca_sha = hashlib.sha256(ca_file.read_bytes()).digest()
        build = subprocess.run(["cargo", "test", "--locked", "--release", "--test", "storage_mutex",
                                "--no-run", "--message-format=json-render-diagnostics"],
                               env=mutex_env, check=True, timeout=600, stdout=subprocess.PIPE)
        source = (Path.cwd() / "tests" / "storage_mutex.rs").resolve()
        artifacts = []
        for line in build.stdout.splitlines():
            msg = json.loads(line)
            if msg.get("reason") != "compiler-artifact":
                continue
            target = msg.get("target", {})
            if (target.get("name") == "storage_mutex" and target.get("kind") == ["test"]
                    and msg.get("profile", {}).get("test") is True and msg.get("executable")):
                assert Path(target["src_path"]).resolve() == source
                artifacts.append(Path(msg["executable"]))
        assert len(artifacts) == 1
        test_exe = artifacts[0]
        exe_meta = test_exe.lstat()
        assert test_exe.is_absolute() and test_exe == test_exe.resolve()
        assert stat.S_ISREG(exe_meta.st_mode) and os.access(test_exe, os.X_OK)
        def executable_pin():
            with test_exe.open("rb") as f:
                return hashlib.file_digest(f, "sha256").hexdigest()
        exe_sha = executable_pin()
        # Only the isolated test executable and its own child processes see
        # these explicit values; do not change Cargo's build/network trust.
        test_env = dict(mutex_env, SSL_CERT_FILE=str(ca_file), SSL_CERT_DIR="")
        names = {
            "concurrent_sftp_directory_creation", "concurrent_webdav_directory_creation",
            "independent_remote_connections_exclude_competing_writers",
            "writer_ownership_survives_process_boundaries",
        }
        listing = subprocess.run([str(test_exe), "--list"], env=test_env,
                                 check=True, timeout=60, stdout=subprocess.PIPE, text=True)
        actual = [line.removesuffix(": test") for line in listing.stdout.splitlines()
                  if line.endswith(": test")]
        assert len(actual) == len(names) and set(actual) == names
        assert executable_pin() == exe_sha and hashlib.sha256(ca_file.read_bytes()).digest() == ca_sha
        result = subprocess.run([str(test_exe), "--nocapture"], env=test_env,
                                timeout=600, stdout=subprocess.PIPE, text=True)
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        assert any(line.startswith("test result: ok. 4 passed; 0 failed; 0 ignored;")
                   for line in result.stdout.splitlines())
        assert executable_pin() == exe_sha and hashlib.sha256(ca_file.read_bytes()).digest() == ca_sha
        print("FTPS MUTEX EXACT TEST ARTIFACT PASSED", flush=True)
    else:
        subprocess.run(["cargo", "test", "--locked", "--release", "--test", "storage_mutex", "--", "--nocapture"],
                       env=mutex_env, check=True, timeout=600)
    if sftp_posix_hold:
        assert f.read_bytes() == b"version two"
        assert read("direct/files/sample") == prior_bytes
        assert read(f"direct/files/.cloudsync-upload-{job_id}") == b"version two"
        assert direct_state() == (baseline, [("sample",)])
        print("SFTP FIXTURE COMPLETE: initial create/readback, deletion HOLD, replacement HOLD, separate Restic/mutex checks; native replacement not qualified", flush=True)
    else:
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
            # Use the exact fresh CA through the ordinary native FTPS
            # connector; never install it into the runner's global trust store.
            opts["tls_ca_file"] = str(ca_cert.resolve())
            args.extend((cert, key))
    with serve(directory, args, p):
        if backend == "s3":
            client = boto3.client("s3", endpoint_url=opts["endpoint"], region_name="us-east-1",
                                  aws_access_key_id="test", aws_secret_access_key="test")
            client.create_bucket(Bucket=opts["bucket"])
            def read(path):
                try:
                    with contextlib.closing(client.get_object(Bucket=opts["bucket"], Key=path)["Body"]) as body:
                        return body.read()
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

if __name__ == "__main__":
    # The exact allowed backend names become child directory components.
    # Reject arbitrary/absolute/traversal values before creating any fixture.
    backends = selected_backends(sys.argv[2:])
    t = tempfile.mkdtemp(prefix="cloudsync-protocols-")
    try:
        for backend in backends:
            directory = Path(t) / backend
            directory.mkdir()
            test(directory, backend)
    except BaseException:
        # In particular, preserve the exact original DB and any observed
        # sidecars on a snapshot qualification HOLD. The disposable runner
        # owns this synthetic fixture; never repair it or retry by deleting.
        print("OWNED_PROTOCOL_FIXTURE_RETAINED after failure", flush=True)
        raise
    else:
        shutil.rmtree(t)
