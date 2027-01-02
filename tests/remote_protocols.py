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
import traceback

import boto3
from botocore.exceptions import ClientError

# Usage: remote_protocols.py <cloudsync> <storage_mutex test binary> [backend ...]
EXE = str(Path(sys.argv[1]).resolve())
MUTEX_TEST = Path(sys.argv[2]).resolve()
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

def run(*args, env=ENV, **kw):
    subprocess.run([str(a) for a in args], env=env, check=True, timeout=180, **kw)

def fixture_owner_environment(directory, role):
    # Each family has its own freshly created profile/registry. Neither a
    # different fixture family nor a real user's desktop registry is visible.
    owner = directory / (role + "-owner-environment")
    owner.mkdir(mode=0o700)
    env = ENV.copy()
    env.pop("CLOUDSYNC_DESKTOP_PROFILE", None)
    for variable, leaf in {
        "HOME": "home", "USERPROFILE": "userprofile",
        "LOCALAPPDATA": "local-appdata", "APPDATA": "appdata",
        "XDG_STATE_HOME": "xdg-state", "XDG_CACHE_HOME": "xdg-cache",
        "XDG_CONFIG_HOME": "xdg-config", "TEMP": "temp",
        "TMP": "tmp", "TMPDIR": "tmpdir",
    }.items():
        path = owner / leaf
        path.mkdir(mode=0o700)
        env[variable] = str(path.resolve())
    if sys.platform == "darwin":
        (owner / "home" / "Library" / "Application Support").mkdir(parents=True, exist_ok=True)
    return env


def direct_fixture_invocation(directory, backend, source, storage):
    env = fixture_owner_environment(directory, "direct")
    common = ("--processor-family", "cloudsync", "direct", "--root", source,
              "--state", directory / "state", "--storage", storage, "--once")
    args = (EXE, "--desktop-profile", f"protocol-{backend}-direct", *common)
    foreign_args = (EXE, "--desktop-profile", f"protocol-{backend}-direct-foreign", *common)
    return args, foreign_args, env


def fixture_storage_config(directory, backend, options, name, family, root=None):
    path = directory / (name + ".json")
    value = {"backend": backend, "processor_family": family,
             "options": dict(options, root="/" + name if root is None else str(root))}
    if family == "restic":
        # This protocol interop fixture intentionally selects the standard
        # Restic-compatible repository format; do not infer it from backend.
        value["restic_repository_format"] = "restic_sha256"
    path.write_text(json.dumps(value))
    return path


def restic_fixture_invocation(directory, backend, storage):
    env = fixture_owner_environment(directory, "restic")
    base = (EXE, "--processor-family", "restic", "restic", "--storage", storage)
    registered = (EXE, "--desktop-profile", f"protocol-{backend}-restic", *base[1:])
    return base, registered, env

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

def exercise_direct(directory, backend, args, foreign_args, source, f, read, head, env):
    # Fresh enrollment is an explicit one-shot operation, not a reconnect flag.
    run(*args, "--enroll-processor-family", "--initialize", "--delete-remote", env=env)
    assert read("direct/files/sample") == b"version one"
    assert read("direct/files/skip.tmp") is None
    # Negative: foreign profile must be refused against the existing owned workspace.
    foreign = subprocess.run([str(a) for a in (*foreign_args, "--delete-remote")],
                             env=env, capture_output=True, text=True, timeout=180)
    assert foreign.returncode != 0, "foreign Direct profile must be rejected"
    large = None
    if backend == "s3":
        # A 12 MiB object must use three S3 parts with the 5 MiB setting.
        # Validate the object contents and the server's multipart ETag.
        payload = os.urandom(12 * 1024 * 1024 + 13)
        large = source / "large.bin"
        large.write_bytes(payload)
        run(*args, "--delete-remote", env=env)
        assert read("direct/files/large.bin") == payload
        assert head("direct/files/large.bin")["ETag"].strip('"').endswith("-3")
    f.write_bytes(b"version two")
    run(*args, "--delete-remote", env=env)
    assert read("direct/files/sample") == b"version two"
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
    # remote_store::direct_identity_delete_supported qualifies only Local today:
    # these remote backends keep the object on every OS, say so once, and
    # leave nothing pending, so later files still synchronize. New providers
    # need an explicit test contract rather than inheriting a capability.
    assert backend in {"ftp", "ftps", "s3", "webdav"}
    def records(text, prefix):
        return [json.loads(line.removeprefix(prefix)) for line in text.splitlines() if line.startswith(prefix)]
    for attempt in range(2):
        result = subprocess.run([str(a) for a in (*args, "--delete-remote")],
                                env=env, capture_output=True, text=True, timeout=180)
        assert result.returncode == 0, result.stderr
        notices = [n for n in records(result.stdout, "PROVIDER NOTICE ") if n["code"] == "remote_delete_retained"]
        expected = sorted(removed) if attempt == 0 else []
        assert sorted(n["payload"]["path"] for n in notices) == expected
        assert all(n["provider"] == "direct" and n["payload"]["reason"] == "identity-bound-delete-unavailable"
                   for n in notices)
        summary, = records(result.stdout, "SYNC SUMMARY ")
        assert summary["protected_missing_selected_entries"] == len(removed)
        assert read("direct/files/sample") == b"version two"
        if large is not None:
            assert read("direct/files/large.bin") == payload
            assert head("direct/files/large.bin")["ETag"].strip('"').endswith("-3")
        assert direct_state() == (baseline, [])
        with direct_snapshot() as db:
            assert {row[0] for row in db.execute("SELECT path FROM direct_protected_missing")} == removed
    print("RETAINED: identity-bound remote deletion is not qualified for this remote provider", backend, flush=True)

def exercise_restic(directory, backend, storage):
    # Never attach Restic to Direct's previously registered local root/state.
    source = directory / "restic-source"
    source.mkdir()
    (source / "sample").write_bytes(b"restic payload")
    restic_state = directory / "restic-state"
    assert not os.path.lexists(restic_state)
    base, registered, env = restic_fixture_invocation(directory, backend, storage)
    run(*base, "init", env=env)
    if backend == "ftps":
        # The repository was just created in this owned loopback fixture.
        # TLS backup deliberately refuses an unbound state, so perform its
        # normal explicit first-time binding, never legacy revalidation.
        assert not os.path.lexists(restic_state)
        def profile(invocation, *args):
            result = subprocess.run([str(a) for a in (*invocation, *args)], env=env,
                                    check=True, timeout=180, stdout=subprocess.PIPE)
            value = json.loads(result.stdout)
            assert isinstance(value, dict) and set(value) == {
                "repository", "destination", "trust", "version", "compression", "repository_format"
            }
            assert type(value["version"]) is int and value["version"] == 2
            assert value["compression"] is None  # fixture selected native default
            assert value["repository_format"] == "restic_sha256"
            def hex64(v):
                return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)
            assert hex64(value["repository"]) and hex64(value["destination"])
            trust = value["trust"]
            assert isinstance(trust, str) and trust.startswith("cs-trust-v1:") and hex64(trust.removeprefix("cs-trust-v1:"))
            return value
        observed = profile(base, "backup-profile-inspect")
        bound = profile((*registered, "--enroll-processor-family"), "bind-backup-profile",
                        "--root", source, "--state", restic_state,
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
    # FTPS was already enrolled when the verified TLS trust marker was bound.
    # Other backends perform the one explicit enrollment in their first backup.
    backup = registered if backend == "ftps" else (*registered, "--enroll-processor-family")
    run(*backup, "backup", "--root", source, "--state", restic_state, "--label", "integration", env=env)
    if backend == "ftps":
        verify_marker()
    for _ in range(3 if backend in ("ftp", "ftps") else 1):
        run(*base, "check", "--read-data", env=env)
    output = directory / "export"
    run(*base, "export", "--snapshot", "latest", "--path", "workspace/sample", "--output", output, env=env)
    assert output.read_bytes() == b"restic payload"

def exercise(directory, backend, options, read, head=None):
    def config(name):
        return fixture_storage_config(directory, backend, options, name, "cloudsync")
    source = directory / "source"
    source.mkdir()
    f = source / "sample"
    f.write_bytes(b"version one")
    (source / "skip.tmp").write_text("temporary")
    direct_config = config("direct")
    args, foreign_args, direct_env = direct_fixture_invocation(directory, backend, source, direct_config)
    run(EXE, "storage-test", "--storage", direct_config, "--write", env=direct_env)

    def direct():
        if backend == "sftp":
            # Held until a server can prove path confinement: refused before any
            # workspace, credential or transfer work. See
            # docs/DIRECT-SFTP-CONFINEMENT-HOLD-20261229-ZH.md.
            result = subprocess.run([str(a) for a in (*args, "--enroll-processor-family", "--initialize", "--delete-remote")],
                                    env=direct_env, capture_output=True, text=True, timeout=180)
            assert result.returncode == 1
            assert any(line.startswith("Error: SFTP_DIRECT_CONFINEMENT_UNAVAILABLE: ")
                       for line in result.stderr.splitlines()), result.stderr
            assert not os.path.lexists(directory / "state")
            assert not (directory / "remote" / "direct" / "files").exists()
            assert f.read_bytes() == b"version one"
            print("EXPECTED HOLD: Direct over SFTP is refused without proven path confinement", flush=True)
        else:
            exercise_direct(directory, backend, args, foreign_args, source, f, read, head, direct_env)

    def restic():
        exercise_restic(directory, backend, fixture_storage_config(
            directory, backend, options, "repository", "restic"))

    def locks():
        # The Rust test sets this child-only mode itself. An inherited mode would
        # bypass the parent process-boundary assertions.
        mutex_env = dict(ENV, CLOUDSYNC_MUTEX_TEST_CONFIG=str(config("mutex")))
        mutex_env.pop("CLOUDSYNC_LOCK_PROCESS_MODE", None)
        if backend == "ftps":
            # Only the test executable and its own child processes trust the fixture CA.
            ca_file = Path(options["tls_ca_file"])
            ca_meta = ca_file.lstat()
            assert ca_file.is_absolute() and ca_file == ca_file.resolve()
            assert ca_file.parent == directory.resolve() and ca_file.name == "ca.crt"
            assert stat.S_ISREG(ca_meta.st_mode) and ca_meta.st_nlink == 1
            assert 0 < ca_meta.st_size <= 1024 * 1024
            mutex_env.update(SSL_CERT_FILE=str(ca_file), SSL_CERT_DIR="")
        names = {
            "concurrent_sftp_directory_creation", "concurrent_webdav_directory_creation",
            "independent_remote_connections_exclude_competing_writers",
            "writer_ownership_survives_process_boundaries",
        }
        listing = subprocess.run([str(MUTEX_TEST), "--list"], env=mutex_env,
                                 check=True, timeout=60, stdout=subprocess.PIPE, text=True)
        actual = [line.removesuffix(": test") for line in listing.stdout.splitlines() if line.endswith(": test")]
        assert len(actual) == len(names) and set(actual) == names
        other = [f"concurrent_{kind}_directory_creation" for kind in ("sftp", "webdav") if kind != backend]
        skip = [word for name in other for word in ("--skip", name)]
        result = subprocess.run([str(MUTEX_TEST), "--nocapture", "--include-ignored", *skip], env=mutex_env,
                                timeout=600, stdout=subprocess.PIPE, text=True)
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        assert any(line.startswith(f"test result: ok. {len(names) - len(other)} passed; 0 failed; 0 ignored;")
                   for line in result.stdout.splitlines())

    # The result of one stage must not hide the others.
    failed = []
    for stage in (direct, restic, locks):
        try:
            stage()
        except Exception:
            traceback.print_exc()
            failed.append(stage.__name__)
    if failed:
        raise RuntimeError(f"{backend} failed: {', '.join(failed)}")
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
                    virtual.write_text(json.dumps({"backend": "s3", "processor_family":"cloudsync", "options": dict(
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
    backends = selected_backends(sys.argv[3:])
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
