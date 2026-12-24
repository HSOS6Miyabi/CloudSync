"""Native WebDAV HTTPS/QUIC connection-test acceptance on a synthetic server.
Use the project test-only cli_server fixture and explicitly generated ephemeral
CA/leaf/key material, never a real account certificate or server.
"""
from argparse import ArgumentParser
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
# The isolated Windows Python distribution does not add script directories
# to sys.path. Import only the exact neighbouring project test module.
import importlib.util
_spec = importlib.util.spec_from_file_location("native_transport_fixture", Path(__file__).with_name("windows_native_transport_ui.py"))
assert _spec and _spec.loader
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
gui_run = _module.gui_run

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(stage, server_binary, server_hash, material, ca_name, mode, negative, gui_name="CloudSyncDesktop.exe"):
    assert Path(ca_name).name == ca_name and ca_name in ("fixture-ca.der", "fixture-ca.pem", "unrelated-ca.pem")
    assert Path(gui_name).name == gui_name and gui_name.lower().endswith(".exe")
    gui = (stage / gui_name).resolve(strict=True)
    companion = (stage / "cloudsync.exe").resolve(strict=True)
    assert sha(server_binary) == server_hash.lower(), "synthetic test server identity changed"
    base = Path(tempfile.mkdtemp(prefix="dot-cs-https-native-ui-")).resolve()
    binary = base / "cli_server.exe"
    shutil.copyfile(server_binary, binary)
    assert sha(binary) == server_hash.lower()
    for name in ("fixture-ca.der", "fixture-leaf.der", "fixture-key.der", ca_name):
        source = (material / name).resolve(strict=True)
        assert source.is_file() and source.parent == material.resolve()
        shutil.copyfile(source, base / name)
    candidate = (base / ca_name).resolve(strict=True)
    safe = {name: os.environ[name] for name in ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP") if name in os.environ}
    safe.update(FIXTURE_ROOT=str(base), FIXTURE_PROTOCOL=mode)
    actual = {"h3": "h3", "h2": "h2", "h1": "http/1.1"}[mode]
    print("GUI", sha(gui), "CLI", sha(companion), "fixture server", sha(binary), flush=True)
    print("Isolated HTTPS fixture", base, flush=True)
    with (base / "synthetic-server.log").open("wb") as log:
        process = subprocess.Popen([str(binary)], env=safe,
                                   creationflags=subprocess.CREATE_NO_WINDOW, stdout=log, stderr=log)
        try:
            for _ in range(150):
                if process.poll() is not None:
                    raise RuntimeError("synthetic HTTPS fixture terminated")
                ready = base / "ready.port"
                if ready.is_file():
                    port = int(ready.read_text().strip())
                    assert 0 < port < 65536
                    break
                time.sleep(.1)
            else:
                raise RuntimeError("synthetic HTTPS fixture not ready")
            gui_run(gui, base, "dot-first-use-test-webdav-ca-", "--first-use-webdav-ca-storage-test", {
                "CLOUDSYNC_WEBDAV_CA_ENDPOINT": f"https://127.0.0.1:{port}",
                "CLOUDSYNC_WEBDAV_CA_FILE": str(candidate),
                "CLOUDSYNC_WEBDAV_CA_EXPECT_PROTOCOL": actual,
                "CLOUDSYNC_WEBDAV_CA_NEGATIVE": "true" if negative else "false",
            })
            log_path = base / "events.log"
            events = [line.split() for line in log_path.read_text().splitlines()] if log_path.exists() else []
            assert all(len(row) == 4 for row in events)
            authenticated = [row for row in events if row[3] == "auth=true"]
            assert not list((base / "files").iterdir()), "temporary storage-test object leaked"
            if negative:
                assert not authenticated, "rejected certificate unexpectedly authorized a request"
            else:
                # The server log uses h1 while the client correctly reports http/1.1.
                methods = {row[1] for row in authenticated if row[0] == mode and 200 <= int(row[2]) < 300}
                assert {"PROPFIND", "PUT", "MOVE", "GET", "DELETE"}.issubset(methods), methods
                assert all(row[0] == mode for row in authenticated), "actual strict protocol mismatch"
            print(f"mode={mode} authenticated_operations={len(authenticated)} files=0 negative={negative}", flush=True)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)

if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("fixture_server", type=Path)
    parser.add_argument("fixture_material", type=Path)
    parser.add_argument("--server-sha", required=True)
    parser.add_argument("--gui-name", default="CloudSyncDesktop.exe", help="fixed executable basename in stage")
    parser.add_argument("--mode", choices=("h3", "h2", "h1"), required=True)
    parser.add_argument("--ca", choices=("fixture-ca.der", "fixture-ca.pem", "unrelated-ca.pem"), default="fixture-ca.der")
    parser.add_argument("--negative", action="store_true")
    args = parser.parse_args()
    run(args.stage.resolve(), args.fixture_server.resolve(strict=True), args.server_sha,
        args.fixture_material.resolve(strict=True), args.ca, args.mode, args.negative, args.gui_name)