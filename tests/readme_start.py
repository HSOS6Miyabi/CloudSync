"""Start every mode with the command that the README shows, and check that it works.

Usage: readme_start.py <cloudsync>

Other tests may add options that a mode needs. This one may not: when the program
refuses a documented command, either the program or the README is wrong.
"""
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request

EXE = str(Path(sys.argv[1]).resolve())
README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").replace("\\\n", " ")
TOKEN = "readme-start-test-token"


def documented(start):
    """Arguments of the first README command that begins with `start`."""
    for line in README.splitlines():
        if (line + " ").startswith(f"    cloudsync {start} "):
            return shlex.split(line)[1:]
    raise AssertionError(f"README.md shows no command: cloudsync {start}")


def environment(home):
    if sys.platform == "darwin":
        (home / "Library" / "Application Support").mkdir(parents=True, exist_ok=True)
    env = {name: value for name, value in os.environ.items() if not name.startswith("CLOUDSYNC_")}
    return dict(env, HOME=str(home), XDG_STATE_HOME=str(home), LOCALAPPDATA=str(home), APPDATA=str(home), CLOUDSYNC_TOKEN=TOKEN, RESTIC_PASSWORD="readme-password")


def run(directory, args):
    print("$ cloudsync", *args, flush=True)
    subprocess.run([EXE, *args], cwd=directory, env=environment(directory / "home"), check=True, timeout=60)


def place(args, paths):
    return [paths.get(arg, arg) for arg in args]


def storage(directory, family):
    """The README leaves the choice of the family to the user of storage.json."""
    (directory / "remote").mkdir()
    config = {"backend": "local", "processor_family": family, "options": {"root": str(directory / "remote")}}
    if family == "restic":
        config["restic_repository_format"] = "restic_sha256"
    (directory / "storage.json").write_text(json.dumps(config))


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def start_server(directory, url, port):
    args = place(documented("server"), {"/srv/projects": "projects", "/var/lib/cloudsync/projects": "server-state"})
    (directory / "projects").mkdir()
    (directory / "projects/hello.txt").write_text("hello")
    args += ["--listen", f"127.0.0.1:{port}"]
    print("$ cloudsync", *args, flush=True)
    process = subprocess.Popen([EXE, *args], cwd=directory, env=environment(directory / "home"))
    try:
        request = urllib.request.Request(url + "/v1/snapshot", headers={"Authorization": "Bearer " + TOKEN})
        for _ in range(200):
            assert process.poll() is None, f"the server ended with exit code {process.returncode}"
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    assert response.status == 200
                    return process
            except OSError:
                time.sleep(0.1)
        raise AssertionError("the server does not answer")
    except BaseException:
        process.kill()
        process.wait()
        raise


def server(directory):
    port = free_port()
    process = start_server(directory, f"http://127.0.0.1:{port}", port)
    process.terminate()
    process.wait(timeout=30)


def client(directory):
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    (directory / "copy").mkdir()
    try:
        process = start_server(directory, url, port)
    except Exception as error:
        # The client still shows whether it accepts its own command.
        print("no server for the client:", error, flush=True)
        process = None
    try:
        run(directory, place(documented("client"), {
            "/home/user/projects": "copy", "/home/user/.local/state/cloudsync/projects": "client-state",
            "https://sync.example.com": url}) + ["--once"])
        assert (directory / "copy/hello.txt").read_text() == "hello"
    finally:
        if process:
            process.terminate()
            process.wait(timeout=30)


def direct(directory):
    storage(directory, "cloudsync")
    (directory / "documents").mkdir()
    (directory / "documents/hello.txt").write_text("hello")
    run(directory, documented("direct") + ["--once"])
    assert (directory / "remote/files/hello.txt").read_text() == "hello"


def restic(directory):
    storage(directory, "restic")
    (directory / "documents").mkdir()
    (directory / "documents/hello.txt").write_text("hello")
    prefix = "restic --storage storage.json "
    run(directory, documented(prefix + "init"))
    run(directory, documented(prefix + "backup"))
    assert any((directory / "remote/snapshots").rglob("*")), "the repository has no snapshot"


def main():
    failed = []
    for mode in (server, client, direct, restic):
        with tempfile.TemporaryDirectory(prefix="readme-start-") as scratch:
            directory = Path(scratch).resolve()
            (directory / "home").mkdir()
            try:
                mode(directory)
                print("PASS", mode.__name__, flush=True)
            except Exception:
                traceback.print_exc()
                print("FAIL", mode.__name__, flush=True)
                failed.append(mode.__name__)
    if failed:
        sys.exit(f"The documented command does not work for: {', '.join(failed)}")


if __name__ == "__main__":
    main()
