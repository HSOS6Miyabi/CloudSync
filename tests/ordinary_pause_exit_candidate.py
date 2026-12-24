"""Unregistered synthetic Windows ordinary-local full-process pause/quit/restart fixture.
Run only against an explicitly SHA-pinned CloudSync CLI, never a configured account.
Both endpoints and the index are newly generated under a checked D: temp parent.
Candidate only: no GUI/registry/credentials, and no assertion of cloud/FOD coverage.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time

TIMEOUT = 35.0
SELECTED = "selected"
REPARSE = 0x400


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest().upper()


def check_ordinary(p: Path) -> None:
    assert not p.is_symlink(), f"unexpected fixture symlink: {p.name}"
    assert not (getattr(p.lstat(), "st_file_attributes", 0) & REPARSE), f"unexpected fixture reparse: {p.name}"


def inventory(root: Path) -> dict[str, bytes]:
    out = {}
    for folder, dirs, files in os.walk(root, followlinks=False):
        d = Path(folder)
        check_ordinary(d)
        for name in dirs:
            check_ordinary(d / name)
        for name in files:
            p = d / name
            check_ordinary(p)
            assert p.is_file() and p.stat().st_size <= 1024 * 1024, "unexpected fixture content"
            out[p.relative_to(root).as_posix()] = p.read_bytes()
    return out


class Agent:
    def __init__(self, exe: Path, local: Path, peer: Path, state: Path, scratch: Path, initialize: bool):
        self.state = state
        self.events: queue.Queue[str] = queue.Queue()
        self.trace: list[str] = []
        # Do not inherit credentials, service endpoints or existing application profile.
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS") if k in os.environ}
        env.update({"TEMP": str(scratch), "TMP": str(scratch), "USERPROFILE": str(scratch), "HOME": str(scratch), "LOCALAPPDATA": str(scratch), "APPDATA": str(scratch)})
        args = [str(exe), "ordinary-local", "--root", str(local), "--peer", str(peer), "--state", str(state),
                "--interval", "60", "--policy-revision", "1", "--include", SELECTED,
                "--delete-local", "--delete-remote", "--max-file-bytes", str(1024 * 1024)]
        if initialize:
            args.append("--initialize")
        self.proc = subprocess.Popen(args, cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                     encoding="utf-8", errors="replace", bufsize=1,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        def reader() -> None:
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                self.events.put(line.rstrip("\r\n"))
        self.reader = threading.Thread(target=reader, daemon=True)
        self.reader.start()

    def wait(self, predicate, label: str) -> str:
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            try:
                line = self.events.get(timeout=min(0.25, max(0.01, deadline - time.monotonic())))
            except queue.Empty:
                if self.proc.poll() is not None:
                    raise AssertionError(f"owned child ended {self.proc.returncode} while waiting {label}; {self.trace[-10:]}")
                continue
            self.trace.append(line)
            if predicate(line):
                return line
        raise AssertionError(f"timeout waiting {label}; {self.trace[-10:]}")

    def cycle(self, conflict: bool = False) -> dict:
        line = self.wait(lambda x: x.startswith("SYNC SUMMARY "), "actual sync summary")
        values = json.loads(line[len("SYNC SUMMARY "):])
        assert values.get("ordinary_mode") == "visible-local"
        assert type(values.get("ordinary_conflicts")) is int
        if conflict:
            assert values["ordinary_conflicts"] >= 1, values
            self.wait(lambda x: x.startswith("SYNC ERROR"), "conflict retained, no successful label")
        else:
            assert values["ordinary_conflicts"] == 0, values
            self.wait(lambda x: x == "SYNC OK", "verified normal synchronization")
        return values

    def quiet(self, seconds: float = 1.5) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                line = self.events.get(timeout=0.1)
            except queue.Empty:
                assert self.proc.poll() is None, "owned child ended while paused"
                continue
            self.trace.append(line)
            assert line not in ("SYNC START", "SYNC OK", "SYNC RESUMED") and not line.startswith("SYNC SUMMARY "), f"unexpected transfer cycle while paused: {line}"

    def wake(self) -> None:
        (self.state / "sync.request").write_text("1\n", encoding="ascii")

    def stop(self, require_clean: bool = True) -> None:
        if self.proc.poll() is None:
            (self.state / "stop.request").write_text("1\n", encoding="ascii")
            try:
                self.proc.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                # This exact Popen handle belongs ONLY to the child launched by this fixture.
                self.proc.kill()
                self.proc.wait(timeout=10)
                if require_clean:
                    raise AssertionError("owned child did not stop normally")
        if require_clean:
            assert self.proc.returncode == 0, self.trace[-10:]
            assert not (self.state / "stop.request").exists(), "owned stop request not acknowledged"
        self.reader.join(timeout=2)
        if self.proc.stdout is not None:
            self.proc.stdout.close()


def put(root: Path, name: str, data: bytes) -> None:
    p = root / SELECTED / name
    p.write_bytes(data)


def history(state: Path) -> dict[str, bytes]:
    p = state / "history"
    assert p.is_dir(), "no retained version directory"
    return inventory(p)


def run(exe: Path, fixture: Path) -> None:
    left, right, state, scratch = [fixture / p for p in ("left", "right", "state", "scratch")]
    for p in (left, right, state, scratch, left / SELECTED, right / SELECTED, left / "outside", right / "outside"):
        p.mkdir()
    (left / "outside" / "left-only.txt").write_bytes(b"outside left")
    (right / "outside" / "right-only.txt").write_bytes(b"outside right")
    (left / "outside" / "same.txt").write_bytes(b"outside left same")
    (right / "outside" / "same.txt").write_bytes(b"outside right same")
    outside_l, outside_r = inventory(left / "outside"), inventory(right / "outside")
    expected = {}
    for label in ("paused", "offline"):
        for side in ("left", "right"):
            for op in ("edit", "delete", "rename"):
                n = f"{label}-{side}-{op}.txt"
                expected[n] = f"old {n}".encode()
                put(left, n, expected[n])
    expected["conflict.txt"] = b"original conflict"
    put(left, "conflict.txt", expected["conflict.txt"])
    old = dict(expected)

    def change_phase(label: str) -> None:
        for side, root in (("left", left), ("right", right)):
            edit = f"{label}-{side}-edit.txt"
            expected[edit] = f"new {edit}".encode()
            put(root, edit, expected[edit])
            delete = f"{label}-{side}-delete.txt"
            (root / SELECTED / delete).unlink()
            expected.pop(delete)
            rename = f"{label}-{side}-rename.txt"
            renamed = f"{label}-{side}-renamed.txt"
            (root / SELECTED / rename).rename(root / SELECTED / renamed)
            expected[renamed] = expected.pop(rename)
            new = f"{label}-{side}-new.txt"
            expected[new] = f"new {new}".encode()
            put(root, new, expected[new])

    a = Agent(exe, left, right, state, scratch, True)
    try:
        a.cycle()
        assert inventory(left / SELECTED) == old == inventory(right / SELECTED)
        assert inventory(left / "outside") == outside_l and inventory(right / "outside") == outside_r
        (state / "pause.request").write_text("0\n", encoding="ascii")
        a.wait(lambda x: x == "SYNC PAUSED", "actual persisted pause acknowledgement")
        change_phase("paused")
        put(left, "conflict.txt", b"left independent edit")
        put(right, "conflict.txt", b"right independent edit")
        pause_l, pause_r = inventory(left), inventory(right)
        a.wake()  # Even explicit wake while paused must not transfer.
        a.quiet()
        assert inventory(left) == pause_l and inventory(right) == pause_r
        a.stop()
        assert (state / "pause.request").read_text(encoding="ascii").strip() == "0"
        change_phase("offline")  # Only real owned files, after the exact child has exited.
        stopped_l, stopped_r = inventory(left), inventory(right)
        assert a.proc.poll() == 0
    finally:
        if a.proc.poll() is None:
            a.stop(require_clean=False)

    b = Agent(exe, left, right, state, scratch, False)
    try:
        b.wait(lambda x: x == "SYNC PAUSED", "saved pause acknowledged by new process")
        b.wake()
        b.quiet()
        assert inventory(left) == stopped_l and inventory(right) == stopped_r
        (state / "pause.request").unlink()
        b.wake()
        b.wait(lambda x: x == "SYNC RESUMED", "actual resume")
        b.cycle(conflict=True)
        expected_without_conflict = {k: v for k, v in expected.items() if k != "conflict.txt"}
        assert inventory(left / SELECTED) == dict(expected_without_conflict, **{"conflict.txt": b"left independent edit"})
        assert inventory(right / SELECTED) == dict(expected_without_conflict, **{"conflict.txt": b"right independent edit"})
        assert inventory(left / "outside") == outside_l and inventory(right / "outside") == outside_r
        retained = history(state)
        for label in ("paused", "offline"):
            for side in ("left", "right"):
                for op in ("edit", "delete"):
                    assert old[f"{label}-{side}-{op}.txt"] in retained.values(), "missing independent old version"
        # Explicitly reconcile ONLY this synthetic conflict, then prove subsequent no-echo.
        expected["conflict.txt"] = b"explicit fixture resolution"
        put(left, "conflict.txt", expected["conflict.txt"])
        put(right, "conflict.txt", expected["conflict.txt"])
        b.wake()
        b.cycle()
        assert inventory(left / SELECTED) == expected == inventory(right / SELECTED)
        before = history(state)
        b.wake()
        noecho = b.cycle()
        assert noecho["files_applied"] == 0 and noecho["directories_created"] == 0 and noecho["directories_removed"] == 0, noecho
        assert history(state) == before
        assert all(v in before.values() for v in retained.values())
        assert inventory(left / "outside") == outside_l and inventory(right / "outside") == outside_r
        b.stop()
    finally:
        if b.proc.poll() is None:
            b.stop(require_clean=False)
    print("PASS actual ordinary-local paused/quit/restart, both-side edit/delete/rename/create, conflict and independent history, selected scope, no-echo", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--fixture-parent", required=True)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    assert os.name == "nt", "this fixture is for WVM Windows only"
    exe = Path(args.cli).resolve(strict=True)
    assert exe.is_file() and digest(exe) == args.sha.upper(), "fixed CLI hash mismatch"
    parent = Path(args.fixture_parent).resolve(strict=True)
    permitted = Path(r"D:\Users\azusa\AppData\Local\Temp").resolve(strict=True)
    assert parent == permitted and parent.is_dir(), "fixture parent must be the owned D: temporary directory"
    for p in (parent, *parent.parents):
        check_ordinary(p)
    # The temporary directory is owned solely by this test; no external paths are passed to CLI.
    fixture = Path(tempfile.mkdtemp(prefix="dot-cs-ordinary-pause-exit-", dir=parent)).resolve(strict=True)
    assert fixture.parent == parent and fixture.name.startswith("dot-cs-ordinary-pause-exit-")
    try:
        run(exe, fixture)
    finally:
        if args.keep:
            print("Synthetic fixture retained:", fixture.name)
        else:
            assert fixture.resolve(strict=True) == fixture and fixture.parent == parent
            check_ordinary(fixture)
            for folder, dirs, files in os.walk(fixture, followlinks=False):
                d = Path(folder)
                check_ordinary(d)
                for name in dirs + files:
                    check_ordinary(d / name)
            shutil.rmtree(fixture)


if __name__ == "__main__":
    main()
