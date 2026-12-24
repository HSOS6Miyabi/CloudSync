"""Actual disconnected Direct companion selector; no real profile or provider."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import queue
import threading
import tempfile
import uuid


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def inventory(path):
    return sorted((p.name, sha(p), p.stat().st_size) for p in path.iterdir() if p.is_file())


class Helper:
    def __init__(self, cli, profile, env):
        self.process = subprocess.Popen([str(cli), "direct-selection", "--profile", profile],
                                        env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        self.replies = queue.Queue()
        def read_replies():
            for line in self.process.stdout:
                if len(line) > 8 * 1024 * 1024:
                    self.replies.put(None)
                    return
                self.replies.put(line)
            self.replies.put(None)
        self.reader = threading.Thread(target=read_replies, daemon=True)
        self.reader.start()

    def call(self, message, *, expected=True):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        try:
            line = self.replies.get(timeout=20)
        except queue.Empty:
            self.process.kill()
            self.process.wait(timeout=10)
            raise AssertionError("isolated selector helper timed out") from None
        assert line, "selector helper did not answer"
        reply = json.loads(line)
        assert reply["ok"] is expected, "unexpected selection transaction result"
        return reply.get("value")

    def finish(self):
        self.process.stdin.close()
        assert self.process.wait(timeout=20) == 0
        self.reader.join(timeout=5)
        self.process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--sha", required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    assert sha(cli) == args.sha.upper()
    base = Path(tempfile.mkdtemp(prefix="dot-direct-selection-cli-")).resolve()
    if base.is_dir() and base.name.startswith("dot-direct-selection-cli-"):
        root, remote, appdata = (base / name for name in ("root", "remote", "appdata"))
        for directory in (root, remote, appdata):
            directory.mkdir()
        index = root / ".cloudsync-work" / "index"
        profile = "dot-direct-selection-cli-" + uuid.uuid4().hex[:12]
        env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "APPDATA", "USERPROFILE", "SYSTEMDRIVE") if name in os.environ}
        env["LOCALAPPDATA"] = str(appdata)
        config = base / "storage.json"
        config.write_text(json.dumps({"backend": "local", "options": {"root": str(remote)}, "credentials": {}}), encoding="utf-8")
        for name, filename, data in (("folder-000", "original.txt", b"original protected"), ("folder-519", "selected.txt", b"original selected")):
            folder = root / name
            folder.mkdir()
            (folder / filename).write_bytes(data)

        def sync(initialize=False):
            args = [str(cli), "--desktop-profile", profile, "direct", "--root", str(root), "--state", str(index), "--storage", str(config), "--once", "--delete-remote"]
            if initialize:
                args.append("--initialize")
            result = subprocess.run(args, env=env, capture_output=True, timeout=120)
            assert result.returncode == 0 and b"SYNC SUMMARY" in result.stdout, "actual Direct sync failed"

        caps = subprocess.run([str(cli), "selection-capabilities"], env=env, capture_output=True, timeout=10, check=True)
        assert json.loads(caps.stdout) == {"direct": True}
        sync(True)
        assert (remote / "files/folder-000/original.txt").read_bytes() == b"original protected"
        for i in range(1, 519):
            (root / f"folder-{i:03}").mkdir()
        before = inventory(index)
        proposal = {"mode": "overrides", "value": {"default_include": True, "prefix": [["folder-000", False]]}}
        def prepare(helper):
            hello = helper.call({"op": "hello"})
            assert hello["binding"]["backend"] == "direct" and hello["revision"] == "0"
            assert Path(hello["configured_root"]).samefile(root) and Path(hello["configured_state"]).samefile(index)
            parent, binding = hello["root"]["cursor"], hello["binding"]
            helper.call({"op": "hello", "path": "not-an-authorized-path"}, expected=False)
            request = {"op": "load", "binding": binding, "query": {"parent_cursor": parent, "continuation": "", "search": ""}}
            pages = []
            while True:
                page = helper.call(request)
                pages.extend(page["entries"])
                if not page["continuation"]:
                    break
                request["query"]["continuation"] = page["continuation"]
            assert len(pages) == 520
            message = {"binding": binding, "expected_revision": "0", "selection": proposal}
            assert helper.call({"op": "preview", **message})["added_or_changed"] == 1
            return message

        helper = Helper(cli, profile, env)
        prepare(helper)
        helper.call({"op": "cancel"})
        helper.finish()
        assert inventory(index) == before, "cancel changed the actual index"
        helper = Helper(cli, profile, env)
        message = prepare(helper)
        assert helper.call({"op": "commit", **message}) == {"result": "committed", "revision": "1"}
        helper.finish()
        after = inventory(index)
        assert len(after) == len(before) + 1 and all(item in after for item in before)
        helper = Helper(cli, profile, env)
        hello = helper.call({"op": "hello"})
        assert hello["revision"] == "1" and hello["selection"] == proposal
        helper.call({"op": "cancel"})
        helper.finish()
        assert inventory(index) == after
        # The paging-only directories were never synchronized. Remove only the
        # exact synthetic empty test folders, not any user data, before sync.
        for i in range(1, 519):
            folder = root / f"folder-{i:03}"
            assert folder.parent == root and folder.is_dir() and not folder.is_symlink()
            assert not any(folder.iterdir()) and not (remote / "files" / folder.name).exists()
            folder.rmdir()
        (root / "folder-000/original.txt").unlink()
        (root / "folder-000/excluded-new.txt").write_bytes(b"must stay local")
        (root / "folder-519/selected.txt").write_bytes(b"new selected bytes")
        sync()
        assert (remote / "files/folder-000/original.txt").read_bytes() == b"original protected"
        assert not (remote / "files/folder-000/excluded-new.txt").exists()
        assert (root / "folder-000/excluded-new.txt").read_bytes() == b"must stay local"
        assert (remote / "files/folder-519/selected.txt").read_bytes() == b"new selected bytes"
        print("PASS: actual Direct companion initialized isolated registry and index; real 520-folder paging, strict frames, cancel zero writes, one revision, reopened policy, excluded bytes preserved and selected bytes transferred", base)


if __name__ == "__main__":
    main()
