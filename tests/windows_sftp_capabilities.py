"""Windows developer-build integration: native first-use GUI + local SFTP only.
Run with the exact developer GUI SHA and adjacent CLI SHA; uses AsyncSSH with
synthetic fixture credentials, ephemeral host keys, and a new empty chroot.
No real account, remote system, Explorer registration, or global trust changes.
"""
import asyncio
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

import asyncssh

USER = "cloudsync-ui-sftp-fixture"
PASSWORD = "cloudsync-ui-sftp-loopback-only"

class FixtureServer(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True
    def password_auth_supported(self):
        return True
    def validate_password(self, username, password):
        return username == USER and password == PASSWORD
    def connection_requested(self, *args):
        return False
    def server_requested(self, *args):
        return False
    def unix_connection_requested(self, *args):
        return False
    def unix_server_requested(self, *args):
        return False

async def exercise(gui: Path, gui_hash: str, cli_hash: str, fallback: bool):
    assert hashlib.sha256(gui.read_bytes()).hexdigest().lower() == gui_hash.lower()
    cli = gui.with_name("cloudsync.exe")
    assert hashlib.sha256(cli.read_bytes()).hexdigest().lower() == cli_hash.lower()
    base = Path(tempfile.mkdtemp(prefix="cloudsync-sftp-capability-ui-"))
    storage = base / "server"
    storage.mkdir()
    (storage / "direct").mkdir()
    keys = [asyncssh.generate_private_key("ssh-ed25519"),
            asyncssh.generate_private_key("ecdsa-sha2-nistp256"),
            asyncssh.generate_private_key("ssh-rsa", key_size=3072)]

    class FilesOnly(asyncssh.SFTPServer):
        def __init__(self, chan):
            assert chan.get_extra_info("username") == USER
            super().__init__(chan, chroot=str(storage))
        def symlink(self, *args):
            raise asyncssh.SFTPPermissionDenied("fixture links disabled")
        def link(self, *args):
            raise asyncssh.SFTPPermissionDenied("fixture links disabled")

    active = 0
    class SingleConnectionFixture(FixtureServer):
        def connection_made(self, conn):
            nonlocal active
            self.accepted = active == 0
            if self.accepted:
                active += 1
            else:
                conn.close()
        def connection_lost(self, exc):
            nonlocal active
            if self.accepted:
                active -= 1
        def begin_auth(self, username):
            return True
        def validate_password(self, username, password):
            return self.accepted and super().validate_password(username, password)

    listener = await asyncssh.create_server(SingleConnectionFixture if fallback else FixtureServer, "127.0.0.1", 0,
        server_host_keys=keys, sftp_factory=FilesOnly, allow_scp=False)
    try:
        port = listener.get_port()
        known = base / "known_hosts"
        known.write_text("".join(f"[127.0.0.1]:{port} " + key.export_public_key("openssh").decode().strip() + "\n" for key in keys), encoding="utf-8")
        profile = "dot-first-use-test-sftp-" + uuid.uuid4().hex[:12]
        result = base / "result.txt"
        # Only local runtime paths and Windows identity metadata are inherited;
        # never forward arbitrary parent credentials or real provider variables.
        allowed_env = ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA",
                       "USERPROFILE", "PROGRAMDATA", "ProgramFiles", "ProgramFiles(x86)",
                       "CommonProgramFiles", "CommonProgramFiles(x86)", "HOMEDRIVE", "HOMEPATH",
                       "SystemDrive", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE",
                       "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS", "PATHEXT", "PUBLIC", "ProgramW6432")
        runtime_env = {name: os.environ[name] for name in allowed_env if name in os.environ}
        env = dict(runtime_env, CLOUDSYNC_SFTP_UI_ENDPOINT=f"sftp://127.0.0.1:{port}",
                   CLOUDSYNC_SFTP_UI_KNOWN=str(known), CLOUDSYNC_UI_TEST_RESULT=str(result),
                   CLOUDSYNC_SFTP_UI_EXPECT_FALLBACK="1" if fallback else "0",
                   CLOUDSYNC_MANAGED_MASTER="synthetic-fixture-only")
        completed = await asyncio.to_thread(subprocess.run,
            [str(gui), "--profile", profile, "--first-use-sftp-capabilities-test"],
            cwd=str(gui.parent), env=env, timeout=180)
        assert completed.returncode == 0, f"native GUI exited {completed.returncode}"
        text = result.read_text(encoding="utf-8")
        print(text.strip(), flush=True)
        assert text.startswith("PASS:"), "native UI did not confirm actual capability path"
        data = storage / "direct" / "files" / "first.txt"
        assert data.read_bytes() == b"cloudsync-first-use-real-file\n"
        assert not (storage / "direct" / "files" / ".cloudsync-work").exists()
        print("PASS: actual independent SFTP remote bytes exact and metadata excluded", flush=True)
    finally:
        listener.close()
        await listener.wait_closed()

if __name__ == "__main__":
    if os.name != "nt" or len(sys.argv) not in (4, 5):
        raise SystemExit("Windows usage: windows_sftp_capabilities.py GUI GUI_SHA CLI_SHA [--fallback]")
    fallback = len(sys.argv) == 5 and sys.argv[4] == "--fallback"
    if len(sys.argv) == 5 and not fallback:
        raise SystemExit("unknown fixture mode")
    asyncio.run(exercise(Path(sys.argv[1]), sys.argv[2], sys.argv[3], fallback))