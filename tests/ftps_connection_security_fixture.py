"""Owned FTPS control/data security fixture. Run: python ... <cloudsync.exe>.

Only the loopback listener and its generated, untrusted certificate are used;
no registry/system CA changes, provider accounts, or FTP server packages.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading

from remote_bridge_live import make_ftps_cert

USER = "fixture-dummy"
PASSWORD = "fixture-dummy-only"


class FtpTlsFixture(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(8)
        reader = conn.makefile("rb")
        passive = None
        secure = protected = authorized = False

        def reply(text):
            conn.sendall((text + "\r\n").encode("ascii"))

        try:
            reply("220 Owned FTPS fixture ready")
            while True:
                line = reader.readline(4096)
                if not line:
                    break
                command, _, arg = line.decode("ascii").rstrip("\r\n").partition(" ")
                command = command.upper()
                if command == "AUTH" and arg == "TLS" and not secure:
                    reply("234 Proceed with TLS")
                    reader.close()
                    conn = self.server.context.wrap_socket(conn, server_side=True)
                    reader = conn.makefile("rb")
                    secure = True
                    self.server.events.append("control-tls")
                elif not secure:
                    self.server.events.append("cleartext-command")
                    reply("534 TLS required")
                elif command == "PBSZ":
                    reply("200 PBSZ accepted")
                elif command == "PROT" and arg == "P":
                    protected = True
                    reply("200 Data TLS required")
                elif command == "USER" and arg == USER:
                    self.server.events.append("user")
                    reply("331 Password required")
                elif command == "PASS" and arg == PASSWORD:
                    authorized = True
                    self.server.events.append("login")
                    reply("230 Login successful")
                elif command in ("TYPE", "CWD", "OPTS") and authorized:
                    reply("200 Accepted" if command != "CWD" else "250 Directory changed")
                elif command in ("EPSV", "PASV") and authorized:
                    if passive:
                        passive.close()
                    passive = socket.socket()
                    passive.bind(("127.0.0.1", 0))
                    passive.listen(1)
                    passive.settimeout(8)
                    port = passive.getsockname()[1]
                    if command == "EPSV":
                        reply(f"229 Entering Extended Passive Mode (|||{port}|)")
                    else:
                        reply(f"227 Entering Passive Mode (127,0,0,1,{port//256},{port%256})")
                elif command == "MLSD" and authorized and protected and passive:
                    reply("150 Opening protected data connection")
                    data, _ = passive.accept()
                    passive.close()
                    passive = None
                    data.settimeout(8)
                    try:
                        data = self.server.context.wrap_socket(data, server_side=True)
                        self.server.events.append("data-tls")
                        data.sendall(b"type=file;size=3;modify=20270101000000; fixture.txt\r\n")
                        # Send TLS close_notify; tolerate the peer closing rather
                        # than returning its own close_notify.
                        try:
                            data = data.unwrap()
                        except OSError:
                            pass
                    finally:
                        data.close()
                    reply("226 Protected listing complete")
                elif command == "QUIT":
                    reply("221 Goodbye")
                    break
                else:
                    reply("502 Unsupported fixture command")
        except (ssl.SSLError, OSError):
            # Failed trust handshake is expected in both strict cases.
            self.server.events.append("connection-closed")
        finally:
            if passive:
                passive.close()
            reader.close()
            conn.close()


def run(exe: Path):
    with tempfile.TemporaryDirectory(prefix="cloudsync-owned-ftps-security-") as temp:
        root = Path(temp)
        _, cert, key = make_ftps_cert(root)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        with Server(("127.0.0.1", 0), FtpTlsFixture) as server:
            server.context = context
            server.events = []
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            env = dict(os.environ)
            env.pop("SSL_CERT_FILE", None)
            env.pop("SSL_CERT_DIR", None)
            options = {
                "endpoint": f"ftps://127.0.0.1:{server.server_address[1]}",
                "user": USER,
                "password": PASSWORD,
                "root": "/",
            }
            try:
                for label, ignore, succeeds in (
                    ("strict-default", None, False),
                    ("relaxed-untrusted", "true", True),
                    ("strict-restored", "false", False),
                ):
                    selected = dict(options)
                    if ignore is not None:
                        selected["ignore_tls_certificate_errors"] = ignore
                    cfg = root / f"{label}.json"
                    cfg.write_text(
                        json.dumps({"backend": "ftps", "processor_family": "cloudsync", "options": selected}),
                        encoding="utf-8",
                    )
                    before = list(server.events)
                    child = subprocess.run(
                        [str(exe), "storage-test", "--storage", str(cfg)],
                        env=env, capture_output=True, text=True, timeout=35,
                    )
                    # Auth/data events are appended before their success
                    # replies, so process exit is a stable witness.
                    events = server.events[len(before):]
                    assert (child.returncode == 0) == succeeds, (label, child.returncode, child.stdout, child.stderr, events)
                    assert "cleartext-command" not in events, (label, events)
                    if succeeds:
                        assert "Storage connection test passed" in child.stdout, child.stdout
                        assert events.count("login") == events.count("data-tls") == 1, events
                    else:
                        assert "login" not in events and "user" not in events and "data-tls" not in events, events
                    print(f"{label}: PASS exit={child.returncode} protected_data={events.count('data-tls')}", flush=True)
            finally:
                server.shutdown()
                thread.join(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: ftps_connection_security_fixture.py <cloudsync>")
    exe = Path(sys.argv[1]).resolve(strict=True)
    run(exe)
