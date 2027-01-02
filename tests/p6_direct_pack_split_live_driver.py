"""P6 Direct Backend Independent Pack / Split & Consistency Live Protocol Driver.

Launches real x64 protocol servers on ephemeral loopback ports:
1. Standard Moto 5.2.2 S3 HTTP Server (full conditional PUT If-None-Match / If-Match,
   strong quoted ETag, 206 Partial Content + Content-Range, 412 Precondition Failed)
   wrapped with a sanitized WSGI wire auditor and opt-in adversarial wire-fault hook
   (truncation, wrong Content-Range, weak/wrong ETag, 200-instead-of-206, 503 disconnect).
2. Real `rclone v1.76.1 serve s3` x64 Go binary (independent second S3 implementation
   to prove runtime live capability probing rather than assuming `backend == "s3"`).

The existing default executes the full backend selector. Explicit --s3-only runs
the distinct owned-loopback S3 selector (no Windows OpenSSH, WebDAV, Local or
FTP/FTPS qualification), with all S3 wire and publication assertions unchanged.
Each evidence artifact records its actual qualification scope and SHA-256.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

import boto3
from botocore.config import Config as BotoConfig
import moto
from moto.server import create_backend_app
from werkzeug.serving import make_server, WSGIRequestHandler


class QuietHandler(WSGIRequestHandler):
    def log(self, *args):
        pass


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.08)
    raise RuntimeError(f"Service did not start listening on 127.0.0.1:{port}")


def find_rclone_exe() -> Path | None:
    candidates = [
        Path.home() / 'cs-rclone-official-v1.76.1-x64-qualification-r1' / 'rclone.exe',
        Path.home() / 'cs-rclone-official-v1.72.1-x64-qualification-r1' / 'rclone.exe',
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def fixture_env(work: Path) -> dict[str, str]:
    """Child process env: never inherit provider profiles, auth or proxy paths."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("AWS_", "RCLONE_", "CS_P6_"))
        and not k.upper().endswith("_PROXY")
        and k.upper() not in ("BOTO_CONFIG", "BOTO_PATH", "HTTP_PROXY", "HTTPS_PROXY")
    }
    aws_config = work / "aws_config"
    aws_credentials = work / "aws_credentials"
    rclone_config = work / "rclone.conf"
    for path in (aws_config, aws_credentials, rclone_config):
        path.touch(exist_ok=False)
    env.update(
        AWS_CONFIG_FILE=str(aws_config),
        AWS_SHARED_CREDENTIALS_FILE=str(aws_credentials),
        AWS_EC2_METADATA_DISABLED="true",
        BOTO_CONFIG=str(aws_config),
        RCLONE_CONFIG=str(rclone_config),
        RCLONE_CACHE_DIR=str(work / "rclone-cache"),
        CLOUDSYNC_USN_ACCESS="off",
    )
    return env


def main() -> None:
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] not in ("--s3-only", "--full-matrix")):
        raise SystemExit(
            "Usage: python tests/p6_direct_pack_split_live_driver.py <p6_direct_pack_split_acceptance.exe> <evidence_out.json> [--s3-only|--full-matrix]"
        )
    s3_only = len(sys.argv) == 4 and sys.argv[3] == "--s3-only"
    qualification_scope = "s3_only_owned_loopback" if s3_only else "full_backend_matrix"
    selector = (
        "p6_live_owned_s3_only_pack_split_faults_concurrency"
        if s3_only else "p6_live_standard_s3_pack_split_faults_concurrency_and_backend_matrix"
    )
    if s3_only and moto.__version__ != "5.2.2":
        raise SystemExit("S3-only qualification requires Moto 5.2.2")
    test_bin = Path(sys.argv[1]).resolve(strict=True)
    evidence_out = Path(sys.argv[2]).resolve()
    evidence_out.parent.mkdir(parents=True, exist_ok=True)

    nonce = secrets.token_hex(8)
    moto_ak = f"p6-synthetic-moto-ak-{nonce}"
    moto_sk = f"p6-synthetic-moto-sk-{nonce}"
    moto_bucket = f"p6-direct-pack-split-{nonce}"

    app = create_backend_app("s3")
    lock = threading.Lock()
    wire_events: list[dict] = []
    fault_state = {
        "mode": None,
        "path_contains": "",
        "triggered_count": 0,
    }

    def wsgi_app(environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        path_info = environ.get("PATH_INFO", "")
        query_str = environ.get("QUERY_STRING", "")
        if_match = environ.get("HTTP_IF_MATCH")
        if_none_match = environ.get("HTTP_IF_NONE_MATCH")
        http_range = environ.get("HTTP_RANGE")

        # Test-only control plane for reading server wire counters and arming wire anomalies
        if path_info == "/__p6_control__":
            length = int(environ.get("CONTENT_LENGTH") or "0")
            raw_body = environ["wsgi.input"].read(length) if length > 0 else b"{}"
            cmd = json.loads(raw_body.decode("utf-8"))
            op = cmd.get("op")
            with lock:
                if op == "reset_fault":
                    fault_state["mode"] = None
                    fault_state["path_contains"] = ""
                    resp_obj = {"ok": True, "triggered_count": fault_state["triggered_count"]}
                elif op == "set_fault":
                    fault_state["mode"] = cmd["mode"]
                    fault_state["path_contains"] = cmd.get("path_contains", "")
                    resp_obj = {"ok": True, "mode": fault_state["mode"]}
                elif op == "wire_stats":
                    since = int(cmd.get("since_seq", 0))
                    sub = [e for e in wire_events if e["seq"] > since]
                    resp_obj = {
                        "ok": True,
                        "latest_seq": len(wire_events),
                        "count": len(sub),
                        "puts": sum(1 for e in sub if e["method"] == "PUT"),
                        "gets": sum(1 for e in sub if e["method"] == "GET"),
                        "heads": sum(1 for e in sub if e["method"] == "HEAD"),
                        "deletes": sum(1 for e in sub if e["method"] == "DELETE"),
                        "status_200": sum(1 for e in sub if e["status"] == 200),
                        "status_206": sum(1 for e in sub if e["status"] == 206),
                        "status_412": sum(1 for e in sub if e["status"] == 412),
                        "events": sub[-40:],
                    }
                else:
                    resp_obj = {"ok": False, "error": f"unknown op {op}"}
            payload = json.dumps(resp_obj).encode("utf-8")
            start_response(
                "200 OK",
                [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))],
            )
            return [payload]

        active_fault = None
        with lock:
            mode = fault_state["mode"]
            substr = fault_state["path_contains"]
            if mode is not None and (not substr or substr in path_info):
                if mode == "network_disconnect_503":
                    active_fault = mode
                    fault_state["triggered_count"] += 1
                elif method == "GET" and http_range:
                    active_fault = mode
                    fault_state["mode"] = None  # one-shot for GET range faults
                    fault_state["triggered_count"] += 1

        if active_fault == "network_disconnect_503":
            with lock:
                seq = len(wire_events) + 1
                wire_events.append(
                    {
                        "seq": seq,
                        "method": method,
                        "path": path_info.replace(nonce, "<nonce>"),
                        "query": query_str,
                        "if_match": if_match,
                        "if_none_match": if_none_match,
                        "range": http_range,
                        "status": 503,
                        "etag": None,
                        "content_range": None,
                        "fault": "network_disconnect_503",
                    }
                )
            err_xml = b"<Error><Code>ServiceUnavailable</Code><Message>Simulated network outage</Message></Error>"
            start_response(
                "503 Service Unavailable",
                [("Content-Type", "application/xml"), ("Content-Length", str(len(err_xml)))],
            )
            return [err_xml]

        captured_status = {}
        captured_headers = []

        def intercept_start(status_str, headers, exc_info=None):
            captured_status["status_str"] = status_str
            captured_headers[:] = list(headers)
            return lambda _chunk: None

        raw_chunks = list(app(environ, intercept_start))
        body_bytes = b"".join(raw_chunks)
        status_str = captured_status["status_str"]
        status_code = int(status_str.split(" ", 1)[0])
        headers = list(captured_headers)

        if active_fault == "truncate_206" and status_code == 206 and len(body_bytes) > 32:
            # Cut response body short by 32 bytes while shrinking Content-Length (or keeping Content-Range)
            body_bytes = body_bytes[:-32]
            headers = [
                (k, str(len(body_bytes)) if k.lower() == "content-length" else v)
                for k, v in headers
            ]
        elif active_fault == "wrong_content_range" and status_code == 206:
            headers = [
                (k, "bytes 0-15/99999999" if k.lower() == "content-range" else v)
                for k, v in headers
            ]
        elif active_fault == "weak_etag" and status_code == 206:
            headers = [
                (k, 'W/"weak-validator-tag"' if k.lower() == "etag" else v)
                for k, v in headers
            ]
        elif active_fault == "wrong_etag" and status_code == 206:
            headers = [
                (k, '"00000000000000000000000000000000"' if k.lower() == "etag" else v)
                for k, v in headers
            ]
        elif active_fault == "status_200_on_range" and status_code == 206:
            status_str = "200 OK"
            status_code = 200
            headers = [(k, v) for k, v in headers if k.lower() != "content-range"]

        hdr_map = {k.lower(): v for k, v in headers}
        with lock:
            seq = len(wire_events) + 1
            wire_events.append(
                {
                    "seq": seq,
                    "method": method,
                    "path": path_info.replace(nonce, "<nonce>"),
                    "query": query_str,
                    "if_match": if_match,
                    "if_none_match": if_none_match,
                    "range": http_range,
                    "status": status_code,
                    "etag": hdr_map.get("etag"),
                    "content_range": hdr_map.get("content-range"),
                    "fault": active_fault,
                }
            )

        start_response(status_str, headers)
        return [body_bytes]

    moto_server = make_server("127.0.0.1", 0, wsgi_app, threaded=True, request_handler=QuietHandler)
    moto_thread = threading.Thread(target=moto_server.serve_forever, daemon=True)
    moto_thread.start()

    rclone_proc = None
    rclone_tmp = tempfile.TemporaryDirectory(prefix="cs-p6-rclone-s3-")
    try:
        moto_endpoint = f"http://127.0.0.1:{moto_server.server_port}"
        work = Path(rclone_tmp.name)
        env = fixture_env(work)
        # Explicit Session, endpoint, synthetic keys and no proxies. Boto3 runs
        # inside this driver, so isolate its config lookup as well.
        for k in list(os.environ):
            if k.upper().startswith(("AWS_", "RCLONE_", "CS_P6_")) or k.upper().endswith("_PROXY") or k.upper() in ("BOTO_CONFIG", "BOTO_PATH"):
                os.environ.pop(k)
        os.environ.update({k: v for k, v in env.items() if k.startswith(("AWS_", "RCLONE_", "BOTO_"))})
        s3 = boto3.session.Session().client(
            "s3",
            endpoint_url=moto_endpoint,
            region_name="us-east-1",
            aws_access_key_id=moto_ak,
            aws_secret_access_key=moto_sk,
            config=BotoConfig(proxies={}, retries={"max_attempts": 0}),
        )
        s3.create_bucket(Bucket=moto_bucket)

        env["CS_P6_MOTO_S3_ENDPOINT"] = moto_endpoint
        env["CS_P6_MOTO_S3_BUCKET"] = moto_bucket
        env["CS_P6_MOTO_S3_AK"] = moto_ak
        env["CS_P6_MOTO_S3_SK"] = moto_sk

        rclone_exe = find_rclone_exe()
        rclone_version_line = None
        if s3_only and rclone_exe is None:
            raise RuntimeError("S3-only qualification requires local rclone v1.76.1")
        if rclone_exe is not None:
            ver_proc = subprocess.run(
                [str(rclone_exe), "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
                env=env,
            )
            rclone_version_line = ver_proc.stdout.splitlines()[0].strip()
            if s3_only and rclone_version_line != "rclone v1.76.1":
                raise RuntimeError("S3-only qualification requires rclone v1.76.1")
            rclone_port = free_port()
            rclone_ak = f"p6rcloneak{nonce}"
            rclone_sk = f"p6rclonesk{nonce}"
            rclone_bucket = f"p6-rclone-bucket-{nonce}"
            rclone_root = Path(rclone_tmp.name) / "s3root"
            (rclone_root / rclone_bucket).mkdir(parents=True, exist_ok=True)
            rclone_proc = subprocess.Popen(
                [
                    str(rclone_exe),
                    "--config",
                    env["RCLONE_CONFIG"],
                    "serve",
                    "s3",
                    str(rclone_root),
                    "--addr",
                    f"127.0.0.1:{rclone_port}",
                    "--auth-key",
                    f"{rclone_ak},{rclone_sk}",
                    "--vfs-cache-mode",
                    "off",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
            )
            wait_tcp(rclone_port, timeout_s=10.0)
            env["CS_P6_RCLONE_S3_ENDPOINT"] = f"http://127.0.0.1:{rclone_port}"
            env["CS_P6_RCLONE_S3_BUCKET"] = rclone_bucket
            env["CS_P6_RCLONE_S3_AK"] = rclone_ak
            env["CS_P6_RCLONE_S3_SK"] = rclone_sk

        rust_receipt_path = Path(rclone_tmp.name) / "rust_p6_receipt.json"
        env["CS_P6_RUST_RECEIPT_OUT"] = str(rust_receipt_path)
        if s3_only:
            env["CS_P6_S3_ONLY_OWNED_NONCE"] = nonce

        t0 = time.monotonic()
        completed = subprocess.run(
            [
                str(test_bin),
                "--ignored",
                "--exact",
                "--nocapture",
                selector,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        elapsed_s = round(time.monotonic() - t0, 3)
        if completed.returncode != 0:
            sys.stderr.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(f"Rust P6 live acceptance failed with exit code {completed.returncode}")

        rust_receipt = json.loads(rust_receipt_path.read_text(encoding="utf-8"))
        assert rust_receipt["qualification_scope"] == qualification_scope
        if s3_only:
            assert rust_receipt["not_executed_backend_matrix"] == [
                "webdav-standard-http", "sftp-microsoft-openssh", "local-windows-ntfs", "ftp-ftps-deferred"
            ]
            assert len(rust_receipt["backend_compatibility_matrix"]) == 2
            assert rust_receipt["rclone_s3_secondary_probe"] is not None
        else:
            assert rust_receipt["not_executed_backend_matrix"] == []

        # Independent server-side wire audit verification
        with lock:
            events_copy = list(wire_events)

        head_puts = [e for e in events_copy if e["method"] == "PUT" and e["path"].endswith("/head")]
        if_none_match_puts = [e for e in events_copy if e["method"] == "PUT" and e["if_none_match"] == "*"]
        if_match_puts = [e for e in events_copy if e["method"] == "PUT" and e["if_match"]]
        range_206_gets = [
            e
            for e in events_copy
            if e["method"] == "GET" and e["range"] and e["status"] == 206 and e["fault"] is None
        ]
        precondition_412s = [e for e in events_copy if e["status"] == 412]
        preview_or_raw_writes = [
            e
            for e in events_copy
            if e["method"] == "PUT" and ("/preview/" in e["path"] or "/files/" in e["path"])
        ]

        assert len(if_none_match_puts) >= 10, "Expected >=10 conditional create PUTs (If-None-Match: *)"
        assert len(if_match_puts) >= 3, "Expected >=3 conditional update PUTs (If-Match)"
        assert len(range_206_gets) >= 15, "Expected >=15 strict 206 Partial Content range GETs"
        assert len(precondition_412s) >= 4, "Expected >=4 HTTP 412 Precondition Failed wire rejections"
        assert len(preview_or_raw_writes) == 0, f"Forbidden cross-domain/Raw fallback writes seen: {preview_or_raw_writes}"

        final_report = {
            "work_package": "P6 (Direct Backend Pack/Split & Data Consistency)",
            "qualification_scope": qualification_scope,
            "rust_selector": selector,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "platform": "x86_64-pc-windows-msvc",
            "moto_version": moto.__version__,
            "rclone_version": rclone_version_line,
            "test_binary": test_bin.name,
            "test_binary_sha256": hashlib.sha256(test_bin.read_bytes()).hexdigest().upper(),
            "exit_code": completed.returncode,
            "elapsed_seconds": elapsed_s,
            "wire_audit_summary": {
                "total_http_events": len(events_copy),
                "conditional_create_if_none_match_puts": len(if_none_match_puts),
                "conditional_update_if_match_puts": len(if_match_puts),
                "head_cas_puts": len(head_puts),
                "strict_206_range_gets": len(range_206_gets),
                "http_412_precondition_failed_count": len(precondition_412s),
                "preview_or_raw_fallback_puts": len(preview_or_raw_writes),
                "fault_injections_triggered": fault_state["triggered_count"],
            },
            "acceptance_results": rust_receipt,
        }
        encoded = json.dumps(final_report, indent=2, ensure_ascii=False).encode("utf-8")
        evidence_out.write_bytes(encoded)
        digest = hashlib.sha256(encoded).hexdigest().upper()
        print(
            json.dumps(
                {
                    "status": "PASS",
                    "qualification_scope": qualification_scope,
                    "exit_code": 0,
                    "elapsed_seconds": elapsed_s,
                    "evidence_path": str(evidence_out),
                    "evidence_bytes": len(encoded),
                    "evidence_sha256": digest,
                    "wire_audit_summary": final_report["wire_audit_summary"],
                },
                indent=2,
            )
        )
    finally:
        if rclone_proc is not None:
            rclone_proc.terminate()
            try:
                rclone_proc.wait(timeout=5)
            except Exception:
                rclone_proc.kill()
                rclone_proc.wait(timeout=5)
        moto_server.shutdown()
        moto_thread.join(timeout=5)
        moto_server.server_close()
        rclone_tmp.cleanup()


if __name__ == "__main__":
    main()
