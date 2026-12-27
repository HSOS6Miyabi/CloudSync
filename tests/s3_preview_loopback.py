"""Run the ignored preview CAS test in a fresh, in-memory loopback Moto service.

Usage: python tests/s3_preview_loopback.py <cloudsync-lib-test.exe> [--receipt]
Requires boto3 and moto[server]. No persistent bucket or AWS configuration.
"""
from pathlib import Path
import json
import os
import secrets
import subprocess
import sys
import threading

import boto3
from botocore.config import Config
from moto.server import create_backend_app
from werkzeug.serving import make_server, WSGIRequestHandler


class Quiet(WSGIRequestHandler):
    def log(self, *args):
        pass


def main(binary, receipt=False):
    nonce = secrets.token_hex(16)
    access = secrets.token_hex(12)
    secret = secrets.token_hex(24)
    bucket = "dot-preview-" + nonce
    app = create_backend_app("s3")
    events = []

    def record(env, respond):
        def status(code, headers, exc_info=None):
            events.append((env["REQUEST_METHOD"], env["PATH_INFO"], int(code[:3]),
                           env.get("HTTP_IF_MATCH"), env.get("HTTP_IF_NONE_MATCH"),
                           env.get("HTTP_RANGE")))
            return respond(code, headers, exc_info)
        return app(env, status)

    server = make_server("127.0.0.1", 0, record, threaded=True, request_handler=Quiet)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}"
        client = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                               aws_access_key_id=access, aws_secret_access_key=secret,
                               config=Config(proxies={}, retries={"max_attempts": 0}))
        client.create_bucket(Bucket=bucket)
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith("AWS_") and not k.upper().endswith("_PROXY")}
        for key, value in dict(ENDPOINT=endpoint, NONCE=nonce, ACCESS=access, SECRET=secret).items():
            env["CLOUDSYNC_DEFENSIVE_PREVIEW_S3_" + key] = value
        test = ("remote_store::s3_preview_read_bridge::tests::standard_s3_pending_head_authoritative_receipt_and_cold_preview"
                if receipt else "immutable_pack::standard_s3_conditional_preview_same_head_race_and_cold_read")
        subprocess.run([binary, "--ignored", "--exact", test], env=env, timeout=120, check=True)
        writes = [x for x in events if x[0] == "PUT" and x[1].endswith("/head")]
        if receipt:
            # One prior create-only generation and one typed conditional update.
            # No concurrent same-head race was rerun by this distinct selector.
            if len(writes) != 2 or writes[0][2:5] != (200, None, "*") or writes[1][2] != 200 or not writes[1][3]:
                raise RuntimeError("Expected only prior create and pending conditional update")
            scoped = f"/{bucket}/preview-fixture-{nonce}/preview/"
            after = events[events.index(writes[-1]) + 1:]
            reads = [x for x in after if x[0] == "GET"]
            if len(reads) != 3 or any(not x[3] or not x[1].startswith(scoped) for x in reads):
                raise RuntimeError("Expected bounded independent receipt plus cold read")
            head_reads = [x for x in reads if x[1].endswith("/head")]
            range_reads = [x for x in reads if "/packs/" in x[1] and x[5]]
            if (len(head_reads) != 2 or any(x[2] != 200 or x[5] for x in head_reads)
                or head_reads[0][3] != head_reads[1][3] or head_reads[0][3] == writes[-1][3]
                or len(range_reads) != 1 or range_reads[0][2] != 206):
                raise RuntimeError("Missing strict current head or single conditional pack range")
            print(json.dumps({"receipt_head_gets": 1, "cold_head_gets": 1,
                              "cold_range_gets": 1, "conditional_write_status": 200,
                              "range_status": 206, "old_race_repeated": False}))
            return
        race = [x for x in writes if x[3]]
        if sorted(x[2] for x in race) != [200, 412] or race[0][3] != race[1][3]:
            raise RuntimeError("Expected one success and one 412 on the same If-Match")
        if sorted(x[2] for x in writes if x[4] == "*") != [200, 412]:
            raise RuntimeError("Missing create-only control")
        reads = [x for x in events[events.index(race[-1])+1:] if x[0] == "GET"]
        if not reads or any(not x[3] or not x[1].startswith(f"/{bucket}/preview-fixture-{nonce}/preview/") for x in reads):
            raise RuntimeError("Unexpected cold read")
        if len([x for x in reads if "/packs/" in x[1] and x[5]]) != 1:
            raise RuntimeError("Expected a single pack range")
        print(json.dumps({"race": sorted(x[2] for x in race), "cold_gets": len(reads)}))
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--receipt"):
        raise SystemExit("usage: s3_preview_loopback.py <test-binary> [--receipt]")
    main(Path(sys.argv[1]).resolve(strict=True), len(sys.argv) == 3)
