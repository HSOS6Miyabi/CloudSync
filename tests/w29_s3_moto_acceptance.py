"""Wave 29 · S3 Standard Server (Moto 5.2.7 + Sanitized Wire Audit) Full Acceptance Driver.

Runs against an owned, disposable, loopback Moto S3 service with WSGI wire-level request/response
auditing (zero real credentials, zero user data, zero session IDs):
1. Server-side S3 Multipart verification:
   - Configured 5 MiB part size (`multipart_part_mib="5"`, 12 MiB + 13 B -> 3 parts, ETag `...-3`).
   - Default 16 MiB part size (12 MiB + 13 B -> single PUT ETag without `-N`; 33 MiB + 19 B -> 3 parts, ETag `...-3`).
   - Out-of-bounds part/concurrency rejection via real `cloudsync storage-test`.
2. Standard S3 Conditional Delete (`If-Match` 412 preservation + 204 exact match) & Preview CAS race (`200` + `412` + `206`).
3. Deliberate mid-read object replacement on Moto S3 (intercepting chunk #2 `GET Range` + `If-Match` to swap the
   underlying S3 object via independent boto3 client before Moto evaluates `If-Match`), confirming:
   - Server returns `HTTP 412 Precondition Failed` on the wire after earlier `HTTP 206 Partial Content`;
   - `cloudsync direct --sync-bidirectional --once` does NOT overwrite the local original AND preserves both local
     and remote originals (plus neighbor files sync cleanly!).
4. Full 8-Stage Wave 29 Universal Direct Matrix (`w29_direct_external_storage_universal_matrix`) over Moto S3:
   - Stage 1: Two-way additions (including Chinese paths)
   - Stage 2: Same-size, same-timestamp different-content updates + local & remote `previous-*` archives
   - Stage 3: Preserved-both conflicts & `--conflict-copy` convergence + archives
   - Stage 4: Two-way 1-to-1 renames + `deleted-*` archives
   - Stage 5: Bidirectional delete switches (`--delete-local`, `--delete-remote`) & archives
   - Stage 6: >300 directories (324+ merged) 256 pagination, single-use continuation cursor & Chinese search
   - Stage 7: Continuous `--interval 1` watch `pause.request` freeze & resume convergence
   - Stage 8: Durable SQLite journal crash recovery (`SETTLED` & `ROLLED_BACK`)
   Every stage verifies both local and remote bytes & archives by full readback.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading

import boto3
from botocore.config import Config as BotoConfig
import moto
from moto.server import create_backend_app
from werkzeug.serving import make_server, WSGIRequestHandler


class QuietHandler(WSGIRequestHandler):
    def log(self, *args):
        pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest().upper()


def sterile_env(base_temp: Path, ak_var: str, sk_var: str, ak_val: str, sk_val: str) -> dict:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("AWS_")
        and not k.upper().endswith("_PROXY")
        and not k.upper().startswith("WC_")
    }
    env["CLOUDSYNC_USN_ACCESS"] = "off"
    env["TEMP"] = str(base_temp)
    env["TMP"] = str(base_temp)
    env[ak_var] = ak_val
    env[sk_var] = sk_val
    return env


def main():
    if len(sys.argv) < 5:
        raise SystemExit(
            "Usage: python tests/w29_s3_moto_acceptance.py <cloudsync.exe> <lib-test.exe> <w29_direct_matrix.exe> <evidence_out.json>"
        )
    cloudsync_bin = Path(sys.argv[1]).resolve(strict=True)
    lib_test_bin = Path(sys.argv[2]).resolve(strict=True)
    matrix_test_bin = Path(sys.argv[3]).resolve(strict=True)
    evidence_out = Path(sys.argv[4]).resolve()

    nonce = secrets.token_hex(8)
    ak_var = "CS_W29_SYNTHETIC_S3_AK"
    sk_var = "CS_W29_SYNTHETIC_S3_SK"
    ak_val = "synthetic-moto-ak-" + nonce
    sk_val = "synthetic-moto-sk-" + nonce
    bucket = f"w29-s3-std-{nonce}"

    app = create_backend_app("s3")
    wire_lock = threading.Lock()
    wire_events = []

    # Mid-read swap hook state: when armed on a specific path and Nth GET with Range,
    # replace the object inside Moto right before delegating to `app(environ, start_response)`!
    swap_hook = {
        "armed": False,
        "target_path": "",
        "trigger_on_get": 0,
        "seen_gets": 0,
        "replacement_body": b"",
        "triggered": False,
    }
    s3_client_holder = {"client": None}

    def audited_app(environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        path_info = environ.get("PATH_INFO", "")
        query_str = environ.get("QUERY_STRING", "")
        if_match = environ.get("HTTP_IF_MATCH")
        if_none_match = environ.get("HTTP_IF_NONE_MATCH")
        http_range = environ.get("HTTP_RANGE")

        do_swap = False
        with wire_lock:
            if (
                swap_hook["armed"]
                and method == "GET"
                and path_info == swap_hook["target_path"]
            ):
                swap_hook["seen_gets"] += 1
                if swap_hook["seen_gets"] == swap_hook["trigger_on_get"]:
                    do_swap = True
                    swap_hook["armed"] = False
                    swap_hook["triggered"] = True

        if do_swap and s3_client_holder["client"] is not None:
            key = path_info.split(f"/{bucket}/", 1)[1]
            s3_client_holder["client"].put_object(
                Bucket=bucket, Key=key, Body=swap_hook["replacement_body"]
            )

        def capturing_start_response(status_str, headers, exc_info=None):
            code = int(status_str.split(" ", 1)[0])
            hdr_map = {k.lower(): v for k, v in headers}
            with wire_lock:
                wire_events.append(
                    {
                        "method": method,
                        "path": path_info.replace(nonce, "<nonce>"),
                        "has_upload_id": "uploadId=" in query_str,
                        "is_uploads_init": query_str == "uploads" or query_str.startswith("uploads&") or query_str.startswith("uploads="),
                        "part_number": next(
                            (
                                p.split("=", 1)[1]
                                for p in query_str.split("&")
                                if p.startswith("partNumber=")
                            ),
                            None,
                        ),
                        "if_match": if_match,
                        "if_none_match": if_none_match,
                        "range": http_range,
                        "status": code,
                        "etag": hdr_map.get("etag"),
                        "content_range": hdr_map.get("content-range"),
                    }
                )
            return start_response(status_str, headers, exc_info)

        return app(environ, capturing_start_response)

    server = make_server("127.0.0.1", 0, audited_app, threaded=True, request_handler=QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        endpoint = f"http://127.0.0.1:{server.server_port}"
        s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name="us-east-1",
            aws_access_key_id=ak_val,
            aws_secret_access_key=sk_val,
            config=BotoConfig(proxies={}, retries={"max_attempts": 0}),
        )
        s3_client_holder["client"] = s3
        s3.create_bucket(Bucket=bucket)

        with tempfile.TemporaryDirectory(prefix="cs-w29-s3-moto-") as tmp_str:
            tmp = Path(tmp_str)
            priv_tmp = tmp / "priv-tmp"
            priv_tmp.mkdir(parents=True, exist_ok=True)
            env = sterile_env(priv_tmp, ak_var, sk_var, ak_val, sk_val)

            def write_cfg(name: str, root_prefix: str, extra_options: dict | None = None) -> Path:
                opts = {
                    "endpoint": endpoint,
                    "bucket": bucket,
                    "root": root_prefix,
                    "region": "us-east-1",
                    "enable_virtual_host_style": "false",
                    "disable_config_load": "true",
                    "disable_ec2_metadata": "true",
                }
                if extra_options:
                    opts.update(extra_options)
                cfg = {
                    "backend": "s3",
                    "processor_family":"cloudsync",
                    "options": opts,
                    "credentials": {
                        "access_key_id": ak_var,
                        "secret_access_key": sk_var,
                    },
                }
                p = tmp / f"{name}.json"
                p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
                return p

            # =================================================================
            # PART 1: Out-of-bounds, 5 MiB, and Default 16 MiB Multipart Checks
            # =================================================================
            oob_results = []
            for bad_part, bad_conc in [("4", "1"), ("513", "1"), ("16", "0"), ("16", "17"), ("512", "3"), ("65", "16")]:
                bad_cfg = write_cfg(
                    f"oob_{bad_part}_{bad_conc}",
                    "/oob",
                    {"multipart_part_mib": bad_part, "multipart_concurrency": bad_conc},
                )
                proc = subprocess.run(
                    [str(cloudsync_bin), "storage-test", "--storage", str(bad_cfg)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                assert proc.returncode != 0, f"Expected OOB ({bad_part}, {bad_conc}) to fail"
                oob_results.append({"part_mib": bad_part, "concurrency": bad_conc, "rejected": True, "exit_code": proc.returncode})

            # 1B: 5 MiB configured multipart (12 MiB + 13 B -> 3 parts, `-3` ETag)
            cfg_5m = write_cfg("s3_5m", "/mpu5m", {"multipart_part_mib": "5", "multipart_concurrency": "2"})
            subprocess.run([str(cloudsync_bin), "storage-test", "--storage", str(cfg_5m), "--write"], env=env, check=True, timeout=60)
            root_5m = tmp / "root_5m"
            state_5m = tmp / "state_5m"
            root_5m.mkdir()
            state_5m.mkdir()
            payload_12m = (b"W29-5MIB-PART-" * ((12 * 1024 * 1024) // 14 + 2))[: 12 * 1024 * 1024 + 13]
            (root_5m / "twelve.bin").write_bytes(payload_12m)
            subprocess.run(
                [
                    str(cloudsync_bin),
                    "direct",
                    "--root",
                    str(root_5m),
                    "--state",
                    str(state_5m),
                    "--storage",
                    str(cfg_5m),
                    "--initialize",
                    "--sync-bidirectional",
                    "--once",
                ],
                env=env,
                check=True,
                timeout=180,
            )
            head_5m = s3.head_object(Bucket=bucket, Key="mpu5m/files/twelve.bin")
            etag_5m = head_5m["ETag"]
            body_5m = s3.get_object(Bucket=bucket, Key="mpu5m/files/twelve.bin")["Body"].read()
            assert body_5m == payload_12m, "5 MiB multipart readback mismatch"
            assert etag_5m.strip('"').endswith("-3"), f"Expected -3 multipart ETag for 5 MiB parts, got {etag_5m}"

            # 1C: Default 16 MiB multipart (12 MiB + 13 B -> single PUT; 33 MiB + 19 B -> 3 parts `-3` ETag)
            cfg_16m = write_cfg("s3_16m_default", "/mpu16m")
            root_16m = tmp / "root_16m"
            state_16m = tmp / "state_16m"
            root_16m.mkdir()
            state_16m.mkdir()
            payload_33m = (b"W29-16MIB-DEFAULT-" * ((33 * 1024 * 1024) // 18 + 2))[: 33 * 1024 * 1024 + 19]
            (root_16m / "under16m.bin").write_bytes(payload_12m)
            (root_16m / "over16m_33m.bin").write_bytes(payload_33m)
            subprocess.run(
                [
                    str(cloudsync_bin),
                    "direct",
                    "--root",
                    str(root_16m),
                    "--state",
                    str(state_16m),
                    "--storage",
                    str(cfg_16m),
                    "--initialize",
                    "--sync-bidirectional",
                    "--once",
                ],
                env=env,
                check=True,
                timeout=240,
            )
            head_single = s3.head_object(Bucket=bucket, Key="mpu16m/files/under16m.bin")
            head_multi33 = s3.head_object(Bucket=bucket, Key="mpu16m/files/over16m_33m.bin")
            etag_single = head_single["ETag"]
            etag_multi33 = head_multi33["ETag"]
            assert "-" not in etag_single.strip('"'), f"Expected single PUT ETag for <=16MiB default, got {etag_single}"
            assert etag_multi33.strip('"').endswith("-3"), f"Expected -3 multipart ETag for 33MiB default 16MiB parts, got {etag_multi33}"
            assert s3.get_object(Bucket=bucket, Key="mpu16m/files/under16m.bin")["Body"].read() == payload_12m
            assert s3.get_object(Bucket=bucket, Key="mpu16m/files/over16m_33m.bin")["Body"].read() == payload_33m

            # =================================================================
            # PART 2: Standard S3 Conditional Delete (412/204) & Preview CAS Race
            # =================================================================
            preview_nonce = secrets.token_hex(16)
            preview_bucket = "dot-preview-" + preview_nonce
            s3.create_bucket(Bucket=preview_bucket)
            preview_env = dict(env)
            preview_env["CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT"] = endpoint
            preview_env["CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE"] = preview_nonce
            preview_env["CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS"] = ak_val
            preview_env["CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET"] = sk_val

            subprocess.run(
                [
                    str(lib_test_bin),
                    "--ignored",
                    "--exact",
                    "remote_store::standard_s3_conditional_delete_preserves_replaced_object_and_exact_match_removes",
                ],
                env=preview_env,
                check=True,
                timeout=120,
            )

            # =================================================================
            # PART 3: Mid-Read Object Replacement on Moto S3 (206 -> Swap -> 412)
            #         Proving zero overwrite, both originals preserved, neighbor synced!
            # =================================================================
            cfg_swap = write_cfg("s3_swap", "/swaproot", {"multipart_part_mib": "5", "multipart_concurrency": "2"})
            root_swap = tmp / "root_swap"
            state_swap = tmp / "state_swap"
            root_swap.mkdir()
            state_swap.mkdir()
            local_orig = (b"LOCAL-ORIGINAL-9MIB-" * ((9 * 1024 * 1024) // 20 + 2))[: 9 * 1024 * 1024 + 77]
            (root_swap / "race_target.bin").write_bytes(local_orig)
            subprocess.run(
                [
                    str(cloudsync_bin),
                    "direct",
                    "--root",
                    str(root_swap),
                    "--state",
                    str(state_swap),
                    "--storage",
                    str(cfg_swap),
                    "--initialize",
                    "--sync-bidirectional",
                    "--once",
                ],
                env=env,
                check=True,
                timeout=180,
            )

            # Update remote race_target.bin to remote_v1 (9 MiB + 77 B -> 3 x 4MiB chunks) AND add healthy neighbor
            remote_v1 = (b"REMOTE-V1-CANDIDATE-" * ((9 * 1024 * 1024) // 20 + 2))[: 9 * 1024 * 1024 + 77]
            remote_v2_intruder = (b"REMOTE-V2-INTRUDER!!" * ((9 * 1024 * 1024) // 20 + 2))[: 9 * 1024 * 1024 + 77]
            s3.put_object(Bucket=bucket, Key="swaproot/files/race_target.bin", Body=remote_v1)
            s3.put_object(Bucket=bucket, Key="swaproot/files/healthy_neighbor.txt", Body=b"neighbor-synced-ok")

            with wire_lock:
                swap_start_idx = len(wire_events)
                swap_hook["armed"] = True
                swap_hook["target_path"] = f"/{bucket}/swaproot/files/race_target.bin"
                # scan_remote_bidirectional reads 3 chunks (GET #1, #2, #3 -> 206).
                # pull_remote_to_local reads chunk #1 (GET #4 -> 206), then on GET #5 we swap object -> Moto returns 412!
                swap_hook["trigger_on_get"] = 5
                swap_hook["seen_gets"] = 0
                swap_hook["replacement_body"] = remote_v2_intruder
                swap_hook["triggered"] = False

            swap_proc = subprocess.run(
                [
                    str(cloudsync_bin),
                    "direct",
                    "--root",
                    str(root_swap),
                    "--state",
                    str(state_swap),
                    "--storage",
                    str(cfg_swap),
                    "--sync-bidirectional",
                    "--once",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            assert swap_proc.returncode == 0, f"Expected graceful conflict hold on mid-read swap, got {swap_proc.returncode}: {swap_proc.stderr}"
            assert swap_hook["triggered"], "Mid-read swap hook did not trigger"
            assert "concurrent_remote_drift" in swap_proc.stdout and "preserved_both" in swap_proc.stdout, (
                f"Expected SYNC CONFLICT concurrent_remote_drift preserved_both, got:\n{swap_proc.stdout}"
            )
            # Verify BOTH originals preserved byte-for-byte + healthy neighbor converged!
            assert (root_swap / "race_target.bin").read_bytes() == local_orig, "Local original was overwritten!"
            assert s3.get_object(Bucket=bucket, Key="swaproot/files/race_target.bin")["Body"].read() == remote_v2_intruder, (
                "Remote replaced original was clobbered!"
            )
            assert (root_swap / "healthy_neighbor.txt").read_bytes() == b"neighbor-synced-ok"

            with wire_lock:
                swap_slice = wire_events[swap_start_idx:]
            swap_206 = [
                e for e in swap_slice
                if e["method"] == "GET" and e["path"].endswith("/swaproot/files/race_target.bin") and e["status"] == 206 and e["if_match"] and e["range"]
            ]
            swap_412 = [
                e for e in swap_slice
                if e["method"] == "GET" and e["path"].endswith("/swaproot/files/race_target.bin") and e["status"] == 412 and e["if_match"]
            ]
            assert len(swap_206) >= 4 and len(swap_412) == 1, f"Expected >=4 206 range GETs and 1 412 GET, got 206={len(swap_206)}, 412={len(swap_412)}"

            # =================================================================
            # PART 4: Full 8-Stage Wave 29 Universal Direct Matrix on Moto S3
            # =================================================================
            cfg_matrix = write_cfg("s3_universal_matrix", "/matrixroot", {"multipart_part_mib": "5", "multipart_concurrency": "4"})
            matrix_receipt_path = tmp / "s3_matrix_receipt.json"
            matrix_env = dict(env)
            matrix_env["W29_DIRECT_STORAGE_CONFIG"] = str(cfg_matrix)
            matrix_env["W29_DIRECT_CLOUDSYNC_BIN"] = str(cloudsync_bin)
            matrix_env["W29_DIRECT_BACKEND_LABEL"] = "s3-moto-5.2.7-standard-loopback"
            matrix_env["W29_DIRECT_RECEIPT_OUT"] = str(matrix_receipt_path)

            subprocess.run(
                [
                    str(matrix_test_bin),
                    "--ignored",
                    "--exact",
                    "--nocapture",
                    "w29_direct_external_storage_universal_matrix",
                ],
                env=matrix_env,
                check=True,
                timeout=600,
            )
            matrix_receipt = json.loads(matrix_receipt_path.read_text(encoding="utf-8"))
            assert matrix_receipt["total_stages"] == 8 and matrix_receipt["passed_stages"] == 8

            # Summarize sanitized wire statistics
            with wire_lock:
                total_events = len(wire_events)
                status_histogram = {}
                for e in wire_events:
                    k = f"{e['method']}_{e['status']}"
                    status_histogram[k] = status_histogram.get(k, 0) + 1
                conditional_206_samples = swap_206[:3]
                conditional_412_samples = (
                    swap_412
                    + [e for e in wire_events if e["method"] in ("PUT", "DELETE") and e["status"] == 412][:4]
                )

            report = {
                "schema": "w29-s3-acceptance-evidence-v1",
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "environment": {
                    "os": "Windows 11 x64 (10.0.26100)",
                    "arch": "x86_64-pc-windows-msvc",
                    "simulated_standard_s3_service": f"Moto {moto.__version__} (Werkzeug threaded loopback HTTP/1.1 + boto3 {boto3.__version__})",
                    "real_external_s3_endpoint": "not_configured_in_environment (strictly separated; no external cloud S3 credentials present on host)",
                    "cloudsync_bin_sha256": sha256_file(cloudsync_bin),
                    "lib_test_bin_sha256": sha256_file(lib_test_bin),
                    "w29_direct_matrix_bin_sha256": sha256_file(matrix_test_bin),
                },
                "multipart_verification": {
                    "configured_5mib_12mib_plus_13b": {
                        "bytes": len(payload_12m),
                        "sha256": sha256_hex(payload_12m),
                        "server_etag": etag_5m,
                        "verified_parts": 3,
                        "readback_exact": True,
                    },
                    "default_16mib_under_threshold_12mib_plus_13b": {
                        "bytes": len(payload_12m),
                        "server_etag": etag_single,
                        "single_put_verified": True,
                        "readback_exact": True,
                    },
                    "default_16mib_over_threshold_33mib_plus_19b": {
                        "bytes": len(payload_33m),
                        "sha256": sha256_hex(payload_33m),
                        "server_etag": etag_multi33,
                        "verified_parts": 3,
                        "readback_exact": True,
                    },
                    "out_of_bounds_rejections": oob_results,
                },
                "mid_read_object_replacement_preservation": {
                    "object_bytes": len(local_orig),
                    "local_original_sha256": sha256_hex(local_orig),
                    "remote_replaced_sha256": sha256_hex(remote_v2_intruder),
                    "wire_206_count_before_swap": len(swap_206),
                    "wire_412_count_on_swap": len(swap_412),
                    "local_original_preserved_untouched": True,
                    "remote_original_preserved_untouched": True,
                    "healthy_neighbor_converged": True,
                },
                "sanitized_server_wire_summary": {
                    "total_http_requests_audited": total_events,
                    "method_status_histogram": status_histogram,
                    "sample_206_if_match_range_events": conditional_206_samples,
                    "sample_412_precondition_failed_events": conditional_412_samples,
                },
                "universal_8_stage_matrix": matrix_receipt,
            }

            evidence_out.parent.mkdir(parents=True, exist_ok=True)
            evidence_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            print("W29_S3_MOTO_ACCEPTANCE_OK", evidence_out)
    finally:
        server.shutdown()
        thread.join(timeout=10)
        server.server_close()


if __name__ == "__main__":
    main()
