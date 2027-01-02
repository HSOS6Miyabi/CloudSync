"""Owned Windows x64 Direct processor V2 fresh seed and dedicated native V3 proof.

One dedicated standard loopback Moto S3 fixture. Does not rerun W29/P6 or
qualify production providers, background sync, restart, encryption or GUI.
Invoke only with a frozen product executable, fresh owned fixture directory,
and the exact root-go token. All evidence retained; no cleanup or replay.
"""
import argparse
import csv
import ctypes
from ctypes import wintypes
import hashlib
import importlib.metadata
import sys
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import threading
import time
import urllib.parse

import boto3
from botocore.config import Config
from moto.server import create_backend_app
from werkzeug.serving import WSGIRequestHandler, make_server


# Reuse exact already accepted source helpers, not their entry points.
import importlib.util
sys.dont_write_bytecode = True

def load_exact(name, filename, expected):
    path = Path(__file__).with_name(filename)
    if hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest().upper() != expected:
        raise RuntimeError("exact owned helper source changed")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

fresh = load_exact("_owned_v2_fresh", "direct_s3_processor_v2_fresh_moto_acceptance.py",
                   "606EF7A4AB8B6852DD908B54F31881834931DA3A9ABBFE26200A9F9AF7EEEBCC")
cold = load_exact("_owned_v2_cold_obs", "direct_s3_processor_v2_cold_observation.py",
                  "65630FD3F6BC0782A4E2B4FE9721A02C372A6455C5AF21E54FF90D6C1241F331")
Quiet = fresh.Quiet
need = fresh.need
sha = fresh.sha
physical_id = fresh.physical_id
file_sha = fresh.file_sha
new_json = fresh.new_json
ordinary_ancestors = fresh.ordinary_ancestors
set_owner = fresh.set_owner
private_dir = fresh.private_dir
run_owned = fresh.run_owned
json_line = fresh.json_line
remote_read = fresh.remote_read
physical_proof = fresh.physical_proof
sql_v2 = fresh.sql_v2

SELECTOR = "explorer_joint_v3_publisher::direct_provenance::attempt::tests::direct_v2_current_raw_pack_split_to_owned_v3_actual"

def rust_canonical(path):
    # Exact Rust Windows canonical path form, only for validated ordinary local
    # generated fixture directories or explicitly pinned resource executable.
    ordinary_ancestors(path)
    path = Path(path)
    need(path.resolve(strict=True) == path and path.drive and path.is_absolute()
         and not str(path).startswith("\\\\"), "exact ordinary DOS path")
    return "\\\\?\\" + str(path)

def exact_projection_receipt(stdout, acks, source_ids):
    marker = "DIRECT_V2_EXPLORER_ACTUAL "
    lines = [line for line in stdout.splitlines() if marker in line]
    need(len(lines) == 1, "exact one native projection marker")
    result = json.loads(lines[0].split(marker, 1)[1])
    need(result["scope"] == "owned_raw_current_direct_v2_dedicated_v3"
         and result["cross_object_atomic_snapshot"] is False, "actual dedicated projection scope")
    for key, name, layout in (("pack", "Docs/Small/a.txt", "direct_s3_v2_raw_pack_v1"),
                              ("split", "Docs/Large.bin", "direct_s3_v2_raw_primary_split_v1")):
        row = result[key]
        need(row["relative"] == name and row["layout"] == layout
             and row["source_fid"] == source_ids[name] == acks[name][0]["candidate"]["source_id"]
             and row["item_fid"] != row["source_fid"] and row["native_write"] is True
             and row["cross_object_atomic_snapshot"] is False
             and all(re.fullmatch(r"[a-f0-9]{64}", row[k]) is not None
                     for k in ("ack_digest", "provenance_digest")), "native source/item binding")
    a, b, again = result["pack"], result["split"], result["idempotence"]
    need(a["item_fid"] != b["item_fid"] and again["native_write"] is False
         and {k:v for k,v in again.items() if k != "native_write"}
             == {k:v for k,v in a.items() if k != "native_write"}, "actual native repeat changed")
    retired = result["retirement"]
    need(all(retired[k] is True for k in ("registry_absent", "winrt_by_id_absent",
         "winrt_by_folder_absent", "cf_definitely_absent", "plain_tree_verified")), "actual normal retirement incomplete")
    need("running 1 test" in stdout and re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored;", stdout),
         "exact actual native one-case proof")
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--exe-sha256", required=True)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--root-go", required=True)
    parser.add_argument("--test-exe", type=Path, required=True)
    parser.add_argument("--test-exe-sha256", required=True)
    parser.add_argument("--desktop-exe", type=Path, required=True)
    parser.add_argument("--desktop-exe-sha256", required=True)

    args = parser.parse_args()
    need(os.name == "nt" and args.root_go == "OWNED_DIRECT_V2_EXPLORER_MOTO_ONCE",
         "explicit Windows owned local fixture authorization required")
    exe = args.exe.resolve(strict=True)
    ordinary_ancestors(exe)
    need(file_sha(exe) == args.exe_sha256.upper(), "frozen CLI hash mismatch")
    test_exe, desktop = args.test_exe.resolve(strict=True), args.desktop_exe.resolve(strict=True)
    for artifact, expected in ((test_exe,args.test_exe_sha256),(desktop,args.desktop_exe_sha256)):
        ordinary_ancestors(artifact)
        need(file_sha(artifact)==expected.upper(), "exact native fixture binary drift")
    # User SID used only for ACL on this newly owned fixture, not persisted.
    row = next(csv.reader(subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"],
                                                  text=True).splitlines()))
    sid = row[-1]
    need(re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", sid) is not None, "current owner SID")
    fixture = args.fixture_dir.absolute()
    need(fixture.parent.resolve(strict=True) == fixture.parent and not fixture.exists(), "fresh canonical fixture path")
    private_dir(fixture, sid)
    root, state, journal, catalog, physical, temp = [fixture / n for n in ("root", "draft", "journal", "catalog", "physical", "temp")]
    for directory in (root, state, journal, catalog, physical, temp):
        private_dir(directory, sid)
    # Distinct clear bytes that remain small enough for one immutable Pack.
    small = {"Docs/Small/a.txt": b"owned-explorer-v2-pack-alpha-E\n" * 137,
             "Docs/Small/b.txt": b"owned-explorer-v2-pack-beta-F!\n" * 179}
    large = (bytes((i * 7) % 251 for i in range(251)) * ((4194304 + 17 + 250) // 251))[:4194304 + 17]
    sources = {**small, "Docs/Large.bin": large}
    retained = {"Docs/Solo/only.txt": b"singleton remains pending",
                "Docs/RawOff.txt": b"explicit pack off HOLD",
                "Outside/untouched.txt": b"outside selection"}
    for path, data in (sources | retained).items():
        target = root / Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
    source_ids = {path: physical_id(root / Path(path)) for path in sources | retained}
    need(len(set(source_ids.values())) == len(source_ids), "distinct owned source physical identities")
    nonce = secrets.token_hex(8)
    bucket = "cs-owned-processor-" + nonce
    prefix = "owned-processor-" + nonce + "/"
    events, event_lock = [], threading.Lock()
    phase = ["setup"]
    overflow = [False]
    backend = create_backend_app("s3")

    def audited(environ, start_response):
        kind = phase[0]
        path = urllib.parse.unquote(environ.get("PATH_INFO", ""))
        key = path.removeprefix("/" + bucket + "/")
        method = environ.get("REQUEST_METHOD", "")
        query = urllib.parse.parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
        list_query = {k: query[k][0] for k in ("list-type", "prefix")
                      if k in query and len(query[k]) == 1}
        def response(status, headers, exc_info=None):
            with event_lock:
                if len(events) >= 10000:
                    overflow[0] = True
                else:
                    events.append({"phase": kind, "method": method, "key": key,
                                   "if_match": environ.get("HTTP_IF_MATCH"),
                                   "if_none_match": environ.get("HTTP_IF_NONE_MATCH"),
                                   "range": environ.get("HTTP_RANGE"), "status": int(status.split()[0]), "list_query": list_query})
            return start_response(status, headers, exc_info)
        return backend(environ, response)

    server = make_server("127.0.0.1", 0, audited, threaded=True, request_handler=Quiet)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    endpoint = f"http://127.0.0.1:{server.server_port}"
    try:
        s3 = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                          aws_access_key_id="fixture-access", aws_secret_access_key="fixture-secret",
                          config=Config(s3={"addressing_style": "path"}, proxies={},
                                        retries={"max_attempts": 0}, connect_timeout=5, read_timeout=15))
        s3.create_bucket(Bucket=bucket)
        storage, plan = fixture / "storage.json", fixture / "plan.json"
        new_json(storage, {"backend": "s3", "processor_family":"cloudsync", "options": {"endpoint": endpoint, "bucket": bucket,
                 "root": "/" + prefix, "region": "us-east-1", "access_key_id": "fixture-access",
                 "secret_access_key": "fixture-secret"}, "credentials": {}})
        new_json(plan, {"schema": 1, "selection": {"mode": "only", "value": ["Docs"]},
                 "default": {"content_crypt": False, "name": "Plain", "compress": "Off", "pack": False,
                             "self_preview": False},
                 "rules": [{"kind": "Directory", "path": "Docs/Small", "patch": {"pack": True}},
                           {"kind": "Directory", "path": "Docs/Solo", "patch": {"pack": True}},
                           {"kind": "File", "path": "Docs/RawOff.txt", "patch": {"pack": False}}],
                 "split_rules": [{"kind": "File", "path": "Docs/Large.bin",
                                  "setting": {"mode": "configured", "format": "rclone_simple_json",
                                              "threshold_bytes": 4194304, "part_bytes": 4194304}}]})
        set_owner(storage, sid)
        set_owner(plan, sid)
        env = {k: v for k, v in os.environ.items() if not
               k.upper().startswith(("AWS_", "CLOUDSYNC_", "CS_", "WPS_", "NWAFU_"))
               and not k.upper().endswith("_PROXY")}
        env.update({"TEMP": str(temp), "TMP": str(temp), "HOME": str(temp),
                    "USERPROFILE": str(temp), "APPDATA": str(temp), "LOCALAPPDATA": str(temp),
                    "CLOUDSYNC_USN_ACCESS": "off"})
        common = ["--root", str(root), "--state", str(state), "--storage", str(storage)]
        phase[0] = "enroll"
        draft = json_line(run_owned("enroll", exe, ["direct-s3-catalog-enroll", *common, "--execute"],
                                    fixture, env, True))
        need(draft["status"] == "local_draft_unqualified" and draft["generation"] == draft["catalog_rows"] == 0
             and not draft["provider_qualified"] and not draft["sync_active"] and not draft["remote_mutations"],
             "local draft enrollment result")
        reviewed = draft["scope_digest"]
        need(re.fullmatch(r"[a-f0-9]{64}", reviewed) is not None, "reviewed draft exact scope")
        need(not any(e["phase"] == "enroll" for e in events), "local draft unexpectedly contacted S3")
        command = ["direct", *common, "--once", "--processor-scope", reviewed,
                   "--processor-journal-state", str(journal), "--processor-catalog-state", str(catalog),
                   "--processor-plan", str(plan), "--processor-physical-state", str(physical)]
        master = secrets.token_hex(32)
        phase[0] = "processor"
        env["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"] = master
        summary = json_line(run_owned("processor", exe, command, fixture, env, True), "PROCESSOR SYNC ")
        env.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER", None)
        need(summary["scope"] == "owned_loopback_s3_fresh_once_raw_content_physical_v2"
             and summary["packed_files"] == 2 and summary["split_files"] == 1
             and set(summary["held_paths"]) == {"Docs/Solo/only.txt", "Docs/RawOff.txt"}
             and len(summary["held_paths"]) == 2 and summary["legacy_raw_fallback"] is False
             and summary["ordinary_automatic"] is False and summary["restart_supported"] is False
             and summary["prepublication_reopen_verified"] is False
             and summary["physical_journal_ack_verified"] is True
             and summary["host_generation"] == 2 and summary["ack_rows"] == 3,
             "typed actual scope or held paths mismatch")
        acks, db_before = sql_v2(catalog, physical, root, sources, source_ids, summary)
        phase[0] = "readback"
        remote = remote_read(s3, bucket, prefix)
        proof = physical_proof(remote, events, prefix, acks, small, large, catalog)
        heads_put = [e for e in events if e["phase"] == "processor" and e["method"] == "PUT"
                     and e["key"].endswith("/head")]
        need(len(heads_put) == 2 and all(e["status"] == 200 and e["if_none_match"] == "*"
                                       and e["if_match"] is None for e in heads_put),
             "expected-absent head CAS wire proof")
        # New required raw V2 history in this owned server, then a separate
        # native test process uses only that current source; no old fixture.
        roles = {"root": root, "draft": state, "journal": journal, "catalog": catalog, "physical": physical}
        observe_args = {"ordinary_ancestors": ordinary_ancestors, "file_id": physical_id,
                        "directory_id": fresh.dir_fid, "file_sha": file_sha}
        local_before = cold.observe_local(roles, **observe_args)
        new_json(fixture / "native-before-local.json", local_before)
        parent = fixture / "native-parent"
        private_dir(parent, sid)
        phase[0] = "native-projection"
        native_env={**env, "CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER": master,
                    "CLOUDSYNC_DIRECT_V2_SOURCE": rust_canonical(root),
                    "CLOUDSYNC_DIRECT_V2_DRAFT": rust_canonical(state),
                    "CLOUDSYNC_DIRECT_V2_STORAGE": rust_canonical(storage),
                    "CLOUDSYNC_DIRECT_V2_JOURNAL": rust_canonical(journal),
                    "CLOUDSYNC_DIRECT_V2_CATALOG": rust_canonical(catalog),
                    "CLOUDSYNC_DIRECT_V2_PHYSICAL": rust_canonical(physical),
                    "CLOUDSYNC_DIRECT_V2_REVIEWED_SCOPE": reviewed,
                    "CLOUDSYNC_DIRECT_V2_EXPLORER_PARENT": rust_canonical(parent),
                    "CLOUDSYNC_DIRECT_V2_EXPLORER_GO": "OWNED_RAW_DIRECT_V2_TO_FRESH_V3_ONLY",
                    "CLOUDSYNC_CFAPI_TEST": "1", "CLOUDSYNC_EXPLORER_TEST": "1",
                    "CLOUDSYNC_DESKTOP_ICON_EXE": rust_canonical(desktop)}
        try:
            output = run_owned("native-projection", test_exe,
                ["--ignored","--exact",SELECTOR,"--test-threads=1","--nocapture"], fixture, native_env, True)
        finally:
            native_env.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
        native_receipt = exact_projection_receipt(output, acks, source_ids)
        phase[0] = "final-independent-readback"
        remote_after = remote_read(s3, bucket, prefix)
        cold.require_unchanged_remote(remote, remote_after)
        local_after = cold.observe_local(roles, **observe_args)
        new_json(fixture / "native-after-local.json", local_after)
        cold.require_unchanged_local(local_before, local_after)
        tags = {prefix + k: v[0] for k, v in remote.items()}
        # A's product proves selected groups only, not an all-source cold census.
        # Require both current selected heads; do not require all source keys.
        selected_heads = [k for k in tags if k.endswith("/head")]
        need(len(selected_heads)==2,"exact selected layout head census")
        native_wire = cold.require_read_only_wire(events, phase="native-projection",
                bucket=bucket, prefix=prefix, observed_etags=tags, require_positive_body_keys=selected_heads)
        need(file_sha(test_exe)==args.test_exe_sha256.upper()
             and file_sha(desktop)==args.desktop_exe_sha256.upper(), "native executable drift")
        for path, data in (sources | retained).items():
            need(physical_id(root / Path(path)) == source_ids[path] and file_sha(root / Path(path)) == sha(data),
                 "local fixture identity/content altered")
        need(sql_v2(catalog, physical, root, sources, source_ids, summary)[1] == db_before, "V2 local proof changed during independent readback")
        need(not overflow[0] and file_sha(exe) == args.exe_sha256.upper(), "audit/producer drift")
        outcome = {"actual": True, "scope": summary, "physical": proof,
                 "host_generation": 2, "ack_rows": 3, "pending": 0,
                 "fresh_v2_seed_prerequisite": True, "native_projection_executed": True, "native_receipt": native_receipt, "native_wire": native_wire,
                 "moto_server_retained": False, "old_v1_cases_repeated": False, "no_local_mutation_observed": True, "no_remote_mutation_observed": True,
                 "physical_local_census": db_before, "native_before_local": {"sha256": file_sha(fixture / "native-before-local.json"), "bytes": (fixture / "native-before-local.json").stat().st_size}, "native_after_local": {"sha256": file_sha(fixture / "native-after-local.json"), "bytes": (fixture / "native-after-local.json").stat().st_size},
                 "local_identity_content": {k: {"file_id": source_ids[k], "sha256": sha(v)}
                                            for k, v in (sources | retained).items()},
                 "independent_content_digest": "SHA-256; product additionally verifies BLAKE3",
                 "first_heads_if_none_match": len(heads_put), "ordinary_automatic": False,
                 "real_provider": False, "old_matrix_repeated": False,
                 "runtime": {"python": sys.version.split()[0], "moto": importlib.metadata.version("moto"),
                             "boto3": importlib.metadata.version("boto3"), "botocore": importlib.metadata.version("botocore"),
                             "werkzeug": importlib.metadata.version("Werkzeug")},
                 "wire_events": len(events), "remote_sha256": {k: sha(v[1]) for k, v in remote.items()}}
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
        new_json(fixture / "wire-events.json", {"overflow": overflow[0], "events": events})
    wire = fixture / "wire-events.json"
    outcome["wire_receipt"] = {"sha256": file_sha(wire), "bytes": wire.stat().st_size}
    new_json(fixture / "result.json", outcome)


if __name__ == "__main__":
    main()
