"""Owned Windows x64 Direct processor --once, raw-content Pack/Split only.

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


# Fresh V2 only. Shared owned-fixture mechanics from the accepted V1 harness;
# no execution of its entry point, and no V1/reopen/invalid-policy child.
import importlib.util
sys.dont_write_bytecode = True
_helper_path = Path(__file__).with_name("direct_s3_processor_scope_moto_acceptance.py")
if hashlib.sha256(_helper_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest().upper() != "682D941D0CC304774D2EF8DE95D9B604A6483614DC752779910B654DE862CEA8":
    raise RuntimeError("pinned scope helper source changed")
_spec = importlib.util.spec_from_file_location("_owned_moto_helpers", _helper_path)
_helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_helpers)
Quiet = _helpers.Quiet
need = _helpers.need
sha = _helpers.sha
physical_id = _helpers.physical_id
file_sha = _helpers.file_sha
new_json = _helpers.new_json
ordinary_ancestors = _helpers.ordinary_ancestors
set_owner = _helpers.set_owner
private_dir = _helpers.private_dir
run_owned = _helpers.run_owned
json_line = _helpers.json_line
remote_read = _helpers.remote_read
physical_proof = _helpers.physical_proof

def hex64(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None

def dir_fid(path):
    ordinary_ancestors(path)
    # Exact volume/FID format used by managed_local_security::locked_id.
    # Attribute-only no-recall/no-reparse handle; no data read/healing.
    class Information(ctypes.Structure):
        _fields_ = [("attrs", wintypes.DWORD), ("creation", wintypes.FILETIME),
                    ("access", wintypes.FILETIME), ("write", wintypes.FILETIME),
                    ("volume", wintypes.DWORD), ("size_high", wintypes.DWORD),
                    ("size_low", wintypes.DWORD), ("links", wintypes.DWORD),
                    ("index_high", wintypes.DWORD), ("index_low", wintypes.DWORD)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(Information)]
    kernel.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.CreateFileW(str(path), 0x80, 7, None, 3, 0x02300000, None)
    need(handle not in (None, ctypes.c_void_p(-1).value), "synthetic directory identity handle")
    try:
        info = Information()
        need(kernel.GetFileInformationByHandle(handle, ctypes.byref(info)) != 0 and info.attrs & 0x10
             and not info.attrs & (0x400 | 0x1000 | 0x40000 | 0x400000),
             "synthetic directory not ordinary resident single-link")
        return f"{info.volume:08x}:{info.index_high:08x}{info.index_low:08x}"
    finally:
        kernel.CloseHandle(handle)


def pin_leaf(path):
    ordinary_ancestors(path)
    need(path.is_file(), "v2 physical leaf missing")
    return {"fid": physical_id(path), "bytes": path.stat().st_size, "sha256": file_sha(path)}

def sql_v2(catalog, physical, root, sources, source_ids, summary):
    db = catalog / "ordinary-processor-catalog-v2.sqlite"
    journal = physical / "ordinary-processor-physical-v2.intent"
    need(list(physical.iterdir()) == [journal], "v2 physical directory exact census")
    pins = {"journal": pin_leaf(journal), "db": pin_leaf(db)}
    need(0 < pins["journal"]["bytes"] <= 8 * 1024 * 1024, "v2 physical journal extent")
    raw = journal.read_bytes()
    need(raw.endswith(b"\n"), "v2 physical journal incomplete")
    chain = [json.loads(line) for line in raw.splitlines()]
    phases = ["qualified", "catalog_created"] + ["session_planned", "session_created", "dispatch_armed",
              "publication_verified", "host_ack_committed"] * 2
    need(len(chain) == len(phases) and [r["phase"] for r in chain] == phases,
         "v2 exact physical phase sequence")
    for seq, row in enumerate(chain, 1):
        need(row["schema"] == 2 and row["sequence"] == seq and row["journal_id"] == pins["journal"]["fid"]
             and hex64(row["previous"]) and isinstance(row["fact"], dict), "v2 journal row identity")
    need(not any(Path(str(db) + x).exists() for x in ("-wal", "-shm", "-journal")), "v2 DB sidecar")
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as conn:
        need(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)], "v2 DB corrupt")
        need(conn.execute("PRAGMA application_id").fetchone() == (0x43535032,)
             and conn.execute("PRAGMA user_version").fetchone() == (2,), "v2 DB role")
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        need(names == {"cs_processor_meta_v2", "cs_processor_pending_v2", "cs_processor_ack_v2"}, "v2 DB schema")
        meta = conn.execute("SELECT admission_raw,admission_digest,generation,catalog_digest FROM cs_processor_meta_v2 WHERE slot=1").fetchall()
        need(len(meta) == 1 and meta[0][2] == 2 and meta[0][3] == summary["catalog_digest"]
             and hex64(meta[0][1]) and hex64(meta[0][3]), "v2 exact committed generation")
        admission = json.loads(meta[0][0])
        need(admission["db_fid"] == pins["db"]["fid"]
             and admission["root_fid"] == dir_fid(root)
             and admission["catalog_root_fid"] == dir_fid(catalog)
             and admission["catalog_created"]["sequence"] == 2, "v2 admission physical binding")
        marker = catalog / "direct-s3-catalog-enrollment-v1.intent"
        pins["catalog_marker"] = pin_leaf(marker)
        need(pins["catalog_marker"]["fid"] == admission["catalog_marker_fid"], "v2 catalog marker FID")
        need(conn.execute("SELECT count(*) FROM cs_processor_pending_v2").fetchone() == (0,), "v2 unresolved pending")
        rows = conn.execute("SELECT path,operation,row_raw,row_digest FROM cs_processor_ack_v2 ORDER BY path").fetchall()
    need(pin_leaf(db) == pins["db"], "v2 immutable DB read changed physical bytes")
    wanted = {p.lower(): p for p in sources}
    need(len(rows) == 3 and {r[0] for r in rows} == set(wanted), "v2 ACK3 census")
    acks = {}
    operations = {}
    for path, op, raw, digest in rows:
        ack = json.loads(raw)
        plan = json.loads(bytes(ack["plan_raw"]))
        c = ack["candidate"]
        gen = ack["host_generation"]
        need(hex64(op) and hex64(digest) and hex64(ack["plan_digest"]) and ack["operation"] == plan["operation"] == op
             and c["relative"] == wanted[path] and c["source_id"] == source_ids[wanted[path]]
             and c["size"] == len(sources[wanted[path]]) and hex64(c["hash"])
             and plan["sources"].count(c) == 1 and plan["admission_digest"] == meta[0][1]
             and gen in (1, 2) and plan["prior_generation"] + 1 == gen, "v2 ACK candidate/plan binding")
        first = 2 + 5 * (gen - 1)
        armed, dispatch, pub = ack["armed"], ack["dispatch"], ack["publication"]
        for ref, seq in ((armed["planned"], first+1), (armed["created"], first+2),
                         (dispatch["witness"], first+3), (pub["verified"], first+4)):
            need(ref["journal_id"] == pins["journal"]["fid"] and ref["sequence"] == seq
                 and hex64(ref["digest"]), "v2 ACK journal reference identity")
        session = catalog / plan["expected_session_name"]
        need(session.name == f"session-{plan['layout']}-{plan['repository_id']}" and
             dir_fid(session) == armed["session_fid"] == dispatch["session_fid"] == pub["session_fid"],
             "v2 exact session physical ID")
        intent = pin_leaf(session / dispatch["intent_relative_path"])
        need(intent["fid"] == dispatch["intent_fid"] and intent["bytes"] == dispatch["intent_bytes"]
             and hex64(dispatch["intent_digest"]), "v2 retained dispatch intent")
        pins[str(session.relative_to(catalog)) + "/" + dispatch["intent_relative_path"]] = intent
        for seal in pub["receipt_files"]:
            pin = pin_leaf(session / seal["relative_path"])
            need(pin["fid"] == seal["fid"] and pin["bytes"] == seal["bytes"] and hex64(seal["digest"]),
                 "v2 exact receipt physical extent/ID")
            pins[str(session.relative_to(catalog)) + "/" + seal["relative_path"]] = pin
        role = "s3-data-pack-journal" if plan["layout"] == "pack" else "s3-data-split-journal"
        leaf_names = (["active-pack-body-receipt.json", "active-manifest-receipt.json",
                       "active-head-dispatched.marker", "active-head-receipt.json", "latest-baseline.json"]
                      if plan["layout"] == "pack" else
                      ["active-split-intent.json", "active-split-parts-receipt.json",
                       "active-split-head-receipt.json", "latest-split-baseline.json"])
        expected = {role + "/" + x for x in leaf_names}
        if plan["layout"] == "split":
            expected.add("ordinary-processor-cold.bin")
        need(len(pub["receipt_files"]) == 5 and {x["relative_path"] for x in pub["receipt_files"]} == expected
             and dispatch["intent_relative_path"] == role + "/v2-dispatch-intent.json", "v2 receipt census")
        fact = chain[first+4]["fact"]
        need(fact["host_generation"] == gen and fact["scope"]["operation"] == op
             and fact["session_fid"] == armed["session_fid"] and hex64(fact["catalog_digest"]),
             "v2 final physical host ACK")
        if gen == 2:
            need(fact["catalog_digest"] == summary["catalog_digest"], "v2 final journal/catalog digest link")
        receipt = json.loads(bytes(ack["receipt_raw"]))
        need(receipt["generation"] == 1, "v2 remote first generation")
        # Adapter only for the unchanged shared raw wire/body assertion helper.
        ack["repository_id"], ack["layout"] = plan["repository_id"], plan["layout"]
        acks[wanted[path]] = (ack, receipt)
        operations.setdefault(op, []).append(wanted[path])
    need(sorted(map(len, operations.values())) == [1, 2], "v2 two actual operation groups")
    # Physical hashes are independent SHA256; BLAKE3 chain authentication is the
    # product's actual physical_journal_ack_verified assertion, not Python.
    # Whole retained local role tree census (not arbitrary user files).
    for role, base in (("catalog", catalog), ("physical", physical)):
        for directory, dirs, files in os.walk(base, followlinks=False):
            here = Path(directory)
            ordinary_ancestors(here)
            need(len(pins) < 256, "v2 local census bound")
            pins[role + "/" + str(here.relative_to(base))] = {"directory_fid": dir_fid(here)}
            for name in dirs:
                ordinary_ancestors(here / name)
            for name in files:
                leaf = here / name
                need(leaf.stat().st_size <= 16 * 1024 * 1024, "v2 local leaf extent bound")
                pins[role + "/" + str(leaf.relative_to(base))] = pin_leaf(leaf)
    return acks, pins

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--exe-sha256", required=True)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--root-go", required=True)

    args = parser.parse_args()
    need(os.name == "nt" and args.root_go == "OWNED_DIRECT_S3_PROCESSOR_V2_FRESH_MOTO_ONCE",
         "explicit Windows owned local fixture authorization required")
    exe = args.exe.resolve(strict=True)
    ordinary_ancestors(exe)
    need(file_sha(exe) == args.exe_sha256.upper(), "frozen CLI hash mismatch")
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
    small = {"Docs/Small/a.txt": b"owned-v2-pack-alpha-A\n" * 137,
             "Docs/Small/b.txt": b"owned-v2-pack-beta-B!\n" * 179}
    large = (bytes(reversed(range(251))) * ((4194304 + 17 + 250) // 251))[:4194304 + 17]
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
        def response(status, headers, exc_info=None):
            with event_lock:
                if len(events) >= 10000:
                    overflow[0] = True
                else:
                    events.append({"phase": kind, "method": method, "key": key,
                                   "if_match": environ.get("HTTP_IF_MATCH"),
                                   "if_none_match": environ.get("HTTP_IF_NONE_MATCH"),
                                   "range": environ.get("HTTP_RANGE"), "status": int(status.split()[0])})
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
        for path, data in (sources | retained).items():
            need(physical_id(root / Path(path)) == source_ids[path] and file_sha(root / Path(path)) == sha(data),
                 "local fixture identity/content altered")
        need(sql_v2(catalog, physical, root, sources, source_ids, summary)[1] == db_before, "V2 local proof changed during independent readback")
        need(not overflow[0] and file_sha(exe) == args.exe_sha256.upper(), "audit/producer drift")
        outcome = {"actual": True, "scope": summary, "physical": proof,
                 "host_generation": 2, "ack_rows": 3, "pending": 0,
                 "fresh_v2_seed_only": True, "data_bearing_reopen_executed": False,
                 "moto_server_retained": False, "old_v1_cases_repeated": False,
                 "physical_local_census": db_before,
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
