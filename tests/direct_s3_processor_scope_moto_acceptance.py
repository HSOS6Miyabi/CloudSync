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
from blake3 import blake3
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


class Quiet(WSGIRequestHandler):
    def log(self, *args):
        pass


def need(value, message):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest().upper()


def physical_id(path):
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
    handle = kernel.CreateFileW(str(path), 0x80, 7, None, 3, 0x00300000, None)
    need(handle not in (None, ctypes.c_void_p(-1).value), "synthetic source identity handle")
    try:
        info = Information()
        need(kernel.GetFileInformationByHandle(handle, ctypes.byref(info)) != 0 and info.links == 1
             and not info.attrs & (0x10 | 0x400 | 0x1000 | 0x40000 | 0x400000),
             "synthetic source not ordinary resident single-link")
        return f"{info.volume:08x}:{info.index_high:08x}{info.index_low:08x}"
    finally:
        kernel.CloseHandle(handle)


def file_sha(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        return digest.hexdigest().upper()


def new_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def ordinary_ancestors(path):
    for item in (path, *path.parents):
        attrs = item.lstat().st_file_attributes
        need(not attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT, "reparse fixture ancestry")


def set_owner(path, sid):
    subprocess.run(["icacls", str(path), "/setowner", f"*{sid}"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def private_dir(path, sid):
    # Only newly created own fixture directory. Protected ACL; no recursive
    # permission changes, no changes at its parent or existing workspace.
    ordinary_ancestors(path.parent)
    path.mkdir()
    ordinary_ancestors(path)
    subprocess.run(["icacls", str(path), "/grant:r", f"*{sid}:(OI)(CI)F",
                    "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["icacls", str(path), "/inheritance:r"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    set_owner(path, sid)


def run_owned(label, executable, args, fixture, env, expected_success):
    out, err = fixture / f"{label}.stdout", fixture / f"{label}.stderr"
    start = time.monotonic()
    limit = 1024 * 1024
    issues = []
    raw_totals = {}
    def drain(name, source, destination):
        total = stored = 0
        writable = True
        try:
            with source:
                while data := source.read(65536):
                    total += len(data)
                    keep = data[:max(0, limit - stored)]
                    if keep and writable:
                        try:
                            destination.write(keep)
                            stored += len(keep)
                        except OSError:
                            issues.append(name + "-write")
                            writable = False
        except OSError:
            issues.append(name + "-read")
        raw_totals[name] = {"total": total, "stored": stored}
        if total != stored:
            issues.append(name + "-truncated")
    # Fixed raw files exist before child launch. No force/timeout kill/retry.
    with out.open("xb") as stdout, err.open("xb") as stderr:
        child = subprocess.Popen([str(executable), *args], cwd=fixture, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        threads = [threading.Thread(target=drain, args=("stdout", child.stdout, stdout)),
                   threading.Thread(target=drain, args=("stderr", child.stderr, stderr))]
        for worker in threads:
            worker.start()
        try:
            new_json(fixture / f"{label}.start.json", {"pid": child.pid, "args": args})
        except OSError:
            issues.append("start-receipt")
        code = child.wait()
        for worker in threads:
            worker.join()
        for name, stream in (("stdout", stdout), ("stderr", stderr)):
            try:
                stream.flush()
                os.fsync(stream.fileno())
            except OSError:
                issues.append(name + "-flush")
    terminal = {"pid": child.pid, "natural": True, "exit": code, "issues": issues,
                "raw_totals": raw_totals, "seconds": time.monotonic() - start,
                "stdout": {"bytes": out.stat().st_size, "sha256": file_sha(out)},
                "stderr": {"bytes": err.stat().st_size, "sha256": file_sha(err)}}
    new_json(fixture / f"{label}.terminal.json", terminal)
    need(not issues, f"{label}: retained child evidence HOLD; no replay")
    need((code == 0) == expected_success, f"{label}: unexpected natural status")
    return out.read_text(encoding="utf-8")


def json_line(text, prefix=""):
    matching = [line[len(prefix):] for line in text.splitlines()
                if line.startswith(prefix) and line[len(prefix):].startswith("{")]
    need(len(matching) == 1, "exact one typed stdout response")
    return json.loads(matching[0])


def remote_read(s3, bucket, prefix):
    result = {}
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for entry in page.get("Contents", []):
            key = entry["Key"]
            need(key.startswith(prefix) and key not in result, "remote census duplicate/outside")
            need(len(result) < 32 and 0 < entry["Size"] <= 16 * 1024 * 1024,
                 "remote fixture extent")
            response = s3.get_object(Bucket=bucket, Key=key, IfMatch=entry["ETag"])
            with response["Body"] as stream:
                body = stream.read(entry["Size"] + 1)
            need(len(body) == entry["Size"] and response["ETag"] == entry["ETag"],
                 "remote physical exact read")
            result[key[len(prefix):]] = (entry["ETag"], body)
    return result


def sql_read(catalog, sources, source_ids):
    db = catalog / "ordinary-processor-catalog-v1.sqlite"
    need(db.is_file(), "missing dedicated processor catalog")
    need(not any(Path(str(db) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")),
         "catalog still has sidecars; no cold immutable read")
    before = file_sha(db)
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as conn:
        need(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)], "catalog corruption")
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        need(names == {"cs_processor_meta_v1", "cs_processor_pending_v1", "cs_processor_ack_v1"},
             "wrong dedicated catalog schema")
        meta = conn.execute("SELECT generation,owner_raw,owner_digest,policy_raw,policy_digest,split_raw,split_digest,selection_raw,selection_digest FROM cs_processor_meta_v1 WHERE slot=1").fetchall()
        need(len(meta) == 1 and meta[0][0] == 2, "host generation must be two")
        owner, policy, split, selection = [json.loads(meta[0][i]) for i in (1,3,5,7)]
        bindings = [meta[0][i] for i in (2,4,6,8)]
        need(all(re.fullmatch(r"[a-f0-9]{64}", d) for d in bindings)
             and owner["key_parameters"]["scheme"] == owner["key_parameters"]["key_version"] == 1
             and len(owner["key_parameters"]["salt"]) == 32 and any(owner["key_parameters"]["salt"])
             and policy["revision"] == split["revision"] == 1 and selection["mode"] == "only",
             "catalog exact persisted policy/owner shape")
        need(conn.execute("SELECT count(*) FROM cs_processor_pending_v1").fetchone() == (0,),
             "unknown pending processor attempt")
        rows = conn.execute("SELECT path,operation,row_raw,row_digest FROM cs_processor_ack_v1 ORDER BY path").fetchall()
    need(file_sha(db) == before, "cold catalog query changed bytes")
    wanted = {path.lower(): path for path in sources}
    need({r[0] for r in rows} == set(wanted) and len(rows) == 3, "three selected actual ACK rows")
    acks = {}
    for path, op, raw, digest in rows:
        ack = json.loads(raw)
        need(re.fullmatch(r"[a-f0-9]{64}", digest) is not None and ack["operation"] == op,
             "ACK identity invalid")
        candidate = ack["candidate"]
        need(candidate["relative"] == wanted[path] and candidate["size"] == len(sources[wanted[path]])
             and candidate["source_id"] == source_ids[wanted[path]]
             and re.fullmatch(r"[a-f0-9]{64}", candidate["hash"]) is not None,
             "ACK source identity/extent invalid")
        raw_plan = bytes(ack["plan_raw"])
        need(0 < len(raw_plan) <= 64 * 1024 and re.fullmatch(r"[a-f0-9]{64}", ack["plan_digest"]) is not None,
             "exact retained bounded plan")
        plan = json.loads(raw_plan)
        need(plan["operation"] == op and plan["repository_id"] == ack["repository_id"]
             and plan["layout"] == ack["layout"]
             and [plan[key] for key in ("owner_digest","policy_digest","split_digest","selection_digest")] == bindings
             and plan["policy_revision"] == ack["policy_revision"] == 1
             and plan["split_revision"] == ack["split_revision"] == 1
             and plan["prior_generation"] + 1 == ack["host_generation"]
             and plan["sources"].count(candidate) == 1, "exact retained ACK plan/candidate")
        receipt = json.loads(bytes(ack["receipt_raw"]))
        need(receipt["generation"] == 1, "remote generation must be one")
        acks[wanted[path]] = (ack, receipt)
    return acks, before


def physical_proof(remote, events, prefix, acks, small, large, catalog):
    a, b = sorted(small)
    pa, pr = acks[a]
    pb, pbr = acks[b]
    sa, sr = acks["Docs/Large.bin"]
    need(pa["operation"] == pb["operation"] and pr == pbr
         and pa["repository_id"] == pb["repository_id"]
         and pa["layout"] == pb["layout"] == "pack" and sa["layout"] == "split"
         and pa["plan_raw"] == pb["plan_raw"] and pa["plan_digest"] == pb["plan_digest"]
         and {x["relative"] for x in json.loads(bytes(pa["plan_raw"]))["sources"]} == set(small)
         and [x["relative"] for x in json.loads(bytes(sa["plan_raw"]))["sources"]] == ["Docs/Large.bin"]
         and pa["host_generation"] == pb["host_generation"] == 1
         and sa["host_generation"] == 2 and sa["operation"] != pa["operation"],
         "atomic Pack/group and Split ACK identity")
    need(pr["pack_count"] == 1 and pr["entry_count"] == 2 and not pr["held_singleton_paths"],
         "one Pack and two members")
    pack_heads = [key for key in remote if key.startswith("data-pack/") and key.endswith("/head")]
    split_heads = [key for key in remote if key.startswith("data-split/") and key.endswith("/head")]
    need(len(pack_heads) == len(split_heads) == 1, "one remote head per layout")
    pack_head, split_head = pack_heads[0], split_heads[0]
    pp, sp = pack_head[:-5], split_head[:-5]
    need(pp.endswith("/" + pa["repository_id"]) and sp.endswith("/" + sa["repository_id"]),
         "catalog/repository scope mismatch")
    ptag, pbody = remote[pack_head]
    stag, sbody = remote[split_head]
    ph, sh = json.loads(pbody), json.loads(sbody)
    need(ph["generation"] == sh["generation"] == 1
         and ph["predecessor_head_etag"] is None and sh["predecessor_head_etag"] is None,
         "unexpected successor")
    need(ptag == pr["head"]["etag"] and stag == sr["head_etag"]
         and ph["pack_etags"] == pr["pack_etags"] and ph["manifest"] == pr["head"]["manifest"]
         and sh["envelope_seal"] == sr["envelope_seal"], "remote current receipt mismatch")
    pack_id, pack_tag = next(iter(ph["pack_etags"].items()))
    pack_key = f"{pp}/packs/{pack_id}"
    seal = ph["manifest"]
    manifest_key = f"{pp}/generations/{seal['generation']:020}/{seal['digest']}"
    need(remote[manifest_key][0] == seal["etag"] and len(remote[manifest_key][1]) == seal["bytes"],
         "remote Pack immutable manifest pin")
    need(remote[pack_key][0] == pack_tag, "remote Pack object tag")
    # Raw unencrypted stored record is 0x01 + exact plaintext. Use the actual
    # provider Range requests made by the product's authenticated cold read;
    # independently extract those slices from the unchanged physical object.
    product_ranges = set()
    for event in events:
        if (event["phase"] == "processor" and event["method"] == "GET" and event["status"] == 206
                and event["key"] == prefix + pack_key and event["if_match"] == pack_tag):
            match = re.fullmatch(r"bytes=(\d+)-(\d+)", event["range"] or "")
            if match:
                lo, hi = map(int, match.groups())
                need(0 <= lo <= hi < len(remote[pack_key][1]), "Pack range out of bounds")
                product_ranges.add((lo, hi))
    slices = [remote[pack_key][1][lo:hi + 1] for lo, hi in product_ranges]
    for data in small.values():
        need(slices.count(b"\x01" + data) == 1, "actual Pack cold record bytes/range not independently recovered")
    env_seal = sh["envelope_seal"]
    env_key = f"{sp}/generations/{env_seal['generation']:020}/{env_seal['digest']}"
    need(remote[env_key][0] == env_seal["etag"] and len(remote[env_key][1]) == env_seal["bytes"],
         "remote Split envelope pin")
    envelope = json.loads(remote[env_key][1])
    need(envelope["generation"] == 1 and envelope["outcome"] == {"decision": "split", "data_parts": 2},
         "actual primary raw Split shape")
    chunks = []
    member_keys = set()
    for member in envelope["members"]:
        key = member["s3_key"]
        need(key.startswith(sp + "/proposals/") and key not in member_keys, "Split physical member scope")
        member_keys.add(key)
        etag, body = remote[key]
        need(etag == member["etag"] and len(body) == member["bytes"]
             and blake3(body).hexdigest() == member["blake3"].lower(), "Split member exact bytes")
        if member["role"] == "data_chunk":
            chunks.append((member["offset_in_wire"], body))
    chunks.sort()
    need(len(chunks) == 2 and chunks[0][0] == 0 and chunks[1][0] == len(chunks[0][1])
         and b"".join(body for _, body in chunks) == large, "independent Split chunk reconstruction")
    cold = catalog / ("session-split-" + sa["repository_id"]) / "ordinary-processor-cold.bin"
    need(cold.is_file() and cold.stat().st_size == len(large) and file_sha(cold) == sha(large),
         "actual product cold output differs")
    owner = ".cloudsync-direct/processor-v1/owner"
    probe = [key for key in remote if key.startswith(".cloudsync-direct/processor-v1/probe/")]
    need(len(probe) == 1, "one retained owned probe")
    need(set(remote) == {owner, probe[0], pack_head, pack_key, manifest_key, split_head, env_key} | member_keys,
         "remote exact namespace or no-raw-passthrough violated")
    return {"pack_sha256": sha(remote[pack_key][1]), "pack_record_sha256": sorted(sha(x) for x in small.values()),
            "split_reconstructed_sha256": sha(large), "split_cold_sha256": file_sha(cold),
            "product_pack_ranges": len(product_ranges), "remote_objects": len(remote)}


def verify_prior_partial(prior):
    # One exact historical owned fixture: its local enrollment and invalid
    # policy negative are already independently accepted. The earlier positive
    # attempt is RED with owner_create armed; do not adopt or replay its state.
    pins = {
        "moto-driver.start.json": ("FD0E547CB118764B60B745BA8A3FE716F42851BCC1399A1304BEC56DC1057BE0", 750),
        "moto-driver.terminal.json": ("E5C93AFB45673FC753C62A4387E965E4878581461317F5755CE94D1EDC8D9D49", 693),
        "moto-driver.stdout.raw": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "moto-driver.stderr.raw": ("5AC9194017BF1168B45C5DD6949E5B98D2B324CAF222C700FAC7EC6E3C6AF437", 981),
        "owned-fixture/enroll.start.json": ("D22E8B81D21115DE8E8507EE8EB8E17DE5AD087779299BF075B1CD230983BEAD", 370),
        "owned-fixture/enroll.terminal.json": ("83CF98E53799E0E26FCC7888056DD95BCE6BBD6A9A24A207202D209490864AEF", 479),
        "owned-fixture/enroll.stdout": ("414FFBC1E7A604A982B0BCB2F6E60C7A928A89E3C07BA49610F1B7EE39CD195A", 255),
        "owned-fixture/enroll.stderr": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/invalid-policy.start.json": ("0507C940D3D421708F4D6A5825564D58E48CEAA97416274F1E8CFFA7B6401D20", 782),
        "owned-fixture/invalid-policy.terminal.json": ("9C4BE05CE65C011B68E6358CD0E02AA9731B5D8865CE1A5C924988AD297DA7D3", 476),
        "owned-fixture/invalid-policy.stdout": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/invalid-policy.stderr": ("0250817D3FF5CEF1F1FA86925F3D8CCD138951891B44C6507D9BFBC3ED2D6A6C", 41),
        "owned-fixture/processor.start.json": ("3DF144CFF95F471B8F5E252A323516FE0FD2C29AED68EC0856C798F03A5FFED2", 778),
        "owned-fixture/processor.terminal.json": ("0FC510A0082392EE4A9D68B3A620A821EF297731875F9C48DD0B4A1315764655", 475),
        "owned-fixture/processor.stdout": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/processor.stderr": ("A4D13EDEEFF3B01B66A461284EB0878C07B5F8CFA749C6EF08506F1FCD03D3A2", 49),
        "owned-fixture/wire-events.json": ("C59CA5B67632117CF46DCC1D5B9FF1E0AFF22E51D49B4F96876F926510E85718", 460),
        "owned-fixture/journal/direct-s3-qualification-v1.intent": ("7041C49E1CAB9220CC3ED4901071AA66D80B0050A472903AC9ADCA531F32920D", 620),
        "owned-fixture/catalog/direct-s3-catalog-enrollment-v1.intent": ("8753BD05E83F165D30F6ED83694A5DB5227BD2D93443FB2ED24A8E0F023497DE", 271),
    }
    ordinary_ancestors(prior)
    for relative, (digest, extent) in pins.items():
        path = prior / relative
        ordinary_ancestors(path)
        need(path.is_file() and path.stat().st_size == extent and file_sha(path) == digest,
             "prior owned evidence drift")
    old = prior / "owned-fixture"
    need(not (old / "result.json").exists() and not (old / "reopen-denied.start.json").exists(),
         "prior RED fixture unexpected continuation")
    wire = json.loads((old / "wire-events.json").read_text(encoding="utf-8"))
    need(not wire["overflow"] and len(wire["events"]) == 2
         and {(e["phase"], e["method"], e["status"]) for e in wire["events"]}
         == {("setup", "PUT", 200), ("processor", "GET", 200)}, "prior retained wire scope")
    need((old / "invalid-policy.stderr").read_text(encoding="utf-8").strip()
         == "Error: invalid split threshold/part size", "prior exact negative reason")
    return {k: {"sha256": v[0], "bytes": v[1]} for k, v in pins.items()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--exe-sha256", required=True)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--root-go", required=True)
    parser.add_argument("--positive-only-after-verified-negative", type=Path)
    args = parser.parse_args()
    need(os.name == "nt" and args.root_go == "OWNED_DIRECT_S3_PROCESSOR_SCOPE_MOTO_ONCE",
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
    prior = args.positive_only_after_verified_negative
    prior_pins = None
    if prior is not None:
        prior = prior.absolute()
        need(prior.resolve(strict=True) == prior and prior != fixture and
             not prior.is_relative_to(fixture) and not fixture.is_relative_to(prior),
             "fresh fixture overlaps retained prior attempt")
        prior_pins = verify_prior_partial(prior)
    private_dir(fixture, sid)
    root, state, journal, catalog, temp = [fixture / n for n in ("root", "draft", "journal", "catalog", "temp")]
    for directory in (root, state, journal, catalog, temp):
        private_dir(directory, sid)
    # Distinct clear bytes that remain small enough for one immutable Pack.
    small = {"Docs/Small/a.txt": b"owned-pack-alpha-A\n" * 137,
             "Docs/Small/b.txt": b"owned-pack-beta-B!\n" * 179}
    large = (bytes(range(251)) * ((4194304 + 17 + 250) // 251))[:4194304 + 17]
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
                   "--processor-plan", str(plan)]
        master = secrets.token_hex(32)
        if prior_pins is None:
            # Deliberately invalid split policy must fail *before* grant creation,
            # without touching the reviewed draft or opening the provider.
            good_plan_hash = file_sha(plan)
            draft_before = {str(p.relative_to(state)): file_sha(p) for p in state.rglob("*") if p.is_file()}
            bad = json.loads(plan.read_text(encoding="utf-8"))
            bad["split_rules"][0]["setting"]["threshold_bytes"] = 1
            bad_plan = fixture / "bad-plan.json"
            new_json(bad_plan, bad)
            set_owner(bad_plan, sid)
            phase[0] = "invalid-policy"
            env["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"] = master
            run_owned("invalid-policy", exe, command[:-1] + [str(bad_plan)], fixture, env, False)
            env.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER", None)
            need("invalid split threshold/part size" in (fixture / "invalid-policy.stderr").read_text(encoding="utf-8"),
                 "invalid policy did not report exact pre-qualification reason")
            need(not any(e["phase"] == "invalid-policy" for e in events)
                 and not any(journal.iterdir()) and not any(catalog.iterdir()),
                 "invalid policy opened S3 or created qualification state")
            need(file_sha(plan) == good_plan_hash and
                 {str(p.relative_to(state)): file_sha(p) for p in state.rglob("*") if p.is_file()} == draft_before,
                 "invalid policy changed reviewed draft/plan")

        phase[0] = "processor"
        env["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"] = master
        summary = json_line(run_owned("processor", exe, command, fixture, env, True), "PROCESSOR SYNC ")
        env.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER", None)
        need(summary["scope"] == "owned_loopback_s3_fresh_once_raw_content"
             and summary["packed_files"] == 2 and summary["split_files"] == 1
             and set(summary["held_paths"]) == {"Docs/Solo/only.txt", "Docs/RawOff.txt"}
             and len(summary["held_paths"]) == 2 and summary["legacy_raw_fallback"] is False
             and summary["ordinary_automatic"] is False and summary["restart_supported"] is False
             and summary["prepublication_reopen_verified"] is True,
             "typed actual scope or held paths mismatch")
        acks, db_before = sql_read(catalog, sources, source_ids)
        phase[0] = "readback"
        remote = remote_read(s3, bucket, prefix)
        proof = physical_proof(remote, events, prefix, acks, small, large, catalog)
        heads_put = [e for e in events if e["phase"] == "processor" and e["method"] == "PUT"
                     and e["key"].endswith("/head")]
        need(len(heads_put) == 2 and all(e["status"] == 200 and e["if_none_match"] == "*"
                                       and e["if_match"] is None for e in heads_put),
             "expected-absent head CAS wire proof")
        # A second invocation is an explicit rejection case, not replay of
        # an unknown/failed publication. No new active scope or state directory.
        phase[0] = "reopen-denied"
        env["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"] = master
        run_owned("reopen-denied", exe, command, fixture, env, False)
        env.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER", None)
        denied = (fixture / "reopen-denied.stderr").read_text(encoding="utf-8")
        need("enrollment contains unknown/recovery files; retained" in denied,
             "unsupported restart did not report exact occupied retained catalog")
        need(not any(e["phase"] == "reopen-denied" for e in events),
             "unsupported restart unexpectedly contacted S3")
        phase[0] = "final-readback"
        need(remote_read(s3, bucket, prefix) == remote, "remote bytes changed after reopen denial")
        need(sql_read(catalog, sources, source_ids)[1] == db_before, "catalog changed after reopen denial")
        for path, data in (sources | retained).items():
            need(physical_id(root / Path(path)) == source_ids[path] and file_sha(root / Path(path)) == sha(data),
                 "local fixture identity/content altered")
        if prior_pins is not None:
            need(verify_prior_partial(prior) == prior_pins, "retained prior evidence changed")
        need(not overflow[0] and file_sha(exe) == args.exe_sha256.upper(), "audit/producer drift")
        outcome = {"actual": True, "scope": summary, "physical": proof,
                 "host_generation": 2, "ack_rows": 3, "pending": 0, "reopen_denied": True,
                 "invalid_policy_prequalification_denied": prior_pins is None,
                 "prior_invalid_policy_prequalification_denied": prior_pins is not None,
                 "fresh_enrollment_prerequisite_only": prior_pins is not None,
                 "prior_partial_receipts": prior_pins,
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
