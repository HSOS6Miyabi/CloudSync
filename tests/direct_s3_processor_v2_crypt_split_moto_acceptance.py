"""One explicit owned content-only crypt Split V2 standard S3 fixture.

Negative: transformed wire exactly threshold, no provider qualification or
local processor state. Positive: smaller logical source crosses threshold only
because of rclone crypt, actual 2 primary chunks, one marker. Separate current
read-only child and independent pinned official rclone content-only plaintext
oracle in the same owned server lifetime. No old raw suite or provider accounts.
No real credentials, plaintext/key logs, fallback, GUI or external mount claim.
"""
import argparse
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse

import boto3
from botocore.config import Config
from moto.server import create_backend_app
from werkzeug.serving import make_server

sys.dont_write_bytecode = True
MIB = 1024 * 1024
THRESHOLD = 4 * MIB
POS_BYTES, NEG_BYTES = THRESHOLD - 1024, THRESHOLD - 1056
POS_WIRE, NEG_WIRE = THRESHOLD + 32, THRESHOLD
RCLONE_SHA = "A85E45EA173C71FBA29698C784A2AF6173A3BAAFC522E67B409C3DE6C4AD80C7"
RCLONE_BYTES = 84426752
ROOT_GO = "OWNED_DIRECT_S3_PROCESSOR_V2_CRYPT_SPLIT_MOTO_ONCE"


def load_exact(name, filename, expected):
    path = Path(__file__).with_name(filename)
    if hashlib.sha256(path.read_bytes()).hexdigest().upper() != expected:
        raise RuntimeError("exact owned helper source changed")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fresh = load_exact("_owned_v2_fresh", "direct_s3_processor_v2_fresh_moto_acceptance.py",
                   "BF9A2C1E1B8FB5895A79CEEE73684F377B953DD7E365CADE7A1AF31BB33BA729")
cold = load_exact("_owned_v2_cold_obs", "direct_s3_processor_v2_cold_observation.py",
                  "65630FD3F6BC0782A4E2B4FE9721A02C372A6455C5AF21E54FF90D6C1241F331")
need, sha, file_sha, new_json = fresh.need, fresh.sha, fresh.file_sha, fresh.new_json
private_dir, ordinary_ancestors, set_owner = fresh.private_dir, fresh.ordinary_ancestors, fresh.set_owner
physical_id, run_owned, json_line, remote_read = fresh.physical_id, fresh.run_owned, fresh.json_line, fresh.remote_read


def hx(value, n=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(n) + r"}", value) is not None


def encrypted_size(n):
    return 32 + n + 16 * ((n + 65535) // 65536)


def source_bytes(n, factor):
    block = bytes((i * factor) % 251 for i in range(251))
    return (block * ((n + len(block) - 1) // len(block)))[:n]


def new_bytes(path,data):
    with path.open("xb") as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())


def fixture_env(temp):
    env = {k: v for k, v in os.environ.items() if not
           k.upper().startswith(("AWS_", "CLOUDSYNC_", "CS_", "WPS_", "NWAFU_", "RCLONE_"))
           and not k.upper().endswith("_PROXY")}
    env.update({"TEMP": str(temp), "TMP": str(temp), "HOME": str(temp), "USERPROFILE": str(temp),
                "APPDATA": str(temp), "LOCALAPPDATA": str(temp), "CLOUDSYNC_USN_ACCESS": "off"})
    return env


def setup_scope(base, sid, endpoint, bucket, prefix, logical, data):
    private_dir(base, sid)
    roles = {name: base / name for name in ("root", "draft", "journal", "catalog", "physical")}
    temp = base / "temp"
    for path in (*roles.values(), temp):
        private_dir(path, sid)
    source = roles["root"] / Path(logical)
    source.parent.mkdir(parents=True)
    new_bytes(source,data)
    neighbor = roles["root"] / "Outside" / "untouched.txt"
    neighbor.parent.mkdir()
    new_bytes(neighbor,b"excluded owned crypt fixture neighbor")
    storage, plan = base / "storage.json", base / "plan.json"
    new_json(storage, {"backend": "s3", "options": {"endpoint": endpoint, "bucket": bucket,
              "root": "/" + prefix, "region": "us-east-1", "access_key_id": "fixture-access",
              "secret_access_key": "fixture-secret"}, "credentials": {}})
    new_json(plan, {"schema": 1, "selection": {"mode": "only", "value": ["Docs"]},
               "default": {"content_crypt": False, "name": "Plain", "compress": "Off", "pack": False,
                           "self_preview": False},
               "rules": [{"kind": "File", "path": logical, "patch": {"content_crypt": True}}],
               "split_rules": [{"kind": "File", "path": logical, "setting": {"mode": "configured",
                    "format": "rclone_simple_json", "threshold_bytes": THRESHOLD, "part_bytes": THRESHOLD}}]})
    set_owner(storage, sid)
    set_owner(plan, sid)
    common = ["--root", str(roles["root"]), "--state", str(roles["draft"]), "--storage", str(storage)]
    env = fixture_env(temp)
    return roles, source, neighbor, common, plan, env


def enroll(base, exe, common, env):
    d = json_line(run_owned("enroll", exe, ["direct-s3-catalog-enroll", *common, "--execute"], base, env, True))
    need(d["status"] == "local_draft_unqualified" and d["generation"] == d["catalog_rows"] == 0
         and not d["provider_qualified"] and not d["sync_active"] and not d["remote_mutations"]
         and hx(d["scope_digest"]), "crypt fixture exact local draft")
    return d["scope_digest"]


def crypt_command(common, reviewed, roles, plan):
    return ["direct", *common, "--once", "--processor-scope", reviewed,
            "--processor-journal-state", str(roles["journal"]), "--processor-catalog-state", str(roles["catalog"]),
            "--processor-plan", str(plan), "--processor-physical-state", str(roles["physical"]), "--processor-content-crypt-split"]


def sql_crypt(roles, logical, data, source_fid, summary):
    db = roles["catalog"] / "ordinary-processor-catalog-v2.sqlite"
    journal = roles["physical"] / "ordinary-processor-physical-v2.intent"
    need(not any(Path(str(db) + x).exists() for x in ("-journal", "-wal", "-shm")), "crypt V2 no SQLite sidecars")
    db_pin = (physical_id(db), file_sha(db), db.stat().st_size)
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as conn:
        need(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)] and
             conn.execute("PRAGMA user_version").fetchone() == (2,) and conn.execute("PRAGMA application_id").fetchone() == (0x43535032,), "crypt V2 exact SQLite role")
        need({r[0] for r in conn.execute("SELECT name FROM sqlite_schema WHERE type='table'")} ==
             {"cs_processor_meta_v2", "cs_processor_ack_v2", "cs_processor_pending_v2"}, "crypt V2 schema")
        meta = conn.execute("SELECT admission_raw,admission_digest,generation,catalog_digest FROM cs_processor_meta_v2 WHERE slot=1").fetchall()
        rows = conn.execute("SELECT path,operation,row_raw,row_digest FROM cs_processor_ack_v2").fetchall()
        need(len(meta) == len(rows) == 1 and meta[0][2] == 1 and meta[0][3] == summary["catalog_digest"] and
             conn.execute("SELECT count(*) FROM cs_processor_pending_v2").fetchone() == (0,), "crypt V2 final ACK1/pending0")
    need((physical_id(db), file_sha(db), db.stat().st_size) == db_pin, "crypt immutable DB changed")
    admission = json.loads(meta[0][0]); path, op, ack_raw, ack_digest = rows[0]
    ack = json.loads(ack_raw); plan = json.loads(bytes(ack["plan_raw"])); receipt = json.loads(bytes(ack["receipt_raw"]))
    candidate = ack["candidate"]; recipe = plan["crypt_split"]
    need(path == logical.lower() and ack["operation"] == plan["operation"] == op and hx(op) and hx(ack_digest)
         and plan["layout"] == "split" and plan["logical_scope"] == logical and plan["sources"] == [candidate]
         and candidate["relative"] == logical and candidate["source_id"] == source_fid and candidate["size"] == len(data) and hx(candidate["hash"])
         and plan["prior_generation"] == 0 and ack["host_generation"] == 1 and plan["admission_digest"] == meta[0][1]
         and recipe == {"scheme":"rclone_content_crypt_v1","key_version":1,"wire_name":Path(logical).name+".bin","wire_bytes":POS_WIRE,"primary_parts":2},
         "crypt V2 exact optional wire recipe/ACK source")
    need(admission["db_fid"] == db_pin[0] and admission["root_fid"] == fresh.dir_fid(roles["root"])
         and admission["catalog_root_fid"] == fresh.dir_fid(roles["catalog"]) and admission["key_parameters"]["scheme"] == 1
         and admission["key_parameters"]["key_version"] == 1 and len(admission["key_parameters"]["salt"]) == 32,
         "crypt V2 exact public admission scope")
    need(list(roles["physical"].iterdir())==[journal],"crypt exact physical directory census")
    raw = journal.read_bytes(); chain = [json.loads(line) for line in raw.splitlines()]
    need(raw.endswith(b"\n") and len(raw) <= 8*1024*1024 and [r["phase"] for r in chain] ==
         ["qualified", "catalog_created", "session_planned", "session_created", "dispatch_armed", "publication_verified", "host_ack_committed"],
         "crypt V2 exact physical phase sequence")
    jfid = physical_id(journal)
    for seq, row in enumerate(chain, 1):
        need(row["schema"] == 2 and row["sequence"] == seq and row["journal_id"] == jfid and hx(row["previous"]), "crypt V2 physical row identity")
    armed, dispatch, publication = ack["armed"], ack["dispatch"], ack["publication"]
    def exact_ref(ref, seq):
        need(ref["journal_id"] == jfid and ref["sequence"] == seq and ref["digest"] == chain[seq]["previous"], "physical prefix reference link")
        return {"journal_id":jfid,"seq":seq,"digest":ref["digest"]}
    exact_ref(admission["catalog_created"], 2)
    planned = exact_ref(armed["planned"], 3); created = exact_ref(armed["created"], 4)
    dispatched = exact_ref(dispatch["witness"], 5); verified = exact_ref(publication["verified"], 6)
    scope = chain[2]["fact"]
    need(scope["operation"] == op and scope["plan_digest"] == ack["plan_digest"] and scope["repository_id"] == plan["repository_id"]
         and scope["kind"] == "split" and scope["logical"] == logical and scope["session_name"] == plan["expected_session_name"], "crypt exact physical session scope")
    need(chain[3]["fact"]["planned"] == planned and chain[4]["fact"]["created"] == created and chain[5]["fact"]["dispatch"] == dispatched
         and chain[6]["fact"]["publication"] == verified and chain[6]["fact"]["catalog_digest"] == summary["catalog_digest"], "crypt exact journal witness fact links")
    session = roles["catalog"] / plan["expected_session_name"]
    marker = roles["catalog"] / "direct-s3-catalog-enrollment-v1.intent"
    need({p.name for p in roles["catalog"].iterdir()}=={db.name,marker.name,session.name}
         and physical_id(marker)==admission["catalog_marker_fid"] and {p.name for p in session.iterdir()}=={"s3-data-split-journal","ordinary-processor-cold.bin"},"crypt exact physical catalog/session census")
    need(fresh.dir_fid(session) == armed["session_fid"] == dispatch["session_fid"] == publication["session_fid"], "crypt V2 exact held session FID")
    expected = ["s3-data-split-journal/" + x for x in ("active-split-intent.json","active-split-parts-receipt.json","active-split-head-receipt.json","latest-split-baseline.json")] + ["ordinary-processor-cold.bin"]
    need(dispatch["intent_relative_path"] == "s3-data-split-journal/v2-dispatch-intent.json" and
         [x["relative_path"] for x in publication["receipt_files"]] == expected, "crypt V2 exact retained receipt role order")
    retained_journal = session / "s3-data-split-journal"
    need({p.name for p in retained_journal.iterdir()}=={"v2-dispatch-intent.json",*(Path(x).name for x in expected[:-1])},"crypt exact retained journal census")
    need(chain[3]["fact"]["scope"]==scope and chain[4]["fact"]["scope"]==scope and chain[5]["fact"]["scope"]==scope and chain[6]["fact"]["scope"]==scope
         and chain[5]["fact"]["receipt_files"]==publication["receipt_files"] and chain[5]["fact"]["baseline_fid"]==publication["baseline_fid"]==publication["receipt_files"][3]["fid"]
         and chain[5]["fact"]["baseline_digest"]==publication["baseline_digest"]==publication["receipt_files"][3]["digest"],"crypt exact publication and baseline witness facts")
    initial = session / dispatch["intent_relative_path"]
    need(physical_id(initial) == dispatch["intent_fid"] and initial.stat().st_size == dispatch["intent_bytes"], "crypt V2 original intent FID/extent")
    for item in publication["receipt_files"]:
        f = session / Path(item["relative_path"]); need(physical_id(f) == item["fid"] and f.stat().st_size == item["bytes"] and hx(item["digest"]), "crypt V2 retained receipt FID/extent")
    cold_file = session / "ordinary-processor-cold.bin"
    need(file_sha(cold_file) == sha(data) and cold_file.stat().st_size == len(data) and publication["receipt_files"][-1]["digest"] == candidate["hash"], "actual product cold decrypted output")
    need(receipt["generation"] == 1 and receipt["logical_name"] == Path(logical).name and receipt["logical_bytes"] == len(data)
         and receipt["logical_blake3"] == candidate["hash"] and receipt["logical_sha256"] == hashlib.sha256(data).hexdigest()
         and receipt["logical_md5"] == hashlib.md5(data).hexdigest() and receipt["wire_bytes"] == POS_WIRE
         and receipt["data_parts_count"] == 2 and receipt["outcome"] == {"decision":"split","data_parts":2}
         and receipt["sidecar_present"] is False, "crypt V2 actual typed primary receipt")
    return admission, ack, plan, receipt


def remote_crypt(remote, receipt, plan):
    heads = [k for k in remote if k.startswith("data-split/") and k.endswith("/head")]
    need(len(heads) == 1, "crypt exact single Split head")
    head_key = heads[0]; ns = head_key[:-5]; binding_id = ns.split('/')[1]
    need(hx(binding_id) and ns.endswith("/"+plan["repository_id"]), "crypt exact remote repository scope")
    etag, raw_head = remote[head_key]; head = json.loads(raw_head)
    need(etag == receipt["head_etag"] and head["generation"] == 1 and head["predecessor_head_etag"] is None
         and head["envelope_seal"] == receipt["envelope_seal"], "crypt current remote head exact")
    seal = head["envelope_seal"]; env_key = f"{ns}/generations/{seal['generation']:020}/{seal['digest']}"
    tag, raw_env = remote[env_key]; need(tag == seal["etag"] and len(raw_env) == seal["bytes"], "crypt exact remote envelope")
    envelope = json.loads(raw_env); parts, marker, keys = [], None, set()
    need(envelope["generation"] == 1 and envelope["logical_bytes"] == POS_BYTES and envelope["wire_bytes"] == POS_WIRE
         and envelope["outcome"] == {"decision":"split","data_parts":2}, "crypt exact envelope geometry")
    for member in envelope["members"]:
        key = member["s3_key"]; need(key.startswith(ns+"/proposals/") and key not in keys, "crypt member namespace")
        keys.add(key); tag, body = remote[key]
        need(tag == member["etag"] and len(body) == member["bytes"] and hashlib.sha256(body).hexdigest() == member["sha256"], "crypt actual member exact extent/SHA")
        if member["role"] == "data_chunk": parts.append((member["offset_in_wire"], member["index"], member["relative_path"], body))
        elif member["role"] == "commit_marker":
            need(marker is None and member["relative_path"] == plan["crypt_split"]["wire_name"], "crypt exact commit marker role"); marker = json.loads(body)
        else: raise RuntimeError("crypt primary proof refuses sidecar/pass-through")
    parts.sort()
    wire_name=plan["crypt_split"]["wire_name"]
    need(len(parts)==2 and parts[0][:3]==(0,0,wire_name+".rclone_chunk.001") and parts[1][:3]==(THRESHOLD,1,wire_name+".rclone_chunk.002")
         and len(parts[0][3])==THRESHOLD and len(parts[1][3])==32 and marker is not None, "crypt actual primary 2 ciphertext chunks")
    wire=b"".join(p[3] for p in parts)
    need(len(wire)==POS_WIRE and wire.startswith(b"RCLONE\0\0") and marker["size"]==POS_WIRE and marker["nchunks"]==2
         and marker["md5"]==hashlib.md5(wire).hexdigest(), "crypt actual wire magic/marker digest")
    owner=".cloudsync-direct/processor-v1/owner"; probes=[k for k in remote if k.startswith(".cloudsync-direct/processor-v1/probe/")]
    need(len(probes)==1 and set(remote)=={owner,probes[0],head_key,env_key}|keys and len(remote)==7, "crypt exact remote census; no raw passthrough")
    return wire,binding_id,head_key


def rclone_obscure_stdin(exe, secret, scratch, env, label):
    # No secret in argv, config, JSON, stdout/stderr receipt. Only bounded
    # process-local obscured result is returned; unsupported stdin is HOLD.
    child=subprocess.Popen([str(exe),"obscure","-","--config",str(scratch/"empty.conf")],cwd=scratch,env=env,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    out=bytearray(); out_len=0; err_len=0; read_ok=True; write_ok=True
    def drain(stream,retain):
        nonlocal out_len,err_len,read_ok
        try:
            with stream:
                while chunk:=stream.read(4096):
                    if retain:
                        out_len+=len(chunk)
                        out.extend(chunk[:max(0,4096-len(out))])
                    else: err_len+=len(chunk)
        except OSError: read_ok=False
    readers=[threading.Thread(target=drain,args=(child.stdout,True)),threading.Thread(target=drain,args=(child.stderr,False))]
    for t in readers: t.start()
    try:
        with child.stdin: child.stdin.write((secret+"\n").encode())
    except OSError: write_ok=False
    exit=child.wait()
    for t in readers: t.join()
    new_json(scratch/f"{label}.terminal.json",{"pid":child.pid,"natural":True,"exit":exit,"stdout_bytes":out_len,"stderr_bytes":err_len,"io_ok":read_ok and write_ok})
    need(exit==0 and read_ok and write_ok and err_len==0 and 1<=out_len<=4096,"official rclone obscure stdin HOLD")
    result=out.decode("ascii").strip()
    need(re.fullmatch(r"[A-Za-z0-9_-]+",result) is not None,"official rclone obscured output shape HOLD")
    return result


def official_plaintext(exe, scratch, env, sid, wire, master, salt, logical, expected):
    private_dir(scratch,sid); wire_root=scratch/"wire";private_dir(wire_root,sid)
    wire_name=Path(logical).name+".bin";new_bytes(wire_root/wire_name,wire)
    new_bytes(scratch/"empty.conf",b"")
    config=scratch/"content-only.conf"
    new_bytes(config,("[cipher]\ntype = crypt\nremote = "+str(wire_root)+"\nfilename_encryption = off\ndirectory_name_encryption = false\n").encode("utf-8"))
    set_owner(config,sid)
    encrypted_password=rclone_obscure_stdin(exe,master,scratch,env,"obscure-password")
    encrypted_salt=rclone_obscure_stdin(exe,salt,scratch,env,"obscure-salt")
    child_env={**env,"RCLONE_CONFIG_CIPHER_PASSWORD":encrypted_password,"RCLONE_CONFIG_CIPHER_PASSWORD2":encrypted_salt}
    child=subprocess.Popen([str(exe),"cat","cipher:"+Path(logical).name,"--config",str(config)],cwd=scratch,env=child_env,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    del child_env,encrypted_password,encrypted_salt
    h=hashlib.sha256(); count=0; err_len=0
    def drain_err():
        nonlocal err_len
        with child.stderr:
            while b:=child.stderr.read(65536): err_len+=len(b)
    worker=threading.Thread(target=drain_err);worker.start()
    with child.stdout:
        while b:=child.stdout.read(65536):
            count+=len(b);h.update(b)
    exit=child.wait();worker.join()
    terminal={"pid":child.pid,"natural":True,"exit":exit,"plaintext_bytes":count,"plaintext_sha256":h.hexdigest(),"stderr_bytes":err_len,
              "rclone_sha256":RCLONE_SHA,"wire_sha256":sha(wire),"content_only_materialized_oracle":True,"direct_mount_claim":False}
    new_json(scratch/"rclone-cat.terminal.json",terminal)
    need(exit==0 and err_len==0 and count==len(expected) and h.hexdigest()==hashlib.sha256(expected).hexdigest(), "independent official rclone plaintext oracle HOLD")
    return terminal


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path,required=True);parser.add_argument("--exe-sha256",required=True)
    parser.add_argument("--fixture-dir",type=Path,required=True);parser.add_argument("--rclone",type=Path,required=True);parser.add_argument("--root-go",required=True)
    args=parser.parse_args();need(os.name=="nt" and args.root_go==ROOT_GO,"explicit owned crypt fixture GO required")
    exe=args.exe.resolve(strict=True);rclone=args.rclone.resolve(strict=True)
    ordinary_ancestors(exe);ordinary_ancestors(rclone)
    need(file_sha(exe)==args.exe_sha256.upper() and rclone.stat().st_size==RCLONE_BYTES and file_sha(rclone)==RCLONE_SHA,"exact frozen CLI/rclone producer pin")
    sid=next(csv.reader(subprocess.check_output(["whoami","/user","/fo","csv","/nh"],text=True).splitlines()))[-1]
    need(re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+",sid) is not None,"owned fixture SID")
    fixture=args.fixture_dir.absolute();need(fixture.parent.resolve(strict=True)==fixture.parent and not fixture.exists(),"fresh canonical fixture path");private_dir(fixture,sid)
    need(encrypted_size(POS_BYTES)==POS_WIRE and encrypted_size(NEG_BYTES)==NEG_WIRE,"crypt boundary oracle extent")
    nonce=secrets.token_hex(8);bucket="cs-owned-crypt-"+nonce;neg_prefix="negative-"+nonce+"/";pos_prefix="positive-"+nonce+"/"
    phase=["setup"];events=[];lock=threading.Lock();overflow=[False];backend=create_backend_app("s3")
    def audited(environ,start_response):
        kind=phase[0];path=urllib.parse.unquote(environ.get("PATH_INFO",""));key=path.removeprefix("/"+bucket+"/")
        query=urllib.parse.parse_qs(environ.get("QUERY_STRING",""),keep_blank_values=True)
        list_query={k:query[k][0] for k in ("list-type","prefix") if k in query and len(query[k])==1}
        def response(status,headers,exc_info=None):
            with lock:
                if len(events)>=12000:overflow[0]=True
                else:events.append({"phase":kind,"method":environ.get("REQUEST_METHOD",""),"key":key,"status":int(status.split()[0]),
                    "if_match":environ.get("HTTP_IF_MATCH"),"if_none_match":environ.get("HTTP_IF_NONE_MATCH"),"range":environ.get("HTTP_RANGE"),"list_query":list_query})
            return start_response(status,headers,exc_info)
        return backend(environ,response)
    server=make_server("127.0.0.1",0,audited,threaded=True,request_handler=fresh.Quiet);worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    endpoint=f"http://127.0.0.1:{server.server_port}"
    try:
        s3=boto3.client("s3",endpoint_url=endpoint,region_name="us-east-1",aws_access_key_id="fixture-access",aws_secret_access_key="fixture-secret",
            config=Config(s3={"addressing_style":"path"},proxies={},retries={"max_attempts":0},connect_timeout=5,read_timeout=15));s3.create_bucket(Bucket=bucket)
        logical="Docs/Large.bin";negative=fixture/"negative";positive=fixture/"positive"
        neg_data=source_bytes(NEG_BYTES,5);pos_data=source_bytes(POS_BYTES,7)
        nr,ns,nn,nc,np,ne=setup_scope(negative,sid,endpoint,bucket,neg_prefix,logical,neg_data)
        pr,ps,pn,pc,pp,pe=setup_scope(positive,sid,endpoint,bucket,pos_prefix,logical,pos_data)
        obs={"ordinary_ancestors":ordinary_ancestors,"file_id":physical_id,"directory_id":fresh.dir_fid,"file_sha":file_sha}
        master=secrets.token_hex(32)
        inputs={p:file_sha(p) for p in (np,pp,negative/"storage.json",positive/"storage.json")}
        phase[0]="negative-enroll";nd=enroll(negative,exe,nc,ne)
        before=cold.observe_local(nr,**obs);new_json(negative/"before.json",before)
        phase[0]="negative-threshold";ne["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"]=master
        out=run_owned("negative-threshold",exe,crypt_command(nc,nd,nr,np),negative,ne,False);ne.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
        need(out=="" and "no eligible processor layout; HOLD without provider qualification" in (negative/"negative-threshold.stderr").read_text(encoding="utf-8"),"exact transformed threshold HOLD reason")
        after=cold.observe_local(nr,**obs);new_json(negative/"after.json",after);cold.require_unchanged_local(before,after)
        need(all(not list(nr[n].iterdir()) for n in ("journal","catalog","physical")) and not any(e["phase"].startswith("negative-") for e in events), "negative no provider or new processor state")
        phase[0]="negative-readback";need(remote_read(s3,bucket,neg_prefix)=={},"negative exact remote empty")
        phase[0]="positive-enroll";reviewed=enroll(positive,exe,pc,pe);source_fid=physical_id(ps);neighbor_fid=physical_id(pn);neighbor_sha=file_sha(pn)
        phase[0]="positive-processor";pe["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"]=master
        summary=json_line(run_owned("positive-processor",exe,crypt_command(pc,reviewed,pr,pp),positive,pe,True),"PROCESSOR SYNC ");pe.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
        need(summary["scope"]=="owned_loopback_s3_fresh_once_content_crypt_split_physical_v2" and summary["packed_files"]==0 and summary["split_files"]==1
             and summary["held_paths"]==[] and summary["host_generation"]==summary["ack_rows"]==1 and summary["content_crypt"] is True
             and summary["name_encryption"] is False and summary["compression"] is False and summary["physical_journal_ack_verified"] is True
             and summary["legacy_raw_fallback"] is False and summary["ordinary_automatic"] is False and summary["restart_supported"] is False,"actual crypt-only typed positive")
        admission,ack,plan,receipt=sql_crypt(pr,logical,pos_data,source_fid,summary)
        phase[0]="positive-readback";remote=remote_read(s3,bucket,pos_prefix);wire,binding_id,head_key=remote_crypt(remote,receipt,plan)
        puts=[e for e in events if e["phase"]=="positive-processor" and e["method"]=="PUT" and e["key"]==pos_prefix+head_key]
        need(len(puts)==1 and puts[0]["status"]==200 and puts[0]["if_none_match"]=="*" and puts[0]["if_match"] is None,"crypt actual absent head CAS")
        salt="CloudSync/direct-physical-v2/content-crypt/v1/salt/"+bytes(admission["key_parameters"]["salt"]).hex()+"/binding/"+binding_id+"/key/1"
        oracle=official_plaintext(rclone,positive/"official-rclone",fixture_env(positive/"temp"),sid,wire,master,salt,logical,pos_data)
        local_before=cold.observe_local(pr,**obs);new_json(positive/"cold-before.json",local_before)
        phase[0]="crypt-cold-inspect";pe["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"]=master
        inspect=["direct-s3-processor-v2-inspect","--inspect",*pc,"--journal-state",str(pr["journal"]),"--catalog-state",str(pr["catalog"]),"--physical-state",str(pr["physical"]),"--scope-digest",reviewed]
        result=json_line(run_owned("crypt-cold-inspect",exe,inspect,positive,pe,True),"PROCESSOR INSPECT ");pe.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
        need(result["scope"]=="owned_loopback_s3_existing_physical_v2_readonly" and result["host_generation"]==result["ack_rows"]==1 and result["packed_files"]==0 and result["split_files"]==1
             and result["verified_groups"]==result["verified_sources"]==result["final_head_rechecks"]==1 and result["remote_objects"]==7 and result["catalog_digest"]==summary["catalog_digest"]
             and result["read_only"] is True and result["no_replay"] is True and result["data_bearing_current_verified"] is True and result["cross_object_atomic_snapshot"] is False
             and result["current_observation_scope"]=="bounded_sequential_conditional_observations","actual crypt readonly typed scope")
        need(len(result["rows"])==1,"crypt readonly exact digest row count");row=result["rows"][0]
        expected={"layout":"split","relative_path":logical,"logical_id":ack["candidate"]["logical_id"],"source_fid":source_fid,"bytes":POS_BYTES,"blake3":ack["candidate"]["hash"],
            "sha256":hashlib.sha256(pos_data).hexdigest(),"md5":hashlib.md5(pos_data).hexdigest(),"sha1":hashlib.sha1(pos_data).hexdigest(),"operation":ack["operation"],
            "repository_id":plan["repository_id"],"head_etag":receipt["head_etag"],"receipt_digest":ack["publication"]["receipt_digest"]}
        need(row==expected,"crypt readonly exact decrypted digest row")
        phase[0]="final-readback";remote_after=remote_read(s3,bucket,pos_prefix);cold.require_unchanged_remote(remote,remote_after)
        local_after=cold.observe_local(pr,**obs);new_json(positive/"cold-after.json",local_after);cold.require_unchanged_local(local_before,local_after)
        tags={pos_prefix+k:v[0] for k,v in remote.items()};cold_wire=cold.require_read_only_wire(events,phase="crypt-cold-inspect",bucket=bucket,prefix=pos_prefix,observed_etags=tags,require_positive_body_keys=tags)
        need(physical_id(ps)==source_fid and file_sha(ps)==sha(pos_data) and physical_id(pn)==neighbor_fid and file_sha(pn)==neighbor_sha,"crypt source/excluded neighbor untouched")
        need(not overflow[0] and file_sha(exe)==args.exe_sha256.upper() and file_sha(rclone)==RCLONE_SHA
             and all(file_sha(p)==h for p,h in inputs.items()),"crypt fixture audit/producer/explicit input drift")
        outcome={"actual":True,"scope":summary,"threshold_negative":{"logical_bytes":NEG_BYTES,"ciphertext_bytes":NEG_WIRE,"provider_events":0,"new_processor_state":False},
            "positive_ciphertext":{"logical_bytes":POS_BYTES,"ciphertext_bytes":POS_WIRE,"primary_chunks":2,"marker_count":1,"ciphertext_sha256":sha(wire)},
            "official_rclone_content_oracle":oracle,"cold_receipt":result,"cold_wire":cold_wire,"remote_objects":len(remote),"no_remote_mutation_observed_cold":True,
            "no_local_mutation_observed_cold":True,"old_raw_cases_repeated":False,"real_provider":False,"ordinary_automatic":False,"full_OpenList_mount_claim":False,"wire_events":len(events)}
    finally:
        server.shutdown();worker.join();server.server_close();new_json(fixture/"wire-events.json",{"overflow":overflow[0],"events":events})
    out=fixture/"wire-events.json";outcome["wire_receipt"]={"sha256":file_sha(out),"bytes":out.stat().st_size};new_json(fixture/"result.json",outcome)


if __name__=="__main__":main()
