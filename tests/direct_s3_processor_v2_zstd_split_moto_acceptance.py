"""One explicit owned compression-only Zstd Split V2 standard S3 fixture.

Two separate negatives: measured compressed primary below threshold and encoder
raw-mode fallback refused before provider qualification. Positive: compressed
primary remains above threshold, two data chunks plus primary marker and one
plain sidecar, independent bounded stdlib decode and pinned official rclone
content-only local oracle. Independent current read-only child in same owned
server lifetime; no old raw/crypt replay, provider account or external mount.
"""
import argparse
import csv
import hashlib
from blake3 import blake3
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
POS_BYTES = 12 * MIB

RCLONE_SHA = "A85E45EA173C71FBA29698C784A2AF6173A3BAAFC522E67B409C3DE6C4AD80C7"
RCLONE_BYTES = 84426752
ROOT_GO = "OWNED_DIRECT_S3_PROCESSOR_V2_ZSTD_SPLIT_MOTO_ONCE"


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
need, sha, file_sha, new_json = fresh.need, fresh.sha, fresh.file_sha, fresh.new_json
private_dir, ordinary_ancestors, set_owner = fresh.private_dir, fresh.ordinary_ancestors, fresh.set_owner
physical_id, run_owned, json_line, remote_read = fresh.physical_id, fresh.run_owned, fresh.json_line, fresh.remote_read


def hx(value, n=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(n) + r"}", value) is not None


oracle_zstd = load_exact("_owned_v2_zstd_oracle", "direct_s3_processor_v2_zstd_oracle.py",
                       "2722E55A702A881CEC50267BF253E1955334374FED75BDAA229A7272B4C0E6CD")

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
    for path in (*roles.values(), temp, base / "stage"):
        private_dir(path, sid)
    source = roles["root"] / Path(logical)
    source.parent.mkdir(parents=True)
    new_bytes(source,data)
    neighbor = roles["root"] / "Outside" / "untouched.txt"
    neighbor.parent.mkdir()
    new_bytes(neighbor,b"excluded owned crypt fixture neighbor")
    storage, plan = base / "storage.json", base / "plan.json"
    new_json(storage, {"backend": "s3", "processor_family":"cloudsync", "options": {"endpoint": endpoint, "bucket": bucket,
              "root": "/" + prefix, "region": "us-east-1", "access_key_id": "fixture-access",
              "secret_access_key": "fixture-secret"}, "credentials": {}})
    new_json(plan, {"schema": 1, "selection": {"mode": "only", "value": ["Docs"]},
               "default": {"content_crypt": False, "name": "Plain", "compress": "Off", "pack": False,
                           "self_preview": False},
               "rules": [{"kind": "File", "path": logical, "patch": {"compress": "Zstd"}}],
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


def zstd_command(common, reviewed, roles, plan, stage):
    return ["direct", *common, "--once", "--processor-scope", reviewed,
            "--processor-journal-state", str(roles["journal"]), "--processor-catalog-state", str(roles["catalog"]),
            "--processor-plan", str(plan), "--processor-physical-state", str(roles["physical"]), "--processor-compression-split-zstd","--processor-compression-stage",str(stage)]


def sql_zstd(roles, logical, data, source_fid, summary):
    db = roles["catalog"] / "ordinary-processor-catalog-v2.sqlite"
    journal = roles["physical"] / "ordinary-processor-physical-v2.intent"
    need(not any(Path(str(db) + x).exists() for x in ("-journal", "-wal", "-shm")), "Zstd V2 no SQLite sidecars")
    db_pin = (physical_id(db), file_sha(db), db.stat().st_size)
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as conn:
        need(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)] and
             conn.execute("PRAGMA user_version").fetchone() == (2,) and conn.execute("PRAGMA application_id").fetchone() == (0x43535032,), "Zstd V2 exact SQLite role")
        need({r[0] for r in conn.execute("SELECT name FROM sqlite_schema WHERE type='table'")} ==
             {"cs_processor_meta_v2", "cs_processor_ack_v2", "cs_processor_pending_v2"}, "Zstd V2 schema")
        meta = conn.execute("SELECT admission_raw,admission_digest,generation,catalog_digest FROM cs_processor_meta_v2 WHERE slot=1").fetchall()
        rows = conn.execute("SELECT path,operation,row_raw,row_digest FROM cs_processor_ack_v2").fetchall()
        need(len(meta) == len(rows) == 1 and meta[0][2] == 1 and meta[0][3] == summary["catalog_digest"] and
             conn.execute("SELECT count(*) FROM cs_processor_pending_v2").fetchone() == (0,), "Zstd V2 final ACK1/pending0")
    need((physical_id(db), file_sha(db), db.stat().st_size) == db_pin, "crypt immutable DB changed")
    admission = json.loads(meta[0][0]); path, op, ack_raw, ack_digest = rows[0]
    ack = json.loads(ack_raw); plan = json.loads(bytes(ack["plan_raw"])); receipt = json.loads(bytes(ack["receipt_raw"]))
    candidate = ack["candidate"]; recipe = plan["zstd_split"]
    need(path == logical.lower() and ack["operation"] == plan["operation"] == op and hx(op) and hx(ack_digest)
         and plan["layout"] == "split" and plan["logical_scope"] == logical and plan["sources"] == [candidate]
         and candidate["relative"] == logical and candidate["source_id"] == source_fid and candidate["size"] == len(data) and hx(candidate["hash"])
         and plan["prior_generation"] == 0 and ack["host_generation"] == 1 and plan["admission_digest"] == meta[0][1]
         and recipe["scheme"] == "rclone_compress_zstd_primary_v1" and recipe["level"] == 6 and recipe["actual_mode"] == 4
         and recipe["wire_name"] == oracle_zstd.exact_wire_name(Path(logical).name,len(data))
         and THRESHOLD < recipe["wire_bytes"] < len(data) and recipe["primary_parts"] == 2
         and recipe["sidecar_name"] == Path(logical).name+".json" and 0 < recipe["sidecar_bytes"] <= 65536
         and hx(recipe["wire_blake3"]) and hx(recipe["sidecar_blake3"]) and "crypt_split" not in plan,
         "Zstd V2 exact optional wire recipe/ACK source")
    need(admission["db_fid"] == db_pin[0] and admission["root_fid"] == fresh.dir_fid(roles["root"])
         and admission["catalog_root_fid"] == fresh.dir_fid(roles["catalog"]) and admission["key_parameters"]["scheme"] == 1
         and admission["key_parameters"]["key_version"] == 1 and len(admission["key_parameters"]["salt"]) == 32,
         "Zstd V2 exact public admission scope")
    need(list(roles["physical"].iterdir())==[journal],"Zstd exact physical directory census")
    raw = journal.read_bytes(); chain = [json.loads(line) for line in raw.splitlines()]
    need(raw.endswith(b"\n") and len(raw) <= 8*1024*1024 and [r["phase"] for r in chain] ==
         ["qualified", "catalog_created", "session_planned", "session_created", "dispatch_armed", "publication_verified", "host_ack_committed"],
         "Zstd V2 exact physical phase sequence")
    jfid = physical_id(journal)
    for seq, row in enumerate(chain, 1):
        need(row["schema"] == 2 and row["sequence"] == seq and row["journal_id"] == jfid and hx(row["previous"]), "Zstd V2 physical row identity")
    armed, dispatch, publication = ack["armed"], ack["dispatch"], ack["publication"]
    def exact_ref(ref, seq):
        need(ref["journal_id"] == jfid and ref["sequence"] == seq and ref["digest"] == chain[seq]["previous"], "physical prefix reference link")
        return {"journal_id":jfid,"seq":seq,"digest":ref["digest"]}
    exact_ref(admission["catalog_created"], 2)
    planned = exact_ref(armed["planned"], 3); created = exact_ref(armed["created"], 4)
    dispatched = exact_ref(dispatch["witness"], 5); verified = exact_ref(publication["verified"], 6)
    scope = chain[2]["fact"]
    need(scope["operation"] == op and scope["plan_digest"] == ack["plan_digest"] and scope["repository_id"] == plan["repository_id"]
         and scope["kind"] == "split" and scope["logical"] == logical and scope["session_name"] == plan["expected_session_name"], "Zstd exact physical session scope")
    need(chain[3]["fact"]["planned"] == planned and chain[4]["fact"]["created"] == created and chain[5]["fact"]["dispatch"] == dispatched
         and chain[6]["fact"]["publication"] == verified and chain[6]["fact"]["catalog_digest"] == summary["catalog_digest"], "Zstd exact journal witness fact links")
    session = roles["catalog"] / plan["expected_session_name"]
    marker = roles["catalog"] / "direct-s3-catalog-enrollment-v1.intent"
    need({p.name for p in roles["catalog"].iterdir()}=={db.name,marker.name,session.name}
         and physical_id(marker)==admission["catalog_marker_fid"] and {p.name for p in session.iterdir()}=={"s3-data-split-journal","ordinary-processor-cold.bin"},"Zstd exact physical catalog/session census")
    need(fresh.dir_fid(session) == armed["session_fid"] == dispatch["session_fid"] == publication["session_fid"], "Zstd V2 exact held session FID")
    expected = ["s3-data-split-journal/" + x for x in ("active-split-intent.json","active-split-parts-receipt.json","active-split-head-receipt.json","latest-split-baseline.json")] + ["ordinary-processor-cold.bin"]
    need(dispatch["intent_relative_path"] == "s3-data-split-journal/v2-dispatch-intent.json" and
         [x["relative_path"] for x in publication["receipt_files"]] == expected, "Zstd V2 exact retained receipt role order")
    retained_journal = session / "s3-data-split-journal"
    need({p.name for p in retained_journal.iterdir()}=={"v2-dispatch-intent.json",*(Path(x).name for x in expected[:-1])},"Zstd exact retained journal census")
    need(chain[3]["fact"]["scope"]==scope and chain[4]["fact"]["scope"]==scope and chain[5]["fact"]["scope"]==scope and chain[6]["fact"]["scope"]==scope
         and chain[5]["fact"]["receipt_files"]==publication["receipt_files"] and chain[5]["fact"]["baseline_fid"]==publication["baseline_fid"]==publication["receipt_files"][3]["fid"]
         and chain[5]["fact"]["baseline_digest"]==publication["baseline_digest"]==publication["receipt_files"][3]["digest"],"Zstd exact publication and baseline witness facts")
    initial = session / dispatch["intent_relative_path"]
    need(physical_id(initial) == dispatch["intent_fid"] and initial.stat().st_size == dispatch["intent_bytes"], "Zstd V2 original intent FID/extent")
    for item in publication["receipt_files"]:
        f = session / Path(item["relative_path"]); need(physical_id(f) == item["fid"] and f.stat().st_size == item["bytes"] and hx(item["digest"]), "Zstd V2 retained receipt FID/extent")
    cold_file = session / "ordinary-processor-cold.bin"
    need(file_sha(cold_file) == sha(data) and cold_file.stat().st_size == len(data) and publication["receipt_files"][-1]["digest"] == candidate["hash"], "actual product cold decompressed output")
    need(receipt["generation"] == 1 and receipt["logical_name"] == Path(logical).name and receipt["logical_bytes"] == len(data)
         and receipt["logical_blake3"] == candidate["hash"] == blake3(data).hexdigest()
         and receipt["wire_bytes"] == recipe["wire_bytes"]
         and receipt["data_parts_count"] == 2 and receipt["outcome"] == {"decision":"split","data_parts":2}
         and receipt["sidecar_present"] is True, "Zstd V2 actual typed primary receipt")
    return admission, ack, plan, receipt


def remote_zstd(remote,receipt,plan,plaintext,previous_official=None):
    recipe=plan["zstd_split"]; wire_name=recipe["wire_name"]; sidecar_name=recipe["sidecar_name"]
    heads=[k for k in remote if k.startswith("data-split/") and k.endswith("/head")]
    need(len(heads)==1,"Zstd exact current Split head")
    head_key=heads[0];ns=head_key[:-5]
    need(ns.endswith("/"+plan["repository_id"]),"Zstd exact repository scope")
    etag,body=remote[head_key];head=json.loads(body)
    need(etag==receipt["head_etag"] and head["generation"]==1 and head["predecessor_head_etag"] is None and head["envelope_seal"]==receipt["envelope_seal"],"Zstd current head/receipt")
    seal=head["envelope_seal"];env_key=f"{ns}/generations/{seal['generation']:020}/{seal['digest']}"
    tag,body=remote[env_key];need(tag==seal["etag"] and len(body)==seal["bytes"],"Zstd envelope pin")
    env=json.loads(body);parts=[];marker=None;sidecar=None;keys=set()
    need(env["generation"]==1 and env["logical_bytes"]==len(plaintext) and env["wire_bytes"]==recipe["wire_bytes"] and env["outcome"]=={"decision":"split","data_parts":2},"Zstd actual primary outcome")
    for m in env["members"]:
        key=m["s3_key"];need(key.startswith(ns+"/proposals/") and key not in keys,"Zstd exact member path")
        keys.add(key);tag,body=remote[key]
        need(tag==m["etag"] and len(body)==m["bytes"] and blake3(body).hexdigest() == m["blake3"],"Zstd actual member bytes")
        if m["role"]=="data_chunk":
            parts.append((m["offset_in_wire"],m["index"],m["relative_path"],body))
        elif m["role"]=="commit_marker":
            need(marker is None and m["relative_path"]==wire_name,"Zstd primary marker role")
            marker=json.loads(body)
        elif m["role"]=="sidecar_plain":
            need(sidecar is None and m["relative_path"]==sidecar_name and len(body)==recipe["sidecar_bytes"] and m["blake3"]==recipe["sidecar_blake3"],"Zstd exact unsplit sidecar")
            sidecar=body
        else:
            raise RuntimeError("Zstd nonprimary/unknown role")
    parts.sort()
    need(len(parts)==2 and parts[0][:3]==(0,0,wire_name+".rclone_chunk.001") and parts[1][:3]==(THRESHOLD,1,wire_name+".rclone_chunk.002")
         and len(parts[0][3])==THRESHOLD and 0<len(parts[1][3])<=THRESHOLD and marker is not None and sidecar is not None,"Zstd primary chunks/marker/sidecar")
    wire=b"".join(p[3] for p in parts)
    need(len(wire)==recipe["wire_bytes"] and marker["size"]==len(wire) and marker["nchunks"]==2 and "md5" not in marker and "sha1" not in marker,"Zstd exact primary wire marker")
    owner=".cloudsync-direct/processor-v1/owner";probes=[k for k in remote if k.startswith(".cloudsync-direct/processor-v1/probe/")]
    need(len(probes)==1 and set(remote)=={owner,probes[0],head_key,env_key}|keys and len(remote)==8,"Zstd exact remote census")
    if previous_official is None:
        proof=oracle_zstd.verify_actual_zstd_pair(wire,sidecar,plaintext,wire_name=wire_name,metadata_name=sidecar_name,leaf=Path(plan["logical_scope"]).name)
    else:
        accepted=previous_official["proof"]
        need(len(wire)==6292733 and len(sidecar)==315 and len(plaintext)==accepted["plaintext_bytes"]
             and sha(wire)==accepted["wire_sha256"] and sha(sidecar)==accepted["sidecar_sha256"]
             and sha(plaintext)==accepted["plaintext_sha256"],"fresh positive pair differs from accepted official pair; HOLD before cold")
        proof={"exact_accepted_pair":True,"logical_bytes":len(plaintext),"wire_bytes":len(wire),"primary_parts":2,
               "logical_sha256":hashlib.sha256(plaintext).hexdigest(),"wire_sha256":hashlib.sha256(wire).hexdigest(),
               "sidecar_sha256":hashlib.sha256(sidecar).hexdigest(),"prior_official_replayed":False,"stdlib_replayed":False}
    return wire,sidecar,proof

def official_plaintext(exe,scratch,env,sid,wire,sidecar,recipe,logical,expected):
    private_dir(scratch,sid); pair=scratch/"pair";private_dir(pair,sid)
    new_bytes(pair/recipe["wire_name"],wire);new_bytes(pair/recipe["sidecar_name"],sidecar)
    config=scratch/"compress-only.conf"
    new_bytes(config,("[compressed]\ntype = compress\nremote = "+str(pair)+"\nmode = zstd\nlevel = -1\n").encode("utf-8"));set_owner(config,sid)
    child=subprocess.Popen([str(exe),"cat","compressed:"+Path(logical).name,"--config",str(config)],cwd=scratch,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    h=hashlib.sha256();count=0;err_len=0;read_ok=True
    def drain_err():
        nonlocal err_len,read_ok
        try:
            with child.stderr:
                while b:=child.stderr.read(65536):err_len+=len(b)
        except OSError:read_ok=False
    worker=threading.Thread(target=drain_err);worker.start()
    try:
        with child.stdout:
            while b:=child.stdout.read(65536):count+=len(b);h.update(b)
    except OSError:read_ok=False
    exit=child.wait();worker.join()
    terminal={"pid":child.pid,"natural":True,"exit":exit,"plaintext_bytes":count,"plaintext_sha256":h.hexdigest(),"stderr_bytes":err_len,
              "io_ok":read_ok,"rclone_sha256":RCLONE_SHA,"wire_sha256":sha(wire),"sidecar_sha256":sha(sidecar),"content_only_materialized_oracle":True,"direct_mount_claim":False}
    new_json(scratch/"rclone-cat.terminal.json",terminal)
    need(exit==0 and read_ok and err_len==0 and count==len(expected) and h.hexdigest()==hashlib.sha256(expected).hexdigest(),"independent official rclone Zstd plaintext HOLD")
    return terminal

def verify_prior_partial(prior):
    """Exact old actual partial: retain all prior named evidence, no replay."""
    pins = {
        "moto-driver.start.json": ("268586AD104BCAC2BE5F014468D6AC1988F961DD5BF129BD98894234AC5FB76C", 875),
        "moto-driver.terminal.json": ("B4AEC0D6E460A077974802ADBC839CEEF39FC236AFE2B2AF064A5D0D03D7E807", 690),
        "moto-driver.stdout.raw": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "moto-driver.stderr.raw": ("E789803C95C42CA32560DD069EF6FB47AF8F9057F9A595ABA2755AC7F1BEBDFF", 1266),
        "owned-fixture/wire-events.json": ("44830C4B1AB76017A124CF9FE4E4F91CF4634ACDABC43197A932F5D45E038133", 135399),
        "owned-fixture/positive/stage/ordinary-processor-zstd-primary-v2.bin": ("4D35F67A528B5E056D376413AE3DB548862C8485C5B8AC80658FBBCBDD393B5C", 6292733),
        "owned-fixture/positive/catalog/ordinary-processor-catalog-v2.sqlite": ("D4631424F85AF9F06C02314D1A07B4179813E440CBDB514C71B1251857A940A7", 28672),
        "owned-fixture/positive/physical/ordinary-processor-physical-v2.intent": ("6EAE9ED1D53AE8C82BD1F12EBA03612E8FAB0F045A3AF1F2D041967F76DDF3C2", 7923),
        "owned-fixture/below_threshold/enroll.start.json": ("508994D18CF927058B4EE4AF11CC1BEF34C1B4D8A90BE26CA333268C92345DAF", 412),
        "owned-fixture/below_threshold/enroll.terminal.json": ("0B9F2544C8C4DEC8B05B0B4481BB4C1F1A6C115B838660462FD1A4C07EFDA28E", 477),
        "owned-fixture/below_threshold/enroll.stdout": ("CA772CB5AD6288445F41D1C47C70042D499FCBEB2BB4F6233AB9D214BD1B5AE5", 255),
        "owned-fixture/below_threshold/enroll.stderr": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/below_threshold/negative.start.json": ("6AACA62618903A8ABFB474ACDAD02038843BDF36EC6F8DE7E90A0B5B15C52F24", 1162),
        "owned-fixture/below_threshold/negative.terminal.json": ("E93CF545916AD46BBFD812585F7D049E2074A57E8969E7BB418288D9F3D7ADAC", 475),
        "owned-fixture/below_threshold/negative.stdout": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/below_threshold/negative.stderr": ("E1738E7C6B8988E569A78CC1E8730FE41723D36CEE01A33523618875EA53E326", 71),
        "owned-fixture/below_threshold/before.json": ("39ADE4AE6E1044431156D1B9FEDCEB3CF128539F9E96BFDA6F2AD94EC695FB6C", 2621),
        "owned-fixture/below_threshold/after.json": ("39ADE4AE6E1044431156D1B9FEDCEB3CF128539F9E96BFDA6F2AD94EC695FB6C", 2621),
        "owned-fixture/raw_refusal/enroll.start.json": ("2277227471C8558677D8501EBA79466AC96E0CC85C57484AC5BB1AE7BEA5DEAA", 400),
        "owned-fixture/raw_refusal/enroll.terminal.json": ("931BF333F7C73DC122BD43D9B97454CD3D9D00CB4C08E48808DE247527DECC0A", 479),
        "owned-fixture/raw_refusal/enroll.stdout": ("79CD195567ADCCF103AC041D657D8BF12FBBD1AE3E708DE16CB21FF4874A10AC", 255),
        "owned-fixture/raw_refusal/enroll.stderr": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/raw_refusal/negative.start.json": ("D5323B71AE9F7376537F421AFDE36D229A58A685E18BD4451B851B256FEF090E", 1130),
        "owned-fixture/raw_refusal/negative.terminal.json": ("29238C7361F656FE63EB5E65900A296BB6539AC5805F69B954C651452F9E408A", 475),
        "owned-fixture/raw_refusal/negative.stdout": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/raw_refusal/negative.stderr": ("0423E80C7D453638358702D73D7EDCC636BA866C7BEAE22F802D907AB7780E55", 72),
        "owned-fixture/raw_refusal/before.json": ("128032B70491CD6856ABD8D5EC129CC71FEC3EC2F5F98EBE770599B9F27318F0", 2619),
        "owned-fixture/raw_refusal/after.json": ("128032B70491CD6856ABD8D5EC129CC71FEC3EC2F5F98EBE770599B9F27318F0", 2619),
        "owned-fixture/positive/enroll.start.json": ("9A6B05CDC5A9BD53432E3AE796B5AEE438161C07D03F9EBA79BA0C3A9412DAED", 391),
        "owned-fixture/positive/enroll.terminal.json": ("B0BF683683769AADAC250410C229464F22086493659B1AD5EFBA123F2D61676E", 478),
        "owned-fixture/positive/enroll.stdout": ("C3847CD64D74646CFB7BDBB2B159ACB3F5613AAEDCFBFF9A8D156DB9BC8A6E41", 255),
        "owned-fixture/positive/enroll.stderr": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
        "owned-fixture/positive/positive-processor.start.json": ("B6A54E7431CF9B84601566A790D350ECDDC7871B941E3AC4DF7CCCE53317BAAC", 1106),
        "owned-fixture/positive/positive-processor.terminal.json": ("541A881B882FC0B07558ED9BCF4B0E0133ADC993D41893179912E903C3AAE960", 477),
        "owned-fixture/positive/positive-processor.stdout": ("9001DF00140786C6916209D938C5031D52B6B0BF17DFA0F94A3DC53885C44C2E", 469),
        "owned-fixture/positive/positive-processor.stderr": ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", 0),
    }
    ordinary_ancestors(prior)
    for relative,(digest,extent) in pins.items():
        path=prior/relative
        ordinary_ancestors(path)
        need(path.is_file() and path.stat().st_size==extent and file_sha(path)==digest,
             "prior Zstd actual evidence drift")
    old=prior/"owned-fixture"
    driver=json.loads((prior/"moto-driver.terminal.json").read_text(encoding="utf-8"))
    need(driver["natural"] and driver["exit"]==1 and driver["pid"]==34932
         and not driver["controllerIssues"],"prior actual wrapper RED identity")
    wire=json.loads((old/"wire-events.json").read_text(encoding="utf-8"))
    need(not wire["overflow"] and len(wire["events"])==412,"prior actual wire retained")
    for label,reason,pid in (("below_threshold","v2 Zstd measured compressed primary below Split threshold; HOLD",11840),
                             ("raw_refusal","v2 Zstd encoder selected uncompressed mode; HOLD no raw fallback",22848)):
        base=old/label
        terminal=json.loads((base/"negative.terminal.json").read_text(encoding="utf-8"))
        need(terminal["natural"] and terminal["exit"]==1 and terminal["pid"]==pid and not terminal["issues"]
             and reason in (base/"negative.stderr").read_text(encoding="utf-8")
             and file_sha(base/"before.json")==file_sha(base/"after.json")
             and all(not list((base/n).iterdir()) for n in ("stage","journal","catalog","physical"))
             and not any(e["phase"] in (label+"-enroll",label+"-negative") for e in wire["events"]),
             "prior actual negative receipt and retained empty state")
    terminal=json.loads((old/"positive/positive-processor.terminal.json").read_text(encoding="utf-8"))
    need(terminal["natural"] and terminal["exit"]==0 and terminal["pid"]==28596 and not terminal["issues"]
         and not (old/"positive/zstd-cold-inspect.start.json").exists()
         and not (old/"positive/official-rclone").exists() and not (old/"result.json").exists(),
         "prior actual positive scope/no further oracle or inspect")
    return {k:{"sha256":v[0],"bytes":v[1]} for k,v in pins.items()}

def verify_prior_official(second, post):
    """Only previously executed receipts: no remote or reader invocation."""
    second_pins = {
        'moto-driver.start.json': ('888FADC099E52C2F6215C36EDB49168AE7955D97650DF9CCF67EBFC0511BCF83', 1000),
        'moto-driver.terminal.json': ('017CFC19A4552B173385FBF0715C6D6A9FC7622D04790B8D4AF26F8656C865E6', 711),
        'moto-driver.stdout.raw': ('E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855', 0),
        'moto-driver.stderr.raw': ('A69F4AF573A98DCA47E820C42EF1E469DAAC403910B2A93DB8FEED9BBD458EEE', 1259),
        'owned-fixture/wire-events.json': ('EAEDBABA1C345A35F65A58667CC300AE91575EB4A523FD71B656098C6CDD1FE8', 134743),
        'owned-fixture/positive/enroll.start.json': ('B46F1164214D1F8B8E9040B3D17029AA593D8FD8BC61F0AB50DD3F65D2248C99', 424),
        'owned-fixture/positive/enroll.terminal.json': ('4F6C71F04A9570C285CB6435C5D2D99286D684F53AD6C7BA4FD548DD0698BA5F', 477),
        'owned-fixture/positive/enroll.stdout': ('2EE03E9EC6DFA5AEF491C9480DF049CCAF51C531639D30E93ED8140A4165DE73', 255),
        'owned-fixture/positive/enroll.stderr': ('E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855', 0),
        'owned-fixture/positive/positive-processor.start.json': ('8B804D0F8A05B4B06F8714D7D5C1502BE77E4B7E34207290384AFD7C7B247176', 1194),
        'owned-fixture/positive/positive-processor.terminal.json': ('8E5F11445E1EB49C3A15C923F41AF8ADE9D4B2B9600E491111E51C951506BA7C', 477),
        'owned-fixture/positive/positive-processor.stdout': ('E046898F512EF9F217F01FC34D127039078EC37894B8482F00EB7023D1C12468', 469),
        'owned-fixture/positive/positive-processor.stderr': ('E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855', 0),
        'owned-fixture/positive/official-rclone/rclone-cat.terminal.json': ('293ED2EEF0EFF7449629E42532BA32897FBA62007871342084C6412CD014C061', 540),
        'owned-fixture/positive/official-rclone/compress-only.conf': ('2BB1DB699421DC2E7A41B4E6FBB51B682B48B95D8630B67D3982427D31477132', 158),
        'owned-fixture/positive/official-rclone/pair/Large.bin.AADAAAAAAAA.zst': ('4D35F67A528B5E056D376413AE3DB548862C8485C5B8AC80658FBBCBDD393B5C', 6292733),
        'owned-fixture/positive/official-rclone/pair/Large.bin.json': ('6A9AC23E4767E4090A9BA2033B0A4D03ECF505646B6C8A80EBAA39705B1C8453', 315),
        'owned-fixture/positive/root/Docs/Large.bin': ('3383EF4281072C01DB17CD1871A4111FFD49CCA110BFC978C88B920D547C3E33', 12582912),
        'owned-fixture/positive/stage/ordinary-processor-zstd-primary-v2.bin': ('4D35F67A528B5E056D376413AE3DB548862C8485C5B8AC80658FBBCBDD393B5C', 6292733),
        'owned-fixture/positive/catalog/ordinary-processor-catalog-v2.sqlite': ('893E37F0789B88B1D1285FBF5476B1C7FC982DA81A4C9FD54440DD199267E0A1', 28672),
        'owned-fixture/positive/physical/ordinary-processor-physical-v2.intent': ('F482A6E3D49B7312C66A1EA01CB87BFF6299025FA6647502DF2CE214F32C7555', 7924),
    }
    post_pins = {
        'post-only-rclone.py': ('F9A102ED73A92E7CC8629C5668A88FDB126E1934E04587FC9CC55BB8F48A8066', 5742),
        'plan.json': ('2D3AC302370C3698138C311395DBC8E09A25D076190AE1BE259EA8EE6EAAEA57', 3030),
        'claim.json': ('35967D883BEECDB9842B813BFEBD1072E693D034C6143875760B8623B4A3B8B7', 2851),
        'start.json': ('188EDE106C22261241757A743485F1E3F0E7B3331F2B7C018A35D890C5418E01', 68),
        'terminal.json': ('5FAA9B90B05FA35C95C4B51CB8BEF37DE7494193F697FE99944E1CC9698F2E89', 5980),
    }
    for base,pins in ((second,second_pins),(post,post_pins)):
        ordinary_ancestors(base)
        for relative,(digest,extent) in pins.items():
            path=base/relative
            ordinary_ancestors(path)
            need(path.is_file() and path.stat().st_size==extent and file_sha(path)==digest,"prior official/second-positive evidence drift")
    terminal=json.loads((post/"terminal.json").read_text(encoding="utf-8"))
    plan=json.loads((post/"plan.json").read_text(encoding="utf-8"))
    claim=json.loads((post/"claim.json").read_text(encoding="utf-8"))
    need(terminal["passed"] is True and terminal["natural_exit"]==0 and terminal["pid"]==31072 and terminal["stderr_bytes"]==0
         and terminal["issues"]==[] and terminal["unchanged"] is True and terminal["cold_not_run"] is True
         and terminal["plaintext_bytes"]==12582912 and terminal["plaintext_sha256"]=="3383EF4281072C01DB17CD1871A4111FFD49CCA110BFC978C88B920D547C3E33"
         and plan["level"]==-1 and plan["before"]==claim["before"]==terminal["before"]==terminal["after"],
         "exact historical official post-only PASS")
    old=second/"owned-fixture"/"positive"
    need(not (old/"zstd-cold-inspect.start.json").exists() and not (second/"owned-fixture"/"result.json").exists(),
         "prior cold must remain unrun")
    proof={"historical_only":True,"pid":terminal["pid"],"natural_exit":terminal["natural_exit"],
           "plaintext_bytes":terminal["plaintext_bytes"],"plaintext_sha256":terminal["plaintext_sha256"],
           "terminal_sha256":post_pins["terminal.json"][0],"wire_sha256":second_pins["owned-fixture/positive/official-rclone/pair/Large.bin.AADAAAAAAAA.zst"][0],
           "sidecar_sha256":second_pins["owned-fixture/positive/official-rclone/pair/Large.bin.json"][0]}
    return {"second":second_pins,"post":post_pins,"proof":proof}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path,required=True);parser.add_argument("--exe-sha256",required=True)
    parser.add_argument("--fixture-dir",type=Path,required=True);parser.add_argument("--rclone",type=Path,required=True);parser.add_argument("--root-go",required=True)
    parser.add_argument("--positive-only-after-verified-negatives",type=Path)
    parser.add_argument("--cold-only-after-verified-official",nargs=2,type=Path)
    args=parser.parse_args();need(os.name=="nt" and args.root_go==ROOT_GO,"explicit owned Zstd fixture GO required")
    exe=args.exe.resolve(strict=True);rclone=args.rclone.resolve(strict=True)
    ordinary_ancestors(exe);ordinary_ancestors(rclone)
    need(file_sha(exe)==args.exe_sha256.upper() and rclone.stat().st_size==RCLONE_BYTES and file_sha(rclone)==RCLONE_SHA,"exact frozen CLI/rclone producer pin")
    sid=next(csv.reader(subprocess.check_output(["whoami","/user","/fo","csv","/nh"],text=True).splitlines()))[-1]
    need(re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+",sid) is not None,"owned fixture SID")
    fixture=args.fixture_dir.absolute();need(fixture.parent.resolve(strict=True)==fixture.parent and not fixture.exists(),"fresh canonical fixture path");private_dir(fixture,sid)
    prior=args.positive_only_after_verified_negatives
    prior_pins=None
    if prior is not None:
        prior=prior.absolute()
        need(prior.resolve(strict=True)==prior and prior!=fixture and
             not prior.is_relative_to(fixture) and not fixture.is_relative_to(prior),
             "fresh continuation overlaps prior actual evidence")
        prior_pins=verify_prior_partial(prior)
    previous_official=None
    if args.cold_only_after_verified_official is not None:
        need(prior_pins is not None,"cold continuation requires verified prior negatives")
        second,post=(p.absolute() for p in args.cold_only_after_verified_official)
        need(all(p.resolve(strict=True)==p and p!=fixture and not p.is_relative_to(fixture) and not fixture.is_relative_to(p)
                 for p in (second,post)) and second!=post and prior not in (second,post),"distinct prior receipt roots")
        previous_official=verify_prior_official(second,post)
    nonce=secrets.token_hex(8);bucket="cs-owned-zstd-"+nonce
    phase=["setup"];events=[];lock=threading.Lock();overflow=[False];backend=create_backend_app("s3")
    # Real loopback request-time census, not a post-cleanup inference. The
    # previously materialized P6 part collection existed during each PUT.
    disk_census={"fixture":None,"member_put_samples":0,"forbidden":[],"errors":[]}
    def census_zstd_put():
        base=disk_census["fixture"]
        if base is None:return
        names=[];errors=[]
        for root,dirs,files in os.walk(base,followlinks=False,onerror=lambda err:errors.append(str(err))):
            for name in dirs+files:
                if name.startswith("cs-p6-split-stage-") or name.endswith(".part"):
                    names.append(str((Path(root)/name).relative_to(base)))
        with lock:
            disk_census["member_put_samples"]+=1
            disk_census["forbidden"].extend(names)
            disk_census["errors"].extend(errors)
    def audited(environ,start_response):
        kind=phase[0];path=urllib.parse.unquote(environ.get("PATH_INFO",""));key=path.removeprefix("/"+bucket+"/")
        query=urllib.parse.parse_qs(environ.get("QUERY_STRING",""),keep_blank_values=True)
        list_query={k:query[k][0] for k in ("list-type","prefix") if k in query and len(query[k])==1}
        def response(status,headers,exc_info=None):
            if kind=="positive-processor" and environ.get("REQUEST_METHOD")=="PUT":census_zstd_put()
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
        logical="Docs/Large.bin"; positive=fixture/"positive";pos_prefix="positive-"+nonce+"/"
        data=oracle_zstd.fixture_sources()
        master=secrets.token_hex(32)
        obs={"ordinary_ancestors":ordinary_ancestors,"file_id":physical_id,"directory_id":fresh.dir_fid,"file_sha":file_sha}
        negatives=[]
        if prior_pins is None:
            for label,diagnostic in (("below_threshold","v2 Zstd measured compressed primary below Split threshold; HOLD"),
                                     ("raw_refusal","v2 Zstd encoder selected uncompressed/unrepresentable mode; HOLD no raw fallback")):
                base=fixture/label; scoped=label.replace("_","-")+"-"+nonce+"/"
                nr,ns,nn,nc,np,ne=setup_scope(base,sid,endpoint,bucket,scoped,logical,data[label])
                phase[0]=label+"-enroll";nd=enroll(base,exe,nc,ne)
                before=cold.observe_local(nr,**obs);new_json(base/"before.json",before)
                stage=base/"stage";stage_fid=fresh.dir_fid(stage)
                phase[0]=label+"-negative";ne["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"]=master
                out=run_owned("negative",exe,zstd_command(nc,nd,nr,np,stage),base,ne,False)
                ne.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
                need(out=="" and diagnostic in (base/"negative.stderr").read_text(encoding="utf-8"),"exact Zstd prequalification HOLD reason")
                after=cold.observe_local(nr,**obs);new_json(base/"after.json",after);cold.require_unchanged_local(before,after)
                need(fresh.dir_fid(stage)==stage_fid and not list(stage.iterdir())
                     and all(not list(nr[n].iterdir()) for n in ("journal","catalog","physical"))
                     and not any(e["phase"] in (label+"-enroll",label+"-negative") for e in events),"negative no provider, state, or retained stage")
                phase[0]=label+"-readback";need(remote_read(s3,bucket,scoped)=={},"Zstd negative exact remote empty")
                negatives.append({"case":label,"logical_bytes":len(data[label]),"provider_events":0,"new_processor_state":False,"stage_empty":True})

        pos_data=data["positive"]
        pr,ps,pn,pc,pp,pe=setup_scope(positive,sid,endpoint,bucket,pos_prefix,logical,pos_data)
        source_fid=physical_id(ps);neighbor_fid=physical_id(pn);neighbor_sha=file_sha(pn)
        stage=positive/"stage";stage_fid=fresh.dir_fid(stage)
        phase[0]="positive-enroll";reviewed=enroll(positive,exe,pc,pe)
        phase[0]="positive-processor";pe["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"]=master
        disk_census["fixture"]=positive
        summary=json_line(run_owned("positive-processor",exe,zstd_command(pc,reviewed,pr,pp,stage),positive,pe,True),"PROCESSOR SYNC ")
        need(disk_census["member_put_samples"]>0 and not disk_census["forbidden"] and not disk_census["errors"],
             f"actual remote write-time local part-spool census: {disk_census}")
        pe.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
        need(summary["scope"]=="owned_loopback_s3_fresh_once_zstd_split_physical_v2" and summary["packed_files"]==0 and summary["split_files"]==1
             and summary["held_paths"]==[] and summary["host_generation"]==summary["ack_rows"]==1 and summary["content_crypt"] is False
             and summary["name_encryption"] is False and summary["compression"]=="zstd" and summary["physical_journal_ack_verified"] is True
             and summary["legacy_raw_fallback"] is False and summary["ordinary_automatic"] is False and summary["restart_supported"] is False
             and summary["prepublication_reopen_verified"] is False,"actual Zstd-only typed positive")
        admission,ack,plan,receipt=sql_zstd(pr,logical,pos_data,source_fid,summary)
        phase[0]="positive-readback";remote=remote_read(s3,bucket,pos_prefix);wire,sidecar,proof=remote_zstd(remote,receipt,plan,pos_data,previous_official)
        heads=[e for e in events if e["phase"]=="positive-processor" and e["method"]=="PUT" and e["key"].endswith("/head")]
        need(len(heads)==1 and heads[0]["status"]==200 and heads[0]["if_none_match"]=="*" and heads[0]["if_match"] is None,"Zstd exact first head CAS")
        staged=stage/"ordinary-processor-zstd-primary-v2.bin";need(list(stage.iterdir())==[staged] and fresh.dir_fid(stage)==stage_fid and file_sha(staged)==sha(wire),"actual retained compression scratch")
        stage_pin=(physical_id(staged),staged.stat().st_size,file_sha(staged),staged.stat().st_mtime_ns,stage.stat().st_mtime_ns)
        oracle=None
        if previous_official is None:
            oracle=official_plaintext(rclone,positive/"official-rclone",fixture_env(positive/"temp"),sid,wire,sidecar,plan["zstd_split"],logical,pos_data)
        local_before=cold.observe_local(pr,**obs);new_json(positive/"cold-before.json",local_before)
        phase[0]="zstd-cold-inspect";pe["CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER"]=master
        inspect=["direct-s3-processor-v2-inspect","--inspect",*pc,"--journal-state",str(pr["journal"]),"--catalog-state",str(pr["catalog"]),"--physical-state",str(pr["physical"]),"--scope-digest",reviewed]
        result=json_line(run_owned("zstd-cold-inspect",exe,inspect,positive,pe,True),"PROCESSOR INSPECT ");pe.pop("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER",None)
        need(result["scope"]=="owned_loopback_s3_existing_physical_v2_readonly" and result["host_generation"]==result["ack_rows"]==1 and result["packed_files"]==0 and result["split_files"]==1
             and result["verified_groups"]==result["verified_sources"]==result["final_head_rechecks"]==1 and result["remote_objects"]==8 and result["catalog_digest"]==summary["catalog_digest"]
             and result["read_only"] is True and result["no_replay"] is True and result["data_bearing_current_verified"] is True and result["cross_object_atomic_snapshot"] is False
             and result["current_observation_scope"]=="bounded_sequential_conditional_observations","actual Zstd readonly typed scope")
        need(len(result["rows"])==1,"Zstd readonly exact digest row count")
        expected={"layout":"split","relative_path":logical,"logical_id":ack["candidate"]["logical_id"],"source_fid":source_fid,"bytes":len(pos_data),"blake3":ack["candidate"]["hash"],
            "operation":ack["operation"],
            "repository_id":plan["repository_id"],"head_etag":receipt["head_etag"],"receipt_digest":ack["publication"]["receipt_digest"]}
        need(result["rows"][0]==expected,"Zstd readonly exact decompressed digest row")
        phase[0]="final-readback";remote_after=remote_read(s3,bucket,pos_prefix);cold.require_unchanged_remote(remote,remote_after)
        local_after=cold.observe_local(pr,**obs);new_json(positive/"cold-after.json",local_after);cold.require_unchanged_local(local_before,local_after)
        need(list(stage.iterdir())==[staged] and fresh.dir_fid(stage)==stage_fid and (physical_id(staged),staged.stat().st_size,file_sha(staged),staged.stat().st_mtime_ns,stage.stat().st_mtime_ns)==stage_pin,"Zstd scratch changed by read-only")
        tags={pos_prefix+k:v[0] for k,v in remote.items()};cold_wire=cold.require_read_only_wire(events,phase="zstd-cold-inspect",bucket=bucket,prefix=pos_prefix,observed_etags=tags,require_positive_body_keys=tags)
        need(physical_id(ps)==source_fid and file_sha(ps)==sha(pos_data) and physical_id(pn)==neighbor_fid and file_sha(pn)==neighbor_sha,"Zstd source/excluded neighbor untouched")
        need(not overflow[0] and file_sha(exe)==args.exe_sha256.upper() and file_sha(rclone)==RCLONE_SHA,"Zstd fixture audit/producer drift")
        if prior_pins is not None:
            need(verify_prior_partial(prior)==prior_pins,"prior partial actual evidence changed")
            need(not negatives and not any(e["phase"] in ("below_threshold-enroll","below_threshold-negative","raw_refusal-enroll","raw_refusal-negative") for e in events),
                 "prior negative replay")
        if previous_official is not None:
            need(verify_prior_official(second,post)==previous_official and oracle is None and not (positive/"official-rclone").exists(),
                 "historical official evidence drift or replay")
        outcome={"cold_only_after_verified_official":previous_official is not None,"prior_official":previous_official,"actual":True,"scope":summary,"negatives":negatives,"prior_negatives_verified":prior_pins is not None,"prior_partial_receipts":prior_pins,"fresh_positive_prerequisite_only":prior_pins is not None,"positive_compression":proof,"retained_stage":{"fid":stage_pin[0],"bytes":stage_pin[1],"sha256":stage_pin[2],"mtime_ns":stage_pin[3],"stage_dir_mtime_ns":stage_pin[4]},"first_head_if_none_match":True,"remote_put_local_part_census":{"samples":disk_census["member_put_samples"],"forbidden":disk_census["forbidden"],"errors":disk_census["errors"]},"official_rclone_content_oracle":oracle,"cold_receipt":result,"cold_wire":cold_wire,"remote_objects":len(remote),"no_remote_mutation_observed_cold":True,
            "no_local_mutation_observed_cold":True,"old_raw_crypt_cases_repeated":False,"real_provider":False,"ordinary_automatic":False,"full_OpenList_mount_claim":False,"wire_events":len(events)}
    finally:
        server.shutdown();worker.join();server.server_close();new_json(fixture/"wire-events.json",{"overflow":overflow[0],"events":events})
    out=fixture/"wire-events.json";outcome["wire_receipt"]={"sha256":file_sha(out),"bytes":out.stat().st_size};new_json(fixture/"result.json",outcome)


if __name__=="__main__":main()
