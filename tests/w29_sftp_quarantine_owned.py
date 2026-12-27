"""Narrow authenticated standard AsyncSSH SFTP v3 quarantine fixture.
Usage: python -I -B script.py exact-cli SHA256 product-source fresh-evidence-dir
No real endpoint, account, existing service, or OpenSSH/NAS acceptance claim.
"""
from pathlib import Path
import asyncssh, contextlib, datetime, hashlib, json, os, secrets, shutil, sqlite3, subprocess, sys, time, errno

exe=Path(sys.argv[1]).resolve(strict=True)
expected=sys.argv[2].lower()
source=sys.argv[3]
base=Path(sys.argv[4]).resolve()
assert len(sys.argv)==5 or (len(sys.argv)==6 and sys.argv[5]=="--collision-only")
modes=("collision",) if len(sys.argv)==6 else ("observe","collision")
server_script=Path(__file__).with_name("w29_sftp_controlled_server.py").resolve(strict=True)
def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()
assert sha(exe)==expected and len(source)==40 and all(c in "0123456789abcdef" for c in source)
base.mkdir(exist_ok=False)
win=Path(os.environ["SystemRoot"]).resolve(strict=True)
assert str(win).lower()==r"c:\windows"
env={"SystemRoot":str(win),"WINDIR":str(win),"SYSTEMDRIVE":"C:",
     "PATH":str(win/"System32")+";"+str(win),"NO_PROXY":"127.0.0.1,localhost",
     "no_proxy":"127.0.0.1,localhost","CLOUDSYNC_USN_ACCESS":"off","AWS_EC2_METADATA_DISABLED":"true"}
old=b"owned prior remote file"
neighbor=b"owned unrelated neighbor"
sentinel=b"owned quarantine collision sentinel"
def run_case(mode):
    scope=base/mode
    scope.mkdir(exist_ok=False)
    storage=scope/"remote"; outside=scope/"outside"; local=scope/"local"; state=scope/"state"
    for path in (storage,outside,local,scope/"temp",scope/"profile",scope/"profile/local",scope/"profile/roaming"):
        path.mkdir()
    (storage/"direct").mkdir()
    outside_sentinel=outside/"unrelated.txt"
    outside_sentinel.write_bytes(b"owned outside namespace guard")
    token=secrets.token_hex(16)
    user="fixture-"+token[:12]; password=secrets.token_urlsafe(24)
    case_env=dict(env,USERPROFILE=str(scope/"profile"),HOME=str(scope/"profile"),
        APPDATA=str(scope/"profile/roaming"),LOCALAPPDATA=str(scope/"profile/local"),
        TEMP=str(scope/"temp"),TMP=str(scope/"temp"),
        CS_W29_FIXTURE_USER=user,CS_W29_FIXTURE_PASSWORD=password)
    key=asyncssh.generate_private_key("ssh-rsa",key_size=2048)
    hostkey=scope/"hostkey"
    hostkey.write_bytes(key.export_private_key("openssh"))
    public=key.export_public_key("openssh").decode("ascii").strip().split()
    assert public[0]=="ssh-rsa" and len(public)>=2
    ready=scope/"ready.json"; control=scope/"control.json"; metrics=scope/"metrics.json"
    receipt={"mode":mode,"status":"HOLD","commands":[],"server_natural":False}
    server=None
    with (scope/"server.stdout.log").open("wb") as out,(scope/"server.stderr.log").open("wb") as err:
        try:
            server=subprocess.Popen([sys.executable,"-I","-B",str(server_script),
                "--port","0","--host-key",str(hostkey),"--user-env","CS_W29_FIXTURE_USER",
                "--pass-env","CS_W29_FIXTURE_PASSWORD","--storage-root",str(storage),
                "--outside-root",str(outside),"--metrics-file",str(metrics),"--ready-file",str(ready),
                "--control-file",str(control),"--extensions","all","--namespace-mode","standard",
                "--quarantine-mode",mode],env=case_env,cwd=scope,stdin=subprocess.DEVNULL,stdout=out,stderr=err)
            deadline=time.monotonic()+15
            while not ready.is_file():
                assert server.poll() is None and time.monotonic()<deadline,"owned server readiness failure"
                time.sleep(.08)
            ready_row=json.loads(ready.read_text())
            port=ready_row["port"]
            assert ready_row["pid"]==server.pid and isinstance(port,int) and 1024<=port<=65535
            known=scope/"known_hosts"
            known.write_text(f"[127.0.0.1]:{port} {public[0]} {public[1]}\n",encoding="ascii")
            cfg=scope/"storage.json"
            cfg.write_text(json.dumps(dict(backend="sftp",options=dict(endpoint=f"sftp://127.0.0.1:{port}",root="/direct",
                known_hosts=str(known)),credentials=dict(user="CS_W29_FIXTURE_USER",password="CS_W29_FIXTURE_PASSWORD"))))
            args=("direct","--root",local,"--state",state,"--storage",cfg,"--sync-bidirectional","--once")
            def invoke(tag,*extra,expected_exit=0):
                cp=subprocess.run([str(exe),*map(str,args),*extra],env=case_env,cwd=scope,capture_output=True,timeout=120)
                log=scope/(tag+".log");log.write_bytes(cp.stdout+b"\n--- STDERR ---\n"+cp.stderr)
                receipt["commands"].append(dict(tag=tag,exit=cp.returncode,sha256=sha(log)))
                assert cp.returncode==expected_exit,(tag,cp.returncode)
                return cp
            def state_snapshot():
                # Even mode=ro creates WAL/SHM for a WAL-mode database.
                # Read a private diagnostic copy, never the sync index
                # which a subsequent actual process must reopen.
                original=tuple(state/n for n in ("direct.db","direct.db-wal","direct.db-shm"))
                pin=lambda:{p.name:(p.stat().st_size,sha(p)) for p in original if p.is_file()}
                before=pin()
                snapshot=scope/"diagnostics"/secrets.token_hex(16)
                snapshot.mkdir(parents=True)
                for p in original[:2]:
                    if p.is_file(): shutil.copyfile(p,snapshot/p.name)
                with contextlib.closing(sqlite3.connect((snapshot/"direct.db").resolve().as_uri()+"?mode=ro",uri=True)) as db:
                    baseline=dict((r[0],tuple(r[1:])) for r in db.execute(
                        "SELECT path,size,digest,strong_etag FROM direct_bidirectional_baseline_v1"))
                    journal=db.execute("SELECT path,action,state,op_id FROM direct_bidirectional_journal_v1").fetchall()
                assert pin()==before,"diagnostic snapshot changed live index/sidecars"
                return baseline,journal
            target="delete-me.bin"; other="neighbor.bin"
            (local/target).write_bytes(old);(local/other).write_bytes(neighbor)
            invoke("initial","--initialize")
            files=storage/"direct"/"files"
            assert (files/target).read_bytes()==old and (files/other).read_bytes()==neighbor
            before,_=state_snapshot()
            assert target in before and other in before
            (local/target).unlink()
            invoke("delete","--delete-remote",expected_exit=0 if mode=="observe" else 1)
            after,journal=state_snapshot()
            rows=[r for r in journal if r[0]==target and r[1]=="DELETE_REMOTE"]
            assert len(rows)==1
            op=rows[0][3];assert len(op)==32 and all(c in "0123456789abcdef" for c in op)
            archive=files/f".cloudsync-upload-{op}-quarantine"
            assert not (local/target).exists()
            assert (files/other).read_bytes()==neighbor and after[other]==before[other]
            assert outside_sentinel.read_bytes()==b"owned outside namespace guard"
            mt=json.loads(metrics.read_text())
            events=mt.get("standard_rename_events",[])
            probe=[r for r in events if r["probe"]]
            actual=[r for r in events if r["quarantine"]]
            def occupied_rejection(event):
                specific=(event.get("error_type")=="SFTPFileAlreadyExists" or
                          (event.get("error_type")=="FileExistsError" and event.get("error_errno")==errno.EEXIST))
                return (event["result"]=="rejected" and specific and
                        event.get("source_before") is not None and event.get("destination_before") is not None and
                        event["source_before"]==event["source_after"] and
                        event["destination_before"]==event["destination_after"])
            assert any(r["new"].endswith("/occupied") and occupied_rejection(r) for r in probe)
            assert any(r["new"].endswith("/moved") and r["result"]=="success" for r in probe)
            assert len(actual)==1 and actual[0]["new"].endswith("/"+archive.name)
            assert "/direct/files/"+target not in mt.get("ordinary_unlink_paths",[])
            if mode=="observe":
                assert actual[0]["result"]=="success" and not actual[0]["collision_injected"]
                assert not (files/target).exists() and archive.read_bytes()==old
                assert rows[0][2]=="SETTLED" and target not in after
                receipt.update(quarantine_exact=True,prior_path_absent=True,neighbor_exact=True,settled=True)
            else:
                assert actual[0]["collision_injected"] and occupied_rejection(actual[0])
                assert (files/target).read_bytes()==old and archive.read_bytes()==sentinel
                assert rows[0][2]=="PENDING" and after[target]==before[target]
                invoke("reopen-held","--delete-remote")
                final,final_journal=state_snapshot()
                assert final[target]==before[target] and final[other]==before[other]
                assert (target,"DELETE_REMOTE","PENDING",op) in final_journal
                assert (files/target).read_bytes()==old and archive.read_bytes()==sentinel
                assert (files/other).read_bytes()==neighbor and (local/other).read_bytes()==neighbor
                assert outside_sentinel.read_bytes()==b"owned outside namespace guard"
                mt=json.loads(metrics.read_text())
                assert len([r for r in mt.get("standard_rename_events",[]) if r["quarantine"]])==1
                assert "/direct/files/"+target not in mt.get("ordinary_unlink_paths",[])
                receipt.update(collision_preserved=True,prior_exact=True,neighbor_exact=True,pending=True,no_replay=True)
            receipt["standard_rename_events"]=mt["standard_rename_events"]
            receipt["metrics_sha256"]=sha(metrics)
            receipt["status"]="PASS"
        except Exception as exc:
            receipt["error_type"]=type(exc).__name__
            receipt["error_detail"]=str(exc)[:512].replace(user,"<fixture-user>").replace(password,"<fixture-password>")
            raise
        finally:
            if server is not None:
                control.write_text('{"shutdown":true}')
                try:
                    receipt["server_exit"]=server.wait(timeout=10)
                    receipt["server_natural"]=receipt["server_exit"]==0
                except subprocess.TimeoutExpired:
                    server.kill();server.wait()
                    receipt["server_natural"]=False
            if receipt["status"]=="PASS" and not receipt["server_natural"]:
                receipt["status"]="HOLD_CLEANUP"
            if metrics.is_file():
                receipt["final_metrics_sha256"]=sha(metrics)
            (scope/"receipt.json").write_text(json.dumps(receipt,indent=2),encoding="utf-8")
    assert receipt["status"]=="PASS" and receipt["server_natural"]
    return dict(mode=mode,receipt_sha256=sha(scope/"receipt.json"),passed=True)

cases=[]
for mode in modes:
    try: cases.append(run_case(mode))
    except Exception as exc:
        cases.append(dict(mode=mode,passed=False,error_type=type(exc).__name__))
summary=dict(source=source,cli_sha256=sha(exe),server_sha256=sha(server_script),
    standard_server=f"AsyncSSH-{asyncssh.__version__}",cases=cases,
    passed=sum(c["passed"] for c in cases),total=len(modes),
    scope="authenticated isolated SFTP v3 controlled loopback, not OpenSSH or NAS",
    finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
assert sha(exe)==expected
(base/"receipt.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
print(json.dumps(summary))
sys.exit(0 if summary["passed"]==summary["total"] else 1)
