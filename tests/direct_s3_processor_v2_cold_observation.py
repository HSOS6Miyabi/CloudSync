"""Read-only observation helper for a future owned V2 Moto acceptance.

No CLI invocation, server creation, network operation, fixture mutation or
entry point. Caller supplies exact qualified V2 fixture helpers and captures
one bounded observation before/after a separately launched cold inspector.
"""
import os
import stat
from pathlib import Path

MAX_DIRS = 128
MAX_FILES = 256
MAX_LEAF_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024


def observe_local(roles, *, ordinary_ancestors, file_id, directory_id, file_sha):
    """Snapshot all known V2 local role trees, without following reparse points.

    Uses the accepted Windows no-recall attribute handle and digest helpers.
    The synthetic fixture is small: extents and total are capped, no tree
    outside explicit roles is traversed. An unknown role/path fails closed.
    """
    if set(roles) != {"root", "draft", "journal", "catalog", "physical"}:
        raise ValueError("exact V2 cold observation role census")
    roots = {role: Path(path).absolute() for role, path in roles.items()}
    for role, base in roots.items():
        ordinary_ancestors(base)
        if base.resolve(strict=True) != base or any(
                base == other or base.is_relative_to(other)
                for r, other in roots.items() if r != role):
            raise ValueError("V2 observation roots not independent canonical paths")
    census, files, dirs, total = {}, 0, 0, 0
    for role, base in sorted(roots.items()):
        stack = [base]
        while stack:
            here = stack.pop()
            ordinary_ancestors(here)
            dirs += 1
            if dirs > MAX_DIRS:
                raise ValueError("V2 observation directory bound")
            key = role + "/" + here.relative_to(base).as_posix()
            pre = directory_id(here)
            dir_mtime = here.stat().st_mtime_ns
            census[key] = {"kind": "dir", "fid": pre, "mtime_ns": dir_mtime}
            with os.scandir(here) as entries:
                for entry in entries:
                    child = Path(entry.path)
                    info = entry.stat(follow_symlinks=False)
                    attrs = info.st_file_attributes
                    if attrs & (stat.FILE_ATTRIBUTE_REPARSE_POINT | 0x1000 | 0x40000 | 0x400000):
                        raise ValueError("V2 observation nonordinary/nonresident child")
                    if stat.S_ISDIR(info.st_mode):
                        if len(stack) >= MAX_DIRS:
                            raise ValueError("V2 observation pending directory bound")
                        stack.append(child)
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        raise ValueError("V2 observation nonordinary leaf")
                    files += 1
                    total += info.st_size
                    if (files > MAX_FILES or info.st_size > MAX_LEAF_BYTES
                            or total > MAX_TOTAL_BYTES):
                        raise ValueError("V2 observation file/byte bound")
                    ordinary_ancestors(child)
                    fid = file_id(child)
                    digest = file_sha(child)
                    after = child.lstat()
                    if (file_id(child) != fid or after.st_size != info.st_size
                            or after.st_mtime_ns != info.st_mtime_ns):
                        raise ValueError("V2 observation leaf changed during read")
                    census[role + "/" + child.relative_to(base).as_posix()] = {
                        "kind": "file", "fid": fid, "bytes": info.st_size,
                        "mtime_ns": info.st_mtime_ns, "sha256": digest,
                    }
            if directory_id(here) != pre or here.stat().st_mtime_ns != dir_mtime:
                raise ValueError("V2 observation directory changed during census")
    return {"entries": census, "files": files, "dirs": dirs, "bytes": total}


def require_unchanged_local(before, after):
    """Require path census, FID, extent, mtime and SHA-256 equality."""
    if before != after:
        raise ValueError("V2 cold inspector changed local physical observation")


def require_read_only_wire(events, *, phase, bucket, prefix, observed_etags,
                           require_positive_body_keys=()):
    """Classify actual wire window only; does not make or replay any requests.

    observed_etags are independent pre-inspect owned-object observations keyed
    by full S3 key including prefix. Object body reads must carry matching
    If-Match; bucket LIST and HEAD are read-only metadata. A future product
    contract may further restrict exact method/condition/request counts.
    """
    if not phase or not prefix or not observed_etags:
        raise ValueError("V2 missing owned cold wire contract")
    selected = [e for e in events if e["phase"] == phase]
    if not selected or len(selected) > 10000:
        raise ValueError("V2 actual cold wire missing or unbounded")
    body_keys = set()
    counts = {"GET": 0, "HEAD": 0, "LIST": 0}
    for event in selected:
        method, key, status = event["method"], event["key"], event["status"]
        if method not in ("GET", "HEAD"):
            raise ValueError("V2 cold inspector attempted remote mutation")
        if key in ("/" + bucket, "/" + bucket + "/", ""):
            # The future wire recorder must capture only the non-secret query
            # list-type and prefix fields; do not retain authorization values.
            query = event.get("list_query")
            if (method != "GET" or status != 200 or not isinstance(query, dict)
                    or query.get("list-type") != "2"
                    or not isinstance(query.get("prefix"), str)
                    or not query["prefix"].startswith(prefix)):
                raise ValueError("V2 unexpected bucket metadata request")
            counts["LIST"] += 1
            continue
        if key not in observed_etags or not key.startswith(prefix):
            raise ValueError("V2 cold inspector accessed unbound object")
        if method == "GET":
            if event["if_match"] != observed_etags[key] or status not in (200, 206):
                raise ValueError("V2 cold body GET not exact conditional read")
            body_keys.add(key)
        elif status != 200:
            raise ValueError("V2 cold HEAD failed")
        counts[method] += 1
    if not set(require_positive_body_keys).issubset(body_keys):
        raise ValueError("V2 required current object bytes not read")
    return {"counts": counts, "body_keys": sorted(body_keys), "events": len(selected),
            "remote_mutations": 0}


def require_unchanged_remote(before, after):
    """Compare independently read complete S3 object census/body/tag pairs."""
    if before != after:
        raise ValueError("V2 cold inspector changed remote census, ETag or bytes")
