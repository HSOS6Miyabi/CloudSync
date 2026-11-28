"""Validate the exact source commit and version for a signed release."""
import argparse
import re
import subprocess
import tomllib
from pathlib import Path


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def plan(root, ref, sha):
    with (root / "Cargo.toml").open("rb") as stream:
        version = tomllib.load(stream)["package"]["version"]
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise ValueError("Release requires a stable three-part version")
    tag = "v" + version
    if ref not in ("refs/heads/main", f"refs/tags/{tag}"):
        raise ValueError("Release must run on main or the matching version tag")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise ValueError("Invalid source commit ID")
    target = git(root, "rev-parse", f"{sha}^{{commit}}")
    if git(root, "rev-parse", "HEAD^{commit}") != target:
        raise ValueError("Release checkout differs from the requested commit")
    if subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", target,
                       "refs/remotes/origin/main"], check=False).returncode != 0:
        raise ValueError("Release commit must be contained in main")
    tag_ref = f"refs/tags/{tag}"
    status = subprocess.run(["git", "-C", str(root), "show-ref", "--verify", "--quiet", tag_ref], check=False).returncode
    if status not in (0, 1):
        raise ValueError("Cannot inspect existing release tag")
    tag_target = git(root, "rev-parse", f"{tag_ref}^{{commit}}") if status == 0 else ""
    return {"tag": tag, "target": target, "tag_target": tag_target}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--ref", required=True)
    parser.add_argument("--sha", required=True)
    args = parser.parse_args()
    for key, value in plan(args.root, args.ref, args.sha).items():
        print(f"{key}={value}")


if __name__ == "__main__":
    main()
