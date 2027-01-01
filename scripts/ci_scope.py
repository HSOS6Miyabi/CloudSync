#!/usr/bin/env python3
"""Choose the jobs of a ci.yml run and write them to GITHUB_OUTPUT.

Full tier: nightly, manual and signed runs. Everything runs.
Push tier: pushes and pull requests. Linux and Windows x64 always run, the other
platforms only when a change is specific to them. The full tier covers the rest.
"""
import json
import os
import re
import subprocess
import sys

DOCS = re.compile(r"docs/|[^/]+\.md$|(?!sdk/vendor/).*/[^/]+\.md$|LICENSE$")
# Rust patterns name files, not crates, so that code can move between crates.
# Inputs of windows/CMakeLists.txt and of the native tests.
DESKTOP = re.compile(
    r"(windows|native|tests/fixtures)/|tests/[^/]+\.(cpp|h)$|tests/windows-|Cargo\.toml$"
    r"|\.github/actions/configure-desktop/")
# Build flags, assembly and the code that differs by CPU in every build.
ARM64 = re.compile(
    r"(.*/)?(build|fiber|coop|[^/]*(simd|neon)[^/]*)\.rs$|\.cargo/|sdk/vendor/"
    r"|native/blake3/|native/[^/]+\.c$|.*\.(S|asm)$")
LARGE_FILE = re.compile(r".*/(large_file_|direct_processor_|p5_|rclone\.)[^/]*rs$")
MACOS = re.compile(r"(.*/)?build\.rs$|\.cargo/|sdk/vendor/")
ARM64_CODE = re.compile(r"aarch64|arm64|target_arch", re.I)
MACOS_CODE = re.compile(r"target_os *= *\"macos\"|target_vendor *= *\"apple\"")
SOURCES = (".rs", ".c", ".h", ".cpp")


def select(files, hunks, full):
    """Return the job outputs. `files` is None when the change is unknown."""
    everything = full or files is None
    files = files or []

    def touched(paths, code=None):
        return everything or any(
            paths.match(name) or (code and name.endswith(SOURCES) and code.search(hunks(name)))
            for name in files)

    code = everything or any(not DOCS.match(name) for name in files)
    systems = ["ubuntu-latest", "windows-latest"] if code else []
    arm64 = touched(ARM64, ARM64_CODE)
    if arm64:
        systems.append("windows-11-arm")
    if touched(MACOS, MACOS_CODE):
        systems.append("macos-latest")
    # The three parts compile different targets. managed is a slice of lib.
    core = [{"os": system, "part": part} for system in systems
            for part in ("lib", "managed", "integration", "wps")
            if part != "managed" or system.startswith("windows")]
    return {
        "full": full,
        "code": code,
        "core": core,
        "desktop": not full and touched(DESKTOP),
        "large_file": touched(LARGE_FILE),
    }


def git(*args):
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def tested_base(repo, branch):
    """Newest pushed commit whose run was not cancelled before the platform jobs.

    Comparing with the previous push would lose the changes of a cancelled run.
    """
    def api(path):
        return json.loads(subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout)

    runs = api(f"repos/{repo}/actions/workflows/ci.yml/runs?branch={branch}&event=push&status=completed&per_page=30")
    for run in runs["workflow_runs"]:
        if str(run["id"]) == os.environ.get("GITHUB_RUN_ID") or run["conclusion"] not in ("success", "failure"):
            continue
        jobs = api(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
        ran = any(job["name"].startswith("core") and job["conclusion"] in ("success", "failure") for job in jobs)
        ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", run["head_sha"], "HEAD"]).returncode == 0
        if ancestor and (run["conclusion"] == "success" or ran):
            return run["head_sha"]
    return None


def main():
    event = os.environ["GITHUB_EVENT_NAME"]
    # A signed release calls this workflow from a push, so the event is not enough.
    full = os.environ.get("SIGN_RELEASE") == "true" or event not in ("push", "pull_request")
    files, base = None, None
    if not full:
        if event == "pull_request":
            base = git("merge-base", os.environ["PR_BASE"], "HEAD").strip()
        else:
            base = tested_base(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REF_NAME"])
        if base:
            files = git("diff", "--name-only", "--no-renames", base, "HEAD").splitlines()
    result = select(files, lambda name: git("diff", "-U12", base, "HEAD", "--", name), full)
    print(f"compared with {base or 'nothing'}: {len(files or [])} files, {json.dumps(result)}", file=sys.stderr)
    for name, value in result.items():
        print(f"{name}={json.dumps(value)}")


if __name__ == "__main__":
    main()
