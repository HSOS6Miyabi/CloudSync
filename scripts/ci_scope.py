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

DOCS = re.compile(r"docs/|[^/]+\.md$|(?!(?:sdk|crates)/vendor/).*/[^/]+\.md$|LICENSE$")
# Rust patterns name files, not crates, so that code can move between crates.
# Inputs of windows/CMakeLists.txt and of the native tests.
DESKTOP = re.compile(
    r"(windows|native|tests/fixtures)/|tests/[^/]+\.(cpp|h)$|tests/windows-"
    r"|\.github/actions/configure-desktop/")
# Build flags, assembly and the code that differs by CPU in every build. Of the
# vendored sources only those in sdk/ differ by system.
ARM64 = re.compile(
    r"(.*/)?(build|fiber|coop|[^/]*(simd|neon)[^/]*)\.rs$|\.cargo/|sdk/vendor/"
    r"|native/blake3/|native/[^/]+\.c$|.*\.(S|asm)$")
LARGE_FILE = re.compile(r".*/(large_file_|native_replacement|direct_processor_|p5_|rclone\.|restic\.)[^/]*rs$")
# transfer-io holds the file backend that macOS implements on its own.
MACOS = re.compile(r"(.*/)?(build|[^/]*macos[^/]*)\.rs$|(.*/)?transfer-io/src/|\.cargo/|sdk/vendor/")
# Programs in other languages that no Rust or desktop job builds, and the service
# that the mount helper talks to.
COMPONENTS = re.compile(r"(mount-helper|src/vfs_mount|sdk/java|sdk/captcha-yolo)/")
ARM64_CODE = re.compile(r"aarch64|arm64|target_arch", re.I)
VERSION = re.compile(r"^[-+]version *= ", re.M)
MACOS_CODE = re.compile(r"target_os *= *\"macos\"|target_vendor *= *\"apple\"")
SOURCES = (".rs", ".c", ".h", ".cpp")
# The step of the core and library-build jobs in ci.yml that builds their tests.
COMPILE = "Compile the test targets of this part"


def select(files, hunks, full, moved=()):
    """Return the job outputs. `files` is None when the change is unknown.

    `moved` names files without a change of their own. The platforms that always
    run and compile-check cover them, so they add no other platform.
    """
    everything = full or files is None
    files = files or []

    def touched(paths, code=None):
        return everything or any(
            paths.match(name) or (code and name.endswith(SOURCES) and code.search(hunks(name)))
            for name in files if name not in moved)

    code = everything or any(not DOCS.match(name) for name in files)
    systems = ["ubuntu-latest", "windows-latest"] if code else []
    arm64 = touched(ARM64, ARM64_CODE)
    if arm64:
        systems.append("windows-11-arm")
    if touched(MACOS, MACOS_CODE):
        systems.append("macos-latest")
    large_file = touched(LARGE_FILE)
    # Each part of core compiles other targets. The parts of library run one build.
    core = [{"os": system, "part": part} for system in systems
            for part in ("lib", "integration", "wps")
            if not (part == "lib" and system.startswith("windows") or part == "wps" and system == "macos-latest")]
    if "windows-latest" in systems:
        core.append({"os": "windows-latest", "part": "native"})

    def library(system, *more):
        return [{"os": system, "part": part} for part in ("lib", "managed", "sync", "extra", *more) if system in systems]

    return {
        "full": full,
        "code": code,
        "core": core,
        "library": library("windows-latest", *(("large-file", "large-file-rclone") if large_file else ())),
        "library_arm64": library("windows-11-arm"),
        # CMake names its inputs, so a move counts. It also reads the version.
        "desktop": not full and (everything or any(DESKTOP.match(name) for name in files)
                                 or "Cargo.toml" in files and bool(VERSION.search(hunks("Cargo.toml")))),
        "large_file": large_file,
        "components": touched(COMPONENTS),
    }


def git(*args):
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def changes(base):
    """Return the changed names, those that only moved, and the origin of each rename."""
    files, moved, origin = [], set(), {}
    fields = iter(git("diff", "--name-status", "-M", "-l5000", "-z", base, "HEAD").split("\0")[:-1])
    for status in fields:
        name = next(fields)
        files.append(name)
        if status[0] in "RC":
            moved.add(name)
            origin[next_name := next(fields)] = name
            files.append(next_name)
            if status[1:] == "100":
                moved.add(next_name)
    return files, moved, origin


def was_tested(run, jobs):
    """Whether the tests of a completed run started on every platform it chose.

    Failed tests are results. A build that was cancelled or did not compile gives none.
    """
    if run["conclusion"] != "failure":
        return run["conclusion"] == "success"
    # Only a skipped job has no system in its name. The change did not choose ARM64 then.
    unused = ("library-build-arm64", "library-arm64")
    if unused[0] not in [job["name"] for job in jobs]:
        unused = ()
    tests = [job for job in jobs if job["name"].startswith(("core", "library")) and job["name"] not in unused]
    return bool(tests) and all(
        job["conclusion"] in ("success", "failure")
        and (job["name"].startswith(("library (", "library-arm64 ("))
             or any(step["name"] == COMPILE and step["conclusion"] == "success" for step in job["steps"]))
        for job in tests)


def tested_base(repo, branch):
    """Newest tested commit. The previous push may have been cancelled or skipped."""
    def api(path):
        return json.loads(subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout)

    runs = api(f"repos/{repo}/actions/workflows/ci.yml/runs?branch={branch}&status=completed&per_page=30")
    for run in runs["workflow_runs"]:
        if run["conclusion"] not in ("success", "failure"):
            continue
        jobs = api(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
        ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", run["head_sha"], "HEAD"]).returncode == 0
        if ancestor and was_tested(run, jobs):
            return run["head_sha"]
    return None


def main():
    event = os.environ["GITHUB_EVENT_NAME"]
    # A signed release calls this workflow from a push, so the event is not enough.
    pushed = event in ("push", "pull_request") or os.environ.get("TIER") == "push"
    full = os.environ.get("SIGN_RELEASE") == "true" or not pushed
    files, base, moved, origin = None, None, set(), {}
    if not full:
        if event == "pull_request":
            base = git("merge-base", os.environ["PR_BASE"], "HEAD").strip()
        else:
            base = tested_base(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REF_NAME"])
        if base:
            files, moved, origin = changes(base)

    def hunks(name):
        paths = [name] + ([origin[name]] if name in origin else [])
        return git("diff", "-U12", "-M", base, "HEAD", "--", *paths)

    result = select(files, hunks, full, moved)
    print(f"compared with {base or 'nothing'}: {len(files or [])} files, {json.dumps(result)}", file=sys.stderr)
    for name, value in result.items():
        print(f"{name}={json.dumps(value)}")


if __name__ == "__main__":
    main()
