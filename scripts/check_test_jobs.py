#!/usr/bin/env python3
"""Check that every test suite and test script is run by a job or is listed as manual.

A test that no job runs goes stale without anyone noticing. Rust, C++, Go and Java
find their own tests, so this covers only what has to be named in a workflow.
"""
import pathlib
import re
import subprocess
import sys

# The reason is for whoever wants to run the script, or to give it a job.
MANUAL = {
    "needs a real account, an attended Windows desktop or WinFsp": """
        notification-center-live.ps1 remote_bridge_live.py windows-machine-distinct-generation-witness.ps1
        windows-machine-ui-witness.ps1 windows-setup-token-diagnostic.ps1 wps-desktop-placeholder-live.ps1
        windows-explorer-joint-v3-visual-controller.ps1 windows-explorer-wide-policy-controller.ps1
        windows-explorer-wide-policy-primitives.ps1 p2-hosted-device-b-explorer.ps1""",
    "its -RootGo or -FixtureRoot argument is an approval that only the maintainer gives": """
        windows-generation-root-crt-diagnostic.ps1 windows-generation-stream-hash.ps1
        windows-machine-stream-hash.ps1 windows-localapply-ordinary-acl-fixture.ps1""",
    "qualifies one exact program against a server on this machine, started by hand": """
        direct_s3_processor_reference_v2_fresh_moto_acceptance.py
        direct_s3_processor_scope_moto_acceptance.py direct_s3_processor_v2_cold_moto_acceptance.py
        direct_s3_processor_v2_cold_observation.py direct_s3_processor_v2_crypt_split_moto_acceptance.py
        direct_s3_processor_v2_explorer_moto_acceptance.py direct_s3_processor_v2_fresh_moto_acceptance.py
        direct_s3_processor_v2_zstd_oracle.py direct_s3_processor_v2_zstd_split_moto_acceptance.py
        s3_preview_loopback.py w29_s3_moto_acceptance.py
        w29_sftp_controlled_server.py w29_sftp_quarantine_owned.py webdav_final_digest_quoted_tag_owned.py
        webdav_move_condition_qualification_owned.py webdav_move_guard_owned.py webdav_move_uncertain_owned.py""",
    "drives a desktop build by hand; no job has been set up for it": """
        windows-family-wizard-ui.ps1 windows-od-gd-ui-smoke.ps1 wps-attention-ui-smoke.ps1
        windows-cfapi-progress-trace.ps1 wps-local-recycle-round-trip.ps1 wps-restore-conflict.ps1""",
    "not used by the installer jobs, which run windows-machine-installer-smoke.ps1": """
        windows-installer.ps1 windows-shell-registration.ps1 windows-machine-fixture-console-control.ps1""",
}
SCRIPT = re.compile(r"(tests|crates/serve/src/serve|sdk/[a-z-]+/tests)/.*\.(ps1|py|cjs|mjs|sh)$")
CALLER = re.compile(r".*\.(ps1|psd1|py|cjs|mjs|sh|yml)$")


def name(path):
    return path.rpartition("/")[2]


def reached(texts):
    """Scripts that a workflow calls, directly or through another script."""
    found = {path for path in texts if path.startswith(".github/")}
    todo = list(found)
    while todo:
        text = texts[todo.pop()]
        for path in texts.keys() - found:
            # serve.cjs is called as tests/serve in a loop over the names.
            if re.search(r"(?<![\w-])" + re.escape(name(path)) + r"(?![\w-])", text) or re.search(
                    r"(?<![\w/-])" + re.escape(path.rpartition(".")[0]) + r"(?![\w.-])", text):
                found.add(path)
                todo.append(path)
    return found


def check(texts, table, manual):
    """Errors for {path: text} of all scripts and workflows and the text of gated-fixtures.psd1."""
    calls = "\n".join(text for path, text in texts.items() if path.startswith(".github/"))
    errors = [f"suite {suite} has no job" for suite in sorted(set(re.findall(r"^\s*Name = '([^']+)'", table, re.M)))
              if not re.search(rf"-Suite {re.escape(suite)}(?![\w-])", calls)]
    found = reached({path: text for path, text in texts.items() if name(path) != "check_test_jobs.py"})
    scripts = {name(path): path for path in texts if SCRIPT.match(path)}
    for script, path in sorted(scripts.items()):
        if path not in found and script not in manual:
            errors.append(f"{path} has no job. Add one, or list it in scripts/check_test_jobs.py with the reason")
        if path in found and script in manual:
            errors.append(f"{path} has a job now. Remove it from the manual list")
    return errors + [f"{script} is listed as manual but does not exist" for script in sorted(manual - scripts.keys())]


def release_build(path, text):
    """Errors for tests that arm a fault, which only debug builds can do, without saying so."""
    lines, errors = text.splitlines(), []
    for number, line in enumerate(lines):
        if "transfer_io::fault" not in line:
            continue
        depth = len(line) - len(line.lstrip())
        start = next((i for i in range(number, -1, -1) if re.match(r"\s*(pub(\(\w+\))? )?(async )?(fn|mod) \w", lines[i])
                      and len(lines[i]) - len(lines[i].lstrip()) < depth), 0)
        first = start
        while first and lines[first - 1].lstrip().startswith("#["):
            first -= 1
        if not any("debug_assertions" in attribute for attribute in lines[first:start]):
            errors.append(f"{path}:{number + 1} needs #[cfg(debug_assertions)] on its test, or the nightly release tests do not compile")
    return errors


def main():
    names = subprocess.run(["git", "ls-files"], check=True, capture_output=True, text=True).stdout.splitlines()
    texts = {path: pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
             for path in names if CALLER.match(path) and "/vendor/" not in path and pathlib.Path(path).is_file()}
    manual = set(" ".join(MANUAL.values()).split())
    errors = check(texts, pathlib.Path("tests/gated-fixtures.psd1").read_text(encoding="utf-8"), manual)
    for path in names:
        if path.endswith(".rs") and not path.startswith("sdk/transfer-io/"):
            errors += release_build(path, pathlib.Path(path).read_text(encoding="utf-8", errors="replace"))
    for message in errors:
        print(f"::error::{message}")
    print(f"{sum(bool(SCRIPT.match(path)) for path in texts)} scripts checked, {len(manual)} manual, {len(errors)} errors")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
