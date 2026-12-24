"""Actual Windows product-route managed Local acceptance using only fresh roots.
The developer GUI driver invokes the same product Create/Attach/SyncOnce/List
window and persistence handlers. The companion must explicitly confirm manual
and sync-once support; continuous automatic synchronization is not expected.
No real user profile, cloud credentials, system trust, or shell registration.
"""
from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid
import winreg

PROFILE_PREFIX = r"Software\CloudSync\Desktop\Profiles" + "\\"
KNOWN_VALUES = {"ManagedLocalManualV1", "ManagedLocalMasterV1"}
PAYLOAD = b"actual managed product SyncOnce fixture bytes\n"


def runtime_environment():
    names = ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA",
             "USERPROFILE", "PROGRAMDATA", "ProgramFiles", "ProgramFiles(x86)",
             "CommonProgramFiles", "CommonProgramFiles(x86)", "HOMEDRIVE", "HOMEPATH",
             "SystemDrive", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE",
             "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS", "PATHEXT", "PUBLIC", "ProgramW6432")
    return {name: os.environ[name] for name in names if name in os.environ}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def assert_absent(profile):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROFILE_PREFIX + profile):
            pass
    except FileNotFoundError:
        return
    raise AssertionError("unique synthetic test profile already exists")


def profile_receipt(profile):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROFILE_PREFIX + profile, 0, winreg.KEY_QUERY_VALUE) as key:
        metadata, kind = winreg.QueryValueEx(key, "ManagedLocalManualV1")
        encrypted, key_kind = winreg.QueryValueEx(key, "ManagedLocalMasterV1")
        assert kind == winreg.REG_SZ and key_kind == winreg.REG_BINARY and encrypted
        assert b"synthetic-product-managed-key-confirmed-only-7d" not in encrypted
        assert "synthetic-product-managed-key-confirmed-only-7d".encode("utf-16le") not in encrypted
        assert "synthetic-product-managed-key-confirmed-only-7d" not in metadata
        for name in ("Mode", "Root", "StorageConfig", "SetupWizardCompleted", "Autostart", "ShellRoot", "RegisteredRoot"):
            try:
                winreg.QueryValueEx(key, name)
            except FileNotFoundError:
                continue
            raise AssertionError("ordinary profile setting appeared")
    record = json.loads(metadata)
    assert record["mode"] == "managed_local_manual_v1" and len(record["repository_id"]) == 64
    assert record["compression"] == "zstd" and record["content_crypt"] is True
    return record


def run_gui(gui, profile, fixture, appdata, kind, expected, *, background=False):
    env = runtime_environment()
    env["LOCALAPPDATA"] = str(appdata)
    result = fixture / (profile + ".txt")
    if background:
        # Ordinary --all-profiles/background route must not start managed work.
        run = subprocess.run([str(gui), "--profile", profile, "--background"], env=env, timeout=20)
        assert run.returncode == 0
        return
    env.update(CLOUDSYNC_MANAGED_PRODUCT_ROOT=str(fixture), CLOUDSYNC_MANAGED_PRODUCT_KIND=kind,
               CLOUDSYNC_MANAGED_PRODUCT_EXPECT=expected, CLOUDSYNC_UI_TEST_RESULT=str(result))
    run = subprocess.run([str(gui), "--profile", profile, "--managed-local-setup", "--first-use-managed-product-test"],
                         env=env, timeout=420)
    assert result.is_file(), (profile, run.returncode, "no native result")
    message = result.read_text(encoding="utf-8").strip()
    print(message, flush=True)
    assert run.returncode == 0 and message.startswith("PASS:"), (profile, run.returncode, message)


def run_launcher(gui, target, fixture, appdata, kind, expected):
    launcher = "dot-first-use-test-managed-launcher-" + uuid.uuid4().hex[:10]
    assert_absent(launcher)
    assert_absent(target)
    result = fixture / (launcher + ".txt")
    child_result = fixture / (target + ".txt")
    env = runtime_environment()
    env["LOCALAPPDATA"] = str(appdata)
    env.update(CLOUDSYNC_MANAGED_PRODUCT_ROOT=str(fixture), CLOUDSYNC_MANAGED_PRODUCT_KIND=kind,
               CLOUDSYNC_MANAGED_PRODUCT_EXPECT=expected, CLOUDSYNC_UI_TEST_RESULT=str(child_result),
               CLOUDSYNC_MANAGED_LAUNCHER_EXPECT=expected, CLOUDSYNC_MANAGED_TARGET_PROFILE=target,
               CLOUDSYNC_MANAGED_LAUNCHER_RESULT=str(result))
    run = subprocess.run([str(gui), "--profile", launcher, "--first-use-managed-launcher-test"],
                         env=env, timeout=90)
    assert result.is_file(), (run.returncode, "no actual Account result")
    message = result.read_text(encoding="utf-8").strip()
    print(message, flush=True)
    assert run.returncode == 0 and message.startswith("PASS:"), message
    assert_absent(launcher)
    if expected == "unavailable":
        assert_absent(target)
        assert not child_result.exists()
        return
    deadline = time.monotonic() + 420
    while not child_result.exists() and time.monotonic() < deadline:
        time.sleep(.5)
    assert child_result.is_file(), "normal Account launch child did not return"
    time.sleep(1)
    message = child_result.read_text(encoding="utf-8").strip()
    print(message, flush=True)
    assert message.startswith("PASS:"), message


def cleanup_own_profile(profile, expected_repository):
    # Called only after assert_absent before launch and successful receipt.
    # Refuse to remove anything unexpected or any pre-existing profile.
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROFILE_PREFIX + profile, 0,
                        winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
        subkeys, values, _ = winreg.QueryInfoKey(key)
        names = {winreg.EnumValue(key, index)[0] for index in range(values)}
        assert subkeys == 0 and names == KNOWN_VALUES, "test profile has unexpected state; retaining"
        raw, _ = winreg.QueryValueEx(key, "ManagedLocalManualV1")
        assert json.loads(raw)["repository_id"] == expected_repository
        for name in KNOWN_VALUES:
            winreg.DeleteValue(key, name)
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, PROFILE_PREFIX + profile)
    assert_absent(profile)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--gui-name", default="CloudSyncDesktop.exe")
    parser.add_argument("--gui-sha", required=True)
    parser.add_argument("--cli-sha", required=True)
    parser.add_argument("--old-stage", type=Path)
    parser.add_argument("--old-gui-name", default="CloudSyncDesktop.exe")
    parser.add_argument("--old-cli-sha")
    args = parser.parse_args()
    assert Path(args.gui_name).name == args.gui_name and Path(args.old_gui_name).name == args.old_gui_name
    gui = (args.stage / args.gui_name).resolve(strict=True)
    cli = (args.stage / "cloudsync.exe").resolve(strict=True)
    assert sha(gui) == args.gui_sha.upper() and sha(cli) == args.cli_sha.upper()
    fixture = Path(tempfile.mkdtemp(prefix="cloudsync-managed-product-fixture-")).resolve()
    for directory in (fixture / "workspace-a", fixture / "workspace-b", fixture / "appdata"):
        directory.mkdir()
    appdata = fixture / "appdata"
    first = "dot-first-use-test-managed-product-create-" + uuid.uuid4().hex[:10]
    second = "dot-first-use-test-managed-product-attach-" + uuid.uuid4().hex[:10]
    assert_absent(first)
    assert_absent(second)
    run_launcher(gui, first, fixture, appdata, "create", "available")
    r1 = profile_receipt(first)
    assert (fixture / "workspace-a" / "product-upload.txt").read_bytes() == PAYLOAD
    run_gui(gui, second, fixture, appdata, "attach", "available")
    r2 = profile_receipt(second)
    assert r1["repository_id"] == r2["repository_id"]
    assert Path(r1["state"]) != Path(r2["state"])
    assert (fixture / "workspace-b" / "product-upload.txt").read_bytes() == PAYLOAD
    run_gui(gui, first, fixture, appdata, "create", "available", background=True)
    run_gui(gui, second, fixture, appdata, "attach", "available", background=True)
    assert profile_receipt(first)["repository_id"] == r1["repository_id"]
    assert profile_receipt(second)["repository_id"] == r2["repository_id"]
    if args.old_stage:
        assert args.old_cli_sha
        old_gui = (args.old_stage / args.old_gui_name).resolve(strict=True)
        old_cli = (args.old_stage / "cloudsync.exe").resolve(strict=True)
        assert sha(old_gui) == args.gui_sha.upper() and sha(old_cli) == args.old_cli_sha.upper()
        old_profile = "dot-first-use-test-managed-product-old-" + uuid.uuid4().hex[:10]
        assert_absent(old_profile)
        run_launcher(old_gui, old_profile, fixture, appdata, "create", "unavailable")
        run_gui(old_gui, old_profile, fixture, appdata, "create", "unavailable")
        assert_absent(old_profile)
    cleanup_own_profile(first, r1["repository_id"])
    cleanup_own_profile(second, r2["repository_id"])
    print("PASS: actual two new named manual product profiles uploaded/downloaded exact physical bytes, persisted same repository identity and separate DPAPI, background route skipped, own profile keys cleaned", flush=True)
    print("Synthetic evidence root:", fixture, flush=True)


if __name__ == "__main__":
    main()