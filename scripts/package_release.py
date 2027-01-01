"""Package CI artifacts for release without including build intermediates."""
import argparse
import functools
import json
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path


def regular(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"Missing or invalid artifact: {path}")
    return path


@functools.cache
def release_hash_tool():
    # Build from the checkout. Never execute a downloaded artifact to verify it.
    root = Path(__file__).resolve().parents[1]
    build = subprocess.run([
        "cargo", "build", "--locked", "--release", "--quiet", "--message-format=json",
        "--manifest-path", str(root / "scripts/release-hash/Cargo.toml"),
        "--target-dir", str(root / "target/release-hash-host"),
    ], check=True, stdout=subprocess.PIPE, encoding="utf-8", cwd=root)
    tools = [r["executable"] for r in map(json.loads, build.stdout.splitlines())
             if r["reason"] == "compiler-artifact"
             and r["target"]["name"] == "cloudsync-release-hash" and r["executable"]]
    if len(tools) != 1:
        raise ValueError("Expected one host release checksum tool")
    return tools[0]


def blake3(path):
    digest = subprocess.check_output([release_hash_tool(), str(regular(path).resolve())],
                                     encoding="ascii").strip()
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid BLAKE3 utility response")
    return digest


def verify_portable(directory):
    names = {"cloudsync-core-ubuntu-latest.zip", "cloudsync-core-macos-latest.zip"}
    for arch in ("x64", "arm64"):
        names.update((f"cloudsync-desktop-{arch}.zip", f"cloudsync-core-windows-{arch}.zip"))
    if {path.name for path in directory.glob("*.zip")} != names:
        raise ValueError("Unexpected portable archive set")
    expected = [f"{blake3(directory / name)}  {name}" for name in sorted(names)]
    records = regular(directory / "portable.blake3").read_text(encoding="ascii").splitlines()
    if records != expected:
        raise ValueError("Portable BLAKE3 checksum mismatch")


def archive(destination, files, executable=()):
    with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=6) as output:
        for path in sorted(files, key=lambda item: item.name):
            info = zipfile.ZipInfo.from_file(regular(path), path.name)
            mode = 0o755 if path.name in executable else 0o644
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with path.open("rb") as source, output.open(info, "w", force_zip64=True) as target:
                shutil.copyfileobj(source, target)


def package(artifacts, destination, tag):
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag):
        raise ValueError("Invalid release tag")
    version = tag[1:]
    if destination.exists():
        raise ValueError(f"Output directory already exists: {destination}")
    destination.mkdir(parents=True)
    try:
        for platform in ("ubuntu-latest", "macos-latest"):
            name = f"cloudsync-core-{platform}"
            binary = regular(artifacts / name / "cloudsync")
            archive(destination / f"{name}.zip", [binary], executable={"cloudsync"})
        for arch in ("x64", "arm64"):
            name = f"CloudSync-Setup-{version}-{arch}.exe"
            installer = regular(artifacts / f"cloudsync-installer-{arch}" / name)
            checksum = regular(installer.with_name(name + ".blake3"))
            if checksum.stat().st_size > 1024:
                raise ValueError(f"Oversized checksum file: {checksum}")
            shutil.copyfile(installer, destination / name)
            expected = blake3(destination / name)
            if checksum.read_text(encoding="ascii").split() != [expected, name]:
                raise ValueError(f"Installer checksum mismatch: {name}")
            (destination / checksum.name).write_text(f"{expected}  {name}\n", encoding="ascii")
            desktop = artifacts / f"cloudsync-desktop-{arch}"
            agent = regular(desktop / "cloudsync.exe")
            gui = regular(desktop / "CloudSyncDesktop.exe")
            regular(desktop / "Microsoft.WindowsAppRuntime.Bootstrap.dll")
            regular(desktop / "vcruntime140.dll")
            libraries = [regular(p) for p in desktop.glob("*.dll")]
            shell_host = regular(desktop / "CloudSyncShellHost.exe")
            shell_register = regular(desktop / "register-shell.ps1")
            regular(desktop / "CloudSyncShell.dll")
            shell_package = desktop / "CloudSync.Shell.msix"
            optional = [regular(shell_package)] if shell_package.exists() else []
            archive(destination / f"cloudsync-desktop-{arch}.zip", [agent, gui, shell_host, shell_register, *optional, *libraries])
            archive(destination / f"cloudsync-core-windows-{arch}.zip", [agent, *libraries])
        checksums = [f"{blake3(p)}  {p.name}\n" for p in sorted(destination.glob("*.zip"))]
        (destination / "portable.blake3").write_text("".join(checksums), encoding="ascii")
        verify_portable(destination)
    except BaseException:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("tag")
    args = parser.parse_args()
    package(args.artifacts, args.destination, args.tag)


if __name__ == "__main__":
    main()
