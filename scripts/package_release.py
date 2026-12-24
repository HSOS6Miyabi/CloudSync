"""Package CI artifacts for release without including build intermediates."""
import argparse
import hashlib
import re
import shutil
import stat
import zipfile
from pathlib import Path


def regular(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"Missing or invalid artifact: {path}")
    return path


def sha256(path):
    with regular(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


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


def package(artifacts, destination, tag, require_shell_package=False):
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
            checksum = regular(installer.with_name(name + ".sha256"))
            if checksum.stat().st_size > 1024:
                raise ValueError(f"Oversized checksum file: {checksum}")
            expected = sha256(installer)
            if checksum.read_text(encoding="ascii").split() != [expected, name]:
                raise ValueError(f"Installer checksum mismatch: {name}")
            shutil.copyfile(installer, destination / name)
            (destination / checksum.name).write_text(f"{expected}  {name}\n", encoding="ascii")
            desktop = artifacts / f"cloudsync-desktop-{arch}"
            agent = regular(desktop / "cloudsync.exe")
            gui = regular(desktop / "CloudSyncDesktop.exe")
            mount_helper = regular(desktop / "cloudsync-mount-helper.exe")
            regular(desktop / "Microsoft.WindowsAppRuntime.Bootstrap.dll")
            regular(desktop / "vcruntime140.dll")
            libraries = [regular(p) for p in desktop.glob("*.dll")]
            shell_host = regular(desktop / "CloudSyncShellHost.exe")
            shell_register = regular(desktop / "register-shell.ps1")
            thumbnail_register = regular(desktop / "register-thumbnail-class.ps1")
            regular(desktop / "CloudSyncShell.dll")
            regular(desktop / "CloudSyncThumbnail.dll")
            shell_package = desktop / "CloudSync.Shell.msix"
            optional = [regular(shell_package)] if require_shell_package or shell_package.exists() else []
            archive(destination / f"cloudsync-desktop-{arch}.zip", [agent, gui, mount_helper, shell_host, shell_register, thumbnail_register, *optional, *libraries])
            archive(destination / f"cloudsync-core-windows-{arch}.zip", [agent, mount_helper, *libraries])
        checksums = [f"{sha256(p)}  {p.name}\n" for p in sorted(destination.glob("*.zip"))]
        (destination / "portable.sha256").write_text("".join(checksums), encoding="ascii")
    except BaseException:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("tag")
    parser.add_argument("--require-shell-package", action="store_true", help="Require sparse Explorer package in each signed Windows desktop artifact")
    args = parser.parse_args()
    package(args.artifacts, args.destination, args.tag, require_shell_package=args.require_shell_package)


if __name__ == "__main__":
    main()
