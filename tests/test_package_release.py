import hashlib
import importlib.util
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("package_release", Path(__file__).resolve().parents[1] / "scripts" / "package_release.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReleasePackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.artifacts = root / "artifacts"
        self.out = root / "release"
        for platform in ("ubuntu-latest", "macos-latest", "windows-latest"):
            self.write(f"cloudsync-core-{platform}/cloudsync", b"core")
        for arch in ("x64", "arm64"):
            name = f"CloudSync-Setup-0.1.0-{arch}.exe"
            payload = arch.encode()
            self.write(f"cloudsync-installer-{arch}/{name}", payload)
            self.write(f"cloudsync-installer-{arch}/{name}.sha256",
                       f"{hashlib.sha256(payload).hexdigest()}  {name}\n".encode())
            for file in ("cloudsync.exe", "CloudSyncDesktop.exe", "cloudsync-mount-helper.exe", "CloudSyncShellHost.exe", "CloudSyncShell.dll", "CloudSyncThumbnail.dll", "register-shell.ps1", "register-thumbnail-class.ps1", "Microsoft.WindowsAppRuntime.Bootstrap.dll", "vcruntime140.dll", "msvcp140.dll", "debug.pdb", "unins000.exe"):
                self.write(f"cloudsync-desktop-{arch}/{file}", file.encode())

    def write(self, path, data):
        file = self.artifacts / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        return file

    def test_packages_all_architectures_and_preserves_unix_execution(self):
        module.package(self.artifacts, self.out, "v0.1.0")
        self.assertEqual(len(list(self.out.iterdir())), 11)
        for platform in ("ubuntu-latest", "macos-latest"):
            with zipfile.ZipFile(self.out / f"cloudsync-core-{platform}.zip") as archive:
                self.assertEqual(archive.namelist(), ["cloudsync"])
                self.assertEqual(stat.S_IMODE(archive.getinfo("cloudsync").external_attr >> 16), 0o755)
        for arch in ("x64", "arm64"):
            with zipfile.ZipFile(self.out / f"cloudsync-desktop-{arch}.zip") as archive:
                self.assertEqual(set(archive.namelist()), {"cloudsync.exe", "CloudSyncDesktop.exe", "cloudsync-mount-helper.exe", "CloudSyncShellHost.exe", "CloudSyncShell.dll", "CloudSyncThumbnail.dll", "register-shell.ps1", "register-thumbnail-class.ps1", "Microsoft.WindowsAppRuntime.Bootstrap.dll", "vcruntime140.dll", "msvcp140.dll"})
                for file in ("CloudSyncThumbnail.dll", "register-thumbnail-class.ps1", "cloudsync-mount-helper.exe"):
                    self.assertEqual(archive.read(file), (self.artifacts / f"cloudsync-desktop-{arch}" / file).read_bytes())
            with zipfile.ZipFile(self.out / f"cloudsync-core-windows-{arch}.zip") as archive:
                self.assertNotIn("CloudSyncDesktop.exe", archive.namelist())
                self.assertNotIn("register-thumbnail-class.ps1", archive.namelist())
                self.assertEqual(archive.read("cloudsync-mount-helper.exe"), (self.artifacts / f"cloudsync-desktop-{arch}/cloudsync-mount-helper.exe").read_bytes())
                self.assertEqual(archive.read("CloudSyncThumbnail.dll"), (self.artifacts / f"cloudsync-desktop-{arch}" / "CloudSyncThumbnail.dll").read_bytes())
        checksums = (self.out / "portable.sha256").read_text().splitlines()
        self.assertEqual(len(checksums), 6)
        for line in checksums:
            digest, name = line.split()
            self.assertEqual(digest, hashlib.sha256((self.out / name).read_bytes()).hexdigest())

    def test_missing_runtime_rejects_and_removes_partial_output(self):
        (self.artifacts / "cloudsync-desktop-arm64/vcruntime140.dll").unlink()
        with self.assertRaises(ValueError):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_missing_thumbnail_dll_rejects_and_removes_partial_output(self):
        (self.artifacts / "cloudsync-desktop-x64/CloudSyncThumbnail.dll").unlink()
        with self.assertRaisesRegex(ValueError, "CloudSyncThumbnail"):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_missing_thumbnail_helper_rejects_and_removes_partial_output(self):
        (self.artifacts / "cloudsync-desktop-arm64/register-thumbnail-class.ps1").unlink()
        with self.assertRaisesRegex(ValueError, "register-thumbnail-class"):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_optional_sparse_package_and_thumbnail_bytes_preserved(self):
        data = b"synthetic signed-stage placeholder, not an actual signature"
        self.write("cloudsync-desktop-x64/CloudSync.Shell.msix", data)
        self.write("cloudsync-desktop-x64/CloudSyncThumbnail.dll", b"synthetic installer-stage thumbnail payload")
        module.package(self.artifacts, self.out, "v0.1.0")
        with zipfile.ZipFile(self.out / "cloudsync-desktop-x64.zip") as archive:
            self.assertEqual(archive.read("CloudSync.Shell.msix"), data)
            self.assertEqual(archive.read("CloudSyncThumbnail.dll"), b"synthetic installer-stage thumbnail payload")
            self.assertEqual(archive.namelist().count("CloudSyncThumbnail.dll"), 1)
        with zipfile.ZipFile(self.out / "cloudsync-desktop-arm64.zip") as archive:
            self.assertNotIn("CloudSync.Shell.msix", archive.namelist())

    def test_missing_mount_helper_rejects_and_removes_partial_output(self):
        (self.artifacts / "cloudsync-desktop-arm64/cloudsync-mount-helper.exe").unlink()
        with self.assertRaisesRegex(ValueError, "cloudsync-mount-helper"):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_signed_release_missing_sparse_package_rejected(self):
        self.write("cloudsync-desktop-x64/CloudSync.Shell.msix", b"synthetic x64 package")
        with self.assertRaisesRegex(ValueError, "CloudSync.Shell.msix"):
            module.package(self.artifacts, self.out, "v0.1.0", require_shell_package=True)
        self.assertFalse(self.out.exists())

    def test_signed_release_requires_both_sparse_package_payloads(self):
        for arch in ("x64", "arm64"):
            self.write(f"cloudsync-desktop-{arch}/CloudSync.Shell.msix", f"synthetic {arch} package".encode())
        module.package(self.artifacts, self.out, "v0.1.0", require_shell_package=True)
        for arch in ("x64", "arm64"):
            with zipfile.ZipFile(self.out / f"cloudsync-desktop-{arch}.zip") as archive:
                self.assertEqual(archive.read("CloudSync.Shell.msix"), f"synthetic {arch} package".encode())

    def test_signed_release_cli_flag_is_enforced(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "package_release.py"
        cmd = [sys.executable, "-I", "-S", str(script), str(self.artifacts), str(self.out), "v0.1.0", "--require-shell-package"]
        missing = subprocess.run(cmd, capture_output=True, text=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("CloudSync.Shell.msix", missing.stderr)
        self.assertFalse(self.out.exists())
        for arch in ("x64", "arm64"):
            self.write(f"cloudsync-desktop-{arch}/CloudSync.Shell.msix", f"synthetic {arch} package".encode())
        success = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(success.returncode, 0, success.stderr)
        for arch in ("x64", "arm64"):
            with zipfile.ZipFile(self.out / f"cloudsync-desktop-{arch}.zip") as archive:
                self.assertEqual(archive.read("CloudSync.Shell.msix"), f"synthetic {arch} package".encode())

    def test_modified_installer_rejected(self):
        self.write("cloudsync-installer-x64/CloudSync-Setup-0.1.0-x64.exe", b"changed")
        with self.assertRaises(ValueError):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_unexpected_checksum_filename_rejected(self):
        file = self.artifacts / "cloudsync-installer-x64/CloudSync-Setup-0.1.0-x64.exe.sha256"
        file.write_text(file.read_text().replace("CloudSync-Setup-0.1.0-x64.exe", "other.exe"))
        with self.assertRaises(ValueError):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_invalid_tag_and_existing_destination_rejected(self):
        with self.assertRaises(ValueError):
            module.package(self.artifacts, self.out, "v0.01.0")
        self.out.mkdir()
        marker = self.out / "existing"
        marker.write_text("keep")
        with self.assertRaises(ValueError):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertEqual(marker.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
