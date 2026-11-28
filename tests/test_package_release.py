import hashlib
import importlib.util
import stat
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
            for file in ("cloudsync.exe", "CloudSyncDesktop.exe", "CloudSyncShellHost.exe", "CloudSyncShell.dll", "register-shell.ps1", "Microsoft.WindowsAppRuntime.Bootstrap.dll", "vcruntime140.dll", "msvcp140.dll", "debug.pdb", "unins000.exe"):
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
                self.assertEqual(set(archive.namelist()), {"cloudsync.exe", "CloudSyncDesktop.exe", "CloudSyncShellHost.exe", "CloudSyncShell.dll", "register-shell.ps1", "Microsoft.WindowsAppRuntime.Bootstrap.dll", "vcruntime140.dll", "msvcp140.dll"})
            with zipfile.ZipFile(self.out / f"cloudsync-core-windows-{arch}.zip") as archive:
                self.assertNotIn("CloudSyncDesktop.exe", archive.namelist())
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
