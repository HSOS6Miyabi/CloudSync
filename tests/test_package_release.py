import subprocess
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
            installer = self.write(f"cloudsync-installer-{arch}/{name}", payload)
            self.write(f"cloudsync-installer-{arch}/{name}.blake3",
                       f"{module.blake3(installer)}  {name}\n".encode())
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
        checksums = (self.out / "portable.blake3").read_text().splitlines()
        self.assertEqual(len(checksums), 6)
        for line in checksums:
            digest, name = line.split()
            self.assertEqual(digest, module.blake3(self.out / name))

    def test_blake3_known_vector_and_reject_old_sidecar(self):
        sample = self.write("vector", b"abc")
        self.assertEqual(module.blake3(sample),
                         "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        sidecar = self.artifacts / "cloudsync-installer-x64/CloudSync-Setup-0.1.0-x64.exe.blake3"
        sidecar.rename(sidecar.with_suffix(".sha256"))
        with self.assertRaises(ValueError):
            module.package(self.artifacts, self.out, "v0.1.0")
        self.assertFalse(self.out.exists())

    def test_framed_stdin_consumes_only_transport_bom(self):
        command = [module.release_hash_tool(), "--framed-stdin"]
        payload = bytes.fromhex("efbbbf") + bytes(range(256))
        expected = module.blake3(self.write("binary", payload))
        for prefix in [b"", bytes.fromhex("efbbbf")]:
            digest = subprocess.check_output(command, input=prefix + b"CS-B3\n" + payload)
            self.assertEqual(digest.decode("ascii").strip(), expected)
        self.assertNotEqual(subprocess.run(command, input=b"invalid", capture_output=True).returncode, 0)

    def test_portable_verification_rejects_modified_archive(self):
        module.package(self.artifacts, self.out, "v0.1.0")
        (self.out / "cloudsync-desktop-arm64.zip").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Portable BLAKE3"):
            module.verify_portable(self.out)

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
        file = self.artifacts / "cloudsync-installer-x64/CloudSync-Setup-0.1.0-x64.exe.blake3"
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
