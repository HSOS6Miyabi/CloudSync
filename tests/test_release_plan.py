import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("release_plan", Path(__file__).resolve().parents[1] / "scripts" / "release_plan.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReleasePlanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "Cargo.toml").write_text('[package]\nname = "cloudsync"\nversion = "0.1.0"\n')
        self.git("add", "Cargo.toml")
        self.git("commit", "-qm", "initial")
        self.sha = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.sha)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def test_first_main_release(self):
        self.assertEqual(module.plan(self.root, "refs/heads/main", self.sha),
                         {"tag": "v0.1.0", "target": self.sha, "tag_target": ""})

    def test_matching_annotated_tag(self):
        self.git("tag", "-a", "v0.1.0", "-m", "release")
        tag_sha = self.git("rev-parse", "refs/tags/v0.1.0")
        result = module.plan(self.root, "refs/tags/v0.1.0", tag_sha)
        self.assertEqual(result["target"], self.sha)
        self.assertEqual(result["tag_target"], self.sha)

    def test_wrong_ref_and_invalid_version(self):
        for ref in ("refs/heads/development", "refs/tags/v0.2.0"):
            with self.assertRaises(ValueError):
                module.plan(self.root, ref, self.sha)
        (self.root / "Cargo.toml").write_text('[package]\nversion = "0.1.0-alpha"\n')
        with self.assertRaises(ValueError):
            module.plan(self.root, "refs/heads/main", self.sha)

    def test_non_main_commit_and_wrong_checkout(self):
        self.git("commit", "--allow-empty", "-qm", "second")
        second = self.git("rev-parse", "HEAD")
        with self.assertRaises(ValueError):
            module.plan(self.root, "refs/heads/main", second)
        with self.assertRaises(ValueError):
            module.plan(self.root, "refs/heads/main", self.sha)

    def test_existing_tag_target_is_reported_without_moving_it(self):
        self.git("tag", "v0.1.0")
        self.git("commit", "--allow-empty", "-qm", "second")
        second = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", second)
        result = module.plan(self.root, "refs/heads/main", second)
        self.assertEqual(result["tag_target"], self.sha)
        self.assertEqual(self.git("rev-parse", "refs/tags/v0.1.0"), self.sha)


if __name__ == "__main__":
    unittest.main()
