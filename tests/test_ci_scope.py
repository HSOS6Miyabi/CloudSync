import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from ci_scope import select

BOTH = ["ubuntu-latest", "windows-latest"]
ALL = BOTH + ["windows-11-arm", "macos-latest"]


def choose(files, diff, full):
    """select() with the core legs reduced to their systems."""
    result = select(files, lambda name: diff, full)
    result["core"] = list(dict.fromkeys(leg["os"] for leg in result["core"]))
    return result


def pick(*files, diff="", full=False):
    return choose(list(files), diff, full)


class Scope(unittest.TestCase):
    def test_full_tier_runs_every_platform_whatever_changed(self):
        self.assertEqual(pick("docs/a.md", full=True), {"full": True, "code": True, "core": ALL, "desktop": False, "large_file": True})

    def test_unknown_change_selects_everything_of_the_push_tier(self):
        self.assertEqual(choose(None, None, False), {"full": False, "code": True, "core": ALL, "desktop": True, "large_file": True})

    def test_documentation_alone_builds_nothing(self):
        for name in ("docs/images/a.png", "README.md", "sdk/rust/README.md", "LICENSE"):
            self.assertEqual(pick(name), {"full": False, "code": False, "core": [], "desktop": False, "large_file": False}, name)

    def test_documentation_that_is_compiled_counts_as_code(self):
        self.assertTrue(pick("sdk/vendor/md-5/README.md")["code"])

    def test_one_code_file_among_documents_starts_the_platforms(self):
        self.assertEqual(pick("docs/a.md", "src/links.rs")["core"], BOTH)

    def test_desktop_inputs(self):
        for name in ("windows/main.cpp", "native/shell.cpp", "tests/shell_activation.cpp", "Cargo.toml"):
            self.assertTrue(pick(name)["desktop"], name)
        self.assertFalse(pick("src/links.rs")["desktop"])

    def test_core_parts_by_system(self):
        legs = select(["src/links.rs"], lambda name: "", False)["core"]
        parts = {system: [leg["part"] for leg in legs if leg["os"] == system] for system in BOTH}
        self.assertEqual(parts["ubuntu-latest"], ["lib", "integration", "wps"])
        self.assertEqual(parts["windows-latest"], ["lib", "managed", "integration", "wps"])

    def test_large_file_code(self):
        self.assertTrue(pick("src/large_file_chunk_local.rs")["large_file"])
        self.assertFalse(pick("src/links.rs")["large_file"])

    def test_code_keeps_its_jobs_when_it_moves_to_another_crate(self):
        self.assertTrue(pick("crates/pack/src/large_file_chunk_local.rs")["large_file"])
        self.assertIn("windows-11-arm", pick("crates/io/src/fiber.rs")["core"])
        self.assertIn("macos-latest", pick("crates/io/build.rs")["core"])

    def test_arm64_by_path_and_by_changed_lines(self):
        for name in ("build.rs", "sdk/transfer-io/src/fiber.rs", ".cargo/config.toml", "native/blake3/blake3_neon.c"):
            self.assertIn("windows-11-arm", pick(name)["core"], name)
        self.assertIn("windows-11-arm", pick("src/a.rs", diff='+#[cfg(target_arch = "aarch64")]')["core"])
        self.assertNotIn("windows-11-arm", pick("docs/a.md", "src/a.rs", diff="+let a = 1;")["core"])

    def test_macos_by_changed_lines(self):
        self.assertIn("macos-latest", pick("src/moves.rs", diff=' #[cfg(target_os = "macos")]')["core"])
        self.assertNotIn("macos-latest", pick("src/moves.rs")["core"])


if __name__ == "__main__":
    unittest.main()
