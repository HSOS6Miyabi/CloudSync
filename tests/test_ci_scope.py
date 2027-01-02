import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import ci_scope
from ci_scope import select

BOTH = ["ubuntu-latest", "windows-latest"]
ALL = BOTH + ["windows-11-arm", "macos-latest"]


def choose(files, diff, full):
    """select() with the core legs reduced to their systems, and without library."""
    result = select(files, lambda name: diff, full)
    result["core"] = list(dict.fromkeys(leg["os"] for leg in result["core"]))
    library = result.pop("library") + result.pop("library_arm64")
    assert {leg["os"] for leg in library} == {system for system in result["core"] if system.startswith("windows")}
    return result


def pick(*files, diff="", full=False):
    return choose(list(files), diff, full)


def large_file(name):
    return "large-file" in [leg["part"] for leg in select([name], lambda _: "", False)["library"]]


class Scope(unittest.TestCase):
    def test_full_tier_runs_every_platform_whatever_changed(self):
        self.assertEqual(pick("docs/a.md", full=True), {"full": True, "code": True, "core": ALL, "desktop": False, "components": True})

    def test_unknown_change_selects_everything_of_the_push_tier(self):
        self.assertEqual(choose(None, None, False), {"full": False, "code": True, "core": ALL, "desktop": True, "components": True})

    def test_documentation_alone_builds_nothing(self):
        for name in ("docs/images/a.png", "README.md", "sdk/rust/README.md", "LICENSE"):
            self.assertEqual(pick(name), {"full": False, "code": False, "core": [], "desktop": False, "components": False}, name)

    def test_documentation_that_is_compiled_counts_as_code(self):
        self.assertTrue(pick("sdk/vendor/md-5/README.md")["code"])
        self.assertTrue(pick("crates/vendor/rustic_core/README.md")["code"])
        self.assertEqual(pick("crates/vendor/rustic_core/src/id.rs")["core"], BOTH)

    def test_one_code_file_among_documents_starts_the_platforms(self):
        self.assertEqual(pick("docs/a.md", "src/links.rs")["core"], BOTH)

    def test_desktop_inputs(self):
        for name in ("windows/main.cpp", "native/shell.cpp", "tests/shell_activation.cpp"):
            self.assertTrue(pick(name)["desktop"], name)
        self.assertFalse(pick("src/links.rs")["desktop"])
        self.assertTrue(pick("Cargo.toml", diff='-version = "0.1.4"\n+version = "0.1.5"')["desktop"])
        self.assertFalse(pick("Cargo.toml", diff='+members = ["crates/base"]')["desktop"])

    def test_core_parts_by_system(self):
        scope = select(None, lambda name: "", True)
        parts = {system: [leg["part"] for leg in scope["core"] if leg["os"] == system] for system in ALL}
        self.assertEqual(parts, {"ubuntu-latest": ["lib", "integration", "wps"], "windows-latest": ["integration", "wps", "native"],
                                 "windows-11-arm": ["integration", "wps"], "macos-latest": ["lib", "integration"]})
        legs = [(leg["os"], leg["part"]) for leg in scope["library"] + scope["library_arm64"]]
        self.assertEqual(legs, [("windows-latest", part) for part in ("lib", "managed", "sync", "extra", "large-file", "large-file-rclone")]
                         + [("windows-11-arm", part) for part in ("lib", "managed", "sync", "extra")])
        scope = select(["docs/a.md"], lambda name: "", False)
        self.assertEqual(scope["library"] + scope["library_arm64"], [])

    def test_components(self):
        for name in ("mount-helper/vfs.go", "crates/serve/src/vfs_mount/owned_write.rs", "sdk/java/build.sh", "sdk/captcha-yolo/requirements.txt"):
            self.assertTrue(pick(name)["components"], name)
        self.assertFalse(pick("sdk/rust/src/client.rs")["components"])

    def test_large_file_code(self):
        self.assertTrue(large_file("crates/formats/src/large_file_chunk_local.rs"))
        self.assertTrue(large_file("crates/base/src/large_file_chunk.rs"))
        self.assertTrue(large_file("crates/base/src/native_replacement.rs"))
        self.assertFalse(large_file("src/links.rs"))
        for part in ("large-file", "large-file-rclone"):
            leg = {"os": "windows-latest", "part": part}
            self.assertIn(leg, select(["crates/formats/src/large_file_chunk_local.rs"], lambda name: "", False)["library"])
            self.assertIn(leg, select(None, lambda name: "", True)["library"])
            self.assertNotIn(leg, select(["src/links.rs"], lambda name: "", False)["library"])

    def test_code_keeps_its_jobs_when_it_moves_to_another_crate(self):
        self.assertTrue(large_file("crates/pack/src/large_file_chunk_local.rs"))
        self.assertIn("windows-11-arm", pick("crates/io/src/fiber.rs")["core"])
        self.assertIn("macos-latest", pick("crates/io/build.rs")["core"])

    def test_arm64_by_path_and_by_changed_lines(self):
        for name in ("build.rs", "sdk/transfer-io/src/fiber.rs", ".cargo/config.toml", "native/blake3/blake3_neon.c"):
            self.assertIn("windows-11-arm", pick(name)["core"], name)
        self.assertIn("windows-11-arm", pick("src/a.rs", diff='+#[cfg(target_arch = "aarch64")]')["core"])
        self.assertNotIn("windows-11-arm", pick("docs/a.md", "src/a.rs", diff="+let a = 1;")["core"])

    def test_macos_by_changed_lines(self):
        self.assertIn("macos-latest", pick("crates/engine/src/moves.rs", diff=' #[cfg(target_os = "macos")]')["core"])
        self.assertNotIn("macos-latest", pick("crates/engine/src/moves.rs")["core"])

    def test_macos_file_backend_without_a_platform_line(self):
        for name in ("sdk/transfer-io/src/macos_file.rs", "crates/io/src/macos_file.rs", "sdk/transfer-io/src/file.rs"):
            self.assertIn("macos-latest", pick(name)["core"], name)


class Moves(unittest.TestCase):
    """changes() and select() on a real repository."""

    def scope(self, edit):
        with tempfile.TemporaryDirectory() as root:
            def git(*args):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=root, check=True, capture_output=True)
            old, new = pathlib.Path(root, "src/fiber.rs"), pathlib.Path(root, "crates/io/src/fiber.rs")
            old.parent.mkdir(parents=True)
            old.write_text("".join(f"fn f{i}() {{}}\n" for i in range(80)) + '#[cfg(target_arch = "aarch64")]\nfn g() {}\n')
            git("init", "-q"); git("add", "-A"); git("commit", "-qm", "a")
            new.parent.mkdir(parents=True)
            old.rename(new)
            new.write_text(edit(new.read_text()))
            git("add", "-A"); git("commit", "-qm", "b")
            before = os.getcwd()
            os.chdir(root)
            try:
                files, moved, origin = ci_scope.changes("HEAD~1")
                self.assertEqual(origin, {"crates/io/src/fiber.rs": "src/fiber.rs"})
                return [leg["os"] for leg in select(files, lambda name: "", False, moved)["core"]]
            finally:
                os.chdir(before)

    def test_exact_move_adds_no_platform(self):
        self.assertEqual(set(self.scope(lambda text: text)), set(BOTH))

    def test_move_with_an_edit_is_a_change(self):
        self.assertIn("windows-11-arm", self.scope(lambda text: text.replace("fn f3()", "fn h3()")))


class TestedCommit(unittest.TestCase):
    def tested(self, *core, run="failure", library="failure"):
        """`core` holds a (job conclusion, compile step conclusion) pair for each core job."""
        jobs = [{"name": "core (x)", "conclusion": job, "steps": [{"name": ci_scope.COMPILE, "conclusion": step}]}
                for job, step in core]
        if core:
            jobs.append({"name": "library (x)", "conclusion": library, "steps": []})
        return ci_scope.was_tested({"conclusion": run}, jobs + [{"name": "scripts", "conclusion": "failure", "steps": []}])

    def test_failed_tests_are_a_result(self):
        self.assertTrue(self.tested(("failure", "success"), ("success", "success")))

    def test_one_platform_without_a_build_or_an_end_leaves_the_commit_untested(self):
        for job in (("failure", "failure"), ("cancelled", "success"), ("skipped", None)):
            self.assertFalse(self.tested(("success", "success"), job), job)

    def test_library_tests_that_never_ran_leave_the_commit_untested(self):
        self.assertFalse(self.tested(("success", "success"), library="skipped"))

    def test_arm64_counts_only_when_it_was_chosen(self):
        def tested(*arm64):
            jobs = [{"name": "library (x)", "conclusion": "failure", "steps": []}]
            return ci_scope.was_tested({"conclusion": "failure"}, jobs + [
                {"name": name, "conclusion": conclusion, "steps": []} for name, conclusion in arm64])
        self.assertTrue(tested(("library-build-arm64", "skipped"), ("library-arm64", "skipped")))
        self.assertFalse(tested(("library-build-arm64 (x)", "failure"), ("library-arm64 (x, lib)", "failure")))
        self.assertFalse(tested(("library-arm64 (x, lib)", "cancelled")))
        self.assertFalse(tested(("library-arm64", "skipped")))

    def test_a_policy_failure_before_any_platform_is_no_result(self):
        self.assertFalse(self.tested())

    def test_the_compile_step_exists_under_this_name(self):
        text = (pathlib.Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(text.count(f"- name: {ci_scope.COMPILE}\n"), 2)


if __name__ == "__main__":
    unittest.main()
