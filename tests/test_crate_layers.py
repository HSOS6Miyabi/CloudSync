import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from check_crate_layers import check_layers, forged_proofs, orphans


def manifest(name, *uses, kind="dependencies", target=None):
    table = {kind: {use: {"path": "x"} for use in uses}}
    return {"package": {"name": name}, **({"target": {target: table}} if target else table)}


class Layers(unittest.TestCase):
    def check(self, *manifests):
        return [message for _, message in check_layers({str(i): m for i, m in enumerate(manifests)})]

    def test_engine_may_use_the_base_but_not_the_reverse(self):
        self.assertEqual(self.check(manifest("cloudsync", "cloudsync-base"), manifest("cloudsync-base")), [])
        self.assertEqual(self.check(manifest("cloudsync"), manifest("cloudsync-base", "cloudsync")),
                         ["cloudsync-base must not depend on cloudsync"])

    def test_platform_and_test_dependencies_count(self):
        for case in ({"target": "cfg(windows)"}, {"kind": "dev-dependencies"}):
            self.assertEqual(self.check(manifest("cloudsync"), manifest("wps365-sdk", "cloudsync", **case)),
                             ["wps365-sdk must not depend on cloudsync"], case)

    def test_only_tests_may_enable_fixtures(self):
        def engine(kind):
            return {**manifest("cloudsync"), kind: {"cloudsync-base": {"path": "x", "features": ["test-fixtures"]}}}

        refused = ["only dev-dependencies may enable the test fixtures of cloudsync-base"]
        self.assertEqual(self.check(engine("dev-dependencies"), manifest("cloudsync-base")), [])
        self.assertEqual(self.check(engine("dependencies"), manifest("cloudsync-base")), refused)
        forwarded = {**manifest("cloudsync"), "features": {"x": ["cloudsync-base/test-fixtures"]}}
        self.assertEqual(self.check(forwarded, manifest("cloudsync-base")), refused)

    def test_managed_may_start_a_server_only_in_its_tests(self):
        server = manifest("cloudsync-server")
        self.assertEqual(self.check(manifest("cloudsync-managed", "cloudsync-server", kind="dev-dependencies"), server), [])
        self.assertEqual(self.check(manifest("cloudsync-managed", "cloudsync-server"), server),
                         ["cloudsync-managed must not depend on cloudsync-server"])

    def test_a_new_crate_needs_a_layer(self):
        self.assertEqual(len(self.check(manifest("cloudsync-new"))), 1)


class Orphans(unittest.TestCase):
    def test_every_kind_of_declaration_is_found(self):
        self.assertEqual(orphans({
            "src/lib.rs": 'mod a;\n#[path = "b_windows.rs"]\nmod b;\n',
            "src/a.rs": 'mod inner;\ninclude!("a_fixture.rs");\n',
            "src/a/inner.rs": "", "src/a_fixture.rs": "", "src/b_windows.rs": "",
        }), [])

    def test_a_restored_old_path_is_reported(self):
        self.assertEqual(orphans({
            "src/lib.rs": "pub use cloudsync_base::links;\n// mod links;\n", "src/links.rs": "",
            "crates/base/src/lib.rs": "pub mod links;\n", "crates/base/src/links.rs": "",
        }), ["src/links.rs"])


class FamilyProof(unittest.TestCase):
    def test_only_the_registry_token_may_implement_the_seal(self):
        seal = "impl sealed::VerifiedWorkspaceFamilySealed for "
        allowed = {
            "crates/base/src/processor_family.rs": "pub trait VerifiedWorkspaceFamilySealed {}",
            "crates/engine/src/processor_family_gate.rs": seal + "VerifiedProcessorFamily{}",
            "crates/drives/src/google_drive/mod.rs": "fn f(v:&impl VerifiedWorkspaceFamily){}",
        }
        self.assertEqual(list(forged_proofs(allowed)), [])
        for path in ("crates/engine/src/processor_family_gate.rs", "src/wps.rs", "tests/x.rs"):
            forged = {**allowed, path: allowed.get(path, "") + seal + "Forged{}"}
            self.assertEqual(list(forged_proofs(forged)), [path])
        tested = "#[cfg(test)]\nmod tests {\n    " + seal + "Refusing{}\n}\n"
        self.assertEqual(list(forged_proofs({**allowed, "src/wps.rs": tested})), [])
        self.assertEqual(list(forged_proofs({**allowed, "src/wps.rs": tested + seal + "Forged{}"})), ["src/wps.rs"])


if __name__ == "__main__":
    unittest.main()
