import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from check_test_jobs import check, release_build

CI = ".github/workflows/ci.yml"


class TestJobs(unittest.TestCase):
    def test_script_called_through_another_script(self):
        self.assertEqual(check({CI: "run: ./tests/a.ps1", "tests/a.ps1": ". b.ps1", "tests/b.ps1": ""}, "", set()), [])

    def test_script_without_a_job(self):
        self.assertIn("tests/a.ps1 has no job", check({CI: "run: ./tests/other-a.ps1", "tests/a.ps1": ""}, "", set())[0])

    def test_two_scripts_that_call_only_each_other(self):
        self.assertEqual(len(check({CI: "", "tests/a.py": "b.py", "tests/b.py": "a.py"}, "", set())), 2)

    def test_manual_list_stays_true(self):
        self.assertIn("has a job now", check({CI: "tests/a.py", "tests/a.py": ""}, "", {"a.py"})[0])
        self.assertIn("does not exist", check({CI: ""}, "", {"a.py"})[0])

    def test_suite_needs_its_exact_name(self):
        table = "            Name = 'wps'\n"
        self.assertEqual(check({CI: "-Suite wps-large"}, table, set()), ["suite wps has no job"])
        self.assertEqual(check({CI: "-Suite wps\n"}, table, set()), [])

    def test_fault_needs_a_debug_build(self):
        test = "#[test]\nfn a() {\n    use cloudsync_transfer_io::fault::arm;\n}\n"
        self.assertEqual(len(release_build("a.rs", test)), 1)
        self.assertEqual(release_build("a.rs", "#[cfg(debug_assertions)]\n" + test), [])
        module = "fn product() {{}}\n{}\nmod tests {{\n    use cloudsync_transfer_io::fault::arm;\n}}\n"
        self.assertEqual(len(release_build("a.rs", module.format("#[cfg(test)]"))), 1)
        self.assertEqual(release_build("a.rs", module.format("#[cfg(all(test, debug_assertions))]")), [])


if __name__ == "__main__":
    unittest.main()
