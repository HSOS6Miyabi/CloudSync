import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from check_workflow_calls import check_calls


def workflow(permissions=None, calls=None, **jobs):
    """Jobs are given as name=permissions; calls names the workflow a job "call" uses."""
    made = {name: {} if value is None else {"permissions": value} for name, value in jobs.items()}
    if calls:
        made.setdefault("call", {})["uses"] = "./.github/workflows/" + calls
    return {"jobs": made, **({} if permissions is None else {"permissions": permissions})}


READ = {"contents": "read"}


class WorkflowCalls(unittest.TestCase):
    def test_a_job_that_asks_for_more_than_the_release_grants(self):
        found = check_calls({
            "release.yml": workflow(READ, calls="ci.yml"),
            "ci.yml": workflow(READ, build=None, scope={"contents": "read", "actions": "read"}),
        })
        self.assertEqual(found, [("release.yml", "ci.yml job scope requests more than release.yml grants: actions")])

    def test_the_calling_job_can_grant_more_or_less_than_its_workflow(self):
        ci = workflow(READ, scope={"actions": "read"})
        self.assertEqual(check_calls({"release.yml": workflow(READ, calls="ci.yml", call={"actions": "write"}), "ci.yml": workflow({}, scope={"actions": "read"})}), [])
        self.assertEqual(len(check_calls({"release.yml": workflow("write-all", calls="ci.yml", call={}), "ci.yml": ci})), 1)

    def test_nested_calls_cannot_regain_a_permission(self):
        found = check_calls({
            "release.yml": workflow(READ, calls="ci.yml"),
            "ci.yml": workflow(calls="nightly.yml"),
            "nightly.yml": workflow({"contents": "write"}, build=None),
        })
        self.assertIn(("release.yml", "nightly.yml job build requests more than release.yml grants: contents"), found)

    def test_inherited_and_shorthand_permissions(self):
        self.assertEqual(check_calls({"a.yml": workflow("read-all", calls="b.yml"), "b.yml": workflow(build=None)}), [])
        self.assertEqual(len(check_calls({"a.yml": workflow(READ, calls="b.yml"), "b.yml": workflow("read-all", build=None)})), 1)


if __name__ == "__main__":
    unittest.main()
