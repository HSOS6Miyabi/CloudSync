#!/usr/bin/env python3
"""Check that every caller of a reusable workflow grants the permissions it requests.

GitHub rejects the whole caller when one job asks for more, even a job that would be
skipped. For release.yml that shows only when a release is due, and actionlint does
not report it.
"""
import pathlib
import sys

LEVELS = {"none": 0, "read": 1, "write": 2}
LOCAL = "./.github/workflows/"


def level(permissions, scope):
    if isinstance(permissions, str):  # read-all or write-all
        return LEVELS[permissions.removesuffix("-all")]
    return LEVELS[permissions.get(scope, "none")]


def excess(requested, granted):
    """Scopes that are requested at a higher level than granted."""
    scopes = {"any other scope"} if isinstance(requested, str) else set()
    for permissions in (requested, granted):
        scopes |= set() if isinstance(permissions, str) else set(permissions)
    return sorted(scope for scope in scopes if level(requested, scope) > level(granted, scope))


def check_calls(workflows):
    """Errors as (caller file, message) for workflows given as {file name: parsed YAML}."""
    errors = []

    def visit(root, name, granted):
        workflow = workflows[name]
        # Without its own block a called workflow gets what the caller grants.
        default = workflow.get("permissions", granted)
        for job_name, job in workflow["jobs"].items():
            permissions = job.get("permissions", default)
            if name != root:
                for scope in excess(permissions, granted):
                    errors.append((root, f"{name} job {job_name} requests more than {root} grants: {scope}"))
            if job.get("uses", "").startswith(LOCAL):
                visit(root, job["uses"].removeprefix(LOCAL), permissions)

    for name, workflow in workflows.items():
        # The repository default can be changed outside the code, so assume the smallest.
        visit(name, name, {"contents": "read", "packages": "read"})
    return errors


def main():
    import yaml

    folder = pathlib.Path(__file__).resolve().parents[1] / ".github/workflows"
    workflows = {path.name: yaml.safe_load(path.read_text(encoding="utf-8")) for path in sorted(folder.glob("*.yml"))}
    errors = check_calls(workflows)
    for name, message in errors:
        print(f"::error file=.github/workflows/{name}::{message}")
    print(f"{len(workflows)} workflows checked, {len(errors)} errors")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
