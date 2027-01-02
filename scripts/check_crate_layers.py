#!/usr/bin/env python3
"""Keep the engine crates in one dependency direction and every source in one place.

A crate may depend only on the crates listed for it below. Cargo already rejects
cycles, but not a new edge that later forces one. A source that no module declares
is usually an old path restored by a merge, next to the file that replaced it.
The seal of the processor family proof is only hidden between crates, so this
script also refuses every implementation except the one of the workspace registry.
"""
import posixpath
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDK = {"wps365-sdk", "cloudsync-transfer-io", "protocol-digest", "cloudsync-workspace-state"}
# Lowest layer first. The value is everything that the crate may name.
LAYERS = {
    "cloudsync-base": SDK,
    "cloudsync-drives": SDK | {"cloudsync-base"},
    "cloudsync-formats": SDK | {"cloudsync-base"},
    "cloudsync-store": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats"},
    "cloudsync-engine": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats", "cloudsync-store"},
    "cloudsync-wps": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats", "cloudsync-store", "cloudsync-engine"},
    "cloudsync-direct": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats", "cloudsync-store", "cloudsync-engine"},
    "cloudsync-server": SDK | {"cloudsync-base", "cloudsync-formats", "cloudsync-store", "cloudsync-engine", "cloudsync-wps"},
    "cloudsync-managed": SDK | {"cloudsync-base", "cloudsync-formats", "cloudsync-store", "cloudsync-engine"},
    "cloudsync-restic": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats", "cloudsync-store", "cloudsync-engine"},
    "cloudsync-serve": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats", "cloudsync-store", "cloudsync-engine"},
    "cloudsync": SDK | {"cloudsync-base", "cloudsync-drives", "cloudsync-formats", "cloudsync-store", "cloudsync-engine", "cloudsync-wps", "cloudsync-direct", "cloudsync-server", "cloudsync-managed", "cloudsync-restic", "cloudsync-serve"},
}
# What only the tests of a crate may name as well.
TEST_LAYERS = {"cloudsync-managed": {"cloudsync-server"}}
SEAL = "VerifiedWorkspaceFamilySealed"
SEAL_TRAIT = "crates/base/src/processor_family.rs"
SEAL_PROOF = "crates/engine/src/processor_family_gate.rs"


def dependencies(manifest, *kinds):
    """Names of the dependencies of these kinds, for every target."""
    for table in [manifest, *manifest.get("target", {}).values()]:
        for kind in kinds:
            for name, spec in table.get(kind, {}).items():
                yield spec.get("package", name) if isinstance(spec, dict) else name


def fixtures(manifest):
    """Dependencies whose test fixtures a product build would contain."""
    for table in [manifest, *manifest.get("target", {}).values()]:
        for kind in ("dependencies", "build-dependencies"):
            for name, spec in table.get(kind, {}).items():
                if isinstance(spec, dict) and "test-fixtures" in spec.get("features", []):
                    yield name
    for enabled in manifest.get("features", {}).values():
        yield from (name.split("/")[0].rstrip("?") for name in enabled if name.endswith("/test-fixtures"))


def check_layers(manifests):
    """`manifests` maps a path to its parsed Cargo.toml. Returns the violations."""
    local = {m["package"]["name"]: path for path, m in manifests.items() if "package" in m}
    errors = []
    for path, manifest in manifests.items():
        name = manifest.get("package", {}).get("name")
        if name in SDK or name is None:
            allowed = SDK
        elif name in LAYERS:
            allowed = LAYERS[name]
        else:
            errors.append((path, f"{name} has no entry in scripts/check_crate_layers.py"))
            continue
        refused = set(dependencies(manifest, "dependencies", "build-dependencies")) - allowed
        refused |= set(dependencies(manifest, "dev-dependencies")) - allowed - TEST_LAYERS.get(name, set())
        for used in sorted(refused & set(local)):
            errors.append((path, f"{name} must not depend on {used}"))
        for used in sorted(set(fixtures(manifest))):
            errors.append((path, f"only dev-dependencies may enable the test fixtures of {used}"))
    return errors


def declared(path, text):
    """Files that `path` can declare as modules or include."""
    base, stem = posixpath.split(path)
    stem = stem.removesuffix(".rs")
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    own = base if stem in ("lib", "main", "mod") else posixpath.join(base, stem)
    for name in re.findall(r"\bmod\s+(\w+)\s*;", text):
        for folder in {base, own}:
            yield posixpath.join(folder, name + ".rs")
            yield posixpath.join(folder, name, "mod.rs")
    for name in re.findall(r'#\s*\[\s*path\s*=\s*"([^"\n]+)"|\binclude!\s*\(\s*"([^"\n]+)"', text):
        yield posixpath.normpath(posixpath.join(base, name[0] or name[1]))


def orphans(sources):
    """`sources` maps the tracked Rust files of the engine crates to their text."""
    used = {name for path, text in sources.items() for name in declared(path, text)}
    return sorted(path for path in sources
                  if path not in used and not re.search(r"(?:^|/)src/(?:lib|main|bin/[^/]+)\.rs$", path))


def forged_proofs(sources):
    """Files that name the seal, other than its definition and its one implementation.

    A test module at the end of a source is not part of the program.
    """
    for path, text in sorted(sources.items()):
        text = re.sub(r"(?ms)^#\[cfg\(test\)\]\r?\nmod \w+ \{.*?^\}", "", text)
        uses = len(re.findall(rf"\b{SEAL}\b", text))
        if path == SEAL_PROOF:
            uses -= len(re.findall(rf"\b{SEAL}\s+for\s+VerifiedProcessorFamily\b", text))
        if uses and path != SEAL_TRAIT:
            yield path


def main():
    listed = subprocess.run(["git", "ls-files", "-z", "--", ":(glob)**/Cargo.toml", ":(glob)**/*.rs"],
                            cwd=ROOT, check=True, capture_output=True).stdout.decode("utf-8")
    names = [name for name in listed.split("\0") if name and (ROOT / name).is_file()]
    members = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["members"]
    manifests = {path: tomllib.loads((ROOT / path).read_text(encoding="utf-8"))
                 for path in ["Cargo.toml", *(member + "/Cargo.toml" for member in members)]}
    rust = {name: (ROOT / name).read_text(encoding="utf-8", errors="replace")
            for name in names if name.endswith(".rs")}
    sources = {name: text for name, text in rust.items() if re.match(r"(?:crates/[^/]+/)?src/", name)}
    errors = check_layers(manifests)
    errors += [(path, "no module declares this file") for path in orphans(sources)]
    errors += [(path, f"only {SEAL_PROOF} may implement the processor family proof") for path in forged_proofs(rust)]
    for path, message in errors:
        print(f"::error file={path}::{message}")
    print(f"{len(manifests)} manifests and {len(sources)} sources checked, {len(errors)} errors")
    return 1 if errors or not sources else 0


if __name__ == "__main__":
    sys.exit(main())
