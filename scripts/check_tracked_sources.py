#!/usr/bin/env python3
"""Fail when a build input is referenced but not tracked by git.

An uncommitted or ignored file builds locally and breaks every clean checkout.
Only literal references are read. Paths built from variables are skipped, apart
from the CMake source directory and names with a variable part, which must match
at least one tracked file.
"""
import fnmatch
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Top-level directories that git tracks. main() fills this in.
TOP = ""
SOURCE = r"\.(?:cpp|c|h|inc|def|in|manifest|ps1|png|ico|rc)"
# Not vendored or generated, so every reference below is ours to keep valid.
FOREIGN = re.compile(r"(?:^|/)(?:vendor|node_modules)/")
# Build outputs that a script or workflow creates before it reads them.
OUTPUT = re.compile(r"^(?:target|dist|windows/(?:build|\.winapp))(?:/|$)")
# Developer-only header behind a macro that no build defines.
OPTIONAL = {("windows/managed_workspace_picker_panel_view.h",
             "managed_workspace_picker_panel_layout_fixture.h")}


def blank(comment, text):
    """Keep offsets, and therefore reported line numbers, unchanged."""
    return re.sub(r"(?m)^[ \t]*%s.*$" % comment, lambda m: " " * len(m[0]), text)


def cmake(path, text):
    base = posixpath.dirname(path)
    text = blank("#", text)
    for m in re.finditer(r'"([^"\n]+%s)"|(?<![\w/.}$-])((?:\.\./)?[\w./-]+%s)(?![\w.])' % (SOURCE, SOURCE), text):
        name = m[1] or m[2]
        name = name.replace("${CMAKE_CURRENT_SOURCE_DIR}/", "")
        # Generated headers, restored SDK files and absolute or cache paths.
        if name.startswith(("${", ".winapp/", "/")) or " " in name:
            continue
        yield m.start(), name, [posixpath.join(base, re.sub(r"\$\{\w+\}", "*", name))]


def include(path, text):
    base = posixpath.dirname(path)
    for m in re.finditer(r'(?m)^[ \t]*#[ \t]*include[ \t]+"([^"\n]+)"', text):
        name = m[1].replace("\\", "/")
        if (path, name) not in OPTIONAL:
            # Same directory first, then the include paths used by build.rs.
            yield m.start(), name, [posixpath.join(d, name) for d in (base, "native", "windows")]


def rust(path, text):
    base = posixpath.dirname(path)
    text = blank("//", text)
    for m in re.finditer(r'\binclude(?:_str|_bytes)?!\s*\(\s*"([^"\n]+)"|'
                         r'#\s*\[\s*path\s*=\s*"([^"\n]+)"\s*\]', text):
        yield m.start(), m[1] or m[2], [posixpath.join(base, m[1] or m[2])]
    if posixpath.basename(path) == "build.rs":
        for m in re.finditer(r'"((?:\.\./)*%s/[\w./-]+\.\w+)"' % TOP, text):
            yield m.start(), m[1], [posixpath.join(base, m[1])]


def cargo(path, text):
    base = posixpath.dirname(path)
    for m in re.finditer(r'(?m)^(?!\s*#).*?\bpath\s*=\s*"([^"\n]+)"', text):
        name = m[1] if m[1].endswith(".rs") else m[1] + "/Cargo.toml"
        yield m.start(), name, [posixpath.join(base, name)]


def inno(path, text):
    base = posixpath.dirname(path)
    for m in re.finditer(r'(?m)^(?:Source:\s*|[ \t]*#include\s+)"([^"{\n]+)"', text):
        name = m[1].replace("\\", "/")
        yield m.start(), name, [posixpath.join(base, name)]


def powershell(path, text):
    base = posixpath.dirname(path)
    for m in re.finditer(r"Join-Path \$PSScriptRoot '([^'\n]+\.\w+)'|"
                         r"\$PSScriptRoot[/\\]([\w./\\-]+\.\w+)", text):
        name = (m[1] or m[2]).replace("\\", "/")
        yield m.start(), name, [posixpath.join(base, name)]
    for m in re.finditer(r"Join-Path \$root \(?['\"](%s[/\\][\w./\\-]+\.\w+)['\"]" % TOP, text):
        name = m[1].replace("\\", "/")
        yield m.start(), name, [name]


def workflow(_path, text):
    text = blank("#", text)
    for m in re.finditer(r"(?<![\w/.\\}-])(?:\./)?(%s/[\w./-]+\.(?:ps1|py|sh|mjs|cjs|png|toml|yaml|txt))\b" % TOP, text):
        yield m.start(), m[1], [m[1]]
    for m in re.finditer(r"cmake -S ([\w./-]+)", text):
        yield m.start(), m[1], [m[1] + "/CMakeLists.txt"]
    for m in re.finditer(r"--test ([a-z]\w*)", text):
        yield m.start(), m[1], ["%stests/%s%s" % (member, m[1], file) for member in ("", "*/") for file in (".rs", "/main.rs")]


def rules(path):
    name = posixpath.basename(path)
    if name == "CMakeLists.txt":
        return cmake
    if name == "Cargo.toml":
        return cargo
    if path.startswith(".github/workflows/"):
        return workflow
    if name.endswith((".iss", ".iss.inc")):
        return inno
    return {".rs": rust, ".ps1": powershell, ".c": include, ".cpp": include,
            ".h": include, ".inc": include}.get(posixpath.splitext(name)[1])


def main():
    global TOP
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    tracked = set(listed.decode("utf-8").split("\0")) - {""}
    TOP = "(?:%s)" % "|".join(sorted({re.escape(name.split("/")[0]) for name in tracked if "/" in name}))
    checked, missing = 0, []
    for path in sorted(tracked):
        scan = None if FOREIGN.search(path) else rules(path)
        source = ROOT / path
        if scan is None or not source.is_file():
            continue
        text = source.read_text(encoding="utf-8", errors="replace")
        for offset, name, candidates in scan(path, text):
            candidates = [posixpath.normpath(c) for c in candidates]
            if any(OUTPUT.match(c) for c in candidates):
                continue
            checked += 1
            if not any(c in tracked or "*" in c and fnmatch.filter(tracked, c) for c in candidates):
                missing.append((path, text.count("\n", 0, offset) + 1, name))
    for path, line, name in missing:
        print("::error file=%s,line=%d::%s is referenced here but is not tracked by git" % (path, line, name))
    print("%d references checked, %d missing" % (checked, len(missing)))
    # An empty scan means a pattern or the checkout is broken, not that all is well.
    return 1 if missing or not checked else 0


if __name__ == "__main__":
    sys.exit(main())
