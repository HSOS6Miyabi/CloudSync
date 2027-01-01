#!/usr/bin/env bash
set -euo pipefail
agent="$(realpath "$1")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export RESTIC_PASSWORD=cloudsync-interop-test-password
# A backup needs a registered workspace. Keep its registration out of the real home folder.
export HOME="$tmp/home" XDG_STATE_HOME="$tmp/home"
mkdir -p "$HOME"
mkdir -p "$tmp/source" "$tmp/rust-repo" "$tmp/go-repo"
printf 'first version' > "$tmp/source/sample"
printf '{"backend":"local","processor_family":"restic","options":{"root":"%s"}}\n' "$tmp/rust-repo" > "$tmp/rust.json"
printf '{"backend":"local","processor_family":"restic","options":{"root":"%s"}}\n' "$tmp/go-repo" > "$tmp/go.json"

"$agent" --processor-family restic restic --storage "$tmp/rust.json" init
"$agent" --desktop-profile restic-interop --processor-family restic --enroll-processor-family \
  restic --storage "$tmp/rust.json" backup --root "$tmp/source" --state "$tmp/state" --label interop
restic -r "$tmp/rust-repo" check --read-data
restic -r "$tmp/rust-repo" dump latest /workspace/sample > "$tmp/restic-read"
cmp "$tmp/restic-read" "$tmp/source/sample"
"$agent" --desktop-profile restic-interop restic --storage "$tmp/rust.json" backup --root "$tmp/source" --state "$tmp/state" --label interop > "$tmp/unchanged"
grep -Fx null "$tmp/unchanged"

mkdir -p "$tmp/external/.cloudsync-work"
cp "$tmp/source/sample" "$tmp/external/sample"
printf 'reserved directory entry' > "$tmp/external/.cloudsync-work/metadata"
printf 'colon' > "$tmp/external/name:with-colon"
printf 'backslash' > "$tmp/external/name\\with-backslash"
restic -r "$tmp/go-repo" init --repository-version 2
(cd "$tmp" && restic -r "$tmp/go-repo" backup external)
"$agent" restic --storage "$tmp/go.json" check --read-data
"$agent" restic --storage "$tmp/go.json" tree --snapshot latest > "$tmp/tree"
python3 - "$tmp/tree" > "$tmp/path" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    paths=[json.loads(line)["path"] for line in f]
matches=[p for p in paths if p.endswith("/sample") or p=="sample"]
assert len(matches)==1,matches
print(matches[0])
PY
"$agent" restic --storage "$tmp/go.json" export --snapshot latest --path "$(cat "$tmp/path")" --output "$tmp/cloudsync-read"
cmp "$tmp/cloudsync-read" "$tmp/source/sample"
python3 - "$tmp/tree" "$tmp/path" <<'PY'
import json,sys
from pathlib import Path
prefix=Path(sys.argv[2]).read_text().strip().removesuffix("sample")
with open(sys.argv[1]) as f:
    paths={json.loads(line)["path"] for line in f}
for name in (".cloudsync-work/metadata","name:with-colon","name\\with-backslash"):
    assert prefix+name in paths, (prefix+name, paths)
PY
prefix="$(sed 's/sample$//' "$tmp/path")"
"$agent" restic --storage "$tmp/go.json" export --snapshot latest --path "$prefix.cloudsync-work/metadata" --output "$tmp/reserved"
cmp "$tmp/reserved" "$tmp/external/.cloudsync-work/metadata"
"$agent" restic --storage "$tmp/go.json" export --snapshot latest --path "${prefix}name:with-colon" --output "$tmp/colon"
cmp "$tmp/colon" "$tmp/external/name:with-colon"
"$agent" restic --storage "$tmp/go.json" export --snapshot latest --path "${prefix}name\\with-backslash" --output "$tmp/backslash"
cmp "$tmp/backslash" "$tmp/external/name\\with-backslash"
printf 'Restic bidirectional format compatibility verified\n'
