#!/usr/bin/env bash
set -euo pipefail
agent="$(realpath "$1")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export RESTIC_PASSWORD=cloudsync-interop-test-password
# The workspace registry and the Restic cache belong to this test alone.
export HOME="$tmp/home" XDG_STATE_HOME="$tmp/home" XDG_CACHE_HOME="$tmp/home/cache"
mkdir -p "$tmp/source" "$tmp/rust-repo" "$tmp/go-repo" "$tmp/home"
printf 'first version' > "$tmp/source/sample"
printf '{"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256","options":{"root":"%s"}}\n' "$tmp/rust-repo" > "$tmp/rust.json"
# Written before the format was recorded: the official repository has to prove it.
printf '{"backend":"local","processor_family":"restic","options":{"root":"%s"}}\n' "$tmp/go-repo" > "$tmp/go.json"
cp "$tmp/go.json" "$tmp/go.before"

"$agent" --processor-family restic restic --storage "$tmp/rust.json" init
"$agent" --processor-family restic --enroll-processor-family --desktop-profile interop \
  restic --storage "$tmp/rust.json" backup --root "$tmp/source" --state "$tmp/state" --label interop
restic -r "$tmp/rust-repo" check --read-data
restic -r "$tmp/rust-repo" dump latest /workspace/sample > "$tmp/restic-read"
cmp "$tmp/restic-read" "$tmp/source/sample"
"$agent" --desktop-profile interop \
  restic --storage "$tmp/rust.json" backup --root "$tmp/source" --state "$tmp/state" --label interop > "$tmp/unchanged"
grep -Fx null "$tmp/unchanged"

mkdir -p "$tmp/external/.cloudsync-work"
cp "$tmp/source/sample" "$tmp/external/sample"
printf 'reserved directory entry' > "$tmp/external/.cloudsync-work/metadata"
printf 'colon' > "$tmp/external/name:with-colon"
printf 'backslash' > "$tmp/external/name\\with-backslash"
if "$agent" restic --storage "$tmp/go.json" snapshots; then
  echo 'a folder without a repository proved a format' >&2
  exit 1
fi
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
cmp "$tmp/go.json" "$tmp/go.before"
printf 'Restic bidirectional format compatibility verified\n'
