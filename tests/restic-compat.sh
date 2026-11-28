#!/usr/bin/env bash
set -euo pipefail
agent="$(realpath "$1")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export RESTIC_PASSWORD=cloudsync-interop-test-password
mkdir -p "$tmp/source" "$tmp/rust-repo" "$tmp/go-repo"
printf 'first version' > "$tmp/source/sample"
printf '{"backend":"local","options":{"root":"%s"}}\n' "$tmp/rust-repo" > "$tmp/rust.json"
printf '{"backend":"local","options":{"root":"%s"}}\n' "$tmp/go-repo" > "$tmp/go.json"

"$agent" restic --storage "$tmp/rust.json" init
"$agent" restic --storage "$tmp/rust.json" backup --root "$tmp/source" --state "$tmp/state" --label interop
restic -r "$tmp/rust-repo" check --read-data
restic -r "$tmp/rust-repo" dump latest /workspace/sample > "$tmp/restic-read"
cmp "$tmp/restic-read" "$tmp/source/sample"
"$agent" restic --storage "$tmp/rust.json" backup --root "$tmp/source" --state "$tmp/state" --label interop > "$tmp/unchanged"
grep -Fx null "$tmp/unchanged"

restic -r "$tmp/go-repo" init --repository-version 2
(cd "$tmp" && restic -r "$tmp/go-repo" backup source)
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
printf 'Restic bidirectional format compatibility verified\n'
