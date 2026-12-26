"""Read-only release gate: require compiled WebDAV H2/H3 and explicit CA support."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

REQUIRED = ("webdav_http2", "webdav_http3", "webdav_tls_ca")


def validate_capabilities(raw):
    if len(raw) > 65536:
        raise ValueError("oversized transport-capabilities output")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate transport capability field")
            result[key] = value
        return result

    data = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise ValueError("transport-capabilities must be a JSON object")
    missing = [key for key in REQUIRED if data.get(key) is not True]
    if missing:
        raise ValueError("shipping agent lacks: " + ", ".join(missing))


def check(binary):
    binary = binary.resolve(strict=True)
    if not binary.is_file():
        raise ValueError("agent is not a regular file")
    result = subprocess.run(
        [str(binary), "transport-capabilities"], capture_output=True,
        timeout=15, check=False,
    )
    if result.returncode or result.stderr:
        raise ValueError("transport-capabilities command failed")
    validate_capabilities(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    args = parser.parse_args()
    try:
        check(args.agent)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"Release transport check failed: {error}", file=sys.stderr)
        return 1
    print("Release agent transport capabilities: H2, H3, explicit CA")
    return 0


if __name__ == "__main__":
    sys.exit(main())
