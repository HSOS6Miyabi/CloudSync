#!/usr/bin/env bash
# Offline build with JDK and the pinned BLAKE3 jar: ./build.sh compile | test | examples | clean
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TASK="${1:-test}"
BUILD="$ROOT/build"
CLASSES="$BUILD/classes"
TEST_CLASSES="$BUILD/test-classes"
EXAMPLE_CLASSES="$BUILD/example-classes"
BLAKE3_JAR="$ROOT/lib/commons-codec-1.23.0.jar"
[[ -f "$BLAKE3_JAR" ]] || { echo "Missing pinned BLAKE3 dependency: $BLAKE3_JAR" >&2; exit 2; }

compile_main() {
  mkdir -p "$CLASSES"
  mapfile -t files < <(find "$ROOT/src/main/java" -name '*.java' -type f | sort)
  javac --release 17 -encoding UTF-8 -cp "$BLAKE3_JAR" -d "$CLASSES" "${files[@]}"
  cp -R "$ROOT/src/main/resources/." "$CLASSES/"
  echo "Compiled ${#files[@]} main sources (--release 17) -> build/classes"
}

compile_tests() {
  mkdir -p "$TEST_CLASSES"
  mapfile -t files < <(find "$ROOT/src/test/java" -name '*.java' -type f | sort)
  javac --release 17 -encoding UTF-8 -cp "$CLASSES:$BLAKE3_JAR" -d "$TEST_CLASSES" "${files[@]}"
  echo "Compiled ${#files[@]} test sources -> build/test-classes"
}

compile_examples() {
  mkdir -p "$EXAMPLE_CLASSES"
  mapfile -t files < <(find "$ROOT/examples" -name '*.java' -type f | sort)
  javac --release 17 -encoding UTF-8 -cp "$CLASSES:$BLAKE3_JAR" -d "$EXAMPLE_CLASSES" "${files[@]}"
  echo "Compiled ${#files[@]} examples -> build/example-classes"
}

case "$TASK" in
  clean)
    rm -rf "$BUILD"
    echo "Cleaned build/"
    ;;
  compile)
    compile_main
    ;;
  examples)
    compile_main
    compile_examples
    ;;
  test)
    rm -rf "$CLASSES" "$TEST_CLASSES"
    compile_main
    compile_tests
    java -Dfile.encoding=UTF-8 -Dcloudsync.java.root="$ROOT" -cp "$CLASSES:$TEST_CLASSES:$BLAKE3_JAR" com.cloudsync.wps.AllTests
    ;;
  live-smoke)
    compile_main
    if [[ -z "${WPS365_COOKIE_FILE:-}" && -z "${WPS365_COOKIE:-}" \
          && -z "${WPS_EMAIL:-}" && -z "${CAMPUS_USERNAME:-}" && -z "${NWAFU_USERNAME:-}" ]]; then
      echo "Set WPS365_COOKIE_FILE/WPS365_COOKIE, WPS_EMAIL/WPS_PASSWORD, or CAMPUS_USERNAME/CAMPUS_PASSWORD/TOTP_SECRET; never commit secrets." >&2
      exit 2
    fi
    java -Dfile.encoding=UTF-8 -cp "$CLASSES:$BLAKE3_JAR" com.cloudsync.wps.cli.Wps365LiveSmoke "$@"
    ;;
  *)
    echo "Usage: ./build.sh compile|test|examples|clean|live-smoke [CLI options]" >&2
    exit 2
    ;;
esac
