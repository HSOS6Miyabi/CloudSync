#!/usr/bin/env sh
# Single-command Linux / macOS native transaction verification harness.
# Covers Seat C: OUT-01A, OUT-01B, OUT-12, OUT-18, OUT-20 Unix (P0).
#
# Usage:
#   sh scripts/verify-unix-native.sh [--skip-512] [--target-dir <DIR>]
#
# Notes:
# - Must be run on a real Linux or macOS host (not Windows / WSL1).
# - Default mode executes both standard unit/integration suites AND the two
#   explicit 512 MiB zero-copy acceptance tests (--ignored).
# - Uses isolated temporary directories only; never touches user data or
#   system configuration.
# - Preserves natural exit codes and prints per-selector pass/fail + timing.

set -eu

SKIP_512=0
TARGET_DIR="${CARGO_TARGET_DIR:-}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-512)
            SKIP_512=1
            shift
            ;;
        --target-dir)
            if [ "$#" -lt 2 ]; then
                printf 'error: --target-dir requires a path argument\n' >&2
                exit 2
            fi
            TARGET_DIR="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,15p' "$0"
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

OS_NAME="$(uname -s 2>/dev/null || printf unknown)"
case "$OS_NAME" in
    Linux|Darwin)
        ;;
    *)
        printf 'HOLD: scripts/verify-unix-native.sh requires Linux or macOS (detected: %s)\n' "$OS_NAME" >&2
        exit 2
        ;;
esac

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [ -n "$TARGET_DIR" ]; then
    export CARGO_TARGET_DIR="$TARGET_DIR"
fi

printf '================================================================\n'
printf 'CloudSync Unix Native Verification Harness (Seat C / P0)\n'
printf '================================================================\n'
printf 'Date (UTC) : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf 'Git HEAD   : %s\n' "$(git rev-parse --short HEAD 2>/dev/null || printf unknown)"
printf 'Host / OS  : %s\n' "$(uname -a)"
printf 'Rustc      : %s\n' "$(rustc --version)"
printf 'Cargo      : %s\n' "$(cargo --version)"
printf 'Umask      : %s\n' "$(umask)"
printf 'TMPDIR     : %s\n' "${TMPDIR:-/tmp}"
if df -T "${TMPDIR:-/tmp}" >/dev/null 2>&1; then
    printf 'TMPDIR FS  :\n'
    df -T "${TMPDIR:-/tmp}"
else
    printf 'TMPDIR FS  :\n'
    df -h "${TMPDIR:-/tmp}"
fi
printf '512 MiB    : %s\n' "$([ "$SKIP_512" -eq 0 ] && printf 'ENABLED' || printf 'SKIPPED (--skip-512; PARTIAL only)')"
printf '================================================================\n\n'

TOTAL_STEPS=0
PASSED_STEPS=0
FAILED_STEPS=0
SKIPPED_STEPS=0

run_step() {
    step_id="$1"
    step_desc="$2"
    shift 2
    TOTAL_STEPS=$((TOTAL_STEPS + 1))
    printf '\n[%s] %s\n' "$step_id" "$step_desc"
    printf '  cmd: %s\n' "$*"
    start_ts="$(date +%s)"
    set +e
    "$@"
    rc=$?
    set -e
    end_ts="$(date +%s)"
    elapsed=$((end_ts - start_ts))
    if [ "$rc" -eq 0 ]; then
        PASSED_STEPS=$((PASSED_STEPS + 1))
        printf '  RESULT: PASS (exit=%d, %ds)\n' "$rc" "$elapsed"
    else
        FAILED_STEPS=$((FAILED_STEPS + 1))
        printf '  RESULT: FAIL (exit=%d, %ds)\n' "$rc" "$elapsed" >&2
    fi
}

# ------------------------------------------------------------------
# 1. OUT-01A / OUT-01B / OUT-12: cloudsync-base atomic rename & retirement
# ------------------------------------------------------------------
run_step \
    "OUT-01A/rename" \
    "Descriptor-relative rename_no_replace_at (exact inode, no-clobber)" \
    cargo test --locked -p cloudsync-base --lib -- \
    rename::held_parent_noreplace_moves_exact_inode_and_refuses_foreign_destination \
    --exact --nocapture

run_step \
    "OUT-01B/retirement" \
    "Unix in-place retirement qualification (OrdinarySharedUid HOLD, crash recovery, inode-reuse disambiguation/HOLD, symlink/hardlink/gw-parent)" \
    cargo test --locked -p cloudsync-base --lib -- \
    model::unix_native_retirement::tests:: \
    --nocapture

if [ "$SKIP_512" -eq 0 ]; then
    run_step \
        "OUT-01B/512MiB" \
        "Real 512 MiB zero-copy Unix in-place overwrite & history retirement (--ignored)" \
        cargo test --locked -p cloudsync-base --lib -- \
        model::unix_native_retirement::tests::unix_in_place_real_512mib_overwrite_and_history_zero_copy \
        --exact --ignored --nocapture
else
    SKIPPED_STEPS=$((SKIPPED_STEPS + 1))
    printf '\n[OUT-01B/512MiB] SKIPPED (--skip-512; NOT counted as PASS)\n'
fi

# ------------------------------------------------------------------
# 2. OUT-01A / OUT-01B: Native Server single-stage publish & crash-restart
# ------------------------------------------------------------------
run_step \
    "OUT-01A/stage-removal" \
    "Unix owned upload stage removal refuses foreign/symlink/hardlink objects" \
    cargo test --locked -p cloudsync-engine --lib -- \
    server_upload_state::owned_stage_removal_refuses_every_other_object \
    --exact --nocapture

run_step \
    "OUT-01A/restart" \
    "Unix native Server single-stage restart before/after rename & foreign HOLD" \
    cargo test --locked -p cloudsync-server --lib -- \
    server::server_unix_single_stage_real_restart_before_and_after_rename_and_foreign_hold \
    --exact --nocapture

run_step \
    "OUT-01A/races" \
    "Unix native Server concurrent create, symlink/dir/gw-parent, unknown commit HOLD" \
    cargo test --locked -p cloudsync-server --lib -- \
    server::server_unix_single_stage_concurrent_create_symlink_dir_and_unknown_commit_hold \
    --exact --nocapture

if [ "$SKIP_512" -eq 0 ]; then
    run_step \
        "OUT-01A/512MiB" \
        "Real 512 MiB Unix native Server single-stage absent-create without publish copy (--ignored)" \
        cargo test --locked -p cloudsync-server --lib -- \
        server::server_unix_single_stage_real_512mib_new_inode_without_publish_copy \
        --exact --ignored --nocapture
else
    SKIPPED_STEPS=$((SKIPPED_STEPS + 1))
    printf '\n[OUT-01A/512MiB] SKIPPED (--skip-512; NOT counted as PASS)\n'
fi

# ------------------------------------------------------------------
# 3. OUT-18: Unix SQLite WAL/SHM cs_unix_ro_nocreate & 2-process fcntl lock
# ------------------------------------------------------------------
run_step \
    "OUT-18/unix-ro-vfs" \
    "Unix cs_unix_ro_nocreate VFS, 2-process fcntl lock retention, killed-owner, sidecar-disappearance races, unknown-receipt HOLD" \
    cargo test --locked -p cloudsync-workspace-state --lib -- \
    unix_ro_vfs::tests:: \
    --nocapture

run_step \
    "OUT-18/workspace-state-all" \
    "Full cloudsync-workspace-state crate suite on Unix" \
    cargo test --locked -p cloudsync-workspace-state --lib -- --nocapture

# ------------------------------------------------------------------
# 4. OUT-20 / OUT-11 Unix: Restic linked-folder read-only proof
# ------------------------------------------------------------------
run_step \
    "OUT-20/restic-linked-proof" \
    "Restic linked-folder canonical-target read-only format proof (zero mkdir on missing target)" \
    cargo test --locked -p cloudsync-restic --lib -- \
    restic::format_proof_tests:: \
    --nocapture

printf '\n================================================================\n'
printf 'Summary: total=%d passed=%d failed=%d skipped=%d\n' \
    "$TOTAL_STEPS" "$PASSED_STEPS" "$FAILED_STEPS" "$SKIPPED_STEPS"
printf '================================================================\n'

if [ "$FAILED_STEPS" -ne 0 ]; then
    exit 1
fi
exit 0
