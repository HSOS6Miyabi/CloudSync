# Runs `cargo test`, or the programs that another job built with
# scripts/test-programs.mjs when CLOUDSYNC_TEST_PROGRAMS is set. The output and the
# exit code mean the same. Takes one array, because a function would drop the "--".
function Invoke-CargoTest([string[]]$Arguments) {
    if ($env:CLOUDSYNC_TEST_PROGRAMS) { & node "$PSScriptRoot/../scripts/test-programs.mjs" run @Arguments }
    else { & cargo @Arguments }
}
