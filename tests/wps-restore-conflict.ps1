# Run from PowerShell with TEMP set to a private local test directory.
# A shared Cargo target can reuse an older cloudsync library even when the
# integration test is rebuilt. Keep both target and build-dir unique per run.
[CmdletBinding()]
param(
    [ValidateRange(1, 256)]
    [int] $Jobs = [Environment]::ProcessorCount
)

. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$cases = @(
    'restore_conflict::offline_replacement_matching_local_edit_holds_prior_until_valid_readback'
    'restore_conflict::restored_leaf_with_same_name_replacement_rejects_short_and_corrupt_conflict'
    'owned_local_delete_rechecks_one_scan_remote_omission'
)
$original = @{}
foreach ($key in 'CARGO_TARGET_DIR','CARGO_BUILD_BUILD_DIR','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_DEBUG','TEMP','TMP') {
    $original[$key] = [Environment]::GetEnvironmentVariable($key,'Process')
}

Push-Location -LiteralPath $repo
try {
    $head = git rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Cannot identify CloudSync revision' }
    $run = Join-Path ([IO.Path]::GetTempPath()) ("wps-restore-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $run -ErrorAction Stop | Out-Null
    Write-Output "WPS restore test evidence retained in $run"
    Set-Content -LiteralPath (Join-Path $run 'head.txt') -Value $head
    $env:TEMP = (New-Item -ItemType Directory -Path (Join-Path $run 'temp')).FullName
    $env:TMP = $env:TEMP
    $env:CARGO_TARGET_DIR = Join-Path $run 'target'
    $env:CARGO_BUILD_BUILD_DIR = $env:CARGO_TARGET_DIR
    $env:CARGO_PROFILE_DEV_DEBUG = '0'
    $env:CARGO_PROFILE_TEST_DEBUG = '0'
    $build = Join-Path $run 'build.jsonl'
    cargo test --offline --locked -j $Jobs --features owned-wps-loopback-fixture --test wps_mock --no-run --message-format=json > $build
    if ($LASTEXITCODE -ne 0) { throw "Cargo build failed. Inspect $build" }
    $artifacts = @(Get-Content -LiteralPath $build | ForEach-Object {
        $item = $_ | ConvertFrom-Json
        if ($item.reason -eq 'compiler-artifact' -and $item.target.name -in 'cloudsync','wps_mock') {
            $item
        }
    })
    $exe = $null
    foreach ($relative in 'src/lib.rs','tests/wps_mock.rs') {
        $source = (Resolve-Path -LiteralPath $relative).Path
        $found = @($artifacts | Where-Object { $_.target.src_path -eq $source })
        if ($found.Count -ne 1 -or $found[0].fresh -ne $false) {
            throw "Expected one freshly compiled artifact for $source"
        }
        if ($relative -eq 'tests/wps_mock.rs') { $exe = $found[0].executable }
    }
    if (-not $exe -or -not [IO.Path]::GetFullPath($exe).StartsWith(
        ($env:CARGO_TARGET_DIR + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Expected the test executable inside the isolated target'
    }
    (Get-InstallerBlake3 -Path $exe) | Set-Content -LiteralPath (Join-Path $run 'binary.blake3')
    foreach ($case in $cases) {
        $log = Join-Path $run ($case.Replace('::','-') + '.log')
        & $exe --exact $case > $log 2>&1
        $exitCode = $LASTEXITCODE
        $lines = Get-Content -LiteralPath $log
        if ($exitCode -ne 0 -or $lines -cnotcontains "test $case ... ok" -or
            -not ($lines -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;')) {
            throw "Expected one successful named test. Inspect $log"
        }
        Write-Output "PASS $case"
    }
} finally {
    foreach ($key in $original.Keys) {
        [Environment]::SetEnvironmentVariable($key,$original[$key],'Process')
    }
    Pop-Location
}