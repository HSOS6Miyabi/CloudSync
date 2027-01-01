#requires -Version 7.2
# Runs the tests listed in gated-fixtures.psd1. Used by every CI job that needs
# them, so the skip list and the exact runs cannot drift apart.
#   -Core   all targets, minus the tests that have their own exact run
#   -Suite  each listed test alone. Required coverage: a renamed, ignored or
#           filtered-out test fails here instead of passing with zero tests run
#   -List   prints the names that -Core skips, or that -Suite runs, and stops
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = 'Core')][switch]$Core,
    [Parameter(Mandatory, ParameterSetName = 'Suite')][string]$Suite,
    # The optimized profile and features of the shipping agent, in the directory
    # of its explicit target. Everything else uses the host build, so that one
    # job never compiles the same crates into two directories.
    [Parameter(ParameterSetName = 'Suite')][switch]$Shipping,
    [Parameter(ParameterSetName = 'Suite')][string]$Target,
    [switch]$List
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$hosted = $env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted'
$platforms = @('any')
if ($IsWindows) { $platforms += 'windows' }
if ($hosted) { $platforms += 'hosted' }
if ($hosted -and $IsWindows) { $platforms += 'hosted-windows' }

$table = @((Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'gated-fixtures.psd1')).Suites)
foreach ($entry in $table) {
    if ($entry.Platform -cnotin 'any','windows','hosted','hosted-windows' -or !$entry.Name -or !$entry.Select -or !$entry.Tests) {
        throw "Malformed fixture suite $($entry.Name)"
    }
}
$names = @($table.Tests)
if (@($names | Sort-Object -Unique -CaseSensitive).Count -ne $names.Count) { throw 'A fixture is listed twice' }
$active = @($table | Where-Object { $_.Platform -cin $platforms })

$options = @('test', '--locked')
if ($Target) { $options += @('--target', $Target) }
if ($Core) {
    $skips = @($active | Where-Object { $_.Skip -ne $false } | ForEach-Object { $_.Tests })
    if ($List) { return $skips }
    if ($IsWindows) { & "$PSScriptRoot/hosted-core-temp.ps1" }
    $filters = @($skips | ForEach-Object { '--skip'; $_ })
    # One failing binary must not hide the results of the others.
    & cargo @options --all-targets --no-fail-fast -- @filters
    exit $LASTEXITCODE
}

$entries = @($active | Where-Object { $_.Name -ceq $Suite })
if (!$entries) {
    $known = @($table | Where-Object { $_.Name -ceq $Suite })
    if (!$known) { throw "Unknown fixture suite $Suite" }
    throw "Fixture suite $Suite requires platform $($known.Platform -join ' or ')"
}
if ($hosted -and $env:RUNNER_ARCH -cnotin 'X64','ARM64') { throw 'Unexpected hosted fixture architecture' }
if ($List) { return @($entries.Tests) }
if ($Shipping) { $options += @('--release', '--features', 'cloudsync/webdav-http3') }

# The restored owner must come from one of the two reviewed ACL outcomes.
function Test-FreshOwnerEvidence([string[]]$Output, [string]$Test) {
    $prefix = "test $Test ... "
    $marked = @($Output | ForEach-Object { $_.StartsWith($prefix) ? $_.Substring($prefix.Length) : $_ } |
        Where-Object { $_.StartsWith('OWN_SERVER_FRESH_OWNER ') })
    if ($marked.Count -ne 1) { return $false }
    $proof = [regex]::Match($marked[0], '^OWN_SERVER_FRESH_OWNER reference_owner_matches_user=(true|false|unknown) reference_acl_qualified=(true|false) legacy_refusal_exercised=(true|false)$')
    if (!$proof.Success) { return $false }
    $owner = $proof.Groups[1].Value; $qualified = $proof.Groups[2].Value; $legacy = $proof.Groups[3].Value
    return $qualified -cne $legacy -and !($owner -ceq 'false' -and $qualified -ceq 'true')
}

function Invoke-ExactTest([hashtable]$Entry, [string]$Test) {
    if ($Entry.Runner) {
        $global:LASTEXITCODE = 0
        try { & (Join-Path $PSScriptRoot $Entry.Runner) -Fixture $Test | Out-Host }
        catch { return $_.Exception.Message }
        return
    }
    $libtest = @('--exact', '--test-threads=1', '--color', 'never')
    if ($Entry.Ignored) { $libtest += '--ignored' }
    if ($Entry.NoCapture) { $libtest += '--nocapture' }
    $output = @(& cargo @options @($Entry.Select) $Test -- @libtest 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $output | Out-Host
    if ($code -ne 0) { return "cargo exited with $code" }
    if (@($output -cmatch '^running 1 test$').Count -ne 1) { return 'the test was not executed exactly once' }
    if (@($output -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;').Count -ne 1) { return 'expected 1 passed, 0 failed, 0 ignored' }
    if ($Entry.Evidence -ceq 'fresh-owner') {
        if (!(Test-FreshOwnerEvidence $output $Test)) { return 'fresh-owner evidence is missing, malformed or inconsistent' }
    } elseif ($Entry.Evidence -and @($output -cmatch ([regex]::Escape($Entry.Evidence) + '$')).Count -ne 1) {
        return "expected one $($Entry.Evidence) line"
    }
}

$count = 0
$failed = [Collections.Generic.List[string]]::new()
foreach ($entry in $entries) {
    $settings = $entry.Env ?? @{}
    $saved = @{}
    try {
        foreach ($key in $settings.Keys) {
            $saved[$key] = [Environment]::GetEnvironmentVariable($key)
            [Environment]::SetEnvironmentVariable($key, $settings[$key])
        }
        foreach ($test in $entry.Tests) {
            $count++
            $reason = Invoke-ExactTest $entry $test
            if ($reason) {
                # Run the rest as well: one failure must not hide another.
                $failed.Add("$test ($reason)")
                Write-Host "::error title=Required fixture failed::${test}: $reason"
            }
        }
    } finally {
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
    }
}
if ($failed.Count) { throw "$($failed.Count) of $count required $Suite fixtures failed:`n$($failed -join "`n")" }
Write-Output "All $count required $Suite fixtures passed."
exit 0
