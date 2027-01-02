#requires -Version 7.2
# Runs the tests listed in gated-fixtures.psd1. Used by every CI job that needs
# them, so the skip list and the exact runs cannot drift apart.
#   -Core   lib (the unit tests), integration (every other target) or all, minus
#           the tests that have their own exact run. On Windows lib leaves out
#           the slow modules, which managed, sync and extra run
#   -Suite  the listed tests only, one process each or one for a Batch entry.
#           Required coverage: a renamed, ignored or filtered-out test fails here
#           instead of passing with zero tests run
#   -Parts  checks on the built library that lib and the slow parts together run every
#           test that has no exact run, each of them once, and notes how many each
#           part has to start. A module that moved to another crate fails here
#   -List   prints the names that -Core skips, or that -Suite runs, and stops
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = 'Core')][ValidateSet('all','lib','managed','sync','extra','integration')][string]$Core,
    [Parameter(Mandatory, ParameterSetName = 'Suite')][string]$Suite,
    [Parameter(Mandatory, ParameterSetName = 'Parts')][switch]$Parts,
    # Without debug assertions and with the features of the shipping agent.
    [Parameter(ParameterSetName = 'Suite')][switch]$Shipping,
    [switch]$List
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/cargo-test.ps1"
$hosted = $env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted'
$platforms = @('any')
if ($IsWindows) {
    $platforms += 'windows'
    # 1 is a client. Windows Server has no Explorer registration of sync folders.
    if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) { $platforms += 'windows-client' }
}
if ($hosted) { $platforms += 'hosted' }
if ($hosted -and $IsWindows) { $platforms += 'hosted-windows' }

$table = @((Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'gated-fixtures.psd1')).Suites)
foreach ($entry in $table) {
    if ($entry.Platform -cnotin 'any','windows','windows-client','hosted','hosted-windows' -or !$entry.Name -or !$entry.Select -or
        @('Tests','Filter','Except' | Where-Object { $entry[$_] }).Count -ne 1 -or ($entry.Expect -and !$entry.Tests) -or
        ($entry.Batch -and ($entry.Runner -or $entry.NoCapture -or $entry.Evidence -or $entry.Expect))) {
        throw "Malformed fixture suite $($entry.Name)"
    }
}
$names = @($table | ForEach-Object { $_.Tests } | Where-Object { $_ })
if (@($names | Sort-Object -Unique -CaseSensitive).Count -ne $names.Count) { throw 'A fixture is listed twice' }
$active = @($table | Where-Object { $_.Platform -cin $platforms })

# --workspace finds a test in whichever member its module or file lives.
$options = @('test', '--locked', '--workspace')
$skips = @($active | Where-Object { $_.Skip -ne $false -and $_.Tests } | ForEach-Object { $_.Tests })
# Windows runs the slow modules of the library beside the rest of it. A part leaves out
# what another one takes from its module. $least is the smallest believable number of
# tests for each part.
$slow = [ordered]@{
    managed = @('local_managed_repository::', 'managed_local_profile::managed_preview_sync::',
        'managed_local_profile::managed_sync_tests::managed_selected_')
    sync = @('managed_local_profile::managed_sync_tests::')
    extra = @('direct_s3_processor_route::runtime::')
}
$least = @{ lib = 1400; managed = 80; sync = 30; extra = 30; integration = 250; all = 1650 }
function Get-CoreFilter([string]$Part) {
    $skips | ForEach-Object { '--skip'; $_ }
    if ($Part -ceq 'lib' -and $IsWindows) { $slow.Values | ForEach-Object { $_ } | ForEach-Object { '--skip'; $_ } }
    if (!$slow.Contains($Part)) { return }
    $slow.Keys | Where-Object { $_ -cne $Part } | ForEach-Object { $slow[$_] } | ForEach-Object {
        $taken = $_
        if (@($slow[$Part] | Where-Object { $taken.StartsWith($_) }).Count) { '--skip'; $taken }
    }
    $slow[$Part]
}
# The names of the library tests that these filters leave, with their program.
function Get-LibraryTest([string[]]$Filters) {
    $program = ''
    Invoke-CargoTest ($options + '--lib' + '--' + $Filters + '--list') 2>&1 | ForEach-Object {
        if ("$_" -cmatch '^\s*Running unittests .*[\\/]([^\\/]+?)(-[0-9a-f]+)?(\.exe)?\)$') { $program = $Matches[1] }
        elseif ("$_" -cmatch '^(\S+): test$') { "$program $($Matches[1])" }
    }
    if ($LASTEXITCODE -ne 0) { throw 'The library tests cannot be listed' }
}
$partsFile = Join-Path $PSScriptRoot '../target/test-parts.json'
if ($Parts) {
    $all = @(Get-LibraryTest @($skips | ForEach-Object { '--skip'; $_ }))
    $counts = [ordered]@{}
    $seen = [Collections.Generic.HashSet[string]]::new()
    $twice = [Collections.Generic.List[string]]::new()
    foreach ($part in @('lib') + $slow.Keys) {
        $tests = @(Get-LibraryTest @(Get-CoreFilter $part))
        if ($tests.Count -lt $least[$part]) { throw "$part has only $($tests.Count) tests, at least $($least[$part]) are expected. Did its modules move?" }
        foreach ($test in $tests) { if (!$seen.Add($test)) { $twice.Add($test) } }
        $counts[$part] = $tests.Count
    }
    $missing = @($all | Where-Object { !$seen.Contains($_) })
    if ($twice.Count -or $missing.Count -or $seen.Count -ne $all.Count) {
        throw "The parts do not add up to $($all.Count) tests. In no part: $($missing -join ', '). In two: $($twice -join ', ')"
    }
    $counts | ConvertTo-Json | Set-Content -LiteralPath $partsFile
    Write-Output "$($all.Count) library tests: $(($counts.Keys | ForEach-Object { "$_ $($counts[$_])" }) -join ', ')"
    exit 0
}
if ($Core -and $List) { return $skips }
# scripts/with-test-times.mjs notices a test program that ends without all results.
# The programs of another job always run through it.
if (!$List -and !$env:CLOUDSYNC_TEST_PROGRAMS) {
    $runner = Join-Path $PSScriptRoot '../scripts/with-test-times.mjs'
    $target = (rustc -vV | Select-String '^host: (.+)$').Matches[0].Groups[1].Value
    [Environment]::SetEnvironmentVariable("CARGO_TARGET_$($target.ToUpperInvariant().Replace('-', '_'))_RUNNER", "node $runner")
}
if ($Core) {
    if ($IsWindows) { & "$PSScriptRoot/hosted-core-temp.ps1" }
    $filters = @(Get-CoreFilter $Core)
    # One failing binary must not hide the results of the others.
    $targets = @(switch ($Core) {
        'all' { '--all-targets' }
        { $_ -cin 'lib', 'managed', 'sync', 'extra' } { '--lib' }
        # --benches would select the library again. --test=* is one word because
        # PowerShell on Unix expands a separate * to file names.
        'integration' { '--bins', '--examples', '--test=*' }
    })
    . "$PSScriptRoot/core-test-count.ps1"
    $counts = New-CoreTestCounts
    $times = [Collections.Generic.List[object]]::new()
    $binary = ''; $test = ''
    Invoke-CargoTest ($options + $targets + '--no-fail-fast' + '--' + $filters + '-Zunstable-options' + '--report-time') 2>&1 | ForEach-Object {
        # Cargo colours its own lines on hosted runners.
        $line = $_.ToString() -replace '\e\[[0-9;]*m'
        if ($line -cmatch '^\s*Running (?:unittests )?(\S+) \(') { $binary = $Matches[1] }
        Add-CoreTestCountLine $counts $line
        # Output of the test itself can separate its name from its result.
        if ($line -cmatch '^test (\S+)') { $test = $Matches[1] }
        if ($line -cmatch '(?:ok|FAILED)\S* <(\d+\.\d+)s>$') {
            $times.Add([pscustomobject]@{ Seconds = [double]$Matches[1]; Test = $test; Binary = $binary })
        }
        $line
    }
    $code = $LASTEXITCODE
    $slowest = @($times | Sort-Object Seconds -Descending | Select-Object -First 20)
    Write-Output "`n20 slowest of $($times.Count) timed tests:"
    $slowest | ForEach-Object { '{0,8:n1} s  {1}  {2}' -f $_.Seconds, $_.Binary, $_.Test }
    if ($env:GITHUB_STEP_SUMMARY) {
        @("### 20 slowest tests: $Core", '', '| Seconds | Binary | Test |', '|---:|---|---|') +
            @($slowest | ForEach-Object { '| {0:n1} | {1} | `{2}` |' -f $_.Seconds, $_.Binary, $_.Test }) >> $env:GITHUB_STEP_SUMMARY
    }
    $counts = Complete-CoreTestCounts $counts
    Write-Output "$Core outer programs $($counts.Programs): selected $($counts.Selected), executed $($counts.Executed), passed $($counts.Passed), failed $($counts.Failed), ignored $($counts.Ignored), measured $($counts.Measured)"
    if ($code -ne 0) {
        if ($counts.Errors.Count) { Write-Warning "Incomplete test counts: $($counts.Errors -join '; ')" }
        exit $code
    }
    $expected = $null
    if ($env:CLOUDSYNC_TEST_PROGRAMS) {
        $expected = (Get-Content -LiteralPath $partsFile -Raw | ConvertFrom-Json).$Core
        if ($null -eq $expected) { throw "No selected-test manifest count for $Core" }
    }
    Assert-CoreTestCounts $counts $Core $least[$Core] $expected
    if ($null -ne $expected) { Write-Output "All $expected tests of $Core were selected; $($counts.Executed) executed, $($counts.Ignored) ignored." }
    exit $code
}

$entries = @($active | Where-Object { $_.Name -ceq $Suite })
if (!$entries) {
    $known = @($table | Where-Object { $_.Name -ceq $Suite })
    if (!$known) { throw "Unknown fixture suite $Suite" }
    throw "Fixture suite $Suite requires platform $($known.Platform -join ' or ')"
}
if ($hosted -and $env:RUNNER_ARCH -cnotin 'X64','ARM64') { throw 'Unexpected hosted fixture architecture' }
if ($List) { return @($entries | ForEach-Object { $_.Tests ?? $_.Filter ?? $_.Except }) }
if ($Shipping) { $options += @('--profile', 'ci', '--features', 'cloudsync/webdav-http3') }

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
    $output = @(Invoke-CargoTest ($options + $Entry.Select + $Test + '--' + $libtest) 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $output | Out-Host
    if ($Entry.Expect) {
        if (@($output -cmatch '^running 1 test$').Count -ne 1) { return 'the test was not executed exactly once' }
        if ($code -eq 0) { return 'the test passes now: remove it from the expected failures' }
        if (@($output -cmatch '^test result: FAILED\. 0 passed; 1 failed;').Count -ne 1 -or !($output -join "`n").Contains($Entry.Expect)) {
            return "the test did not fail with: $($Entry.Expect)"
        }
        return
    }
    if ($code -ne 0) { return "cargo exited with $code" }
    if (@($output -cmatch '^running 1 test$').Count -ne 1) { return 'the test was not executed exactly once' }
    if (@($output -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;').Count -ne 1) { return 'expected 1 passed, 0 failed, 0 ignored' }
    if ($Entry.Evidence -ceq 'fresh-owner') {
        if (!(Test-FreshOwnerEvidence $output $Test)) { return 'fresh-owner evidence is missing, malformed or inconsistent' }
    } elseif ($Entry.Evidence -and @($output -cmatch ([regex]::Escape($Entry.Evidence) + '$')).Count -ne 1) {
        return "expected one $($Entry.Evidence) line"
    }
}

# Every member with matching targets reports its own count, zero for most of them.
function Get-TestCount([string[]]$Output) {
    $running = 0; $passed = 0
    foreach ($line in $Output) {
        if ($line -cmatch '^running (\d+) tests?$') { $running += [int]$Matches[1] }
        elseif ($line -cmatch '^test result: ok\. (\d+) passed; 0 failed;') { $passed += [int]$Matches[1] }
    }
    return @{ Running = $running; Passed = $passed }
}

# cargo succeeds when a filter matches nothing, for example after a rename.
function Invoke-FilteredTests([hashtable]$Entry) {
    $ignored = @(if ($Entry.Ignored) { '--ignored' })
    $output = @(Invoke-CargoTest ($options + '--no-fail-fast' + $Entry.Select + $Entry.Filter + '--' + $ignored + '--nocapture' + '--test-threads=1' + '--color' + 'never') 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $output | Out-Host
    $count = Get-TestCount $output
    if ($code -ne 0) { return "cargo exited with $code" }
    if ($count.Passed -lt ($Entry.Least ?? 1)) { return "only $($count.Passed) tests match the filter" }
}

# --skip takes any part of a name, so a name must not cover a second test.
# A suite listed in Except may be gated to another platform (for example
# wps-large is Windows-only); verify those names are absent on this platform
# rather than failing with "lists no test" or silently skipping them.
function Invoke-OtherTests([hashtable]$Entry) {
    # Validate against the full table before using only this platform's entries.
    # A valid Windows-only exclusion is empty on Linux, but a typo or empty suite must still fail.
    foreach ($suiteName in @($Entry.Except)) {
        $excluded = @($table | Where-Object { $_.Name -ceq $suiteName })
        if (!$excluded) { return "unknown excluded fixture suite $suiteName" }
        foreach ($suiteEntry in $excluded) {
            if (!$suiteEntry.Tests -or @($suiteEntry.Tests | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count) {
                return "the suite $suiteName lists no exact tests"
            }
        }
    }
    $known = @($table | Where-Object { $_.Name -cin $Entry.Except })
    $names = @($active | Where-Object { $_.Name -cin $Entry.Except } | ForEach-Object { $_.Tests } | Where-Object { $_ })
    $inactiveNames = @($known | Where-Object { $_.Platform -cnotin $platforms } | ForEach-Object { $_.Tests } | Where-Object { $_ })
    if (!$names -and !$inactiveNames) { return "the suite $($Entry.Except) lists no test" }
    $output = @(Invoke-CargoTest ($options + $Entry.Select + '--' + '--list') 2>&1 | ForEach-Object { $_.ToString() })
    if ($LASTEXITCODE -ne 0) { $output | Out-Host; return 'the tests cannot be listed' }
    $all = @($output | ForEach-Object { if ($_ -cmatch '^(\S+): test$') { $Matches[1] } })
    foreach ($name in $names) {
        $covered = @($all | Where-Object { $_.Contains($name) })
        if ($covered.Count -ne 1 -or $covered[0] -cne $name) { return "$name matches $($covered.Count) tests: $($covered -join ', ')" }
    }
    foreach ($name in $inactiveNames) {
        $covered = @($all | Where-Object { $_.Contains($name) })
        if ($covered.Count -ne 0) { return "inactive suite $($Entry.Except) test $name is present on this platform: $($covered -join ', ')" }
    }
    $skipsForRun = @($names | ForEach-Object { '--skip'; $_ })
    $output = @(Invoke-CargoTest ($options + '--no-fail-fast' + $Entry.Select + '--' + '--color' + 'never' + $skipsForRun) 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $output | Out-Host
    if ($code -ne 0) { return "cargo exited with $code" }
    $passed = (Get-TestCount $output).Passed
    if ($passed -lt ($Entry.Least ?? 1)) { return "only $passed tests were run" }
}

# One process for every name of the entry. Returns the reason for each name that
# is not proven to have run and passed. Output of a test can separate its name
# from its result, so the proof is: every name was started, and libtest counted
# exactly that many passes without a failure or an ignored test.
function Invoke-TestBatch([hashtable]$Entry) {
    $names = @($Entry.Tests)
    $total = $names.Count
    $ignored = @(if ($Entry.Ignored) { '--ignored' })
    # An entry can select several programs. Run them all.
    $output = @(Invoke-CargoTest ($options + '--no-fail-fast' + $Entry.Select + '--' + $ignored + '--exact' + "--test-threads=$($Entry.Threads ?? 1)" + '--color' + 'never' + $names) 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $output | Out-Host
    $started = @($output | ForEach-Object { if ($_ -cmatch '^test (\S+) \.\.\. ') { $Matches[1] } })
    $count = Get-TestCount $output
    $passed = $code -eq 0 -and $count.Running -eq $total -and $count.Passed -eq $total
    # libtest ends a failed run with the failed names, indented by four spaces.
    $listed = @($output | ForEach-Object { if ($_ -cmatch '^    (\S+)$') { $Matches[1] } })
    $reasons = [ordered]@{}
    foreach ($name in $names) {
        if ($name -cnotin $started) { $reasons[$name] = 'the test was not executed' }
        elseif ($name -cin $listed) { $reasons[$name] = 'failed' }
    }
    # A crash or an unexpected count names no test. Nothing is proven then.
    if (!$passed -and !$reasons.Count) {
        foreach ($name in $names) { $reasons[$name] = "no proof that it passed, cargo exited with $code" }
    }
    return $reasons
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
        $batch = if ($entry.Batch) { Invoke-TestBatch $entry }
        foreach ($test in @($entry.Tests ?? $entry.Filter ?? "all tests except $($entry.Except)")) {
            $count++
            $reason = if ($entry.Filter) { Invoke-FilteredTests $entry }
                elseif ($entry.Except) { Invoke-OtherTests $entry }
                elseif ($entry.Batch) { $batch[$test] }
                else { Invoke-ExactTest $entry $test }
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
