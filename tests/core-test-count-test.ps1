#requires -Version 7.2
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/core-test-count.ps1"
function Check($condition, [string]$label) { if (!$condition) { throw "FAIL: $label" } }
function Count-Lines([string[]]$lines) {
    $state = New-CoreTestCounts
    foreach ($line in $lines) { Add-CoreTestCountLine $state $line }
    Complete-CoreTestCounts $state
}
function Must-Fail([scriptblock]$body, [string]$label) {
    $failed = $false
    try { & $body } catch { $failed = $true }
    Check $failed $label
}
# Synthetic output, not claims that these are real tests.
$mixed = Count-Lines @(
    'Counting one test program', 'running 4 tests',
    'running 100 tests', 'test result: ok. 100 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;',
    'test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;',
    'Finished counting one test program: exit 0',
    'Counting one test program', 'running 0 tests',
    'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 7 filtered out;',
    'Finished counting one test program: exit 0'
)
Check ($mixed.Programs -eq 2 -and $mixed.Selected -eq 4 -and $mixed.Executed -eq 3 -and $mixed.Ignored -eq 1 -and $mixed.Passed -eq 3) 'outer only, zero selections allowed'
Assert-CoreTestCounts $mixed 'synthetic' 3 4
Must-Fail { Assert-CoreTestCounts $mixed 'synthetic' 4 4 } 'ignored cannot meet runnable floor'
Must-Fail { Assert-CoreTestCounts $mixed 'synthetic' 3 5 } 'selected manifest mismatch'
$ignored = Count-Lines @('Counting one test program', 'running 1 test',
    'test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;',
    'Finished counting one test program: exit 0')
Check ($ignored.Selected -eq 1 -and $ignored.Executed -eq 0 -and $ignored.Ignored -eq 1) 'ignored unexecuted'
Must-Fail { Assert-CoreTestCounts $ignored 'synthetic' 1 1 } 'all ignored fails'
$failed = Count-Lines @('Counting one test program', 'running 2 tests',
    'test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;',
    'Finished counting one test program: exit 101')
Check ($failed.Executed -eq 2 -and $failed.FailedPrograms -eq 1 -and $failed.Failed -eq 1) 'actual failed parent counted honestly'
Must-Fail { Assert-CoreTestCounts $failed 'synthetic' 2 2 } 'failed parent cannot pass'
$crash = Count-Lines @('Counting one test program', 'running 2 tests', 'Finished counting one test program: exit 1')
Must-Fail { Assert-CoreTestCounts $crash 'synthetic' 0 } 'missing summary fails'
$overflow = Count-Lines @('Counting one test program', 'running 2 tests', 'Finished counting one test program: exit 3221225725',
    'Counting one test program', 'running 1 test',
    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;',
    'Finished counting one test program: exit 0')
Check ($overflow.Programs -eq 2 -and $overflow.FailedPrograms -eq 1 -and $overflow.Executed -eq 1) 'a Windows crash code does not stop the count'
Must-Fail { Assert-CoreTestCounts $overflow 'synthetic' 0 } 'a crashed program fails'
$contradiction = Count-Lines @('Counting one test program', 'running 2 tests',
    'test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;',
    'Finished counting one test program: exit 0')
Must-Fail { Assert-CoreTestCounts $contradiction 'synthetic' 0 } 'success exit contradiction fails'
$incomplete = Count-Lines @('Counting one test program', 'running 2 tests',
    'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;')
Must-Fail { Assert-CoreTestCounts $incomplete 'synthetic' 0 } 'missing end marker fails'
$mismatch = Count-Lines @('Counting one test program', 'running 1 test',
    'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;',
    'Finished counting one test program: exit 0')
Must-Fail { Assert-CoreTestCounts $mismatch 'synthetic' 0 } 'outer total mismatch fails'
Write-Output 'CORE_COUNT_SYNTHETIC_ASSERTIONS_PASS (synthetic parser only)'

