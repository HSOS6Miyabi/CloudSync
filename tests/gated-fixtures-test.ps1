#requires -Version 7.2
# Pure regression: load the exact fixture selector and replace cargo with
# synthetic list/results. Does not run any real fixtures or compile Rust.
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'gated-fixtures.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Fixture runner source parse failed' }
foreach ($name in @('Get-TestCount', 'Invoke-OtherTests')) {
    $functions = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name }, $false))
    if ($functions.Count -ne 1) { throw "Expected exactly one $name" }
    . ([scriptblock]::Create($functions[0].Extent.Text))
}
function Check($condition, [string]$label) { if (!$condition) { throw "FAIL: $label" } }
function Set-MockCargo([string[]]$Listed, [int]$Passed) {
    $script:listed = $Listed
    $script:passed = $Passed
    $script:calls = [Collections.Generic.List[object]]::new()
}
function Invoke-CargoTest([string[]]$Arguments) {
    $script:calls.Add($Arguments)
    $global:LASTEXITCODE = 0
    if ('--list' -cin $Arguments) { $script:listed | ForEach-Object { '{0}: test' -f $_ } }
    else {
        "running $script:passed tests"
        "test result: ok. $script:passed passed; 0 failed; 0 ignored;"
    }
}
Write-Output 'Synthetic fixture selection assertions (mock cargo only)'
$table = @((Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'gated-fixtures.psd1')).Suites)
$loopback = @($table | Where-Object { $_.Name -ceq 'wps-loopback' })
$large = @($table | Where-Object { $_.Name -ceq 'wps-large' -and $_.Platform -ceq 'windows' } | ForEach-Object { $_.Tests })
Check ($loopback.Count -eq 1 -and $large.Count -eq 2 -and $loopback[0].Least -ge 100) 'actual WPS table and runnable floor'
$entry = $loopback[0]
$options = @('test', '--locked', '--workspace')
$run = $options + '--no-fail-fast' + $entry.Select + '--' + '--color' + 'never'
$regular = @(1..$entry.Least | ForEach-Object { "regular_mock_test_$_" })

# Linux: the known Windows-only suite has no selectors on this platform.
$platforms = @('any', 'hosted')
$active = @($table | Where-Object { $_.Platform -cin $platforms })
Set-MockCargo $regular $entry.Least
$reason = Invoke-OtherTests $entry
Check (!$reason -and $calls.Count -eq 2 -and ($calls[1] -join '|') -ceq ($run -join '|')) 'inactive exclusion runs all tests without skip'
Set-MockCargo $regular ($entry.Least - 1)
$reason = Invoke-OtherTests $entry
Check ($reason -eq "only $($entry.Least - 1) tests were run" -and $calls.Count -eq 2) 'inactive exclusion does not weaken runnable floor'

# A valid exclusion must not hide a misspelled or non-exact suite.
$bad = $entry.Clone(); $bad.Except = @('wps-large', 'missing-exclusion')
Set-MockCargo $regular $entry.Least
$reason = Invoke-OtherTests $bad
Check ($reason -and $calls.Count -eq 0) 'unknown exclusion fails before cargo'
$table += @{ Name = 'non-exact-exclusion'; Platform = 'windows'; Filter = 'not-an-exact-name' }
$bad.Except = @('non-exact-exclusion')
$reason = Invoke-OtherTests $bad
Check ($reason -and $calls.Count -eq 0) 'inactive filter-only exclusion fails before cargo'
$table += @{ Name = 'empty-exclusion'; Platform = 'windows'; Tests = @() }
$bad.Except = @('empty-exclusion')
$reason = Invoke-OtherTests $bad
Check ($reason -and $calls.Count -eq 0) 'inactive empty list fails before cargo'
$table += @{ Name = 'blank-exclusion'; Platform = 'windows'; Tests = @('valid_name', ' ') }
$bad.Except = @('blank-exclusion')
$reason = Invoke-OtherTests $bad
Check ($reason -and $calls.Count -eq 0) 'blank test name is not a valid exclusion'

# Windows: the exact two large tests are separately scheduled as before.
$platforms = @('any', 'hosted', 'windows', 'hosted-windows')
$active = @($table | Where-Object { $_.Platform -cin $platforms })
Set-MockCargo ($regular + $large) $entry.Least
$reason = Invoke-OtherTests $entry
$expected = $run + @($large | ForEach-Object { '--skip'; $_ })
Check (!$reason -and $calls.Count -eq 2 -and ($calls[1] -join '|') -ceq ($expected -join '|')) 'Windows skips exactly the two large tests'
Set-MockCargo ($regular + $large[0]) $entry.Least
$reason = Invoke-OtherTests $entry
Check ($reason -and $calls.Count -eq 1) 'missing active test fails after list'
Set-MockCargo ($regular + $large + ('prefix_' + $large[0])) $entry.Least
$reason = Invoke-OtherTests $entry
Check ($reason -and $calls.Count -eq 1) 'substring collision fails after list'
Write-Output 'GATED_FIXTURE_EXCLUSION_SYNTHETIC_ASSERTIONS_PASS'
