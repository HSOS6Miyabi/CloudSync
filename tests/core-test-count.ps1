# Count only the selected and final results of the outer test program.
function New-CoreTestCounts {
    return @{
        Active = $false; SelectedHere = $null; LastResult = $null
        Programs = 0; Selected = 0; Executed = 0; Passed = 0; Failed = 0
        Ignored = 0; Measured = 0; FailedPrograms = 0
        Errors = [Collections.Generic.List[string]]::new()
    }
}
function Add-CoreTestCountLine([hashtable]$State, [string]$Line) {
    if ($Line -ceq 'Counting one test program') {
        if ($State.Active) { $State.Errors.Add('Outer test program started without the previous end marker') }
        $State.Active = $true; $State.SelectedHere = $null; $State.LastResult = $null
        return
    }
    if ($Line -cmatch '^Finished counting one test program: exit (\d+)$') {
        # A crash on Windows ends with an NTSTATUS value, which is beyond Int32.
        $status = [long]$Matches[1]
        if (!$State.Active) { $State.Errors.Add('Outer test program end marker without a start'); return }
        $State.Active = $false
        $State.Programs++
        if ($status -ne 0) { $State.FailedPrograms++ }
        if ($null -eq $State.SelectedHere -or $null -eq $State.LastResult) {
            $State.Errors.Add("Outer test program exit $status has no complete libtest count")
            return
        }
        $result = $State.LastResult
        $executed = $result.Passed + $result.Failed + $result.Measured
        if ($State.SelectedHere -ne ($executed + $result.Ignored)) {
            $State.Errors.Add("Outer test program selected $($State.SelectedHere), but its final summary accounts for $($executed + $result.Ignored)")
            return
        }
        if (($status -eq 0 -and ($result.Kind -cne 'ok' -or $result.Failed -ne 0)) -or
            ($result.Failed -gt 0 -and $result.Kind -cne 'FAILED')) {
            $State.Errors.Add("Outer test program exit $status contradicts its final libtest result")
            return
        }
        $State.Selected += $State.SelectedHere
        $State.Executed += $executed
        $State.Passed += $result.Passed; $State.Failed += $result.Failed
        $State.Ignored += $result.Ignored; $State.Measured += $result.Measured
        return
    }
    if (!$State.Active) { return }
    if ($null -eq $State.SelectedHere -and $Line -cmatch '^running (\d+) tests?$') {
        $State.SelectedHere = [int]$Matches[1]
    }
    # Parent libtest writes its terminal summary after all synchronous child tests.
    # Keep only the last complete summary inside the parent's begin/end envelope.
    if ($Line -cmatch '^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; \d+ filtered out;') {
        $State.LastResult = @{
            Kind = $Matches[1]; Passed = [int]$Matches[2]; Failed = [int]$Matches[3]
            Ignored = [int]$Matches[4]; Measured = [int]$Matches[5]
        }
    }
}
function Complete-CoreTestCounts([hashtable]$State) {
    if ($State.Active) { $State.Errors.Add('Outer test program has no end marker'); $State.Active = $false }
    if (!$State.Programs) { $State.Errors.Add('No outer test program completed') }
    return $State
}
function Assert-CoreTestCounts([hashtable]$State, [string]$Part, [int]$Least, $Expected = $null) {
    if ($State.Errors.Count) { throw "$Part has incomplete test count evidence: $($State.Errors -join '; ')" }
    if ($State.FailedPrograms -or $State.Failed) { throw "$Part has failed outer test programs despite successful runner status" }
    if ($State.Executed -lt $Least) {
        throw "$Part executed only $($State.Executed) nonignored tests, at least $Least are expected (selected $($State.Selected), ignored $($State.Ignored))"
    }
    if ($null -ne $Expected -and $State.Selected -ne $Expected) { throw "$Part selected $($State.Selected) tests instead of $Expected" }
}

