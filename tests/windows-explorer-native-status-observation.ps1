# Opt-in helper for the existing disposable hosted Windows Explorer fixture.
# Reads only the already bound fixture window/row/Status column. No F5,
# selection, view/column change, navigation, Shell registration or input.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted-only Explorer status observation' }
function Get-NativeStatusObservation($Window,[IntPtr]$ExpectedHwnd,[uint32]$ExpectedPid,[string]$Directory,[string]$FileName) {
    # Require the exact existing view and window; never recover by selecting
    # another window or clicking/reselecting a file during observation.
    if ([IntPtr]([long]$Window.HWND) -ne $ExpectedHwnd -or
        $Window.Document.Folder.Self.Path -ine $Directory -or
        [int]$Window.Document.CurrentViewMode -ne 4) { throw 'HOLD: native status view identity changed' }
    [uint32]$actualPid=0
    if ([ExplorerInput]::GetWindowThreadProcessId($ExpectedHwnd,[ref]$actualPid) -eq 0 -or
        $actualPid -ne $ExpectedPid) { throw 'HOLD: native status window process changed' }
    $root=[Windows.Automation.AutomationElement]::FromHandle($ExpectedHwnd)
    if (!$root -or $root.Current.ProcessId -ne $ExpectedPid -or
        [long]$root.Current.NativeWindowHandle -ne [long]$ExpectedHwnd) { throw 'HOLD: native status UIA identity changed' }
    $file=$Window.Document.Folder.ParseName($FileName)
    if (!$file -or $file.Path -ine (Join-Path $Directory $FileName)) { throw 'HOLD: native status file identity changed' }
    $condition=New-Object System.Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::NameProperty),([string]$file.Name)
    $rows=@($root.FindAll([Windows.Automation.TreeScope]::Descendants,$condition)|Where-Object {
        $_.Current.ControlType -eq [Windows.Automation.ControlType]::DataItem -or
        $_.Current.ControlType -eq [Windows.Automation.ControlType]::ListItem
    })
    if ($rows.Count -ne 1) { return $null }
    # The accessible status must be an actual table cell associated with a
    # Status column, not an inferred CF attribute, icon ID, tooltip or row name.
    $candidates=@()
    foreach ($cell in $rows[0].FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)) {
        try {
            $pattern=$null
            if (!$cell.TryGetCurrentPattern([Windows.Automation.TableItemPattern]::Pattern,[ref]$pattern)) { continue }
            $headers=@($pattern.Current.GetColumnHeaderItems())
            if ($headers.Count -ne 1 -or $headers[0].Current.Name -cnotin @('Status','Availability status')) { continue }
            if ($cell.Current.IsOffscreen) { continue }
            $rect=$cell.Current.BoundingRectangle
            if ($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { continue }
            $x=[int]($rect.X+$rect.Width/2);$y=[int]($rect.Y+$rect.Height/2)
            if ([ExplorerInput]::RootAt($x,$y) -ne $ExpectedHwnd) { continue }
            $text=[string]$cell.Current.Name
            if ([string]::IsNullOrWhiteSpace($text)) {
                $vp=$null
                if ($cell.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern,[ref]$vp)) {$text=[string]$vp.Current.Value}
            }
            if ([string]::IsNullOrWhiteSpace($text) -or $text -ceq $headers[0].Current.Name -or $text -ceq $file.Name) { continue }
            $candidates+= [pscustomobject]@{text=$text;tick=[Diagnostics.Stopwatch]::GetTimestamp();header=$headers[0].Current.Name}
        } catch [Windows.Automation.ElementNotAvailableException] {}
    }
    if ($candidates.Count -ne 1) { return $null }
    return $candidates[0]
}
function Wait-NativeStatusObservation($Window,[IntPtr]$Hwnd,[uint32]$ExpectedPid,[string]$Directory,[string]$FileName,[scriptblock]$Accept) {
    $deadline=[Diagnostics.Stopwatch]::StartNew()
    $prior=$null
    do {
        $value=Get-NativeStatusObservation $Window $Hwnd $ExpectedPid $Directory $FileName
        if ($null -ne $value -and (& $Accept $value)) {
            # Require two consecutive, independently sampled visible cells.
            # Unknown/inaccessible/changed observations reset the confirmation;
            # an old sample cannot be bridged across a gap.
            if ($null -ne $prior -and $prior.header -ceq $value.header -and $prior.text -ceq $value.text) {
                $spacing=($value.tick-$prior.tick)*1000.0/[Diagnostics.Stopwatch]::Frequency
                if ($spacing -ge 200) {
                    return [pscustomobject]@{text=$value.text;header=$value.header;tick=$value.tick;firstConsistentTick=$prior.tick;observationSpacingMs=$spacing}
                }
            }
            $prior=$value
        } else {
            $prior=$null
        }
        Start-Sleep -Milliseconds 220
    } while ($deadline.Elapsed.TotalSeconds -lt 12)
    throw 'HOLD: native Status column is inaccessible or did not visibly update; no refresh was requested'
}
function Get-NativeStatusElapsed([long]$Start,[long]$End) {
    return [Math]::Round(($End-$Start)*1000.0/[Diagnostics.Stopwatch]::Frequency,3)
}