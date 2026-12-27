# Opt-in helper for the existing disposable hosted Windows Explorer fixture.
# Reads only the already bound fixture window/row/Status column. No F5,
# selection, view/column change, navigation, Shell registration or input.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted-only Explorer status observation' }
# Hosted Win11 can render a glyph without exposing a TableItem text value.
# Reject the hollow cached check, square sync arrows and empty cells. These
# thresholds target the hosted light theme only. Uncertain frames stay HOLD.
function Get-HostedStatusGlyph($Bitmap) {
    $blue=0;$green=0
    $left=$Bitmap.Width;$top=$Bitmap.Height;$right=-1;$bottom=-1
    for ($y=0;$y -lt $Bitmap.Height;$y++) {
        for ($x=0;$x -lt $Bitmap.Width;$x++) {
            $c=$Bitmap.GetPixel($x,$y)
            if ($c.B -gt $c.R+100 -and $c.B -gt $c.G+55) { $blue++ }
            elseif ($c.G -gt $c.R+50 -and $c.G -gt $c.B+40) { $green++ }
            else { continue }
            $left=[Math]::Min($x,$left);$right=[Math]::Max($x,$right)
            $top=[Math]::Min($y,$top);$bottom=[Math]::Max($y,$bottom)
        }
    }
    $w=$right-$left+1;$h=$bottom-$top+1
    if ($w -lt 8 -or $h -lt 6 -or $w -gt 48 -or $h -gt 48) { return }
    $fill=($blue+$green)/($w*$h)
    if (!$green -and $w -ge 1.18*$h -and $w -le 1.65*$h -and $fill -gt 0.17 -and $fill -lt 0.55) { return 'blue-cloud' }
    if (!$blue -and [Math]::Abs($w-$h) -le 2 -and $fill -gt 0.61 -and $fill -lt 0.88) { return 'green-filled' }
}
function Get-HostedStatusCell($Root,$Row,$Window,$File,[IntPtr]$ExpectedHwnd) {
    $selection=$Window.Document.SelectedItems()
    if ($selection.Count -ne 1 -or $selection.Item(0).Path -ine $File.Path -or
        $Row.Current.IsOffscreen -or [ExplorerInput]::GetForegroundWindow() -ne $ExpectedHwnd) { return }
    $r=$Row.Current.BoundingRectangle
    $condition=[Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,'Status')
    $headers=@($Root.FindAll([Windows.Automation.TreeScope]::Descendants,$condition) | Where-Object {
        $b=$_.Current.BoundingRectangle
        !$_.Current.IsOffscreen -and !$b.IsEmpty -and $b.Bottom -le $r.Top -and
            $b.Left -ge $r.Left -and $b.Right -le $r.Right -and
            $_.Current.ControlType -in @([Windows.Automation.ControlType]::HeaderItem,[Windows.Automation.ControlType]::Button,[Windows.Automation.ControlType]::SplitButton)
    })
    if ($headers.Count -ne 1) { Write-Host "HOLD: visible Status headers matching row = $($headers.Count)"; return }
    $b=$headers[0].Current.BoundingRectangle
    # Exclude selection borders and header dividers.
    $area=[Drawing.Rectangle]::new([int]$b.Left+1,[int]$r.Top+2,[int]$b.Width-2,[int]$r.Height-4)
    if ($area.Width -lt 12 -or $area.Width -gt 512 -or $area.Height -lt 10 -or $area.Height -gt 128 -or
        ![Windows.Forms.Screen]::PrimaryScreen.Bounds.Contains($area)) { return }
    foreach ($x in $area.Left,($area.Right-1)) {
        if ([ExplorerInput]::RootAt($x,[int]($r.Top+$r.Height/2)) -ne $ExpectedHwnd) { return }
    }
    $image=[Drawing.Bitmap]::new($area.Width,$area.Height)
    try {
        $g=[Drawing.Graphics]::FromImage($image)
        try { $g.CopyFromScreen($area.Location,[Drawing.Point]::Empty,$area.Size) }
        finally { $g.Dispose() }
        $glyph=Get-HostedStatusGlyph $image
        if (!$glyph) { return }
        return [pscustomobject]@{text=$glyph;source='pixels';header='Status';tick=[Diagnostics.Stopwatch]::GetTimestamp();bounds=$area}
    } finally { $image.Dispose() }
}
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
    if ($rows.Count -ne 1) { Write-Host "HOLD: matching Explorer rows = $($rows.Count)"; return $null }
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
            $candidates+= [pscustomobject]@{text=$text;source='table';tick=[Diagnostics.Stopwatch]::GetTimestamp();header=$headers[0].Current.Name;bounds=$rect}
        } catch [Windows.Automation.ElementNotAvailableException] {}
    }
    if (!$candidates.Count) { return Get-HostedStatusCell $root $rows[0] $Window $file $ExpectedHwnd }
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
            if ($null -ne $prior -and $prior.source -ceq $value.source -and $prior.header -ceq $value.header -and $prior.text -ceq $value.text) {
                $spacing=($value.tick-$prior.tick)*1000.0/[Diagnostics.Stopwatch]::Frequency
                if ($spacing -ge 200) {
                    return [pscustomobject]@{text=$value.text;source=$value.source;header=$value.header;tick=$value.tick;firstConsistentTick=$prior.tick;observationSpacingMs=$spacing;bounds=$value.bounds}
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
# Bind the observed cell to physical pixels without requesting a refresh.
function Save-NativeStatusFrame($Window,[IntPtr]$Hwnd,[uint32]$ExpectedPid,[string]$Directory,$Expected,[string]$Path) {
    $r=$Expected.bounds
    $left=[int][Math]::Floor([double]$r.Left)
    $top=[int][Math]::Floor([double]$r.Top)
    $width=[int][Math]::Ceiling([double]$r.Right)-$left
    $height=[int][Math]::Ceiling([double]$r.Bottom)-$top
    $area=[Drawing.Rectangle]::new($left,$top,$width,$height)
    if (![Windows.Forms.Screen]::PrimaryScreen.Bounds.Contains($area)) {
        throw 'HOLD: Status cell extends outside the captured display'
    }
    $bitmap=[Drawing.Bitmap]::new($width,$height)
    try {
        foreach ($phase in 'before','after') {
            $current=Get-NativeStatusObservation $Window $Hwnd $ExpectedPid $Directory 'online.cloudsyncdemo'
            if (!$current -or $current.source -cne $Expected.source -or $current.text -cne $Expected.text -or $current.header -cne $Expected.header -or
                !$r.Equals($current.bounds) -or [ExplorerInput]::GetForegroundWindow() -ne $Hwnd) {
                throw "HOLD: visible Status cell changed $phase screen copy"
            }
            if ($phase -eq 'before') {
                $graphics=[Drawing.Graphics]::FromImage($bitmap)
                try { $graphics.CopyFromScreen($area.Location,[Drawing.Point]::Empty,$area.Size) }
                finally { $graphics.Dispose() }
            }
        }
        if ($Expected.source -eq 'pixels' -and (Get-HostedStatusGlyph $bitmap) -cne $Expected.text) {
            throw 'HOLD: captured Status glyph differed from adjacent observations'
        }
        $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png) }
        finally { $stream.Dispose() }
    } finally { $bitmap.Dispose() }
    return [ordered]@{
        file=[IO.Path]::GetFileName($Path);sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        text=$Expected.text;left=$left;top=$top;width=$width;height=$height
    }
}
