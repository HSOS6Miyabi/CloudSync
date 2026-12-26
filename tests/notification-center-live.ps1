#requires -Version 7.0
# Opt-in Windows 11 interactive test. Leave the desktop idle during the run.
using namespace System.Windows.Automation
param(
    [Parameter(Mandatory)][string]$Executable,
    [switch]$Relay
)
$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $Executable
if ($file -isnot [IO.FileInfo] -or $file.Name -ine 'CloudSyncNotificationLiveTest.exe') {
    throw 'Expected CloudSyncNotificationLiveTest.exe'
}

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CloudSyncNoticeDesktop {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
    public static void ToggleCenter() {
        keybd_event(0x5B, 0, 0, UIntPtr.Zero);
        keybd_event(0x4E, 0, 0, UIntPtr.Zero);
        keybd_event(0x4E, 0, 2, UIntPtr.Zero);
        keybd_event(0x5B, 0, 2, UIntPtr.Zero);
    }
}
"@

function Find-Descendants($Parent, $Property, $Value) {
    $condition = [PropertyCondition]::new($Property, $Value)
    $Parent.FindAll([TreeScope]::Descendants, $condition)
}

function Invoke-TestButton($Button) {
    $Button.GetCurrentPattern([InvokePattern]::Pattern).Invoke()
}

function Get-ForegroundShell {
    $handle = [CloudSyncNoticeDesktop]::GetForegroundWindow()
    if ($handle -eq [IntPtr]::Zero) { return }
    $window = [AutomationElement]::FromHandle($handle)
    if ($window.Current.ClassName -ceq 'Windows.UI.Core.CoreWindow' -and
        (Get-Process -Id $window.Current.ProcessId).ProcessName -eq 'ShellExperienceHost') {
        return $window
    }
}

function Invoke-NoticeAction($Title, $Folder) {
    $alreadyOpen = $null -ne (Get-ForegroundShell)
    $owned = [IntPtr]::Zero
    $expanded = $false
    $ready = $false
    if (!$alreadyOpen) { [CloudSyncNoticeDesktop]::ToggleCenter() }
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while ($timer.Elapsed.TotalSeconds -lt 15) {
            Start-Sleep -Milliseconds 300
            try {
                $window = Get-ForegroundShell
                if (!$window) { continue }
                $rows = @(Find-Descendants $window ([AutomationElement]::ClassNameProperty) 'ListViewItem' |
                    Where-Object { $_.Current.Name.Contains($Title) })
                if ($rows.Count -ne 1) { continue }
                $handle = [IntPtr]$window.Current.NativeWindowHandle
                if ([CloudSyncNoticeDesktop]::GetForegroundWindow() -ne $handle) { continue }
                if (!$alreadyOpen) { $owned = $handle }
                $row = $rows[0]
                $buttons = @(Find-Descendants $row ([AutomationElement]::AutomationIdProperty) 'VerbButton')
                $activity = @($buttons | Where-Object { $_.Current.Name -ceq '查看活动' })
                $folders = @($buttons | Where-Object { $_.Current.Name -ceq '打开文件夹' })
                if ($buttons.Count -eq 2 -and $activity.Count -eq 1 -and $folders.Count -eq 1) {
                    $target = if ($Folder) { $folders[0] } else { $activity[0] }
                    if ($target.Current.IsEnabled -and !$target.Current.IsOffscreen) { $ready = $true; break }
                }
                if (!$expanded) {
                    $expand = @(Find-Descendants $row ([AutomationElement]::AutomationIdProperty) 'ExpandButton')
                    if ($expand.Count -eq 1 -and $expand[0].Current.IsEnabled) {
                        Invoke-TestButton $expand[0]
                        $expanded = $true
                    }
                }
            } catch [ElementNotAvailableException] {
                # The shell replaces the row while animating expansion.
                continue
            }
        }
        if (!$ready -or $target.Current.IsOffscreen -or !$target.Current.IsEnabled -or
            [CloudSyncNoticeDesktop]::GetForegroundWindow() -ne $handle) {
            throw 'Could not confirm the test notification and both actions in the foreground.'
        }
        Invoke-TestButton $target
        Start-Sleep -Milliseconds 600
    } finally {
        if ($owned -ne [IntPtr]::Zero -and [CloudSyncNoticeDesktop]::GetForegroundWindow() -eq $owned) {
            [CloudSyncNoticeDesktop]::ToggleCenter()
        }
    }
}

function Read-TestLine($Process) {
    $read = $Process.StandardOutput.ReadLineAsync()
    if (!$read.Wait(15000)) { throw 'Timed out waiting for the notification test.' }
    return $read.Result
}

foreach ($folder in $false, $true) {
    $mode = if ($Relay) { '--relay-click' } else { '--click' }
    if ($folder) { $mode += '-folder' }
    $start = [Diagnostics.ProcessStartInfo]::new($file.FullName)
    $start.ArgumentList.Add($mode)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $history = Read-TestLine $process
        if ($history -clike 'SKIP *' -and $process.WaitForExit(5000) -and $process.ExitCode -eq 77) {
            Write-Output $history
            exit 77
        }
        if ($history -cne 'PASS Windows history contains both actions' -or
            (Read-TestLine $process) -cnotmatch '^TEST GROUP ([a-f0-9]{16})$') {
            throw "Missing test notification identity for $mode"
        }
        Invoke-NoticeAction "CloudSync 通知测试 $($Matches[1])" $folder
        if (!$process.WaitForExit(40000) -or $process.ExitCode -ne 0) {
            throw "Notification delivery failed for $mode"
        }
        $result = $process.StandardOutput.ReadToEnd()
        $action = if ($folder) { 'folder' } else { 'activity' }
        if (!$result.Contains("PASS Windows delivered $action") -or
            ($Relay -and !$result.Contains('PASS separate SDK activation process')) -or
            !$result.Contains('Test registration removed')) {
            throw "Incomplete test result for $mode"
        }
        Write-Output $result.TrimEnd()
    } finally {
        # Give the host time to unregister even when UI automation failed.
        if (!$process.HasExited -and !$process.WaitForExit(40000)) { Write-Warning 'Test process still running. Check registration before retrying.' }
        $process.Dispose()
    }
}
