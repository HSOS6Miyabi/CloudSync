#requires -Version 7.4
# Internal controller for the disposable installed-CF fixture. Not a general
# process-control utility. Never attach to a user console or kill a process.
param([Parameter(Mandatory)][int]$ServerPid,
      [Parameter(Mandatory)][long]$ServerBirth,
      [Parameter(Mandatory)][string]$FixtureReceipt,
      [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ReceiptSHA)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Disposable fixture only'}
$receipt=Get-Item -LiteralPath $FixtureReceipt -Force
if($receipt.PSIsContainer -or ($receipt.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-InstallerBlake3 -Path $receipt.FullName) -ine $ReceiptSHA){throw 'Fixture receipt mismatch'}
$r=Get-Content -LiteralPath $receipt.FullName -Raw|ConvertFrom-Json
$agent=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync\cloudsync.exe'
if((Get-InstallerBlake3 -Path $agent) -cne $r.agentBlake3){throw 'Actual installed agent changed'}
if($r.schema -ne 1 -or $r.pid -ne $ServerPid -or [long]$r.birth -ne $ServerBirth -or $r.agent -ine $agent -or $r.computer -cne $env:COMPUTERNAME -or $r.state -cne 'OWN_FIXTURE_SERVER_PRIVATE_CONSOLE'){throw 'Server receipt scope mismatch'}
$server=Get-Process -Id $ServerPid -ErrorAction Stop
try {
    $null=$server.Handle
    if($server.HasExited -or $server.StartTime.ToUniversalTime().ToFileTimeUtc() -ne $ServerBirth -or $server.Path -ine $agent){throw 'Server identity changed'}
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class CsFixtureConsoleControl {
 [DllImport("kernel32",SetLastError=true)] public static extern bool AttachConsole(uint pid);
 [DllImport("kernel32",SetLastError=true)] public static extern uint GetConsoleProcessList([Out]uint[] list,uint count);
 [DllImport("kernel32",SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler,bool add);
 [DllImport("kernel32",SetLastError=true)] public static extern bool GenerateConsoleCtrlEvent(uint evt,uint group);
 [DllImport("kernel32",SetLastError=true)] public static extern bool FreeConsole();
}
"@
    $list=[uint[]]::new(8)
    if([CsFixtureConsoleControl]::GetConsoleProcessList($list,8) -ne 0){throw 'Controller already attached to a console; preserve it'}
    if(![CsFixtureConsoleControl]::AttachConsole([uint32]$ServerPid)){throw 'Cannot attach exact owned private console'}
    try {
        $count=[CsFixtureConsoleControl]::GetConsoleProcessList($list,8)
        if($count -ne 2 -or $list[0..1] -notcontains [uint32]$ServerPid -or $list[0..1] -notcontains [uint32]$PID){throw 'Unexpected console member; do not signal'}
        if($server.HasExited -or $server.StartTime.ToUniversalTime().ToFileTimeUtc() -ne $ServerBirth){throw 'Server identity changed before signal'}
        if(![CsFixtureConsoleControl]::SetConsoleCtrlHandler([IntPtr]::Zero,$true)){throw 'Controller Ctrl+C protection failed'}
        # CTRL_C_EVENT group zero signals only the console we just verified:
        # exact owned fixture server and this disposable controller.
        if(![CsFixtureConsoleControl]::GenerateConsoleCtrlEvent(0,0)){throw 'Could not request ordinary server shutdown'}
        if(!$server.WaitForExit(30000)){throw 'Server did not exit naturally; preserve fixture and process'}
        if($server.ExitCode -ne 0){throw 'Server natural exit nonzero'}
    } finally {[void][CsFixtureConsoleControl]::FreeConsole()}
    Write-Output 'OWN_FIXTURE_SERVER_NATURAL_EXIT_0'
} finally {$server.Dispose()}
