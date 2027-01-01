#requires -Version 7.4
# Windows debug library test binary with --features owned-wps-recycle-fixture.
# The Rust selector creates a new synthetic leaf. No caller-supplied data path.
param([Parameter(Mandatory)][string]$TestBinary)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$binary=Get-Item -LiteralPath $TestBinary
if (!$IsWindows -or $binary.Name -notmatch '^cloudsync-[a-f0-9]+\.exe$' -or
    ($binary.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected Rust test executable' }
$user=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($user).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Requires non-elevated desktop'
}
$selector='wps_shell_recycle_leaf_fixture::own_recycle_fixture::owned_journal_round_trip'
$list=& $binary.FullName --list --ignored --exact $selector
if ($LASTEXITCODE -ne 0 -or $list -cnotcontains ($selector+': test')) { throw 'Missing isolated selector' }
$base=[Environment]::GetFolderPath('UserProfile')
if ($base -notmatch '^[a-zA-Z]:\\' -or [IO.DriveInfo]::new($base).DriveFormat -ne 'NTFS') { throw 'Expected local NTFS' }
for ($p=[IO.DirectoryInfo]::new($base); $null -ne $p; $p=$p.Parent) {
    if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected test parent' }
}
$scope=Join-Path $base ('cs-owned-journal-'+[guid]::NewGuid().ToString('N'))
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner($user.User)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $user.User,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
if (Test-Path -LiteralPath $scope) { throw 'Collision' }
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($scope),$acl)
Write-Output "Evidence $scope"
$temp=Join-Path $scope 'temp'
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($temp),$acl)
$start=[Diagnostics.ProcessStartInfo]::new($binary.FullName)
$start.UseShellExecute=$false
$start.WorkingDirectory=$scope
$start.CreateNoWindow=$true
foreach ($key in @($start.Environment.Keys)) {
    if ($key -match '^(CLOUDSYNC_|CS_|RESTIC_)') { $null=$start.Environment.Remove($key) }
}
$start.Environment['TEMP']=$start.Environment['TMP']=$temp
$start.Environment['CS_WPS_RECYCLE_FIXTURE_ARM']='private-own-journal-restore-v1'
foreach ($arg in '--ignored','--exact',$selector,'--test-threads=1') { $start.ArgumentList.Add($arg) }
$start.RedirectStandardOutput=$start.RedirectStandardError=$true
$arm=[IO.File]::Open((Join-Path $scope 'attempt-unknown.txt'),'CreateNew','Write','None')
try {
    $arm.Write([Text.Encoding]::UTF8.GetBytes($selector+" "+(Get-InstallerBlake3 -Path $binary.FullName)))
    $arm.Flush($true)
    $child=[Diagnostics.Process]::Start($start)
    try {
        $stdout=$child.StandardOutput.ReadToEndAsync()
        $stderr=$child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit(120000)) { throw "Check PID $($child.Id) before any further test" }
        $out=$stdout.GetAwaiter().GetResult()
        $err=$stderr.GetAwaiter().GetResult()
        $out,$err | Set-Content -LiteralPath (Join-Path $scope 'test.log') -Encoding utf8
        if ($child.ExitCode -ne 0 -or $out -notmatch 'test result: ok\. 1 passed; 0 failed') {
            throw 'Round trip unverified. Preserve evidence and do not replay.'
        }
    } finally { $child.Dispose() }
} finally { $arm.Dispose() }
$dirs=@(Get-ChildItem -LiteralPath $temp -Directory -Filter 'cs-recycle-leaf-*')
if ($dirs.Count -ne 1) { throw 'Missing isolated evidence' }
$original=Join-Path $dirs[0].FullName 'owned-synthetic-recycle-leaf.bin'
$backup=Join-Path $dirs[0].FullName 'recycle-fixture-preserved.bin'
if ((Get-InstallerBlake3 -Path $original) -ne (Get-InstallerBlake3 -Path $backup)) { throw 'Proof mismatch' }
'PASS Windows recycle and restore with durable intent, original identity, and matching backup' |
    Tee-Object -FilePath (Join-Path $scope 'verified.txt')
