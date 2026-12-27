#requires -Version 7.4
# One fresh private NTFS directory per native test. Leave uncertain roots to
# the disposable hosted VM, never clean them from the test driver.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Hydration','Reconnect')][string]$Case
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
& "$PSScriptRoot/hosted-core-temp.ps1"
if ($env:TEMP -match '(^|[\\/])AppData([\\/]|$)') { throw 'Sync roots require TEMP outside AppData' }
$target = switch ($env:RUNNER_ARCH) {
    'ARM64' { 'aarch64-pc-windows-msvc' }
    'X64' { 'x86_64-pc-windows-msvc' }
    default { throw 'Unexpected Windows runner architecture' }
}
$env:CLOUDSYNC_CFAPI_TEST='1'
$env:CLOUDSYNC_USN_ACCESS='off'
# The desktop OS must also prove Explorer registration. Server runners may
# provide Cloud Filter only. Both must prove strict absence after unregister.
$env:CLOUDSYNC_EXPLORER_TEST=if ($env:RUNNER_ARCH -eq 'ARM64') {'1'} else {'0'}
if ($Case -eq 'Hydration') {
    $selector=@('--lib')
    $test='restic_workspace::tests::restic_workspace_hydration_and_backup'
} else {
    $selector=@('--test','restic_pause_reconnect')
    $test='mounted_pause_reconnect_then_detach_preserves_original_and_offline_edit'
}
Write-Host "Restic Windows Cloud Files $target $test"
$log = Join-Path $env:TEMP 'restic-result.txt'
cargo test --locked --target $target @selector -- $test --ignored --exact --nocapture --test-threads=1 --color never |
    Tee-Object -FilePath $log
if ($LASTEXITCODE -ne 0) {
    $code=$LASTEXITCODE
    Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,1001; StartTime=(Get-Date).AddMinutes(-15)} -ErrorAction SilentlyContinue |
        Select-Object -First 10 TimeCreated,Id,Message | Format-List
    exit $code
}
$lines = @(Get-Content -LiteralPath $log)
if (@($lines -match '^test result: ok\. 1 passed; 0 failed; 0 ignored;').Count -ne 1 -or
    @($lines -cmatch ([regex]::Escape("RESTIC_CF_COMPLETE $test")+'$')).Count -ne 1) {
    throw "Missing mandatory native lifecycle result for $test"
}
