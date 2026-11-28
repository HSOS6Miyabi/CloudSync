param([string]$Executable = 'windows/build/Release/CloudSyncDesktop.exe',[switch]$RequireInstalledRuntime,[ValidateSet('x64','arm64')][string]$Architecture='x64')
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $Executable).Path
if (-not (Test-Path $exe)) { throw "Missing native desktop executable" }
$runtime = Get-AppxPackage -Name Microsoft.WindowsAppRuntime.1.8 | Where-Object { $_.Architecture.ToString() -ieq $Architecture }
if (-not $runtime) {
    if ($RequireInstalledRuntime) { throw 'Windows App Runtime missing after setup' }
    $installer = Join-Path $env:RUNNER_TEMP "windowsappruntimeinstall-$Architecture.exe"
    Invoke-WebRequest -Uri "https://aka.ms/windowsappsdk/1.8/1.8.260921001/windowsappruntimeinstall-$Architecture.exe" -OutFile $installer
    $p = Start-Process -FilePath $installer -ArgumentList '--quiet' -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "Windows App Runtime installer exit code $($p.ExitCode)" }
}
$env:CLOUDSYNC_UI_TEST_RESULT = Join-Path $env:RUNNER_TEMP 'cloudsync-ui-result.txt'
$env:CLOUDSYNC_UI_TEST_TRACE = Join-Path $env:RUNNER_TEMP 'cloudsync-ui-trace.txt'
Remove-Item $env:CLOUDSYNC_UI_TEST_RESULT,$env:CLOUDSYNC_UI_TEST_TRACE -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $exe -ArgumentList '--smoke-test' -PassThru
try {
    if (-not $p.WaitForExit(45000)) { throw 'Desktop application did not finish its UI test' }
    if ($p.ExitCode -ne 0) { throw "Desktop application failed with exit code $($p.ExitCode)" }
    if (-not (Test-Path $env:CLOUDSYNC_UI_TEST_RESULT)) { throw 'No UI test result was written' }
    $result = Get-Content $env:CLOUDSYNC_UI_TEST_RESULT -Raw
    Write-Host $result
    if (-not $result.StartsWith('PASS:')) { throw $result }
} finally {
    if (Test-Path $env:CLOUDSYNC_UI_TEST_TRACE) { Get-Content $env:CLOUDSYNC_UI_TEST_TRACE | Write-Host }
    if ($p.HasExited -and $p.ExitCode -ne 0) {
        Get-WinEvent -FilterHashtable @{ LogName='Application'; StartTime=(Get-Date).AddMinutes(-3); Id=1000,1001 } -ErrorAction SilentlyContinue | Select-Object -First 4 -ExpandProperty Message | Write-Host
    }
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
