# The desktop program needs the Windows App Runtime. Installs it if it is missing.
param([ValidateSet('x64','arm64')][string]$Architecture='x64',[switch]$RequireInstalled)
$ErrorActionPreference = 'Stop'
if (Get-AppxPackage -Name Microsoft.WindowsAppRuntime.1.8 | Where-Object { $_.Architecture.ToString() -ieq $Architecture }) { return }
if ($RequireInstalled) { throw 'Windows App Runtime missing after setup' }
$installer = Join-Path $env:RUNNER_TEMP "windowsappruntimeinstall-$Architecture.exe"
Invoke-WebRequest -Uri "https://aka.ms/windowsappsdk/1.8/1.8.260921001/windowsappruntimeinstall-$Architecture.exe" -OutFile $installer
$p = Start-Process -FilePath $installer -ArgumentList '--quiet' -Wait -PassThru
if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "Windows App Runtime installer exit code $($p.ExitCode)" }
