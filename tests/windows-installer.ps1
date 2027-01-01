param([ValidateSet('x64','arm64')][string]$Architecture='x64', [switch]$RequireSigning)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
$ErrorActionPreference = 'Stop'
$setups = @(Get-ChildItem 'dist/installer' -Filter "CloudSync-Setup-*-$Architecture.exe")
if ($setups.Count -ne 1) { throw 'Expected one Windows setup executable' }
$setup = $setups[0].FullName
$expected = ((Get-Content "$setup.blake3" -Raw).Trim() -split '\s+')[0]
if ((Get-InstallerBlake3 -Path $setup) -ne $expected) { throw 'Installer checksum mismatch' }
$publisher = $null
if ($RequireSigning) {
    $signature = Get-AuthenticodeSignature $setup
    if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate) { throw 'Release installer requires a trusted timestamped signature' }
    $publisher = $signature.SignerCertificate.Thumbprint
}
$test = Join-Path $env:RUNNER_TEMP ('cloudsync-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $test | Out-Null
$install = Join-Path $test 'Application'
# A hosted runner may place its temporary directory on a ReFS development drive.
$workspace = Join-Path $env:LOCALAPPDATA ([IO.Path]::GetFileName($test))
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($workspace))
if ($volume.DriveFormat -ne 'NTFS') { throw "Cloud Files installer test requires NTFS: $($volume.Name) uses $($volume.DriveFormat)" }
$remote = Join-Path $test 'Server'
$state = Join-Path $test 'Index'
$serverState = Join-Path $test 'ServerIndex'
New-Item -ItemType Directory -Path $workspace,$remote,$state | Out-Null
$settings = 'HKCU:\Software\CloudSync\Desktop'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$env:CLOUDSYNC_TOKEN = 'installer-integration-token'

function Run-Wait([string]$File,[string]$Arguments,[bool]$ExpectSuccess=$true) {
    # Inno Setup runs its uninstaller in a temporary child process.
    if ([IO.Path]::GetFileName($File) -like 'unins*.exe') {
        $p = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru
    } else {
        $output = @{}
        if ([IO.Path]::GetFileName($File) -ieq 'cloudsync.exe') {
            $operation = ($Arguments -split ' ',2)[0]
            $logName = '{0}-{1}' -f $operation,[guid]::NewGuid().ToString('N')
            $output.RedirectStandardOutput = Join-Path $test "$logName-out.log"
            $output.RedirectStandardError = Join-Path $test "$logName-err.log"
        }
        $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru @output
        $null = $p.Handle
        if (-not $p.WaitForExit(300000)) { Stop-Process -Id $p.Id -Force;throw "Timed out: $File" }
    }
    if ($ExpectSuccess -and $p.ExitCode -ne 0) { throw "$File $Arguments returned $($p.ExitCode)" }
    return $p.ExitCode
}
function Assert-File([string]$File,[string]$Content) {
    if (-not (Test-Path $File) -or [IO.File]::ReadAllText($File) -ne $Content) { throw "Unexpected file content: $File" }
}
function Assert-InstalledSignatures {
    if (-not $RequireSigning) { return }
    foreach ($name in 'CloudSyncDesktop.exe','cloudsync.exe','unins000.exe') {
        $signature = Get-AuthenticodeSignature (Join-Path $install $name)
        if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or $signature.SignerCertificate.Thumbprint -ne $publisher) {
            throw "Invalid release signature on installed $name"
        }
    }
}
function Install-CloudSync([string]$LogName) {
    $log = Join-Path $test $LogName
    $args = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=""$install"" /TASKS=""desktopicon,autostart"" /LOG=""$log"""
    try { Run-Wait $setup $args | Out-Null }
    catch { if (Test-Path $log) { Get-Content $log | Write-Host };throw }
}
$serverProcess = $null
$desktop = $null
try {
    Write-Host "Runtime before installation:"
    Get-AppxPackage -Name Microsoft.WindowsAppRuntime.1.8 | Select-Object Name,Version,Architecture | Format-Table | Out-String | Write-Host
    Install-CloudSync 'install.log'
    if ((Get-InstallerBlake3 -Path "$install\LICENSE") -ne (Get-InstallerBlake3 -Path "$PSScriptRoot\..\LICENSE")) { throw 'Installed LICENSE differs from repository LICENSE' }
    Assert-InstalledSignatures
    foreach ($name in 'CloudSyncDesktop.exe','cloudsync.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','vcruntime140.dll','unins000.exe') {
        if (-not (Test-Path (Join-Path $install $name))) { throw "Missing installed file $name" }
    }
    if (-not (Get-AppxPackage -Name Microsoft.WindowsAppRuntime.1.8 | Where-Object { $_.Architecture.ToString() -ieq $Architecture })) { throw 'Windows App Runtime not registered after installation' }
    $desktopExe = Join-Path $install 'CloudSyncDesktop.exe'
    $agentExe = Join-Path $install 'cloudsync.exe'
    $uninstaller = Join-Path $install 'unins000.exe'
    $apps = @(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'CloudSync' })
    if ($apps.Count -ne 1) { throw 'CloudSync must have one registered uninstall entry' }
    if (-not (Test-Path (Join-Path ([Environment]::GetFolderPath('Programs')) 'CloudSync.lnk'))) { throw 'Start menu shortcut missing' }
    if (-not (Test-Path (Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'CloudSync.lnk'))) { throw 'Desktop shortcut missing' }
    if (-not (Get-ItemProperty $runKey -Name CloudSync -ErrorAction SilentlyContinue)) { throw 'Startup entry missing' }

    & ./tests/windows-desktop.ps1 -Executable $desktopExe -RequireInstalledRuntime -Architecture $Architecture
    [IO.File]::WriteAllText((Join-Path $workspace 'local.txt'),'unsynced local data')
    [IO.File]::WriteAllText((Join-Path $state 'sentinel'),'preserve index')
    New-Item -Path $settings -Force | Out-Null
    Set-ItemProperty $settings -Name 'Root' -Value $workspace
    Set-ItemProperty $settings -Name 'Cloud' -Value '0'
    Set-ItemProperty $settings -Name 'State' -Value $state
    Set-ItemProperty $settings -Name 'RegisteredRoot' -Value ''
    Set-ItemProperty $settings -Name 'Server' -Value ''
    $desktop = Start-Process $desktopExe -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while (-not $desktop.HasExited -and $desktop.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250;$desktop.Refresh() }
    if ($desktop.HasExited -or $desktop.MainWindowHandle -eq 0) { throw 'Installed desktop failed to open' }
    Install-CloudSync 'upgrade.log'
    Assert-InstalledSignatures
    if (-not $desktop.WaitForExit(15000)) { throw 'Upgrade did not stop the desktop gracefully' }
    Assert-File (Join-Path $workspace 'local.txt') 'unsynced local data'
    Assert-File (Join-Path $state 'sentinel') 'preserve index'
    if ((Get-ItemProperty $settings).Root -ne $workspace) { throw 'Upgrade changed workspace configuration' }

    # An online-only file must not be discarded during uninstall.
    [IO.File]::WriteAllText((Join-Path $remote 'online.txt'),'remote placeholder content')
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start();$port=$listener.LocalEndpoint.Port;$listener.Stop()
    $url = "http://127.0.0.1:$port"
    $serverBin = Join-Path $test 'ServerApplication'
    New-Item -ItemType Directory -Path $serverBin | Out-Null
    Copy-Item $agentExe $serverBin
    Copy-Item (Join-Path $install '*.dll') $serverBin
    $serverProcess = Start-Process (Join-Path $serverBin 'cloudsync.exe') -ArgumentList "server --root ""$remote"" --state ""$serverState"" --listen 127.0.0.1:$port" -PassThru -RedirectStandardOutput (Join-Path $test 'server-out.log') -RedirectStandardError (Join-Path $test 'server-err.log')
    $ready = $false
    for ($attempt=0;$attempt -lt 120;$attempt++) {
        try { Invoke-RestMethod "$url/v1/snapshot" -Headers @{Authorization="Bearer $env:CLOUDSYNC_TOKEN"} -TimeoutSec 2 | Out-Null;$ready=$true;break } catch { Start-Sleep -Milliseconds 250 }
    }
    if (-not $ready) { throw 'Installed synchronization server did not start' }
    Run-Wait $agentExe "client --root ""$workspace"" --state ""$state"" --server $url --cloud-files --once" | Out-Null
    $placeholder = Join-Path $workspace 'online.txt'
    if (-not (Test-Path $placeholder)) { throw 'Online-only file missing' }
    Set-ItemProperty $settings -Name 'RegisteredRoot' -Value $workspace
    Set-ItemProperty $settings -Name 'RegisteredEndpoint' -Value $url
    Set-ItemProperty $settings -Name 'Server' -Value $url
    Set-ItemProperty $settings -Name 'Cloud' -Value '1'
    Get-ItemProperty $settings | Select-Object Root,RegisteredRoot,Cloud | Format-List | Out-String | Write-Host
    Write-Host "Placeholder attributes: $((Get-Item $placeholder).Attributes)"
    if ((Run-Wait $agentExe "detach --root ""$workspace""" $false) -eq 0) { throw 'Offline detach did not refuse an online-only file' }
    if ((Run-Wait $agentExe 'prepare-uninstall' $false) -eq 0) { throw 'Maintenance command did not protect configured online-only files' }
    New-ItemProperty -Path $settings -Name 'Token' -PropertyType Binary -Value ([byte[]](1,2,3,4)) -Force | Out-Null
    $refused = Run-Wait $uninstaller "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=""$test\uninstall-refused.log""" $false
    if ($refused -eq 0 -or -not (Test-Path $agentExe) -or -not (Test-Path $placeholder)) { throw 'Unsafe uninstall of a remote-only workspace' }
    if (-not (Get-ItemProperty $runKey -Name CloudSync -ErrorAction SilentlyContinue)) { throw 'Refused uninstall removed the startup entry' }
    if (-not (Get-ItemProperty $settings -Name Token -ErrorAction SilentlyContinue)) { throw 'Refused uninstall removed stored credentials' }
    Run-Wait $agentExe "detach --root ""$workspace"" --server $url" | Out-Null
    Assert-File $placeholder 'remote placeholder content'
    Stop-Process -Id $serverProcess.Id -Force;$serverProcess.WaitForExit();$serverProcess = $null
    Run-Wait $uninstaller "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=""$test\uninstall.log""" | Out-Null
    if (Test-Path $agentExe) { throw 'Uninstall did not remove installed agent' }
    Assert-File $placeholder 'remote placeholder content'
    Assert-File (Join-Path $workspace 'local.txt') 'unsynced local data'
    Assert-File (Join-Path $state 'sentinel') 'preserve index'
    if (Test-Path (Join-Path ([Environment]::GetFolderPath('Programs')) 'CloudSync.lnk')) { throw 'Start menu shortcut remained' }
    if (Get-ItemProperty $runKey -Name CloudSync -ErrorAction SilentlyContinue) { throw 'Startup entry remained' }
    if (Get-ItemProperty $settings -Name Token -ErrorAction SilentlyContinue) { throw 'Stored credentials remained' }
    $config = Get-ItemProperty $settings
    if ($config.RegisteredRoot -ne '' -or $config.Cloud -ne '0' -or $config.Autostart -ne '0') { throw 'CloudSync registration settings remained active' }
    if (Test-Path (Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'CloudSync.lnk')) { throw 'Desktop shortcut remained' }
    if (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'CloudSync' }) { throw 'Uninstall registration remained' }
    Write-Host 'PASS: offline installer, installed WinUI, upgrade, placeholder protection, clean uninstallation and retained user data'
} finally {
    if ($desktop -and -not $desktop.HasExited) { Stop-Process -Id $desktop.Id -Force }
    if ($serverProcess -and -not $serverProcess.HasExited) { Stop-Process -Id $serverProcess.Id -Force }
    foreach ($log in Get-ChildItem $test -Filter '*.log' -ErrorAction SilentlyContinue) {
        Write-Host "=== $($log.Name) ===";if ($log.Name -eq 'uninstall-refused.log') { Get-Content $log.FullName | Write-Host } else { Get-Content $log.FullName -Tail 35 | Write-Host }
    }
}
