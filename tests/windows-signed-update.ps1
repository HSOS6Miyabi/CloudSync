param([ValidateSet('x64','arm64')][string]$Architecture='x64')
$ErrorActionPreference = 'Stop'
$target = if ($Architecture -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$cmakeArchitecture = if ($Architecture -eq 'arm64') { 'ARM64' } else { 'x64' }
# Trusting a disposable root is permitted only inside an isolated hosted runner.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'The signed upgrade test requires a disposable GitHub-hosted Windows runner.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The hosted Windows test runner must be elevated to install temporary test certificates.'
}
$test = Join-Path $env:RUNNER_TEMP ('cloudsync-signed-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $test | Out-Null
$cert = $null
$other = $null
$desktop = $null
$originalCargo = Get-Content Cargo.toml -Raw
$settings = 'HKCU:\Software\CloudSync\Desktop'
$install = Join-Path $test 'Application'
$workspace = Join-Path $test 'Workspace'
$index = Join-Path $test 'Index'
New-Item -ItemType Directory $workspace,$index | Out-Null
function Trust-TestCertificate([string]$Name) {
    $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=CloudSync CI Test $Name" -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(1)
    $cer = Join-Path $test "$Name.cer"
    Export-Certificate -Cert $certificate -FilePath $cer | Out-Null
    Write-Host "Trusting disposable test certificate $Name"
    foreach ($store in 'Root','TrustedPublisher','TrustedPeople') {
        $process = Start-Process -FilePath "$env:SystemRoot\System32\certutil.exe" -ArgumentList "-f -addstore $store ""$cer""" -NoNewWindow -PassThru
        if (-not $process.WaitForExit(30000)) { Stop-Process -Id $process.Id -Force;throw "Certificate import timed out: $store" }
        if ($process.ExitCode -ne 0) { throw "Certificate import failed: $store ($($process.ExitCode))" }
    }
    return $certificate
}
function Run-Setup([string]$File,[string]$Log,[string]$Extra='') {
    $p = Start-Process -FilePath $File -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=""$install"" /LOG=""$Log"" $Extra" -PassThru
    if (-not $p.WaitForExit(300000)) { Stop-Process -Id $p.Id -Force;throw 'Signed setup timed out' }
    if ($p.ExitCode -ne 0) { Get-Content $Log -Tail 80 | Write-Host;throw "Signed setup exit code $($p.ExitCode)" }
}
function Assert-Signer([string]$File,[string]$Thumbprint) {
    $s = Get-AuthenticodeSignature $File
    if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne $Thumbprint) { throw "Unexpected signature: $File ($($s.Status))" }
}
try {
    Write-Host '=== Generate and trust disposable code-signing certificates ==='
    $cert = Trust-TestCertificate 'Primary'
    $other = Trust-TestCertificate 'Foreign'
    $password = [guid]::NewGuid().ToString('N')
    $secret = ConvertTo-SecureString $password -AsPlainText -Force
    $pfx = Join-Path $test 'primary.pfx'
    Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $secret | Out-Null
    $env:CLOUDSYNC_SIGNING_PFX_BASE64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($pfx))
    $env:CLOUDSYNC_SIGNING_PASSWORD = $password
    $old = [regex]::Match($originalCargo,'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"').Groups[1].Value
    $v = [version]$old
    $next = "$($v.Major).$($v.Minor).$($v.Build+1)"
    $oldOut = Join-Path $test 'old'
    $nextOut = Join-Path $test 'next'
    Write-Host '=== Build initial signed installer ==='
    & ./windows/installer/build.ps1 -Architecture $Architecture -AgentPath windows/build/Release/cloudsync.exe -OutputDirectory $oldOut -TestSigning
    $runtime = Join-Path $test "WindowsAppRuntimeInstall-$Architecture.exe"
    Copy-Item "windows/build/installer-stage/WindowsAppRuntimeInstall-$Architecture.exe" $runtime
    $oldSetup = Join-Path $oldOut "CloudSync-Setup-$old-$Architecture.exe"
    Assert-Signer $oldSetup $cert.Thumbprint
    Write-Host '=== Install initial signed version ==='
    Run-Setup $oldSetup (Join-Path $test 'initial.log')
    $installedDesktop = Join-Path $install 'CloudSyncDesktop.exe'
    Assert-Signer (Join-Path $install 'CloudSyncShell.dll') $cert.Thumbprint
    Assert-Signer (Join-Path $install 'CloudSyncShellHost.exe') $cert.Thumbprint
    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000) {
        if (-not (Get-AppxPackage -Name 'CloudSync.Shell')) { throw 'Signed Explorer package registration failed' }
    }
    Assert-Signer $installedDesktop $cert.Thumbprint
    Assert-Signer (Join-Path $install 'cloudsync.exe') $cert.Thumbprint
    Assert-Signer (Join-Path $install 'unins000.exe') $cert.Thumbprint
    [IO.File]::WriteAllText((Join-Path $workspace 'local.txt'),'local data preserved')
    [IO.File]::WriteAllText((Join-Path $index 'sentinel'),'index preserved')
    New-Item -Path $settings -Force | Out-Null
    Set-ItemProperty $settings -Name Root -Value $workspace
    Set-ItemProperty $settings -Name State -Value $index
    Set-ItemProperty $settings -Name Server -Value ''
    Set-ItemProperty $settings -Name Cloud -Value '0'
    Set-ItemProperty $settings -Name AutomaticUpdates -Value '0'

    Write-Host '=== Build next native version ==='
    # Compile both native programs with a genuinely incremented version.
    $updated = [regex]::Replace($originalCargo,'(?m)^version\s*=\s*"\d+\.\d+\.\d+"',"version = ""$next""",1)
    [IO.File]::WriteAllText((Join-Path $PWD 'Cargo.toml'),$updated)
    $previousRustFlags = $env:RUSTFLAGS
    try {
        # Leave unset flags alone so .cargo/config.toml selects the target ISA.
        if ($env:RUSTFLAGS -and $env:RUSTFLAGS -notmatch '\breqwest_unstable\b') {
            $env:RUSTFLAGS = ("$env:RUSTFLAGS --cfg reqwest_unstable").Trim()
        }
        if ($env:RUSTFLAGS -and $Architecture -eq 'x64') {
            $env:RUSTFLAGS = "$env:RUSTFLAGS -C target-feature=+avx2"
        }
        & cargo build --release --target $target --features cloudsync/webdav-http3
        if ($LASTEXITCODE -ne 0) { throw 'New version Rust build failed' }
    } finally { $env:RUSTFLAGS = $previousRustFlags }
    & cmake -S windows -B windows/build -A $cmakeArchitecture
    if ($LASTEXITCODE -ne 0) { throw 'New version WinUI configuration failed' }
    & cmake --build windows/build --config Release --parallel
    if ($LASTEXITCODE -ne 0) { throw 'New version WinUI build failed' }
    Write-Host '=== Build next signed installer ==='
    & ./windows/installer/build.ps1 -Architecture $Architecture -AgentPath "target/$target/release/cloudsync.exe" -OutputDirectory $nextOut -RuntimeInstaller $runtime -TestSigning -StageDirectory (Join-Path $PWD 'windows/build/installer-stage-update')
    $nextSetup = Join-Path $nextOut "CloudSync-Setup-$next-$Architecture.exe"
    Assert-Signer $nextSetup $cert.Thumbprint

    # An independently trusted signer is not the installed publisher.
    $foreign = Join-Path $test 'foreign.exe'
    Copy-Item "target/$target/release/cloudsync.exe" $foreign
    $kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
    $tool = Get-ChildItem $kit -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } | Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "$Architecture/signtool.exe" } | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $tool -and $Architecture -eq 'arm64') {
        $tool = Get-ChildItem $kit -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending | ForEach-Object { Join-Path $_.FullName 'x64/signtool.exe' } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $tool) { throw 'SignTool unavailable' }
    & $tool sign /sha1 $other.Thumbprint /s My /fd SHA256 $foreign
    if ($LASTEXITCODE -ne 0) { throw 'Foreign signer test setup failed' }
    Assert-Signer $foreign $other.Thumbprint
    . (Join-Path $PSScriptRoot '../scripts/Get-ReleaseBlake3.ps1')
    $b3 = Get-ReleaseBlake3 -LiteralPath $nextSetup
    $record = [IO.File]::ReadAllText("$nextSetup.blake3").TrimEnd([char]13,[char]10)
    if ($record -cne "$b3  $([IO.Path]::GetFileName($nextSetup))") { throw 'Signed setup BLAKE3 sidecar mismatch' }
    $env:CLOUDSYNC_SIGNED_TEST='1'
    $env:CLOUDSYNC_SIGNED_DESKTOP=$installedDesktop
    $env:CLOUDSYNC_SIGNED_INSTALLER=$nextSetup
    $env:CLOUDSYNC_FOREIGN_SIGNER=$foreign
    $env:CLOUDSYNC_OLD_VERSION=$old
    $env:CLOUDSYNC_NEW_VERSION=$next
    $env:CLOUDSYNC_VERIFIED_UPDATE_RESULT=Join-Path $test 'verified.txt'
    Write-Host '=== Verify trusted signer, invalid checksum and unrelated publisher ==='
    & cargo test --target $target --lib update::tests::signed_update_fixture -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Signed update verification test failed' }
    $verified = (Get-Content $env:CLOUDSYNC_VERIFIED_UPDATE_RESULT -Raw).Trim()
    if (-not (Test-Path $verified)) { throw 'Verified update missing' }

    # Execute the exact verified download and exercise the live upgrade.
    $desktop = Start-Process $installedDesktop -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while (-not $desktop.HasExited -and $desktop.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250;$desktop.Refresh()
    }
    if ($desktop.HasExited -or $desktop.MainWindowHandle -eq 0) { throw 'Old signed desktop did not start' }
    Write-Host '=== Execute verified upgrade and check restart ==='
    Run-Setup $verified (Join-Path $test 'upgrade.log') '/RESTARTAPP=1'
    if (-not $desktop.WaitForExit(15000)) { throw 'Old signed desktop did not shut down' }
    Assert-Signer $installedDesktop $cert.Thumbprint
    Assert-Signer (Join-Path $install 'cloudsync.exe') $cert.Thumbprint
    Assert-Signer (Join-Path $install 'unins000.exe') $cert.Thumbprint
    $actual = & (Join-Path $install 'cloudsync.exe') --version
    if ($LASTEXITCODE -ne 0 -or $actual.Trim() -ne "cloudsync $next") { throw "Incorrect updated version: $actual" }
    if ((Get-ItemProperty $settings).Root -ne $workspace -or (Get-ItemProperty $settings).State -ne $index) { throw 'Upgrade changed workspace settings' }
    if ([IO.File]::ReadAllText((Join-Path $workspace 'local.txt')) -ne 'local data preserved') { throw 'Upgrade lost local data' }
    if ([IO.File]::ReadAllText((Join-Path $index 'sentinel')) -ne 'index preserved') { throw 'Upgrade lost index data' }
    $deadline = (Get-Date).AddSeconds(30)
    $running = $null
    while (-not $running -and (Get-Date) -lt $deadline) {
        $running = Get-Process CloudSyncDesktop -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $installedDesktop } | Select-Object -First 1
        if (-not $running) { Start-Sleep -Milliseconds 250 }
    }
    if (-not $running) { throw 'Automatic update did not restart the application' }
    Start-Process $installedDesktop -ArgumentList '--shutdown' -Wait
    if (-not $running.WaitForExit(15000)) { throw 'Updated desktop did not exit' }
    & ./tests/windows-desktop.ps1 -Executable $installedDesktop -RequireInstalledRuntime -Architecture $Architecture
    if ($os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000) {
        if (-not (Get-AppxPackage -Name 'CloudSync.Shell')) { throw 'Explorer package is missing after upgrade' }
        & ./tests/windows-explorer.ps1 -Executable (Join-Path $install 'cloudsync.exe') -CustomCommands
    }
    $uninstall = Start-Process (Join-Path $install 'unins000.exe') -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait -PassThru
    if ($uninstall.ExitCode -ne 0 -or (Test-Path $installedDesktop)) { throw 'Signed uninstallation failed' }
    if (Get-AppxPackage -Name 'CloudSync.Shell') { throw 'Explorer package remained after uninstall' }
    Write-Host "PASS: actual signed $Architecture $old to $next upgrade, signature and checksum verification, restart, data and settings retention"
} finally {
    if ($desktop -and -not $desktop.HasExited) { Stop-Process -Id $desktop.Id -Force -ErrorAction SilentlyContinue }
    Get-Process CloudSyncDesktop -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $install 'CloudSyncDesktop.exe') } | Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($c in @($cert,$other)) {
        if ($c) {
            Remove-Item "Cert:\CurrentUser\My\$($c.Thumbprint)" -Force -ErrorAction SilentlyContinue
            foreach ($store in 'Root','TrustedPublisher','TrustedPeople') {
                Remove-Item "Cert:\LocalMachine\$store\$($c.Thumbprint)" -Force -ErrorAction SilentlyContinue
            }
        }
    }
    Remove-Item Env:CLOUDSYNC_SIGNING_PFX_BASE64,Env:CLOUDSYNC_SIGNING_PASSWORD,Env:CLOUDSYNC_SIGNED_TEST -ErrorAction SilentlyContinue
    if (Test-Path (Join-Path $test 'primary.pfx')) { Remove-Item (Join-Path $test 'primary.pfx') -Force }
    [IO.File]::WriteAllText((Join-Path $PWD 'Cargo.toml'),$originalCargo)
    foreach ($log in Get-ChildItem $test -Filter '*.log' -ErrorAction SilentlyContinue) {
        Write-Host "=== $($log.Name) ==="
        Get-Content $log.FullName -Tail 40 | Write-Host
    }
}
