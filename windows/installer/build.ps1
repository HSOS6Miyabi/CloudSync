param(
    [string]$BuildDirectory = 'windows/build',
    [string]$AgentPath = 'target/release/cloudsync.exe',
    [string]$OutputDirectory = 'dist/installer',
    [string]$RuntimeInstaller,
    [string]$InnoCompiler,
    [ValidateSet('x64','arm64')][string]$Architecture = 'x64',
    [switch]$RequireSigning,
    [switch]$TestSigning
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Push-Location $root
try {
    $version = [regex]::Match((Get-Content Cargo.toml -Raw),'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"').Groups[1].Value
    if (-not $version) { throw 'Cargo.toml must contain a three-part application version' }
    $build = (Resolve-Path $BuildDirectory).Path
    $agent = (Resolve-Path $AgentPath).Path
    $out = if ([IO.Path]::IsPathRooted($OutputDirectory)) { [IO.Path]::GetFullPath($OutputDirectory) } else { [IO.Path]::GetFullPath((Join-Path $root $OutputDirectory)) }
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    $stage = Join-Path $build 'installer-stage'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage,(Join-Path $stage 'crt') -Force | Out-Null
    foreach ($file in 'CloudSyncDesktop.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','CloudSyncShell.dll','CloudSyncShellHost.exe') {
        Copy-Item (Join-Path $build "Release/$file") $stage
    }
    Copy-Item $agent (Join-Path $stage 'cloudsync.exe')
    Copy-Item "$PSScriptRoot/register-shell.ps1" $stage
    & "$root/windows/assets/make-assets.ps1" -OutputDirectory $stage

    # Embed the Microsoft redistributable for offline installation.
    $runtime = Join-Path $stage "WindowsAppRuntimeInstall-$Architecture.exe"
    if ($RuntimeInstaller) { Copy-Item (Resolve-Path $RuntimeInstaller).Path $runtime }
    else {
        Invoke-WebRequest -Uri "https://aka.ms/windowsappsdk/1.8/1.8.260921001/windowsappruntimeinstall-$Architecture.exe" -OutFile $runtime
    }
    $sig = Get-AuthenticodeSignature $runtime
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
        throw "Invalid Microsoft Authenticode signature for Windows App Runtime ($($sig.Status))"
    }

    # App-local Visual C++ runtime; no machine-wide CRT installation required.
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $component = if ($Architecture -eq 'arm64') { 'Microsoft.VisualStudio.Component.VC.Tools.ARM64' } else { 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' }
    $vs = & $vswhere -latest -products '*' -requires $component -property installationPath
    if (-not $vs) { throw 'Visual Studio C++ toolchain not found' }
    $crt = Get-ChildItem (Join-Path $vs 'VC/Redist/MSVC') -Directory |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object {
            Get-ChildItem (Join-Path $_.FullName $Architecture) -Directory -Filter 'Microsoft.VC*.CRT' -ErrorAction SilentlyContinue
        } | Select-Object -First 1
    if (-not $crt) { throw "MSVC $Architecture redistributable directory not found" }
    $crtFiles = @(Get-ChildItem $crt.FullName -File -Filter '*.dll')
    if (-not ($crtFiles.Name -contains 'vcruntime140.dll')) { throw 'MSVC runtime is incomplete' }
    foreach ($dll in $crtFiles) { Copy-Item $dll.FullName (Join-Path $stage 'crt') }

    if (-not $InnoCompiler) {
        $candidates = @(
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6/ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs/Inno Setup 6/ISCC.exe')
        )
        $InnoCompiler = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $InnoCompiler) {
            $toolInstaller = Join-Path $env:TEMP 'innosetup-6.7.4.exe'
            Invoke-WebRequest -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' -OutFile $toolInstaller
            $sig = Get-AuthenticodeSignature $toolInstaller
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Pyrsys') { throw 'Invalid Inno Setup publisher signature' }
            $process = Start-Process $toolInstaller -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/CURRENTUSER' -Wait -PassThru
            if ($process.ExitCode -ne 0) { throw "Inno Setup installation failed: $($process.ExitCode)" }
            $InnoCompiler = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
        }
    }
    if (-not $InnoCompiler -or -not (Test-Path $InnoCompiler)) { throw 'Inno Setup compiler not found' }
    function Assert-PEArchitecture([string]$File) {
        $f = [IO.File]::OpenRead($File)
        try {
            $r = [IO.BinaryReader]::new($f)
            $f.Position = 0x3c
            $f.Position = $r.ReadInt32()
            if ($r.ReadUInt32() -ne 0x4550) { throw "Invalid PE file: $File" }
            $machine = $r.ReadUInt16()
            $expected = if ($Architecture -eq 'arm64') { 0xaa64 } else { 0x8664 }
            if ($machine -ne $expected) { throw "Incorrect PE architecture ($machine) in $File" }
        } finally { $f.Dispose() }
    }
    foreach ($binary in 'CloudSyncDesktop.exe','cloudsync.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','CloudSyncShell.dll','CloudSyncShellHost.exe') {
        Assert-PEArchitecture (Join-Path $stage $binary)
    }
    $args = @("/DAppVersion=$version","/DStageDir=$stage","/DOutputDir=$out","/DAppArch=$Architecture")
    if ($TestSigning -and $RequireSigning) { throw 'Test signing is not valid for production releases' }
    $cert = $null
    $pfx = $null
    try {
        if ($env:CLOUDSYNC_SIGNING_PFX_BASE64) {
            if (-not $env:CLOUDSYNC_SIGNING_PASSWORD) { throw 'Signing certificate password is missing' }
            $pfx = Join-Path $env:TEMP ("cloudsync-sign-" + [guid]::NewGuid().ToString('N') + ".pfx")
            [IO.File]::WriteAllBytes($pfx,[Convert]::FromBase64String($env:CLOUDSYNC_SIGNING_PFX_BASE64))
            $password = ConvertTo-SecureString $env:CLOUDSYNC_SIGNING_PASSWORD -AsPlainText -Force
            $cert = Import-PfxCertificate -FilePath $pfx -CertStoreLocation Cert:\CurrentUser\My -Password $password
            $cert = @($cert | Where-Object { $_.HasPrivateKey })[0]
            if (-not $cert) { throw 'No signing certificate with private key' }
            $kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
            $kits = Get-ChildItem $kit -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } | Sort-Object { [version]$_.Name } -Descending
            $tool = $kits | ForEach-Object { Join-Path $_.FullName "$Architecture/signtool.exe" } | Where-Object { Test-Path $_ } | Select-Object -First 1
            if (-not $tool) {
                $tool = $kits | ForEach-Object { Join-Path $_.FullName 'x64/signtool.exe' } | Where-Object { Test-Path $_ } | Select-Object -First 1
            }
            if (-not $tool) { throw 'Windows SDK SignTool not found' }
            $signingArgs = @('sign','/sha1',$cert.Thumbprint,'/s','My','/fd','SHA256')
            if ($TestSigning) {
                if ($cert.Subject -notmatch '^CN=CloudSync CI Test ' -or $cert.Subject -ne $cert.Issuer) { throw 'Expected a disposable CI certificate' }
            } else {
                $signingArgs += @('/tr','http://timestamp.digicert.com','/td','SHA256')
            }
            & "$PSScriptRoot/build-shell-package.ps1" -StageDirectory $stage -Version $version -Publisher $cert.Subject -SignTool $tool -SigningArguments $signingArgs
            foreach ($binary in 'CloudSyncDesktop.exe','cloudsync.exe','CloudSyncShell.dll','CloudSyncShellHost.exe') {
                $f = Join-Path $stage $binary
                Write-Host "Signing $binary"
                & $tool @signingArgs $f
                if ($LASTEXITCODE -ne 0) { throw "Signing failed: $binary" }
                $signature = Get-AuthenticodeSignature $f
                if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "Invalid signature: $binary" }
                if (-not $TestSigning -and -not $signature.TimeStamperCertificate) { throw "Missing trusted timestamp: $binary" }
            }
            # Inno Setup invokes the same signer for Setup and its uninstaller.
            $sign = '/SCloudSyncSign=$q' + $tool + '$q ' + ($signingArgs -join ' ') + ' $f'
            $args += @('/DSignBuild=1','/DShellPackage=1',$sign)
        } elseif ($RequireSigning -or $TestSigning) { throw 'Signing credentials are required' }
        Write-Host "Compiling $Architecture installer, version $version"
        & $InnoCompiler @args "$PSScriptRoot/CloudSync.iss"
        if ($LASTEXITCODE -ne 0) { throw "Inno Setup compiler failed: $LASTEXITCODE" }
        $setup = Join-Path $out "CloudSync-Setup-$version-$Architecture.exe"
        if ($cert) {
            $sig = Get-AuthenticodeSignature $setup
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw 'Installer signature verification failed' }
            if (-not $TestSigning -and -not $sig.TimeStamperCertificate) { throw 'Installer has no trusted timestamp' }
        }
    } finally {
        if ($pfx -and (Test-Path $pfx)) { Remove-Item $pfx -Force }
        if ($cert) { Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -Force -ErrorAction SilentlyContinue }
    }
    if (-not (Test-Path $setup)) { throw 'Installer output missing' }
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $([IO.Path]::GetFileName($setup))" | Set-Content -Encoding ascii "$setup.sha256"
    Write-Host "Installer: $setup"
    Write-Host "SHA256: $hash"
} finally { Pop-Location }
