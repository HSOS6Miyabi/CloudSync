param(
    [string]$BuildDirectory = 'windows/build',
    [string]$AgentPath = 'target/release/cloudsync.exe',
    [string]$OutputDirectory = 'dist/installer',
    [string]$RuntimeInstaller,
    [string]$InnoCompiler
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
    foreach ($file in 'CloudSyncDesktop.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll') {
        Copy-Item (Join-Path $build "Release/$file") $stage
    }
    Copy-Item $agent (Join-Path $stage 'cloudsync.exe')
    & "$root/windows/assets/make-assets.ps1" -OutputDirectory $stage

    # Embed the Microsoft redistributable for offline installation.
    $runtime = Join-Path $stage 'WindowsAppRuntimeInstall-x64.exe'
    if ($RuntimeInstaller) { Copy-Item (Resolve-Path $RuntimeInstaller).Path $runtime }
    else {
        Invoke-WebRequest -Uri 'https://aka.ms/windowsappsdk/1.8/1.8.260921001/windowsappruntimeinstall-x64.exe' -OutFile $runtime
    }
    $sig = Get-AuthenticodeSignature $runtime
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
        throw "Invalid Microsoft Authenticode signature for Windows App Runtime ($($sig.Status))"
    }

    # App-local Visual C++ runtime; no machine-wide CRT installation required.
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'Visual Studio C++ toolchain not found' }
    $crt = Get-ChildItem (Join-Path $vs 'VC/Redist/MSVC') -Directory |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object {
            Get-ChildItem (Join-Path $_.FullName 'x64') -Directory -Filter 'Microsoft.VC*.CRT' -ErrorAction SilentlyContinue
        } | Select-Object -First 1
    if (-not $crt) { throw 'MSVC x64 redistributable directory not found' }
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
    & $InnoCompiler "/DAppVersion=$version" "/DStageDir=$stage" "/DOutputDir=$out" "$PSScriptRoot/CloudSync.iss"
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compiler failed: $LASTEXITCODE" }
    $setup = Join-Path $out "CloudSync-Setup-$version-x64.exe"
    if (-not (Test-Path $setup)) { throw 'Installer output missing' }
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $([IO.Path]::GetFileName($setup))" | Set-Content -Encoding ascii "$setup.sha256"
    Write-Host "Installer: $setup"
    Write-Host "SHA256: $hash"
} finally { Pop-Location }
