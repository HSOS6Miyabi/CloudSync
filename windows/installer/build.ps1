param(
    [string]$BuildDirectory = 'windows/build',
    [string]$AgentPath = 'target/release/cloudsync.exe',
    [string]$GuiArtifactDirectory,
    [switch]$IsolatedPackageStage,
    [string]$OutputDirectory = 'dist/installer',
    [string]$RuntimeInstaller,
    [string]$InnoCompiler,
    [ValidateSet('x64','arm64')][string]$Architecture = 'x64',
    [switch]$RequireSigning,
    [switch]$TestSigning,
    [switch]$AgentIdentityTest,
    [string]$AgentIdentityContextPath,
    [string]$AgentIdentityContextBlake3,
    [string]$ResidentWorkerReceiptPath,
    [string]$ResidentWorkerReceiptBlake3,
    [string]$StageDirectory,
    [string]$SelectionSettingsReceiptPath,
    [string]$SelectionSettingsReceiptBlake3,
    [string]$OfficialEmailModulesDirectory,
    [string]$OfficialEmailModulesManifestPath,
    [string]$OfficialEmailModulesManifestSHA,
    [string]$OfficialEmailModulesRestoreReceiptPath,
    [string]$OfficialEmailModulesRestoreReceiptSHA,
    [string]$CaptchaHelperPath
)
if ([bool]$IsolatedPackageStage -ne [bool]$AgentIdentityTest) { throw 'Isolated package staging and agent identity must be explicitly opted in together' }
if ($AgentIdentityTest -and (!$TestSigning -or $RequireSigning -or !$AgentIdentityContextPath -or !$AgentIdentityContextBlake3 -or !$GuiArtifactDirectory)) { throw 'Agent identity experiment requires explicit isolated GUI, owner context and TestSigning only' }
if ($CaptchaHelperPath -and ($AgentIdentityTest -or $ResidentWorkerReceiptPath -or $SelectionSettingsReceiptPath)) { throw 'CaptchaHelperPath is only available for ordinary machine packaging' }
if (!$AgentIdentityTest -and ($AgentIdentityContextPath -or $AgentIdentityContextBlake3)) { throw 'Unexpected identity context without explicit opt-in' }
if($StageDirectory -and ($AgentIdentityTest -or $ResidentWorkerReceiptPath -or $ResidentWorkerReceiptBlake3)){throw 'StageDirectory is only available for ordinary machine packaging'}
if ([bool]$SelectionSettingsReceiptPath -ne [bool]$SelectionSettingsReceiptBlake3) { throw 'Selection settings receipt and exact external BLAKE3 are required together' }
if ($SelectionSettingsReceiptPath -and ($AgentIdentityTest -or $IsolatedPackageStage -or $ResidentWorkerReceiptPath -or $TestSigning -or $RequireSigning -or (Test-Path Env:CLOUDSYNC_SIGNING_PFX_BASE64) -or (Test-Path Env:CLOUDSYNC_SIGNING_PASSWORD))) { throw 'Initial qualified selection helper requires ordinary unsigned exact-artifact packaging; no identity fixture, Worker or resigning' }
$officialEmailValues=@($OfficialEmailModulesDirectory,$OfficialEmailModulesManifestPath,$OfficialEmailModulesManifestSHA,$OfficialEmailModulesRestoreReceiptPath,$OfficialEmailModulesRestoreReceiptSHA|Where-Object {$_})
if($officialEmailValues.Count-ne0-and$officialEmailValues.Count-ne5){throw 'External official email module directory and both exact receipts are required together'}
if($officialEmailValues.Count-and($AgentIdentityTest-or$IsolatedPackageStage-or$ResidentWorkerReceiptPath)){throw 'Explicit official email module source requires ordinary machine packaging'}
$officialEmailModules=$null
$selectionLeases=@()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'InstallerBlake3.ps1')
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Push-Location $root
try {
    $version = [regex]::Match((Get-Content Cargo.toml -Raw),'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"').Groups[1].Value
    if (-not $version) { throw 'Cargo.toml must contain a three-part application version' }
    $build = (Resolve-Path $BuildDirectory).Path
    $agent = (Resolve-Path $AgentPath).Path
    # Shipping uses a prebuilt exact agent. Do not silently recompile or stage
    # a default-feature H2-only binary. The isolated identity fixture is not a
    # distributable product and intentionally has its separate guard.
    if (-not $AgentIdentityTest) {
        . (Join-Path $PSScriptRoot 'Assert-TransportCapabilities.ps1')
        Assert-ShippingTransportAgent $agent
    }
    $out = if ([IO.Path]::IsPathRooted($OutputDirectory)) { [IO.Path]::GetFullPath($OutputDirectory) } else { [IO.Path]::GetFullPath((Join-Path $root $OutputDirectory)) }
    $stage = Join-Path $build 'installer-stage'
    $normalMachinePackaging = !$AgentIdentityTest -and !$ResidentWorkerReceiptPath
    if($normalMachinePackaging){
        . (Join-Path $PSScriptRoot 'normal-machine-package-stage-guard.ps1')
        $stage = Resolve-NormalPackageStage $build $StageDirectory
        if($officialEmailValues.Count){
            . (Join-Path $PSScriptRoot 'official-email-modules-package-guard.ps1')
            $officialEmailModules=Open-QualifiedOfficialEmailModules $OfficialEmailModulesDirectory $OfficialEmailModulesManifestPath $OfficialEmailModulesManifestSHA $OfficialEmailModulesRestoreReceiptPath $OfficialEmailModulesRestoreReceiptSHA (Join-Path $root 'tools/wps-email-login')
        }
    }
    $gui = if ($GuiArtifactDirectory) { (Resolve-Path -LiteralPath $GuiArtifactDirectory).Path } else { Join-Path $build 'Release' }
    $residentWorker = $null
    $workerStageLease = $null
    if([bool]$ResidentWorkerReceiptPath -ne [bool]$ResidentWorkerReceiptBlake3){throw 'Worker receipt and exact BLAKE3 must be supplied together'}
    if($ResidentWorkerReceiptPath){
        if(!$RequireSigning-or$IsolatedPackageStage-or$AgentIdentityTest-or$TestSigning){throw 'Resident Worker requires explicitly signed normal machine packaging; no unsigned Worker, fixture or test identity'}
        foreach($name in @('BuildDirectory','OutputDirectory','AgentPath','GuiArtifactDirectory','RuntimeInstaller','InnoCompiler')){
            if(!$PSBoundParameters.ContainsKey($name)-or![IO.Path]::IsPathFullyQualified((Get-Variable -Name $name -ValueOnly))){throw 'Worker requires explicit absolute owner inputs'}
        }
        if((Test-Path -LiteralPath $stage)-or(Test-Path -LiteralPath $out)){throw 'Worker fresh exact stage/output required; no reuse or cleanup'}
        . (Join-Path $PSScriptRoot 'resident-worker-package-guard.ps1')
        Assert-ResidentWorkerPackagingIntent $true ([bool]$RequireSigning) ([bool]$TestSigning) ([bool]$AgentIdentityTest) ([bool]$IsolatedPackageStage) (Test-Path -LiteralPath $stage) (Test-Path -LiteralPath $out)
        Assert-ResidentWorkerPrivateDirectory $build
        Assert-ResidentWorkerPrivateDirectory (Split-Path -Parent $out)
        [void](Assert-ResidentWorkerOrdinary $RuntimeInstaller $false)
        [void](Assert-ResidentWorkerOrdinary $InnoCompiler $false)
        $residentWorker=Get-QualifiedResidentWorker $ResidentWorkerReceiptPath $ResidentWorkerReceiptBlake3 $root $Architecture $agent $gui
    }
    $guiBinaries = @('CloudSyncDesktop.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll')
    $selectionReceipt=$null
    if($SelectionSettingsReceiptPath){
        . (Join-Path $PSScriptRoot 'selection-settings-package-guard.ps1')
        $selectionReceipt=Get-QualifiedSelectionSettingsReceipt $SelectionSettingsReceiptPath $SelectionSettingsReceiptBlake3 $root $Architecture $agent $gui
        $guiBinaries += 'CloudSyncSelectionSettings.exe'
    }
    foreach ($file in $guiBinaries) {
        if (-not (Test-Path -LiteralPath (Join-Path $gui $file) -PathType Leaf)) { throw "Required GUI artifact missing: $file" }
    }
    if ($AgentIdentityTest) {
        . (Join-Path $PSScriptRoot 'agent-identity-test-guard.ps1')
        $identityContext=Get-AgentIdentityOwnerContext $AgentIdentityContextPath $AgentIdentityContextBlake3 $stage
        if($build-cne$identityContext.buildDirectory-or$out-cne$identityContext.outputDirectory-or$Architecture-cne$identityContext.architecture-or
           $gui-cne$identityContext.guiArtifactDirectory-or!$RuntimeInstaller-or!$InnoCompiler-or![IO.Path]::IsPathFullyQualified($OutputDirectory)-or
           !$PSBoundParameters.ContainsKey('BuildDirectory')-or!$PSBoundParameters.ContainsKey('OutputDirectory')-or!$PSBoundParameters.ContainsKey('AgentPath')-or
           ![IO.Path]::IsPathFullyQualified($GuiArtifactDirectory)){throw 'Explicit owner build/output/GUI/runtime/compiler paths required'}
        [void](Assert-AgentIdentityOrdinary $gui $true)
        [void](Assert-AgentIdentityOrdinary $build $true)
        if(@(Get-ChildItem -LiteralPath $build -Force -ErrorAction Stop).Count-ne0){throw 'Isolated build directory must be empty'}
        Assert-AgentIdentityAbsent $stage
        Assert-AgentIdentityAbsent $out
        Assert-AgentIdentityPin $identityContext 'agent' $agent
        Assert-AgentIdentityPin $identityContext 'runtime' $RuntimeInstaller
        Assert-AgentIdentityPin $identityContext 'inno' $InnoCompiler
        Assert-AgentIdentityPin $identityContext 'captcha' (Join-Path (Split-Path $agent) 'nwafu-captcha.exe')
        Assert-AgentIdentityPin $identityContext 'mountHelper' (Join-Path $root 'mount-helper/cloudsync-mount-helper.exe')
        foreach($file in $guiBinaries){
            Assert-AgentIdentityPin $identityContext ('release/'+$file) (Join-Path $gui $file)
        }
        foreach($name in 'mt','makeappx','signTool'){
            $pins=@($identityContext.pins|Where-Object name -CEQ $name)
            if($pins.Count-ne1){throw 'Missing owned SDK tool pin'}
            Assert-AgentIdentityPin $identityContext $name $pins[0].path
        }
        New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
        New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $stage 'crt') -ErrorAction Stop | Out-Null
    } elseif($residentWorker) {
        $workerStageLease=Copy-WorkerVerifiedNormalStage $residentWorker $build $out $stage
    } else {
        Initialize-NormalPackageStage $build $stage $out "CloudSync-Setup-$version-$Architecture.exe"
    }
    if (!$residentWorker) {
    foreach ($file in $guiBinaries) {
        if($normalMachinePackaging){Copy-NormalPackageFile (Join-Path $gui $file) (Join-Path $stage $file)}
        else{Copy-Item -LiteralPath (Join-Path $gui $file) -Destination $stage}
        if($AgentIdentityTest){
            $pins=@($identityContext.pins|Where-Object name -CEQ ('release/'+$file))
            $staged=Assert-AgentIdentityOrdinary (Join-Path $stage $file) $false
            if($pins.Count-ne1-or$staged.Length-ne$pins[0].bytes-or(Get-InstallerBlake3 -Path $staged.FullName)-cne$pins[0].blake3){throw 'Staged GUI artifact lineage mismatch'}
        }
    }
    if($normalMachinePackaging){Copy-NormalPackageFile $agent (Join-Path $stage 'cloudsync.exe')}
    else{Copy-Item $agent (Join-Path $stage 'cloudsync.exe')}
    if($residentWorker){Copy-QualifiedResidentWorker $residentWorker $stage}
    $mountHelper = Join-Path $root 'mount-helper/cloudsync-mount-helper.exe'
    if (-not (Test-Path -LiteralPath $mountHelper -PathType Leaf)) { throw 'Mount helper is missing: mount-helper/cloudsync-mount-helper.exe' }
    if($normalMachinePackaging){Copy-NormalPackageFile $mountHelper (Join-Path $stage 'cloudsync-mount-helper.exe')}
    else{Copy-Item $mountHelper (Join-Path $stage 'cloudsync-mount-helper.exe')}
    # The distributable captcha helper (sdk/rust, binary nwafu-captcha) is built
    # for the same target as the agent. Cargo's default-members only build the
    # cloudsync package, so build it on demand when it is not beside the agent.
    $agentDirectory = Split-Path $agent
    $captchaHelper = Join-Path $agentDirectory 'nwafu-captcha.exe'
    $isFastProfile = (Split-Path $agentDirectory -Leaf) -eq 'release-fast'
    if ($CaptchaHelperPath) {
        $captchaHelper = (Resolve-Path -LiteralPath $CaptchaHelperPath).Path
    } elseif (-not (Test-Path -LiteralPath $captchaHelper -PathType Leaf) -and -not $residentWorker -and -not $selectionReceipt -and -not $AgentIdentityTest) {
        $guiCaptcha = Join-Path $gui 'nwafu-captcha.exe'
        $relCaptcha = Join-Path $root 'target/release/nwafu-captcha.exe'
        $sdkLatest = (Get-ChildItem -LiteralPath (Join-Path $root 'sdk/rust/src') -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
        if ((Test-Path -LiteralPath $guiCaptcha -PathType Leaf) -and ($null -eq $sdkLatest -or (Get-Item -LiteralPath $guiCaptcha).LastWriteTimeUtc -ge $sdkLatest)) {
            $captchaHelper = $guiCaptcha
        } elseif ((Test-Path -LiteralPath $relCaptcha -PathType Leaf) -and ($null -eq $sdkLatest -or (Get-Item -LiteralPath $relCaptcha).LastWriteTimeUtc -ge $sdkLatest)) {
            $captchaHelper = $relCaptcha
        }
    }
    if (-not (Test-Path -LiteralPath $captchaHelper -PathType Leaf)) {
        if($residentWorker){throw 'Worker normal pair captcha missing; no fallback build'}
        if($selectionReceipt){throw 'Qualified selection settings normal pair captcha missing; no fallback build'}
        if($AgentIdentityTest){throw 'No helper auto-build in isolated identity packaging'}
        $triple = $null
        if ((Split-Path $agentDirectory -Leaf) -eq 'release') {
            $candidate = Split-Path (Split-Path $agentDirectory) -Leaf
            if ($candidate -and $candidate -ne 'target') { $triple = $candidate }
        }
        $cargo = Get-Command cargo -ErrorAction SilentlyContinue
        if (-not $cargo) { throw "nwafu-captcha.exe is missing beside the agent and cargo was not found to build it" }
        Write-Host 'Building nwafu-captcha.exe for the installer'
        $cargoArguments = if ($isFastProfile) {
            @('build','--profile','release-fast','-p','wps365-sdk','--bin','nwafu-captcha')
        } else {
            @('build','--release','-p','wps365-sdk','--bin','nwafu-captcha')
        }
        if ($triple) { $cargoArguments += @('--target',$triple) }
        & $cargo.Source @cargoArguments
        if ($LASTEXITCODE -ne 0) { throw "nwafu-captcha.exe build failed: $LASTEXITCODE" }
        $captchaHelper = if ($isFastProfile) {
            Join-Path $root 'target/release-fast/nwafu-captcha.exe'
        } elseif ($triple) {
            Join-Path $root "target/$triple/release/nwafu-captcha.exe"
        } else {
            Join-Path $root 'target/release/nwafu-captcha.exe'
        }
    }
    if (-not (Test-Path -LiteralPath $captchaHelper -PathType Leaf)) { throw "nwafu-captcha.exe is missing: $captchaHelper" }
    $captchaAvailable = $true
    if($normalMachinePackaging){Copy-NormalPackageFile $captchaHelper (Join-Path $stage 'nwafu-captcha.exe')}
    else{Copy-Item $captchaHelper (Join-Path $stage 'nwafu-captcha.exe')}
    # WPS native email/password login uses a Node Playwright helper (Geetest v4
    # needs the browser-generated token). Ship the helper and its vendored
    # playwright-core; Node 20+ and installed Chrome/Edge are runtime prerequisites.
    $emailHelper = Join-Path $root 'tools/wps-email-login'
    $emailHelperAvailable = $false
    if (Test-Path -LiteralPath $emailHelper -PathType Container) {
        $emailStage = Join-Path $stage 'tools/wps-email-login'
        if($normalMachinePackaging){[void](Ensure-NormalPackageDirectory (Split-Path -Parent $emailStage));[void](New-NormalPackageDirectory $emailStage)}
        else{New-Item -ItemType Directory -Path $emailStage -Force | Out-Null}
        foreach ($item in 'wps-email-login.mjs','slotnet.mjs','package.json','package-lock.json','README.md','.gitignore') {
            $src = Join-Path $emailHelper $item
            if (Test-Path -LiteralPath $src -PathType Leaf) {
                if($normalMachinePackaging){Copy-NormalPackageFile $src (Join-Path $emailStage $item)}else{Copy-Item $src $emailStage}
            }
        }
        $emailModel = Join-Path $emailHelper 'model'
        if (Test-Path -LiteralPath $emailModel -PathType Container) {
            if($normalMachinePackaging){Copy-NormalPackageTree $emailModel (Join-Path $emailStage 'model')}
            else{Copy-Item $emailModel (Join-Path $emailStage 'model') -Recurse -Force}
        }
        $modules = Join-Path $emailHelper 'node_modules'
        if ($officialEmailModules) {
            $dropWin = if ($Architecture -eq 'arm64') { 'x64' } else { 'arm64' }
            Copy-QualifiedOfficialEmailModules $officialEmailModules (Join-Path $emailStage 'node_modules') @('onnxruntime-node/bin/napi-v6/darwin','onnxruntime-node/bin/napi-v6/linux',"onnxruntime-node/bin/napi-v6/win32/$dropWin")
        } elseif (Test-Path -LiteralPath $modules -PathType Container) {
            if($normalMachinePackaging){
                $dropWin = if ($Architecture -eq 'arm64') { 'x64' } else { 'arm64' }
                Copy-NormalPackageTree $modules (Join-Path $emailStage 'node_modules') @('onnxruntime-node/bin/napi-v6/darwin','onnxruntime-node/bin/napi-v6/linux',"onnxruntime-node/bin/napi-v6/win32/$dropWin")
            } else {
            Copy-Item $modules (Join-Path $emailStage 'node_modules') -Recurse -Force
            # onnxruntime-node bundles native runtimes for every OS/arch; keep
            # only the target Windows architecture to avoid a ~300 MB stage.
            $ortBin = Join-Path $emailStage 'node_modules/onnxruntime-node/bin/napi-v6'
            if (Test-Path -LiteralPath $ortBin) {
                foreach ($other in 'darwin','linux') {
                    $drop = Join-Path $ortBin $other
                    if (Test-Path -LiteralPath $drop) { Remove-Item $drop -Recurse -Force }
                }
                $keepWin = if ($Architecture -eq 'arm64') { 'arm64' } else { 'x64' }
                $dropWin = if ($keepWin -eq 'arm64') { 'x64' } else { 'arm64' }
                $drop = Join-Path $ortBin "win32/$dropWin"
                if (Test-Path -LiteralPath $drop) { Remove-Item $drop -Recurse -Force }
            }
            }
        }
        $emailHelperAvailable = $true
    }
    # Optional ML image-captcha (captchaSwitch=1) assets: Python scripts + ONNX.
    # Runtime needs Python 3 with requirements.txt (onnxruntime/numpy/pillow).
    $yoloHelper = Join-Path $root 'sdk/captcha-yolo'
    $yoloAvailable = $false
    if (Test-Path -LiteralPath $yoloHelper -PathType Container) {
        $yoloStage = Join-Path $stage 'tools/captcha-yolo'
        if($normalMachinePackaging){[void](Ensure-NormalPackageDirectory (Split-Path -Parent $yoloStage));[void](New-NormalPackageDirectory $yoloStage)}
        else{New-Item -ItemType Directory -Path $yoloStage -Force | Out-Null}
        # Only runtime assets. Never recurse into a developer's scripts or
        # tests tree (WinML scratch binaries, build logs and Python caches).
        foreach ($item in 'models','bin') {
            $src = Join-Path $yoloHelper $item
            if (Test-Path -LiteralPath $src) {
                if($normalMachinePackaging){Copy-NormalPackageTree $src (Join-Path $yoloStage $item)}else{Copy-Item $src (Join-Path $yoloStage $item) -Recurse -Force}
            }
        }
        # The installed command wrapper uses this one Python entry point.
        $predictSource = Join-Path $yoloHelper 'scripts/predict.py'
        if (Test-Path -LiteralPath $predictSource -PathType Leaf) {
            $scriptsStage = Join-Path $yoloStage 'scripts'
            if($normalMachinePackaging){
                [void](New-NormalPackageDirectory $scriptsStage)
                Copy-NormalPackageFile $predictSource (Join-Path $scriptsStage 'predict.py')
            }else{
                [void](New-Item -ItemType Directory -Path $scriptsStage -Force)
                Copy-Item -LiteralPath $predictSource -Destination (Join-Path $scriptsStage 'predict.py')
            }
        }
        foreach ($item in 'README.md','NOTICE.md','LICENSE-MIT.txt','LICENSE-AGPL-3.0.txt','requirements.txt') {
            $src = Join-Path $yoloHelper $item
            if (Test-Path -LiteralPath $src -PathType Leaf) {
                if($normalMachinePackaging){Copy-NormalPackageFile $src (Join-Path $yoloStage $item)}else{Copy-Item $src $yoloStage}
            }
        }
        $yoloAvailable = $true
    }
    foreach($name in 'register-shell.ps1','register-thumbnail-class.ps1','unmount-drives.ps1'){
        if($normalMachinePackaging){Copy-NormalPackageFile (Join-Path $PSScriptRoot $name) (Join-Path $stage $name)}
        else{Copy-Item (Join-Path $PSScriptRoot $name) $stage}
    }
    if ($IsolatedPackageStage) {
        & "$root/windows/assets/make-assets.ps1" -OutputDirectory $stage
    } else {
        & "$root/windows/assets/make-assets.ps1" -OutputDirectory $stage -InstallerOnly
    }

    # Embed the Microsoft redistributable for offline installation.
    $runtime = Join-Path $stage "WindowsAppRuntimeInstall-$Architecture.exe"
    if ($RuntimeInstaller) {
        if($normalMachinePackaging){Copy-NormalPackageFile (Resolve-Path -LiteralPath $RuntimeInstaller).Path $runtime}
        else{Copy-Item (Resolve-Path $RuntimeInstaller).Path $runtime}
    }
    else {
        if($normalMachinePackaging){Assert-NormalPackageAbsent $runtime}
        Invoke-WebRequest -Uri "https://aka.ms/windowsappsdk/1.8/1.8.260921001/windowsappruntimeinstall-$Architecture.exe" -OutFile $runtime
    }
    $sig = Get-AuthenticodeSignature $runtime
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
        throw "Invalid Microsoft Authenticode signature for Windows App Runtime ($($sig.Status))"
    }

    # App-local Visual C++ runtime; no machine-wide CRT installation required.
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $component = if ($Architecture -eq 'arm64') { 'Microsoft.VisualStudio.Component.VC.Tools.ARM64' } else { 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' }
    $vs = $null
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $vs = & $vswhere -latest -products '*' -requires $component -property installationPath
        if ($LASTEXITCODE -ne 0) { $vs = $null }
    }
    if (-not $vs) {
        # Fallback for hosts where vswhere.exe crashes or omits newer VS (e.g. VS 18 Enterprise).
        foreach ($vsRoot in @((Join-Path $env:ProgramFiles 'Microsoft Visual Studio'), (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio'))) {
            if (-not (Test-Path -LiteralPath $vsRoot -PathType Container)) { continue }
            $vs = Get-ChildItem -LiteralPath $vsRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^\d+$' } |
                Sort-Object { [int]$_.Name } -Descending |
                ForEach-Object {
                    Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue |
                        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'VC/Redist/MSVC') -PathType Container }
                } | Select-Object -First 1 -ExpandProperty FullName
            if ($vs) { break }
        }
    }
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
    foreach ($dll in $crtFiles) {
        if($normalMachinePackaging){Copy-NormalPackageFile $dll.FullName (Join-Path (Join-Path $stage 'crt') $dll.Name)}
        else{Copy-Item $dll.FullName (Join-Path $stage 'crt')}
    }

    } else {
        # Already copied exact sealed stage: no normal discovery/download,
        # recursive Copy-Item, runtime download, generated asset or auto-build.
        $captchaAvailable=$true
        $emailHelperAvailable=$true
        $yoloAvailable=$true
        $runtime=Join-Path $stage "WindowsAppRuntimeInstall-$Architecture.exe"
        $sig=Get-AuthenticodeSignature -LiteralPath $runtime
        if($sig.Status-ne'Valid'-or$sig.SignerCertificate.Subject-notmatch'Microsoft Corporation'){throw 'Invalid exact staged Windows runtime'}
        foreach($required in @('tools/wps-email-login/package.json','tools/captcha-yolo/requirements.txt','crt/vcruntime140.dll')){
            if(!$workerStageLease.rows.ContainsKey($required)){throw 'Normal stage required capability member absent'}
        }
    }
    & "$PSScriptRoot/Assert-AppRuntime.ps1" -Stage $stage
    if ($emailHelperAvailable) {
        & "$PSScriptRoot/Assert-WpsRuntime.ps1" -Stage $stage -InstallerSource $PSScriptRoot -Architecture $Architecture
    }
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
    function Get-PEMachine([string]$File) {
        $f = [IO.File]::OpenRead($File)
        try {
            $r = [IO.BinaryReader]::new($f)
            $f.Position = 0x3c
            $f.Position = $r.ReadInt32()
            if ($r.ReadUInt32() -ne 0x4550) { throw "Invalid PE file: $File" }
            return $r.ReadUInt16()
        } finally { $f.Dispose() }
    }
    function Assert-PEArchitecture([string]$File, [switch]$AllowX64Emulation) {
        $machine = Get-PEMachine $File
        $expected = if ($Architecture -eq 'arm64') { 0xaa64 } else { 0x8664 }
        if ($machine -ne $expected) {
            # The Go mount helper currently ships as an x64 binary. Windows 11
            # ARM64 runs it under x64 emulation; every other mismatch fails.
            if ($AllowX64Emulation -and $expected -eq 0xaa64 -and $machine -eq 0x8664) {
                Write-Host "Note: $File is x64 and will run under Windows 11 ARM64 x64 emulation"
                return
            }
            throw "Incorrect PE architecture (0x$('{0:x4}' -f $machine)) in $File; expected 0x$('{0:x4}' -f $expected)"
        }
    }
    $architectureBinaries = @('CloudSyncDesktop.exe','cloudsync.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll','WebView2Loader.dll','cloudsync-mount-helper.exe')
    if($residentWorker){
        # All nine actual same-tree normal pair members must still match stage
        # before any signing; no previous-test binary or implicit new build.
        foreach($pairRow in $residentWorker.pairRows){
            Assert-ResidentWorkerPin @{path=$pairRow.destination;blake3=$pairRow.blake3;bytes=$pairRow.bytes} $pairRow.destination
            Assert-ResidentWorkerPin @{path=(Join-Path $stage $pairRow.name);blake3=$pairRow.blake3;bytes=$pairRow.bytes} (Join-Path $stage $pairRow.name)
        }
        Assert-ResidentWorkerStageImportCoverage $residentWorker $stage
        $architectureBinaries += 'CloudSyncResidentWorker.exe'
    }
    if($selectionReceipt){$architectureBinaries += 'CloudSyncSelectionSettings.exe'}
    if ($captchaAvailable) { $architectureBinaries += 'nwafu-captcha.exe' }
    foreach ($binary in $architectureBinaries) {
        if ($binary -eq 'cloudsync-mount-helper.exe') { Assert-PEArchitecture (Join-Path $stage $binary) -AllowX64Emulation }
        else { Assert-PEArchitecture (Join-Path $stage $binary) }
    }
    $args = @("/DAppVersion=$version","/DStageDir=$stage","/DOutputDir=$out","/DAppArch=$Architecture")
    if($residentWorker){$args += '/DResidentWorkerAvailable=1'}
    if($IsolatedPackageStage){$args += '/DIsolatedPackageStage=1'}
    if ($captchaAvailable) { $args += '/DCaptchaAvailable=1' }
    if ($emailHelperAvailable) { $args += '/DEmailHelperAvailable=1' }
    if ($yoloAvailable) { $args += '/DYoloAvailable=1' }
    if ($TestSigning -and $RequireSigning) { throw 'Test signing is not valid for production releases' }
    $cert = $null
    $pfx = $null
    $engineLease=$null
    $pfxOwned=$false
    $pfxExpectedBlake3=$null
    $pfxExpectedBytes=0
    $signerDecision=$null
    $importedSignerThumbprint=''
    try {
        if ($env:CLOUDSYNC_SIGNING_PFX_BASE64) {
            if (-not $env:CLOUDSYNC_SIGNING_PASSWORD) { throw 'Signing certificate password is missing' }
            $pfx = Join-Path $env:TEMP ("cloudsync-sign-" + [guid]::NewGuid().ToString('N') + ".pfx")
            $pfxBytes=[Convert]::FromBase64String($env:CLOUDSYNC_SIGNING_PFX_BASE64)
            $pfxExpectedBlake3=Get-InstallerBlake3 -InputObject $pfxBytes;$pfxExpectedBytes=$pfxBytes.Length
            try{
                $pfxFile=[IO.File]::Open($pfx,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $pfxOwned=$true
                try{$pfxFile.Write($pfxBytes,0,$pfxBytes.Length);$pfxFile.Flush($true)}finally{$pfxFile.Dispose()}
            }finally{[Array]::Clear($pfxBytes,0,$pfxBytes.Length)}
            $password = ConvertTo-SecureString $env:CLOUDSYNC_SIGNING_PASSWORD -AsPlainText -Force
            . (Join-Path $PSScriptRoot 'package-signer-preservation.ps1')
            # Parse the explicitly supplied PFX without importing it. Avoid
            # overwriting or deleting any existing personal-store certificate.
            $pfxData=Get-PfxData -FilePath $pfx -Password $password -ErrorAction Stop
            $pfxEnd=@($pfxData.EndEntityCertificates|Where-Object {$null -ne $_}|ForEach-Object Thumbprint)
            $pfxOther=@($pfxData.OtherCertificates|Where-Object {$null -ne $_}|ForEach-Object Thumbprint)
            $beforeStore=@(Get-ChildItem Cert:\CurrentUser\My -ErrorAction Stop|Select-Object Thumbprint,HasPrivateKey)
            $signerDecision=Get-PackageSignerDecision $pfxEnd $pfxOther $beforeStore
            $signerPath="Cert:\CurrentUser\My\$($signerDecision.thumbprint)"
            if($signerDecision.mode -ceq 'ReuseExactExisting'){
                $cert=Get-Item -LiteralPath $signerPath -ErrorAction Stop
            }else{
                $again=Get-PackageSignerDecision $pfxEnd $pfxOther @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction Stop|Select-Object Thumbprint,HasPrivateKey)
                if($again.mode -cne 'ImportNew' -or $again.thumbprint -cne $signerDecision.thumbprint){throw 'Signing store changed before import; preserve it'}
                $imported=@(Import-PfxCertificate -FilePath $pfx -CertStoreLocation Cert:\CurrentUser\My -Password $password -ErrorAction Stop)
                $matches=@($imported|Where-Object {$_.Thumbprint -ieq $signerDecision.thumbprint -and $_.HasPrivateKey})
                if($matches.Count -ne 1){throw 'Exact imported signer not qualified; preserve ambiguous store entries'}
                $cert=$matches[0]
                $importedSignerThumbprint=$cert.Thumbprint
            }
            if(!$cert -or !$cert.HasPrivateKey -or $cert.Thumbprint -ine $signerDecision.thumbprint){throw 'Exact signing certificate with private key not qualified'}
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
            if($AgentIdentityTest){
                if($cert.Subject-cne$identityContext.publisher){throw 'Disposable signer differs from owner context'}
                Assert-AgentIdentityPin $identityContext 'signTool' $tool
                $proofPath=Join-Path $identityContext.ownerRoot 'agent-identity-parent.json'
                Assert-AgentIdentityAbsent $proofPath
                $stagedAgent=Assert-AgentIdentityOrdinary (Join-Path $stage 'cloudsync.exe') $false
                $stagedBlake3=(Get-InstallerBlake3 -Path $stagedAgent.FullName)
                $pin=@($identityContext.pins|Where-Object name -CEQ 'agent')
                if($pin.Count-ne1-or$pin[0].blake3-cne$stagedBlake3-or$pin[0].bytes-ne$stagedAgent.Length){throw 'Staged agent lineage mismatch'}
                $process=[Diagnostics.Process]::GetCurrentProcess()
                try{$proof=[ordered]@{state='ACTUAL_PARENT_STAGED_EXACT_AGENT';contextBlake3=$AgentIdentityContextBlake3;stageDirectory=$stage;pid=$process.Id;startFiletime=[string]$process.StartTime.ToUniversalTime().ToFileTimeUtc();agentBlake3=$stagedBlake3;agentBytes=$stagedAgent.Length}}finally{$process.Dispose()}
                $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($proof|ConvertTo-Json -Depth 4))
                $f=[IO.File]::Open($proofPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
                try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
                $proofBlake3=(Get-InstallerBlake3 -Path $proofPath)
                & "$PSScriptRoot/build-shell-package.ps1" -StageDirectory $stage -Version $version -Publisher $cert.Subject -SignTool $tool -SigningArguments $signingArgs -GrantAgentPackageIdentity -AgentIdentityContextPath $AgentIdentityContextPath -AgentIdentityContextBlake3 $AgentIdentityContextBlake3 -AgentIdentityParentProofPath $proofPath -AgentIdentityParentProofBlake3 $proofBlake3
            }
            # Normal global installer uses the signed native machine COM binaries;
            # only the explicitly isolated package-identity fixture above needs sparse MSIX.
            # Sign the x64 mount helper on every architecture (including ARM64,
            # where it runs under x64 emulation) so all shipped executables are
            # covered by the same publisher signature.
            $signingBinaries = @('CloudSyncDesktop.exe','cloudsync.exe','CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll','cloudsync-mount-helper.exe')
        if($residentWorker){$signingBinaries += 'CloudSyncResidentWorker.exe'}
            if ($captchaAvailable) { $signingBinaries += 'nwafu-captcha.exe' }
            if($residentWorker){Lock-WorkerStageBeforeSigning $workerStageLease $signingBinaries}
            foreach ($binary in $signingBinaries) {
                if($residentWorker){Confirm-WorkerSigningInput $workerStageLease $binary}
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
            $args += @('/DSignBuild=1',$sign)
            if($residentWorker){
            if(!$cert-or$TestSigning-or!$RequireSigning){throw 'Worker package signer unavailable'}
            $workerSig=Get-AuthenticodeSignature -LiteralPath (Join-Path $stage 'CloudSyncResidentWorker.exe')
            if($workerSig.Status-ne'Valid'-or$workerSig.SignerCertificate.Thumbprint-cne$cert.Thumbprint-or!$workerSig.TimeStamperCertificate){throw 'Worker final distribution signer/timestamp mismatch'}
        }
        if($IsolatedPackageStage){$args += '/DShellPackage=1'}
        } elseif ($RequireSigning -or $TestSigning) { throw 'Signing credentials are required' }
        if($IsolatedPackageStage){
            $installerScript="$PSScriptRoot/CloudSync.iss"  # package-only fixture, never a normal installer
        }else{
            $manifestOut=Join-Path $out ("shell-generation-proof-"+[Guid]::NewGuid().ToString("N"))
            if($residentWorker){Add-WorkerDirectory $workerStageLease.dst $manifestOut '' $true $true}else{New-Item -ItemType Directory -Path $manifestOut -ErrorAction Stop|Out-Null}
            $generation=& "$PSScriptRoot/New-ShellGenerationManifest.ps1" -StageDirectory $stage -OutputDirectory $manifestOut -Architecture $Architecture
            $args += @("/DShellGeneration=$($generation.generation)","/DShellGenerationManifest=$($generation.manifest)")
            if($residentWorker){
                $f=Get-WorkerFile $generation.manifest '' $generation.generation.ToUpperInvariant() -1
                $workerStageLease.files.Add($f)
                if(@(Get-ChildItem -LiteralPath $manifestOut -Force).Count-ne1){throw 'Unexpected manifest generation entry'}
            }
            $installerScript="$PSScriptRoot/CloudSyncMachine.iss"
            if(-not $residentWorker){
                $modernArgs=@{
                    StageDirectory=$stage
                    Version=$version
                    Architecture=$Architecture
                }
                if($cert){
                    $modernArgs.Publisher=$cert.Subject
                    $modernArgs.SignTool=$tool
                    $modernArgs.SigningArguments=$signingArgs
                }
                $modernPkg=& "$PSScriptRoot/Build-UnsignedModernMenuPackage.ps1" @modernArgs
                Write-Host "Built modern menu sparse MSIX: $($modernPkg.Path) (version=$($modernPkg.Version), signed=$($modernPkg.Signed))"
                $args += '/DModernMenuPackageAvailable=1'
            }
        }
        if($residentWorker){
            # Hold exact physical final stage and raw non-signed inputs through ISCC.
            Lock-WorkerFinalStage $workerStageLease $signingBinaries $cert $generation
            if(@(Get-ChildItem -LiteralPath $out -Force).Count-ne1){throw 'Unexpected output before compiler'}
            if(Test-Path -LiteralPath (Join-Path $out "CloudSync-Setup-$version-$Architecture.exe")){throw 'Installer output occupied'}
        }
        if($normalMachinePackaging){
            Assert-NormalPackageAbsent (Join-Path $out "CloudSync-Setup-$version-$Architecture.exe")
            Assert-NormalPackageAbsent (Join-Path $out "CloudSync-Setup-$version-$Architecture.exe.blake3")
        }
        if($selectionReceipt){
            if($cert-or$IsolatedPackageStage-or$installerScript-ne"$PSScriptRoot/CloudSyncMachine.iss"){throw 'Qualified selection settings only support the ordinary exact unsigned installer'}
            $selectionStageReceipt=Join-Path $stage 'selection-settings-pair.txt'
            Copy-NormalPackageFile $selectionReceipt.path $selectionStageReceipt 2048
            $selectionLeases=@(Hold-SelectionSettingsStage $selectionReceipt $stage $selectionStageReceipt)
            $args += @('/DSelectionSettingsAvailable=1',"/DSelectionSettingsPairReceipt=$selectionStageReceipt")
        }
        if(!$IsolatedPackageStage){
            # Pin the signed (or final unsigned) bytes before ISCC. The host
            # hashes the target verifier without running a cross-built image.
            $engineSource=Get-ReleaseBlake3Tool -Architecture $Architecture
            # Never sign Cargo's shared output. Lock the qualified distribution
            # copy through ISCC, which also computes the native bootstrap pin.
            $engine=Join-Path $manifestOut 'cloudsync-release-hash.exe'
            [IO.File]::Copy($engineSource,$engine,$false)
            if((Get-InstallerBlake3 -Path $engineSource) -cne (Get-InstallerBlake3 -Path $engine)){throw 'BLAKE3 verifier staging mismatch'}
            if($cert){
                & $tool @signingArgs $engine
                if($LASTEXITCODE -ne 0){throw 'Signing failed for BLAKE3 verifier'}
            }
            $engineLease=[IO.File]::OpenRead($engine)
            if($cert){
                $signature=Get-AuthenticodeSignature -LiteralPath $engine
                if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or (!$TestSigning -and !$signature.TimeStamperCertificate)){throw 'BLAKE3 verifier signature mismatch'}
            }
            $args += "/DMachineBlake3Tool=$engine"
            $machinePins=[ordered]@{
                MachineToolHash=$engine
                MachineRootHash0=Join-Path $stage 'CloudSyncDesktop.exe'
                MachineRootHash1=Join-Path $stage 'cloudsync.exe'
                MachineRootHash2=Join-Path $stage 'cloudsync-mount-helper.exe'
                MachineRootHash3=Join-Path $stage 'Microsoft.WindowsAppRuntime.Bootstrap.dll'
                MachineRootHash4=Join-Path $stage 'WebView2Loader.dll'
                MachineRootHash5=Join-Path $stage 'Microsoft.Web.WebView2.Core.dll'
                MachineLicenseHash=Join-Path $root 'LICENSE'
                MachineProvisionHash=Join-Path $PSScriptRoot 'Initialize-MachineRegistration.ps1'
                MachineSelectionGuardHash=Join-Path $PSScriptRoot 'selection-settings-package-guard.ps1'
                MachineRegistrationHash=Join-Path $PSScriptRoot 'register-shell-machine.ps1'
                MachineValidatorHash=Join-Path $PSScriptRoot 'Validate-ShellGeneration.ps1'
                MachineAdapterHash=Join-Path $PSScriptRoot 'InstallerBlake3.ps1'
                MachineShadowRepairHash=Join-Path $PSScriptRoot 'Repair-UserShellShadow.ps1'
                MachineRestartExplorerHash=Join-Path $PSScriptRoot 'Restart-Explorer.ps1'
            }
            if(-not $residentWorker){
                $machinePins.MachineModernMenuScriptHash=Join-Path $PSScriptRoot 'Register-ModernMenu-Unsigned.ps1'
                $machinePins.MachineModernMenuPackageHash=Join-Path $stage 'CloudSync.ModernMenu.msix'
            }
            if($residentWorker){$machinePins.MachineRootHash6=Join-Path $stage 'CloudSyncResidentWorker.exe'}
            if($selectionReceipt){
                $machinePins.MachineSelectionReceiptHash=$selectionStageReceipt
                $machinePins.MachineSelectionHelperHash=Join-Path $stage 'CloudSyncSelectionSettings.exe'
            }
            foreach($pin in $machinePins.GetEnumerator()){
                $args += "/D$($pin.Key)=$(Get-InstallerBlake3 -Path $pin.Value)"
            }
        }
        Write-Host "Compiling $Architecture installer, version $version"
        & $InnoCompiler @args $installerScript
        if ($LASTEXITCODE -ne 0) { throw "Inno Setup compiler failed: $LASTEXITCODE" }
        $setup = Join-Path $out "CloudSync-Setup-$version-$Architecture.exe"
        if (-not $IsolatedPackageStage) {
            # Inno Setup 6 keeps level="asInvoker" (with 11 trailing spaces) on the outer SetupLdr manifest.
            # Patch the 28-byte slot in-place to level="requireAdministrator" (zero file size or overlay shift)
            # and refresh the PE OptionalHeader checksum so Windows always requests UAC elevation immediately.
            $oldSlot = [Text.Encoding]::ASCII.GetBytes('level="asInvoker"           ')
            $newSlot = [Text.Encoding]::ASCII.GetBytes('level="requireAdministrator"')
            $fs = [IO.File]::Open($setup, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            try {
                $scanLimit = [int][Math]::Min($fs.Length, 2097152)
                $head = [byte[]]::new($scanLimit)
                $readTotal = 0
                while ($readTotal -lt $scanLimit) {
                    $n = $fs.Read($head, $readTotal, $scanLimit - $readTotal)
                    if ($n -le 0) { break }
                    $readTotal += $n
                }
                $slotOffset = -1
                $searchEnd = $readTotal - $oldSlot.Length
                $cursor = 0
                while ($cursor -le $searchEnd) {
                    $pos = [Array]::IndexOf($head, $oldSlot[0], $cursor, $searchEnd - $cursor + 1)
                    if ($pos -lt 0) { break }
                    $matched = $true
                    for ($j = 1; $j -lt $oldSlot.Length; $j++) {
                        if ($head[$pos + $j] -ne $oldSlot[$j]) { $matched = $false; break }
                    }
                    if ($matched) { $slotOffset = $pos; break }
                    $cursor = $pos + 1
                }
                if ($slotOffset -lt 0) { throw 'Failed to locate outer SetupLdr requestedExecutionLevel manifest slot' }
                $fs.Position = $slotOffset
                $fs.Write($newSlot, 0, $newSlot.Length)
                $fs.Flush()
                $peOffset = [BitConverter]::ToInt32($head, 0x3C)
            } finally {
                $fs.Dispose()
            }
            if (-not ('CloudSyncPeChecksum' -as [type])) {
                Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class CloudSyncPeChecksum { [DllImport("imagehlp.dll", CharSet=CharSet.Unicode)] public static extern uint MapFileAndCheckSumW(string f, out uint h, out uint c); }'
            }
            [uint32]$hdrSum = 0; [uint32]$calcSum = 0
            $chkRc = [CloudSyncPeChecksum]::MapFileAndCheckSumW($setup, [ref]$hdrSum, [ref]$calcSum)
            if ($chkRc -ne 0) {
                throw "MapFileAndCheckSumW failed for installer ($chkRc)"
            }
            if ($hdrSum -ne $calcSum) {
                $fsChk = [IO.File]::Open($setup, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    $fsChk.Position = $peOffset + 88
                    $chkBytes = [BitConverter]::GetBytes($calcSum)
                    $fsChk.Write($chkBytes, 0, 4)
                    $fsChk.Flush()
                } finally {
                    $fsChk.Dispose()
                }
            }
            # Strictly verify the outer PE RT_MANIFEST resource (exactly 1 valid XML
            # manifest requiring requireAdministrator with uiAccess="false") before
            # signing or writing the BLAKE3 sidecar.
            if (-not ('CloudSyncPeManifestVerifier' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class CloudSyncPeManifestVerifier {
    private const uint LOAD_LIBRARY_AS_DATAFILE = 0x00000002;
    private static readonly IntPtr RT_MANIFEST = (IntPtr)24;
    private delegate bool EnumResNameProc(IntPtr hModule, IntPtr lpszType, IntPtr lpszName, IntPtr lParam);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string lpFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr hModule);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumResourceNamesW(IntPtr hModule, IntPtr lpszType, EnumResNameProc lpEnumFunc, IntPtr lParam);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindResourceW(IntPtr hModule, IntPtr lpName, IntPtr lpType);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LockResource(IntPtr hResData);

    public static string ReadUniqueManifestUtf8(string exePath) {
        IntPtr hMod = LoadLibraryExW(exePath, IntPtr.Zero, LOAD_LIBRARY_AS_DATAFILE);
        if (hMod == IntPtr.Zero) {
            throw new InvalidOperationException("LoadLibraryExW failed: " + Marshal.GetLastWin32Error());
        }
        try {
            var names = new List<IntPtr>();
            EnumResNameProc cb = (h, t, name, p) => {
                if ((long)name > 0xFFFF) {
                    string s = Marshal.PtrToStringUni(name);
                    names.Add(Marshal.StringToHGlobalUni(s));
                } else {
                    names.Add(name);
                }
                return true;
            };
            try {
                if (!EnumResourceNamesW(hMod, RT_MANIFEST, cb, IntPtr.Zero)) {
                    throw new InvalidOperationException("EnumResourceNamesW(RT_MANIFEST) failed: " + Marshal.GetLastWin32Error());
                }
                if (names.Count != 1) {
                    throw new InvalidOperationException("Expected exactly 1 RT_MANIFEST resource, found " + names.Count);
                }
                IntPtr resInfo = FindResourceW(hMod, names[0], RT_MANIFEST);
                if (resInfo == IntPtr.Zero) {
                    throw new InvalidOperationException("FindResourceW(RT_MANIFEST) failed: " + Marshal.GetLastWin32Error());
                }
                uint size = SizeofResource(hMod, resInfo);
                if (size == 0 || size > 1048576) {
                    throw new InvalidOperationException("Invalid RT_MANIFEST size: " + size);
                }
                IntPtr resData = LoadResource(hMod, resInfo);
                if (resData == IntPtr.Zero) {
                    throw new InvalidOperationException("LoadResource(RT_MANIFEST) failed: " + Marshal.GetLastWin32Error());
                }
                IntPtr ptr = LockResource(resData);
                if (ptr == IntPtr.Zero) {
                    throw new InvalidOperationException("LockResource(RT_MANIFEST) returned null");
                }
                byte[] buf = new byte[size];
                Marshal.Copy(ptr, buf, 0, (int)size);
                return Encoding.UTF8.GetString(buf).TrimStart('\uFEFF');
            } finally {
                foreach (IntPtr n in names) {
                    if ((long)n > 0xFFFF) Marshal.FreeHGlobal(n);
                }
            }
        } finally {
            FreeLibrary(hMod);
        }
    }
}
'@
            }
            $manifestXmlText = [CloudSyncPeManifestVerifier]::ReadUniqueManifestUtf8($setup)
            [xml]$manifestDoc = $manifestXmlText
            $execNodes = $manifestDoc.SelectNodes("//*[local-name()='requestedExecutionLevel']")
            if (-not $execNodes -or $execNodes.Count -ne 1) {
                throw "Expected exactly 1 requestedExecutionLevel element in outer RT_MANIFEST"
            }
            $execLevel = $execNodes[0].GetAttribute('level')
            $uiAccess = $execNodes[0].GetAttribute('uiAccess')
            if ($execLevel -cne 'requireAdministrator' -or $uiAccess -cne 'false') {
                throw "Outer RT_MANIFEST mismatch: level='$execLevel' uiAccess='$uiAccess' (expected requireAdministrator/false)"
            }
            Write-Host "Verified outer PE RT_MANIFEST: level=$execLevel uiAccess=$uiAccess"
            if ($cert) {
                $null = & $tool @signingArgs $setup
                if ($LASTEXITCODE -ne 0) { throw 'Installer re-signing failed after manifest update' }
            }
        }
        if ($cert) {
            $sig = Get-AuthenticodeSignature $setup
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw 'Installer signature verification failed' }
            if (-not $TestSigning -and -not $sig.TimeStamperCertificate) { throw 'Installer has no trusted timestamp' }
        }
    } finally {
        if($engineLease){$engineLease.Dispose()}
        if($pfxOwned -and $pfx){
            try{
                $tempItem=Get-Item -LiteralPath $pfx -Force -ErrorAction Stop
                if(!$tempItem.PSIsContainer -and !($tempItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $tempItem.Length -eq $pfxExpectedBytes -and (Get-InstallerBlake3 -Path $pfx) -ceq $pfxExpectedBlake3){
                    Remove-Item -LiteralPath $pfx -ErrorAction Stop
                }else{Write-Warning 'Temporary signing input changed; preserve for safe inspection'}
            }catch{Write-Warning 'Temporary signing input cleanup could not be qualified'}
        }
        if($signerDecision -and $importedSignerThumbprint -and $signerDecision.cleanupAllowed){
            # Only clean a newly imported exact signer, never a pre-existing
            # leaf or chain. Any unreadable/mismatched state is preserved.
            try{
                $cleanupPath="Cert:\CurrentUser\My\$($signerDecision.thumbprint)"
                $current=Get-Item -LiteralPath $cleanupPath -ErrorAction Stop
                if(Test-PackageSignerCleanup $signerDecision $importedSignerThumbprint $current.Thumbprint ([bool]$current.HasPrivateKey)){
                    Remove-Item -LiteralPath $cleanupPath -ErrorAction Stop
                }
            }catch{Write-Warning 'Signing store cleanup could not be qualified; certificate preserved'}
        }
    }
    if (-not (Test-Path $setup)) { throw 'Installer output missing' }
    if($residentWorker){
        Assert-WorkerStageInventory $stage $workerStageLease.dst $workerStageLease.rows
        [void](Assert-ResidentWorkerOrdinary $setup $false)
        $expectedOutput=@($setup,$manifestOut)
        $actualOutput=@(Get-ChildItem -LiteralPath $out -Force|ForEach-Object FullName)
        if(Compare-Object ($expectedOutput|Sort-Object) ($actualOutput|Sort-Object) -CaseSensitive){throw 'Unexpected signed Worker package output'}
        $sidecar="$setup.blake3"
        $hash=Get-ReleaseBlake3 -LiteralPath $setup
        $sidecarBytes=[Text.Encoding]::ASCII.GetBytes("$hash  $([IO.Path]::GetFileName($setup))`r`n")
        $f=[IO.File]::Open($sidecar,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$f.Write($sidecarBytes,0,$sidecarBytes.Length);$f.Flush($true)}finally{$f.Dispose()}
        Write-Host "Installer: $setup"
        Write-Host "BLAKE3: $hash"
        return
    }
    $hash = Get-ReleaseBlake3 -LiteralPath $setup
    if($normalMachinePackaging){
        Assert-NormalPackageAbsent "$setup.blake3"
        $bytes=[Text.Encoding]::ASCII.GetBytes("$hash  $([IO.Path]::GetFileName($setup))"+[Environment]::NewLine)
        $published=[IO.File]::Open("$setup.blake3",[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$published.Write($bytes);$published.Flush($true)}finally{$published.Dispose()}
    }else{
        "$hash  $([IO.Path]::GetFileName($setup))" | Set-Content -Encoding ascii "$setup.blake3"
    }
    Write-Host "Installer: $setup"
    Write-Host "BLAKE3: $hash"
} finally { if($officialEmailModules){Close-QualifiedOfficialEmailModules $officialEmailModules}; foreach($selectionFile in $selectionLeases){$selectionFile.Dispose()}; if($workerStageLease){Close-WorkerStage $workerStageLease}; Pop-Location }
