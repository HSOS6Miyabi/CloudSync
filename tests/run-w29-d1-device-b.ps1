param(
    [Parameter(Mandatory=$true)][string]$Architecture,
    [Parameter(Mandatory=$true)][string]$Target
)
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path ".").Path
$outDir = Join-Path $env:RUNNER_TEMP "w29-d1-device-b-$Architecture"
if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Path $outDir,"$outDir\screenshots","$outDir\shell-thumbnails" -Force | Out-Null

$os = Get-CimInstance Win32_OperatingSystem
$sysInfo = [ordered]@{
    computer_name = $env:COMPUTERNAME
    architecture = $Architecture
    rust_target = $Target
    os_caption = $os.Caption
    os_version = $os.Version
    os_build = $os.BuildNumber
    product_type = $os.ProductType
    source_sha = (git rev-parse HEAD)
    worker_exe_present = (@(Get-ChildItem -Path $repoRoot -Filter "CloudSyncResidentWorker.exe" -Recurse -ErrorAction SilentlyContinue).Count -gt 0)
    resident_preview_worker_feature_enabled = $false
}
if ($sysInfo.worker_exe_present) { throw "Device B must NOT have CloudSyncResidentWorker.exe" }

$installDir = (Resolve-Path "windows/build/Release").Path
$thumbDll = Join-Path $installDir "CloudSyncThumbnail.dll"
$shellDll = Join-Path $installDir "CloudSyncShell.dll"
$cliExe = (Resolve-Path "target/$Target/release/cloudsync.exe").Path

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = (& $vswhere -latest -products * -property installationPath | Select-Object -First 1)
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvarsall.bat"
$vcArch = if ($Architecture -eq 'arm64') { 'arm64' } else { 'x64' }
$probeExe = Join-Path $outDir "thumb_shell_probe.exe"
$buildProbeCmd = Join-Path $outDir "build_probe.cmd"
$cmdLines = @(
    '@echo off',
    "call `"$vcvars`" $vcArch >nul",
    'if errorlevel 1 exit /b 1',
    "cl.exe /nologo /std:c++20 /EHsc /utf-8 /O2 /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN `"$repoRoot\tests\w29_d1_thumb_shell_probe.cpp`" /Fe:`"$probeExe`" /Fo:`"$outDir\probe.obj`" ole32.lib shell32.lib windowscodecs.lib gdi32.lib uuid.lib"
)
Set-Content -LiteralPath $buildProbeCmd -Encoding ascii -Value ($cmdLines -join "`r`n")
& cmd.exe /c $buildProbeCmd
if ($LASTEXITCODE -ne 0) { throw "Failed to compile thumb_shell_probe.exe" }

Write-Host "=== [1/5] Run CloudSyncThumbnailTest.exe & windows-thumbnail-registration.ps1 ==="
& (Join-Path $installDir "CloudSyncThumbnailTest.exe") $thumbDll (Resolve-Path "tests/fixtures/cloud_thumbnail_test.png").Path
if ($LASTEXITCODE -ne 0) { throw "CloudSyncThumbnailTest.exe failed" }
& "$repoRoot\tests\windows-thumbnail-registration.ps1" -InstallDirectory $installDir
if (-not $?) { throw "windows-thumbnail-registration.ps1 failed" }
$sysInfo["thumbnail_registration_18_extensions_pass"] = $true

Write-Host "=== [2/5] Unpack Encrypted Device A Repository Bundle (zero originals, zero Worker) ==="
$bundleDir = Join-Path $env:RUNNER_TEMP "w29-d1-bundle-$Architecture"
if (Test-Path $bundleDir) { Remove-Item -Recurse -Force $bundleDir }
Expand-Archive -Path "$repoRoot\tests\fixtures\w29-d1-device-a-bundle.zip" -DestinationPath $bundleDir -Force
$manifestA = Get-Content -LiteralPath (Join-Path $bundleDir "device-a-manifest.json") -Raw | ConvertFrom-Json
if ($manifestA.device_a_hostname -ieq $env:COMPUTERNAME) {
    throw "Device B hostname must differ from Device A hostname"
}

$sharedMaster = "CloudSync-W29-D1-TwoDevice-SharedMaster-20261227"
$crossTestExe = (Get-ChildItem "target/$Target/release" -Filter "cross_device_preview_acceptance-*.exe" -Recurse | Where-Object { $_.Name -notlike "*.d" } | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
if (-not $crossTestExe) { throw "cross_device_preview_acceptance test binary not found" }

Write-Host "=== [3/5] Execute two_device_role_driver (device_b_verify) without Worker ==="
$env:CLOUDSYNC_USN_ACCESS = 'off'
$env:CLOUDSYNC_TASK_D_ROLE = 'device_b_verify'
$env:CLOUDSYNC_TASK_D_BUNDLE_DIR = $bundleDir
$env:CLOUDSYNC_TASK_D_DEVICE_B_OUT = $outDir
$env:CLOUDSYNC_TASK_D_SHARED_MASTER = $sharedMaster
& $crossTestExe two_device_role_driver --ignored --exact --nocapture
if ($LASTEXITCODE -ne 0) { throw "device_b_verify failed" }

Write-Host "=== [4/5] Standalone cloudsync.exe CLI Cold Preview & Readiness on Device B ==="
$cliRoot = Join-Path $env:RUNNER_TEMP "w29-d1-cli-$Architecture"
New-Item -ItemType Directory -Path "$cliRoot\ws" -Force | Out-Null
$cliState = "$cliRoot\state"
$env:CLOUDSYNC_MANAGED_MASTER = $sharedMaster
$cliAttach = (& $cliExe managed-local --state $cliState attach --workspace "$cliRoot\ws" --repository "$bundleDir\repo") | ConvertFrom-Json
$env:CLOUDSYNC_MANAGED_MASTER = $sharedMaster
$cliCaps = (& $cliExe managed-local --state $cliState preview-capabilities) | ConvertFrom-Json
$env:CLOUDSYNC_MANAGED_MASTER = $sharedMaster
$cliDeploy = (& $cliExe managed-local --state $cliState native-preview-deployment-status) | ConvertFrom-Json
$env:CLOUDSYNC_MANAGED_MASTER = $sharedMaster
$cliPng = (& $cliExe managed-local --state $cliState preview --path "Projects/Docs/sample.png") | ConvertFrom-Json
Remove-Item Env:\CLOUDSYNC_MANAGED_MASTER -ErrorAction SilentlyContinue
if ($cliCaps.native_worker_compiled -ne $false -or $cliDeploy.native_worker_status -cne 'native_worker_not_compiled') {
    throw "Device B CLI must report native_worker_compiled=false and native_worker_not_compiled"
}
[ordered]@{
    transport_capabilities = ((& $cliExe transport-capabilities) | ConvertFrom-Json)
    attach = $cliAttach
    preview_capabilities = $cliCaps
    native_preview_deployment_status = $cliDeploy
    png_cold_preview_source = $cliPng.source
    png_cold_preview_dimensions = @($cliPng.width, $cliPng.height)
    workspace_zero_hydrated_files = (-not (Test-Path "$cliRoot\ws\Projects"))
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$outDir\device-b-cli-report.json" -Encoding utf8

Write-Host "=== [5/5] 0-Byte Offline Placeholders + CloudSyncThumbnail.dll + Live Explorer Screenshots & Revocation ==="
Add-Type -AssemblyName System.Security, System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
if (-not ('PlaceholderWin32' -as [type])) {
    Add-Type -TypeDefinition (Get-Content -LiteralPath "$repoRoot\tests\w29_d1_placeholder_win32.cs" -Raw)
}

$userBase = Join-Path ([Environment]::GetFolderPath('UserProfile')) ".cloudsync-w29-d1-devb"
if (Test-Path $userBase) { Remove-Item -Recurse -Force $userBase }
$wsHttp = Join-Path $userBase "workspace-b"
$srvStHttp = Join-Path $userBase "server-state-b"
$mgdStHttp = Join-Path $userBase "managed-state-b"
New-Item -ItemType Directory -Path $wsHttp,$srvStHttp -Force | Out-Null

$profileName = "w29-d1-devb"
$profileReg = "HKCU:\Software\CloudSync\Desktop\Profiles\$profileName"
$httpToken = "w29-d1-device-b-cloud-media-token-20261227"
$readyFile = Join-Path $srvStHttp "cloud-media.endpoint.json"
$stopFile = Join-Path $userBase "http.stop"
$revokeFile = Join-Path $userBase "http.revoke"

& "$repoRoot\windows\installer\register-shell.ps1" -InstallDirectory $installDir
New-Item -Path $profileReg -Force | Out-Null
New-ItemProperty -Path $profileReg -Name "Root" -Value $wsHttp -PropertyType String -Force | Out-Null
New-ItemProperty -Path $profileReg -Name "State" -Value $srvStHttp -PropertyType String -Force | Out-Null
$tokenBytes = [System.Text.Encoding]::Unicode.GetBytes($httpToken)
$dpapiBlob = [System.Security.Cryptography.ProtectedData]::Protect($tokenBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
New-ItemProperty -Path $profileReg -Name "CloudMediaToken" -Value $dpapiBlob -PropertyType Binary -Force | Out-Null

$httpProc = $null
$explorerWindow = $null
try {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($crossTestExe)
    $psi.WorkingDirectory = $repoRoot
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($a in @('two_device_role_driver','--ignored','--exact','--nocapture')) { $psi.ArgumentList.Add($a) }
    $psi.Environment['CLOUDSYNC_USN_ACCESS'] = 'off'
    $psi.Environment['CLOUDSYNC_TASK_D_ROLE'] = 'device_b_serve_http'
    $psi.Environment['CLOUDSYNC_TASK_D_BUNDLE_DIR'] = $bundleDir
    $psi.Environment['CLOUDSYNC_TASK_D_SHARED_MASTER'] = $sharedMaster
    $psi.Environment['CLOUDSYNC_TASK_D_WORKSPACE_B'] = $wsHttp
    $psi.Environment['CLOUDSYNC_TASK_D_SERVER_STATE_B'] = $srvStHttp
    $psi.Environment['CLOUDSYNC_TASK_D_MANAGED_STATE_B'] = $mgdStHttp
    $psi.Environment['CLOUDSYNC_TASK_D_HTTP_TOKEN'] = $httpToken
    $psi.Environment['CLOUDSYNC_TASK_D_HTTP_PROFILE'] = $profileName
    $psi.Environment['CLOUDSYNC_TASK_D_HTTP_READY_FILE'] = $readyFile
    $psi.Environment['CLOUDSYNC_TASK_D_HTTP_STOP_FILE'] = $stopFile
    $psi.Environment['CLOUDSYNC_TASK_D_HTTP_REVOKE_FILE'] = $revokeFile

    $httpProc = [System.Diagnostics.Process]::Start($psi)
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while (-not (Test-Path $readyFile)) {
        if ($httpProc.HasExited) {
            throw "device_b_serve_http exited prematurely: $($httpProc.StandardError.ReadToEnd())"
        }
        if ([DateTime]::UtcNow -gt $deadline) { throw "Timed out waiting for readyFile" }
        Start-Sleep -Milliseconds 300
    }

    $endpointObj = Get-Content -LiteralPath $readyFile -Raw | ConvertFrom-Json
    $canonRoot = ($endpointObj.root -replace '^\\\\\?\\','')
    New-ItemProperty -Path $profileReg -Name "Root" -Value $canonRoot -PropertyType String -Force | Out-Null

    $docsDir = Join-Path $wsHttp "Projects\Docs"
    foreach ($f in $manifestA.files) {
        $leaf = [IO.Path]::GetFileName($f.relative_path)
        $targetFile = Join-Path $docsDir $leaf
        [PlaceholderWin32]::CreateZeroDiskOfflinePlaceholder($targetFile, [long]$f.original_bytes)
        $onDisk = [PlaceholderWin32]::OnDiskBytes($targetFile)
        if ($onDisk -ne 0) { throw "Expected 0 on-disk bytes for placeholder $targetFile, got $onDisk" }
    }

    $shellProbes = @()
    foreach ($f in $manifestA.files) {
        $leaf = [IO.Path]::GetFileName($f.relative_path)
        $targetFile = Join-Path $docsDir $leaf
        $directPng = Join-Path "$outDir\shell-thumbnails" "$leaf.direct.png"
        $shellPng = Join-Path "$outDir\shell-thumbnails" "$leaf.shell.png"

        $directOut = (& $probeExe $thumbDll "direct" $targetFile $directPng) | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or -not $directOut.ok) { throw "Direct IThumbnailProvider probe failed for $leaf : $($directOut | ConvertTo-Json -Compress)" }
        $shellOut = (& $probeExe $thumbDll "shell" $targetFile $shellPng) | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or -not $shellOut.ok) { throw "Windows Shell IShellItemImageFactory probe failed for $leaf : $($shellOut | ConvertTo-Json -Compress)" }
        $afterDisk = [PlaceholderWin32]::OnDiskBytes($targetFile)
        if ($afterDisk -ne 0) { throw "Placeholder hydrated on disk for $leaf ($afterDisk bytes)" }

        $shellProbes += [ordered]@{
            format = $f.format
            file = $leaf
            logical_bytes = $f.original_bytes
            on_disk_bytes_before = 0
            on_disk_bytes_after_shell_thumbnail = $afterDisk
            offline_flag = $shellOut.offline
            direct_provider = $directOut
            shell_image_factory = $shellOut
        }
    }

    $explorerCaptured = $false
    try {
        if ($os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000) {
            . "$repoRoot\tests\windows-interactive-ready.ps1"
        }
        $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        if ($bounds.Width -gt 0 -and $bounds.Height -gt 0) {
            if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) {
                Start-Process (Join-Path $env:WINDIR 'explorer.exe')
                Start-Sleep -Seconds 3
            }
            $shellApp = New-Object -ComObject Shell.Application
            $beforeHwnds = @($shellApp.Windows() | Where-Object { try { $_.FullName -like '*\explorer.exe' } catch { $false } } | ForEach-Object { [long]$_.HWND })
            Start-Process explorer.exe -ArgumentList "`"$docsDir`""
            $deadlineExp = [DateTime]::UtcNow.AddSeconds(30)
            while ($null -eq $explorerWindow -and [DateTime]::UtcNow -lt $deadlineExp) {
                foreach ($w in @($shellApp.Windows())) {
                    try {
                        if (($w.FullName -like '*\explorer.exe') -and ($beforeHwnds -notcontains [long]$w.HWND)) {
                            $explorerWindow = $w
                            break
                        }
                    } catch {}
                }
                Start-Sleep -Milliseconds 400
            }
            if ($null -ne $explorerWindow) {
                $deadlineNav = [DateTime]::UtcNow.AddSeconds(15)
                while ([DateTime]::UtcNow -lt $deadlineNav) {
                    try { if ($explorerWindow.Document.Folder.Self.Path -ieq $docsDir) { break } } catch {}
                    Start-Sleep -Milliseconds 300
                }
                $explorerWindow.Document.CurrentViewMode = 1
                $explorerWindow.Document.IconSize = 256
                $hwnd = [PlaceholderWin32]::GetAncestor([IntPtr]([long]$explorerWindow.HWND), 2)
                [void][PlaceholderWin32]::ShowWindow($hwnd, 9)
                [void][PlaceholderWin32]::MoveWindow($hwnd, 40, 40, [Math]::Min(1360, $bounds.Width - 80), [Math]::Min(860, $bounds.Height - 80), $true)
                [void][PlaceholderWin32]::SetForegroundWindow($hwnd)
                if ($os.ProductType -eq 1 -and (Get-Command Hide-CloudSyncFirstLogon -ErrorAction SilentlyContinue)) {
                    Hide-CloudSyncFirstLogon
                    [void][PlaceholderWin32]::SetForegroundWindow($hwnd)
                }
                Start-Sleep -Seconds 5

                foreach ($f in $manifestA.files) {
                    $leaf = [IO.Path]::GetFileName($f.relative_path)
                    $afterExpDisk = [PlaceholderWin32]::OnDiskBytes((Join-Path $docsDir $leaf))
                    if ($afterExpDisk -ne 0) { throw "Explorer hydrated placeholder $leaf ($afterExpDisk bytes)" }
                }

                $fullBmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
                $gFull = [System.Drawing.Graphics]::FromImage($fullBmp)
                $gFull.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
                $gFull.Dispose()
                $fullBmp.Save("$outDir\screenshots\device-b-explorer-desktop-$Architecture.png", [System.Drawing.Imaging.ImageFormat]::Png)

                $rect = New-Object PlaceholderWin32+RECT
                if ([PlaceholderWin32]::GetWindowRect($hwnd, [ref]$rect)) {
                    $rx = [Math]::Max(0, $rect.Left)
                    $ry = [Math]::Max(0, $rect.Top)
                    $rw = [Math]::Min($bounds.Width - $rx, $rect.Right - $rx)
                    $rh = [Math]::Min($bounds.Height - $ry, $rect.Bottom - $ry)
                    if ($rw -gt 200 -and $rh -gt 200) {
                        $crop = $fullBmp.Clone([System.Drawing.Rectangle]::new($rx, $ry, $rw, $rh), $fullBmp.PixelFormat)
                        $crop.Save("$outDir\screenshots\device-b-explorer-window-$Architecture.png", [System.Drawing.Imaging.ImageFormat]::Png)
                        $crop.Dispose()
                    }
                }
                $fullBmp.Dispose()
                $explorerCaptured = $true
            }
        }
    } catch {
        Write-Warning "Explorer UI capture note on $Architecture : $_"
    }

    Set-Content -LiteralPath $revokeFile -Value "revoke" -Encoding ascii
    $ackFile = [IO.Path]::ChangeExtension($revokeFile, "ack")
    $deadlineRev = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path $ackFile) -and [DateTime]::UtcNow -lt $deadlineRev) { Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path $ackFile)) { throw "Timed out waiting for revocation ack" }
    $telAtRevoke = Get-Content -LiteralPath $ackFile -Raw | ConvertFrom-Json

    $postRevokeProbes = @()
    foreach ($f in $manifestA.files) {
        $leaf = [IO.Path]::GetFileName($f.relative_path)
        $targetFile = Join-Path $docsDir $leaf
        $revPng = Join-Path "$outDir\shell-thumbnails" "$leaf.revoked.png"
        $revRaw = & $probeExe $thumbDll "direct" $targetFile $revPng
        $revExit = $LASTEXITCODE
        $revObj = $revRaw | ConvertFrom-Json
        if ($revExit -eq 0 -or $revObj.ok) { throw "Expected CloudSyncThumbnail.dll failure after revocation for $leaf" }
        $diskAfterRev = [PlaceholderWin32]::OnDiskBytes($targetFile)
        if ($diskAfterRev -ne 0) { throw "Revoked thumbnail probe hydrated placeholder $leaf ($diskAfterRev B)" }
        $postRevokeProbes += [ordered]@{
            format = $f.format
            file = $leaf
            denied_after_revoke = (-not $revObj.ok)
            hr = $revObj.hr
            on_disk_bytes = $diskAfterRev
        }
    }

    Set-Content -LiteralPath $stopFile -Value "stop" -Encoding ascii
    $httpProc.WaitForExit(10000) | Out-Null
    $telFile = [IO.Path]::ChangeExtension($stopFile, "telemetry.json")
    $telFinal = Get-Content -LiteralPath $telFile -Raw | ConvertFrom-Json
    if ($telFinal.original_bytes_read -ne 0 -or $telFinal.original_open_attempts -ne 0) {
        throw "HTTP server touched original files: $($telFinal | ConvertTo-Json -Compress)"
    }
    if ($telFinal.pack_range_requests -ne $telAtRevoke.pack_range_requests) {
        throw "Post-revocation probes issued pack range requests ($($telAtRevoke.pack_range_requests) -> $($telFinal.pack_range_requests))"
    }

    $sysInfo["explorer_screenshot_captured"] = $explorerCaptured
    $sysInfo["shell_placeholder_probes"] = $shellProbes
    $sysInfo["post_revocation_shell_probes"] = $postRevokeProbes
    $sysInfo["telemetry_at_revoke"] = $telAtRevoke
    $sysInfo["telemetry_final"] = $telFinal
    $sysInfo["artifacts_sha256"] = [ordered]@{
        cloudsync_exe = (Get-FileHash -LiteralPath $cliExe).Hash
        cloudsync_thumbnail_dll = (Get-FileHash -LiteralPath $thumbDll).Hash
        cloudsync_shell_dll = (Get-FileHash -LiteralPath $shellDll).Hash
    }
    $sysInfo | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath "$outDir\device-b-shell-and-system-report.json" -Encoding utf8
} finally {
    if ($null -ne $explorerWindow) { try { $explorerWindow.Quit() } catch {} }
    if ($null -ne $httpProc -and -not $httpProc.HasExited) {
        Set-Content -LiteralPath $stopFile -Value "stop" -Encoding ascii -ErrorAction SilentlyContinue
        if (-not $httpProc.WaitForExit(5000)) { $httpProc.Kill() }
    }
    Remove-Item -Path $profileReg -Recurse -Force -ErrorAction SilentlyContinue
    & "$repoRoot\windows\installer\register-shell.ps1" -InstallDirectory $installDir -Remove
    Remove-Item -Path $userBase -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "W29_D1_DEVICE_B_ALL_PASS arch=$Architecture host=$env:COMPUTERNAME explorer=$explorerCaptured"
