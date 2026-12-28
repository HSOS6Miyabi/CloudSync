param([string]$Executable = 'windows/build/Release/CloudSyncDesktop.exe',[switch]$RequireInstalledRuntime,[ValidateSet('x64','arm64')][string]$Architecture='x64',[switch]$CaptureScreenshots,[string]$ScreenshotDirectory='dist/ui-screenshots')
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
# Each smoke invocation owns previously absent diagnostic leaves. Never delete
# or read a fixed RUNNER_TEMP result/trace from a different invocation.
$tempRoot = Get-Item -LiteralPath $env:RUNNER_TEMP -Force
if (-not $tempRoot.PSIsContainer -or ($tempRoot.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'UI diagnostic temp root is not ordinary' }
$diagnosticDirectory = Join-Path $tempRoot.FullName ('cloudsync-ui-smoke-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $diagnosticDirectory) { throw 'UI diagnostic directory already exists' }
New-Item -ItemType Directory -Path $diagnosticDirectory | Out-Null
$ownedDiagnosticDirectory = Get-Item -LiteralPath $diagnosticDirectory -Force
if (-not $ownedDiagnosticDirectory.PSIsContainer -or ($ownedDiagnosticDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'UI diagnostic directory is not ordinary' }
$env:CLOUDSYNC_UI_TEST_RESULT = Join-Path $diagnosticDirectory 'result.txt'
$env:CLOUDSYNC_UI_TEST_TRACE = Join-Path $diagnosticDirectory 'trace.txt'
if ((Test-Path -LiteralPath $env:CLOUDSYNC_UI_TEST_RESULT) -or (Test-Path -LiteralPath $env:CLOUDSYNC_UI_TEST_TRACE)) { throw 'UI diagnostic leaves already exist' }
$env:CLOUDSYNC_UI_LANGUAGE = 'zh-CN'

function Read-OwnedDiagnostic([string]$Path,[int]$MaximumBytes) {
    $currentDirectory = Get-Item -LiteralPath $diagnosticDirectory -Force
    if (-not $currentDirectory.PSIsContainer -or ($currentDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Nonordinary UI diagnostic directory' }
    $entry = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $entry) { return $null }
    if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.DirectoryName -ine $diagnosticDirectory) { throw 'Nonordinary UI diagnostic leaf' }
    $lease = [IO.File]::Open($entry.FullName,'Open','Read','Read')
    try {
        if ($lease.Length -le 0 -or $lease.Length -gt $MaximumBytes) { throw 'UI diagnostic extent outside bound' }
        $bytes = [byte[]]::new([int]$lease.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $lease.Read($bytes,$offset,$bytes.Length-$offset)
            if ($count -le 0) { throw 'UI diagnostic truncated' }
            $offset += $count
        }
        $decoded = [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
        if ($decoded.StartsWith([char]0xfeff)) { $decoded = $decoded.Substring(1) }
        return $decoded
    } finally { $lease.Dispose() }
}
function Get-DiagnosticFingerprint([string]$Value) {
    $digest = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($digest.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-','') }
    finally { $digest.Dispose() }
}
if ($CaptureScreenshots) {
    if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Desktop screenshots require an isolated GitHub-hosted Windows runner' }
    & "$PSScriptRoot/windows-interactive-ready.ps1"
    $directory = [IO.Path]::GetFullPath($ScreenshotDirectory)
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Get-ChildItem -LiteralPath $directory -File | Remove-Item -Force
    $env:CLOUDSYNC_UI_SCREENSHOTS = $directory
}
$p = Start-Process -FilePath $exe -ArgumentList '--smoke-test' -PassThru
try {
    $timeout = if ($CaptureScreenshots) { 600000 } else { 45000 }
    if (-not $p.WaitForExit($timeout)) { throw 'Desktop application did not finish its UI test' }
    # A failing native assertion is written even on exit 1. Output fixed
    # classification and fingerprints, not raw exception text (which may
    # contain paths, credentials, control characters or workflow commands).
    # An exact literal assertion can be matched offline against source by
    # hashing "FAIL: " + its message with UTF-8, excluding the trailing newline.
    $result = $null
    $resultIssue = 'No UI test result was written'
    try {
        $result = Read-OwnedDiagnostic $env:CLOUDSYNC_UI_TEST_RESULT 65536
        if ($null -ne $result) { $resultIssue = $null }
    } catch {
        $resultIssue = 'UI test result could not be read or qualified'
    }
    if ($null -ne $result) {
        $classification = if ($result.StartsWith('PASS:',[StringComparison]::Ordinal)) { 'PASS' } elseif ($result.StartsWith('FAIL:',[StringComparison]::Ordinal)) { 'FAIL' } else { 'UNKNOWN' }
        $fingerprint = Get-DiagnosticFingerprint ($result.TrimEnd([char[]]@([char]13,[char]10)))
        Write-Host "UI_RESULT classification=$classification sha256=$fingerprint"
    } else { Write-Host "UI_RESULT_UNAVAILABLE: $resultIssue" }
    if ($p.ExitCode -ne 0) { throw "Desktop application failed with exit code $($p.ExitCode)" }
    if ($null -eq $result) { throw $resultIssue }
    if (-not $result.StartsWith('PASS:')) { throw 'Desktop application returned a non-PASS UI test result' }
    if ($CaptureScreenshots) {
        foreach ($theme in 'light','dark') {
            foreach ($size in 'regular','compact') {
                foreach ($page in 'sync','account','notifications','about') {
                    if (-not (Test-Path (Join-Path $directory "$theme-$size-$page-top.bmp"))) { throw "Missing $theme $size $page screenshot" }
                }
            }
            foreach ($size in 'regular','compact') {
                foreach ($backend in 'local','s3','webdav','sftp','ftp','ftps') {
                    foreach ($position in 'top','bottom') {
                        $capture = "$theme-$size-storage-editor-$backend-$position.bmp"
                        if (-not (Test-Path (Join-Path $directory $capture))) { throw "Missing $capture" }
                    }
                }
                foreach ($backend in 's3','webdav','sftp','ftp','ftps') {
                    $categories = @('credentials')
                    if ($backend -eq 's3') { $categories += @('transfer','advanced') }
                    if ($backend -eq 'webdav') { $categories += 'advanced' }
                    foreach ($category in $categories) {
                        foreach ($position in 'top','bottom') {
                            $capture = "$theme-$size-storage-editor-$backend-$category-$position.bmp"
                            if (-not (Test-Path (Join-Path $directory $capture))) { throw "Missing $capture" }
                        }
                    }
                }
                if (-not (Test-Path (Join-Path $directory "$theme-$size-storage-editor-s3-backend-dropdown.bmp"))) { throw "Missing storage backend dropdown" }
                foreach ($screen in 'direct-storage','direct-bottom','restic-storage','restic-bottom','history-dialog') {
                    if (-not (Test-Path (Join-Path $directory "$theme-$size-$screen.bmp"))) { throw "Missing $theme $size $screen screenshot" }
                }
                foreach ($screen in 'wps-storage','wps-storage-bottom','wps-wizard-top','wps-wizard-folders','wps-wizard-review') {
                    if (-not (Test-Path (Join-Path $directory "$theme-$size-$screen.bmp"))) { throw "Missing $theme $size $screen screenshot" }
                }
            }
            foreach ($screen in 'activity-disconnected','activity-syncing','activity-synced','activity-paused','activity-error','activity-menu','activity-pause-options','transport-dropdown','detach-dialog') {
                if (-not (Test-Path (Join-Path $directory "$theme-$screen.bmp"))) { throw "Missing $theme $screen screenshot" }
            }
        }
    }
} finally {
    Remove-Item Env:CLOUDSYNC_UI_LANGUAGE -ErrorAction SilentlyContinue
    if ($CaptureScreenshots) {
        Remove-Item Env:CLOUDSYNC_UI_SCREENSHOTS -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.Drawing
        foreach ($file in Get-ChildItem -LiteralPath $directory -Filter '*.bmp' | Sort-Object Name) {
            $bitmap = [Drawing.Bitmap]::new($file.FullName)
            try {
                $png = Join-Path $directory ($file.BaseName + '.png')
                $bitmap.Save($png,[Drawing.Imaging.ImageFormat]::Png)
                Write-Host "UI_CAPTURE $($file.BaseName) $($bitmap.Width)x$($bitmap.Height)"
            } finally { $bitmap.Dispose() }
            Remove-Item -LiteralPath $file.FullName
        }
    }
    # Do not expose arbitrary trace or broad Application event text to public
    # logs. Only fixed numeric/hash fields from the owned naturally exited
    # child are emitted, with a strict total read and line-output bound.
    if ($p.HasExited) {
        try {
            $traceText = Read-OwnedDiagnostic $env:CLOUDSYNC_UI_TEST_TRACE 262144
            if ($null -ne $traceText) {
                $traceLines = @($traceText -split '\r?\n' | Where-Object { $_.Length -gt 0 })
                $first = [Math]::Max(0,$traceLines.Count-16)
                for ($i=$first; $i -lt $traceLines.Count; $i++) {
                    $fingerprint = Get-DiagnosticFingerprint $traceLines[$i]
                    Write-Host "UI_TRACE index=$i sha256=$fingerprint"
                }
            }
        } catch { Write-Host 'UI_TRACE_UNAVAILABLE: diagnostic could not be qualified' }
    }
    Remove-Item Env:CLOUDSYNC_UI_TEST_RESULT,Env:CLOUDSYNC_UI_TEST_TRACE -ErrorAction SilentlyContinue
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
