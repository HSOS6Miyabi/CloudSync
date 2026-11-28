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
$env:CLOUDSYNC_UI_TEST_RESULT = Join-Path $env:RUNNER_TEMP 'cloudsync-ui-result.txt'
$env:CLOUDSYNC_UI_TEST_TRACE = Join-Path $env:RUNNER_TEMP 'cloudsync-ui-trace.txt'
Remove-Item $env:CLOUDSYNC_UI_TEST_RESULT,$env:CLOUDSYNC_UI_TEST_TRACE -ErrorAction SilentlyContinue
if ($CaptureScreenshots) {
    if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Desktop screenshots require an isolated GitHub-hosted Windows runner' }
    $directory = [IO.Path]::GetFullPath($ScreenshotDirectory)
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Get-ChildItem -LiteralPath $directory -File | Remove-Item -Force
    $env:CLOUDSYNC_UI_SCREENSHOTS = $directory
}
$p = Start-Process -FilePath $exe -ArgumentList '--smoke-test' -PassThru
try {
    $timeout = if ($CaptureScreenshots) { 180000 } else { 45000 }
    if (-not $p.WaitForExit($timeout)) { throw 'Desktop application did not finish its UI test' }
    if ($p.ExitCode -ne 0) { throw "Desktop application failed with exit code $($p.ExitCode)" }
    if (-not (Test-Path $env:CLOUDSYNC_UI_TEST_RESULT)) { throw 'No UI test result was written' }
    $result = Get-Content $env:CLOUDSYNC_UI_TEST_RESULT -Raw
    Write-Host $result
    if (-not $result.StartsWith('PASS:')) { throw $result }
    if ($CaptureScreenshots) {
        foreach ($theme in 'light','dark') {
            foreach ($size in 'regular','compact') {
                foreach ($page in 'sync','account','notifications','about') {
                    if (-not (Test-Path (Join-Path $directory "$theme-$size-$page-top.bmp"))) { throw "Missing $theme $size $page screenshot" }
                }
            }
            foreach ($screen in 'activity-disconnected','activity-syncing','activity-synced','activity-paused','activity-error','activity-menu','transport-dropdown','detach-dialog') {
                if (-not (Test-Path (Join-Path $directory "$theme-$screen.bmp"))) { throw "Missing $theme $screen screenshot" }
            }
        }
    }
} finally {
    if ($CaptureScreenshots) {
        Remove-Item Env:CLOUDSYNC_UI_SCREENSHOTS -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.Drawing
        $codec = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' } | Select-Object -First 1
        $params = [Drawing.Imaging.EncoderParameters]::new(1)
        $params.Param[0] = [Drawing.Imaging.EncoderParameter]::new([Drawing.Imaging.Encoder]::Quality,[long]82)
        try {
            foreach ($file in Get-ChildItem -LiteralPath $directory -Filter '*.bmp' | Sort-Object Name) {
                $bitmap = [Drawing.Bitmap]::new($file.FullName)
                try {
                    $png = Join-Path $directory ($file.BaseName + '.png')
                    $bitmap.Save($png,[Drawing.Imaging.ImageFormat]::Png)
                    $stream = [IO.MemoryStream]::new()
                    try {
                        $bitmap.Save($stream,$codec,$params)
                        $encoded = [Convert]::ToBase64String($stream.ToArray())
                        for ($offset = 0; $offset -lt $encoded.Length; $offset += 4096) {
                            $chunk = $encoded.Substring($offset,[Math]::Min(4096,$encoded.Length-$offset))
                            Write-Host "UI_CAPTURE $($file.BaseName) $offset $chunk"
                        }
                    } finally { $stream.Dispose() }
                } finally { $bitmap.Dispose() }
                Remove-Item -LiteralPath $file.FullName
            }
        } finally { $params.Dispose() }
    }
    if (Test-Path $env:CLOUDSYNC_UI_TEST_TRACE) { Get-Content $env:CLOUDSYNC_UI_TEST_TRACE | Write-Host }
    if ($p.HasExited -and $p.ExitCode -ne 0) {
        Get-WinEvent -FilterHashtable @{ LogName='Application'; StartTime=(Get-Date).AddMinutes(-3); Id=1000,1001 } -ErrorAction SilentlyContinue | Select-Object -First 4 -ExpandProperty Message | Write-Host
    }
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
