#requires -Version 7.4
# Run against the matching desktop and agent in the same directory.
# The application creates a volatile profile, a loopback server and an ordinary
# local sync root. Do not stop any existing processes to change the outcome.
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidateSet('busy','idle','reuse','cleanup')][string]$Expected,
    [ValidateSet('en-US','zh-CN')][string]$Language='zh-CN',
    [switch]$CaptureRemoval
)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($CaptureRemoval -and ($Expected -notin 'busy','idle' -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:CS_RETIRE_RUNNER -cne 'github-hosted' -or
    $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $env:CS_RETIRE_OPT_IN -cne 'true')) {
    throw 'Removal screenshots require explicit hosted Windows workflow dispatch'
}
$exe=Get-Item -LiteralPath $Executable
if (!$IsWindows -or $exe.Name -ine 'CloudSyncDesktop.exe' -or $exe.PSIsContainer -or
    ($exe.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected an ordinary Windows desktop' }
$agent=Get-Item -LiteralPath (Join-Path $exe.DirectoryName 'cloudsync.exe')
if ($agent.PSIsContainer -or ($agent.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected an ordinary paired agent' }
$base=[Environment]::GetFolderPath('LocalApplicationData')
foreach ($path in $base,$exe.DirectoryName) {
    if ($path -notmatch '^[a-zA-Z]:\\' -or [IO.DriveInfo]::new($path).DriveType -ne 'Fixed') { throw 'Expected fixed local paths' }
    for ($dir=[IO.DirectoryInfo]::new($path); $null -ne $dir; $dir=$dir.Parent) {
        if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected path' }
    }
}
$desktopSha=(Get-InstallerBlake3 -Path $exe.FullName)
$agentSha=(Get-InstallerBlake3 -Path $agent.FullName)
$scope=Join-Path $base ('cs-retirement-ui-'+[guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $scope) { throw 'Test path already exists' }
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($scope),$acl)
Write-Output "Evidence $scope"
$start=[Diagnostics.ProcessStartInfo]::new($exe.FullName)
$start.UseShellExecute=$false
$start.WorkingDirectory=$scope
$start.ArgumentList.Add('--smoke-test')
foreach ($key in @($start.Environment.Keys)) {
    if ($key -match '^(CLOUDSYNC_|CS_|RESTIC_)') { $null=$start.Environment.Remove($key) }
}
foreach ($key in 'TEMP','TMP','LOCALAPPDATA') { $start.Environment[$key]=$scope }
$result=Join-Path $scope 'result.txt'
$trace=Join-Path $scope 'trace.txt'
$start.Environment['CLOUDSYNC_UI_TEST_RESULT']=$result
$start.Environment['CLOUDSYNC_UI_TEST_TRACE']=$trace
$start.Environment['CLOUDSYNC_UI_LANGUAGE']=$Language
$start.Environment['CLOUDSYNC_USN_ACCESS']='off'
$start.Environment['CS_EXPECT_RETIRE_CENSUS']=$Expected.ToLowerInvariant()
if ($CaptureRemoval) {
    $start.Environment['CS_CAPTURE_RETIREMENT']='1'
    $start.Environment['CS_RETIRE_RUNNER']=$env:CS_RETIRE_RUNNER
}
$process=[Diagnostics.Process]::Start($start)
try {
    $birth=$process.StartTime.ToUniversalTime().ToString('o')
    [IO.File]::WriteAllText((Join-Path $scope 'desktop.start.json'),(@{pid=$process.Id;birthUtc=$birth;desktopBlake3=$desktopSha;agentBlake3=$agentSha;expected=$Expected;language=$Language} | ConvertTo-Json -Compress))
    if (!$process.WaitForExit(150000)) { throw "UI test timeout. Check process $($process.Id) before retrying." }
    $unchanged=((Get-InstallerBlake3 -Path $exe.FullName) -ceq $desktopSha -and (Get-InstallerBlake3 -Path $agent.FullName) -ceq $agentSha)
    $terminal=@{pid=$process.Id;birthUtc=$birth;exitCode=$process.ExitCode;observedUtc=[DateTime]::UtcNow.ToString('o');pairUnchanged=$unchanged}
    foreach ($path in $result,$trace) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $terminal[[IO.Path]::GetFileName($path)]=@{blake3=(Get-InstallerBlake3 -Path $path);bytes=(Get-Item -LiteralPath $path).Length}
        }
    }
    [IO.File]::WriteAllText((Join-Path $scope 'desktop.terminal.json'),($terminal | ConvertTo-Json -Depth 4 -Compress))
    if (!$unchanged) { throw 'Paired executable changed during test' }
    if ($process.ExitCode -ne 0 -or !(Test-Path -LiteralPath $result -PathType Leaf) -or @((Get-Content -LiteralPath $result)).Count -ne 1 -or !(Select-String -LiteralPath $result -Pattern '^PASS:')) {
        if (Test-Path -LiteralPath $trace) { Get-Content -LiteralPath $trace -Tail 6 }
        if (Test-Path -LiteralPath $result) { Get-Content -LiteralPath $result -Tail 1 }
        throw "UI test failed ($($process.ExitCode))"
    }
    if ($Expected -in 'reuse','cleanup') {
        $marker=if ($Expected -eq 'cleanup') {
            'smoke: cancelled then cleared retired settings without changing replacement'
        } else {
            'smoke: replacement wizard opened with independent identity'
        }
        if ((Get-Content -LiteralPath $trace) -cnotcontains $marker) { throw "Missing $Expected outcome" }
        Write-Output "PASS $Language $marker"
        return
    }
    if ((Get-Content -LiteralPath $trace) -cnotcontains 'smoke: detach preserved pause and resume acknowledgements') {
        throw 'Missing pause acknowledgement during detach'
    }
    if ((Get-Content -LiteralPath $trace) -cnotcontains 'smoke: paused reconnect kept pending refresh until verified resume') {
        throw 'Missing paused reconnect and resume proof'
    }
    if ((Get-Content -LiteralPath $trace) -cnotcontains 'smoke: reconnect rejected replacement before saving settings or clearing stop marker') {
        throw 'Missing reconnect binding and stop marker proof'
    }
    if ($Expected -eq 'busy') {
        $busyTrace=@(Get-Content -LiteralPath $trace)
        foreach ($proof in 'smoke: busy witness admission initially idle','smoke: owned loopback server held for busy retirement','smoke: owned busy witness terminal confirmed') {
            if ($busyTrace -cnotcontains $proof) { throw 'Missing owned live busy witness or terminal proof' }
        }
    }
    $outcome=if ($Expected -eq 'busy') {'blocked'} else {'retired'}
    $marker="smoke: removal cancelled then $outcome, files kept, index unchanged"
    if (!(Select-String -LiteralPath $trace -SimpleMatch $marker)) { throw 'Missing removal outcome' }
    $nameMarker=if ($Expected -eq 'busy') {'smoke: busy workspace name retained'} else {'smoke: name reused with separate identity'}
    if (!(Select-String -LiteralPath $trace -SimpleMatch $nameMarker)) { throw 'Missing workspace name outcome' }
    if ($CaptureRemoval) {
        Add-Type -AssemblyName System.Drawing
        $directory=Join-Path $PSScriptRoot '../dist/ui-screenshots'
        $null=[IO.Directory]::CreateDirectory($directory)
        $final=if ($Expected -eq 'busy') {'04-busy-blocked'} else {'04-idle-retired'}
        foreach ($stage in '01-before-cancel','02-after-cancel','03-before-confirm',$final) {
            $file=Get-Item -LiteralPath (Join-Path $scope "$stage.bmp")
            if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected capture' }
            $bitmap=[Drawing.Bitmap]::new($file.FullName)
            try {
                $png=Join-Path $directory "retire-$Language-$Expected-$stage.png"
                $bitmap.Save($png,[Drawing.Imaging.ImageFormat]::Png)
                $digest=(Get-InstallerBlake3 -Path $png)
                if ($stage -like '*-before-*') { $before=$digest }
                elseif ($before -ceq $digest) { throw "Unchanged removal screenshot at $stage" }
                Write-Output "UI_CAPTURE $Language $Expected $stage pid=$($process.Id) $($bitmap.Width)x$($bitmap.Height) blake3=$digest"
            } finally { $bitmap.Dispose() }
        }
    }
    Write-Output "PASS $Language $marker / $nameMarker"
} finally { $process.Dispose() }
