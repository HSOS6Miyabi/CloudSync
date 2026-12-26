#requires -Version 7.4
# Run against the matching desktop and agent in the same directory.
# The application creates a volatile profile, a loopback server and an ordinary
# local sync root. Do not stop any existing processes to change the outcome.
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidateSet('busy','idle','reuse','cleanup')][string]$Expected,
    [ValidateSet('en-US','zh-CN')][string]$Language='zh-CN'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$exe=Get-Item -LiteralPath $Executable
if (!$IsWindows -or $exe.Name -ine 'CloudSyncDesktop.exe' -or
    !(Test-Path -LiteralPath (Join-Path $exe.DirectoryName 'cloudsync.exe') -PathType Leaf)) {
    throw 'Expected a Windows desktop and paired agent'
}
$scope=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('cs-retirement-ui-'+[guid]::NewGuid().ToString('N'))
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
$process=[Diagnostics.Process]::Start($start)
try {
    if (!$process.WaitForExit(150000)) { throw "UI test timeout. Check process $($process.Id) before retrying." }
    if ($process.ExitCode -ne 0 -or !(Select-String -LiteralPath $result -Pattern '^PASS:')) {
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
    $outcome=if ($Expected -eq 'busy') {'blocked'} else {'retired'}
    $marker="smoke: removal cancelled then $outcome, files kept, index unchanged"
    if (!(Select-String -LiteralPath $trace -SimpleMatch $marker)) { throw 'Missing removal outcome' }
    $nameMarker=if ($Expected -eq 'busy') {'smoke: busy workspace name retained'} else {'smoke: name reused with separate identity'}
    if (!(Select-String -LiteralPath $trace -SimpleMatch $nameMarker)) { throw 'Missing workspace name outcome' }
    Write-Output "PASS $Language $marker / $nameMarker"
} finally { $process.Dispose() }
