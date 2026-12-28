param([Parameter(Mandatory=$true)][string]$InstallDirectory)
$ErrorActionPreference='Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') { throw 'Registration verification requires an isolated hosted runner' }
$directory=(Resolve-Path $InstallDirectory).Path
$script=(Resolve-Path 'windows/installer/register-shell.ps1').Path
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$registry=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryView]::Registry64)
$rootVerb=@{Key='CloudSync';Id='c41ee697-c171-4b53-bc66-d48830897a40';Types=@('*','Directory','Drive')}
$legacyVerbs=@(
    @{Name='Exclude';Id='c41ee697-c171-4b53-bc66-d48830897a41';Types=@('*','Directory')},
    @{Name='Include';Id='c41ee697-c171-4b53-bc66-d48830897a42';Types=@('*','Directory')},
    @{Name='History';Id='c41ee697-c171-4b53-bc66-d48830897a43';Types=@('*')},
    @{Name='Mount';Id='c41ee697-c171-4b53-bc66-d48830897a44';Types=@('*','Directory')},
    @{Name='Unmount';Id='c41ee697-c171-4b53-bc66-d48830897a45';Types=@('Drive','Directory')},
    @{Name='Open';Id='c41ee697-c171-4b53-bc66-d48830897a46';Types=@('*','Directory','Drive')},
    @{Name='Pin';Id='c41ee697-c171-4b53-bc66-d48830897a47';Types=@('Directory','Drive')},
    @{Name='ProcessorPolicy';Id='c41ee697-c171-4b53-bc66-d48830897a48';Types=@('*','Directory')}
)
$shellClassIds=@($rootVerb.Id)+@($legacyVerbs|ForEach-Object{$_.Id})
function Invoke-Registration([switch]$Remove) {
    $arguments=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$script,'-InstallDirectory',$directory)
    if ($Remove) { $arguments+='-Remove' }
    & $ps @arguments
    if ($LASTEXITCODE -ne 0) { throw "Explorer registration exited $LASTEXITCODE" }
}
function Assert-Registration([bool]$Present) {
    foreach ($cid in $shellClassIds) {
        $id='{'+$cid+'}'
        $clsid=$registry.OpenSubKey("Software\Classes\CLSID\$id\InprocServer32")
        if ($Present) {
            if (-not $clsid -or $clsid.GetValue('') -ne (Join-Path $directory 'CloudSyncShell.dll') -or $clsid.GetValue('ThreadingModel') -ne 'Apartment') { throw "Invalid registered class $id" }
        } elseif ($clsid) { throw "Class remained after removal: $id" }
        if ($clsid) { $clsid.Dispose() }
    }
    $rootId='{'+$rootVerb.Id+'}'
    foreach ($type in $rootVerb.Types) {
        $key=$registry.OpenSubKey("Software\Classes\$type\shell\$($rootVerb.Key)")
        if ($Present) {
            if (-not $key -or $key.GetValue('ExplorerCommandHandler') -ne $rootId) { throw "Incorrect $type cascading verb $($rootVerb.Key)" }
        } elseif ($key) { throw "Verb remained after removal: $type $($rootVerb.Key)" }
        if ($key) { $key.Dispose() }
    }
    foreach ($verb in $legacyVerbs) {
        foreach ($type in $verb.Types) {
            $key=$registry.OpenSubKey("Software\Classes\$type\shell\CloudSync.$($verb.Name)")
            if ($key) { $key.Dispose(); throw "Legacy flat verb should not exist: $type CloudSync.$($verb.Name)" }
        }
    }
}
try {
    Invoke-Registration
    Assert-Registration $true
    Invoke-Registration
    Assert-Registration $true
    Invoke-Registration -Remove
    Assert-Registration $false
    Write-Host 'PASS: native 64-bit registry registration, repeat registration and removal'
} finally {
    Invoke-Registration -Remove
    $registry.Dispose()
}
