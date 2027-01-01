#requires -Version 7.4
# Live test. Uploads one synthetic file to a pre-existing empty acceptance
# folder. Only the agent may remove its own verified object. Preserve failures.
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{0,63}$')][string]$Profile,
    [Parameter(Mandatory)][ValidatePattern('^CloudSync-Acceptance-[a-f0-9]{32}$')][string]$Folder
)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $Profile -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}$' -or
    $Folder -cnotmatch '^CloudSync-Acceptance-[a-f0-9]{32}$') { throw 'Invalid acceptance scope' }
$app = Get-Item -LiteralPath $Executable
$agent = Get-Item -LiteralPath (Join-Path $app.DirectoryName 'cloudsync.exe')
if ($app.Name -ine 'CloudSyncDesktop.exe' -or $app.PSIsContainer -or $agent.PSIsContainer) { throw 'Desktop pair required' }
$dir = Join-Path $env:USERPROFILE ('cs-placeholder-' + [guid]::NewGuid().ToString('N'))
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl.SetOwner($user)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($dir),$acl)
Write-Output "Evidence $dir"
$hashes = @($app.FullName,$agent.FullName | ForEach-Object { Get-InstallerBlake3 -Path $_ })
function Invoke-DesktopProbe([string]$Mode, [string]$Stage, [string]$Expected) {
    $info = [Diagnostics.ProcessStartInfo]::new($app.FullName)
    $info.UseShellExecute = $false
    $info.WindowStyle = 'Hidden'
    $info.WorkingDirectory = $app.DirectoryName
    $info.RedirectStandardOutput = $true
    $info.Environment['TEMP'] = $dir
    $info.Environment['TMP'] = $dir
    $info.Environment['CLOUDSYNC_USN_ACCESS'] = 'off'
    foreach ($arg in '--profile',$Profile,'--wps-probe-folder',$Folder,$Mode) { $info.ArgumentList.Add($arg) }
    $process = [Diagnostics.Process]::Start($info)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(600000)) { throw "Probe still running at $Stage, PID $($process.Id). Do not retry." }
        $result = $output.GetAwaiter().GetResult().Trim()
        if ($process.ExitCode -ne 0 -or $result -cne $Expected) {
            throw "Unverified probe at $Stage, exit $($process.ExitCode). Inspect registration and folder before retry."
        }
        $result | Set-Content -LiteralPath (Join-Path $dir "$Stage.txt")
    } finally { $process.Dispose() }
}
Invoke-DesktopProbe check before empty
Invoke-DesktopProbe sync-placeholder probe 'sync-placeholder verified'
Invoke-DesktopProbe check after empty
$roots = @(Get-ChildItem -LiteralPath $dir -Force -Directory -Filter '.tmp*')
if ($roots.Count -ne 1) { throw 'Expected one retained test workspace' }
$root = $roots[0].FullName
$original = @(Get-ChildItem -LiteralPath $root -File -Filter 'probe-*.txt')
if ($original.Count -ne 1 -or $original[0].Length -ne 131385) { throw 'Original fixture missing or unexpected size' }
$leaf = $original[0].Name
$files = @($original[0].FullName, (Join-Path $root B $Folder $leaf), (Join-Path $root C $Folder $leaf))
foreach ($file in $files) {
    $item = Get-Item -LiteralPath $file
    if ($item.Length -ne 131385 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected ordinary detached file' }
}
$digests = @($files | ForEach-Object { Get-InstallerBlake3 -Path $_ })
if ($digests.Count -ne 3 -or ($digests | Select-Object -Unique | Measure-Object).Count -ne 1) { throw 'Detached files differ' }
if (Compare-Object $hashes @($app.FullName,$agent.FullName | ForEach-Object { Get-InstallerBlake3 -Path $_ })) { throw 'Binaries changed' }
[ordered]@{desktop=$hashes[0];agent=$hashes[1];bytes=131385;blake3=$digests[0];copies=3} |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'verified.json')
Write-Output 'PASS empty before and after, three matching ordinary files, live and repeated standalone detach'
