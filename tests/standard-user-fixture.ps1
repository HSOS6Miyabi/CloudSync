#requires -Version 7.2
# Runs one test of wps_cloud_files as a temporary user without administrator rights.
# Hosted runners work as an administrator, and some refusals only exist for the
# others. Creates and removes a local account: never on anyone's own computer.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Fixture)
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'A temporary account requires a disposable Windows hosted runner'
}
$root = Split-Path $PSScriptRoot
if ($env:CLOUDSYNC_TEST_PROGRAMS) { $program = node "$root/scripts/test-programs.mjs" path wps_cloud_files }
else {
    $program = cargo test --locked --workspace --features owned-wps-loopback-fixture --test wps_cloud_files --no-run --message-format=json-render-diagnostics |
        Where-Object { $_.StartsWith('{') } | ConvertFrom-Json |
        Where-Object { $_.executable -and $_.target.name -ceq 'wps_cloud_files' } | ForEach-Object executable
}
if ($LASTEXITCODE -ne 0 -or @($program).Count -ne 1) { throw 'The test program was not built' }

$id = [guid]::NewGuid().ToString('N')
$name = 'cs-' + $id.Substring(0, 12)
$password = [securestring]::new()
foreach ($letter in "aA1!$([Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)))".ToCharArray()) {
    $password.AppendChar($letter)
}
# Below the drive, because Explorer accepts no sync folder in AppData.
$work = [IO.DirectoryInfo]::new((Join-Path "$env:SystemDrive\" "cs-$id"))
$user = New-LocalUser -Name $name -Password $password -Description 'CloudSync test, temporary'
try {
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in [Security.Principal.WindowsIdentity]::GetCurrent().User, $user.SID) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    [IO.FileSystemAclExtensions]::Create($work, $acl)
    $copy = Join-Path $work.FullName 'fixture.exe'
    Copy-Item -LiteralPath $program -Destination $copy

    $start = [Diagnostics.ProcessStartInfo]::new($copy)
    $start.UserName = $name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $password
    $start.LoadUserProfile = $true
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $start.WorkingDirectory = $work.FullName
    foreach ($argument in $Fixture, '--exact', '--ignored', '--nocapture', '--test-threads=1', '--color', 'never') {
        $start.ArgumentList.Add($argument)
    }
    $userProfile = "$env:SystemDrive\Users\$name"
    $own = @{ USERNAME = $name; USERPROFILE = $userProfile; HOMEPATH = "\Users\$name"; APPDATA = "$userProfile\AppData\Roaming"
        LOCALAPPDATA = "$userProfile\AppData\Local"; TEMP = $work.FullName; TMP = $work.FullName }
    foreach ($key in $own.Keys) { $start.Environment[$key] = $own[$key] }
    $process = [Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    $ended = $process.WaitForExit(300000)
    if (!$ended) { $process.Kill($true); $process.WaitForExit() }
    $text = $output.Result
    Write-Host $text $errors.Result
    if (!$ended) { throw 'The test did not end within five minutes' }
    if ($process.ExitCode -ne 0) { throw "the test exited with $($process.ExitCode)" }
    if ($text -cnotmatch '(?m)^running 1 test\r?$' -or $text -cnotmatch '(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;') {
        throw 'expected 1 passed, 0 failed, 0 ignored'
    }
} finally {
    Get-CimInstance Win32_UserProfile -Filter "SID='$($user.SID)'" | Remove-CimInstance -ErrorAction Continue
    Remove-LocalUser -SID $user.SID
    if ($work.Exists) { Remove-Item -LiteralPath $work.FullName -Recurse -Force -ErrorAction Continue }
}
