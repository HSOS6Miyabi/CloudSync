# Only the current hosted core test step inherits this synthetic TEMP.
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Private core TEMP requires a disposable Windows hosted runner'
}
if (![IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) { throw 'Missing hosted TEMP' }
$base = [IO.DirectoryInfo]::new($env:RUNNER_TEMP)
$drive = [IO.DriveInfo]::new($base.Root.FullName)
if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') { throw 'Expected fixed NTFS' }
for ($dir = $base; $null -ne $dir; $dir = $dir.Parent) {
    if (!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected hosted TEMP ancestor'
    }
}

$child = [IO.DirectoryInfo]::new((Join-Path $base.FullName ('cs-' + [guid]::NewGuid().ToString('N'))))
if (Test-Path -LiteralPath $child.FullName) { throw 'Expected fresh private TEMP' }
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
# Supply the descriptor at creation. Never edit permissions on an existing path.
[IO.FileSystemAclExtensions]::Create($child, $acl)
$child.Refresh()
if (!$child.Exists -or ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    @(Get-ChildItem -LiteralPath $child.FullName -Force).Count) { throw 'Expected ordinary empty TEMP' }
$actual = Get-Acl -LiteralPath $child.FullName
$rules = $actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
if (!$actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
    $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid -or $rules[0].IsInherited -or
    $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl' -or
    $rules[0].InheritanceFlags -ne 'ContainerInherit,ObjectInherit' -or $rules[0].PropagationFlags -ne 'None') {
    throw 'Private TEMP owner or inheritable ACL mismatch'
}
$env:TMP = $child.FullName
$env:TEMP = $child.FullName
if ([IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()) -ine $child.FullName) {
    throw 'Core test TEMP did not resolve to private directory'
}
