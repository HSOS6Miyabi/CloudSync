#requires -Version 7.2
<#
.SYNOPSIS
Generate or verify only the two XML inputs for the experimental machine shell identity.
.EXAMPLE
./ModernMenuManifest.ps1 -EnableModernMenu -OutputDirectory ./new-menu -Publisher 'CN=Example' -Version 1.2.3.0 -Architecture x64
.DESCRIPTION
Repeat with -ValidateOnly to require the exact same inputs and output bytes.
Use a private, existing parent directory. No packaging, signing or registration.
Publisher is a proposed subject, not a trust assertion. The msix fragment must
eventually be merged into ShellHost before signing and generation hashing.
#>
[CmdletBinding()]
param(
    [switch]$EnableModernMenu,
    [switch]$ValidateOnly,
    [string]$OutputDirectory,
    [string]$Publisher,
    [string]$Version,
    [string]$Architecture
)
$ErrorActionPreference = 'Stop'
if (-not $EnableModernMenu) {
    if ($ValidateOnly) { throw 'Validation requires -EnableModernMenu.' }
    return [pscustomobject]@{ Enabled = $false }
}
if ($Architecture -cnotin 'x64','arm64') { throw 'Expected x64 or arm64.' }
if ($Version -cnotmatch '\A[1-9][0-9]{0,4}(\.(0|[1-9][0-9]{0,4})){3}\z' -or
    ($Version.Split('.') | Where-Object { [int]$_ -gt 65535 })) {
    throw 'Expected four unsigned 16-bit version components with nonzero major.'
}
if ($Publisher.Length -gt 8192 -or $Publisher -match '\p{Cc}' -or
    $Publisher -notmatch '\ACN=\S' -or $Publisher.Trim() -cne $Publisher) {
    throw 'Expected a single-line certificate subject starting with CN=.'
}
$null = [Security.Cryptography.X509Certificates.X500DistinguishedName]::new($Publisher)
$null = [Xml.XmlConvert]::VerifyXmlChars($Publisher)
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { throw 'OutputDirectory required.' }
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$target = [IO.Path]::TrimEndingDirectorySeparator($target)
$parent = [IO.Directory]::GetParent($target)
if (-not $parent -or -not $parent.Exists) { throw 'Existing output parent required.' }
for ($dir = $parent; $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked parent directory.' }
}

# Pin the reviewed templates independently of checkout line endings.
. (Join-Path $PSScriptRoot 'InstallerBlake3.ps1')
function Get-MenuTemplate([string]$Name, [string]$Digest) {
    $path = Join-Path $PSScriptRoot 'modern-menu' $Name
    $template = [IO.File]::ReadAllText($path).ReplaceLineEndings([string][char]10)
    $hash = Get-InstallerBlake3 -InputObject ([Text.Encoding]::UTF8.GetBytes($template))
    if ($hash -cne $Digest) { throw "Template changed: $Name" }
    # Substitute publisher last so token-like text inside the subject stays literal.
    return $template.Replace('__PACKAGE_VERSION__', $Version).Replace('__ARCHITECTURE__', $Architecture).
        Replace('__TRUSTED_PUBLISHER_XML_ESCAPED__', [Security.SecurityElement]::Escape($Publisher))
}
$expected = [ordered]@{
    'AppxManifest.xml' = Get-MenuTemplate 'AppxManifest-template.xml' 'C89B65D2BAA8672874527AB0201409F6429646AC449CC243A0167B6D61CDB536'
    'ShellHost-identity-fragment.xml' = Get-MenuTemplate 'ShellHost-identity-fragment.xml' '4A798EC1A6B2634C9B3E70B7143BE8C9192E4376B0853CEFC3DD5473461C257D'
}
if (-not $ValidateOnly) {
    # Publish both files together. Directory.Move rejects an existing destination.
    $stage = Join-Path $parent.FullName ([guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $stage
    try {
        foreach ($name in $expected.Keys) {
            [IO.File]::WriteAllText((Join-Path $stage $name), $expected[$name])
        }
        [IO.Directory]::Move($stage, $target)
    } catch {
        if ([IO.Directory]::Exists($stage)) {
            foreach ($name in $expected.Keys) { [IO.File]::Delete((Join-Path $stage $name)) }
            [IO.Directory]::Delete($stage)
        }
        throw
    }
}
$folder = [IO.DirectoryInfo]::new($target)
if (-not $folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Ordinary manifest directory required.'
}
$members = $folder.GetFileSystemInfos()
if ($members.Count -ne $expected.Count) { throw 'Unexpected manifest directory membership.' }
foreach ($member in $members) {
    if ($member.Name -cnotin $expected.Keys -or $member -isnot [IO.FileInfo] -or
        ($member.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected manifest member.' }
    $bytes = [Text.Encoding]::UTF8.GetBytes($expected[$member.Name])
    if ($member.Length -ne $bytes.Length -or
        -not [Linq.Enumerable]::SequenceEqual($bytes, [IO.File]::ReadAllBytes($member.FullName))) {
        throw "Manifest bytes differ: $($member.Name)"
    }
}
[pscustomobject]@{ Enabled = $true; OutputDirectory = $target; Architecture = $Architecture; Version = $Version }
