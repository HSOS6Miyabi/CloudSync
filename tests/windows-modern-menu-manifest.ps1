#requires -Version 7.2
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$script:assertions = 0
$generator = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\windows\installer\ModernMenuManifest.ps1'))
if (-not [IO.File]::Exists($generator)) { throw "Generator not found: $generator" }

function Assert-True([bool]$Value, [string]$Message) {
    if (-not $Value) { throw "Assertion failed: $Message" }
    $script:assertions++
}
function Assert-Equal($Actual, $Expected, [string]$Message) {
    if ($Actual -is [string] -and $Expected -is [string]) { $same = $Actual -ceq $Expected }
    else { $same = $Actual -eq $Expected }
    if (-not $same) { throw "Assertion failed: $Message (expected '$Expected', got '$Actual')" }
    $script:assertions++
}
function Assert-Throws([scriptblock]$Action, [string]$Message) {
    $threw = $false
    try { & $Action | Out-Null } catch { $threw = $true }
    if (-not $threw) { throw "Assertion failed: expected failure for $Message" }
    $script:assertions++
}
function Invoke-Generator([hashtable]$Parameters) { & $generator @Parameters }
function Assert-Sequence([string[]]$Actual, [string[]]$Expected, [string]$Message) {
    Assert-Equal -Actual (@($Actual | Sort-Object) -join "`n") -Expected (@($Expected | Sort-Object) -join "`n") -Message $Message
}
function Assert-Manifest([string]$Directory, [string]$Architecture, [string]$Publisher, [string]$Version) {
    Assert-Sequence -Actual @(Get-ChildItem -LiteralPath $Directory -Force | ForEach-Object Name) `
        -Expected @('AppxManifest.xml', 'ShellHost-identity-fragment.xml') -Message "$Architecture has exactly two XML files"

    [xml]$doc = [IO.File]::ReadAllText((Join-Path $Directory 'AppxManifest.xml'))
    $ns = [Xml.XmlNamespaceManager]::new($doc.NameTable)
    $ns.AddNamespace('m', 'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
    $ns.AddNamespace('com', 'http://schemas.microsoft.com/appx/manifest/com/windows10')
    $ns.AddNamespace('desktop4', 'http://schemas.microsoft.com/appx/manifest/desktop/windows10/4')
    $ns.AddNamespace('desktop5', 'http://schemas.microsoft.com/appx/manifest/desktop/windows10/5')
    $ns.AddNamespace('desktop10', 'http://schemas.microsoft.com/appx/manifest/desktop/windows10/10')
    $identity = $doc.SelectSingleNode('/m:Package/m:Identity', $ns)
    Assert-True ($null -ne $identity) "$Architecture has an Identity"
    Assert-Equal $identity.GetAttribute('Name') 'CloudSync.MachineShell' "$Architecture identity name"
    Assert-Equal $identity.GetAttribute('Publisher') $Publisher "$Architecture XML escaped publisher"
    Assert-Equal $identity.GetAttribute('Version') $Version "$Architecture version"
    Assert-Equal $identity.GetAttribute('ProcessorArchitecture') $Architecture "$Architecture identity architecture"

    $classes = @($doc.SelectNodes('//com:Class', $ns))
    $expectedClasses = @('c41ee697-c171-4b53-bc66-d48830897a40','c41ee697-c171-4b53-bc66-d48830897a41',
        'c41ee697-c171-4b53-bc66-d48830897a42','c41ee697-c171-4b53-bc66-d48830897a43',
        'c41ee697-c171-4b53-bc66-d48830897a44','c41ee697-c171-4b53-bc66-d48830897a45',
        'c41ee697-c171-4b53-bc66-d48830897a46','c41ee697-c171-4b53-bc66-d48830897a47',
        'c41ee697-c171-4b53-bc66-d48830897a48','c41ee697-c171-4b53-bc66-d48830897a49')
    Assert-Equal $classes.Count 10 "$Architecture has exactly ten COM classes"
    Assert-Sequence @($classes | ForEach-Object { $_.GetAttribute('Id') }) $expectedClasses "$Architecture CLSID set"

    $verbs5 = @($doc.SelectNodes('//desktop5:Verb', $ns))
    $verbs10 = @($doc.SelectNodes('//desktop10:Verb', $ns))
    $expectedVerbs5 = @(
        'CloudSyncMenu|c41ee697-c171-4b53-bc66-d48830897a40',
        'CloudSyncFolderMenu|c41ee697-c171-4b53-bc66-d48830897a40',
        'CloudSyncLinkMenu|c41ee697-c171-4b53-bc66-d48830897a40')
    $expectedVerbs10 = @('CloudSyncDriveMenu|c41ee697-c171-4b53-bc66-d48830897a40')
    Assert-Equal $verbs5.Count 3 "$Architecture has exactly three desktop5 root verbs"
    Assert-Sequence @($verbs5 | ForEach-Object { '{0}|{1}' -f $_.GetAttribute('Id'), $_.GetAttribute('Clsid') }) `
        $expectedVerbs5 "$Architecture desktop5 verb to CLSID map"
    Assert-Sequence @($doc.SelectNodes('//desktop4:FileExplorerContextMenus/desktop5:ItemType', $ns) | ForEach-Object { $_.GetAttribute('Type') }) `
        @('*', 'Directory', '.lnk') "$Architecture desktop5 item types"
    Assert-Equal $verbs10.Count 1 "$Architecture has exactly one desktop10 Drive verb"
    Assert-Sequence @($verbs10 | ForEach-Object { '{0}|{1}' -f $_.GetAttribute('Id'), $_.GetAttribute('Clsid') }) `
        $expectedVerbs10 "$Architecture desktop10 verb to CLSID map"
    Assert-Sequence @($doc.SelectNodes('//desktop4:FileExplorerContextMenus/desktop10:ItemType', $ns) | ForEach-Object { $_.GetAttribute('Type') }) `
        @('Drive') "$Architecture desktop10 item types"

    [xml]$fragment = [IO.File]::ReadAllText((Join-Path $Directory 'ShellHost-identity-fragment.xml'))
    $root = $fragment.DocumentElement
    Assert-Equal $root.LocalName 'msix' "$Architecture fragment root"
    Assert-Equal $root.GetAttribute('publisher') $Publisher "$Architecture fragment publisher"
    Assert-Equal $root.GetAttribute('packageName') 'CloudSync.MachineShell' "$Architecture fragment package name"
    Assert-Equal $root.GetAttribute('applicationId') 'CloudSyncShell' "$Architecture fragment application id"
}

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('modern-menu-manifest-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $sandbox
$publisher = 'CN=CloudSync & Test'
$version = '1.2.3.4'
try {
    $disabledPath = Join-Path $sandbox 'disabled-output'
    $disabled = Invoke-Generator @{ OutputDirectory = $disabledPath }
    Assert-Equal $disabled.Enabled $false 'default is disabled'
    Assert-True (-not (Test-Path -LiteralPath $disabledPath)) 'disabled default creates nothing'
    Assert-Throws { Invoke-Generator @{ ValidateOnly = $true; OutputDirectory = $disabledPath } } 'validation without EnableModernMenu'

    foreach ($arch in @('x64', 'arm64')) {
        $path = Join-Path $sandbox $arch
        $result = Invoke-Generator @{ EnableModernMenu = $true; OutputDirectory = $path; Publisher = $publisher; Version = $version; Architecture = $arch }
        Assert-Equal $result.Enabled $true "$arch generation enabled"
        Assert-Equal $result.Architecture $arch "$arch generation result"
        Assert-Manifest $path $arch $publisher $version
        $checked = Invoke-Generator @{ EnableModernMenu = $true; ValidateOnly = $true; OutputDirectory = $path; Publisher = $publisher; Version = $version; Architecture = $arch }
        Assert-Equal $checked.Enabled $true "$arch validation enabled"
    }

    $badArch = Join-Path $sandbox 'bad-arch'
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; OutputDirectory = $badArch; Publisher = $publisher; Version = $version; Architecture = 'x86' } } 'unsupported architecture'
    Assert-True (-not (Test-Path -LiteralPath $badArch)) 'bad architecture creates nothing'
    $badVersion = Join-Path $sandbox 'bad-version'
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; OutputDirectory = $badVersion; Publisher = $publisher; Version = '1.2.3'; Architecture = 'x64' } } 'malformed version'
    Assert-True (-not (Test-Path -LiteralPath $badVersion)) 'bad version creates nothing'
    $badPublisher = Join-Path $sandbox 'bad-publisher'
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; OutputDirectory = $badPublisher; Publisher = 'not-a-subject'; Version = $version; Architecture = 'x64' } } 'malformed publisher'
    Assert-True (-not (Test-Path -LiteralPath $badPublisher)) 'bad publisher creates nothing'
    $missingParent = Join-Path (Join-Path $sandbox 'missing-parent') 'output'
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; OutputDirectory = $missingParent; Publisher = $publisher; Version = $version; Architecture = 'x64' } } 'missing output parent'

    $existing = Join-Path $sandbox 'already-exists'
    $null = New-Item -ItemType Directory -Path $existing
    $sentinel = Join-Path $existing 'keep.txt'
    [IO.File]::WriteAllText($sentinel, 'preserve this directory')
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; OutputDirectory = $existing; Publisher = $publisher; Version = $version; Architecture = 'x64' } } 'existing output directory'
    Assert-Equal ([IO.File]::ReadAllText($sentinel)) 'preserve this directory' 'existing directory remains intact'
    Assert-Equal @(Get-ChildItem -LiteralPath $existing -Force).Count 1 'existing directory gets no extra files'

    $tamperedPath = Join-Path (Join-Path $sandbox 'x64') 'AppxManifest.xml'
    [IO.File]::AppendAllText($tamperedPath, "`n<!-- tampered -->")
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; ValidateOnly = $true; OutputDirectory = (Join-Path $sandbox 'x64'); Publisher = $publisher; Version = $version; Architecture = 'x64' } } 'tampered file'
    $arm64Path = Join-Path $sandbox 'arm64'
    [IO.File]::WriteAllText((Join-Path $arm64Path 'unexpected.txt'), 'extra')
    Assert-Throws { Invoke-Generator @{ EnableModernMenu = $true; ValidateOnly = $true; OutputDirectory = $arm64Path; Publisher = $publisher; Version = $version; Architecture = 'arm64' } } 'unexpected extra file'

    Write-Output "PASS: $script:assertions assertions; outputs confined to synthetic temp directory"
} finally {
    if ([IO.Directory]::Exists($sandbox)) { [IO.Directory]::Delete($sandbox, $true) }
}
