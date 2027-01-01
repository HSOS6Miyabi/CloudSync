#requires -Version 7.2
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$installerDir = Join-Path $repoRoot 'windows\installer'
$buildModern = Join-Path $installerDir 'Build-UnsignedModernMenuPackage.ps1'
$registerModern = Join-Path $installerDir 'Register-ModernMenu-Unsigned.ps1'
$repairShadow = Join-Path $installerDir 'Repair-UserShellShadow.ps1'
$restartExplorer = Join-Path $installerDir 'Restart-Explorer.ps1'

$assertions = 0
function Assert-True([bool]$Cond, [string]$Msg) {
    if (-not $Cond) { throw "Assertion failed: $Msg" }
    $script:assertions++
}

# 1. Verify AST parse validity for all 4 scripts
foreach ($scriptPath in @($buildModern, $registerModern, $repairShadow, $restartExplorer)) {
    Assert-True (Test-Path -LiteralPath $scriptPath -PathType Leaf) "Script exists: $scriptPath"
    $tokens = $null
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
    Assert-True ($errors.Count -eq 0) "Script parses cleanly: $scriptPath"
}

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('cs-shell-features-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $sandbox -Force
$hkcuTestRoot = "Software\CloudSyncShadowTest\$([guid]::NewGuid().ToString('N'))"
$hkcuClasses = "$hkcuTestRoot\Classes"
$hkcuSentinel = "$hkcuTestRoot\CloudSync"
$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
try {
    # 2. Real Build-UnsignedModernMenuPackage.ps1 pack using makeappx.exe
    $stage = Join-Path $sandbox 'stage'
    $null = New-Item -ItemType Directory -Path $stage -Force
    $assetSrc = Get-ChildItem -Path (Join-Path $repoRoot 'target') -Recurse -Filter 'Logo150.png' -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty DirectoryName
    if ($assetSrc) {
        foreach ($logo in @('Logo44.png', 'Logo50.png', 'Logo150.png')) {
            Copy-Item -LiteralPath (Join-Path $assetSrc $logo) -Destination (Join-Path $stage $logo) -Force
        }
    } else {
        Add-Type -AssemblyName System.Drawing
        foreach ($sz in @(44, 50, 150)) {
            $bmp = New-Object System.Drawing.Bitmap($sz, $sz)
            try {
                $bmp.Save((Join-Path $stage "Logo$sz.png"), [System.Drawing.Imaging.ImageFormat]::Png)
            } finally {
                $bmp.Dispose()
            }
        }
    }

    $packRes = & $buildModern -StageDirectory $stage -Version '0.1.4' -Architecture 'x64'
    Assert-True ($packRes.Version -ceq '1.0.1.4') "MSIX version mapped 0.1.4 -> 1.0.1.4 (got $($packRes.Version))"
    Assert-True (-not $packRes.Signed) 'Unsigned package reports Signed=false'
    Assert-True (Test-Path -LiteralPath $packRes.Path -PathType Leaf) 'CloudSync.ModernMenu.msix created'

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($packRes.Path)
    try {
        $entryNames = @($zip.Entries | ForEach-Object { $_.FullName })
        foreach ($req in @('AppxManifest.xml', 'Logo44.png', 'Logo50.png', 'Logo150.png')) {
            Assert-True ($entryNames -contains $req) "MSIX contains $req"
        }
        $manifestEntry = $zip.GetEntry('AppxManifest.xml')
        $sr = New-Object IO.StreamReader($manifestEntry.Open(), [Text.Encoding]::UTF8)
        try {
            $xmlText = $sr.ReadToEnd()
        } finally {
            $sr.Dispose()
        }
        [xml]$doc = $xmlText
        $ns = [Xml.XmlNamespaceManager]::new($doc.NameTable)
        $ns.AddNamespace('m', 'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
        $ns.AddNamespace('com', 'http://schemas.microsoft.com/appx/manifest/com/windows10')
        $ns.AddNamespace('desktop5', 'http://schemas.microsoft.com/appx/manifest/desktop/windows10/5')
        $ns.AddNamespace('desktop10', 'http://schemas.microsoft.com/appx/manifest/desktop/windows10/10')

        $ident = $doc.SelectSingleNode('/m:Package/m:Identity', $ns)
        Assert-True ($ident.GetAttribute('Name') -ceq 'CloudSync.MachineShell') 'Manifest identity name'
        Assert-True ($ident.GetAttribute('Publisher') -ceq 'CN=CloudSync, OID.2.25.311729368913984317654407730594956997722=1') 'Manifest unsigned OID publisher'
        Assert-True ($ident.GetAttribute('Version') -ceq '1.0.1.4') 'Manifest version 1.0.1.4'
        Assert-True ($doc.SelectNodes('//com:Class', $ns).Count -eq 10) 'Manifest has 10 COM classes (7a40-7a49)'
        $types5 = @($doc.SelectNodes('//desktop5:ItemType', $ns) | ForEach-Object { $_.GetAttribute('Type') })
        [Array]::Sort($types5, [StringComparer]::Ordinal)
        Assert-True (($types5 -join ',') -ceq '*,.lnk,Directory') "Manifest desktop5 types (got $($types5 -join ','))"
        $types10 = @($doc.SelectNodes('//desktop10:ItemType', $ns) | ForEach-Object { $_.GetAttribute('Type') })
        Assert-True (($types10 -join ',') -ceq 'Drive') 'Manifest desktop10 Drive type'
    } finally {
        $zip.Dispose()
    }

    # 3. Register-ModernMenu-Unsigned.ps1 -DryRun checks
    $validGen = 'a' * 64
    $genDir = Join-Path (Join-Path $stage 'shell-generations') $validGen
    $null = New-Item -ItemType Directory -Path $genDir -Force
    $dryOut = & $registerModern -InstallDirectory $stage -ShellGeneration $validGen -Architecture 'x64' -DryRun
    Assert-True (($dryOut -join "`n") -match 'MODERN_MENU_DRYRUN .*unsigned=True') 'DryRun succeeds for valid generation and MSIX'

    $badGenFailed = $false
    try {
        & $registerModern -InstallDirectory $stage -ShellGeneration 'invalid-gen' -Architecture 'x64' -DryRun | Out-Null
    } catch { $badGenFailed = $true }
    Assert-True $badGenFailed 'DryRun rejects malformed ShellGeneration'

    $missingMsixDir = Join-Path $sandbox 'empty-install'
    $null = New-Item -ItemType Directory -Path (Join-Path $missingMsixDir "shell-generations\$validGen") -Force
    $missingFailed = $false
    try {
        & $registerModern -InstallDirectory $missingMsixDir -ShellGeneration $validGen -Architecture 'x64' -DryRun | Out-Null
    } catch { $missingFailed = $true }
    Assert-True $missingFailed 'DryRun rejects missing CloudSync.ModernMenu.msix'

    # 4. Repair-UserShellShadow.ps1 isolated HKCU shadow cleanup verification
    function Set-TestReg([string]$Sub, [string]$Val) {
        $k = $hkcu.CreateSubKey($Sub, $true)
        try { $k.SetValue('', $Val, [Microsoft.Win32.RegistryValueKind]::String) } finally { $k.Dispose() }
    }
    foreach ($suffix in @('40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50')) {
        Set-TestReg "$hkcuClasses\CLSID\{c41ee697-c171-4b53-bc66-d48830897a$suffix}\InprocServer32" 'C:\old\CloudSyncShell.dll'
    }
    Set-TestReg "$hkcuClasses\*\shell\CloudSync" 'old'
    Set-TestReg "$hkcuClasses\Directory\shell\CloudSyncMenu" 'old'
    Set-TestReg "$hkcuClasses\Drive\shell\CloudSync.Mount" 'old'
    Set-TestReg "$hkcuClasses\lnkfile\shell\CloudSync.Exclude" 'old'
    Set-TestReg "$hkcuClasses\CloudSync.MappedFile" 'CloudSync Mapped File'
    Set-TestReg "$hkcuClasses\.clsy" 'CloudSync.MappedFile'
    # Unrelated keys that MUST survive
    Set-TestReg "$hkcuClasses\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32" 'C:\other\keep.dll'
    Set-TestReg "$hkcuClasses\*\shell\KeepOtherApp" 'keep'
    Set-TestReg "$hkcuSentinel" 'keep-user-settings'

    $cleanOut = (& $repairShadow -RegistryRoot $hkcuClasses -SkipAppxCheck | Out-String).Trim()
    Assert-True ($cleanOut -ceq 'HKCU_SHADOW_CLEANED removed=17') "First shadow cleanup removes exact 17 keys (got '$cleanOut')"

    foreach ($suffix in @('40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50')) {
        $probe = $hkcu.OpenSubKey("$hkcuClasses\CLSID\{c41ee697-c171-4b53-bc66-d48830897a$suffix}", $false)
        Assert-True ($null -eq $probe) "Shadow CLSID $suffix removed"
    }
    $probeMap = $hkcu.OpenSubKey("$hkcuClasses\.clsy", $false)
    Assert-True ($null -eq $probeMap) 'CloudSync-owned .clsy shadow removed'

    # Second run must be a no-op (0 removed)
    $cleanOut2 = (& $repairShadow -RegistryRoot $hkcuClasses -SkipAppxCheck | Out-String).Trim()
    Assert-True ($cleanOut2 -ceq 'HKCU_SHADOW_CLEANED removed=0') "Second shadow cleanup reports 0 (got '$cleanOut2')"

    # Unrelated .clsy ProgID MUST survive
    Set-TestReg "$hkcuClasses\.clsy" 'OtherApp.Clsy'
    $cleanOut3 = (& $repairShadow -RegistryRoot $hkcuClasses -SkipAppxCheck | Out-String).Trim()
    Assert-True ($cleanOut3 -ceq 'HKCU_SHADOW_CLEANED removed=0') "Unrelated .clsy ProgID is untouched (got '$cleanOut3')"
    $otherClsy = $hkcu.OpenSubKey("$hkcuClasses\.clsy", $false)
    Assert-True ($null -ne $otherClsy) 'Unrelated .clsy key survives'
    $otherClsy.Dispose()

    $otherClsid = $hkcu.OpenSubKey("$hkcuClasses\CLSID\{11111111-2222-3333-4444-555555555555}", $false)
    Assert-True ($null -ne $otherClsid) 'Unrelated CLSID survives'
    $otherClsid.Dispose()

    $sentinelKey = $hkcu.OpenSubKey($hkcuSentinel, $false)
    Assert-True ($null -ne $sentinelKey) 'User Software\CloudSync sentinel survives'
    $sentinelKey.Dispose()

    Write-Output "PASS: $assertions assertions (MSIX unsigned pack + Register DryRun + HKCU shadow cleanup + Restart AST)"
} finally {
    $hkcu.DeleteSubKeyTree($hkcuTestRoot, $false)
    $hkcu.Dispose()
    if (Test-Path -LiteralPath $sandbox) {
        Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
    }
}
