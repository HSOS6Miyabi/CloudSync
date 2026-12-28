param([Parameter(Mandatory=$true)][string]$InstallDirectory)
$ErrorActionPreference = 'Stop'
$inst = (Resolve-Path $InstallDirectory).Path
$script = (Resolve-Path (Join-Path $PSScriptRoot '..\windows\installer\register-shell.ps1')).Path
$helper = (Resolve-Path (Join-Path $PSScriptRoot '..\windows\installer\register-thumbnail-class.ps1')).Path
$clsid = '{c41ee697-c171-4b53-bc66-d48830897a50}'
$iface = '{e357fccd-a995-4576-b01f-234630154e96}'
$extractIface = '{BB2E617C-0920-11d1-9A0B-00C04FC2D6C1}'
$exts = @('.jpg','.jpeg','.jpe','.jfif','.png','.webp','.bmp','.gif','.tif','.tiff','.pdf','.mp4','.pptx','.docx','.xlsx','.ppt','.doc','.xls')
$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$hkcr = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::ClassesRoot, [Microsoft.Win32.RegistryView]::Registry64)
function Get-Value([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [string]$Name = '') {
    $key = $Root.OpenSubKey($SubKey, $false)
    if (-not $key) { return $null }
    try { return $key.GetValue($Name) } finally { $key.Dispose() }
}
function Set-Value([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [string]$Name, [object]$Value, [Microsoft.Win32.RegistryValueKind]$Kind = [Microsoft.Win32.RegistryValueKind]::String) {
    $key = $Root.CreateSubKey($SubKey, $true)
    try { $key.SetValue($Name, $Value, $Kind) } finally { $key.Dispose() }
}
function Test-Key([Microsoft.Win32.RegistryKey]$Root,[string]$SubKey) {
    $key = $Root.OpenSubKey($SubKey,$false)
    if (-not $key) { return $false }
    $key.Dispose(); return $true
}
# Seed only absent defaults, and remember exactly which ancestor keys this
# hosted test creates. Never overwrite an installed Office or image handler.
function New-DefaultFixture([string]$SubKey,[string]$Value) {
    Assert ($null -eq (Get-Value $hkcu $SubKey)) "fixture default is already present: $SubKey"
    $newKeys = @()
    $path = $SubKey
    while (-not (Test-Key $hkcu $path)) {
        $newKeys += $path
        $path = $path.Substring(0,$path.LastIndexOf('\'))
    }
    return @{Path=$SubKey;Value=$Value;NewKeys=$newKeys}
}
function Remove-DefaultFixture($Fixture) {
    if ($null -eq $Fixture) { return }
    $current = Get-Value $hkcu $Fixture.Path
    if ($null -ne $current) {
        Assert ($current -ceq $Fixture.Value) "fixture default changed; retain it: $($Fixture.Path)"
        $key = $hkcu.OpenSubKey($Fixture.Path,$true)
        try { $key.DeleteValue('',$false) } finally { $key.Dispose() }
    }
    foreach ($path in $Fixture.NewKeys) {
        $key = $hkcu.OpenSubKey($path,$false)
        if ($key) {
            try { $empty = $key.SubKeyCount -eq 0 -and $key.ValueCount -eq 0 }
            finally { $key.Dispose() }
            if ($empty) { $hkcu.DeleteSubKey($path,$false) }
        }
    }
}
function Run-Register([switch]$Remove) {
    & $script -InstallDirectory $inst -Remove:$Remove
    if (-not $?) { throw 'register-shell.ps1 failed' }
}
function Assert([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
try {
    Assert (Test-Path -LiteralPath (Join-Path $inst 'CloudSyncThumbnail.dll') -PathType Leaf) 'CloudSyncThumbnail.dll is not built in the install directory'
    Assert (Test-Path -LiteralPath (Join-Path $inst 'CloudSyncShell.dll') -PathType Leaf) 'CloudSyncShell.dll is not built in the install directory'
    Assert (Test-Path -LiteralPath $helper -PathType Leaf) 'register-thumbnail-class.ps1 missing'
    $currentJpg = Get-Value $hkcu "Software\Classes\.jpg\ShellEx\$iface"
    if ($currentJpg -eq $clsid) { Run-Register -Remove }
    $bmpIface = "Software\Classes\.bmp\ShellEx\$iface"
    $dummy = '{11111111-2222-3333-4444-555555555555}'
    $bmpExpected = Get-Value $hkcu $bmpIface
    $pptxExtract = ".pptx\ShellEx\$extractIface"
    $extractExpected = Get-Value $hkcr $pptxExtract
    $bmpFixture = $null
    $extractFixture = $null
    $registerAttempted = $false
    try {
        if ($null -eq $bmpExpected) {
            $bmpExpected = $dummy
            $bmpFixture = New-DefaultFixture $bmpIface $bmpExpected
            Set-Value $hkcu $bmpIface '' $bmpExpected
        }
        Assert (-not [string]::IsNullOrWhiteSpace([string]$bmpExpected)) 'invalid prior .bmp handler'
        # Hosted Windows runners need not have Office installed. Test the
        # exact effective existing extractor, or an explicit synthetic
        # IExtractImage association when none exists. Never invent an Office
        # class registration; only the original association is exercised.
        if ($null -eq $extractExpected) {
            $extractExpected = '{aa3374ca-bd4d-4981-86db-1aeb986452f1}'
            $extractFixture = New-DefaultFixture "Software\Classes\$pptxExtract" $extractExpected
            Set-Value $hkcu $extractFixture.Path '' $extractExpected
        }
        Assert (-not [string]::IsNullOrWhiteSpace([string]$extractExpected)) 'invalid prior .pptx extractor'
        Assert ((Get-Value $hkcr $pptxExtract) -ieq $extractExpected) 'effective .pptx extractor fixture is unavailable'
        $registerAttempted = $true
        Run-Register
        Assert ((Get-Value $hkcu "Software\Classes\.jpg\ShellEx\$iface") -eq $clsid) 'per-extension thumbnail handler was not registered for .jpg'
        Assert ((Get-Value $hkcu "Software\Classes\.pptx\ShellEx\$iface") -eq $clsid) 'per-extension thumbnail handler was not registered for .pptx'
        foreach ($ext in $exts) { Assert ((Get-Value $hkcu "Software\Classes\$ext\ShellEx\$iface") -eq $clsid) "thumbnail handler missing for $ext" }
        $hkcuClass = Get-Value $hkcu "Software\Classes\CLSID\$clsid\InprocServer32"
        $hklmClass = Get-Value $hklm "Software\Classes\CLSID\$clsid\InprocServer32"
        Assert ($hkcuClass -ieq (Join-Path $inst 'CloudSyncThumbnail.dll')) 'HKCU InprocServer32 is wrong'
        Assert ($hklmClass -ieq (Join-Path $inst 'CloudSyncThumbnail.dll')) 'HKLM InprocServer32 is wrong (Shell resolves thumbnail CLSIDs from the machine class store)'
        Assert ((Get-Value $hkcu "Software\Classes\CLSID\$clsid" 'DisableProcessIsolation') -eq 1) 'HKCU DisableProcessIsolation missing'
        Assert ((Get-Value $hklm "Software\Classes\CLSID\$clsid" 'DisableProcessIsolation') -eq 1) 'HKLM DisableProcessIsolation missing'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\Fallback' '.jpg') -ieq '{C7657C4A-9F68-40fa-A4DF-96BC08EB3551}') 'default image thumbnail provider was not preserved'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\ExtractImage' '.pptx') -ieq $extractExpected) 'effective .pptx extractor was not preserved'
        Assert ((Get-Value $hkcr $pptxExtract) -ieq $extractExpected) 'registration changed the native .pptx extractor'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\Original' '.bmp') -eq $bmpExpected) 'pre-existing .bmp thumbnail handler was not preserved'
        Assert ((Get-Value $hkcu $bmpIface) -eq $clsid) '.bmp handler was not overridden'
        Assert ((Get-Value $hkcu 'Software\Classes\*\shell\CloudSync' 'ExplorerCommandHandler') -eq '{c41ee697-c171-4b53-bc66-d48830897a40}') 'cascading CloudSync file menu verb was not registered'
        Assert ((Get-Value $hkcu 'Software\Classes\Directory\shell\CloudSync' 'ExplorerCommandHandler') -eq '{c41ee697-c171-4b53-bc66-d48830897a40}') 'cascading CloudSync directory menu verb was not registered'
        Assert (-not (Get-Value $hkcu 'Software\Classes\*\shell\CloudSync.Exclude' 'ExplorerCommandHandler')) 'legacy flat Exclude verb should not be registered'
        Run-Register
        Assert ((Get-Value $hkcu "Software\Classes\.jpg\ShellEx\$iface") -eq $clsid) 'repeat registration lost the thumbnail handler'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\Original' '.bmp') -eq $bmpExpected) 'repeat registration overwrote the saved previous handler'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\ExtractImage' '.pptx') -ieq $extractExpected) 'repeat registration overwrote the saved .pptx extractor'
        Assert ((Get-Value $hkcr $pptxExtract) -ieq $extractExpected) 'repeat registration changed the native .pptx extractor'
        Assert ((Get-Value $hkcu 'Software\Classes\*\shell\CloudSync' 'ExplorerCommandHandler') -eq '{c41ee697-c171-4b53-bc66-d48830897a40}') 'repeat registration lost cascading CloudSync verb'
        Run-Register -Remove
        $registerAttempted = $false
        Assert ((Get-Value $hkcr $pptxExtract) -ieq $extractExpected) 'uninstall changed the native .pptx extractor'
        foreach ($ext in $exts) {
            $value = Get-Value $hkcu "Software\Classes\$ext\ShellEx\$iface"
            if ($ext -eq '.bmp') { Assert ($value -eq $bmpExpected) 'uninstall did not restore the pre-existing .bmp handler' }
            else { Assert (-not $value -or $value -ne $clsid) "uninstall left our handler on $ext" }
        }
        Assert (-not (Get-Value $hkcu "Software\Classes\CLSID\$clsid\InprocServer32")) 'uninstall left HKCU thumbnail class'
        Assert (-not (Get-Value $hklm "Software\Classes\CLSID\$clsid\InprocServer32")) 'uninstall left HKLM thumbnail class'
        Assert (-not (Test-Path 'HKCU:\Software\CloudSync\Thumbnail')) 'uninstall left saved thumbnail fallback state'
        Assert (-not (Get-Value $hkcu 'Software\Classes\*\shell\CloudSync' 'ExplorerCommandHandler')) 'uninstall left the cascading CloudSync verb'
        Write-Host 'PASS: thumbnail handler registration (18 types), machine class + in-proc isolation, saved previous/effective .pptx/image/video fallback, existing verbs preserved, repeat registration idempotent, uninstall restored previous handler and removed CloudSync keys'
    } finally {
        # A failed assertion must not leave our registration or synthetic
        # association active. Unregister before restoring fixture defaults.
        try { if ($registerAttempted) { Run-Register -Remove } }
        finally {
            try { Remove-DefaultFixture $extractFixture }
            finally { Remove-DefaultFixture $bmpFixture }
        }
    }
} finally {
    $hkcu.Dispose(); $hklm.Dispose(); $hkcr.Dispose()
}

