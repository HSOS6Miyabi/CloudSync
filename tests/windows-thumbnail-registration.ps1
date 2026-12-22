param([Parameter(Mandatory=$true)][string]$InstallDirectory)
$ErrorActionPreference = 'Stop'
$inst = (Resolve-Path $InstallDirectory).Path
$script = (Resolve-Path (Join-Path $PSScriptRoot '..\windows\installer\register-shell.ps1')).Path
$helper = (Resolve-Path (Join-Path $PSScriptRoot '..\windows\installer\register-thumbnail-class.ps1')).Path
$clsid = '{c41ee697-c171-4b53-bc66-d48830897a50}'
$iface = '{e357fccd-a995-4576-b01f-234630154e96}'
$extractIface = '{BB2E617C-0920-11d1-9A0B-00C04FC2D6C1}'
$exts = @('.jpg','.jpeg','.jpe','.jfif','.png','.webp','.bmp','.gif','.tif','.tiff','.pdf','.pptx','.docx','.xlsx','.ppt','.doc','.xls')
$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
function Get-Value([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [string]$Name = '') {
    $key = $Root.OpenSubKey($SubKey, $false)
    if (-not $key) { return $null }
    try { return $key.GetValue($Name) } finally { $key.Dispose() }
}
function Set-Value([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [string]$Name, [object]$Value, [Microsoft.Win32.RegistryValueKind]$Kind = [Microsoft.Win32.RegistryValueKind]::String) {
    $key = $Root.CreateSubKey($SubKey, $true)
    try { $key.SetValue($Name, $Value, $Kind) } finally { $key.Dispose() }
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
    $bmpPrevious = Get-Value $hkcu $bmpIface
    $dummyCreated = $false
    if (-not $bmpPrevious) {
        Set-Value $hkcu $bmpIface '' $dummy
        $dummyCreated = $true
    }
    try {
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
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\ExtractImage' '.pptx') -ieq '{35C5242B-7455-4F9C-962B-369EA43ED6F3}') 'Office PowerPoint extractor was not preserved'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\Original' '.bmp') -eq $dummy) 'pre-existing .bmp thumbnail handler was not preserved'
        Assert ((Get-Value $hkcu $bmpIface) -eq $clsid) '.bmp handler was not overridden'
        Assert ((Get-Value $hkcu 'Software\Classes\*\shell\CloudSync.Exclude' 'ExplorerCommandHandler') -eq '{c41ee697-c171-4b53-bc66-d48830897a41}') 'existing Exclude context verb was not registered'
        Assert ((Get-Value $hkcu 'Software\Classes\Directory\shell\CloudSync.Pin' 'ExplorerCommandHandler') -eq '{c41ee697-c171-4b53-bc66-d48830897a47}') 'existing Pin context verb was not registered'
        Run-Register
        Assert ((Get-Value $hkcu "Software\Classes\.jpg\ShellEx\$iface") -eq $clsid) 'repeat registration lost the thumbnail handler'
        Assert ((Get-Value $hkcu 'Software\CloudSync\Thumbnail\Original' '.bmp') -eq $dummy) 'repeat registration overwrote the saved previous handler'
        Assert ((Get-Value $hkcu 'Software\Classes\*\shell\CloudSync.Exclude' 'ExplorerCommandHandler') -eq '{c41ee697-c171-4b53-bc66-d48830897a41}') 'repeat registration lost context verbs'
        Run-Register -Remove
        foreach ($ext in $exts) {
            $value = Get-Value $hkcu "Software\Classes\$ext\ShellEx\$iface"
            if ($ext -eq '.bmp') { Assert ($value -eq $dummy) 'uninstall did not restore the pre-existing .bmp handler' }
            else { Assert (-not $value -or $value -ne $clsid) "uninstall left our handler on $ext" }
        }
        Assert (-not (Get-Value $hkcu "Software\Classes\CLSID\$clsid\InprocServer32")) 'uninstall left HKCU thumbnail class'
        Assert (-not (Get-Value $hklm "Software\Classes\CLSID\$clsid\InprocServer32")) 'uninstall left HKLM thumbnail class'
        Assert (-not (Test-Path 'HKCU:\Software\CloudSync\Thumbnail')) 'uninstall left saved thumbnail fallback state'
        Assert (-not (Get-Value $hkcu 'Software\Classes\*\shell\CloudSync.Exclude' 'ExplorerCommandHandler')) 'uninstall left the Exclude verb'
        Write-Host 'PASS: thumbnail handler registration (17 types), machine class + in-proc isolation, saved previous/Office/image fallback, existing verbs preserved, repeat registration idempotent, uninstall restored previous handler and removed CloudSync keys'
    } finally {
        if ($dummyCreated) {
            foreach ($key in @($bmpIface, 'Software\Classes\.bmp\ShellEx')) {
                $k = $hkcu.OpenSubKey($key, $true)
                if ($k) {
                    try { if ($key -eq $bmpIface) { $k.DeleteValue('', $false) } } finally { $k.Dispose() }
                }
            }
            $ex = $hkcu.OpenSubKey('Software\Classes\.bmp\ShellEx', $false)
            if ($ex) { try { if ($ex.SubKeyCount -eq 0 -and $ex.ValueCount -eq 0) { $hkcu.DeleteSubKeyTree('Software\Classes\.bmp\ShellEx', $false) } } finally { $ex.Dispose() } }
        }
    }
} finally {
    $hkcu.Dispose(); $hklm.Dispose()
}

