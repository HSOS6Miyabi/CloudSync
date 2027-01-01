param([Parameter(Mandatory=$true)][string]$InstallDirectory,[switch]$Remove)
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$modern = $os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000
if ($modern) {
    $package = Get-AppxPackage -Name 'CloudSync.Shell'
    if ($package) { $package | Remove-AppxPackage }
}
$classes = 'Software\Classes'
$rootVerb = @{ Key='CloudSync'; Id='c41ee697-c171-4b53-bc66-d48830897a40'; Types=@('*','Directory','Drive','lnkfile') }
$verbs = @(
    @{ Name='Exclude'; Id='c41ee697-c171-4b53-bc66-d48830897a41'; Types=@('*','Directory') },
    @{ Name='Include'; Id='c41ee697-c171-4b53-bc66-d48830897a42'; Types=@('*','Directory') },
    @{ Name='History'; Id='c41ee697-c171-4b53-bc66-d48830897a43'; Types=@('*') },
    @{ Name='Mount'; Id='c41ee697-c171-4b53-bc66-d48830897a44'; Types=@('*','Directory') },
    @{ Name='Unmount'; Id='c41ee697-c171-4b53-bc66-d48830897a45'; Types=@('Drive','Directory') },
    @{ Name='Open'; Id='c41ee697-c171-4b53-bc66-d48830897a46'; Types=@('*','Directory','Drive') },
    @{ Name='Pin'; Id='c41ee697-c171-4b53-bc66-d48830897a47'; Types=@('Directory','Drive') },
    @{ Name='ProcessorPolicy'; Id='c41ee697-c171-4b53-bc66-d48830897a48'; Types=@('*','Directory') }
)
$shellClassIds = @($rootVerb.Id) + @($verbs | ForEach-Object { $_.Id })
# The Windows 11 sparse package supports * and Directory, but not Drive.
# Retain the Drive classic cascading verb beside modern menus.
function Get-ClassicMenuTypes([bool]$ModernInstalled) {
    if ($ModernInstalled) { return @('Drive') }
    return @($rootVerb.Types)
}
# Cloud thumbnail handler (IThumbnailProvider). It is registered per user for
# the common WPS cloud-preview types and preserves whatever handler was
# effective before, so non-CloudSync files keep their Explorer thumbnails.
$thumbClsid = '{c41ee697-c171-4b53-bc66-d48830897a50}'
$thumbInterface = '{e357fccd-a995-4576-b01f-234630154e96}'
$extractInterface = '{BB2E617C-0920-11d1-9A0B-00C04FC2D6C1}'
$thumbExts = @('.jpg','.jpeg','.jpe','.jfif','.png','.webp','.bmp','.gif','.tif','.tiff','.pdf','.mp4','.pptx','.docx','.xlsx','.ppt','.doc','.xls')
$imageExts = @('.jpg','.jpeg','.jpe','.jfif','.png','.webp','.bmp','.gif','.tif','.tiff')
$videoExts = @('.mp4')
$thumbSettings = 'Software\CloudSync\Thumbnail'
$registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::CurrentUser,
    [Microsoft.Win32.RegistryView]::Registry64)
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64)
$hkcr = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::ClassesRoot,
    [Microsoft.Win32.RegistryView]::Registry64)
function Get-DefaultValue([Microsoft.Win32.RegistryKey]$Root,[string]$SubKey) {
    $key = $Root.OpenSubKey($SubKey, $false)
    if (-not $key) { return $null }
    try { $value = $key.GetValue(''); if ($null -eq $value) { return $null }; return [string]$value }
    finally { $key.Dispose() }
}
function Get-RegValue([Microsoft.Win32.RegistryKey]$Root,[string]$SubKey,[string]$Name) {
    $key = $Root.OpenSubKey($SubKey, $false)
    if (-not $key) { return $null }
    try { $value = $key.GetValue($Name); if ($null -eq $value) { return $null }; return [string]$value }
    finally { $key.Dispose() }
}
function Set-RegValue([Microsoft.Win32.RegistryKey]$Root,[string]$SubKey,[string]$Name,[string]$Value) {
    $key = $Root.CreateSubKey($SubKey, $true)
    try { $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String) } finally { $key.Dispose() }
}
function Remove-KeyIfEmpty([Microsoft.Win32.RegistryKey]$Root,[string]$SubKey) {
    $key = $Root.OpenSubKey($SubKey, $false)
    if (-not $key) { return }
    try { $empty = $key.SubKeyCount -eq 0 -and $key.ValueCount -eq 0 } finally { $key.Dispose() }
    if ($empty) { $Root.DeleteSubKeyTree($SubKey, $false) }
}
function Get-SystemThumbnailFallback([string]$Extension) {
    foreach ($candidate in @(
        "Software\Classes\$Extension\ShellEx\$thumbInterface",
        "Software\Classes\SystemFileAssociations\$Extension\ShellEx\$thumbInterface"
    )) {
        $value = Get-DefaultValue $hklm $candidate
        if ($value) { return $value }
    }
    # Read-only ProgID inspection (UserChoice then HKCR default). Never modify
    # user default file associations or ProgID keys.
    $userProgId = Get-RegValue $registry "Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$Extension\UserChoice" 'ProgId'
    if ($userProgId) {
        $value = Get-DefaultValue $hkcr "$userProgId\ShellEx\$thumbInterface"
        if ($value) { return $value }
    }
    $extProgId = Get-DefaultValue $hkcr $Extension
    if ($extProgId -and $extProgId -ine $userProgId) {
        $value = Get-DefaultValue $hkcr "$extProgId\ShellEx\$thumbInterface"
        if ($value) { return $value }
    }
    if ($imageExts -contains $Extension) {
        $value = Get-DefaultValue $hklm "Software\Classes\SystemFileAssociations\image\ShellEx\$thumbInterface"
        if (-not $value) { $value = Get-DefaultValue $hkcr "SystemFileAssociations\image\ShellEx\$thumbInterface" }
        if ($value) { return $value }
    }
    if ($videoExts -contains $Extension) {
        $value = Get-DefaultValue $hklm "Software\Classes\SystemFileAssociations\video\ShellEx\$thumbInterface"
        if (-not $value) { $value = Get-DefaultValue $hkcr "SystemFileAssociations\video\ShellEx\$thumbInterface" }
        if ($value) { return $value }
    }
    $value = Get-DefaultValue $hkcr "SystemFileAssociations\$Extension\ShellEx\$thumbInterface"
    if ($value) { return $value }
    return $null
}
function Register-ThumbnailProvider {
    $dll = Join-Path $InstallDirectory 'CloudSyncThumbnail.dll'
    if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw "Cloud thumbnail provider DLL missing: $dll" }
    $key = $registry.CreateSubKey("$classes\CLSID\$thumbClsid", $true)
    try {
        $key.SetValue('', 'CloudSync Cloud Thumbnail Provider', [Microsoft.Win32.RegistryValueKind]::String)
        $key.SetValue('DisableProcessIsolation', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally { $key.Dispose() }
    $key = $registry.CreateSubKey("$classes\CLSID\$thumbClsid\InprocServer32", $true)
    try {
        $key.SetValue('', $dll, [Microsoft.Win32.RegistryValueKind]::String)
        $key.SetValue('ThreadingModel', 'Apartment', [Microsoft.Win32.RegistryValueKind]::String)
    } finally { $key.Dispose() }
    # The Shell resolves IThumbnailProvider CLSIDs from the machine class store
    # (an HKCU-only class yields REGDB_E_CLASSNOTREG). Writing there needs
    # elevation; the per-user installer therefore falls back to an elevated
    # helper (UAC) and reports a warning instead of breaking the rest of the
    # Shell registration when elevation is unavailable.
    $hklmClass = "HKLM:\Software\Classes\CLSID\$thumbClsid"
    $hklmInproc = "$hklmClass\InprocServer32"
    $machineClassOk = $false
    try {
        New-Item -Path $hklmInproc -Force | Out-Null
        Set-ItemProperty -Path $hklmClass -Name '(default)' -Value 'CloudSync Cloud Thumbnail Provider'
        Set-ItemProperty -Path $hklmInproc -Name '(default)' -Value $dll
        Set-ItemProperty -Path $hklmInproc -Name 'ThreadingModel' -Value 'Apartment'
        New-ItemProperty -Path $hklmClass -Name 'DisableProcessIsolation' -PropertyType DWord -Value 1 -Force | Out-Null
        $machineClassOk = $true
    } catch {
        $helper = Join-Path $PSScriptRoot 'register-thumbnail-class.ps1'
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        try {
            if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw "Thumbnail class helper missing: $helper" }
            $proc = Start-Process -FilePath $ps -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$helper,'-InstallDirectory',$InstallDirectory)
            if ($proc.ExitCode -ne 0) { throw "elevated helper exited $($proc.ExitCode)" }
            $machineClassOk = $true
        } catch {
            Write-Warning "Cloud thumbnail provider class could not be registered in HKLM ($($_.Exception.Message)). Approve elevation or re-run register-shell.ps1 as administrator to enable Explorer cloud thumbnails."
        }
    }
    foreach ($ext in $thumbExts) {
        $iface = "$classes\$ext\ShellEx\$thumbInterface"
        $current = Get-DefaultValue $registry $iface
        if ($current -and $current -ne $thumbClsid) {
            Set-RegValue $registry "$thumbSettings\Original" $ext $current
        }
        $fallback = Get-SystemThumbnailFallback $ext
        if ($fallback -and $fallback -ne $thumbClsid -and $fallback -ne $current) {
            Set-RegValue $registry "$thumbSettings\Fallback" $ext $fallback
        }
        $extractor = Get-DefaultValue $hkcr "$ext\ShellEx\$extractInterface"
        if ($extractor -and $extractor -ne $thumbClsid) {
            Set-RegValue $registry "$thumbSettings\ExtractImage" $ext $extractor
        }
        Set-RegValue $registry $iface '' $thumbClsid
    }
}
function Unregister-ThumbnailProvider {
    foreach ($ext in $thumbExts) {
        $iface = "$classes\$ext\ShellEx\$thumbInterface"
        $current = Get-DefaultValue $registry $iface
        if ($current -ne $thumbClsid) { continue }
        $original = Get-RegValue $registry "$thumbSettings\Original" $ext
        if ($original) {
            Set-RegValue $registry $iface '' $original
        } else {
            $key = $registry.OpenSubKey($iface, $true)
            if ($key) { try { $key.DeleteValue('', $false) } finally { $key.Dispose() } }
            Remove-KeyIfEmpty $registry $iface
            Remove-KeyIfEmpty $registry "$classes\$ext\ShellEx"
        }
    }
    $registry.DeleteSubKeyTree("$classes\CLSID\$thumbClsid", $false)
    $registry.DeleteSubKeyTree($thumbSettings, $false)
    $dll = Join-Path $InstallDirectory 'CloudSyncThumbnail.dll'
    $hklmClass = "HKLM:\Software\Classes\CLSID\$thumbClsid"
    try {
        $currentDll = (Get-ItemProperty -Path "$hklmClass\InprocServer32" -ErrorAction SilentlyContinue).'(default)'
        if ($currentDll) {
            if ([string]::Equals([string]$currentDll, $dll, [StringComparison]::OrdinalIgnoreCase)) {
                Remove-Item -Path $hklmClass -Recurse -Force
            }
        }
    } catch {
        $helper = Join-Path $PSScriptRoot 'register-thumbnail-class.ps1'
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        try {
            if (Test-Path -LiteralPath $helper -PathType Leaf) {
                $proc = Start-Process -FilePath $ps -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$helper,'-InstallDirectory',$InstallDirectory,'-Remove')
                if ($proc.ExitCode -ne 0) { throw "elevated helper exited $($proc.ExitCode)" }
            }
        } catch {
            Write-Warning "Cloud thumbnail provider machine class could not be removed ($($_.Exception.Message))."
        }
    }
}
try {
    foreach ($cid in $shellClassIds) {
        $registry.DeleteSubKeyTree("$classes\CLSID\{$cid}",$false)
    }
    foreach ($type in $rootVerb.Types) {
        $registry.DeleteSubKeyTree("$classes\$type\shell\$($rootVerb.Key)",$false)
    }
    foreach ($verb in $verbs) {
        foreach ($type in $verb.Types) {
            $registry.DeleteSubKeyTree("$classes\$type\shell\CloudSync.$($verb.Name)",$false)
        }
    }
    if (-not $Remove) {
        $packagePath = Join-Path $InstallDirectory 'CloudSync.Shell.msix'
        $dll = Join-Path $InstallDirectory 'CloudSyncShell.dll'
        if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw "Explorer command DLL missing: $dll" }
        $modernInstalled = $false
        if ($modern -and (Test-Path -LiteralPath $packagePath)) {
            Add-AppxPackage -Path $packagePath -ExternalLocation $InstallDirectory
            if (-not (Get-AppxPackage -Name 'CloudSync.Shell')) { throw 'Explorer package was not registered' }
            $modernInstalled = $true
        }
        foreach ($cid in $shellClassIds) {
            $id = '{' + $cid + '}'
            $key = $registry.CreateSubKey("$classes\CLSID\$id\InprocServer32",$true)
            try {
                $key.SetValue('',$dll,[Microsoft.Win32.RegistryValueKind]::String)
                $key.SetValue('ThreadingModel','Apartment',[Microsoft.Win32.RegistryValueKind]::String)
            } finally { $key.Dispose() }
        }
        $rootId = '{' + $rootVerb.Id + '}'
        foreach ($type in @(Get-ClassicMenuTypes $modernInstalled)) {
            $key = $registry.CreateSubKey("$classes\$type\shell\$($rootVerb.Key)",$true)
            try {
                $key.SetValue('ExplorerCommandHandler',$rootId,[Microsoft.Win32.RegistryValueKind]::String)
                $key.SetValue('MultiSelectModel','Player',[Microsoft.Win32.RegistryValueKind]::String)
            }
            finally { $key.Dispose() }
        }
        Register-ThumbnailProvider
    } else {
        Unregister-ThumbnailProvider
    }
} finally {
    $registry.Dispose(); $hklm.Dispose(); $hkcr.Dispose()
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CloudSyncShellChange {
  [DllImport("shell32.dll")] public static extern void SHChangeNotify(int e,uint flags,IntPtr a,IntPtr b);
  [DllImport("shell32.dll", CharSet=CharSet.Unicode, EntryPoint="SHChangeNotify")] public static extern void SHChangeNotifyPath(int e,uint flags,string a,string b);
}
'@
# Association change refreshes Shell handler resolution. Updating the
# registered WPS roots asks Explorer to discard cached thumbnails for those
# folders so the new cloud provider is consulted.
[CloudSyncShellChange]::SHChangeNotify(0x08000000,0,[IntPtr]::Zero,[IntPtr]::Zero)
$roots = @{}
$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryView]::Registry64)
try {
    $names = New-Object System.Collections.Generic.List[string]
    $names.Add('Software\CloudSync\Desktop')
    $profiles = $base.OpenSubKey('Software\CloudSync\Desktop\Profiles',$false)
    if ($profiles) {
        try { foreach ($child in $profiles.GetSubKeyNames()) { $names.Add('Software\CloudSync\Desktop\Profiles\' + $child) } }
        finally { $profiles.Dispose() }
    }
    foreach ($name in $names) {
        $key = $base.OpenSubKey($name, $false)
        if (-not $key) { continue }
        try {
            foreach ($valueName in @('Root','ShellRoot','RegisteredRoot')) {
                $value = $key.GetValue($valueName)
                if ($value) { $roots[[string]$value] = $true }
            }
        } finally { $key.Dispose() }
    }
} finally { $base.Dispose() }
foreach ($root in $roots.Keys) {
    if (Test-Path -LiteralPath $root -PathType Container) {
        [CloudSyncShellChange]::SHChangeNotifyPath(0x00002000,0x0005,$root,$null)
        [CloudSyncShellChange]::SHChangeNotifyPath(0x00001000,0x0005,$root,$null)
    }
}
