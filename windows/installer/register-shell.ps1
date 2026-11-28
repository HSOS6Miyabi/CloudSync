param([Parameter(Mandatory=$true)][string]$InstallDirectory,[switch]$Remove)
$ErrorActionPreference = 'Stop'
if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
    $package = Get-AppxPackage -Name 'CloudSync.Shell'
    if ($package) { $package | Remove-AppxPackage }
}
$classes = 'HKCU:\Software\Classes'
$verbs = @(
    @{ Name='Exclude'; Id='c41ee697-c171-4b53-bc66-d48830897a41'; Types=@('*','Directory') },
    @{ Name='Include'; Id='c41ee697-c171-4b53-bc66-d48830897a42'; Types=@('*','Directory') },
    @{ Name='History'; Id='c41ee697-c171-4b53-bc66-d48830897a43'; Types=@('*') }
)
foreach ($verb in $verbs) {
    $clsid = Join-Path $classes ('CLSID\{' + $verb.Id + '}')
    if (Test-Path -LiteralPath $clsid) { Remove-Item -LiteralPath $clsid -Recurse -Force }
    foreach ($type in $verb.Types) {
        $path = "$classes\$type\shell\CloudSync.$($verb.Name)"
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
}
if ($Remove) { return }
$packagePath = Join-Path $InstallDirectory 'CloudSync.Shell.msix'
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000 -and (Test-Path $packagePath)) {
    Add-AppxPackage -Path $packagePath -ExternalLocation $InstallDirectory
    if (-not (Get-AppxPackage -Name 'CloudSync.Shell')) { throw 'Explorer package was not registered' }
} else {
    foreach ($verb in $verbs) {
        $clsid = Join-Path $classes ('CLSID\{' + $verb.Id + '}\InprocServer32')
        New-Item -Path $clsid -Force | Out-Null
        Set-Item -LiteralPath $clsid -Value (Join-Path $InstallDirectory 'CloudSyncShell.dll')
        New-ItemProperty -LiteralPath $clsid -Name ThreadingModel -Value 'Apartment' -Force | Out-Null
        foreach ($type in $verb.Types) {
            # The literal wildcard is the file-class registry key.
            $parent = Get-Item -LiteralPath "$classes\$type\shell" -ErrorAction SilentlyContinue
            if (-not $parent) {
                $root = Get-Item -LiteralPath "$classes\$type" -ErrorAction SilentlyContinue
                if (-not $root) { $root = (Get-Item -LiteralPath $classes).CreateSubKey($type) }
                $parent = $root.CreateSubKey('shell')
            }
            $key = $parent.CreateSubKey("CloudSync.$($verb.Name)")
            $key.SetValue('ExplorerCommandHandler',('{' + $verb.Id + '}'))
            $key.Close()
        }
    }
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CloudSyncShellChange {
  [DllImport("shell32.dll")] public static extern void SHChangeNotify(int e,uint flags,IntPtr a,IntPtr b);
}
'@
[CloudSyncShellChange]::SHChangeNotify(0x08000000,0,[IntPtr]::Zero,[IntPtr]::Zero)
