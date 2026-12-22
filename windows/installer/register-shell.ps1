param([Parameter(Mandatory=$true)][string]$InstallDirectory,[switch]$Remove)
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$modern = $os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000
if ($modern) {
    $package = Get-AppxPackage -Name 'CloudSync.Shell'
    if ($package) { $package | Remove-AppxPackage }
}
$classes = 'Software\Classes'
$verbs = @(
    @{ Name='Exclude'; Id='c41ee697-c171-4b53-bc66-d48830897a41'; Types=@('*','Directory') },
    @{ Name='Include'; Id='c41ee697-c171-4b53-bc66-d48830897a42'; Types=@('*','Directory') },
    @{ Name='History'; Id='c41ee697-c171-4b53-bc66-d48830897a43'; Types=@('*') },
    @{ Name='Mount'; Id='c41ee697-c171-4b53-bc66-d48830897a44'; Types=@('*','Directory') },
    @{ Name='Unmount'; Id='c41ee697-c171-4b53-bc66-d48830897a45'; Types=@('Drive','Directory') },
    @{ Name='Open'; Id='c41ee697-c171-4b53-bc66-d48830897a46'; Types=@('*','Directory','Drive') },
    @{ Name='Pin'; Id='c41ee697-c171-4b53-bc66-d48830897a47'; Types=@('Directory','Drive') }
)
$registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::CurrentUser,
    [Microsoft.Win32.RegistryView]::Registry64)
try {
    foreach ($verb in $verbs) {
        $registry.DeleteSubKeyTree("$classes\CLSID\{$($verb.Id)}",$false)
        foreach ($type in $verb.Types) {
            $registry.DeleteSubKeyTree("$classes\$type\shell\CloudSync.$($verb.Name)",$false)
        }
    }
    if (-not $Remove) {
        $packagePath = Join-Path $InstallDirectory 'CloudSync.Shell.msix'
        if ($modern -and (Test-Path -LiteralPath $packagePath)) {
            Add-AppxPackage -Path $packagePath -ExternalLocation $InstallDirectory
            if (-not (Get-AppxPackage -Name 'CloudSync.Shell')) { throw 'Explorer package was not registered' }
        } else {
            $dll = Join-Path $InstallDirectory 'CloudSyncShell.dll'
            if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw "Explorer command DLL missing: $dll" }
            foreach ($verb in $verbs) {
                $id = '{' + $verb.Id + '}'
                $key = $registry.CreateSubKey("$classes\CLSID\$id\InprocServer32",$true)
                try {
                    $key.SetValue('',$dll,[Microsoft.Win32.RegistryValueKind]::String)
                    $key.SetValue('ThreadingModel','Apartment',[Microsoft.Win32.RegistryValueKind]::String)
                } finally { $key.Dispose() }
                foreach ($type in $verb.Types) {
                    $key = $registry.CreateSubKey("$classes\$type\shell\CloudSync.$($verb.Name)",$true)
                    try { $key.SetValue('ExplorerCommandHandler',$id,[Microsoft.Win32.RegistryValueKind]::String) }
                    finally { $key.Dispose() }
                }
            }
        }
    }
} finally { $registry.Dispose() }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CloudSyncShellChange {
  [DllImport("shell32.dll")] public static extern void SHChangeNotify(int e,uint flags,IntPtr a,IntPtr b);
}
'@
[CloudSyncShellChange]::SHChangeNotify(0x08000000,0,[IntPtr]::Zero,[IntPtr]::Zero)
