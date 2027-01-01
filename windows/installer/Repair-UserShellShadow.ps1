[CmdletBinding()]
param(
    [string]$RegistryRoot = '',
    [switch]$SkipAppxCheck,
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'

$classesRoot = 'Software\Classes'
if (-not [string]::IsNullOrWhiteSpace($RegistryRoot)) {
    $classesRoot = $RegistryRoot.Trim('\')
}

$removedCount = 0
$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
try {
    $baseKey = $hkcu.OpenSubKey($classesRoot, $false)
    if ($null -ne $baseKey) {
        $baseKey.Dispose()

        $clsidTargets = @()
        foreach ($suffix in @('40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50')) {
            $clsidTargets += "$classesRoot\CLSID\{c41ee697-c171-4b53-bc66-d48830897a$suffix}"
        }

        $verbTypes = @('*', 'Directory', 'Directory\Background', 'Drive', 'lnkfile')
        $verbNames = @(
            'CloudSync',
            'CloudSyncMenu',
            'CloudSync.Exclude',
            'CloudSync.Include',
            'CloudSync.History',
            'CloudSync.Mount',
            'CloudSync.Unmount',
            'CloudSync.Open',
            'CloudSync.Pin',
            'CloudSync.ProcessorPolicy',
            'CloudSync.ConflictDecision'
        )
        $verbTargets = @()
        foreach ($vType in $verbTypes) {
            foreach ($vName in $verbNames) {
                $verbTargets += "$classesRoot\$vType\shell\$vName"
            }
        }

        $allTargets = @($clsidTargets) + @($verbTargets) + @("$classesRoot\CloudSync.MappedFile")

        foreach ($relKey in $allTargets) {
            $probe = $hkcu.OpenSubKey($relKey, $false)
            if ($null -ne $probe) {
                $probe.Dispose()
                $hkcu.DeleteSubKeyTree($relKey, $false)
                $removedCount++
            }
        }

        $clsyPath = "$classesRoot\.clsy"
        $clsyKey = $hkcu.OpenSubKey($clsyPath, $false)
        if ($null -ne $clsyKey) {
            $clsyDefault = $clsyKey.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $clsyKey.Dispose()
            if (($clsyDefault -is [string]) -and [string]::Equals($clsyDefault, 'CloudSync.MappedFile', [StringComparison]::OrdinalIgnoreCase)) {
                $hkcu.DeleteSubKeyTree($clsyPath, $false)
                $removedCount++
            }
        }
    }
} finally {
    $hkcu.Dispose()
}

if (-not $SkipAppxCheck.IsPresent) {
    $legacyPkgs = @(Get-AppxPackage -Name 'CloudSync.Shell' -ErrorAction SilentlyContinue)
    foreach ($pkg in $legacyPkgs) {
        Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue
        $removedCount++
    }
}

if ($removedCount -gt 0 -and [string]::IsNullOrWhiteSpace($RegistryRoot)) {
    try {
        if (-not ('CloudSyncShellNotify' -as [type])) {
            Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class CloudSyncShellNotify { [DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2); }'
        }
        [CloudSyncShellNotify]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
    } catch {
    }
}

if (-not $Quiet.IsPresent) {
    Write-Output "HKCU_SHADOW_CLEANED removed=$removedCount"
}
exit 0
