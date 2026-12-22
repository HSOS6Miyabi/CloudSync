# Elevated helper for the machine-wide CloudSyncThumbnail COM class.
#
# Explorer's thumbnail pipeline only resolves IThumbnailProvider CLSIDs from
# the machine class store. register-shell.ps1 writes these keys directly when
# it is already elevated and otherwise invokes this helper with RunAs.
param([Parameter(Mandatory=$true)][string]$InstallDirectory,[switch]$Remove)
$ErrorActionPreference = 'Stop'
$clsid = '{c41ee697-c171-4b53-bc66-d48830897a50}'
$class = "HKLM:\Software\Classes\CLSID\$clsid"
$inproc = "$class\InprocServer32"
$dll = Join-Path $InstallDirectory 'CloudSyncThumbnail.dll'
if ($Remove) {
    $current = (Get-ItemProperty -Path $inproc -ErrorAction SilentlyContinue).'(default)'
    if ($current -and [string]::Equals([string]$current, $dll, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -Path $class -Recurse -Force
    }
    exit 0
}
if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw "Cloud thumbnail provider DLL missing: $dll" }
New-Item -Path $inproc -Force | Out-Null
Set-ItemProperty -Path $class -Name '(default)' -Value 'CloudSync Cloud Thumbnail Provider'
Set-ItemProperty -Path $inproc -Name '(default)' -Value $dll
Set-ItemProperty -Path $inproc -Name 'ThreadingModel' -Value 'Apartment'
New-ItemProperty -Path $class -Name 'DisableProcessIsolation' -PropertyType DWord -Value 1 -Force | Out-Null
