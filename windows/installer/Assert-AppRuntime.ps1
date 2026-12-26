#requires -Version 7.0
# Inspect the staged application without running it. Debug builds using /MD
# are supported, but /MDd needs nonredistributable developer DLLs.
param([Parameter(Mandatory)][string]$Stage)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($leaf in 'CloudSyncDesktop.exe','cloudsync.exe','cloudsync-mount-helper.exe','CloudSyncShell.dll',
                   'CloudSyncShellHost.exe','CloudSyncThumbnail.dll','nwafu-captcha.exe') {
    $file = Get-Item -LiteralPath (Join-Path $Stage $leaf)
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked application component: $leaf" }
    $stream = $file.OpenRead()
    try {
        $pe = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            # IMAGE_IMPORT_DESCRIPTOR has five DWORDs. The fourth is the DLL name RVA.
            $directory = $pe.PEHeaders.PEHeader.ImportTableDirectory
            if ($directory.Size -eq 0) { continue }
            $table = $pe.GetSectionData($directory.RelativeVirtualAddress)
            $terminated = $false
            for ($offset = 0; $offset + 20 -le $directory.Size; $offset += 20) {
                $rva = [BitConverter]::ToInt32([byte[]]$table.GetContent(($offset + 12), 4), 0)
                if (!$rva) { $terminated = $true; break }
                $name = $pe.GetSectionData($rva)
                $bytes = [byte[]]$name.GetContent(0, [Math]::Min(512, $name.Length))
                $end = [Array]::IndexOf($bytes, [byte]0)
                if ($end -lt 1) { throw "Invalid import name in $leaf" }
                $dll = [Text.Encoding]::ASCII.GetString($bytes, 0, $end)
                if ($dll -match '^(?:ucrtbased|(?:msvcp|vcruntime|concrt|vcomp)\d+(?:_\d+)?d(?:_[a-z0-9_]+)?)\.dll$') {
                    throw "$leaf imports debug runtime $dll. Configure CMake with -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL."
                }
            }
            if (!$terminated) { throw "Invalid import table in $leaf" }
        } finally { $pe.Dispose() }
    } finally { $stream.Dispose() }
}
