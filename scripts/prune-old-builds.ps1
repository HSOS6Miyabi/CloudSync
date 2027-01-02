param(
    [switch]$WhatIf,
    # Retained for old invocation compatibility. Time is NOT retirement evidence.
    [int]$MinAgeMinutes = 120,
    [string]$AcceptanceReceiptPath,
    [string]$AcceptanceReceiptBlake3,
    [string]$OwnerRetirementReceiptPath,
    [string]$OwnerRetirementReceiptBlake3,
    [string]$HashToolPath,
    [string]$HashToolSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fail closed until we have the same terminal owner authority as our build
# producer, and an exact held native deletion primitive. A plan is intentionally
# NOT a path deletion grant. There is no fallback to recursive Remove-Item,
# rd, age, current process enumeration or an apparent file lock.
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$inputArgs = @($AcceptanceReceiptPath,$AcceptanceReceiptBlake3,$OwnerRetirementReceiptPath,$OwnerRetirementReceiptBlake3,$HashToolPath,$HashToolSha256)
$provided = @($inputArgs | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count
if ($provided -eq 0) {
    Write-Host '[HOLD] No independently pinned production acceptance and owner-retirement receipts. Preserve all installers, EXEs, staging, active build roots and caches; timestamps are not authority.'
    Write-Host '[HOLD] Supply exact acceptance/retirement receipts from their actual build owner (see docs/build-verification.md). No physical deletion is enabled by this planner.'
    Write-Host '=== Summary: removedDirs=0 removedFiles=0; no mutation ==='
    return
}
if ($provided -ne $inputArgs.Count) { throw 'Incomplete independently pinned retirement receipt input; preserve everything' }
foreach ($pin in @($AcceptanceReceiptBlake3,$OwnerRetirementReceiptBlake3,$HashToolSha256)) {
    if ($pin -cnotmatch '^[a-f0-9]{64}$' -or $pin -ceq ('0' * 64)) { throw 'Invalid receipt/tool digest pin; preserve everything' }
}

function Resolve-OrdinaryPath([string]$LiteralPath,[bool]$Directory) {
    $actual = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    if ($actual.PSProvider.Name -ne 'FileSystem' -or $actual.PSIsContainer -ne $Directory) { throw 'Wrong filesystem object kind' }
    # Refuse every reparse point, including actual parent chain; do not follow
    # a junction into any other workspace. Only read ordinary, explicit paths.
    $parent = $actual
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse path is not qualified: $LiteralPath" }
        $parent = if ($parent -is [IO.DirectoryInfo]) { $parent.Parent } elseif ($parent -is [IO.FileInfo]) { $parent.Directory } else { throw 'Unexpected ancestor kind' }
    }
    $resolved = (Resolve-Path -LiteralPath $LiteralPath -ErrorAction Stop).ProviderPath
    if (-not [string]::Equals($resolved,$actual.FullName,[StringComparison]::OrdinalIgnoreCase)) { throw 'Resolved identity differs from ordinary path' }
    return $actual
}
$root = (Resolve-OrdinaryPath $root $true).FullName
$rootPrefix = $root.TrimEnd('\','/') + [IO.Path]::DirectorySeparatorChar
function Resolve-Artifact([string]$Relative,[string]$Role) {
    # Only actual production leaf routes. No arbitrary path, ADS, traversal,
    # directory deletion, wildcard, shell expansion or symlink traversal.
    if ([string]::IsNullOrWhiteSpace($Relative) -or [IO.Path]::IsPathRooted($Relative) -or $Relative -match '[:*?\[\]]') { throw 'Invalid artifact relative path' }
    $relativeSlash = $Relative.Replace('\','/')
    if (@($relativeSlash.Split('/') | Where-Object { $_ -in @('','.','..') }).Count) { throw 'Artifact traversal/empty component refused' }
    $pattern = switch ($Role) {
        'installer' { '^(dist/installer|target/p0-[^/]+/win-package-dist-[^/]+)/CloudSync-Setup-[^/]+\.exe$' }
        'production-exe' { '^(windows/build/Release|target/(release|release-fast)(/build/cloudsync/[^/]+/out)?)/cloudsync\.exe$' }
        default { throw 'Unknown production artifact role' }
    }
    if ($relativeSlash -cnotmatch $pattern) { throw 'Artifact outside explicit production leaf routes' }
    $item = Resolve-OrdinaryPath (Join-Path $root $Relative) $false
    if (-not $item.FullName.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Resolved artifact outside repository' }
    return $item
}

# The bootstrap SHA is for one independently pinned trusted verifier built
# from the existing checked-out release-hash source, never from an artifact.
# No Cargo/build cache modification in planner or WhatIf.
$tool = Resolve-OrdinaryPath $HashToolPath $false
$toolHold = [IO.File]::Open($tool.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    $actualToolSha = (Get-FileHash -InputStream $toolHold -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualToolSha -cne $HashToolSha256) { throw 'Trusted verifier pin differs' }
    function Read-PinnedBlake3([string]$Path,[string]$Digest,[bool]$ReadJson = $false) {
        $item = Resolve-OrdinaryPath $Path $false
        $held = [IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $actual = & $tool.FullName $item.FullName
            if ($LASTEXITCODE -ne 0 -or $actual -isnot [string] -or $actual -cne $Digest) { throw "Pinned BLAKE3 differs: $Path" }
            if ($ReadJson) {
                if ($held.Length -gt 1048576) { throw 'Receipt exceeds metadata bound' }
                $reader = [IO.StreamReader]::new($held,[Text.UTF8Encoding]::new($false,$true),$true,4096,$true)
                try { return ($reader.ReadToEnd() | ConvertFrom-Json -AsHashtable) } finally { $reader.Dispose() }
            }
        } finally { $held.Dispose() }
    }
    $accepted = Read-PinnedBlake3 $AcceptanceReceiptPath $AcceptanceReceiptBlake3 $true
    $retired = Read-PinnedBlake3 $OwnerRetirementReceiptPath $OwnerRetirementReceiptBlake3 $true
    if ($accepted.schema -cne 'cloudsync-production-acceptance-v1' -or $accepted.source_commit -cnotmatch '^[a-f0-9]{40}$' -or
        $retired.schema -cne 'cloudsync-build-owner-retirement-v1' -or $retired.acceptance_blake3 -cne $AcceptanceReceiptBlake3) { throw 'Receipt schemas or binding differ' }
    if ($accepted.artifacts -isnot [System.Collections.IList] -or $accepted.checks -isnot [System.Collections.IList] -or
        $retired.retired_files -isnot [System.Collections.IList] -or $retired.active_roots -isnot [System.Collections.IList] -or
        @($accepted.artifacts).Count -eq 0 -or @($accepted.checks).Count -eq 0) { throw 'Incomplete artifact/acceptance/owner evidence' }
    foreach ($check in $accepted.checks) {
        if ([string]::IsNullOrWhiteSpace($check.name) -or $check.exit_code -isnot [long] -and $check.exit_code -isnot [int] -or
            $check.exit_code -ne 0 -or $check.receipt_blake3 -cnotmatch '^[a-f0-9]{64}$' -or $check.receipt_blake3 -ceq ('0' * 64)) { throw 'Acceptance check not positively recorded' }
    }
    $keepers = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $acceptedPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in $accepted.artifacts) {
        if ($record.blake3 -cnotmatch '^[a-f0-9]{64}$' -or $record.bytes -isnot [long] -and $record.bytes -isnot [int] -or $record.bytes -le 0) { throw 'Invalid accepted artifact identity' }
        $item = Resolve-Artifact $record.path $record.role
        if ($item.Length -ne $record.bytes -or -not $acceptedPaths.Add($item.FullName) -or $keepers.ContainsKey($record.role)) { throw 'Accepted artifact extent or duplicate role differs' }
        Read-PinnedBlake3 $item.FullName $record.blake3
        $keepers.Add($record.role,$item.FullName)
        Write-Host "[KEEP-VERIFIED-RECEIPT] $($item.FullName)"
    }
    $active = [Collections.Generic.List[string]]::new()
    foreach ($relative in $retired.active_roots) {
        if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative) -or $relative -match '[:*?\[\]]' -or
            @($relative.Replace('\','/').Split('/') | Where-Object { $_ -in @('','.','..') }).Count) { throw 'Invalid active root' }
        $item = Resolve-OrdinaryPath (Join-Path $root $relative) $true
        if (-not $item.FullName.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Active root outside repository' }
        $active.Add($item.FullName.TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar)
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in $retired.retired_files) {
        if ($record.blake3 -cnotmatch '^[a-f0-9]{64}$' -or $record.bytes -isnot [long] -and $record.bytes -isnot [int] -or $record.bytes -le 0 -or
            -not $keepers.ContainsKey($record.role)) { throw 'Retirement file lacks verified replacement role or identity' }
        $item = Resolve-Artifact $record.path $record.role
        if (-not $seen.Add($item.FullName) -or $acceptedPaths.Contains($item.FullName) -or $item.Length -ne $record.bytes) { throw 'Retirement file overlaps accepted identity or has differing extent' }
        if (@($active | Where-Object { $item.FullName.StartsWith($_,[StringComparison]::OrdinalIgnoreCase) }).Count) {
            Write-Host "[KEEP-ACTIVE-ROOT] $($item.FullName)"; continue
        }
        Read-PinnedBlake3 $item.FullName $record.blake3
        # Out-of-band pins protect against generic JSON self-attestation.
        # However they cannot establish a live deletion lease or exact native
        # deletion safety. This is evidence-only and never a removal proposal.
        Write-Host "[HOLD-EXACT-RETIREMENT-EVIDENCE] $($item.FullName): matching receipts; native held deletion qualification unavailable"
    }
} finally { $toolHold.Dispose() }
Write-Host '=== Summary: removedDirs=0 removedFiles=0; evidence planner only, no mutation ==='
