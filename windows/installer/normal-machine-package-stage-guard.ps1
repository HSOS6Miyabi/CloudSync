# Functions are intentionally limited to the ordinary unsigned/signed
# machine-package staging path. The isolated identity and signed Worker
# paths retain their own stronger ownership authorities.
function Get-NormalPackagePath([string]$Path) {
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw 'Absolute normal package path required' }
    $full=[IO.Path]::GetFullPath($Path)
    if ($full -notmatch '^[A-Za-z]:\\' -or $full -match '[. ](\\|$)') { throw 'Local canonical Windows path required' }
    return $full
}
function Assert-NormalPackageOrdinary([string]$Path,[bool]$Directory) {
    $full=Get-NormalPackagePath $Path
    $i=Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($i.PSIsContainer -ne $Directory) { throw 'Normal package path type mismatch' }
    for($p=$full;$p;$p=[IO.Path]::GetDirectoryName($p)){
        if([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint){throw 'Linked normal package path is not permitted'}
    }
    return $i
}
function Test-NormalPackageEntry([string]$Path) {
    $full=Get-NormalPackagePath $Path
    try { [void](Get-Item -LiteralPath $full -Force -ErrorAction Stop);return $true }
    catch [System.Management.Automation.ItemNotFoundException] { return $false }
}
function Assert-NormalPackageAbsent([string]$Path) {
    $full=Get-NormalPackagePath $Path
    [void](Assert-NormalPackageOrdinary (Split-Path -Parent $full) $true)
    if(Test-NormalPackageEntry $full){throw "Normal package path already exists; keep prior output: $full"}
}
function New-NormalPackageDirectory([string]$Path) {
    $full=Get-NormalPackagePath $Path
    Assert-NormalPackageAbsent $full
    # New-Item -Force is deliberately not used. A directory collision is HOLD.
    [void](New-Item -ItemType Directory -Path $full -ErrorAction Stop)
    return Assert-NormalPackageOrdinary $full $true
}
function Ensure-NormalPackageDirectory([string]$Path) {
    $full=Get-NormalPackagePath $Path
    if(Test-NormalPackageEntry $full){return Assert-NormalPackageOrdinary $full $true}
    $parent=Split-Path -Parent $full
    if(!$parent -or $parent -eq $full){throw 'Normal package parent absent'}
    [void](Ensure-NormalPackageDirectory $parent)
    return New-NormalPackageDirectory $full
}
function Resolve-NormalPackageStage([string]$Build,[string]$Requested) {
    $b=(Assert-NormalPackageOrdinary $Build $true).FullName.TrimEnd('\')
    $stage=if($Requested){Get-NormalPackagePath $Requested}else{Join-Path $b 'installer-stage'}
    # Preserve the normal default for CI and offer an explicit fresh sibling
    # for repeated packaging without deleting old stages or relocating inputs.
    if((Split-Path -Parent $stage) -ine $b -or [IO.Path]::GetFileName($stage) -cnotmatch '^installer-stage(?:-[A-Za-z0-9][A-Za-z0-9_-]{0,63})?$'){
        throw 'StageDirectory must be a fresh direct installer-stage[-suffix] directory under BuildDirectory'
    }
    return $stage
}
function Initialize-NormalPackageStage([string]$Build,[string]$Stage,[string]$Output,[string]$SetupLeaf) {
    $stage=Resolve-NormalPackageStage $Build $Stage
    $o=Get-NormalPackagePath $Output
    $s=$stage.TrimEnd('\');$o=$o.TrimEnd('\')
    if($s -ieq $o -or $s.StartsWith($o+'\',[StringComparison]::OrdinalIgnoreCase) -or $o.StartsWith($s+'\',[StringComparison]::OrdinalIgnoreCase)){
        throw 'Package stage and output must not overlap'
    }
    if($SetupLeaf -cnotmatch '^CloudSync-Setup-\d+\.\d+\.\d+-(x64|arm64)\.exe$'){throw 'Invalid setup filename'}
    Assert-NormalPackageAbsent $stage
    [void](Ensure-NormalPackageDirectory $o)
    Assert-NormalPackageAbsent (Join-Path $o $SetupLeaf)
    Assert-NormalPackageAbsent (Join-Path $o "$SetupLeaf.blake3")
    [void](New-NormalPackageDirectory $stage)
    [void](New-NormalPackageDirectory (Join-Path $stage 'crt'))
}
function Copy-NormalPackageFile([string]$Source,[string]$Destination,[ValidateRange(0,17179869184)][long]$MaxBytes=17179869184,[switch]$NoFsync,[switch]$SkipSourceAncestorCheck) {
    $src=if($SkipSourceAncestorCheck){Get-Item -LiteralPath $Source -Force -ErrorAction Stop}else{Assert-NormalPackageOrdinary $Source $false}
    if($src.PSIsContainer -or ($src.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Normal package source invalid'}
    Assert-NormalPackageAbsent $Destination
    $input=[IO.File]::Open($src.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if($input.Length -gt $MaxBytes){throw 'Normal package held source exceeds byte bound'}
        $out=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$input.CopyTo($out);if($input.Length -ne $out.Length){throw 'Normal package copy length mismatch'};if(-not $NoFsync){$out.Flush($true)}}finally{$out.Dispose()}
    } finally{$input.Dispose()}
    if(-not $NoFsync){[void](Assert-NormalPackageOrdinary $Destination $false)}
    else{
        $destItem=Get-Item -LiteralPath $Destination -Force -ErrorAction Stop
        if($destItem.PSIsContainer -or ($destItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Normal package destination invalid'}
    }
}
function Copy-NormalPackageTree(
    [string]$Source,[string]$Destination,[string[]]$Exclude=@(),
    [ValidateRange(1,64)][int]$DepthLimit=64,
    [ValidateRange(1,100000)][int]$EntryLimit=100000,
    [ValidateRange(1,17179869184)][long]$ByteLimit=17179869184
) {
    # Exclusions are exact path prefixes relative to Source, compared only
    # case-insensitively on Windows, never wildcard/substring. No deletion.
    $srcRoot=(Assert-NormalPackageOrdinary $Source $true).FullName
    foreach($k in $Exclude){if($k -notmatch '^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$' -or $k.Split('/') -contains '.' -or $k.Split('/') -contains '..'){throw 'Invalid exact exclusion'}}
    [void](New-NormalPackageDirectory $Destination)
    $budget=@{entries=0;bytes=[long]0}
    function Copy-Children([string]$From,[string]$To,[string]$Relative,[int]$Depth) {
        if($Depth -gt $DepthLimit){throw 'Normal package tree depth bound exceeded'}
        $iterator=[IO.Directory]::EnumerateFileSystemEntries($From).GetEnumerator()
        try { while($iterator.MoveNext()){
            $budget.entries++
            if($budget.entries -gt $EntryLimit){throw 'Normal package tree entry bound exceeded'}
            $i=Get-Item -LiteralPath $iterator.Current -Force -ErrorAction Stop
            # Reject a link even if an excluded branch would otherwise skip
            # it. Never descend into or delete a reparse-point target.
            if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked package tree entry'}
            $rel=if($Relative){"$Relative/$($i.Name)"}else{$i.Name}
            if($Exclude -icontains $rel){if(!$i.PSIsContainer){throw 'Excluded runtime branch is not a directory'};continue}
            $target=Join-Path $To $i.Name
            if($i.PSIsContainer){
                if($Depth -ge $DepthLimit){throw 'Normal package tree depth bound exceeded'}
                [void](New-Item -ItemType Directory -Path $target -ErrorAction Stop)
                Copy-Children $i.FullName $target $rel ($Depth+1)
            }else{
                if($i.Length -lt 0 -or $i.Length -gt $ByteLimit-$budget.bytes){throw 'Normal package tree byte bound exceeded'}
                Copy-NormalPackageFile $i.FullName $target ($ByteLimit-$budget.bytes) -NoFsync -SkipSourceAncestorCheck
                $budget.bytes+=$i.Length
            }
        }} finally{$iterator.Dispose()}
    }
    Copy-Children $srcRoot $Destination '' 0
}
