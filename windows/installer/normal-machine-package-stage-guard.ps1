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
    Assert-NormalPackageAbsent (Join-Path $o "$SetupLeaf.sha256")
    [void](New-NormalPackageDirectory $stage)
    [void](New-NormalPackageDirectory (Join-Path $stage 'crt'))
}
function Copy-NormalPackageFile([string]$Source,[string]$Destination) {
    $src=Assert-NormalPackageOrdinary $Source $false
    Assert-NormalPackageAbsent $Destination
    $input=[IO.File]::Open($src.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $out=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$input.CopyTo($out);if($input.Length -ne $out.Length){throw 'Normal package copy length mismatch'};$out.Flush($true)}finally{$out.Dispose()}
    } finally{$input.Dispose()}
    [void](Assert-NormalPackageOrdinary $Destination $false)
}
function Copy-NormalPackageTree([string]$Source,[string]$Destination,[string[]]$Exclude=@()) {
    # Exclusions are exact path prefixes relative to Source, compared only
    # case-insensitively on Windows, never wildcard/substring. No deletion.
    [void](Assert-NormalPackageOrdinary $Source $true)
    foreach($k in $Exclude){if($k -notmatch '^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$' -or $k.Split('/') -contains '.' -or $k.Split('/') -contains '..'){throw 'Invalid exact exclusion'}}
    [void](New-NormalPackageDirectory $Destination)
    function Copy-Children([string]$From,[string]$To,[string]$Relative) {
        foreach($i in Get-ChildItem -LiteralPath $From -Force -ErrorAction Stop){
            # Reject a link even if an excluded branch would otherwise skip
            # it. Never descend into or delete a reparse-point target.
            if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked package tree entry'}
            $rel=if($Relative){"$Relative/$($i.Name)"}else{$i.Name}
            if($Exclude -icontains $rel){if(!$i.PSIsContainer){throw 'Excluded runtime branch is not a directory'};continue}
            $target=Join-Path $To $i.Name
            if($i.PSIsContainer){[void](Assert-NormalPackageOrdinary $i.FullName $true);[void](New-NormalPackageDirectory $target);Copy-Children $i.FullName $target $rel}
            else{Copy-NormalPackageFile $i.FullName $target}
        }
    }
    Copy-Children $Source $Destination ''
}
