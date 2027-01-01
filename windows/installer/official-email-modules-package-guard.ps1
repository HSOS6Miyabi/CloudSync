# Explicit ordinary machine-package input only. Never edit the source checkout,
# invoke npm or infer official module admission from a directory name.
# SHA-256 here is specified by the external offline restore receipt and
# tar-member manifests. These pins do not describe the CloudSync installer.
function Get-OfficialEmailHash([IO.Stream]$Stream) {
    $Stream.Position=0;$h=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($h.ComputeHash($Stream)).Replace('-','') } finally {$h.Dispose();$Stream.Position=0}
}
function Hold-OfficialEmailFile([string]$Path,[string]$Sha,[long]$Bytes,$Leases) {
    $f=Assert-NormalPackageOrdinary $Path $false
    if($f.FullName-cne$Path-or$Sha-cnotmatch'^[0-9A-F]{64}$'-or$Bytes-lt0-or$f.Length-ne$Bytes){throw 'Official email module file pin differs'}
    $h=[IO.File]::Open($Path,'Open','Read','Read')
    try{if($h.Length-ne$Bytes-or(Get-OfficialEmailHash $h)-cne$Sha){throw 'Official email module held digest differs'};$Leases.Add($h);return $h}catch{$h.Dispose();throw}
}
function Read-OfficialEmailJson([string]$Path,[string]$Sha,[long]$Limit,$Leases) {
    $f=Assert-NormalPackageOrdinary $Path $false
    if($f.Length-le0-or$f.Length-gt$Limit){throw 'Official email receipt extent'}
    $h=Hold-OfficialEmailFile $f.FullName $Sha $f.Length $Leases
    $reader=[IO.StreamReader]::new($h,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
    try{$text=$reader.ReadToEnd();return ($text|ConvertFrom-Json -AsHashtable -Depth 32)}finally{$reader.Dispose();$h.Position=0}
}
function Assert-OfficialEmailRelative([string]$Relative) {
    if(!$Relative-or$Relative.Length-gt1024-or[IO.Path]::IsPathRooted($Relative)-or$Relative.Contains('\')){throw 'Official email relative name'}
    foreach($part in $Relative.Split('/')){
        if(!$part-or$part-in@('.','..')-or$part.EndsWith('.')-or$part.EndsWith(' ')-or$part-match'[\x00-\x1f<>:"\\|?*]'){throw 'Official email relative component'}
    }
}
function Assert-OfficialEmailCensus([string]$Root,$Files,$Directories) {
    $stack=[Collections.Generic.Stack[string]]::new();$stack.Push($Root)
    $seenF=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenD=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    while($stack.Count){
        $parent=$stack.Pop();$null=Assert-NormalPackageOrdinary $parent $true
        foreach($entry in Get-ChildItem -LiteralPath $parent -Force){
            if($entry.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'Linked official email module entry'}
            $rel=$entry.FullName.Substring($Root.Length+1).Replace('\','/');Assert-OfficialEmailRelative $rel
            if($entry.PSIsContainer){if(!$Directories.Contains($rel)-or!$seenD.Add($rel)){throw 'Unexpected official email module directory'};$stack.Push($entry.FullName)}
            else{if(!$Files.ContainsKey($rel)-or!$seenF.Add($rel)-or$entry.Length-ne$Files[$rel].bytes){throw 'Unexpected official email module file'}}
        }
    }
    if($seenF.Count-ne$Files.Count-or$seenD.Count-ne$Directories.Count){throw 'Official email module census incomplete'}
}
function Open-QualifiedOfficialEmailModules([string]$Root,[string]$Manifest,[string]$ManifestSha,[string]$RestoreReceipt,[string]$RestoreSha,[string]$EmailHelper) {
    if($PSVersionTable.PSVersion.Major-lt7){throw 'Explicit official email modules require PowerShell 7'}
    $leases=[Collections.Generic.List[IO.Stream]]::new();$ok=$false
    try{
        $r=(Assert-NormalPackageOrdinary $Root $true).FullName
        if($r-cne$Root-or$r.EndsWith('\')-or[IO.Path]::GetFileName($r)-cne'node_modules'){throw 'Exact external module directory required'}
        $checkoutModules=Join-Path (Assert-NormalPackageOrdinary $EmailHelper $true).FullName 'node_modules'
        if($r-ieq$checkoutModules-or$r.StartsWith($checkoutModules+'\',[StringComparison]::OrdinalIgnoreCase)-or$checkoutModules.StartsWith($r+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'External modules may not overlap the checkout module directory'}
        $m=Read-OfficialEmailJson $Manifest $ManifestSha 4MB $leases
        $a=Read-OfficialEmailJson $RestoreReceipt $RestoreSha 1MB $leases
        if($m.source-cnotmatch'^[0-9a-f]{40}$'-or$m.tree-cnotmatch'^[0-9a-f]{40}$'-or$m.source-cne$a.source-or$m.tree-cne$a.tree-or$m.sourceMutated-ne$false-or$m.packageBuilt-ne$false-or$m.installerBuilt-ne$false-or$m.releaseQualified-ne$false-or!$a.actualRestore-or!$a.offline-or!$a.ignoreScripts-or$a.lockChanged-ne$false-or$a.sourceMutation-ne$false-or$a.systemInstall-ne$false-or$a.productLaunched-ne$false){throw 'Official offline restore scope invalid'}
        if($r-cne(Join-Path (Assert-NormalPackageOrdinary $m.snapshot $true).FullName 'tools\wps-email-login\node_modules')){throw 'External module root differs from qualified projection'}
        if($m.rows.Count-ne$m.allFiles-or$m.moduleFiles-lt1-or$m.moduleFiles-gt10000-or$m.moduleBytes-lt1-or$m.moduleBytes-gt2GB-or$a.packages.Count-lt1-or$a.packages.Count-gt128-or$a.steps.Count-ne($a.packages.Count+1)-or$a.tarManifestPins.Count-ne$a.packages.Count){throw 'Official offline receipt bounds'}
        foreach($step in $a.steps){if(!$step.natural-or$step.exit-ne0-or!$step.offline-or!$step.ignoreScripts-or$step.stderrTruncated-or$step.stdoutTruncated-or$step.stderrWriteFailed-or$step.stdoutWriteFailed){throw 'Nonqualified offline restore step'}}
        $lock=@($m.rows|Where-Object {$_.relative-ceq'tools/wps-email-login/package-lock.json' -and $_.origin-cin@('physical_checkout_git_raw_exact','physical_checkout_git_filtered_equivalent')})
        if($lock.Count-ne1-or$lock[0].actualPhysicalBytes-le0-or$lock[0].actualPhysicalBytes-gt1MB){throw 'Exact accepted lock row absent'}
        $null=Hold-OfficialEmailFile (Join-Path $EmailHelper 'package-lock.json') $lock[0].actualSourceSha256 $lock[0].actualPhysicalBytes $leases
        $restorePath=(Assert-NormalPackageOrdinary $a.restore $true).FullName
        $null=Hold-OfficialEmailFile (Join-Path $restorePath 'package-lock.json') $lock[0].actualSourceSha256 $lock[0].actualPhysicalBytes $leases
        $map=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
        $dirs=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $packages=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach($p in $a.packages){if(!$p.allRawMemberPinsMatch-or$p.name-notmatch'^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+$'-or$p.version-notmatch'^[A-Za-z0-9.+-]+$'-or$p.files-lt1-or$p.bytes-lt1){throw 'Official package receipt row invalid'};$packages.Add($p.name,@{version=$p.version;files=[long]$p.files;bytes=[long]$p.bytes;seen=0L;seenBytes=0L})}
        $prefix='tools/wps-email-login/node_modules/';$total=0L
        foreach($row in $m.rows){
            if($row.origin-cne'verified_official_offline_restore_member'){continue}
            if(!$row.relative.StartsWith($prefix,[StringComparison]::Ordinal)-or!$packages.ContainsKey($row.package)){throw 'Unknown official package manifest row'}
            $rel=$row.relative.Substring($prefix.Length);Assert-OfficialEmailRelative $rel
            $pack=$packages[$row.package]
            if($row.version-cne$pack.version-or!$rel.StartsWith($row.package+'/',[StringComparison]::Ordinal)-or$row.actualPhysicalBytes-lt0-or$row.actualPhysicalBytes-gt2GB-$total-or$row.destination.sha256-cne$row.actualSourceSha256-or$row.destination.bytes-ne$row.actualPhysicalBytes){throw 'Official package member metadata differs'}
            $file=Join-Path $r $rel.Replace('/','\');if($row.destination.path-cne$file){throw 'Official package member projection differs'}
            $h=Hold-OfficialEmailFile $file $row.actualSourceSha256 $row.actualPhysicalBytes $leases
            $map.Add($rel,@{relative=$rel;path=$file;sha256=$row.actualSourceSha256;bytes=[long]$row.actualPhysicalBytes;handle=$h})
            $parts=$rel.Split('/');for($z=1;$z-lt$parts.Count;$z++){[void]$dirs.Add(($parts[0..($z-1)]-join'/'))}
            $total+=[long]$row.actualPhysicalBytes;$pack.seen++;$pack.seenBytes+=[long]$row.actualPhysicalBytes
        }
        if($map.Count-ne$m.moduleFiles-or$total-ne$m.moduleBytes){throw 'Official package manifest extent differs'}
        foreach($p in $packages.Values){if($p.seen-ne$p.files-or$p.seenBytes-ne$p.bytes){throw 'Official package receipt census mismatch'}}
        # Rehash each actual tar-member manifest against external receipt; exact
        # package/member map must match the independently qualified raw archive.
        $tarSeen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($pin in $a.tarManifestPins){
            $f=Assert-NormalPackageOrdinary $pin.path $false;if($f.Length-ne$pin.bytes){throw 'Tar member manifest extent'}
            $tar=Read-OfficialEmailJson $f.FullName $pin.sha256 4MB $leases;$name=$tar.row.name
            if(!$packages.ContainsKey($name)-or$tar.row.version-cne$packages[$name].version-or$tar.files-ne$packages[$name].files-or$tar.bytes-ne$packages[$name].bytes){throw 'Tar package receipt mismatch'}
            foreach($member in $tar.members){if($member.kind-cne'file'){continue};if(!$member.path.StartsWith('package/',[StringComparison]::Ordinal)){throw 'Tar member path'};$rel=$name+'/'+$member.path.Substring(8);Assert-OfficialEmailRelative $rel
                if(!$map.ContainsKey($rel)-or!$tarSeen.Add($rel)-or$map[$rel].relative-cne$rel-or$map[$rel].bytes-ne$member.bytes-or$map[$rel].sha256-cne$member.sha256){throw 'Official member differs from raw archive manifest'}}
        }
        if($tarSeen.Count-ne$map.Count){throw 'Missing raw archive member'}
        Assert-OfficialEmailCensus $r $map $dirs
        $ok=$true;return @{root=$r;rows=$map;directories=$dirs;leases=$leases}
    }finally{if(!$ok){foreach($h in $leases){$h.Dispose()}}}
}
function Close-QualifiedOfficialEmailModules($Qualified){if($Qualified){foreach($h in $Qualified.leases){$h.Dispose()}}}
function Copy-QualifiedOfficialEmailModules($Qualified,[string]$Destination,[string[]]$Exclude) {
    Assert-OfficialEmailCensus $Qualified.root $Qualified.rows $Qualified.directories
    $selected=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $dirs=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($rel in $Qualified.rows.Keys){
        $drop=$false;foreach($x in $Exclude){if($rel.StartsWith($x+'/',[StringComparison]::OrdinalIgnoreCase)){$drop=$true;break}}
        if($drop){continue};$selected.Add($rel,$Qualified.rows[$rel]);$parts=$rel.Split('/');for($z=1;$z-lt$parts.Count;$z++){[void]$dirs.Add(($parts[0..($z-1)]-join'/'))}
    }
    [void](New-NormalPackageDirectory $Destination)
    foreach($d in @($dirs|Sort-Object { $_.Split('/').Count },{$_})){[void](New-NormalPackageDirectory (Join-Path $Destination $d.Replace('/','\')))}
    foreach($rel in $selected.Keys){
        $row=$selected[$rel];$null=Assert-NormalPackageOrdinary $row.path $false
        if($row.handle.Length-ne$row.bytes-or(Get-OfficialEmailHash $row.handle)-cne$row.sha256){throw 'Held official input drift'}
        $target=Join-Path $Destination $rel.Replace('/','\');Assert-NormalPackageAbsent $target
        $out=[IO.File]::Open($target,'CreateNew','Write','None');try{$row.handle.Position=0;$row.handle.CopyTo($out);$out.Flush($true);if($out.Length-ne$row.bytes){throw 'Official module copied extent differs'}}finally{$out.Dispose()}
        $verify=[IO.File]::Open($target,'Open','Read','Read');try{if($verify.Length-ne$row.bytes-or(Get-OfficialEmailHash $verify)-cne$row.sha256){throw 'Official module staged digest differs'}}finally{$verify.Dispose()}
    }
    Assert-OfficialEmailCensus $Destination $selected $dirs
    Assert-OfficialEmailCensus $Qualified.root $Qualified.rows $Qualified.directories
}
