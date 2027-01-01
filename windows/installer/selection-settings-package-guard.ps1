# Optional externally qualified normal helper. Packaging never mints the
# DedicatedLaunchIsolation attestation from a source flag or fixture receipt.
function Read-SelectionSettingsPair([IO.Stream]$Stream,[string]$ExpectedDigest,[string]$Architecture,[switch]$Retiring) {
    if($ExpectedDigest -cnotmatch '^[0-9a-fA-F]{64}$' -or $Stream.Length -le 0 -or $Stream.Length -gt 2048){throw 'Selection qualification pin or extent invalid'}
    if((Get-InstallerBlake3 -InputObject $Stream)-ine$ExpectedDigest){throw 'Selection qualification receipt differs'}
    $Stream.Position=0;$buf=New-Object byte[] ([int]$Stream.Length);$offset=0
    while($offset-lt$buf.Length){$n=$Stream.Read($buf,$offset,$buf.Length-$offset);if($n-le0){throw 'Selection qualification short read'};$offset+=$n}
    if(@($buf|Where-Object {$_-ne10-and($_-lt32-or$_-gt126)}).Count){throw 'Selection receipt is not canonical ASCII LF'}
    $lines=[Text.Encoding]::ASCII.GetString($buf).Split([char]10)
    $keys=@('Schema','Complete','NormalPackage','DedicatedLaunchIsolation','Architecture','SourceHead','SourceTree','DesktopBlake3','DesktopBytes','CompanionBlake3','CompanionBytes','SettingsHostBlake3','SettingsHostBytes','BootstrapBlake3','BootstrapBytes')
    if($lines.Length-ne16-or$lines[15]-cne''){throw 'Selection receipt field count invalid'}
    # Legacy attestation can only retire an existing installation.
    $schema=if($Retiring -and $lines[0] -ceq 'Schema=1'){'1'}else{'2'}
    $r=@{};for($i=0;$i-lt$keys.Count;$i++){$key=$keys[$i];if($schema -ceq '1'){$key=$key.Replace('Blake3','Sha256')};if(!$lines[$i].StartsWith($key+'=',[StringComparison]::Ordinal)){throw 'Selection receipt field order invalid'};$r[$keys[$i]]=$lines[$i].Substring($keys[$i].Length+1)}
    if($r.Schema-cne$schema-or$r.Complete-cne'1'-or$r.NormalPackage-cne'1'-or$r.DedicatedLaunchIsolation-cne'1'-or$r.Architecture-cne$Architecture-or$r.SourceHead-cnotmatch'^[0-9a-f]{40}$'-or$r.SourceTree-cnotmatch'^[0-9a-f]{40}$'){throw 'Selection qualification source or intent invalid'}
    foreach($k in 'Desktop','Companion','SettingsHost','Bootstrap'){
        if($r[$k+'Blake3']-cnotmatch'^[0-9a-f]{64}$'-or$r[$k+'Bytes']-cnotmatch'^[1-9][0-9]{0,9}$'-or[long]$r[$k+'Bytes']-gt1GB){throw 'Selection qualification binary pin invalid'}
    }
    if(@($r.DesktopBlake3,$r.CompanionBlake3,$r.SettingsHostBlake3|Select-Object -Unique).Count-ne3){throw 'Selection host is not a distinct ordinary image'}
    return $r
}
function Assert-SelectionSettingsBinary([IO.Stream]$Stream,[string]$Digest,[long]$Bytes,[string]$Architecture,[bool]$Dll,[bool]$Legacy=$false){
    if($Stream.Length-ne$Bytes-or$Bytes-lt64){throw 'Selection artifact extent mismatch'}
    $Stream.Position=0
    $actual=if($Legacy){Get-LegacyInstallerDigest $Stream}else{Get-InstallerBlake3 -InputObject $Stream}
    if($actual-ine$Digest){throw 'Selection artifact hash mismatch'}
    $Stream.Position=0;$br=[IO.BinaryReader]::new($Stream,[Text.Encoding]::ASCII,$true)
    try{if($br.ReadUInt16()-ne0x5a4d){throw 'Selection artifact DOS header invalid'};$Stream.Position=60;$pe=$br.ReadInt32();if($pe-lt64-or$pe-gt1MB-or$pe+24-gt$Bytes){throw 'Selection PE offset invalid'};$Stream.Position=$pe;if($br.ReadUInt32()-ne0x4550){throw 'Selection PE signature invalid'};$machine=$br.ReadUInt16();$expected=if($Architecture-ceq'x64'){0x8664}else{0xaa64};$Stream.Position=$pe+22;$flags=$br.ReadUInt16();if($machine-ne$expected-or!($flags-band2)-or[bool]($flags-band0x2000)-ne$Dll){throw 'Selection PE architecture or role invalid'}}finally{$br.Dispose()}
}
function Get-QualifiedSelectionSettingsReceipt([string]$Path,[string]$Digest,[string]$Root,[string]$Architecture,[string]$Agent,[string]$Gui){
    $entry=Assert-NormalPackageOrdinary $Path $false;$f=[IO.File]::Open($entry.FullName,'Open','Read','Read')
    try{$r=Read-SelectionSettingsPair $f $Digest $Architecture}finally{$f.Dispose()}
    $head=(& git -C $Root rev-parse HEAD);if($LASTEXITCODE-ne0-or$head-cne$r.SourceHead){throw 'Selection receipt source HEAD mismatch'}
    $tree=(& git -C $Root rev-parse 'HEAD^{tree}');if($LASTEXITCODE-ne0-or$tree-cne$r.SourceTree){throw 'Selection receipt source tree mismatch'}
    & git -C $Root diff --quiet HEAD --;if($LASTEXITCODE-ne0){throw 'Selection receipt requires exact tracked source'}
    $paths=@{Desktop=(Join-Path $Gui 'CloudSyncDesktop.exe');Companion=$Agent;SettingsHost=(Join-Path $Gui 'CloudSyncSelectionSettings.exe');Bootstrap=(Join-Path $Gui 'Microsoft.WindowsAppRuntime.Bootstrap.dll')}
    foreach($k in 'Desktop','Companion','SettingsHost','Bootstrap'){$i=Assert-NormalPackageOrdinary $paths[$k] $false;$f=[IO.File]::Open($i.FullName,'Open','Read','Read');try{Assert-SelectionSettingsBinary $f $r[$k+'Blake3'] ([long]$r[$k+'Bytes']) $Architecture ($k-ceq'Bootstrap')}finally{$f.Dispose()}}
    return @{path=$entry.FullName;blake3=$Digest;pair=$r}
}
function Hold-SelectionSettingsStage($Qualified,[string]$Stage,[string]$ReceiptPath){
    $held=[Collections.Generic.List[IO.FileStream]]::new();$ok=$false
    try{
        $i=Assert-NormalPackageOrdinary $ReceiptPath $false;$f=[IO.File]::Open($i.FullName,'Open','Read','Read');$held.Add($f);$r=Read-SelectionSettingsPair $f $Qualified.blake3 $Qualified.pair.Architecture
        $names=@{Desktop='CloudSyncDesktop.exe';Companion='cloudsync.exe';SettingsHost='CloudSyncSelectionSettings.exe';Bootstrap='Microsoft.WindowsAppRuntime.Bootstrap.dll'}
        foreach($k in 'Desktop','Companion','SettingsHost','Bootstrap'){
            $i=Assert-NormalPackageOrdinary (Join-Path $Stage $names[$k]) $false;$f=[IO.File]::Open($i.FullName,'Open','Read','Read');$held.Add($f)
            Assert-SelectionSettingsBinary $f $r[$k+'Blake3'] ([long]$r[$k+'Bytes']) $r.Architecture ($k-ceq'Bootstrap')
        }
        $ok=$true;return $held.ToArray()
    }finally{if(!$ok){foreach($f in $held){$f.Dispose()}}}
}
