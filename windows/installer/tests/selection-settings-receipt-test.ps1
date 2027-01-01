# Pure synthetic parser/PE metadata tests. No install, no product launch,
# no receipt writer and no real product artifacts or profile data.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'selection-settings-package-guard.ps1')
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'InstallerBlake3.ps1')
function HashBytes([byte[]]$Bytes){return (Get-InstallerBlake3 -InputObject $Bytes).ToLowerInvariant()}
function ReadClaim([string]$Raw,[string]$Arch='x64',[string]$OverrideDigest=''){
 $b=[Text.Encoding]::ASCII.GetBytes($Raw);$m=[IO.MemoryStream]::new($b,$false)
 try{return Read-SelectionSettingsPair $m $(if($OverrideDigest){$OverrideDigest}else{HashBytes $b}) $Arch}finally{$m.Dispose()}
}
function MustReject([scriptblock]$Call){$rejected=$false;try{$null=&$Call}catch{$rejected=$true};if(!$rejected){throw 'Unexpected accepted synthetic qualification'}}
$raw=(@('Schema=2','Complete=1','NormalPackage=1','DedicatedLaunchIsolation=1','Architecture=x64',('SourceHead='+'a'*40),('SourceTree='+'b'*40),('DesktopBlake3='+'1'*64),'DesktopBytes=64',('CompanionBlake3='+'2'*64),'CompanionBytes=64',('SettingsHostBlake3='+'3'*64),'SettingsHostBytes=64',('BootstrapBlake3='+'4'*64),'BootstrapBytes=64') -join "`n")+"`n"
$claim=ReadClaim $raw;if($claim.SourceHead-cne('a'*40)-or$claim.SettingsHostBlake3-cne('3'*64)){throw 'Valid synthetic pair mismatch'}
$legacy=$raw.Replace('Schema=2','Schema=1').Replace('Blake3','Sha256')
MustReject {ReadClaim $legacy}
$legacyBytes=[Text.Encoding]::ASCII.GetBytes($legacy)
$legacyStream=[IO.MemoryStream]::new($legacyBytes,$false)
try{
    $retired=Read-SelectionSettingsPair $legacyStream (HashBytes $legacyBytes) 'x64' -Retiring
    if($retired.Schema -cne '1' -or $retired.SettingsHostBlake3 -cne ('3'*64)){throw 'Legacy receipt retirement failed'}
}finally{$legacyStream.Dispose()}
MustReject {ReadClaim ($raw.Replace("`n","`r`n"))}
MustReject {ReadClaim ($raw.Replace('DedicatedLaunchIsolation=1','DedicatedLaunchIsolation=0'))}
MustReject {ReadClaim ($raw.Replace('SettingsHostBytes=64','SettingsHostBytes=064'))}
MustReject {ReadClaim ($raw.Replace(('SettingsHostBlake3='+'3'*64),('SettingsHostBlake3='+'1'*64)))}
MustReject {ReadClaim ($raw+"Unknown=1`n")}
MustReject {ReadClaim $raw 'arm64'}
MustReject {ReadClaim $raw 'x64' ('0'*64)}
# Synthetic metadata only. Never written or launched as an executable.
$bytes=New-Object byte[] 128
$bytes[0]=0x4d;$bytes[1]=0x5a;$bytes[60]=64;$bytes[64]=0x50;$bytes[65]=0x45;$bytes[68]=0x64;$bytes[69]=0x86;$bytes[86]=2
function CheckMetadata([byte[]]$Raw,[string]$Arch,[bool]$Dll){
 $m=[IO.MemoryStream]::new($Raw,$false)
 try{Assert-SelectionSettingsBinary $m (HashBytes $Raw) $Raw.Length $Arch $Dll}finally{$m.Dispose()}
}
CheckMetadata $bytes 'x64' $false
MustReject {CheckMetadata $bytes 'x64' $true}
MustReject {CheckMetadata $bytes 'arm64' $false}
$bytes[87]=0x20;CheckMetadata $bytes 'x64' $true
MustReject {CheckMetadata $bytes 'x64' $false}
'SELECTION_SETTINGS_SYNTHETIC_METADATA_TESTS_PASS'
