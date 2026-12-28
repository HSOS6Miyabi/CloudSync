# Pure synthetic parser/PE metadata tests. No install, no executable launch,
# no receipt writer and no real product artifacts or profile data.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'selection-settings-package-guard.ps1')
function HashBytes([byte[]]$Bytes){$h=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function ReadClaim([string]$Raw,[string]$Arch='x64',[string]$OverrideSha=''){
 $b=[Text.Encoding]::ASCII.GetBytes($Raw);$m=[IO.MemoryStream]::new($b,$false)
 try{return Read-SelectionSettingsPair $m $(if($OverrideSha){$OverrideSha}else{HashBytes $b}) $Arch}finally{$m.Dispose()}
}
function MustReject([scriptblock]$Call){$rejected=$false;try{$null=&$Call}catch{$rejected=$true};if(!$rejected){throw 'Unexpected accepted synthetic qualification'}}
$raw=(@('Schema=1','Complete=1','NormalPackage=1','DedicatedLaunchIsolation=1','Architecture=x64',('SourceHead='+'a'*40),('SourceTree='+'b'*40),('DesktopSha256='+'1'*64),'DesktopBytes=64',('CompanionSha256='+'2'*64),'CompanionBytes=64',('SettingsHostSha256='+'3'*64),'SettingsHostBytes=64',('BootstrapSha256='+'4'*64),'BootstrapBytes=64') -join "`n")+"`n"
$claim=ReadClaim $raw;if($claim.SourceHead-cne('a'*40)-or$claim.SettingsHostSha256-cne('3'*64)){throw 'Valid synthetic pair mismatch'}
MustReject {ReadClaim ($raw.Replace("`n","`r`n"))}
MustReject {ReadClaim ($raw.Replace('DedicatedLaunchIsolation=1','DedicatedLaunchIsolation=0'))}
MustReject {ReadClaim ($raw.Replace('SettingsHostBytes=64','SettingsHostBytes=064'))}
MustReject {ReadClaim ($raw.Replace(('SettingsHostSha256='+'3'*64),('SettingsHostSha256='+'1'*64)))}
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
