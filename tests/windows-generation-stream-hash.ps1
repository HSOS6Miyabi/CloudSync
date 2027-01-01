# Windows PowerShell Desktop 5.1 synthetic test only. Never invokes the
# generation validator main body, Inno, ACL/registry, or a real install path.
param([Parameter(Mandatory=$true)][string]$Scope,[string]$RootGo='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if($PSVersionTable.PSEdition-ne'Desktop' -or $RootGo-cne'RUN_ONE_GENERATION_STREAM_HASH_SYNTHETIC'){throw 'Exact Desktop synthetic test approval required'}
$base='D:\Users\azusa\CloudSync-resume-20261226'
if([IO.Path]::GetDirectoryName($Scope)-cne$base -or [IO.Path]::GetFileName($Scope)-cnotmatch'^owned-generation-hash-[0-9a-f]{32}$'){throw 'Unexpected synthetic scope'}
function Assert-OrdinaryDir([string]$Path){
 if((Resolve-Path -LiteralPath $Path).ProviderPath-cne$Path){throw 'Noncanonical directory'}
 for($d=Get-Item -LiteralPath $Path -Force;$null-ne$d;$d=$d.Parent){
  if($d-isnot[IO.DirectoryInfo] -or ($d.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Nonordinary directory'}
 }
}
Assert-OrdinaryDir $Scope
if(@(Get-ChildItem -LiteralPath $Scope -Force).Count-ne0){throw 'Fresh empty synthetic scope required'}
# Only load the shared adapter. Pin its bytes independently before dot-sourcing.
. (Join-Path $PSScriptRoot '../scripts/Get-ReleaseBlake3.ps1')
$installer=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../windows/installer'))
Assert-OrdinaryDir $installer
$scripts=@(
 @{relative='Validate-ShellGeneration.ps1';bytes=7671;blake3='B70EEB69EC21DD4BA18456B635FAD5D16532305719BE7EEC18A3947F4ABC695D'},
 @{relative='InstallerBlake3.ps1';bytes=3550;blake3='453AD556AC02924BB293D4CE1BFD67F1DE360EC77C43750DA4ADDCA7A6406EFF'}
)
foreach($spec in $scripts){
 $file=Get-Item -LiteralPath (Join-Path $installer $spec.relative) -Force
 if($file-isnot[IO.FileInfo] -or ($file.Attributes-band[IO.FileAttributes]::ReparsePoint) -or $file.Length-ne$spec.bytes){throw 'Exact ordinary source required'}
 if((Get-ReleaseBlake3 -LiteralPath $file.FullName)-ine$spec.blake3){throw 'Exact source BLAKE3 pin differs'}
 $tokens=$null;$errors=$null
 $null=[System.Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'Source parse failed'}
}
. (Join-Path $installer 'InstallerBlake3.ps1')
$large=[Array]::CreateInstance([byte],1000000)
for($i=0;$i-lt$large.Length;$i++){$large[$i]=97}
$cases=@(
 @{name='empty.bin';data=[byte[]]@();expected='AF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262'},
 @{name='literal[abc].bin';data=[Text.Encoding]::ASCII.GetBytes('abc');expected='6437B3AC38465133FFB63B75273A8DB548C558465D79DB03FD359C6CD5BD9D85'},
 @{name='million-a.bin';data=$large;expected='616F575A1B58D4C9797D4217B9730AE5E6EB319D76EDEF6549B46F4EFE31FF8B'}
)
foreach($case in $cases){
 $path=Join-Path $Scope $case.name
 $f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$f.Write($case.data,0,$case.data.Length);$f.Flush($true)}finally{$f.Dispose()}
 if((Get-InstallerBlake3 -Path $path)-cne$case.expected){throw 'Synthetic BLAKE3 mismatch'}
 # A subsequent exclusive read proves the successful helper released its file.
 $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
 try{if($f.Length-ne$case.data.Length){throw 'Synthetic length changed'}}finally{$f.Dispose()}
}
$refused=$false
try{$null=Get-InstallerBlake3 -Path (Join-Path $Scope 'absent.bin')}catch{$refused=$true}
if(!$refused -or @(Get-ChildItem -LiteralPath $Scope -Force).Count-ne3){throw 'Missing-file refusal or membership differs'}
[Console]::WriteLine('GENERATION_STREAM_HASH_SYNTHETIC_PASS_4')