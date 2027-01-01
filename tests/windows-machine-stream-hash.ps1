# Windows PowerShell Desktop 5.1 synthetic test only. Never invokes the
# machine registration helper main bodies, Inno, ACL/registry, or a real install path.
param([Parameter(Mandatory=$true)][string]$Scope,[string]$RootGo='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if($PSVersionTable.PSEdition-ne'Desktop' -or $RootGo-cne'RUN_ONE_MACHINE_STREAM_HASH_SYNTHETIC'){throw 'Exact Desktop synthetic test approval required'}
$base='D:\Users\azusa\CloudSync-resume-20261226'
if([IO.Path]::GetDirectoryName($Scope)-cne$base -or [IO.Path]::GetFileName($Scope)-cnotmatch'^owned-machine-hash-[0-9a-f]{32}$'){throw 'Unexpected synthetic scope'}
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
 @{relative='register-shell-machine.ps1';bytes=17694;blake3='3208C384F5447EC875C7786CE3E5DA1E30D8E9C01DD1DD79698C47139D4B72D5'},
 @{relative='Initialize-MachineRegistration.ps1';bytes=42827;blake3='26BC0F7FF0325681C4AB046DF6DEE8428962FD49C79C168ACE4DCC7BBFF24FCC'},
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
 foreach($helper in 'Get-InstallerBlake3','Get-OwnedGenerationHash'){
  if((& $helper -Path $path)-cne$case.expected){throw 'Synthetic BLAKE3 mismatch'}
 # A subsequent exclusive read proves the successful helper released its file.
 $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
  try{if($f.Length-ne$case.data.Length){throw 'Synthetic length changed'}}finally{$f.Dispose()}
 }
}
foreach($helper in 'Get-InstallerBlake3','Get-OwnedGenerationHash'){
 $refused=$false
 try{$null=& $helper -Path (Join-Path $Scope 'absent.bin')}catch{$refused=$true}
 if(!$refused -or @(Get-ChildItem -LiteralPath $Scope -Force).Count-ne3){throw 'Missing-file refusal or membership differs'}
}
[Console]::WriteLine('MACHINE_STREAM_HASH_SYNTHETIC_PASS_8')