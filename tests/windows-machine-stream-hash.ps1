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
$scripts=@(
 @{relative='register-shell-machine.ps1';helper='Get-MachineShellFileSha256';bytes=16766;sha='D174623D9025A61631F7BC06AB86060AEA9FB93D776D58073CC2FC91CB3ED473'},
 @{relative='Initialize-MachineRegistration.ps1';helper='Get-MachineRegistrationFileSha256';bytes=42948;sha='F1DC30F931EE40C910D3743D25A8821FAE2695D15F2F1021D3A31C6E3906DF46'}
)
foreach($spec in $scripts){
 $script=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot ('..\windows\installer\'+$spec.relative)))
 Assert-OrdinaryDir ([IO.Path]::GetDirectoryName($script))
 $vi=Get-Item -LiteralPath $script -Force
 if($vi-isnot[IO.FileInfo] -or ($vi.Attributes-band[IO.FileAttributes]::ReparsePoint) -or $vi.Length-ne$spec.bytes){throw 'Exact machine source required'}
 $source=[IO.File]::ReadAllBytes($script)
 $pin=[Security.Cryptography.SHA256]::Create()
 try{$hex=[BitConverter]::ToString($pin.ComputeHash($source)).Replace('-','')}finally{$pin.Dispose()}
 if($hex-cne$spec.sha){throw 'Exact machine source pin differs'}
 $tokens=$null;$errors=$null
 $ast=[System.Management.Automation.Language.Parser]::ParseInput([Text.UTF8Encoding]::new($false,$true).GetString($source),[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'Machine source parse failed'}
 $nodes=@($ast.FindAll({param($n)$n-is[System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name-ceq$spec.helper},$true))
 if($nodes.Count-ne1){throw 'Exact helper missing'}
 $expected=@"
function $($spec.helper)([string]`$Path){
  `$stream=[IO.File]::OpenRead(`$Path)
  try {
    `$sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString(`$sha.ComputeHash(`$stream)).Replace('-','') }
    finally { `$sha.Dispose() }
  } finally { `$stream.Dispose() }
}
"@
 $body=$nodes[0].Extent.Text
 if($body.Replace("`r`n","`n")-cne$expected.Replace("`r`n","`n")){throw 'Exact helper source differs'}
 . ([ScriptBlock]::Create($body))
}
$large=[Array]::CreateInstance([byte],1000000)
for($i=0;$i-lt$large.Length;$i++){$large[$i]=97}
$cases=@(
 @{name='empty.bin';data=[byte[]]@();expected='E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'},
 @{name='literal[abc].bin';data=[Text.Encoding]::ASCII.GetBytes('abc');expected='BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'},
 @{name='million-a.bin';data=$large;expected='CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0'}
)
foreach($case in $cases){
 $path=Join-Path $Scope $case.name
 $f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$f.Write($case.data,0,$case.data.Length);$f.Flush($true)}finally{$f.Dispose()}
 foreach($spec in $scripts){
  if((& $spec.helper $path)-cne$case.expected){throw 'Synthetic SHA256 mismatch'}
 # A subsequent exclusive read proves the successful helper released its file.
 $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
  try{if($f.Length-ne$case.data.Length){throw 'Synthetic length changed'}}finally{$f.Dispose()}
 }
}
foreach($spec in $scripts){
 $refused=$false
 try{$null=& $spec.helper (Join-Path $Scope 'absent.bin')}catch{$refused=$true}
 if(!$refused -or @(Get-ChildItem -LiteralPath $Scope -Force).Count-ne3){throw 'Missing-file refusal or membership differs'}
}
[Console]::WriteLine('MACHINE_STREAM_HASH_SYNTHETIC_PASS_8')