# Test-only synthetic generation manifests/byte fixtures. Never invokes Inno,
# loads a DLL, changes Windows runtime/registration, or touches Program Files.
# Run once in an empty explicitly owned synthetic directory.
param([Parameter(Mandatory=$true)][string]$Scope,[string]$RootGo='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition-ne'Desktop' -or $RootGo-cne'RUN_ONE_ROOT_CRT_DIAGNOSTIC_SYNTHETIC'){throw 'Exact Desktop synthetic test approval required'}
$base='D:\Users\azusa\CloudSync-resume-20261226'
if([IO.Path]::GetDirectoryName($Scope)-cne$base -or [IO.Path]::GetFileName($Scope)-cnotmatch'^owned-crt-diagnostic-[0-9a-f]{32}$'){throw 'Unexpected synthetic scope'}
function OrdinaryDirectory([string]$Path){
  if((Resolve-Path -LiteralPath $Path).ProviderPath-cne$Path){throw 'Noncanonical path'}
  for($d=Get-Item -LiteralPath $Path -Force;$null-ne$d;$d=$d.Parent){
    if($d-isnot[IO.DirectoryInfo] -or ($d.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Nonordinary directory'}
  }
}
OrdinaryDirectory $Scope
if(@(Get-ChildItem -LiteralPath $Scope -Force).Count-ne0){throw 'Fresh empty synthetic scope required'}
function FileHash([string]$Path){
  $f=[IO.File]::OpenRead($Path)
  try{$h=[Security.Cryptography.SHA256]::Create();try{[BitConverter]::ToString($h.ComputeHash($f)).Replace('-','')}finally{$h.Dispose()}}finally{$f.Dispose()}
}
function WriteNew([string]$Path,[byte[]]$Bytes){
  $f=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$f.Write($Bytes,0,$Bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
}
$validator=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\windows\installer\Validate-ShellGeneration.ps1'))
OrdinaryDirectory ([IO.Path]::GetDirectoryName($validator))
$vi=Get-Item -LiteralPath $validator -Force
if($vi-isnot[IO.FileInfo] -or ($vi.Attributes-band[IO.FileAttributes]::ReparsePoint) -or (FileHash $validator)-cne'274FDD1F406FEFCCBB12D0B60CFFA61AA01FCE1603B9A884F2266CF77314DB38'){throw 'Validator pin differs'}
$bytes=[Text.Encoding]::ASCII.GetBytes('abc')
$expected='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
$rows=@('CS-SHELL-GENERATION-1','arch=x64')
foreach($n in @('CloudSyncShell.dll','CloudSyncThumbnail.dll','CloudSyncShellHost.exe','vcruntime140.dll')){
  $rel=if($n-ceq'vcruntime140.dll'){"crt/$n"}else{$n}
  $rows+=($rel+[char]9+$n+[char]9+'3'+[char]9+$expected)
}
$manifest=Join-Path $Scope 'synthetic.manifest'
WriteNew $manifest ([Text.UTF8Encoding]::new($false).GetBytes(($rows-join[char]10)+[char]10))
$generation=(FileHash $manifest).ToLowerInvariant()
$exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
function InvokeCase([string]$Name,[string]$Expected){
  $app=Join-Path $Scope $Name;[void][IO.Directory]::CreateDirectory($app);OrdinaryDirectory $app
  $crt=Join-Path $app 'vcruntime140.dll';$held=$null;$before=$null
  switch($Name){
    'matching'{WriteNew $crt $bytes}
    'different-same-size'{WriteNew $crt ([Text.Encoding]::ASCII.GetBytes('xyz'))}
    'different-length'{WriteNew $crt ([Text.Encoding]::ASCII.GetBytes('different'))}
    'directory'{[void][IO.Directory]::CreateDirectory($crt)}
    'locked'{WriteNew $crt $bytes}
    'mixed-unknown'{
      WriteNew $crt ([Text.Encoding]::ASCII.GetBytes('xyz'))
      $g=Join-Path $app ('shell-generations\'+$generation)
      [void][IO.Directory]::CreateDirectory($g)
      WriteNew (Join-Path $g 'unknown.dll') ([Text.Encoding]::ASCII.GetBytes('unknown'))
    }
    'other-member-differs'{
      $g=Join-Path $app ('shell-generations\'+$generation)
      [void][IO.Directory]::CreateDirectory($g)
      WriteNew (Join-Path $g 'CloudSyncShell.dll') ([Text.Encoding]::ASCII.GetBytes('bad'))
    }
  }
  if(Test-Path -LiteralPath $crt -PathType Leaf){$before=FileHash $crt}
  if($Name-ceq'locked'){$held=[IO.File]::Open($crt,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)}
  $stdout=Join-Path $Scope ($Name+'.stdout');$stderr=Join-Path $Scope ($Name+'.stderr')
  try{
    $args=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"' + $validator + '"'),
      '-InstallDirectory',('"' + $app + '"'),'-Generation',$generation,'-ManifestPath',('"' + $manifest + '"'),'-Preflight','-Architecture','x64')
    $proc=Start-Process -FilePath $exe -ArgumentList $args -WorkingDirectory $Scope -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $proc.WaitForExit();$exitCode=$proc.ExitCode
  }finally{if($held){$held.Dispose()}}
  if($before -and (FileHash $crt)-cne$before){throw 'Synthetic existing bytes changed'}
  $line=@(Get-Content -LiteralPath $stdout | Where-Object {$_ -ceq 'CS_GENERATION_VERIFY_FAILURE phase=root_crt_member'}).Count
  switch($Expected){
    'ok'{if($exitCode-ne0){throw "$Name unexpected failure"}}
    'mismatch'{if($exitCode-ne23 -or $line-ne1){throw "$Name exact mismatch classification failed"}}
    'hold'{if($exitCode-eq0 -or $exitCode-eq23){throw "$Name uncertainty misclassified"}}
  }
  [Console]::WriteLine("ROOT_CRT_DIAGNOSTIC $Name exit=$exitCode")
}
InvokeCase 'absent' 'ok'
InvokeCase 'matching' 'ok'
InvokeCase 'different-same-size' 'mismatch'
InvokeCase 'different-length' 'mismatch'
InvokeCase 'directory' 'hold'
InvokeCase 'locked' 'hold'
InvokeCase 'other-member-differs' 'hold'
InvokeCase 'mixed-unknown' 'hold'
if((FileHash $manifest).ToLowerInvariant()-cne$generation){throw 'Manifest changed'}
[Console]::WriteLine('ROOT_CRT_DIAGNOSTIC_SYNTHETIC_PASS_8')
