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
# Read back the exact fixture framing before any child. This is not an
# installed runtime or a PE file.
$actualRows=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($manifest)).Split([char]10)
if($actualRows.Count-ne7 -or $actualRows[0]-cne'CS-SHELL-GENERATION-1' -or $actualRows[1]-cne'arch=x64' -or $actualRows[-1]-cne''){throw 'Synthetic manifest framing differs'}
for($i=0;$i-lt$rows.Count;$i++){if($actualRows[$i]-cne$rows[$i]){throw 'Synthetic manifest row differs'}}
$exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
# Keep the exact child handle from Process.Start until natural terminal
# evidence is recorded. In Windows PowerShell 5.1 the previous Start-Process
# wrapper did not preserve independent raw exit/birth evidence.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CrtDiagnosticProcessIdentity {
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
}
"@
function SaveReceipt([string]$Path,$Value){
  WriteNew $Path ([Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 6)))
}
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
  $proc=[Diagnostics.Process]::new();$outFile=$null;$errFile=$null
  try{
    foreach($literal in @($validator,$app,$manifest)){if($literal.Contains('"') -or $literal.EndsWith('\')){throw 'Unexpected fixture argument form'}}
    $arguments=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"' + $validator + '"'),
      '-InstallDirectory',('"' + $app + '"'),'-Generation',$generation,'-ManifestPath',('"' + $manifest + '"'),'-Preflight','-Architecture','x64')
    $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments=$arguments-join' ';$si.WorkingDirectory=$Scope
    $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    $proc.StartInfo=$si
    $outFile=[IO.File]::Open($stdout,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    $errFile=[IO.File]::Open($stderr,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    if(!$proc.Start()){throw 'Synthetic validator child did not start'}
    $childId=$proc.Id;$handle=$proc.Handle
    $birth=0L;$notUsed1=0L;$notUsed2=0L;$notUsed3=0L
    if($handle-eq[IntPtr]::Zero -or ![CrtDiagnosticProcessIdentity]::GetProcessTimes($handle,[ref]$birth,[ref]$notUsed1,[ref]$notUsed2,[ref]$notUsed3) -or $birth-le0){throw 'Synthetic validator held identity unavailable'}
    SaveReceipt (Join-Path $Scope ($Name+'.start.json')) @{pid=$childId;birthFileTimeUtc=$birth;heldHandle=$true;arguments=$arguments;manifestSha=$generation;validatorSha=FileHash $validator;exeSha=FileHash $exe;expected=$Expected}
    $readOut=$proc.StandardOutput.BaseStream.CopyToAsync($outFile)
    $readErr=$proc.StandardError.BaseStream.CopyToAsync($errFile)
    $proc.WaitForExit()
    [void]$readOut.GetAwaiter().GetResult();[void]$readErr.GetAwaiter().GetResult()
    $outFile.Dispose();$outFile=$null;$errFile.Dispose();$errFile=$null
    $birthAgain=0L;$terminalTime=0L;$kernel=0L;$user=0L;$nativeCode=[uint32]0
    if(![CrtDiagnosticProcessIdentity]::GetProcessTimes($handle,[ref]$birthAgain,[ref]$terminalTime,[ref]$kernel,[ref]$user) -or
       ![CrtDiagnosticProcessIdentity]::GetExitCodeProcess($handle,[ref]$nativeCode) -or $birthAgain-ne$birth -or $terminalTime-lt$birth -or !$proc.HasExited){throw 'Synthetic validator natural terminal identity unavailable'}
    $exitCode=$nativeCode
    SaveReceipt (Join-Path $Scope ($Name+'.terminal.json')) @{pid=$childId;birthFileTimeUtc=$birth;terminalFileTimeUtc=$terminalTime;heldHandle=$true;natural=$true;exit=$exitCode;expected=$Expected;stdout=@{bytes=(Get-Item -LiteralPath $stdout).Length;sha=FileHash $stdout};stderr=@{bytes=(Get-Item -LiteralPath $stderr).Length;sha=FileHash $stderr}}
  }finally{
    if($outFile){$outFile.Dispose()};if($errFile){$errFile.Dispose()};$proc.Dispose()
    if($held){$held.Dispose()}
  }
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
