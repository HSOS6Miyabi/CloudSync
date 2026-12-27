#requires -Version 7.4
# Distinct N1 positive witness: actual installed normal client and writable
# normal server; first registration, live sync, disconnect/reconnect and
# running-provider detach. No old readonly/shared-workspace fixture replay.
[CmdletBinding()]param(
 [Parameter(Mandatory)][switch]$RunDisposableHosted,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$AgentSHA256,
 [Parameter(Mandatory)][string]$Observer,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ObserverSHA256,
 [Parameter(Mandatory)][string]$ServerController,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ControllerSHA256,
 [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
if(!$IsWindows-or!$RunDisposableHosted-or$env:GITHUB_ACTIONS-cne'true'-or$env:RUNNER_ENVIRONMENT-cne'github-hosted'-or$env:COMPUTERNAME-cne$ExpectedComputerName){throw 'Exact disposable hosted fixture only'}
function Ordinary([string]$Path,[bool]$Directory){
 if(![IO.Path]::IsPathFullyQualified($Path)){throw 'Absolute path required'}
 $i=Get-Item -LiteralPath $Path -Force
 if($i.PSIsContainer-ne$Directory -or ($i.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Unexpected nonordinary path'}
 return $i
}
function Pin([string]$Path,[string]$Expected){$f=Ordinary $Path $false;if((Get-FileHash -LiteralPath $f.FullName).Hash-ine$Expected){throw 'Exact image pin changed'};return $f.FullName}
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$agent=Pin (Join-Path $install 'cloudsync.exe') $AgentSHA256
$Observer=Pin $Observer $ObserverSHA256;$ServerController=Pin $ServerController $ControllerSHA256
if(@(Get-Process -Name cloudsync,CloudSyncDesktop -ErrorAction SilentlyContinue).Count){throw 'Existing product process; no test'}
if(Test-Path -LiteralPath $EvidenceDirectory){throw 'Fresh evidence root required'}
[void](Ordinary (Split-Path -Parent $EvidenceDirectory) $true);[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
$fixture=Join-Path (Ordinary $env:USERPROFILE $true).FullName ('cs-n1-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $fixture){throw 'Fresh fixture required'}
[void](New-Item -ItemType Directory -Path $fixture)
foreach($name in 'app','workspace','client-state','server','server-state'){[void](New-Item -ItemType Directory -Path (Join-Path $fixture $name))}
$root=Join-Path $fixture 'workspace';$state=Join-Path $fixture 'client-state';$remote=Join-Path $fixture 'server';$token='synthetic-native-n1-fixture-v1'
function Save([string]$Name,$Value){
 $p=Join-Path $EvidenceDirectory $Name;$f=[IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 8));$f.Write($b);$f.Flush($true)}finally{$f.Dispose()}
}
function Marker([string]$Path,[string]$Text){
 if(Test-Path -LiteralPath $Path){throw 'No marker overwrite/replay'}
 $tmp=$Path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
 $f=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$b=[Text.Encoding]::ASCII.GetBytes($Text);$f.Write($b);$f.Flush($true)}finally{$f.Dispose()}
 [IO.File]::Move($tmp,$Path,$false)
}
function SyntheticEnvironment($Start){
 $Start.Environment.Clear()
 foreach($name in 'SystemRoot','WINDIR','SystemDrive','ProgramFiles','ProgramFiles(x86)','ProgramW6432','CommonProgramFiles','ProgramData','ALLUSERSPROFILE','OS','PROCESSOR_ARCHITECTURE','COMSPEC'){ $v=[Environment]::GetEnvironmentVariable($name);if($v){$Start.Environment[$name]=$v}}
 $Start.Environment['PATH']=Join-Path ([Environment]::GetFolderPath('Windows')) 'System32'
 foreach($name in 'TEMP','TMP','HOME','USERPROFILE'){$Start.Environment[$name]=$fixture}
 foreach($name in 'APPDATA','LOCALAPPDATA'){$Start.Environment[$name]=Join-Path $fixture 'app'}
 $Start.Environment['CLOUDSYNC_TOKEN']=$token;$Start.Environment['CLOUDSYNC_USN_ACCESS']='off'
 $Start.Environment['GITHUB_ACTIONS']='true';$Start.Environment['RUNNER_ENVIRONMENT']='github-hosted'
}
function Start-Own([string]$Exe,[string]$Expected,[string[]]$Arguments,[string]$Label){
 [void](Pin $Exe $Expected)
 $start=[Diagnostics.ProcessStartInfo]::new($Exe);$start.WorkingDirectory=$fixture;$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 SyntheticEnvironment $start;foreach($a in $Arguments){$start.ArgumentList.Add($a)}
 $outFile=Join-Path $EvidenceDirectory "$Label.stdout";$errFile=Join-Path $EvidenceDirectory "$Label.stderr"
 $out=[IO.File]::Open($outFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$err=[IO.File]::Open($errFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 $proc=[Diagnostics.Process]::new();$proc.StartInfo=$start
 try{if(!$proc.Start()){throw 'Owned child start failed'};$null=$proc.Handle;$birth=$proc.StartTime.ToUniversalTime().ToFileTimeUtc();$ot=$proc.StandardOutput.BaseStream.CopyToAsync($out);$et=$proc.StandardError.BaseStream.CopyToAsync($err)}
 catch{$out.Dispose();$err.Dispose();$proc.Dispose();throw}
 return [pscustomobject]@{Process=$proc;Birth=$birth;Image=$Exe;Label=$Label;Out=$out;Err=$err;OutTask=$ot;ErrTask=$et;OutFile=$outFile;ErrFile=$errFile;Final=$false}
}
function Live($child){
 if($child.Process.HasExited){[void](Finish $child 0);throw "Unexpected owned child terminal zero: $($child.Label)"}
 if($child.Process.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$child.Birth -or $child.Process.MainModule.FileName-ine$child.Image){throw 'Owned process identity changed'}
}
function Finish($child,[int]$Seconds){
 if($child.Final){throw 'Terminal replay refused'}
 if(!$child.Process.WaitForExit($Seconds*1000)){Save "$($child.Label)-hold.json" @{pid=$child.Process.Id;birth=[string]$child.Birth;natural=$false;noForce=$true};throw 'Owned deadline; preserve'}
 if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($child.OutTask,$child.ErrTask),5000)){throw 'Owned stream drain unavailable'}
 $child.Out.Flush($true);$child.Err.Flush($true);$child.Out.Dispose();$child.Err.Dispose();$child.Final=$true
 $result=[ordered]@{pid=$child.Process.Id;birth=[string]$child.Birth;natural=$true;exit=$child.Process.ExitCode;stdoutSha=(Get-FileHash $child.OutFile).Hash;stderrSha=(Get-FileHash $child.ErrFile).Hash}
 Save "$($child.Label)-terminal.json" $result;$child.Process.Dispose()
 if($result.exit-ne0){throw "Owned child terminal nonzero: $($child.Label)"};return $result
}
function Census([string]$Label){
 $c=Start-Own $agent $AgentSHA256 @('machine-uninstall-census') $Label;[void](Finish $c 15)
 $j=Get-Content -LiteralPath $c.OutFile -Raw|ConvertFrom-Json -AsHashtable
 if($j.status-cne'clear'-or$j.pending_owner_directories-ne0-or$j.shell_registrations-ne0-or!$j.known_processes_idle){throw 'Machine census not clear'}
 Save "$Label-result.json" $j
}
function ProfileStatus([string]$Label,[string]$Expected){
 $c=Start-Own $agent $AgentSHA256 @('workspace-retirement-status','--profile','native-n1-fixture') $Label;[void](Finish $c 15)
 $j=Get-Content -LiteralPath $c.OutFile -Raw|ConvertFrom-Json -AsHashtable
 if($j.Count-ne3-or$j.schema-ne1-or$j.profile-cne'native-n1-fixture'-or$j.status-cne$Expected){throw 'Actual profile status not qualified'}
 Save "$Label-result.json" $j
}
function Probe(){
 [void](Pin $Observer $ObserverSHA256)
 $lines=@(& $Observer $root);if($LASTEXITCODE-ne0-or$lines.Count-ne1){throw 'Native independent observer failed'}
 return ($lines[0]|ConvertFrom-Json -AsHashtable)
}
function Registered($p){return $p.byIdHr-eq0-and$p.byFolderHr-eq0-and$p.byIdFound-and$p.byFolderFound-and$p.byIdMatches-and$p.byFolderMatches-and$p.cfPathHr-eq0-and$p.cfHandleHr-eq0-and$p.cfPathOwned-and$p.cfHandleOwned-and$p.registryCode-eq0-and$p.registryMatches}
function SameRoot($a,$b){return $a.volume-eq$b.volume-and$a.physicalHigh-eq$b.physicalHigh-and$a.physicalLow-eq$b.physicalLow}
function WaitRegistered($child,[string]$Label,$prior){
 $clock=[Diagnostics.Stopwatch]::StartNew();$last=$null
 while($clock.Elapsed.TotalSeconds-lt30){Live $child;$last=Probe;if((Registered $last)-and(SameRoot $prior $last)){Save "$Label.json" $last;return $last};Start-Sleep -Milliseconds 500}
 if($last){Save "$Label-hold.json" $last};throw 'Actual dual positive readback unavailable'
}
function RequirePersisted($prior,[string]$Label){
 $p=Probe;if(!(Registered $p)-or!(SameRoot $prior $p)){Save "$Label-hold.json" $p;throw 'Disconnected registration persistence not verified'};Save "$Label.json" $p
}
function Bytes([string]$Path,[string]$Value){
 if(Test-Path -LiteralPath $Path){throw 'New independent fixture file required'}
 [IO.File]::WriteAllBytes($Path,[Text.UTF8Encoding]::new($false).GetBytes($Value))
 return (Get-FileHash -LiteralPath $Path).Hash
}
function WaitBytes($child,[string]$Path,[string]$Expected,[string]$Label){
 $clock=[Diagnostics.Stopwatch]::StartNew()
 while($clock.Elapsed.TotalSeconds-lt45){
  Live $child
  if(Test-Path -LiteralPath $Path -PathType Leaf){
   # Opening the remote-only placeholder here is the actual requested
   # hydration read, never used merely as a metadata observer.
   if((Get-FileHash -LiteralPath $Path).Hash-ceq$Expected){Save "$Label.json" @{sha256=$Expected;bytes=(Get-Item -LiteralPath $Path).Length;actualRead=$true};return}
  }
  Start-Sleep -Milliseconds 400
 }
 throw 'Actual writable peer/readback not verified'
}
try{
Census 'before-machine-census'
ProfileStatus 'before-profile' 'unregistered'
$initial=Probe
if($initial.byIdFound-or$initial.byFolderFound-or$initial.byIdHr-ne2147943568-or$initial.byFolderHr-ne2147943568-or($initial.attributes-band0x400)-or$initial.registryMatches-or$initial.registryCode-notin@(2,3)){throw 'Fresh ordinary WinRT root not independently absent'}
Save 'before-registration.json' $initial
$remoteFirst=Bytes (Join-Path $remote 'remote-first.bin') 'synthetic N1 initial independent remote bytes'
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start();try{$port=$listener.LocalEndpoint.Port}finally{$listener.Stop()}
$endpoint="http://127.0.0.1:$port"
$server=Start-Own $ServerController $ControllerSHA256 @($fixture,'server',[string]$port) 'server-controller'
$started=Join-Path $fixture 'server.started.json';$watch=[Diagnostics.Stopwatch]::StartNew()
while(!(Test-Path -LiteralPath $started)-and$watch.Elapsed.TotalSeconds-lt30){Live $server;Start-Sleep -Milliseconds 200}
if(!(Test-Path -LiteralPath $started)){throw 'Owned server start receipt absent'}
$s=Get-Content -LiteralPath (Ordinary $started $false).FullName -Raw|ConvertFrom-Json
if(!$s.privateConsole-or$s.pid-le0-or![long]$s.birth){throw 'Owned server receipt differs'}
$serverProc=[Diagnostics.Process]::GetProcessById($s.pid);$null=$serverProc.Handle
if($serverProc.StartTime.ToUniversalTime().ToFileTimeUtc()-ne[long]$s.birth-or$serverProc.MainModule.FileName-ine$agent){throw 'Installed normal server identity differs'}
Save 'server-ready-identity.json' @{pid=$s.pid;birth=$s.birth;actualInstalled=$true;sharedWorkspace=$false;loopback=$true}
$ready=$false;$watch=[Diagnostics.Stopwatch]::StartNew()
while(!$ready-and$watch.Elapsed.TotalSeconds-lt25){
 Live $server
 try{[void](Invoke-RestMethod "$endpoint/v1/snapshot" -Headers @{Authorization="Bearer $token"} -TimeoutSec 2 -MaximumRedirection 0);$ready=$true}catch{Start-Sleep -Milliseconds 300}
}
if(!$ready){throw 'Own authenticated writable server not ready'}
$clientArgs=@('client','--root',$root,'--state',$state,'--server',$endpoint,'--desktop-profile','native-n1-fixture','--cloud-files','--interval','1')
$first=Start-Own $agent $AgentSHA256 $clientArgs 'first-client'
$registered=WaitRegistered $first 'connected-first' $initial
WaitBytes $first (Join-Path $root 'remote-first.bin') $remoteFirst 'first-download'
$localFirst=Bytes (Join-Path $root 'local-first.bin') 'synthetic N1 local upload after registration'
WaitBytes $first (Join-Path $remote 'local-first.bin') $localFirst 'first-upload'
ProfileStatus 'connected-first-profile' 'active'
Marker (Join-Path $state 'stop.request') 'stop';[void](Finish $first 30)
if(Test-Path -LiteralPath (Join-Path $state 'stop.request')){throw 'Natural stop marker not consumed'}
RequirePersisted $registered 'disconnected-first'
ProfileStatus 'disconnected-first-profile' 'active'
$second=Start-Own $agent $AgentSHA256 $clientArgs 'reconnected-client'
[void](WaitRegistered $second 'connected-recovery' $registered)
$remoteSecond=Bytes (Join-Path $remote 'remote-recovery.bin') 'synthetic N1 independent remote after reconnect'
WaitBytes $second (Join-Path $root 'remote-recovery.bin') $remoteSecond 'recovery-download'
$localSecond=Bytes (Join-Path $root 'local-recovery.bin') 'synthetic N1 writable local after reconnect'
WaitBytes $second (Join-Path $remote 'local-recovery.bin') $localSecond 'recovery-upload'
ProfileStatus 'reconnected-profile' 'active'
Marker (Join-Path $state 'detach.request') 'detach';[void](Finish $second 60)
if(Test-Path -LiteralPath (Join-Path $state 'detach.request')){throw 'Detach marker not consumed'}
if(!(Get-Content -LiteralPath $second.OutFile|Where-Object {$_-ceq'DETACH OK'})){throw 'Actual running provider detach acknowledgement absent'}
$removed=Probe
if(!(SameRoot $registered $removed)-or$removed.byIdFound-or$removed.byFolderFound-or$removed.byIdHr-ne2147943568-or$removed.byFolderHr-ne2147943568-or($removed.attributes-band0x400)-or$removed.tag-ne0-or$removed.cfPathOwned-or$removed.cfHandleOwned-or$removed.cfPathHr-notin@(2147942790,2147942776)-or$removed.cfHandleHr-notin@(2147942790,2147942776)-or$removed.registryMatches-or$removed.registryCode-notin@(2,3)){Save 'removed-hold.json' $removed;throw 'Ordinary root + independent WinRT/CF absence not verified'}
Save 'removed.json' $removed
# The registered desktop profile is retained for reconnect; CF/WinRT
# absence above must not be misrepresented as profile retirement.
ProfileStatus 'detached-retained-profile' 'active'
foreach($pair in @(@('remote-first.bin',$remoteFirst),@('local-first.bin',$localFirst),@('remote-recovery.bin',$remoteSecond),@('local-recovery.bin',$localSecond))){
 foreach($dir in $root,$remote){$path=Join-Path $dir $pair[0];[void](Ordinary $path $false);if((Get-FileHash -LiteralPath $path).Hash-cne$pair[1]){throw 'Detached original bytes differ'}}
}
# Gracefully stop only our own actual normal server in a unique private
# console; no Ctrl+C sent to the client, no process force stop.
if($serverProc.HasExited-or$serverProc.StartTime.ToUniversalTime().ToFileTimeUtc()-ne[long]$s.birth-or$serverProc.MainModule.FileName-ine$agent){throw 'Owned server changed before stop'}
Marker (Join-Path $fixture 'server.stop.request') 'stop';[void](Finish $server 35)
$serverEnd=Get-Content -LiteralPath (Ordinary (Join-Path $fixture 'server.terminal.json') $false).FullName -Raw|ConvertFrom-Json
if(!$serverEnd.natural-or!$serverEnd.requestedOwnStop-or$serverEnd.exit-ne0-or$serverEnd.pid-ne$s.pid-or$serverEnd.birth-cne$s.birth-or!$serverProc.HasExited){throw 'Actual server cooperative stop not proved'}
$serverProc.Dispose();Save 'server-cooperative-terminal.json' $serverEnd
Census 'after-machine-census'
# Preserve the exact synthetic fixture and all evidence; the disposable
# machine itself is removed by the hosting infrastructure after acceptance.
Save 'n1-final.json' @{actualInstalledAgentSha256=$AgentSHA256;actualWritableServer=$true;firstLiveDualQuery=$true;disconnectedDualQuery=$true;reconnectedDualQuery=$true;ordinaryRemovedDualQuery=$true;downloads=2;uploads=2;fourLocalRemoteBytesMatched=$true;normalNaturalStops=$true;machineCensusClear=$true;fixture=$fixture;noForce=$true}
Write-Output 'N1_ACTUAL_INSTALLED_WRITABLE_DUAL_QUERY_RECOVERY_PASS'
}finally{
 # Bounded snapshots of only this exact fixture's four normal-server evidence
 # files. On failure a live log snapshot is diagnostic, never a terminal proof.
 foreach($name in 'server.stdout','server.stderr','server.started.json','server.terminal.json','server.controller-failure.json'){
  $src=Join-Path $fixture $name;$dst=Join-Path $EvidenceDirectory ('normal-'+$name)
  if(!(Test-Path -LiteralPath $src -PathType Leaf)-or(Test-Path -LiteralPath $dst)){continue}
  $item=Ordinary $src $false;if($item.Length-gt16MB){continue}
  $in=[IO.File]::Open($src,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  try{$out=[IO.File]::Open($dst,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$length=[Math]::Min($in.Length,16MB);$buffer=[byte[]]::new(65536);while($length-gt0){$n=$in.Read($buffer,0,[int][Math]::Min($length,$buffer.Length));if(!$n){break};$out.Write($buffer,0,$n);$length-=$n};$out.Flush($true)}finally{$out.Dispose()}}finally{$in.Dispose()}
 }
}
