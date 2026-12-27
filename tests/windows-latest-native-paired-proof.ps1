#requires -Version 7.4
[CmdletBinding()]
param(
 [Parameter(Mandatory)][switch]$RunDisposableHosted,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][string]$InstallDirectory,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$AgentSHA256,
 [Parameter(Mandatory)][long]$AgentBytes,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$DesktopSHA256,
 [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$RunDisposableHosted -or $env:GITHUB_ACTIONS-cne'true' -or $env:RUNNER_ENVIRONMENT-cne'github-hosted' -or $env:COMPUTERNAME-cne$ExpectedComputerName){throw 'Exact fresh hosted proof only'}
function Ordinary([string]$Path,[bool]$Directory){
 if(![IO.Path]::IsPathFullyQualified($Path)){throw 'Absolute path required'}
 $item=Get-Item -LiteralPath $Path -Force
 if($item.PSIsContainer-ne$Directory){throw 'Wrong object type'}
 for($q=$item.FullName;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q)-band[IO.FileAttributes]::ReparsePoint){throw 'Linked path forbidden'}}
 $item
}
if($InstallDirectory-ine(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync')){throw 'Only actual fixed installed product'}
[void](Ordinary $InstallDirectory $true)
if((Test-Path -LiteralPath $EvidenceDirectory) -or ![IO.Path]::IsPathFullyQualified($EvidenceDirectory)){throw 'Fresh proof scope required'}
[void](Ordinary (Split-Path -Parent $EvidenceDirectory) $true)
[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
$agent=Join-Path $InstallDirectory 'cloudsync.exe';$desktop=Join-Path $InstallDirectory 'CloudSyncDesktop.exe'
function Pin([string]$Path,[string]$SHA,[long]$Bytes=0){
 $file=Ordinary $Path $false
 if(($Bytes -and $file.Length-ne$Bytes) -or (Get-FileHash -LiteralPath $file.FullName).Hash-ine$SHA){throw 'Installed same-source artifact pin changed'}
}
function Save([string]$Name,$Object){
 $p=Join-Path $EvidenceDirectory $Name
 $f=[IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($Object|ConvertTo-Json -Depth 8));$f.Write($b);$f.Flush($true)}finally{$f.Dispose()}
}
function New-ExactStart([string]$Exe,[string]$Work,[bool]$Hidden){
 $p=[Diagnostics.ProcessStartInfo]::new($Exe);$p.WorkingDirectory=$Work;$p.UseShellExecute=$false;$p.CreateNoWindow=$Hidden
 $p.RedirectStandardOutput=$true;$p.RedirectStandardError=$true
 foreach($k in @($p.Environment.Keys)){if($k-match'^(CLOUDSYNC_|CS_|WPS_|NWAFU_|RESTIC_)'){[void]$p.Environment.Remove($k)}}
 return $p
}
function Invoke-ExactChild($Start,[string]$Label,[int]$Seconds){
 $p=[Diagnostics.Process]::new();$p.StartInfo=$Start
 if(!$p.Start()){throw 'Exact process start failed'}
 $pidValue=$p.Id;$null=$p.Handle;$birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
 $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
 if(!$p.WaitForExit($Seconds*1000)){Save "$Label-hold.json" @{pid=$pidValue;birth=[string]$birth;reason='natural process deadline';noForce=$true};throw 'Owned fixture timeout/HOLD; no force or retry'}
 if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($out,$err),5000)){throw 'Owned output did not naturally drain; preserve'}
 $result=[pscustomobject]@{Pid=$pidValue;Birth=$birth;Code=$p.ExitCode;Out=$out.GetAwaiter().GetResult();Err=$err.GetAwaiter().GetResult()}
 $p.Dispose();return $result
}
Pin $agent $AgentSHA256 $AgentBytes;Pin $desktop $DesktopSHA256
$cases=@(
 @{name='missing-token';token=$null;endpoint='http://127.0.0.1:1';error='CLOUDSYNC_TOKEN is required'},
 @{name='short-token';token='tiny';endpoint='http://127.0.0.1:1';error='token must contain at least 16 characters'},
 @{name='invalid-endpoint';token='synthetic-test-token';endpoint='ftp://example.invalid';error='invalid endpoint'}
)
$results=@()
foreach($case in $cases){
 Pin $agent $AgentSHA256 $AgentBytes
 $r=Join-Path $EvidenceDirectory $case.name;[void](New-Item -ItemType Directory -Path $r)
 $app=Join-Path $r 'app';$root=Join-Path $r 'root';$state=Join-Path $r 'state'
 [void](New-Item -ItemType Directory -Path $app);[void](New-Item -ItemType Directory -Path $root)
 $i=New-ExactStart $agent $r $true
 $i.Environment['LOCALAPPDATA']=$app;$i.Environment['APPDATA']=$app;$i.Environment['TEMP']=$app;$i.Environment['TMP']=$app
 if($null-ne$case.token){$i.Environment['CLOUDSYNC_TOKEN']=$case.token}
 foreach($a in @('client','--desktop-profile','native-preflight-fixture','--root',$root,'--state',$state,'--server',$case.endpoint,'--once','--cloud-files')){$i.ArgumentList.Add($a)}
 $result=Invoke-ExactChild $i $case.name 15
 $errorMatches=$result.Err.Contains($case.error,[StringComparison]::Ordinal)
 $registryAbsent=!(Test-Path -LiteralPath (Join-Path $app 'CloudSync\Workspaces'))
 $stateAbsent=!(Test-Path -LiteralPath $state)
 $rootEmpty=@(Get-ChildItem -LiteralPath $root -Force).Count-eq0
 $tokenSafe=$null-eq$case.token -or (!$result.Out.Contains($case.token,[StringComparison]::Ordinal) -and !$result.Err.Contains($case.token,[StringComparison]::Ordinal))
 # The stale first-open acceptance previously expected an active workspace
 # after a malformed startup. The actual current installed CLI must instead
 # report unregistered through its read-only status command, and the query
 # must not create registry/index/workspace metadata either.
 $status=New-ExactStart $agent $r $true
 $status.Environment['LOCALAPPDATA']=$app;$status.Environment['APPDATA']=$app;$status.Environment['TEMP']=$app;$status.Environment['TMP']=$app
 foreach($a in @('workspace-retirement-status','--profile','native-preflight-fixture')){$status.ArgumentList.Add($a)}
 $sr=Invoke-ExactChild $status ($case.name+'-status') 15
 $unregistered=$false
 if($sr.Code-eq0){
  $doc=$sr.Out|ConvertFrom-Json -AsHashtable
  $unregistered=$doc.Count-eq3 -and $doc.schema-eq1 -and $doc.profile-ceq'native-preflight-fixture' -and $doc.status-ceq'unregistered'
 }
 $afterUnchanged=!(Test-Path -LiteralPath (Join-Path $app 'CloudSync\Workspaces')) -and !(Test-Path -LiteralPath $state) -and @(Get-ChildItem -LiteralPath $root -Force).Count-eq0
 $passed=$result.Code-ne0 -and $errorMatches -and $registryAbsent -and $stateAbsent -and $rootEmpty -and $tokenSafe -and $unregistered -and $afterUnchanged
 $row=[ordered]@{name=$case.name;pid=$result.Pid;birth=[string]$result.Birth;natural=$true;exit=$result.Code;expectedError=$case.error;classificationMatches=$errorMatches;registryAbsent=$registryAbsent;syncStateAbsent=$stateAbsent;rootEmpty=$rootEmpty;tokenNotPrinted=$tokenSafe;statusUnregistered=$unregistered;statusNaturalExit=$sr.Code;statusNoMutation=$afterUnchanged;stdoutBytes=[Text.Encoding]::UTF8.GetByteCount($result.Out);stderrBytes=[Text.Encoding]::UTF8.GetByteCount($result.Err);passed=$passed}
 Save "$($case.name)-terminal.json" $row;$results+=@($row)
 if(!$passed){throw 'Latest actual Native preflight failed; preserve fixture, no retry'}
}
Save 'native-preflight-installed.json' ([ordered]@{normalAgentSha256=$AgentSHA256;passed=$results.Count;actualInstalledCli=$true;synthetic=$true;providerActivity=$false;cases=$results})
# Use the actual installed normal desktop image and adjacent same-source CLI.
# Product's --smoke-test starts its own isolated profile. No screen capture,
# desktop-wide input, force-stop, or real account is used in this light smoke.
Pin $agent $AgentSHA256 $AgentBytes;Pin $desktop $DesktopSHA256
if(@(Get-Process -Name 'cloudsync','CloudSyncDesktop' -ErrorAction SilentlyContinue).Count){throw 'Unexpected existing product process; no UI launch'}
$gui=New-ExactStart $desktop $InstallDirectory $false
$guiResult=Join-Path $EvidenceDirectory 'desktop-result.txt';$guiTrace=Join-Path $EvidenceDirectory 'desktop-trace.txt'
$gui.Environment['CLOUDSYNC_UI_TEST_RESULT']=$guiResult;$gui.Environment['CLOUDSYNC_UI_TEST_TRACE']=$guiTrace;$gui.Environment['CLOUDSYNC_UI_LANGUAGE']='zh-CN'
$gui.ArgumentList.Add('--smoke-test')
$gr=Invoke-ExactChild $gui 'paired-desktop' 180
$passed=$false
if(Test-Path -LiteralPath $guiResult){$text=Get-Content -LiteralPath (Ordinary $guiResult $false).FullName -Raw;$passed=$text.StartsWith('PASS:',[StringComparison]::Ordinal)}
Save 'paired-desktop-terminal.json' ([ordered]@{pid=$gr.Pid;birth=[string]$gr.Birth;natural=$true;exit=$gr.Code;actualInstalledDesktop=$true;adjacentAgentSHA256=$AgentSHA256;desktopSHA256=$DesktopSHA256;passed=$passed;stdoutBytes=[Text.Encoding]::UTF8.GetByteCount($gr.Out);stderrBytes=[Text.Encoding]::UTF8.GetByteCount($gr.Err)})
if($gr.Code-ne0 -or !$passed){throw 'Actual installed same-source desktop smoke failed'}
Pin $agent $AgentSHA256 $AgentBytes;Pin $desktop $DesktopSHA256
Write-Output 'LATEST_INSTALLED_NORMAL_NATIVE_PREFLIGHT_THREE_CASES_PAIRED_GUI_SMOKE_PASS'
