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
# Read only HWNDs belonging to the exact retained process; classify known
# modal messages without emitting unknown control text or sending input.
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class PairedGuiObservation {
 delegate bool Callback(IntPtr hwnd,IntPtr unused);
 [DllImport("user32.dll")] static extern bool EnumWindows(Callback c,IntPtr p);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h,Callback c,IntPtr p);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h,uint m,UIntPtr w,StringBuilder l,uint flags,uint ms,out UIntPtr result);
 [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint tid);
 [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
 [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr h,int n,StringBuilder s,uint bytes,out uint needed);
 static string ClassName(IntPtr h){var s=new StringBuilder(128);GetClassName(h,s,s.Capacity);return s.ToString();}
 static bool Owner(IntPtr h,uint expected){uint pid;return GetWindowThreadProcessId(h,out pid)!=0 && pid==expected;}
 static string Known(string s){
  if(s.Contains("machine installation could not be verified")||s.Contains("无法验证 CloudSync 的系统安装状态"))return "machine-admission-invalid";
  if(s.Contains("being installed, updated or removed")||s.Contains("正在安装、更新或卸载"))return "machine-admission-maintenance";
  if(s.Contains("Cannot isolate smoke registry"))return "smoke-registry-isolation";
  if(s.Contains("Smoke registry already exists"))return "smoke-registry-collision";
  if(s.Contains("Smoke directory already exists"))return "smoke-directory-collision";
  if(s.Contains("Cannot isolate smoke storage"))return "smoke-storage-isolation";
  if(s.Contains("Cannot confirm workspace retirement status with the paired CLI")||s.Contains("无法确认工作区退役状态"))return "workspace-retirement-status-unknown";
  if(s.Contains("synchronization mode is invalid or cannot be read")||s.Contains("此工作区的同步模式无效或无法读取"))return "workspace-mode-invalid";
  return "unclassified";
 }
 public static bool InteractiveDesktop(){
  var s=new StringBuilder(256);uint n;
  bool winsta=GetUserObjectInformation(GetProcessWindowStation(),2,s,512,out n)&&s.ToString()=="WinSta0";
  s.Clear();bool desktop=GetUserObjectInformation(GetThreadDesktop(GetCurrentThreadId()),2,s,512,out n)&&s.ToString()=="Default";
  return winsta&&desktop;
 }
 public sealed class Window {public long hwnd;public bool visible;public bool dialog;public bool cloudSyncTitle;public string[] staticClassifications;}
 public static Window[] Observe(uint expected){
  var result=new List<Window>();
  EnumWindows((h,p)=>{
   if(!Owner(h,expected))return true;
   var title=new StringBuilder(256);GetWindowText(h,title,title.Capacity);
   var classes=new List<string>();bool dlg=ClassName(h)=="#32770";
   if(dlg) EnumChildWindows(h,(ch,q)=>{
    if(Owner(ch,expected)&&ClassName(ch)=="Static"){
     var t=new StringBuilder(512);UIntPtr length;
     if(SendMessageTimeout(ch,0x000D,(UIntPtr)512,t,2,100,out length)!=IntPtr.Zero)classes.Add(Known(t.ToString()));
    }return true;
   },IntPtr.Zero);
   result.Add(new Window{hwnd=h.ToInt64(),visible=IsWindowVisible(h),dialog=dlg,cloudSyncTitle=title.ToString()=="CloudSync"||title.ToString()=="CloudSync Desktop",staticClassifications=classes.ToArray()});return true;
  },IntPtr.Zero);return result.ToArray();
 }
}
"@
function Observe-DesktopProcess($Process,[string]$PinnedPath,[long]$Birth,[int]$Elapsed){
 if($Process.HasExited){return $null}
 try{
  if($Process.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$Birth -or $Process.MainModule.FileName-ine$PinnedPath){throw 'Owned image identity changed'}
  return [ordered]@{elapsedSeconds=$Elapsed;pid=$Process.Id;birth=[string]$Birth;sessionId=$Process.SessionId;windows=@([PairedGuiObservation]::Observe([uint32]$Process.Id));tracePresent=(Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'desktop-trace.txt'));resultPresent=(Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'desktop-result.txt'))}
 }catch{if($Process.HasExited){return $null};throw}
}
function Invoke-ExactChild($Start,[string]$Label,[int]$Seconds){
 $p=[Diagnostics.Process]::new();$p.StartInfo=$Start
 if(!$p.Start()){throw 'Exact process start failed'}
 $pidValue=$p.Id;$null=$p.Handle;$birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
 $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
 $samples=@()
 if($Label-ceq'paired-desktop'){
  $clock=[Diagnostics.Stopwatch]::StartNew()
  while(!$p.HasExited -and $clock.Elapsed.TotalSeconds-lt$Seconds){
   $s=Observe-DesktopProcess $p $Start.FileName $birth ([int]$clock.Elapsed.TotalSeconds)
   if($null-ne$s){$samples+=,$s;Save ('paired-desktop-observation-{0:000}.json' -f $samples.Count) $s}
   $remaining=[Math]::Max(1,[int](1000*($Seconds-$clock.Elapsed.TotalSeconds)))
   [void]$p.WaitForExit([Math]::Min(5000,$remaining))
  }
  Save 'paired-desktop-observations.json' ([ordered]@{samples=$samples;natural=$p.HasExited;deadlineSeconds=$Seconds;noForeignWindowRead=$true;noInput=$true})
 }else{[void]$p.WaitForExit($Seconds*1000)}
 if(!$p.HasExited){Save "$Label-hold.json" @{pid=$pidValue;birth=[string]$birth;reason='natural process deadline';noForce=$true};throw 'Owned fixture timeout/HOLD; no force or retry'}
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
$runtime=@()
$runtimeQuerySucceeded=$false
try{$runtime=@(Get-AppxPackage -ErrorAction Stop | Where-Object {$_.Name -match '^Microsoft\.WindowsAppRuntime\.'} | ForEach-Object {[ordered]@{name=$_.Name;version=[string]$_.Version;architecture=[string]$_.Architecture;status=[string]$_.Status}});$runtimeQuerySucceeded=$true}catch{}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try{$admin=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}finally{$identity.Dispose()}
Save 'paired-desktop-trace-parent-write-probe.json' @{qualified=$true}; if(!(Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'paired-desktop-trace-parent-write-probe.json'))){throw 'Evidence write probe failed'}
Save 'paired-desktop-host.json' ([ordered]@{sessionId=[Diagnostics.Process]::GetCurrentProcess().SessionId;interactiveDesktop=[PairedGuiObservation]::InteractiveDesktop();userInteractive=[Environment]::UserInteractive;admin=$admin;runtimeQuerySucceeded=$runtimeQuerySucceeded;runtimePackages=$runtime})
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
