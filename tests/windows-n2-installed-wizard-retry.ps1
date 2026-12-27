#requires -Version 7.4
# Ordinary installed Native wizard: controlled first real failure, cancel
# cooperatively, same exact manual retry, success and natural detach.
param([Parameter(Mandatory)][switch]$RunDisposableHosted,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][string]$EvidenceDirectory,
 [Parameter(Mandatory)][string]$Observer,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ObserverSHA256)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows-or!$RunDisposableHosted-or$env:GITHUB_ACTIONS-cne'true'-or$env:RUNNER_ENVIRONMENT-cne'github-hosted'-or$env:COMPUTERNAME-cne$ExpectedComputerName){throw 'Hosted disposable fixture only'}
if(Test-Path Env:GH_TOKEN){throw 'Download credential must not be inherited'}
if([Diagnostics.Process]::GetCurrentProcess().SessionId-eq0-or![Environment]::UserInteractive){throw 'Interactive session absent; no action'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Hosted machine fresh admin required'}
if(@(Get-Process -Name cloudsync,CloudSyncDesktop -ErrorAction SilentlyContinue).Count){throw 'Existing CloudSync process; no action'}
function Pin($path,$sha,$size=0){$i=Get-Item -LiteralPath $path -Force;if($i.PSIsContainer-or($i.Attributes-band[IO.FileAttributes]::ReparsePoint)-or($size-and$i.Length-ne$size)-or(Get-FileHash -LiteralPath $path).Hash-cne$sha){throw 'Exact binary pin changed'}}
$bundle=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$cliExe=Join-Path $bundle 'cloudsync.exe';$guiExe=Join-Path $bundle 'CloudSyncDesktop.exe'
Pin $cliExe 'D50BE4CBFE5D041314EFE6F2D91DA825A61FA7606B6EF6C164D81AC2E9ED6218' 42835968
Pin $guiExe '4A6ED9DCE926D20192E80E3D2324CC9D23E6496D19CEB492A0D6F8751C60C726'
Pin $Observer $ObserverSHA256
if(Test-Path -LiteralPath $EvidenceDirectory){throw 'Fresh evidence directory required'}
[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
function Save([string]$name,$obj){$path=Join-Path $EvidenceDirectory $name;$f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($obj|ConvertTo-Json -Depth 9));$f.Write($b);$f.Flush($true)}finally{$f.Dispose()}}
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Security
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class F1Win32 {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string lpClassName, string lpWindowName);
    [DllImport("user32.dll")]
    public static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
}
"@

Add-Type -TypeDefinition @"
using System;using System.IO;using System.Text;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
public static class NativePositiveFixture {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool CreateDirectoryW(string p,IntPtr s);
 [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes{public int nLength;public IntPtr lpSecurityDescriptor;public int inherit;}
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint v,out IntPtr p,out uint n);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateDirectoryW(string p,ref SecurityAttributes s);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string p,uint a,uint share,IntPtr s,uint d,uint f,IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out]byte[] b,uint n);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder b,uint n,uint f);
 [DllImport("cldapi.dll",CharSet=CharSet.Unicode)] static extern int CfGetSyncRootInfoByPath(string p,int cls,[Out]byte[] b,uint size,out uint used);
 public static string Identity(string p,bool allowCloud=false){using(var h=CreateFileW(p,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){var b=new byte[24];var tag=new byte[8];var path=new StringBuilder(32768);if(h.IsInvalid||!GetFileInformationByHandleEx(h,18,b,24)||!GetFileInformationByHandleEx(h,9,tag,8))throw new IOException("identity unavailable");if(!allowCloud&&((BitConverter.ToUInt32(tag,0)&0x441400)!=0||BitConverter.ToUInt32(tag,4)!=0))throw new IOException("nonordinary target");uint n=GetFinalPathNameByHandleW(h,path,(uint)path.Capacity,0);if(n==0||n>=path.Capacity||!String.Equals(path.ToString(),@"\\?\"+p,StringComparison.OrdinalIgnoreCase))throw new IOException("final path differs");return Convert.ToHexString(b);}}
 public static void PrivateDirectory(string p,string sid){IntPtr desc;uint n;string s="O:"+sid+"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+sid+")";if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(s,1,out desc,out n))throw new IOException("security descriptor refused");try{var sa=new SecurityAttributes{nLength=Marshal.SizeOf(typeof(SecurityAttributes)),lpSecurityDescriptor=desc,inherit=0};if(!CreateDirectoryW(p,ref sa))throw new IOException("private create-new refused");}finally{LocalFree(desc);}}
 public static uint Tag(string p){using(var h=CreateFileW(p,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){var b=new byte[8];if(h.IsInvalid||!GetFileInformationByHandleEx(h,9,b,8))throw new IOException("tag unavailable");return BitConverter.ToUInt32(b,4);}}
 public static uint CfState(string p){uint used;return unchecked((uint)CfGetSyncRootInfoByPath(p,1,new byte[8192],8192,out used));}
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
}
"@
Add-Type -TypeDefinition @"
using System;using System.Runtime.InteropServices;
public static class NativeRetryUiOwner {
 [DllImport("user32.dll")]public static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")]public static extern bool IsWindowVisible(IntPtr h);
}
"@

Add-Type @"
using System;using System.Text;using System.Runtime.InteropServices;
public static class N2InputDesktop {
 [DllImport("user32.dll",SetLastError=true)] static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
 [DllImport("user32.dll",SetLastError=true)] static extern bool CloseDesktop(IntPtr h);
 [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool GetUserObjectInformationW(IntPtr h,int index,StringBuilder value,int size,out int need);
 public static bool IsDefault(){var h=OpenInputDesktop(0,false,1);if(h==IntPtr.Zero)return false;try{var n=new StringBuilder(128);int need;return GetUserObjectInformationW(h,2,n,n.Capacity*2,out need)&&n.ToString()=="Default";}finally{CloseDesktop(h);}}
}
"@
function DefaultInputDesktop {return [N2InputDesktop]::IsDefault()}
if(!(DefaultInputDesktop)){throw 'HOLD non-Default input desktop; no action'}
$parent=(Get-Item -LiteralPath $env:USERPROFILE -Force).FullName
if($parent-cne$env:USERPROFILE){throw 'Hosted profile path differs'}
for($d=Get-Item -LiteralPath $parent -Force;$d;$d=$d.Parent){if($d-isnot[IO.DirectoryInfo]-or($d.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Nonordinary fixture parent'}}
Add-Type -Path (Join-Path $PSScriptRoot 'N2FixtureImageLease.cs')
# Resolve configured tool once in PATH order. Bind the actual ordinary
# image through a held read lease which denies write/delete; a parent junction
# is acceptable only when final physical image and expected SHA match.
$nodeSource=(Get-Command node.exe -CommandType Application -ErrorAction Stop|Select-Object -First 1).Source
$nodePin=[N2FixtureImageLease]::Open($nodeSource);$node=$nodePin.Canonical;$nodeHash=$nodePin.Sha256
$cliPin=[N2FixtureImageLease]::Open($cliExe);$guiPin=[N2FixtureImageLease]::Open($guiExe)
if($cliPin.Sha256-cne'D50BE4CBFE5D041314EFE6F2D91DA825A61FA7606B6EF6C164D81AC2E9ED6218'-or$guiPin.Sha256-cne'4A6ED9DCE926D20192E80E3D2324CC9D23E6496D19CEB492A0D6F8751C60C726'){throw 'Exact held installed images differ'}
$cliExe=$cliPin.Canonical;$guiExe=$guiPin.Canonical
$processRecords=@{};$streamRecords=@{}
Save 'host.json' @{interactive=$true;defaultInput=$true;session=[Diagnostics.Process]::GetCurrentProcess().SessionId;nodeSha=$nodeHash;nodeVersion=(& $node --version);heldOrdinaryNode=$true;canonicalNodeSourceMatches=($nodeSource-ieq$node)}
$parentId=[NativePositiveFixture]::Identity($parent)
$nonce=[guid]::NewGuid().ToString('N');$profile='dot-first-use-native-retry-'+$nonce
$fixture=Join-Path $parent ('cs-n2-'+$nonce);$root=Join-Path $fixture 'workspace';$index=Join-Path $root '.cloudsync-work\index'
$srvRoot=Join-Path $fixture 'server-root';$srvState=Join-Path $fixture 'server-state'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function AssertNoProfile {$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(('Software\CloudSync\Desktop\Profiles\'+$profile),$false);if($k){$k.Dispose();throw 'HOLD unique profile already exists'}}
AssertNoProfile
[NativePositiveFixture]::PrivateDirectory($fixture,$sid)
$acl=[IO.FileSystemAclExtensions]::GetAccessControl((Get-Item -LiteralPath $fixture),[Security.AccessControl.AccessControlSections]::Owner-bor[Security.AccessControl.AccessControlSections]::Access)
$rules=@($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]))
if(!$acl.AreAccessRulesProtected-or$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-cne$sid-or$rules.Count-ne3){throw 'HOLD fixture private ACL'}
foreach($owner in @($sid,'S-1-5-18','S-1-5-32-544')){$hits=@($rules|Where-Object {$_.IdentityReference.Value-ceq$owner});if($hits.Count-ne1-or$hits[0].AccessControlType-ne'Allow'-or$hits[0].FileSystemRights-ne[Security.AccessControl.FileSystemRights]::FullControl){throw 'HOLD fixture ACL differs'}}
foreach($d in @($root,$srvRoot,$srvState)){[NativePositiveFixture]::PrivateDirectory($d,$sid);if(@(Get-ChildItem -LiteralPath $d -Force).Count){throw 'HOLD fresh directory not empty'}}
$rootAcl=[IO.FileSystemAclExtensions]::GetAccessControl((Get-Item -LiteralPath $root),[Security.AccessControl.AccessControlSections]::Owner)
if($rootAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value-cne$sid){throw 'HOLD root current owner not verified'}
$fixtureId=[NativePositiveFixture]::Identity($fixture);$rootId=[NativePositiveFixture]::Identity($root);$serverRootId=[NativePositiveFixture]::Identity($srvRoot);$serverStateId=[NativePositiveFixture]::Identity($srvState)
function Probe(){Pin $Observer $ObserverSHA256;$lines=@(& $Observer $root);if($LASTEXITCODE-ne0-or$lines.Count-ne1){throw 'Independent native root observer unavailable'};return ($lines[0]|ConvertFrom-Json -AsHashtable)}
function SameRoot($a,$b){return $a.volume-eq$b.volume-and$a.physicalHigh-eq$b.physicalHigh-and$a.physicalLow-eq$b.physicalLow}
function PositiveRoot($p){return $p.byIdHr-eq0-and$p.byFolderHr-eq0-and$p.byIdFound-and$p.byFolderFound-and$p.byIdMatches-and$p.byFolderMatches-and$p.cfPathHr-eq0-and$p.cfHandleHr-eq0-and$p.cfPathOwned-and$p.cfHandleOwned-and$p.registryCode-eq0-and$p.registryMatches}
function ExactWinrt([string]$expected){$o=Probe;if($expected-ceq'Present'-and(PositiveRoot $o)){return 'WINRT_EXACT_ROOT_PRESENT'};if($expected-ceq'Absent'-and!$o.byIdFound-and!$o.byFolderFound-and$o.byIdHr-eq2147943568-and$o.byFolderHr-eq2147943568-and!$o.registryMatches-and$o.registryCode-in@(2,3)){return 'WINRT_EXACT_ROOT_ABSENT_80070490'};throw 'Independent root state not qualified'}
$initial=Probe;$rootCf=[uint32]$initial.cfPathHr
if($rootCf-notin@(2147942401,2147942790,2147942776)-or$initial.cfHandleHr-notin@(2147942401,2147942790,2147942776)-or$initial.cfPathOwned-or$initial.cfHandleOwned-or(ExactWinrt 'Absent')-cne'WINRT_EXACT_ROOT_ABSENT_80070490'-or(Test-Path -LiteralPath $index)-or($initial.attributes-band0x400)){throw 'Fresh ordinary root not independently absent'}
Save 'before-root.json' $initial
function StartupFingerprint {$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run',$false);try{if(!$k-or$k.GetValueNames()-cnotcontains'CloudSync'){return 'absent'};$v=$k.GetValue('CloudSync',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);if($v-isnot[string]){throw 'HOLD startup entry type'};return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($v)))}finally{if($k){$k.Dispose()}}}
$startup=StartupFingerprint
$srcFile=Join-Path $srvRoot 'witness.bin';$dstFile=Join-Path $root 'witness.bin'
$bytes=[byte[]]::new(1048576);[Random]::new(625183).NextBytes($bytes)
$fd=[IO.File]::Open($srcFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$fd.Write($bytes,0,$bytes.Length);$fd.Flush($true)}finally{$fd.Dispose()};$expected=(Get-FileHash -LiteralPath $srcFile).Hash
$token='native-positive-'+[guid]::NewGuid().ToString('N');$control='native-positive-control-'+[guid]::NewGuid().ToString('N')
function Get-FreePort {$l=[Net.Sockets.TcpListener]::new([IPAddress]::Loopback,0);try{$l.Start();return ([IPEndPoint]$l.LocalEndpoint).Port}finally{$l.Stop()}}
$srvPort=Get-FreePort;$prxPort=Get-FreePort;if($srvPort-eq$prxPort){throw 'HOLD port collision'}
$srvUrl="http://127.0.0.1:$srvPort";$proxyUrl="http://127.0.0.1:$prxPort"
$proxyJs=Join-Path $fixture 'gated-proxy.mjs'
@"
import http from 'node:http';
const targetPort=$srvPort,listenPort=$prxPort,control='$control';
let phase="hold",blocked=0,retryBlocked=0,rejected=0,forwarded=0,timedOut=false,pending=[];
const server=http.createServer((req,res)=>{
 const u=new URL(req.url,'http://127.0.0.1');
 if(['/__stats','/__reject','/__retry','/__release','/__stop'].includes(u.pathname)){
  if(req.headers['x-native-positive-control']!==control){res.writeHead(403);res.end();return;}
  if(u.pathname==='/__reject'&&req.method==='POST'&&phase==='hold'){
    phase='reject';for(const fn of pending.splice(0))fn();res.writeHead(200);res.end('rejected');return;
  }
  if(u.pathname==='/__retry'&&req.method==='POST'&&phase==='reject'){
    phase='retry-hold';res.writeHead(200);res.end('retry-held');return;
  }
  if(u.pathname==='/__release'&&req.method==='POST'&&phase==='retry-hold'){
    phase='pass';for(const fn of pending.splice(0))fn();res.writeHead(200);res.end('released');return;
  }
  if(u.pathname==='/__stop'&&req.method==='POST'){
    phase='stop';for(const fn of pending.splice(0))fn();res.writeHead(200,{'connection':'close'});res.end('stopping',()=>{server.close();server.closeIdleConnections();});return;
  }
  res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({blocked,retryBlocked,rejected,forwarded,phase,timedOut}));return;
 }
 if(!u.pathname.startsWith('/v1/')||req.headers.authorization!=='Bearer $token'){res.writeHead(403);res.end();return;}
 const chunks=[];let total=0;req.on('data',c=>{total+=c.length;if(total>2097152){req.destroy();return;}chunks.push(c);});
 req.on('end',()=>{
  let started=false;
  const fire=()=>{if(started||res.destroyed)return;started=true;if(phase==='reject'||phase==='stop'){rejected++;res.writeHead(503);res.end('synthetic fixture failure');return;}forwarded++;const preq=http.request({host:'127.0.0.1',port:targetPort,method:req.method,path:req.url,headers:req.headers},pres=>{res.writeHead(pres.statusCode,pres.headers);pres.pipe(res);});preq.on('error',()=>{if(!res.destroyed){if(!res.headersSent)res.writeHead(502);res.end();}});res.on('close',()=>{if(!res.writableEnded&&!preq.destroyed)preq.destroy();});for(const c of chunks)preq.write(c);preq.end();};
  if((phase==='hold'||phase==='retry-hold')&&u.pathname.startsWith('/v1/')){
    if(phase==="hold")blocked++;else retryBlocked++;pending.push(fire);setTimeout(()=>{if(!started){timedOut=true;phase="reject";fire();}},15000).unref();
  }else fire();
 });
});
server.listen(listenPort,'127.0.0.1');
"@|Set-Content -LiteralPath $proxyJs -Encoding utf8NoBOM
function OwnedListener($proc,$port,$image){
 if(!(TestOwnedImage $proc $image)){return $false}
 $l=@(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue)
 if($l.Count-eq0){return $false}
 if($l.Count-ne1-or$l[0].OwningProcess-ne$proc.Id-or$l[0].LocalAddress-cne'127.0.0.1'){throw 'HOLD foreign listener; no request'}
 return $true
}
function WaitListener($proc,$port,$image){
 $clock=[Diagnostics.Stopwatch]::StartNew();do{if(OwnedListener $proc $port $image){return};Start-Sleep -Milliseconds 250}while($clock.Elapsed.TotalSeconds-lt30);throw 'HOLD listener readiness deadline'
}
function ProxyControl([string]$route,[string]$method='GET'){
 if(!(OwnedListener $prxProc $prxPort $node)){throw 'HOLD proxy exact listener absent'}
 return Invoke-RestMethod "$proxyUrl/$route" -Method $method -Headers @{'x-native-positive-control'=$control} -TimeoutSec 3 -MaximumRedirection 0
}

function SameOwnPath([string]$a,[string]$b){
 if($a.StartsWith('\\?\',[StringComparison]::Ordinal)){$a=$a.Substring(4)}
 if($b.StartsWith('\\?\',[StringComparison]::Ordinal)){$b=$b.Substring(4)}
 return $a-ieq$b
}
function Marker {
 $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(('Software\CloudSync\Desktop\Profiles\'+$profile),$false);if(!$k){return [ordered]@{exists=$false}}
 try{
  $r=[string]$k.GetValue('Root','');$rr=[string]$k.GetValue('RegisteredRoot','')
  return [ordered]@{exists=$true;hold=[string]$k.GetValue('ManualDisconnectV1','');completed=[string]$k.GetValue('SetupWizardCompleted','');pendingAbsent=([string]$k.GetValue('SetupWizardPendingWps','')-ceq'');autostartDisabled=([string]$k.GetValue('Autostart','0')-ceq'0');rootMatches=(SameOwnPath $r $root);stateMatches=(SameOwnPath ([string]$k.GetValue('State','')) $index);endpointMatches=([string]$k.GetValue('Server','')-ceq$proxyUrl);registeredMatches=(SameOwnPath $rr $root);registeredAbsent=(!$rr);cloud=[string]$k.GetValue('Cloud','');tokenBinary=($k.GetValueNames()-ccontains'Token'-and$k.GetValueKind('Token')-eq[Microsoft.Win32.RegistryValueKind]::Binary)}
 }finally{$k.Dispose()}
}
$q=[pscustomobject]@{profile=$profile}
$DesktopPid=0;$DesktopHwnd=0;$DesktopStartedUtc='';$handle=[IntPtr]::Zero;$proc=$null
function OwnedWindow {
 if(!$proc-or$proc.HasExited-or!(DefaultInputDesktop)){return $null}
 $wins=[Windows.Automation.AutomationElement]::RootElement.FindAll([Windows.Automation.TreeScope]::Children,[Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty,$proc.Id))
 $hits=@($wins|Where-Object {$_.Current.NativeWindowHandle-ne0-and[NativePositiveFixture]::IsWindowVisible([IntPtr]$_.Current.NativeWindowHandle)-and!$_.Current.IsOffscreen-and$_.Current.Name.Contains($profile)})
 if($hits.Count-eq1){return $hits[0]};return $null
}
function Window {
 if(!(DefaultInputDesktop)-or$proc.HasExited-or$proc.StartTime.ToUniversalTime().ToString('o')-cne$DesktopStartedUtc-or!(TestOwnedImage $proc $guiExe)){throw 'HOLD desktop process exited/changed'}
 [uint32]$owner=0;[void][NativeRetryUiOwner]::GetWindowThreadProcessId($handle,[ref]$owner)
 if($owner-ne$DesktopPid-or![NativeRetryUiOwner]::IsWindowVisible($handle)){throw 'HOLD HWND no longer visibly owned'}
 $w=[Windows.Automation.AutomationElement]::FromHandle($handle)
 if(!$w-or$w.Current.ProcessId-ne$DesktopPid-or$w.Current.NativeWindowHandle-ne$DesktopHwnd-or!$w.Current.Name.Contains([string]$q.profile)){throw 'HOLD UIA window scope'}
 return $w
}
function FindVisible([string]$id,[bool]$enabled=$true,[string[]]$names=@()){
 $w=Window
 $a=$w.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
 $hits=@($a|Where-Object{$_.Current.ProcessId-eq$DesktopPid-and!$_.Current.IsOffscreen-and(!$enabled-or$_.Current.IsEnabled)-and(($id-and$_.Current.AutomationId-ceq$id)-or(!$id-and$_.Current.Name-cin$names))})
 if($hits.Count-eq1){return $hits[0]}; if($hits.Count-gt1){throw 'HOLD ambiguous visible control'};return $null
}
function WaitVisible([string]$id,[int]$seconds=25,[bool]$enabled=$true,[string[]]$names=@()){
 $clock=[Diagnostics.Stopwatch]::StartNew();do{$el=FindVisible $id $enabled $names;if($el){return $el};Start-Sleep -Milliseconds 200}while($clock.Elapsed.TotalSeconds-lt$seconds);throw 'HOLD exact UIA control unavailable'
}
function Owned($e){[void](Window);if(!$e-or$e.Current.ProcessId-ne$DesktopPid-or$e.Current.IsOffscreen-or!$e.Current.IsEnabled){throw 'HOLD control no longer visible/owned'}}
function Click([string]$id,[string[]]$names=@()){$e=WaitVisible $id 25 $true $names;Owned $e;$e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()}
function SelectOwned([string]$id,[string[]]$names=@()){$e=WaitVisible $id 25 $true $names;Owned $e;$e.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()}
function SetText([string]$id,[string]$value,[bool]$readback=$true){$e=WaitVisible $id;Owned $e;$pat=$e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern);if($pat.Current.IsReadOnly){throw 'HOLD read-only semantic input'};$pat.SetValue($value);if($readback-and$pat.Current.Value-cne$value){throw 'HOLD exact semantic text readback'} }
function Toggle([string]$id,[bool]$on){$e=WaitVisible $id;Owned $e;$p=$e.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern);$want=if($on){[Windows.Automation.ToggleState]::On}else{[Windows.Automation.ToggleState]::Off};if($p.Current.ToggleState-ne$want){$p.Toggle()};if($p.Current.ToggleState-ne$want){throw 'HOLD toggle state differs'}}
function ScrollOwnedIntoView([string]$id){
 $w=Window;$all=$w.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
 $hits=@($all|Where-Object{$_.Current.ProcessId-eq$DesktopPid-and$_.Current.AutomationId-ceq$id})
 if($hits.Count-ne1){throw 'HOLD exact scroll target unavailable'};$e=$hits[0]
 if($e.Current.IsOffscreen){$e.GetCurrentPattern([Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView();Start-Sleep -Milliseconds 300}
 if(!(FindVisible $id $false)){throw 'HOLD semantic scroll did not reveal target'}
}
function SelectWorkspaceNav {
 $w=Window;$hits=@($w.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)|Where-Object{$_.Current.ProcessId-eq$DesktopPid-and!$_.Current.IsOffscreen-and$_.Current.IsEnabled-and$_.Current.ControlType-eq[Windows.Automation.ControlType]::ListItem-and$_.Current.Name-cin@('Workspaces','工作区')})
 if($hits.Count-ne1){throw 'HOLD exact workspace nav list item unavailable'};Owned $hits[0];$hits[0].GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
}
function Require-OwnedDesktopStop($proc) {
    if(!(DefaultInputDesktop)-or$proc.HasExited-or$proc.Id-ne$DesktopPid-or$proc.StartTime.ToUniversalTime().ToString('o')-cne$DesktopStartedUtc-or!(TestOwnedImage $proc $guiExe)){throw 'Exact own GUI terminal request scope changed'}
    $hwnd=[F1Win32]::FindWindowW('CloudSync.NotificationHost',"CloudSync $profile")
    if($hwnd -eq [IntPtr]::Zero){throw 'Owned notification host not found'}
    [uint32]$owner=0;[void][NativeRetryUiOwner]::GetWindowThreadProcessId($hwnd,[ref]$owner)
    if($owner-ne$DesktopPid){throw 'Exact owned notification host PID changed'}
    $hostWindow=[System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    if($hostWindow.Current.ProcessId -ne $proc.Id){throw 'Notification host PID mismatch'}
    if(![F1Win32]::PostMessageW($hwnd,0x8000+44,[IntPtr]::Zero,[IntPtr]::Zero)){throw 'HOLD owned normal shutdown IPC failed'}
    if(!$proc.WaitForExit(30000)){throw 'Owned desktop did not stop naturally'}
    if($proc.ExitCode -ne 0){throw "Desktop natural exit was $($proc.ExitCode)"}
}
function FixedTrace {
 $lines=@(if(Test-Path -LiteralPath $trace){Get-Content -LiteralPath $trace})
 return [ordered]@{gate=@($lines|Where-Object {$_-ceq"DESKTOP STARTUP GATE V1 pid=$DesktopPid reason=first-wizard-open"});children=@($lines|Where-Object {$_-match("^DESKTOP SYNC AGENT START V1 pid="+$DesktopPid+" child_pid=[1-9][0-9]*$")});terminal=@($lines|Where-Object {$_-match'^f1-metrics\(sync-(ok|error)\):'})}
}
function ClickNamedButton([string]$name){
 $w=Window;$all=$w.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
 $hits=@($all|Where-Object {$_.Current.ProcessId-eq$DesktopPid-and$_.Current.ControlType-eq[Windows.Automation.ControlType]::Button-and$_.Current.Name-ceq$name-and$_.Current.IsEnabled})
 if($hits.Count-ne1){throw 'HOLD exact named button unavailable'};$e=$hits[0]
 if($e.Current.IsOffscreen){$e.GetCurrentPattern([Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView();Start-Sleep -Milliseconds 350}
 Owned $e;$e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
}
function DetachOwned {
 $mk=Marker;if(!$mk.registeredMatches-or!$mk.rootMatches-or[NativePositiveFixture]::Identity($root,$true)-cne$rootId-or[NativePositiveFixture]::CfState($root)-ne0){throw 'HOLD detach exact owned CF root not verified'}
 SelectWorkspaceNav
 ScrollOwnedIntoView 'WorkspaceConnectionDetails';$details=WaitVisible 'WorkspaceConnectionDetails';Owned $details
 $expand=$details.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern)
 if($expand.Current.ExpandCollapseState-ne[Windows.Automation.ExpandCollapseState]::Expanded){$expand.Expand()}
 Start-Sleep -Milliseconds 300
 ClickNamedButton 'Keep files locally and disconnect'
 Start-Sleep -Milliseconds 400
 ClickNamedButton 'Keep files'
 $timer=[Diagnostics.Stopwatch]::StartNew()
 do{if($proc.HasExited){throw 'HOLD unexpected desktop exit during detach'};$m=Marker;$c=[NativePositiveFixture]::CfState($root);if($m.registeredAbsent-and($c-eq0x80070178u-or$c-eq0x80070186u)){break};Start-Sleep -Milliseconds 300}while($timer.Elapsed.TotalSeconds-lt90)
 $m=Marker;$c=[NativePositiveFixture]::CfState($root)
 if(!$m.registeredAbsent-or($c-ne0x80070178u-and$c-ne0x80070186u)-or(ExactWinrt 'Absent')-cne'WINRT_EXACT_ROOT_ABSENT_80070490'){throw 'HOLD actual detach absence unverified'}
 if([NativePositiveFixture]::Identity($root)-cne$rootId-or[NativePositiveFixture]::Tag($dstFile)-ne0-or(Get-FileHash -LiteralPath $dstFile).Hash-cne$expected){throw 'HOLD postdetach bytes/root/leaf differ'}
 $leafCf=[NativePositiveFixture]::CfState($dstFile)
 if($leafCf-ne0x80070178u-and$leafCf-ne0x80070186u){throw 'HOLD leaf strict CF absence unverified'}
 $removed=Probe;if(!(SameRoot $initial $removed)-or$removed.cfPathOwned-or$removed.cfHandleOwned-or$removed.cfPathHr-notin@(2147942790,2147942776)-or$removed.cfHandleHr-notin@(2147942790,2147942776)-or$removed.tag-ne0-or($removed.attributes-band0x400)){throw 'HOLD independent CF absence'};Save 'removed-root.json' $removed
 return [ordered]@{rootCf=('0x{0:X8}'-f$c);leafCf=('0x{0:X8}'-f$leafCf);winrtAbsent=$true;registeredAbsent=$m.registeredAbsent;manualHold=$m.hold;rootIdSame=$true;leafTag=0;bytes=1048576;sha=$expected}
}


# Exact launched images, ordinary visible UIA; standard profile variables
# only. The backend receives only the synthetic fixture token.
function PinFor([string]$image){
 if($image-ieq$node){return $nodePin}
 if($image-ieq$cliExe){return $cliPin}
 if($image-ieq$guiExe){return $guiPin}
 throw 'Unexpected fixture image'
}
function StartOwned([string]$exe,[string[]]$arguments,[hashtable]$extra,[bool]$gui=$false,[string]$label=''){
 $pin=PinFor $exe;$pin.CheckHeld()
 $si=[Diagnostics.ProcessStartInfo]::new($pin.Canonical);$si.UseShellExecute=$false;$si.CreateNoWindow=!$gui;$si.WorkingDirectory=$fixture
 if($label){$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true}
 $si.Environment.Clear()
 foreach($name in 'SystemRoot','WINDIR','SystemDrive','ProgramFiles','ProgramFiles(x86)','ProgramW6432','CommonProgramFiles','ProgramData','ALLUSERSPROFILE','OS','PROCESSOR_ARCHITECTURE','COMSPEC','LOCALAPPDATA','APPDATA','USERPROFILE','USERNAME','USERDOMAIN','TEMP','TMP','HOMEDRIVE','HOMEPATH','PATH'){
  $v=[Environment]::GetEnvironmentVariable($name);if($v){$si.Environment[$name]=$v}
 }
 foreach($name in $extra.Keys){$si.Environment[$name]=[string]$extra[$name]}
 foreach($arg in $arguments){$si.ArgumentList.Add($arg)}
 $out=$null;$err=$null;$p=$null
 try{
  if($label){$out=[IO.File]::Open((Join-Path $EvidenceDirectory "$label.stdout"),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$err=[IO.File]::Open((Join-Path $EvidenceDirectory "$label.stderr"),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)}
  $p=[Diagnostics.Process]::Start($si);if(!$p){throw 'Owned process launch failed'};$null=$p.Handle
  $birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
  if($processRecords.ContainsKey($p.Id)){throw 'Owned PID reuse before receipt'}
  $processRecords[$p.Id]=@{process=$p;birth=$birth;pin=$pin;observed=$false;label=$label;last='initial'}
  if($label){
   $ot=[N2BoundedCapture]::Drain($p.StandardOutput.BaseStream,$out,256KB);$et=[N2BoundedCapture]::Drain($p.StandardError.BaseStream,$err,256KB)
   $streamRecords[$p.Id]=@{out=$out;err=$err;outTask=$ot;errTask=$et;label=$label;done=$false}
   Save "$label-started.json" @{pid=$p.Id;birth=[string]$birth;sha256=$pin.Sha256}
  }
  return $p
 }catch{if(!$p-or$p.HasExited){if($out){$out.Dispose()};if($err){$err.Dispose()}};throw}
}
function TestOwnedImage($child,[string]$image){
 if(!$child-or!$processRecords.ContainsKey($child.Id)){throw 'No exact owned process record'}
 $record=$processRecords[$child.Id]
 if(![object]::ReferenceEquals($record.process,$child)-or$record.pin.Canonical-ine(PinFor $image).Canonical){throw 'Owned process record changed'}
 if($child.HasExited){$record.last='actual-terminal';throw 'Owned process terminal before image readiness'}
 if($record.birth-ne$child.StartTime.ToUniversalTime().ToFileTimeUtc()){throw 'Owned process birth changed'}
 $record.pin.CheckHeld()
 try{$actual=$child.MainModule.FileName}catch{$record.last='module-unavailable';return $false}
 if(!$actual){$record.last='module-empty';return $false}
 try{$match=$record.pin.Matches($actual)}catch{$record.last='image-handle-unavailable';return $false}
 if(!$match){$record.last='different-file-identity';throw 'Observed process image differs from held exact executable'}
 if(!$record.observed){
  $legacy=$null;try{$legacy=($child.Path-ceq$image)}catch{}
  $record.observed=$true;$record.last='exact-held-image'
  if($record.label){Save "$($record.label)-image.json" @{pid=$child.Id;birth=[string]$record.birth;sha256=$record.pin.Sha256;exactCanonicalAndPhysicalImage=$true;legacyStringEqual=$legacy}}
 }
 return $true
}
function WaitOwnedImage($child,[string]$image,[int]$seconds=10){
 $watch=[Diagnostics.Stopwatch]::StartNew()
 do{if(TestOwnedImage $child $image){return};Start-Sleep -Milliseconds 100}while($watch.Elapsed.TotalSeconds-lt$seconds)
 throw 'Exact held process image readiness unavailable; no request'
}
function FinishCapture($child){
 if(!$child-or!$streamRecords.ContainsKey($child.Id)){return}
 $streams=$streamRecords[$child.Id];$record=$processRecords[$child.Id]
 if($streams.done){return}
 if(!$child.HasExited){return}
 if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($streams.outTask,$streams.errTask),5000)){throw 'Actual terminal streams not drained'}
 $stdoutReceipt=$streams.outTask.GetAwaiter().GetResult();$stderrReceipt=$streams.errTask.GetAwaiter().GetResult()
 $streams.out.Flush($true);$streams.err.Flush($true);$streams.out.Dispose();$streams.err.Dispose();$streams.done=$true
 $stdoutPath=Join-Path $EvidenceDirectory "$($streams.label).stdout";$stderrPath=Join-Path $EvidenceDirectory "$($streams.label).stderr"
 if((Get-Item -LiteralPath $stdoutPath).Length-ne$stdoutReceipt.Written-or(Get-Item -LiteralPath $stderrPath).Length-ne$stderrReceipt.Written-or$stdoutReceipt.Written-gt256KB-or$stderrReceipt.Written-gt256KB){throw 'Actual bounded stream receipt differs'}
 Save "$($streams.label)-terminal.json" @{pid=$child.Id;birth=[string]$record.birth;exit=$child.ExitCode;natural=$true;imageObserved=$record.observed;lastIdentity=$record.last;stdoutSha=(Get-FileHash -LiteralPath $stdoutPath).Hash;stderrSha=(Get-FileHash -LiteralPath $stderrPath).Hash;stdoutTotal=$stdoutReceipt.Total;stderrTotal=$stderrReceipt.Total;stdoutWritten=$stdoutReceipt.Written;stderrWritten=$stderrReceipt.Written;stdoutTruncated=$stdoutReceipt.Truncated;stderrTruncated=$stderrReceipt.Truncated;captureLimit=256KB}
}
function ExactChild($line){
 $m=[regex]::Match($line,('^DESKTOP SYNC AGENT START V1 pid='+$DesktopPid+' child_pid=([1-9][0-9]*)$'))
 if(!$m.Success){throw 'Expected exact traced child'}
 $child=[Diagnostics.Process]::GetProcessById([int]$m.Groups[1].Value);$null=$child.Handle
 if($child.HasExited-or!$cliPin.Matches($child.MainModule.FileName)-or$child.SessionId-ne$proc.SessionId){throw 'Actual installed child identity unavailable'}
 $w=Get-CimInstance Win32_Process -Filter ("ProcessId="+$child.Id)
 if(!$w-or$w.ParentProcessId-ne$DesktopPid-or$w.ExecutablePath-ine$cliExe){throw 'Actual GUI child parent not qualified'}
 return $child
}
function RequireSameConfig($m){if(!$m.exists-or!$m.rootMatches-or!$m.stateMatches-or!$m.endpointMatches-or!$m.autostartDisabled-or!$m.pendingAbsent-or$m.cloud-cne'1'-or!$m.tokenBinary){throw 'Actual original wizard settings not qualified'}}
function Capsule([string]$name,$m,$tr,$stats){Save "$name.json" @{marker=$m;actualTrace=$tr;proxy=$stats;desktopPid=$DesktopPid;hwnd=$DesktopHwnd}}
$srvProc=$null;$prxProc=$null;$guiExit=$null;$serverExit=$null;$proxyExit=$null;$first=$null;$second=$null
$phase='server-start';$status='HOLD';$trace=Join-Path $fixture 'trace-positive.txt';$stopErrors=@();$errorLine=0;$errorType='';$finished=$false
try{
 $phase='node-nonnetwork-preflight'
 $nodePre=StartOwned $node @('-e','setTimeout(()=>{},3500)') @{} $false 'node-preflight'
 WaitOwnedImage $nodePre $node 3
 if(!$nodePre.WaitForExit(10000)-or$nodePre.ExitCode-ne0){throw 'Owned harmless Node preflight terminal unknown'}
 FinishCapture $nodePre
 $phase='proxy-source-syntax-preflight'
 $syntax=StartOwned $node @('--check',$proxyJs) @{} $false 'proxy-syntax'
 if(!$syntax.WaitForExit(10000)-or$syntax.ExitCode-ne0){throw 'Exact generated proxy syntax check failed'}
 FinishCapture $syntax
 $phase='server-start'
 $srvProc=StartOwned $cliExe @('server','--root',$srvRoot,'--state',$srvState,'--listen',"127.0.0.1:$srvPort",'--interval','1','--shared-workspace') @{CLOUDSYNC_TOKEN=$token;CLOUDSYNC_USN_ACCESS='off'} $false 'server'
 $birth=$srvProc.StartTime.ToUniversalTime().ToFileTimeUtc(); WaitListener $srvProc $srvPort $cliExe
 [void](Invoke-RestMethod "$srvUrl/v1/snapshot" -Headers @{Authorization="Bearer $token"} -TimeoutSec 3 -MaximumRedirection 0)
 $phase='proxy-start';Pin $node $nodeHash
 $prxProc=StartOwned $node @($proxyJs) @{} $false 'proxy'
 $proxyBirth=$prxProc.StartTime.ToUniversalTime().ToFileTimeUtc()
 WaitOwnedImage $prxProc $node;WaitListener $prxProc $prxPort $node;[void](ProxyControl '__stats')
 $phase='gui-start';AssertNoProfile;Pin $guiExe '4A6ED9DCE926D20192E80E3D2324CC9D23E6496D19CEB492A0D6F8751C60C726'
 if(!(DefaultInputDesktop)-or[NativePositiveFixture]::Identity($parent)-cne$parentId-or[NativePositiveFixture]::Identity($root)-cne$rootId-or(ExactWinrt 'Absent')-cne'WINRT_EXACT_ROOT_ABSENT_80070490'){throw 'Root or input qualification changed'}
 $proc=StartOwned $guiExe @('--profile',$profile) @{CLOUDSYNC_UI_LANGUAGE='en-US';CLOUDSYNC_UI_TEST_TRACE=$trace;CLOUDSYNC_USN_ACCESS='off'} $true
 $DesktopPid=$proc.Id;$DesktopStartedUtc=$proc.StartTime.ToUniversalTime().ToString('o')
 WaitOwnedImage $proc $guiExe
 $clock=[Diagnostics.Stopwatch]::StartNew();do{if($proc.HasExited){throw 'HOLD early GUI exit'};$w=OwnedWindow;if($w){$DesktopHwnd=$w.Current.NativeWindowHandle;$handle=[IntPtr]$DesktopHwnd;break};Start-Sleep -Milliseconds 200}while($clock.Elapsed.TotalSeconds-lt40)
 if(!$DesktopHwnd){throw 'HOLD no exact owned visible HWND'}
 Save 'owned-gui.json' @{pid=$DesktopPid;birth=$DesktopStartedUtc;hwnd=$DesktopHwnd;ordinaryInstalled=$true}
 $phase='wizard-mode';if(!(FindVisible 'WizardModeserver' $true)){Click 'WizardNext'}
 [void](WaitVisible 'WizardModeserver');SelectOwned 'WizardModeserver';Click 'WizardNext'
 SetText 'WizardServerUrl' $proxyUrl;SetText 'WizardServerToken' $token $false;Toggle 'WizardRememberCredentials' $true;Click 'WizardNext'
 SetText 'WizardLocalFolder' $root;SetText 'WizardIndexFolder' $index;Click 'WizardNext'
 Toggle 'WizardOnDemand' $true;$fixed=WaitVisible 'WizardDeletePropagation' 20 $false
 if($fixed.Current.IsEnabled-or$fixed.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Current.ToggleState-ne[Windows.Automation.ToggleState]::On){throw 'Native fixed deletion contract changed'}
 ScrollOwnedIntoView 'WizardMountAfter';Toggle 'WizardMountAfter' $false;Click 'WizardNext'
 [void](WaitVisible 'WizardReviewIntro' 20 $false);Click 'WizardNext'
 $phase='first-armed';$watch=[Diagnostics.Stopwatch]::StartNew()
 do{
   $m=Marker;$tr=FixedTrace;$stats=ProxyControl '__stats'
   if($stats.timedOut-or$stats.phase-cne'hold'-or$stats.forwarded-ne0-or$stats.rejected-ne0){throw 'Proxy first response was not held'}
   if($m.exists-and$m.hold-ceq'1'-and$m.completed-ceq''-and$m.rootMatches-and$tr.children.Count-eq1-and$tr.gate.Count-eq1-and$stats.blocked-ge1-and$tr.terminal.Count-eq0){break}
   Start-Sleep -Milliseconds 100
 }while($watch.Elapsed.TotalSeconds-lt13)
 if(!$m.exists-or$m.hold-cne'1'-or$m.completed-cne''-or$tr.children.Count-ne1-or$tr.gate.Count-ne1-or$stats.blocked-lt1-or$stats.phase-cne'hold'-or$stats.forwarded-ne0-or$stats.rejected-ne0-or$stats.timedOut-or$tr.terminal.Count){throw 'First actual armed hold not established'}
 RequireSameConfig $m;$first=ExactChild $tr.children[0];$firstBirth=$first.StartTime.ToUniversalTime().ToFileTimeUtc()
 Capsule 'first-armed' $m $tr $stats
 $phase='first-real-error';if((ProxyControl '__reject' 'POST')-cne'rejected'){throw 'Exact rejection transition not confirmed'}
 $watch.Restart();do{
   $m=Marker;$tr=FixedTrace;$stats=ProxyControl '__stats';$err=FindVisible 'WizardError' $false
   if($first.HasExited){throw 'Unexpected first child terminal before requested cancel'}
   if($m.hold-cne'1'-or$m.completed-cne''-or$tr.children.Count-ne1-or$stats.timedOut-or$stats.forwarded-ne0-or@($tr.terminal|Where-Object {$_-match'^f1-metrics\(sync-ok\):'}).Count){throw 'First attempt improperly released hold'}
   if($err-and$stats.rejected-ge1-and@($tr.terminal|Where-Object {$_-match'^f1-metrics\(sync-error\):'}).Count){break}
   Start-Sleep -Milliseconds 150
 }while($watch.Elapsed.TotalSeconds-lt40)
 if(!$err-or$stats.rejected-lt1-or!@($tr.terminal|Where-Object {$_-match'^f1-metrics\(sync-error\):'}).Count){throw 'Actual first-pass error and visible retry notice unavailable'}
 RequireSameConfig $m;Capsule 'first-real-error' $m $tr $stats
 $phase='cancel-first';$cancel=WaitVisible 'WizardCancel';Owned $cancel
 if($cancel.Current.Name-cne'Cancel connection'){throw 'Exact cooperative Cancel connection control unavailable'}
 Click 'WizardCancel'
 if(!$first.WaitForExit(30000)-or$first.ExitCode-ne0-or$first.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$firstBirth){throw 'First child natural stopped terminal unproved'}
 [void](WaitVisible 'WizardNext' 40)
 $m=Marker;RequireSameConfig $m;$tr=FixedTrace;$stats=ProxyControl '__stats'
 if($m.hold-cne'1'-or$m.completed-cne''-or$tr.children.Count-ne1-or$stats.forwarded-ne0-or$stats.phase-cne'reject'){throw 'First failed attempt hold not retained'}
 Save 'first-cancelled.json' @{pid=$first.Id;birth=$firstBirth;exit=$first.ExitCode;natural=$true;marker=$m}
 $watch.Restart();do{$m=Marker;RequireSameConfig $m;$tr=FixedTrace;$stats=ProxyControl '__stats';if($tr.children.Count-ne1-or$m.hold-cne'1'-or$m.completed-cne''-or$stats.forwarded-ne0){throw 'Unexpected automatic reconnect or hold release'};Start-Sleep -Milliseconds 200}while($watch.Elapsed.TotalSeconds-lt3)
 $heldRoot=Probe;if(!(PositiveRoot $heldRoot)-or!(SameRoot $initial $heldRoot)){throw 'Actual original first provider registration not retained across failed pass cancellation'};Save 'first-cancelled-root.json' $heldRoot
 Capsule 'still-manual-hold' $m $tr $stats
 # The only changed condition is the owned endpoint no longer intentionally failing.
 $phase='manual-retry';if((ProxyControl '__retry' 'POST')-cne'retry-held'){throw 'Exact backend retry hold transition unconfirmed'}
 $connect=WaitVisible 'WizardNext';Owned $connect;if($connect.Current.Name-cne'Connect & start syncing'){throw 'Exact manual Connect unavailable'}
 $m=Marker;RequireSameConfig $m;$tr=FixedTrace;$stats=ProxyControl '__stats'
 if(!$first.HasExited-or$first.ExitCode-ne0-or$m.hold-cne'1'-or$m.completed-cne''-or$tr.children.Count-ne1-or$stats.phase-cne'retry-hold'-or$stats.forwarded-ne0-or$stats.retryBlocked-ne0){throw 'No automatic launch permitted before explicit manual Connect'}
 Capsule 'pre-explicit-connect' $m $tr $stats
 Click 'WizardNext';$watch.Restart()
 do{$m=Marker;$tr=FixedTrace;if($tr.children.Count-gt2){throw 'Extra child before actual success'};if($tr.children.Count-eq2){$second=ExactChild $tr.children[1];break};Start-Sleep -Milliseconds 100}while($watch.Elapsed.TotalSeconds-lt20)
 if(!$second-or$second.Id-eq$first.Id){throw 'Distinct actual retry child not positively observed'}
 RequireSameConfig $m;Save 'manual-retry-child.json' @{pid=$second.Id;birth=$second.StartTime.ToUniversalTime().ToFileTimeUtc();sameSettings=$true;explicitConnect=$true}
 $phase='retry-armed';$watch.Restart()
 do{
  $m=Marker;RequireSameConfig $m;$tr=FixedTrace;$stats=ProxyControl '__stats'
  if($second.HasExited-or$tr.children.Count-ne2-or$m.hold-cne'1'-or$m.completed-cne''-or$stats.phase-cne'retry-hold'-or$stats.forwarded-ne0-or$stats.timedOut-or@($tr.terminal|Where-Object {$_-match'^f1-metrics\(sync-ok\):'}).Count){throw 'Second actual attempt released hold before qualified response'}
  if($stats.retryBlocked-ge1){break};Start-Sleep -Milliseconds 100
 }while($watch.Elapsed.TotalSeconds-lt12)
 if($stats.retryBlocked-lt1){throw 'Actual explicit retry first response was not held'}
 Capsule 'retry-armed-same-hold' $m $tr $stats
 if((ProxyControl '__release' 'POST')-cne'released'){throw 'Exact own backend response release unconfirmed'}
 $phase='retry-success';$watch.Restart()
 do{
   $m=Marker;$tr=FixedTrace;$done=FindVisible 'WizardDone' $true
   if($second.HasExited-or$tr.children.Count-ne2){throw 'Retry child changed'}
   if($done-and$m.completed-ceq'1'-and$m.hold-ceq'0'-and$m.pendingAbsent-and$m.registeredMatches-and$tr.terminal.Count-ge2-and$tr.terminal[-1]-match'^f1-metrics\(sync-ok\):'){break}
   Start-Sleep -Milliseconds 200
 }while($watch.Elapsed.TotalSeconds-lt90)
 RequireSameConfig $m
 if(!$done-or$m.completed-cne'1'-or$m.hold-cne'0'-or!$m.pendingAbsent-or!$m.registeredMatches-or$tr.terminal[-1]-notmatch'^f1-metrics\(sync-ok\):'-or(FindVisible 'WizardCompletionRecordingWarning' $false)){throw 'Durable retry success not proved'}
 $p=Probe;if(!(PositiveRoot $p)-or!(SameRoot $initial $p)-or[NativePositiveFixture]::Identity($root,$true)-cne$rootId){throw 'Actual original registered root unqualified'}
 $hash=(Get-FileHash -LiteralPath $dstFile).Hash
 if($hash-cne$expected-or(Get-Item -LiteralPath $dstFile).Length-ne1048576-or(Get-FileHash -LiteralPath $srcFile).Hash-cne$expected){throw 'Actual original hydrated bytes differ'}
 Save 'retry-success-root.json' $p
 Capsule 'retry-success' $m $tr (ProxyControl '__stats')
 Save 'retry-bytes.json' @{sha256=$hash;bytes=1048576;originalRemote=$true;actualHydration=$true}
 Click 'WizardDone';$phase='detach';$detach=DetachOwned;Save 'detached.json' $detach
 if(!$second.WaitForExit(20000)-or$second.ExitCode-ne0){throw 'Retry child natural detach terminal unconfirmed'}
 $phase='quit';Require-OwnedDesktopStop $proc;$guiExit=$proc.ExitCode
 if((StartupFingerprint)-cne$startup-or[NativePositiveFixture]::Identity($fixture)-cne$fixtureId-or[NativePositiveFixture]::Identity($root)-cne$rootId){throw 'Final original scope changed'}
 $finished=$true
}catch{$errorType=$_.Exception.GetType().FullName;$errorLine=$_.InvocationInfo.ScriptLineNumber;Save 'hold.json' @{phase=$phase;type=$errorType;line=$errorLine;noForce=$true}}
finally{
 # On ambiguous UI/child state preserve this fresh machine's private fixture.
 if(!$proc-or$proc.HasExited){
  if($srvProc-and!$srvProc.HasExited){try{
   if(!(TestOwnedImage $srvProc $cliExe)-or$srvProc.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$birth-or[NativePositiveFixture]::Identity($srvState)-cne$serverStateId){throw 'Server identity'}
   $marker=Join-Path $srvState 'cloud-media.stop.request';$tmp=Join-Path $srvState ('cloud-media.stop-publish-'+[guid]::NewGuid().ToString('N')+'.tmp')
   if(Test-Path -LiteralPath $marker){throw 'Marker collision'};$f=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$f.WriteByte(49);$f.Flush($true)}finally{$f.Dispose()};[IO.File]::Move($tmp,$marker,$false)
   if(!$srvProc.WaitForExit(30000)-or$srvProc.ExitCode-ne0-or(Test-Path -LiteralPath $marker)){throw 'Server natural stop'};$serverExit=$srvProc.ExitCode
  }catch{$stopErrors+='server cooperative terminal unknown'}}
  if((!$srvProc-or$srvProc.HasExited)-and$prxProc-and!$prxProc.HasExited){try{if($prxProc.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$proxyBirth){throw 'Proxy birth'};[void](ProxyControl '__stop' 'POST');if(!$prxProc.WaitForExit(30000)-or$prxProc.ExitCode-ne0){throw 'Proxy natural exit'};$proxyExit=$prxProc.ExitCode}catch{$stopErrors+='proxy cooperative terminal unknown'}}
 }else{$stopErrors+='GUI terminal unknown; preserve own endpoints'}
 foreach($record in $processRecords.Values){
  try{
   FinishCapture $record.process
   if(!$record.process.HasExited-and$record.label){Save "$($record.label)-identity-hold.json" @{pid=$record.process.Id;birth=[string]$record.birth;lastIdentity=$record.last;imageObserved=$record.observed;noForce=$true}}
  }catch{$stopErrors+='owned process receipt unavailable'}
 }
 if(!@($processRecords.Values|Where-Object{!$_.process.HasExited}).Count){$nodePin.Dispose();$cliPin.Dispose();$guiPin.Dispose()}
 if($finished-and$guiExit-eq0-and$serverExit-eq0-and$proxyExit-eq0-and!$stopErrors.Count){$status='PASS_N2_SAME_ARMED_FAILURE_MANUAL_RETRY_DURABLE_SUCCESS_DETACH'}
 Save 'terminal.json' @{scope='normal delivered263f installed Native OnDemand actual wizard';status=$status;phase=$phase;firstNatural=($null-ne$first-and$first.HasExited-and$first.ExitCode-eq0);secondNatural=($null-ne$second-and$second.HasExited-and$second.ExitCode-eq0);guiExit=$guiExit;serverExit=$serverExit;proxyExit=$proxyExit;stopErrors=$stopErrors;profile=$profile;fixture=$fixture;noForce=$true}
 if(Test-Path -LiteralPath $trace -PathType Leaf){$lines=@(Get-Content -LiteralPath $trace|Where-Object {$_-match'^DESKTOP (STARTUP GATE|SYNC AGENT START) V1 |^f1-metrics\(sync-(ok|error)\):'});$lines|Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'fixed-trace.log')}
}
if($status-cne'PASS_N2_SAME_ARMED_FAILURE_MANUAL_RETRY_DURABLE_SUCCESS_DETACH'){throw "N2 HOLD phase $phase (owned evidence retained)"}
Write-Output 'N2_ACTUAL_SAME_ARMED_FAILURE_MANUAL_RETRY_SUCCESS_PASS'