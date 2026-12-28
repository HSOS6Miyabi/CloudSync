# One future owned WVM visual-only capture of the real V2 product queue.
# No global explorer settings, F5, foreground forcing, account, or old test.
param([ValidateSet('Plan','Run')][string]$Mode='Plan')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$Pins=$null # future exact root-approved final source/artifact/host pins, not argv
$Selector='registered_joint_same_file_wide_policy_visual'
$ExpectedIds=@('1','3','4','5','6')
$ExpectedValues=@(
 'Included in sync scope / 已纳入同步范围',
 'Encryption enabled / 已启用加密',
 'Compression enabled / 已启用压缩',
 'Packing enabled / 已启用打包',
 'Self-hosted preview enabled / 已启用自托管缩略图')
$ResourceIds=@(202,241,242,243,244)
$ObserverBlob='56f9f209c40cdc6bc55e00795e598d30d2f48c45'
$FixtureBlob='706817bdf9cbadc271aa4ebeee019d689cd2a7a0'
$WidePrimitiveSha='B096468B5CAA9F6CA12221F79F9A0DFBE6670ECFB48ACE1BD39D2DCA4CD3BED7'
function Exact-File($p,[string]$sha,[long]$bytes){
 $f=Get-Item -LiteralPath $p -Force
 if($f.PSIsContainer -or $f.FullName -cne $p -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $f.Length -ne $bytes -or (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -cne $sha){throw 'HOLD exact input changed'}
}
function Exact-OrdinaryDirectory([string]$p){
 $d=Get-Item -LiteralPath $p -Force
 if(!$d.PSIsContainer -or $d.FullName -cne $p){throw 'HOLD directory canonical identity'}
 for($x=$d;$null-ne$x;$x=$x.Parent){if($x.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'HOLD redirected directory'}}
}
function Save-NewJson([string]$p,$value){
 $f=[IO.File]::Open($p,'CreateNew','Write','None');try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 14));$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function Assert-PrivateOwnedEmpty([string]$p,[string]$sid,[string]$physical){
 Exact-OrdinaryDirectory $p
 if([ExplorerInput]::LegacyIdentity($p)-cne$physical-or@(Get-ChildItem -LiteralPath $p -Force).Count){throw 'HOLD private exact empty directory differs'}
 $acl=Get-Acl -LiteralPath $p
 if(!$acl.AreAccessRulesProtected-or$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-cne$sid){throw 'HOLD private directory DACL/owner differs'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));$seen=@{}
 foreach($rule in $rules){
  $who=$rule.IdentityReference.Value
  if($who-notin@($sid,'S-1-5-18','S-1-5-32-544')-or$rule.IsInherited-or$rule.AccessControlType-ne'Allow'-or
     $seen.ContainsKey($who)){throw 'HOLD private directory has unqualified/inherited ACE'}
  if(([int]$rule.FileSystemRights-band0x1f01ff)-ne0x1f01ff-or
     [int]$rule.InheritanceFlags-ne3-or[int]$rule.PropagationFlags-ne0){throw 'HOLD private directory expected full inheritable owner rights unavailable'}
  $seen[$who]=$true
 }
 if($rules.Count-ne3-or!$seen.ContainsKey($sid)){throw 'HOLD private directory expected owner/SYSTEM/admin principals'}
}
function Assert-HeldArtifact([IO.FileStream]$lease,$pin){
 if($lease.Length-ne$pin.bytes){throw 'HOLD held artifact extent differs'}
 $lease.Position=0;$sha=[Security.Cryptography.SHA256]::Create()
 try{$hash=[BitConverter]::ToString($sha.ComputeHash($lease)).Replace('-','')}finally{$sha.Dispose()}
 $lease.Position=0
 if($hash-cne$pin.sha){throw 'HOLD held artifact SHA differs'}
}
function Assert-PrivateInheritedChild([string]$p,[string]$sid,[bool]$directory){
 $f=Get-Item -LiteralPath $p -Force
 if($f.PSIsContainer-ne$directory-or$f.FullName-cne$p-or($f.Attributes-band[IO.FileAttributes]::ReparsePoint)){
  throw 'HOLD exact child type/identity differs'}
 $acl=Get-Acl -LiteralPath $p
 if($acl.AreAccessRulesProtected-or$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-cne$sid){throw 'HOLD unexpected child owner/inheritance'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));$seen=@{}
 foreach($rule in $rules){
  $who=$rule.IdentityReference.Value
  if($who-notin@($sid,'S-1-5-18','S-1-5-32-544')-or!$rule.IsInherited-or$rule.AccessControlType-ne'Allow'-or
     $seen.ContainsKey($who)-or([int]$rule.FileSystemRights-band0x1f01ff)-ne0x1f01ff-or
     [int]$rule.PropagationFlags-ne0){throw 'HOLD unqualified inherited child ACE'}
  if($directory-and[int]$rule.InheritanceFlags-ne3){throw 'HOLD child directory inheritance differs'}
  if(!$directory-and[int]$rule.InheritanceFlags-ne0){throw 'HOLD child file inheritance differs'}
  $seen[$who]=$true
 }
 if($rules.Count-ne3-or!$seen.ContainsKey($sid)){throw 'HOLD private child principals differ'}
}
function Read-HeldUtf8([IO.FileStream]$lease,$pin){
 Assert-HeldArtifact $lease $pin
 if($lease.Length-lt1-or$lease.Length-gt2MB){throw 'HOLD helper extent bound'}
 $bytes=New-Object byte[] ([int]$lease.Length);$offset=0
 while($offset-lt$bytes.Length){$n=$lease.Read($bytes,$offset,$bytes.Length-$offset);if(!$n){throw 'HOLD helper short read'};$offset+=$n}
 if($lease.ReadByte()-ne-1){throw 'HOLD helper EOF differs'}
 Assert-HeldArtifact $lease $pin
 # Decode only the held verified bytes, never re-open or parse a path.
 $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
 if($text.Length-gt0-and$text[0]-eq[char]0xfeff){$text=$text.Substring(1)}
 return $text
}
function Read-ExactObserverDefinitions([string]$text){
 $tok=$null;$err=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tok,[ref]$err)
 if($err.Count){throw 'HOLD observer AST'}
 $statements=@($ast.EndBlock.Statements)
 $native=@($statements|Where-Object{$_-is[Management.Automation.Language.IfStatementAst]-and
   $_.Extent.Text.StartsWith("if (-not ('CloudSyncA3Native' -as [type])) {",[StringComparison]::Ordinal)})
 $needed=@('Assert-ObservedCustomStateVector','Classify-StatusPixels','Save-ExplorerWindowAndCrop')
 $functions=@($statements|Where-Object{$_-is[Management.Automation.Language.FunctionDefinitionAst]-and$_.Name-in$needed})
 if($native.Count-ne1-or$functions.Count-ne$needed.Count-or('CloudSyncA3Native'-as[type])){throw 'HOLD exact observer definitions unavailable'}
 # Do not dot-source the original file: its top-level legacy pure self-test,
 # broad matrix, registry scanning and other functions are not invoked.
 return (($native[0].Extent.Text)+[char]10+(($functions|ForEach-Object{$_.Extent.Text})-join[char]10))
}
function ShellWindowsSnapshot($shell){
 $result=@{}
 foreach($w in @($shell.Windows())){
  try{$h=[long]$w.HWND;$path=[string]$w.Document.Folder.Self.Path;if($h -gt 0 -and $path){$result[[string]$h]=$path}}catch{}
 }
 return $result
}
function New-OwnedExplorerWindow($shell,[string]$folder){
 $prior=ShellWindowsSnapshot $shell
 if(@($prior.Values|Where-Object{$_-ceq$folder}).Count){throw 'HOLD target already has a window'}
 # /n requests a new window. Never qualify an old HWND even if Shell reuses it.
 $explorer=Join-Path $env:windir 'explorer.exe'
 Start-Process -FilePath $explorer -ArgumentList ('/n,"'+$folder+'"') -ErrorAction Stop
 $clock=[Diagnostics.Stopwatch]::StartNew()
 do{
  $now=ShellWindowsSnapshot $shell
  foreach($k in $prior.Keys){if(!$now.ContainsKey($k)-or$now[$k]-cne$prior[$k]){throw 'HOLD existing Explorer window changed'}}
  $matches=@($shell.Windows()|Where-Object{
    try{!$prior.ContainsKey([string]([long]$_.HWND))-and[string]$_.Document.Folder.Self.Path-ceq$folder}catch{$false}
  })
  if($matches.Count-gt1){throw 'HOLD own window ambiguous'}
  if($matches.Count-eq1){return $matches[0]}
  Start-Sleep -Milliseconds 100
 }while($clock.Elapsed.TotalSeconds-lt15)
 throw 'HOLD no new uniquely bound Explorer window'
}
function Initialize-OwnedWindowIdentity {
 if('ExplorerInput' -as [type]){throw 'HOLD unexpected helper already loaded'}
 Add-Type -AssemblyName UIAutomationClient
 Add-Type -AssemblyName UIAutomationTypes
 Add-Type -AssemblyName System.Drawing
 Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.IO;
using Microsoft.Win32.SafeHandles;
public sealed class WideBoundedRaw : Stream {
 readonly FileStream file;readonly long cap;long seen,kept;
 public WideBoundedRaw(FileStream f,long max){file=f;cap=max;}
 public long Observed {get{return seen;}} public long Retained {get{return kept;}}
 public bool Overflow {get{return seen>cap;}}
 public override bool CanRead {get{return false;}} public override bool CanSeek {get{return false;}}
 public override bool CanWrite {get{return true;}} public override long Length {get{return kept;}}
 public override long Position {get{return kept;}set{throw new NotSupportedException();}}
 public override void Write(byte[] b,int offset,int count){
   checked{seen+=count;} int allowed=(int)Math.Min((long)count,Math.Max(0,cap-kept));
   if(allowed>0){file.Write(b,offset,allowed);kept+=allowed;}
 }
 public override void Flush(){file.Flush();}
 public void FlushExact(){file.Flush(true);}
 protected override void Dispose(bool disposing){if(disposing)file.Dispose();base.Dispose(disposing);}
 public override int Read(byte[] b,int offset,int count){throw new NotSupportedException();}
 public override long Seek(long offset,SeekOrigin origin){throw new NotSupportedException();}
 public override void SetLength(long value){throw new NotSupportedException();}
}
public static class ExplorerInput {
 [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr h,uint flags);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
 [StructLayout(LayoutKind.Sequential)] struct FILETIME{public uint Low,High;}
 [StructLayout(LayoutKind.Sequential)] struct INFO {
  public uint Attributes;public FILETIME Creation,Access,Write;public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out INFO i);
 public static string LegacyIdentity(string p){
  using(var h=CreateFileW(p,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
   INFO i;if(h.IsInvalid||!GetFileInformationByHandle(h,out i)||i.Volume==0||(i.IndexHigh==0&&i.IndexLow==0))throw new InvalidOperationException("identity unavailable");
   return i.Volume.ToString("x8")+":"+(((ulong)i.IndexHigh<<32)|i.IndexLow).ToString("x16");
  }
 }
}
"@
}
# Read bounded stdout from exact original owned child, preserve raw bytes.
function Read-OwnedStage($child,$stdout,$transcript,[ref]$offset,[string]$stage,[int]$seconds){
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $buffer=New-Object byte[] 8192
 do{
  $text=[Text.Encoding]::UTF8.GetString($transcript.ToArray())
  $lineEnd=$text.IndexOf([char]10,$offset.Value)
  while($lineEnd-ge0){
   $line=$text.Substring($offset.Value,$lineEnd-$offset.Value).TrimEnd([char]13);$offset.Value=$lineEnd+1
   if($line.StartsWith('WIDE_POLICY_JSON:',[StringComparison]::Ordinal)){
    $v=$line.Substring(17)|ConvertFrom-Json
    if($v.stage-cne$stage){throw 'HOLD unexpected visual stage'}
    return $v
   }
   $lineEnd=$text.IndexOf([char]10,$offset.Value)
  }
  if($transcript.Length-gt1MB){throw 'HOLD fixture transcript bound'}
  $left=[int][Math]::Max(1,($seconds-$clock.Elapsed.TotalSeconds)*1000)
  $task=$child.StandardOutput.BaseStream.ReadAsync($buffer,0,$buffer.Length)
  # On timeout leave the original process to its bounded natural fixture
  # deadline. Preserve the outstanding read and flush on terminal.
  if(!$task.Wait($left)){
    $script:WidePendingRead=$task;$script:WidePendingBuffer=$buffer
    Save-NewJson (Join-Path $Pins.output 'hold.json') @{status='live_hold';phase=$stage;pid=$child.Id;forced=$false;terminalObserved=$false}
    throw 'HOLD visual stage deadline'
  }
  $n=$task.Result;if(!$n){throw 'HOLD fixture ended before exact stage'}
  $stdout.Write($buffer,0,$n);$stdout.Flush();$transcript.Write($buffer,0,$n)
 }while($clock.Elapsed.TotalSeconds-lt$seconds)
 throw 'HOLD visual stage deadline'
}
function Verify-StagePaths($stage,[string]$parent){
 foreach($key in @('base','root','directory','target','root_id','file_id','token')){if([string]::IsNullOrWhiteSpace([string]$stage.$key)){throw 'HOLD stage binding missing'}}
 if($stage.token-notmatch'^[a-f0-9]{64}$'-or[IO.Path]::GetDirectoryName($stage.base)-cne$parent-or
    [IO.Path]::GetFileName($stage.base)-notlike'cs-wide-policy-*'-or$stage.root-cne(Join-Path $stage.base 'root')-or
    $stage.directory-cne(Join-Path $stage.root 'vault')-or$stage.target-cne(Join-Path $stage.directory 'sample.txt')){
    throw 'HOLD stage escaped exact synthetic parent'
 }
 foreach($p in @($stage.base,$stage.root,$stage.directory)){Exact-OrdinaryDirectory $p}
 foreach($p in @($stage.base,$stage.root,$stage.directory,(Join-Path $stage.base 'state'))){Assert-PrivateInheritedChild $p $Pins.sid $true}
 Assert-PrivateInheritedChild $stage.target $Pins.sid $false
 if([ExplorerInput]::LegacyIdentity($stage.root)-cne$stage.root_id-or[ExplorerInput]::LegacyIdentity($stage.target)-cne$stage.file_id){
    throw 'HOLD independent physical root/item changed'}
}
# Only the exact strict helper's function definitions may be loaded. The
# old detached controller top-level Plan/Run/PureSelfTest is never executed.
function Import-WidePrimitives([string]$text){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'HOLD helper AST'}
 $required=@('Assert-WideExactSnapshotIdentity','Assert-WideOwnedShellWindow','Assert-WideCellGeometry',
 'Initialize-WideColumnHelper','Assert-WideOwnerFence','Get-WideExactTargetRow','Assert-WideFrameStable',
 'Assert-WideFreshCapturePaths','Assert-WideNonblankPng','Save-WideOwnedView')
 $functions=@($ast.FindAll({param($x)$x-is[Management.Automation.Language.FunctionDefinitionAst]},$false)|Where-Object{$_.Name-in$required})
 if($functions.Count-ne$required.Count){throw 'HOLD helper function set'}
 return (($functions|ForEach-Object{$_.Extent.Text}) -join [char]10)
}
function New-ActualItemVectorSnapshot([string]$Target,[string]$ExpectedIdentityJson,[string]$ExpectedFqid,[string]$ExpectedModule){
 $before=[CloudSyncA3Native]::GetFileIdentityJson($Target)
 if($before-cne$ExpectedIdentityJson){throw 'HOLD exact target physical identity changed'}
 $properties=[CloudSyncA3Native]::ReadShellProperties($Target)
 $icons=@($ResourceIds|ForEach-Object{$ExpectedModule+',-'+$_})
 Assert-ObservedCustomStateVector $properties $ExpectedFqid $ExpectedIds $ExpectedValues $icons|Out-Null
 $after=[CloudSyncA3Native]::GetFileIdentityJson($Target)
 Assert-WideExactSnapshotIdentity $before $after $ExpectedFqid ([string]$properties['CustomStatesStrictObservation'].fqid)
 # Policy-only file need not have any actual transfer in progress.
 return [ordered]@{identity=$after;fqid=$ExpectedFqid;ids=$ExpectedIds;icons=$icons;
 nativeStatus=$properties['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)'];policyOnly=$true}
}
if($Mode-ceq'Plan'){
 [ordered]@{status='PLAN_ONLY';selector=$Selector;source='cdbf6c200dd07bf7535684efc67d38b593dfbc5e';
  fixtureBlob=$FixtureBlob;controllerSha=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash;controllerBytes=(Get-Item -LiteralPath $PSCommandPath).Length;
  observerBlob=$ObserverBlob;widePrimitiveSha=$WidePrimitiveSha;exactArtifact='cargo test --test explorer_joint_wide_policy_visual --no-run';
  pinsPresent=($null-ne$Pins);rawRetentionEachBytes=1MB;
  host='authorized WVM Server x64 interactive';policyOnly=$true;id7=$false;ids=$ExpectedIds;resources=$ResourceIds;
  exactOwnDetailsMinPixels=360;ownedWindowOnly=$true;buildExecuted=$false;registrationAttempted=$false;captureAttempted=$false}|ConvertTo-Json;return
}
if($null-eq$Pins){throw 'HOLD exact final source/artifact/module/window-owner admission not pinned'}
# Future reviewed pin revision can enable this branch only after independent
# source/runner/host approval. Never run the old full four-view matrix.
# Future exact pins are reviewed constants, never argv/environment owner grant.
foreach($k in @('test','desktop','observer','primitives','parent','parentId','output','outputId','host','session','sid','source','sourceTree','ownerApproval')){
 if($null-eq$Pins.$k){throw "HOLD missing exact pin $k"}
}
if($Pins.ownerApproval-cne'EXACT_WVM_OWNED_POLICY_VISUAL_ROOT_GO'){throw 'HOLD no actual scoped owner approval'}
$os=Get-CimInstance Win32_OperatingSystem
if($os.Caption-cne$Pins.host-or$os.ProductType-ne3-or$os.BuildNumber-cne'26100'-or
 [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()-cne'X64'-or
 [Diagnostics.Process]::GetCurrentProcess().SessionId-ne$Pins.session-or
 ![Environment]::UserInteractive-or[Security.Principal.WindowsIdentity]::GetCurrent().User.Value-cne$Pins.sid){throw 'HOLD exact authorized WVM session differs'}
foreach($artifact in @($Pins.test,$Pins.desktop,$Pins.observer,$Pins.primitives)){Exact-File $artifact.path $artifact.sha $artifact.bytes}
if($Pins.primitives.sha-cne$WidePrimitiveSha){throw 'HOLD detached helper differs'}
if([IO.Path]::GetDirectoryName($Pins.parent)-cne[IO.Path]::GetDirectoryName($Pins.output)-or
 [IO.Path]::GetFileName($Pins.parent)-notmatch'^cs-wide-owned-[a-f0-9]{16}$'-or
 [IO.Path]::GetFileName($Pins.output)-notmatch'^cs-wide-output-[a-f0-9]{16}$'){throw 'HOLD exact new sibling directories'}
Exact-OrdinaryDirectory ([IO.Path]::GetDirectoryName($Pins.parent))
Initialize-OwnedWindowIdentity
# Future qualified owner supplies two pre-created, unused protected private
# dirs and their actual IDs. Controller does not alter ACL or repair any dir.
Assert-PrivateOwnedEmpty $Pins.parent $Pins.sid $Pins.parentId
Assert-PrivateOwnedEmpty $Pins.output $Pins.sid $Pins.outputId
$env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST='1'
$observerLease=[IO.File]::Open($Pins.observer.path,'Open','Read','Read')
$primitiveLease=[IO.File]::Open($Pins.primitives.path,'Open','Read','Read')
$observerText=Read-HeldUtf8 $observerLease $Pins.observer
$primitiveText=Read-HeldUtf8 $primitiveLease $Pins.primitives
. ([scriptblock]::Create((Read-ExactObserverDefinitions $observerText)))
. ([scriptblock]::Create((Import-WidePrimitives $primitiveText)))
Initialize-WideColumnHelper
$shell=New-Object -ComObject Shell.Application
$lease=[IO.File]::Open($Pins.test.path,'Open','Read','Read')
$desktopLease=[IO.File]::Open($Pins.desktop.path,'Open','Read','Read')
$stdout=[WideBoundedRaw]::new([IO.File]::Open((Join-Path $Pins.output 'stdout.raw'),'CreateNew','Write','Read'),1MB)
$stderr=[WideBoundedRaw]::new([IO.File]::Open((Join-Path $Pins.output 'stderr.raw'),'CreateNew','Write','Read'),1MB)
$transcript=[IO.MemoryStream]::new()
$child=[Diagnostics.Process]::new()
$psi=[Diagnostics.ProcessStartInfo]::new($Pins.test.path);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
$psi.WorkingDirectory=$Pins.parent;$psi.Arguments="--exact $Selector --ignored --nocapture"
$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.RedirectStandardInput=$true
foreach($key in @($psi.EnvironmentVariables.Keys)){if($key -match '^(CLOUDSYNC_|CS_|WPS_|NWAFU_|RESTIC_|AWS_|CARGO_|RUST)'){ $psi.EnvironmentVariables.Remove($key) }}
foreach($entry in @{
 CLOUDSYNC_CFAPI_TEST='1';CLOUDSYNC_EXPLORER_TEST='1';CLOUDSYNC_WIDE_POLICY_VISUAL='1';
 CLOUDSYNC_WIDE_POLICY_PARENT=$Pins.parent;CLOUDSYNC_DESKTOP_ICON_EXE=$Pins.desktop.path;
 TEMP=$Pins.parent;TMP=$Pins.parent
}.GetEnumerator()){$psi.EnvironmentVariables[$entry.Key]=$entry.Value}
$child.StartInfo=$psi;$started=$false;$errTask=$null;$window=$null;$hwnd=0;$ownerPid=0;$birth=0;$offset=0
$capture=$null;$retired=$null;$prepared=$null;$issue=$null;$exit=$null; $script:WidePendingRead=$null;$script:WidePendingBuffer=$null
try{
 Assert-HeldArtifact $lease $Pins.test;Assert-HeldArtifact $desktopLease $Pins.desktop
 if(!$child.Start()){throw 'HOLD exact test child not started'};$started=$true
 $errTask=$child.StandardError.BaseStream.CopyToAsync($stderr)
 Save-NewJson (Join-Path $Pins.output 'start.json') @{source=$Pins.source;tree=$Pins.sourceTree;pid=$child.Id;birthUtc=$child.StartTime.ToUniversalTime().ToString('o');artifact=$Pins.test}
 $prepared=Read-OwnedStage $child $stdout $transcript ([ref]$offset) 'prepared' 30
 Verify-StagePaths $prepared $Pins.parent
 if($prepared.policy_only-ne$true){throw 'HOLD fixture policy scope differs'}
 $window=New-OwnedExplorerWindow $shell $prepared.directory
 $hwnd=[long]$window.HWND;[uint32]$ownerPid=0
 if([ExplorerInput]::GetAncestor([IntPtr]$hwnd,2)-ne[IntPtr]$hwnd-or
   ![ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$ownerPid)){throw 'HOLD new HWND owner unavailable'}
 $proc=Get-Process -Id $ownerPid -ErrorAction Stop
 if($proc.ProcessName-ne'explorer'-or$proc.SessionId-ne$Pins.session){throw 'HOLD new visual HWND process differs'}
 $birth=$proc.StartTime.ToUniversalTime().Ticks
 $child.StandardInput.WriteLine('owned-window:'+$prepared.token);$child.StandardInput.Flush()
 $ready=Read-OwnedStage $child $stdout $transcript ([ref]$offset) 'ready' 75
 Verify-StagePaths $ready $Pins.parent
 foreach($k in @('token','root','target','directory','root_id','file_id')){if([string]$ready.$k-cne[string]$prepared.$k){throw 'HOLD prepared/ready ownership drift'}}
 if($ready.policy_only-ne$true-or$ready.actual_queue_ack-ne$true-or$ready.id7-ne$false-or
   (@($ready.properties.custom_states|ForEach-Object{[string]$_.id})-join ',')-cne($ExpectedIds-join ',')-or
   [string]::IsNullOrWhiteSpace($ready.fqid)){throw 'HOLD actual queue policy vector absent'}
 $owner=[ordered]@{token=$ready.token;hwnd=$hwnd;pid=$ownerPid;birthUtcTicks=$birth;
   rootIdentity=$ready.root_id;targetIdentityJson=[CloudSyncA3Native]::GetFileIdentityJson($ready.target);
   fqid=$ready.fqid;folder=$ready.directory;target=$ready.target;module=$Pins.desktop.path;
   outputRoot=$Pins.output;dialogHwnd=0;dialogTitle=''}
 $verify={
   param($expected)
   if($child.HasExited){throw 'HOLD test owner ended'}
   Verify-StagePaths $ready $Pins.parent
   $w=@($shell.Windows()|Where-Object{[long]$_.HWND-eq$hwnd-and[string]$_.Document.Folder.Self.Path-ceq$ready.directory})
   if($w.Count-ne1){throw 'HOLD owned window changed'}
   [uint32]$pidNow=0
   if(![ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$pidNow)){throw 'HOLD current HWND PID unavailable'}
   $pNow=Get-Process -Id $pidNow -ErrorAction Stop
   $props=New-ActualItemVectorSnapshot $ready.target $owner.targetIdentityJson $ready.fqid $Pins.desktop.path
   [ordered]@{token=$ready.token;hwnd=[long]$w[0].HWND;pid=$pidNow;birthUtcTicks=$pNow.StartTime.ToUniversalTime().Ticks;
     rootIdentity=[ExplorerInput]::LegacyIdentity($ready.root);targetIdentityJson=$props.identity;
     fqid=$props.fqid;folder=[string]$w[0].Document.Folder.Self.Path;target=$ready.target;module=$Pins.desktop.path;
     outputRoot=$Pins.output;dialogHwnd=0;dialogTitle=''}
 }
 Assert-WideOwnerFence $owner $verify
 $window.Document.CurrentViewMode=4
 Assert-WideOwnerFence $owner $verify
 $null=[CloudSyncWideVisualColumn]::ReadOrWiden($window,360,$false)
 Assert-WideOwnerFence $owner $verify
 $capture=Save-WideOwnedView $window $owner 4 0 $verify (Join-Path $Pins.output 'details-full.png') (Join-Path $Pins.output 'details-row.png') (Join-Path $Pins.output 'details-policy-cell.png')
 Save-NewJson (Join-Path $Pins.output 'capture.json') @{policyOnly=$true;actualNativeQueue=$true;id7=$false;host=$os.Caption;capture=$capture;manualPixelReviewRequired=$true}
 Assert-WideOwnerFence $owner $verify
 $window.Quit();$window=$null
 $child.StandardInput.WriteLine('capture-complete:'+$ready.token);$child.StandardInput.Flush()
 $retired=Read-OwnedStage $child $stdout $transcript ([ref]$offset) 'retired' 45
 if($retired.token-cne$ready.token-or$retired.root_id-cne$ready.root_id-or$retired.file_id-cne$ready.file_id-or
   $retired.native_absence-ne$true-or$retired.content_unchanged-ne$true-or$retired.capture_stage_passed-ne$true){throw 'HOLD actual retirement differs'}
}catch{$issue=$_.Exception.Message}
finally{
 if($started){
   try{$child.StandardInput.Close()}catch{}
   # Natural wait/drain only, no force, no replay. A stuck process must be
   # reported live HOLD rather than treated as a completed screenshot.
   if($null-ne$script:WidePendingRead){
     # Stage returned bounded LIVE HOLD. Keep the original pending read and
     # do not start another until it completes; no forced teardown.
     try{while(!$script:WidePendingRead.Wait(1000)){};$n=$script:WidePendingRead.Result
       if($n){$stdout.Write($script:WidePendingBuffer,0,$n);$stdout.Flush()}
     }catch{if(!$issue){$issue='pending stdout terminal read'}}
   }
   try{$child.StandardOutput.BaseStream.CopyTo($stdout)}catch{if(!$issue){$issue='stdout terminal drain'}}
   $child.WaitForExit();$exit=$child.ExitCode
   if($null-ne$errTask){try{[void]$errTask.GetAwaiter().GetResult()}catch{if(!$issue){$issue='stderr terminal drain'}}}
 }
 if($window-and$hwnd-gt0-and$ownerPid-gt0-and$birth-gt0){
   try{
    [uint32]$actual=0
    if([long]$window.HWND-eq$hwnd-and[ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$actual)-and
       $actual-eq$ownerPid-and(Get-Process -Id $actual -ErrorAction Stop).StartTime.ToUniversalTime().Ticks-eq$birth-and
       [string]$window.Document.Folder.Self.Path-ceq$prepared.directory){$window.Quit()}
   }catch{if(!$issue){$issue='owned window close unknown'}}
 }
 $stdout.FlushExact();$stderr.FlushExact();$rawCounts=@{stdoutObserved=$stdout.Observed;stdoutRetained=$stdout.Retained;stderrObserved=$stderr.Observed;stderrRetained=$stderr.Retained;overflow=($stdout.Overflow-or$stderr.Overflow)}
 if($rawCounts.overflow-and!$issue){$issue='bounded raw overflow; natural drain completed'}
 try{Assert-HeldArtifact $lease $Pins.test;Assert-HeldArtifact $desktopLease $Pins.desktop}catch{if(!$issue){$issue='held artifact changed'}}
 $stdout.Dispose();$stderr.Dispose();$transcript.Dispose()
 try{Assert-HeldArtifact $observerLease $Pins.observer;Assert-HeldArtifact $primitiveLease $Pins.primitives}catch{if(!$issue){$issue='held helper changed'}}
 $observerLease.Dispose();$primitiveLease.Dispose();
 $lease.Dispose();$desktopLease.Dispose();$child.Dispose()
}
Save-NewJson (Join-Path $Pins.output 'terminal.json') @{source=$Pins.source;tree=$Pins.sourceTree;naturalExit=$started;exit=$exit;
 issue=$issue;rawCounts=$rawCounts;policyOnly=$true;id7=$false;capture=$capture;retired=$retired;manualPixelReviewRequired=$true}
if($issue-or$exit-ne0-or$null-eq$capture-or$null-eq$retired){throw 'HOLD real policy visual scope; retain own evidence, no replay'}
