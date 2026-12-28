# Owned WVM visual-only capture of the real V2 product queue (P1 Explorer visual acceptance).
# No global explorer settings, F5, foreground forcing, account, or old test replay.
param(
 [ValidateSet('Plan','Run','PureSelfTest')][string]$Mode='Plan',
 [string]$PinManifestPath='',
 [string]$RootGo=''
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$Pins=$null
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
$WidePrimitiveSha='7CF246FEC61D2C0C9368365632A8F093E453EC574FC306BA426C86B44DE13D32'
$WidePrimitiveBytes=39314
$WidePrimitiveBlob='a5ef4e7eaf715ed8c1c45f3b15d33a34bdae4f56'
$DefaultPrimitivesPath=Join-Path $PSScriptRoot 'windows-explorer-wide-policy-primitives.ps1'

function Get-GitLfBlobSha1([byte[]]$raw){
 $out=[IO.MemoryStream]::new($raw.Length)
 for($i=0;$i -lt $raw.Length;$i++){
  if($raw[$i] -eq 13 -and ($i+1) -lt $raw.Length -and $raw[$i+1] -eq 10){continue}
  $out.WriteByte($raw[$i])
 }
 $lf=$out.ToArray();$out.Dispose()
 $hdr=[Text.Encoding]::ASCII.GetBytes(('blob '+$lf.Length+[char]0))
 $buf=New-Object byte[] ($hdr.Length+$lf.Length)
 [Buffer]::BlockCopy($hdr,0,$buf,0,$hdr.Length)
 [Buffer]::BlockCopy($lf,0,$buf,$hdr.Length,$lf.Length)
 $sha1=[Security.Cryptography.SHA1]::Create()
 try{return ([BitConverter]::ToString($sha1.ComputeHash($buf)).Replace('-','').ToLowerInvariant())}finally{$sha1.Dispose()}
}
function Exact-ScriptOrBlob([string]$p,[string]$sha,[long]$bytes,[string]$gitBlob=''){
 $f=Get-Item -LiteralPath $p -Force
 if($f.PSIsContainer -or $f.FullName -cne $p -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -lt 1 -or $f.Length -gt 2MB){
  throw "HOLD exact script input invalid: $p"
 }
 if($f.Length -eq $bytes -and (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ceq $sha){return}
 if(![string]::IsNullOrWhiteSpace($gitBlob)){
  $raw=[IO.File]::ReadAllBytes($p)
  if([Array]::IndexOf($raw,[byte]0) -lt 0 -and (Get-GitLfBlobSha1 $raw) -ceq $gitBlob){return}
 }
 throw "HOLD exact input changed: $p"
}

function Canonical-LegacyId([string]$id){
 if($id -cnotmatch '^[0-9a-f]{1,8}:[0-9a-f]{1,16}$'){throw 'HOLD malformed legacy physical ID'}
 $parts=$id.Split(':')
 $volume=[Convert]::ToUInt64($parts[0],16);$file=[Convert]::ToUInt64($parts[1],16)
 if($volume -eq 0 -or $file -eq 0){throw 'HOLD zero legacy physical ID'}
 return ($volume.ToString('x8')+':'+$file.ToString('x16'))
}
function Exact-File($p,[string]$sha,[long]$bytes){
 $f=Get-Item -LiteralPath $p -Force
 if($f.PSIsContainer -or $f.FullName -cne $p -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $f.Length -ne $bytes -or (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -cne $sha){throw "HOLD exact input changed: $p"}
}
function Exact-OrdinaryDirectory([string]$p){
 $d=Get-Item -LiteralPath $p -Force
 if(!$d.PSIsContainer -or $d.FullName -cne $p){throw 'HOLD directory canonical identity'}
 for($x=$d;$null -ne $x;$x=$x.Parent){if($x.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'HOLD redirected directory'}}
}
function Save-NewJson([string]$p,$value){
 $f=[IO.File]::Open($p,'CreateNew','Write','None');try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 14));$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function Assert-PrivateOwnedEmpty([string]$p,[string]$sid,[string]$physical){
 Exact-OrdinaryDirectory $p
 if([ExplorerInput]::LegacyIdentity($p) -cne $physical -or @(Get-ChildItem -LiteralPath $p -Force).Count){throw 'HOLD private exact empty directory differs'}
 $acl=Get-Acl -LiteralPath $p
 if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'HOLD private directory DACL/owner differs'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));$seen=@{}
 foreach($rule in $rules){
  $who=$rule.IdentityReference.Value
  if($who -notin @($sid,'S-1-5-18','S-1-5-32-544') -or $rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or
     $seen.ContainsKey($who)){throw 'HOLD private directory has unqualified/inherited ACE'}
  if(([int]$rule.FileSystemRights -band 0x1f01ff) -ne 0x1f01ff -or
     [int]$rule.InheritanceFlags -ne 3 -or [int]$rule.PropagationFlags -ne 0){throw 'HOLD private directory expected full inheritable owner rights unavailable'}
  $seen[$who]=$true
 }
 if($rules.Count -ne 3 -or !$seen.ContainsKey($sid)){throw 'HOLD private directory expected owner/SYSTEM/admin principals'}
}
function Assert-HeldArtifact([IO.FileStream]$lease,$pin,[string]$gitBlob=''){
 $lease.Position=0;$sha=[Security.Cryptography.SHA256]::Create()
 try{$hash=[BitConverter]::ToString($sha.ComputeHash($lease)).Replace('-','')}finally{$sha.Dispose()}
 $lease.Position=0
 if($lease.Length -eq $pin.bytes -and $hash -ceq $pin.sha){return}
 if(![string]::IsNullOrWhiteSpace($gitBlob) -and $lease.Length -ge 1 -and $lease.Length -le 2MB){
  $raw=New-Object byte[] ([int]$lease.Length);$off=0
  while($off -lt $raw.Length){$n=$lease.Read($raw,$off,$raw.Length-$off);if(!$n){throw 'HOLD held short read'};$off+=$n}
  $lease.Position=0
  if([Array]::IndexOf($raw,[byte]0) -lt 0 -and (Get-GitLfBlobSha1 $raw) -ceq $gitBlob){return}
 }
 throw 'HOLD held artifact SHA differs'
}
function Assert-PrivateInheritedChild([string]$p,[string]$sid,[bool]$directory,[bool]$qualifiedCloud=$false){
 $f=Get-Item -LiteralPath $p -Force
 if($f.PSIsContainer -ne $directory -or $f.FullName -cne $p -or (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -and !$qualifiedCloud)){
  throw 'HOLD exact child type/identity differs'}
 $acl=Get-Acl -LiteralPath $p
 if($acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'HOLD unexpected child owner/inheritance'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));$seen=@{}
 foreach($rule in $rules){
  $who=$rule.IdentityReference.Value
  if($who -notin @($sid,'S-1-5-18','S-1-5-32-544') -or !$rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or
     $seen.ContainsKey($who) -or ([int]$rule.FileSystemRights -band 0x1f01ff) -ne 0x1f01ff -or
     [int]$rule.PropagationFlags -ne 0){throw 'HOLD unqualified inherited child ACE'}
  if($directory -and [int]$rule.InheritanceFlags -ne 3){throw 'HOLD child directory inheritance differs'}
  if(!$directory -and [int]$rule.InheritanceFlags -ne 0){throw 'HOLD child file inheritance differs'}
  $seen[$who]=$true
 }
 if($rules.Count -ne 3 -or !$seen.ContainsKey($sid)){throw 'HOLD private child principals differ'}
}
function Read-HeldUtf8([IO.FileStream]$lease,$pin,[string]$gitBlob=''){
 Assert-HeldArtifact $lease $pin $gitBlob
 if($lease.Length -lt 1 -or $lease.Length -gt 2MB){throw 'HOLD helper extent bound'}
 $bytes=New-Object byte[] ([int]$lease.Length);$offset=0
 while($offset -lt $bytes.Length){$n=$lease.Read($bytes,$offset,$bytes.Length-$offset);if(!$n){throw 'HOLD helper short read'};$offset+=$n}
 if($lease.ReadByte() -ne -1){throw 'HOLD helper EOF differs'}
 Assert-HeldArtifact $lease $pin $gitBlob
 $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
 if($text.Length -gt 0 -and $text[0] -eq [char]0xfeff){$text=$text.Substring(1)}
 return $text
}
function Read-ExactObserverDefinitions([string]$text){
 $tok=$null;$err=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tok,[ref]$err)
 if($err.Count){throw 'HOLD observer AST'}
 $statements=@($ast.EndBlock.Statements)
 $native=@($statements|Where-Object{$_ -is [Management.Automation.Language.IfStatementAst] -and
   $_.Extent.Text.StartsWith("if (-not ('CloudSyncA3Native' -as [type])) {",[StringComparison]::Ordinal)})
 $needed=@('Assert-ObservedCustomStateVector','Classify-StatusPixels','Save-ExplorerWindowAndCrop')
 $functions=@($statements|Where-Object{$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $needed})
 if($native.Count -ne 1 -or $functions.Count -ne $needed.Count -or ('CloudSyncA3Native' -as [type])){throw 'HOLD exact observer definitions unavailable'}
 return (($native[0].Extent.Text)+[char]10+(($functions|ForEach-Object{$_.Extent.Text})-join[char]10))
}
function Import-WidePrimitives([string]$text){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'HOLD helper AST'}
 $required=@('Assert-WideExactSnapshotIdentity','Resolve-WideStatusCellLayout','Assert-WideOwnedShellWindow',
  'Assert-WideCellGeometry','Initialize-WideColumnHelper','Assert-WideOwnerFence','Get-WideExactTargetRow',
  'Assert-WideFrameStable','Assert-WideFreshCapturePaths','Assert-WideNonblankPng','Save-WideOwnedView',
  'Save-WideOwnedPropertiesDetails')
 $functions=@($ast.FindAll({param($x)$x -is [Management.Automation.Language.FunctionDefinitionAst]},$false)|Where-Object{$_.Name -in $required})
 if($functions.Count -ne $required.Count){throw "HOLD helper function set ($($functions.Count)/$($required.Count))"}
 return (($functions|ForEach-Object{$_.Extent.Text}) -join [char]10)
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
 if(@($prior.Values|Where-Object{$_ -ceq $folder}).Count){throw 'HOLD target already has a window'}
 $explorer=Join-Path $env:windir 'explorer.exe'
 Start-Process -FilePath $explorer -ArgumentList ('/n,"'+$folder+'"') -ErrorAction Stop
 $clock=[Diagnostics.Stopwatch]::StartNew()
 do{
  $now=ShellWindowsSnapshot $shell
  foreach($k in $prior.Keys){if(!$now.ContainsKey($k) -or $now[$k] -cne $prior[$k]){throw 'HOLD existing Explorer window changed'}}
  $matches=@($shell.Windows()|Where-Object{
    try{!$prior.ContainsKey([string]([long]$_.HWND)) -and [string]$_.Document.Folder.Self.Path -ceq $folder}catch{$false}
  })
  if($matches.Count -gt 1){throw 'HOLD own window ambiguous'}
  if($matches.Count -eq 1){return $matches[0]}
  Start-Sleep -Milliseconds 100
 }while($clock.Elapsed.TotalSeconds -lt 15)
 throw 'HOLD no new uniquely bound Explorer window'
}
function Initialize-OwnedWindowIdentity {
 if('ExplorerInput' -as [type]){throw 'HOLD unexpected helper already loaded'}
 Add-Type -AssemblyName UIAutomationClient
 Add-Type -AssemblyName UIAutomationTypes
 Add-Type -AssemblyName WindowsBase
 Add-Type -AssemblyName System.Drawing
 Add-Type -AssemblyName System.Windows.Forms
 Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.IO;
using System.Text;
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
public sealed class PropertySheetTabSelection {
 public int tabCount;
 public int index;
 public IntPtr pageHwnd;
 public string pageTitle;
}
public static class ExplorerInput {
 [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr h,uint flags);
 [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr h,uint cmd);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int cmd);
 [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h,int x,int y,int w,int ht,bool repaint);
 [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint msg,IntPtr w,IntPtr l);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h,uint msg,IntPtr w,IntPtr l);
 [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr hDlg,int id);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder sb,int max);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder sb,int max);
 public delegate bool EnumProc(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr hParent,EnumProc p,IntPtr l);
 [StructLayout(LayoutKind.Sequential)] public struct PhysicalRect{public int Left,Top,Right,Bottom;}
 [DllImport("user32.dll",SetLastError=true)] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr value);
 [DllImport("user32.dll")] static extern IntPtr GetThreadDpiAwarenessContext();
 [DllImport("user32.dll")] static extern bool AreDpiAwarenessContextsEqual(IntPtr a,IntPtr b);
 [DllImport("user32.dll")] static extern int GetAwarenessFromDpiAwarenessContext(IntPtr value);
 [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr hwnd);
 [DllImport("user32.dll",SetLastError=true)] static extern bool GetWindowRect(IntPtr hwnd,out PhysicalRect r);
 [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr hwnd,uint attribute,out PhysicalRect r,uint bytes);
 public sealed class PhysicalGeometry {public uint Dpi;public PhysicalRect Window;public PhysicalRect Dwm;}
 public static uint WindowDpi(IntPtr hwnd){uint d=GetDpiForWindow(hwnd);if(d<48||d>768)throw new InvalidOperationException("invalid window DPI");return d;}
 public static IntPtr EnterPhysical(){
   var pmv2=new IntPtr(-4);var old=SetThreadDpiAwarenessContext(pmv2);
   if(old==IntPtr.Zero)throw new InvalidOperationException("PMv2 thread DPI context unavailable");
   if(!AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(),pmv2)){SetThreadDpiAwarenessContext(old);throw new InvalidOperationException("PMv2 thread DPI readback differs");}
   return old;
 }
 public static void RestorePhysical(IntPtr previous){
   if(previous==IntPtr.Zero||SetThreadDpiAwarenessContext(previous)==IntPtr.Zero)throw new InvalidOperationException("thread DPI context restore failed");
   var actual=GetThreadDpiAwarenessContext();
   int prevAw=GetAwarenessFromDpiAwarenessContext(previous);
   int actAw=GetAwarenessFromDpiAwarenessContext(actual);
   // Loading UIAutomationCore.dll upgrades a process-default UNAWARE (0) handle to SYSTEM_AWARE (1).
   // Restoring the saved process-default handle leaves the thread in its current process-default awareness (0 or 1), never stuck in PMv2 (2).
   if(!AreDpiAwarenessContextsEqual(actual,previous)&&!(prevAw==0&&actAw==1))throw new InvalidOperationException("thread DPI context restore differs");
 }
 public static PhysicalGeometry Geometry(IntPtr hwnd){
   if(!AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(),new IntPtr(-4)))throw new InvalidOperationException("physical thread DPI context drift");
   PhysicalRect wr,dr;uint dpi=GetDpiForWindow(hwnd);
   if(dpi<48||dpi>768||!GetWindowRect(hwnd,out wr)||DwmGetWindowAttribute(hwnd,9,out dr,(uint)Marshal.SizeOf(typeof(PhysicalRect)))!=0)
     throw new InvalidOperationException("actual physical HWND geometry unavailable");
   if(wr.Right<=wr.Left||wr.Bottom<=wr.Top||dr.Right<=dr.Left||dr.Bottom<=dr.Top||
      dr.Left<wr.Left||dr.Top<wr.Top||dr.Right>wr.Right||dr.Bottom>wr.Bottom||
      dr.Left-wr.Left>64||dr.Top-wr.Top>64||wr.Right-dr.Right>64||wr.Bottom-dr.Bottom>64)
     throw new InvalidOperationException("DWM physical frame differs");
   return new PhysicalGeometry{Dpi=dpi,Window=wr,Dwm=dr};
 }
 public static void ArrangeOwnedExplorerWindow(IntPtr hwnd,int screenWidth,int screenHeight){
   ShowWindow(hwnd,9); // SW_RESTORE if maximized
   int targetW=Math.Min(Math.Max(1600,screenWidth-160),2400);
   int targetH=Math.Min(Math.Max(900,screenHeight-200),1300);
   int x=Math.Max(20,(screenWidth-targetW)/4);
   int y=Math.Max(20,(screenHeight-targetH)/4);
   if(!MoveWindow(hwnd,x,y,targetW,targetH,true))throw new InvalidOperationException("owned Explorer MoveWindow failed");
 }
 public static string WindowClass(IntPtr h){var sb=new StringBuilder(256);GetClassName(h,sb,256);return sb.ToString();}
 public static string WindowTitle(IntPtr h){var sb=new StringBuilder(512);GetWindowText(h,sb,512);return sb.ToString();}
 public static IntPtr WindowOwner(IntPtr h){return GetWindow(h,4);}
 public static PhysicalRect WindowPhysicalRect(IntPtr h){
   PhysicalRect r;if(!GetWindowRect(h,out r)||r.Right<=r.Left||r.Bottom<=r.Top)throw new InvalidOperationException("window bounds unavailable");
   return r;
 }
 public static IntPtr[] FindProcessPropertyDialogs(uint targetPid){
   var list=new List<IntPtr>();
   EnumWindows((h,l)=>{
     uint pid=0;GetWindowThreadProcessId(h,out pid);
     if(pid==targetPid&&IsWindowVisible(h)&&WindowClass(h)=="#32770"){list.Add(h);}
     return true;
   },IntPtr.Zero);
   return list.ToArray();
 }
 public static string ActivePropertyPageTitle(IntPtr dlg){
   string found="";
   EnumChildWindows(dlg,(ch,l)=>{
     if(IsWindowVisible(ch)&&WindowClass(ch)=="#32770"){found=WindowTitle(ch);return false;}
     return true;
   },IntPtr.Zero);
   return found;
 }
 public static IntPtr ActivePropertyPageHwnd(IntPtr dlg){
   IntPtr found=IntPtr.Zero;
   EnumChildWindows(dlg,(ch,l)=>{
     if(IsWindowVisible(ch)&&WindowClass(ch)=="#32770"){found=ch;return false;}
     return true;
   },IntPtr.Zero);
   return found;
 }
 public static PropertySheetTabSelection SelectPropertySheetDetailsPage(IntPtr dlg){
   IntPtr tab=GetDlgItem(dlg,12320);
   if(tab==IntPtr.Zero)throw new InvalidOperationException("SysTabControl32 (12320) missing on Properties dialog");
   int cnt=(int)SendMessage(tab,0x1304,IntPtr.Zero,IntPtr.Zero);
   if(cnt<=0||cnt>32)throw new InvalidOperationException("invalid PropertySheet tab count");
   for(int i=0;i<cnt;i++){
     SendMessage(dlg,0x0465,new IntPtr(i),IntPtr.Zero); // PSM_SETCURSEL
     System.Threading.Thread.Sleep(150);
     string title=ActivePropertyPageTitle(dlg);
     if(title=="Details"||title=="详细信息"){
       return new PropertySheetTabSelection{tabCount=cnt,index=i,pageHwnd=ActivePropertyPageHwnd(dlg),pageTitle=title};
     }
   }
   return new PropertySheetTabSelection{tabCount=cnt,index=-1,pageHwnd=IntPtr.Zero,pageTitle=""};
 }
 public static bool ClosePropertyDialog(IntPtr dlg,int timeoutMs){
   if(dlg==IntPtr.Zero||!IsWindow(dlg))return true;
   PostMessage(dlg,0x0010,IntPtr.Zero,IntPtr.Zero);
   var sw=System.Diagnostics.Stopwatch.StartNew();
   while(sw.ElapsedMilliseconds<timeoutMs){
     if(!IsWindow(dlg)||!IsWindowVisible(dlg))return true;
     System.Threading.Thread.Sleep(80);
   }
   return !IsWindow(dlg);
 }
 [StructLayout(LayoutKind.Sequential)] struct FILETIME{public uint Low,High;}
 [StructLayout(LayoutKind.Sequential)] struct INFO {
  public uint Attributes;public FILETIME Creation,Access,Write;public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out INFO i);
 public static SafeFileHandle HoldIdentity(string p){
  var h=CreateFileW(p,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  try{HeldLegacyIdentity(h);return h;}catch{h.Dispose();throw;}
 }
 public static string HeldLegacyIdentity(SafeFileHandle h){
  INFO i;if(h.IsInvalid||!GetFileInformationByHandle(h,out i)||i.Volume==0||(i.IndexHigh==0&&i.IndexLow==0))throw new InvalidOperationException("identity unavailable");
  return i.Volume.ToString("x8")+":"+(((ulong)i.IndexHigh<<32)|i.IndexLow).ToString("x16");
 }
 public static string LegacyIdentity(string p){using(var h=HoldIdentity(p)){return HeldLegacyIdentity(h);}}
}
"@
}
function Read-OwnedStage($child,$stdout,$transcript,[ref]$offset,[string]$stage,[int]$seconds){
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $buffer=New-Object byte[] 8192
 do{
  $text=[Text.Encoding]::UTF8.GetString($transcript.ToArray())
  $lineEnd=$text.IndexOf([char]10,$offset.Value)
  while($lineEnd -ge 0){
   $line=$text.Substring($offset.Value,$lineEnd-$offset.Value).TrimEnd([char]13);$offset.Value=$lineEnd+1
   $prefix='test registered_joint_same_file_wide_policy_visual ... '
   if($line.StartsWith($prefix,[StringComparison]::Ordinal)){$line=$line.Substring($prefix.Length)}
   if($line.StartsWith('WIDE_POLICY_JSON:',[StringComparison]::Ordinal)){
    $v=$line.Substring(17)|ConvertFrom-Json
    if($v.stage -cne $stage){throw 'HOLD unexpected visual stage'}
    return $v
   }
   $lineEnd=$text.IndexOf([char]10,$offset.Value)
  }
  if($transcript.Length -gt 1MB){throw 'HOLD fixture transcript bound'}
  $left=[int][Math]::Max(1,($seconds-$clock.Elapsed.TotalSeconds)*1000)
  $task=$child.StandardOutput.BaseStream.ReadAsync($buffer,0,$buffer.Length)
  if(!$task.Wait($left)){
    $script:WidePendingRead=$task;$script:WidePendingBuffer=$buffer
    Save-NewJson (Join-Path $Pins.output 'hold.json') @{status='live_hold';phase=$stage;pid=$child.Id;forced=$false;terminalObserved=$false}
    throw 'HOLD visual stage deadline'
  }
  $n=$task.Result;if(!$n){throw 'HOLD fixture ended before exact stage'}
  $stdout.Write($buffer,0,$n);$stdout.Flush();$transcript.Write($buffer,0,$n)
 }while($clock.Elapsed.TotalSeconds -lt $seconds)
 throw 'HOLD visual stage deadline'
}
function Get-PhysicalCaptureGeometry($Owner,[scriptblock]$VerifyOwner){
 Assert-WideOwnerFence $Owner $VerifyOwner
 $g=[ExplorerInput]::Geometry([IntPtr]([long]$Owner.hwnd))
 $u=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]([long]$Owner.hwnd))
 if(!$u -or $u.Current.ProcessId -ne [uint32]$Owner.pid){throw 'HOLD exact physical UIA root differs'}
 $r=$u.Current.BoundingRectangle
 if($r.IsEmpty -or $r.Left -lt ($g.Window.Left-2) -or $r.Top -lt ($g.Window.Top-2) -or
    $r.Right -gt ($g.Window.Right+2) -or $r.Bottom -gt ($g.Window.Bottom+2)){throw 'HOLD UIA physical root rectangle differs'}
 Assert-WideOwnerFence $Owner $VerifyOwner
 return [ordered]@{dpi=$g.Dpi;dpiScale=([Math]::Round([double]$g.Dpi/96.0,4));
  win=@($g.Window.Left,$g.Window.Top,$g.Window.Right,$g.Window.Bottom);
  dwm=@($g.Dwm.Left,$g.Dwm.Top,$g.Dwm.Right,$g.Dwm.Bottom);uia=@($r.Left,$r.Top,$r.Right,$r.Bottom);
  context='PER_MONITOR_AWARE_V2'}
}
function Normalize-ExactFixtureStage($stage){
 if(!$stage.base.StartsWith($Pins.parentCanonical+'\',[StringComparison]::Ordinal)){throw 'HOLD unexpected canonical fixture base'}
 $leaf=$stage.base.Substring($Pins.parentCanonical.Length+1)
 if($leaf -notmatch '^cs-wide-policy-[A-Za-z0-9]+$' -or $stage.root -cne ($stage.base+'\root') -or
    $stage.directory -cne ($stage.root+'\vault') -or $stage.target -cne ($stage.directory+'\sample.txt')){
  throw 'HOLD verbatim stage path relation differs'}
 foreach($key in @('base','root','directory','target')){
  if(!$stage.$key.StartsWith('\\?\',[StringComparison]::Ordinal)){throw 'HOLD non-verbatim stage path'}
  $stage.$key=$stage.$key.Substring(4)
 }
 return $stage
}
function Assert-FreshVisualScope {
 if(@(Get-Process -Name 'cloudsync','CloudSyncDesktop','CloudSyncResidentWorker','CloudSyncSelectionSettings','explorer-visual-test' -ErrorAction SilentlyContinue).Count){throw 'HOLD another actual product/visual process active'}
 $reg='HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
 if(!(Test-Path -LiteralPath $reg) -or @(Get-ChildItem -LiteralPath $reg -ErrorAction Stop|Where-Object{$_.PSChildName -like 'CloudSync!*'}).Count){throw 'HOLD existing CS root or census unavailable'}
}
$script:PreparedPhysical=@{}
$script:ActiveIdentityLeases=@{}
function Close-ActiveIdentityLeases {
 foreach($h in $script:ActiveIdentityLeases.Values){$h.Dispose()}
 $script:ActiveIdentityLeases.Clear()
}
function Verify-StagePaths($stage,[string]$parent,[ValidateSet('prepared','ready','retired')][string]$phase=$stage.stage){
 foreach($key in @('base','root','directory','target','root_id','file_id','token')){if([string]::IsNullOrWhiteSpace([string]$stage.$key)){throw 'HOLD stage binding missing'}}
 if($stage.token -notmatch '^[a-f0-9]{64}$' -or [IO.Path]::GetDirectoryName($stage.base) -cne $parent -or
    [IO.Path]::GetFileName($stage.base) -notlike 'cs-wide-policy-*' -or $stage.root -cne (Join-Path $stage.base 'root') -or
    $stage.directory -cne (Join-Path $stage.root 'vault') -or $stage.target -cne (Join-Path $stage.directory 'sample.txt')){
    throw 'HOLD stage escaped exact synthetic parent'
 }
 Exact-OrdinaryDirectory $parent;Exact-OrdinaryDirectory $stage.base
 $state=Join-Path $stage.base 'state';Exact-OrdinaryDirectory $state
 foreach($p in @($stage.base,$state)){Assert-PrivateInheritedChild $p $Pins.sid $true}
 $active=$phase -ceq 'ready'
 if($active){
  $expectedFqid='CloudSync!'+$Pins.sid+'!'+((Canonical-LegacyId $stage.root_id).Replace(':','-'))
  if($stage.actual_queue_ack -ne $true -or $stage.policy_only -ne $true -or $stage.id7 -ne $false -or $stage.fqid -cne $expectedFqid){throw 'HOLD unqualified active CF owner'}
  $reg='HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
  $owned=@(Get-ChildItem -LiteralPath $reg -ErrorAction Stop|Where-Object{$_.PSChildName -like 'CloudSync!*'})
  if($owned.Count -ne 1 -or $owned[0].PSChildName -cne $expectedFqid -or [CloudSyncA3Native]::QueryCfSyncRootHr($stage.root) -ne 0){throw 'HOLD actual CF registration unavailable'}
 }
 foreach($p in @($stage.root,$stage.directory,$stage.target)){
  $isDirectory=$p -cne $stage.target
  $j=[CloudSyncA3Native]::GetFileIdentityJson($p)|ConvertFrom-Json
  if(!$j.PSObject.Properties['key'] -or !$j.PSObject.Properties['attributes'] -or !$j.PSObject.Properties['reparseTag'] -or !$j.PSObject.Properties['isReparsePoint']){throw 'HOLD actual CF object attributes unavailable'}
  $legacy=Canonical-LegacyId ([ExplorerInput]::LegacyIdentity($p))
  if(($p -ceq $stage.root -and $legacy -cne (Canonical-LegacyId $stage.root_id)) -or ($p -ceq $stage.target -and $legacy -cne (Canonical-LegacyId $stage.file_id))){throw 'HOLD independent physical root/item changed'}
  if($phase -ceq 'prepared'){
   if($script:PreparedPhysical.ContainsKey($p)){throw 'HOLD prepared physical duplicate'}
   $script:PreparedPhysical[$p]=@{key=[string]$j.key;legacy=$legacy}
  }elseif(!$script:PreparedPhysical.ContainsKey($p) -or $script:PreparedPhysical[$p].key -cne [string]$j.key -or $script:PreparedPhysical[$p].legacy -cne $legacy){throw 'HOLD prepared/root/vault/target physical identity drift'}
  $isReparse=([uint32]$j.attributes -band 0x400) -ne 0
  if($isReparse -ne [bool]$j.isReparsePoint){throw 'HOLD native attribute tag disagreement'}
  if($isReparse){
   if(!$active -or ([uint32]$j.reparseTag -band [uint32]4294905855) -ne [uint32]2415919130){throw 'HOLD nonqualified reparse tag'}
  }elseif([uint32]$j.reparseTag -ne 0){throw 'HOLD ordinary object unexpected tag'}
  if(!$active -and $isDirectory){Exact-OrdinaryDirectory $p}
  Assert-PrivateInheritedChild $p $Pins.sid $isDirectory ($active -and $isReparse)
  if($active){
   if(!$script:ActiveIdentityLeases.ContainsKey($p)){$script:ActiveIdentityLeases[$p]=[ExplorerInput]::HoldIdentity($p)}
   if([ExplorerInput]::HeldLegacyIdentity($script:ActiveIdentityLeases[$p]) -cne $legacy){throw 'HOLD held active identity changed'}
  }
 }
 if($active){
  $targetIdentity=[CloudSyncA3Native]::GetFileIdentityJson($stage.target)
  [void](New-ActualItemVectorSnapshot $stage.target $targetIdentity $expectedFqid $Pins.desktopCanonical)
  if([CloudSyncA3Native]::QueryCfSyncRootHr($stage.root) -ne 0){throw 'HOLD active CF registration drift'}
 }
}
function New-ActualItemVectorSnapshot([string]$Target,[string]$ExpectedIdentityJson,[string]$ExpectedFqid,[string]$ExpectedModule){
 $before=[CloudSyncA3Native]::GetFileIdentityJson($Target)
 if($before -cne $ExpectedIdentityJson){throw 'HOLD exact target physical identity changed'}
 $properties=[CloudSyncA3Native]::ReadShellProperties($Target)
 $icons=@($ResourceIds|ForEach-Object{$ExpectedModule+',-'+$_})
 Assert-ObservedCustomStateVector $properties $ExpectedFqid $ExpectedIds $ExpectedValues $icons|Out-Null
 $after=[CloudSyncA3Native]::GetFileIdentityJson($Target)
 Assert-WideExactSnapshotIdentity $before $after $ExpectedFqid ([string]$properties['CustomStatesStrictObservation'].fqid)
 return [ordered]@{identity=$after;fqid=$ExpectedFqid;ids=$ExpectedIds;icons=$icons;
  nativeStatus=$properties['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)'];policyOnly=$true}
}

if($Mode -ceq 'PureSelfTest'){
 Exact-ScriptOrBlob $DefaultPrimitivesPath $WidePrimitiveSha $WidePrimitiveBytes $WidePrimitiveBlob
 & $DefaultPrimitivesPath -Mode PureSelfTest
 return
}
if($Mode -ceq 'Plan'){
 [ordered]@{status='PLAN_ONLY';selector=$Selector;source='7dd4a8dbef4f123c8fe49588a64632bf75ec26ad';
  fixtureBlob=$FixtureBlob;controllerSha=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash;controllerBytes=(Get-Item -LiteralPath $PSCommandPath).Length;
  observerBlob=$ObserverBlob;widePrimitiveSha=$WidePrimitiveSha;widePrimitiveBytes=$WidePrimitiveBytes;widePrimitiveBlob=$WidePrimitiveBlob;
  supportedWindowsSkus=@('Windows 11 Client x64 (ProductType=1, Build>=22000)','Windows Server 2025 x64 (ProductType=3, Build>=26100)');
  exactArtifact='cargo test --test explorer_joint_wide_policy_visual --no-run';
  pinManifestProvided=(![string]::IsNullOrWhiteSpace($PinManifestPath));rawRetentionEachBytes=1MB;
  host='authorized x64 interactive desktop';policyOnly=$true;id7=$false;ids=$ExpectedIds;resources=$ResourceIds;
  views=@('details','properties-details','large','medium','small');
  exactOwnDetailsMinLogicalPixels=360;ownedWindowOnly=$true;buildExecuted=$false;registrationAttempted=$false;captureAttempted=$false}|ConvertTo-Json -Depth 6
 return
}
if($RootGo -cne 'EXACT_WVM_OWNED_POLICY_VISUAL_RUN_GO'){throw 'HOLD exact current Run approval absent'}
if(![string]::IsNullOrWhiteSpace($PinManifestPath)){
 $manifestItem=Get-Item -LiteralPath $PinManifestPath -Force
 if($manifestItem.PSIsContainer -or ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'HOLD pin manifest invalid'}
 $Pins=(Get-Content -LiteralPath $manifestItem.FullName -Raw -Encoding UTF8)|ConvertFrom-Json
}
if($null -eq $Pins){throw 'HOLD exact final source/artifact/module/window-owner admission not pinned'}
foreach($k in @('test','desktop','desktopCanonical','observer','primitives','setupReceipt','freezeAggregate','parent','parentCanonical','parentId','output','outputId','host','session','sid','source','sourceTree','ownerApproval')){
 if($null -eq $Pins.$k){throw "HOLD missing exact pin $k"}
}
if($Pins.ownerApproval -cne 'EXACT_WVM_OWNED_POLICY_VISUAL_ROOT_GO'){throw 'HOLD no actual scoped owner approval'}
$os=Get-CimInstance Win32_OperatingSystem
$osBuildNum=0
if(![int]::TryParse([string]$os.BuildNumber,[ref]$osBuildNum)){throw 'HOLD OS build number invalid'}
$osProductType=[int]$os.ProductType
# Support both Windows 11 Client SKUs (ProductType=1, Build >= 22000: 21H2/22H2/23H2/24H2/25H2+)
# and Windows Server 2025 SKUs (ProductType=3, Build >= 26100, sharing Win11 24H2 UIItemsView/CFAPI/Shell).
$skuQualified=(($osProductType -eq 1 -and $osBuildNum -ge 22000) -or ($osProductType -eq 3 -and $osBuildNum -ge 26100))
$pinnedBuildOk=($null -eq $Pins.PSObject.Properties['osBuild'] -or [string]::IsNullOrWhiteSpace([string]$Pins.osBuild) -or [string]$os.BuildNumber -ceq [string]$Pins.osBuild)
if(!$skuQualified -or !$pinnedBuildOk -or $os.Caption -cne [string]$Pins.host -or
 [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -cne 'X64' -or
 [Diagnostics.Process]::GetCurrentProcess().SessionId -ne [int]$Pins.session -or
 ![Environment]::UserInteractive -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $Pins.sid){throw 'HOLD exact authorized Win11/Server2025 x64 session differs'}
foreach($artifact in @($Pins.test,$Pins.desktop,$Pins.setupReceipt,$Pins.freezeAggregate)){
 Exact-File ([string]$artifact.path) ([string]$artifact.sha) ([long]$artifact.bytes)
}
Exact-ScriptOrBlob ([string]$Pins.observer.path) ([string]$Pins.observer.sha) ([long]$Pins.observer.bytes) $ObserverBlob
Exact-ScriptOrBlob ([string]$Pins.primitives.path) ([string]$Pins.primitives.sha) ([long]$Pins.primitives.bytes) $WidePrimitiveBlob
$setupLease=[IO.File]::Open([string]$Pins.setupReceipt.path,'Open','Read','Read')
$freezeLease=[IO.File]::Open([string]$Pins.freezeAggregate.path,'Open','Read','Read')
$setup=(Read-HeldUtf8 $setupLease $Pins.setupReceipt)|ConvertFrom-Json
$freeze=(Read-HeldUtf8 $freezeLease $Pins.freezeAggregate)|ConvertFrom-Json
if($setup.status -cne 'PROVISIONED_EXACT_EMPTY' -or $setup.existingAclChanged -ne $false -or $setup.registrationAttempted -ne $false -or
 $setup.parent -cne $Pins.parent -or $setup.output -cne $Pins.output -or $setup.parentId -cne $Pins.parentId -or $setup.outputId -cne $Pins.outputId -or
 $setup.sourceHead -cne $Pins.source -or $setup.sourceTree -cne $Pins.sourceTree -or
 $setup.frozenArtifact.path -cne $Pins.test.path -or $setup.frozenArtifact.sha -cne $Pins.test.sha -or $setup.frozenArtifact.bytes -ne $Pins.test.bytes -or
 $setup.frozenAggregate.path -cne $Pins.freezeAggregate.path -or $setup.frozenAggregate.sha -cne $Pins.freezeAggregate.sha -or
 $setup.frozenAggregate.bytes -ne $Pins.freezeAggregate.bytes){throw 'HOLD exact protected directory provision proof differs'}
$visual=@($freeze.artifactRows|Where-Object{$_.role -ceq 'explorer-visual-test'})
if($freeze.head -cne $Pins.source -or $freeze.tree -cne $Pins.sourceTree -or $freeze.artifactCount -ne 4 -or
 $freeze.testExecuted -ne $false -or $freeze.visualFrozenOnly -ne $true -or $visual.Count -ne 1 -or
 $visual[0].frozen.path -cne $Pins.test.path -or $visual[0].frozen.sha -cne $Pins.test.sha -or $visual[0].frozen.bytes -ne $Pins.test.bytes){
 throw 'HOLD exact fourth freeze role differs'}
if([IO.Path]::GetDirectoryName([string]$Pins.parent) -cne [IO.Path]::GetDirectoryName([string]$Pins.output) -or
 [IO.Path]::GetFileName([string]$Pins.parent) -notmatch '^cs-wide-owned-[a-f0-9]{16}$' -or
 [IO.Path]::GetFileName([string]$Pins.output) -notmatch '^cs-wide-output-[a-f0-9]{16}$'){throw 'HOLD exact new sibling directories'}
Exact-OrdinaryDirectory ([IO.Path]::GetDirectoryName([string]$Pins.parent))
Initialize-OwnedWindowIdentity
Assert-PrivateOwnedEmpty ([string]$Pins.parent) ([string]$Pins.sid) ([string]$Pins.parentId)
Assert-PrivateOwnedEmpty ([string]$Pins.output) ([string]$Pins.sid) ([string]$Pins.outputId)
if([ExplorerInput]::LegacyIdentity([string]$Pins.parentCanonical) -cne [string]$Pins.parentId -or
   [ExplorerInput]::LegacyIdentity([string]$Pins.desktopCanonical) -cne [ExplorerInput]::LegacyIdentity([string]$Pins.desktop.path)){throw 'HOLD canonical DOS aliases differ'}
Assert-FreshVisualScope
$env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST='1'
$observerLease=[IO.File]::Open([string]$Pins.observer.path,'Open','Read','Read')
$primitiveLease=[IO.File]::Open([string]$Pins.primitives.path,'Open','Read','Read')
$observerText=Read-HeldUtf8 $observerLease $Pins.observer $ObserverBlob
$primitiveText=Read-HeldUtf8 $primitiveLease $Pins.primitives $WidePrimitiveBlob
. ([scriptblock]::Create((Read-ExactObserverDefinitions $observerText)))
. ([scriptblock]::Create((Import-WidePrimitives $primitiveText)))
Initialize-WideColumnHelper
$shell=New-Object -ComObject Shell.Application
$lease=[IO.File]::Open([string]$Pins.test.path,'Open','Read','Read')
$desktopLease=[IO.File]::Open([string]$Pins.desktop.path,'Open','Read','Read')
$stdout=[WideBoundedRaw]::new([IO.File]::Open((Join-Path ([string]$Pins.output) 'stdout.raw'),'CreateNew','Write','Read'),1MB)
$stderr=[WideBoundedRaw]::new([IO.File]::Open((Join-Path ([string]$Pins.output) 'stderr.raw'),'CreateNew','Write','Read'),1MB)
$transcript=[IO.MemoryStream]::new()
$child=[Diagnostics.Process]::new()
$psi=[Diagnostics.ProcessStartInfo]::new([string]$Pins.test.path);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
$psi.WorkingDirectory=[string]$Pins.parent;$psi.Arguments="--exact $Selector --ignored --nocapture"
$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.RedirectStandardInput=$true
foreach($key in @($psi.EnvironmentVariables.Keys)){if($key -match '^(CLOUDSYNC_|CS_|WPS_|NWAFU_|RESTIC_|AWS_|CARGO_|RUST)'){ $psi.EnvironmentVariables.Remove($key) }}
foreach($entry in @{
 CLOUDSYNC_CFAPI_TEST='1';CLOUDSYNC_EXPLORER_TEST='1';CLOUDSYNC_WIDE_POLICY_VISUAL='1';
 CLOUDSYNC_WIDE_POLICY_PARENT=[string]$Pins.parentCanonical;CLOUDSYNC_DESKTOP_ICON_EXE=[string]$Pins.desktopCanonical;
 TEMP=[string]$Pins.parentCanonical;TMP=[string]$Pins.parentCanonical
}.GetEnumerator()){$psi.EnvironmentVariables[$entry.Key]=$entry.Value}
$child.StartInfo=$psi;$started=$false;$errTask=$null;$window=$null;$hwnd=0;$ownerPid=0;$birth=0;$offset=0
$columnsRestored=$false;$viewRestored=$false;$originalViewMode=0;$originalIconSize=0;$originalColumnsDesc=@();$restoredColumnsDesc=@()
$capture=$null;$retired=$null;$prepared=$null;$issue=$null;$exit=$null;$dpiPrevious=[IntPtr]::Zero
$script:WidePendingRead=$null;$script:WidePendingBuffer=$null
try{
 Assert-FreshVisualScope;Assert-HeldArtifact $lease $Pins.test;Assert-HeldArtifact $desktopLease $Pins.desktop
 if(!$child.Start()){throw 'HOLD exact test child not started'};$started=$true
 $errTask=$child.StandardError.BaseStream.CopyToAsync($stderr)
 Save-NewJson (Join-Path ([string]$Pins.output) 'start.json') @{source=$Pins.source;tree=$Pins.sourceTree;pid=$child.Id;birthUtc=$child.StartTime.ToUniversalTime().ToString('o');artifact=$Pins.test}
 $prepared=Normalize-ExactFixtureStage (Read-OwnedStage $child $stdout $transcript ([ref]$offset) 'prepared' 30)
 Verify-StagePaths $prepared ([string]$Pins.parent)
 if($prepared.policy_only -ne $true){throw 'HOLD fixture policy scope differs'}
 $dpiPrevious=[ExplorerInput]::EnterPhysical()
 $window=New-OwnedExplorerWindow $shell $prepared.directory
 $hwnd=[long]$window.HWND;[uint32]$ownerPid=0
 if([ExplorerInput]::GetAncestor([IntPtr]$hwnd,2) -ne [IntPtr]$hwnd -or
   ![ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$ownerPid)){throw 'HOLD new HWND owner unavailable'}
 $proc=Get-Process -Id $ownerPid -ErrorAction Stop
 if($proc.ProcessName -ne 'explorer' -or $proc.SessionId -ne [int]$Pins.session){throw 'HOLD new visual HWND process differs'}
 $birth=$proc.StartTime.ToUniversalTime().Ticks
 $screen=[System.Windows.Forms.Screen]::FromHandle([IntPtr]$hwnd).WorkingArea
 [ExplorerInput]::ArrangeOwnedExplorerWindow([IntPtr]$hwnd,$screen.Width,$screen.Height)
 Start-Sleep -Milliseconds 300
 $originalViewMode=[int]$window.Document.CurrentViewMode
 $originalIconSize=[int]$window.Document.IconSize
 $child.StandardInput.WriteLine('owned-window:'+$prepared.token);$child.StandardInput.Flush()
 $ready=Normalize-ExactFixtureStage (Read-OwnedStage $child $stdout $transcript ([ref]$offset) 'ready' 75)
 Verify-StagePaths $ready ([string]$Pins.parent)
 foreach($k in @('token','root','target','directory','root_id','file_id')){if([string]$ready.$k -cne [string]$prepared.$k){throw 'HOLD prepared/ready ownership drift'}}
 if($ready.policy_only -ne $true -or $ready.actual_queue_ack -ne $true -or $ready.id7 -ne $false -or
   (@($ready.properties.custom_states|ForEach-Object{[string]$_.id}) -join ',') -cne ($ExpectedIds -join ',') -or
   [string]::IsNullOrWhiteSpace($ready.fqid)){throw 'HOLD actual queue policy vector absent'}
 $owner=[ordered]@{token=$ready.token;hwnd=$hwnd;pid=$ownerPid;birthUtcTicks=$birth;
   rootIdentity=(Canonical-LegacyId $ready.root_id);targetIdentityJson=[CloudSyncA3Native]::GetFileIdentityJson($ready.target);
   fqid=$ready.fqid;folder=$ready.directory;target=$ready.target;module=[string]$Pins.desktopCanonical;
   outputRoot=[string]$Pins.output;dialogHwnd=0;dialogTitle=''}
 $verify={
   param($expected)
   if($child.HasExited){throw 'HOLD test owner ended'}
   Verify-StagePaths $ready ([string]$Pins.parent)
   $w=@($shell.Windows()|Where-Object{[long]$_.HWND -eq $hwnd -and [string]$_.Document.Folder.Self.Path -ceq $ready.directory})
   if($w.Count -ne 1){throw 'HOLD owned window changed'}
   [uint32]$pidNow=0
   if(![ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$pidNow)){throw 'HOLD current HWND PID unavailable'}
   $pNow=Get-Process -Id $pidNow -ErrorAction Stop
   $props=New-ActualItemVectorSnapshot $ready.target $owner.targetIdentityJson $ready.fqid ([string]$Pins.desktopCanonical)
   [ordered]@{token=$ready.token;hwnd=[long]$w[0].HWND;pid=$pidNow;birthUtcTicks=$pNow.StartTime.ToUniversalTime().Ticks;
     rootIdentity=[ExplorerInput]::LegacyIdentity($ready.root);targetIdentityJson=$props.identity;
     fqid=$props.fqid;folder=[string]$w[0].Document.Folder.Self.Path;target=$ready.target;module=[string]$Pins.desktopCanonical;
     outputRoot=[string]$Pins.output;dialogHwnd=0;dialogTitle=''}
 }
 Assert-WideOwnerFence $owner $verify
 # 1. Details view + widened Status column (480 physical px >= 360 floor, ordinal 1 after Name)
 $window.Document.CurrentViewMode=4
 Start-Sleep -Milliseconds 350
 Assert-WideOwnerFence $owner $verify
 $originalColumnsDesc=@([CloudSyncWideVisualColumn]::DescribeVisible($window))
 $widenedWidth=[CloudSyncWideVisualColumn]::ReadOrWiden($window,480,$false)
 Start-Sleep -Milliseconds 450
 Assert-WideOwnerFence $owner $verify
 $geometryBefore=Get-PhysicalCaptureGeometry $owner $verify
 $detailsCapture=Save-WideOwnedView $window $owner 4 0 $verify `
   (Join-Path ([string]$Pins.output) 'details-full.png') `
   (Join-Path ([string]$Pins.output) 'details-row.png') `
   (Join-Path ([string]$Pins.output) 'details-policy-cell.png')
 $geometryAfterDetails=Get-PhysicalCaptureGeometry $owner $verify
 if(($geometryBefore|ConvertTo-Json -Compress) -cne ($geometryAfterDetails|ConvertTo-Json -Compress)){throw 'HOLD physical coordinate space drift during Details capture'}

 # 2. Properties dialog -> Details (详细信息) tab on the exact same file
 $propertiesCapture=Save-WideOwnedPropertiesDetails $window $owner $verify `
   (Join-Path ([string]$Pins.output) 'properties-details-full.png') `
   (Join-Path ([string]$Pins.output) 'properties-details-page.png')

 # Restore original Details columns while still in ViewMode 4 and verify exact readback
 [CloudSyncWideVisualColumn]::RestoreOriginal($window);$columnsRestored=$true
 Start-Sleep -Milliseconds 250
 $restoredColumnsDesc=@([CloudSyncWideVisualColumn]::DescribeVisible($window))
 if(($originalColumnsDesc -join '|') -cne ($restoredColumnsDesc -join '|')){throw 'HOLD restored Details column list/widths differ from original'}

 # 3. Large Icons view (mode=1, iconSize=96)
 $window.Document.CurrentViewMode=1;$window.Document.IconSize=96
 Start-Sleep -Milliseconds 400
 $largeCapture=Save-WideOwnedView $window $owner 1 96 $verify `
   (Join-Path ([string]$Pins.output) 'large-icons-full.png') `
   (Join-Path ([string]$Pins.output) 'large-icons-item.png') ''

 # 4. Medium Icons view (mode=1, iconSize=48)
 $window.Document.CurrentViewMode=1;$window.Document.IconSize=48
 Start-Sleep -Milliseconds 400
 $mediumCapture=Save-WideOwnedView $window $owner 1 48 $verify `
   (Join-Path ([string]$Pins.output) 'medium-icons-full.png') `
   (Join-Path ([string]$Pins.output) 'medium-icons-item.png') ''

 # 5. Small Icons view (mode=2, iconSize=16)
 $window.Document.CurrentViewMode=2;$window.Document.IconSize=16
 Start-Sleep -Milliseconds 400
 $smallCapture=Save-WideOwnedView $window $owner 2 16 $verify `
   (Join-Path ([string]$Pins.output) 'small-icons-full.png') `
   (Join-Path ([string]$Pins.output) 'small-icons-item.png') ''

 # Restore original folder view mode & icon size
 $window.Document.CurrentViewMode=$originalViewMode
 if($originalIconSize -gt 0){$window.Document.IconSize=$originalIconSize}
 Start-Sleep -Milliseconds 250
 if([int]$window.Document.CurrentViewMode -ne $originalViewMode){throw 'HOLD original view mode restore differs'}
 $viewRestored=$true

 $geometryAfterAll=Get-PhysicalCaptureGeometry $owner $verify
 if(($geometryBefore|ConvertTo-Json -Compress) -cne ($geometryAfterAll|ConvertTo-Json -Compress)){throw 'HOLD physical coordinate space drift across views'}

 $capture=[ordered]@{
   details=$detailsCapture;
   propertiesDetails=$propertiesCapture;
   largeIcons=$largeCapture;
   mediumIcons=$mediumCapture;
   smallIcons=$smallCapture;
   columnRestoration=[ordered]@{
     restored=$columnsRestored;
     widenedLogicalWidth=$widenedWidth;
     originalStatusWasVisible=[CloudSyncWideVisualColumn]::OriginalStatusWasVisible;
     originalStatusWidth=[CloudSyncWideVisualColumn]::OriginalWidth;
     originalStatusState=[CloudSyncWideVisualColumn]::OriginalState;
     beforeColumns=$originalColumnsDesc;
     afterRestoreColumns=$restoredColumnsDesc
   };
   viewRestoration=[ordered]@{
     restored=$viewRestored;
     originalViewMode=$originalViewMode;
     originalIconSize=$originalIconSize
   }
 }
 Save-NewJson (Join-Path ([string]$Pins.output) 'capture.json') @{
   policyOnly=$true;actualNativeQueue=$true;id7=$false;
   host=$os.Caption;osVersion=$os.Version;osBuild=$os.BuildNumber;
   physicalGeometry=$geometryAfterAll;capture=$capture;
   ownedColumnsRestored=$columnsRestored;ownedViewRestored=$viewRestored;
   manualPixelReviewRequired=$true;rightmostGlyphManualReviewRequired=$true;noCompositing=$true
 }
 Assert-WideOwnerFence $owner $verify
 $window.Quit();$window=$null
 Close-ActiveIdentityLeases
 $child.StandardInput.WriteLine('capture-complete:'+$ready.token);$child.StandardInput.Flush()
 $retired=Read-OwnedStage $child $stdout $transcript ([ref]$offset) 'retired' 45
 if($retired.token -cne $ready.token -or $retired.root_id -cne $ready.root_id -or $retired.file_id -cne $ready.file_id -or
   $retired.native_absence -ne $true -or $retired.content_unchanged -ne $true -or $retired.capture_stage_passed -ne $true){throw 'HOLD actual retirement differs'}
 Verify-StagePaths $prepared ([string]$Pins.parent) 'retired'
}catch{$issue=$_.Exception.Message}
finally{
 if($window -and [CloudSyncWideVisualColumn]::HasOriginal){
   try{$window.Document.CurrentViewMode=4;Start-Sleep -Milliseconds 150;[CloudSyncWideVisualColumn]::RestoreOriginal($window);$columnsRestored=$true}
   catch{if(!$issue){$issue='owned original columns restore unknown'}}
 }
 Close-ActiveIdentityLeases
 if($started){
   try{$child.StandardInput.Close()}catch{}
   if($null -ne $script:WidePendingRead){
     try{while(!$script:WidePendingRead.Wait(1000)){};$n=$script:WidePendingRead.Result
       if($n){$stdout.Write($script:WidePendingBuffer,0,$n);$stdout.Flush()}
     }catch{if(!$issue){$issue='pending stdout terminal read'}}
   }
   try{$child.StandardOutput.BaseStream.CopyTo($stdout)}catch{if(!$issue){$issue='stdout terminal drain'}}
   $child.WaitForExit();$exit=$child.ExitCode
   if($null -ne $errTask){try{[void]$errTask.GetAwaiter().GetResult()}catch{if(!$issue){$issue='stderr terminal drain'}}}
 }
 if($window -and $hwnd -gt 0 -and $ownerPid -gt 0 -and $birth -gt 0){
   try{
    [uint32]$actual=0
    if([long]$window.HWND -eq $hwnd -and [ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$actual) -and
       $actual -eq $ownerPid -and (Get-Process -Id $actual -ErrorAction Stop).StartTime.ToUniversalTime().Ticks -eq $birth -and
       [string]$window.Document.Folder.Self.Path -ceq $prepared.directory){$window.Quit()}
   }catch{if(!$issue){$issue='owned window close unknown'}}
 }
 if($started -and $null -ne $retired){try{Assert-FreshVisualScope}catch{if(!$issue){$issue='post-retirement CS census HOLD'}}}
 if($dpiPrevious -ne [IntPtr]::Zero){try{[ExplorerInput]::RestorePhysical($dpiPrevious)}catch{if(!$issue){$issue='thread DPI restore unknown'}}}
 $stdout.FlushExact();$stderr.FlushExact()
 $rawCounts=@{stdoutObserved=$stdout.Observed;stdoutRetained=$stdout.Retained;stderrObserved=$stderr.Observed;stderrRetained=$stderr.Retained;overflow=($stdout.Overflow -or $stderr.Overflow)}
 if($rawCounts.overflow -and !$issue){$issue='bounded raw overflow; natural drain completed'}
 try{Assert-HeldArtifact $lease $Pins.test;Assert-HeldArtifact $desktopLease $Pins.desktop}catch{if(!$issue){$issue='held artifact changed'}}
 $stdout.Dispose();$stderr.Dispose();$transcript.Dispose()
 try{Assert-HeldArtifact $observerLease $Pins.observer $ObserverBlob;Assert-HeldArtifact $primitiveLease $Pins.primitives $WidePrimitiveBlob}catch{if(!$issue){$issue='held helper changed'}}
 try{Assert-HeldArtifact $setupLease $Pins.setupReceipt;Assert-HeldArtifact $freezeLease $Pins.freezeAggregate}catch{if(!$issue){$issue='held setup/aggregate changed'}}
 $setupLease.Dispose();$freezeLease.Dispose()
 $observerLease.Dispose();$primitiveLease.Dispose()
 $lease.Dispose();$desktopLease.Dispose();$child.Dispose()
}
Save-NewJson (Join-Path ([string]$Pins.output) 'terminal.json') @{
 source=$Pins.source;tree=$Pins.sourceTree;naturalExit=$started;exit=$exit;
 issue=$issue;setupReceipt=$Pins.setupReceipt;freezeAggregate=$Pins.freezeAggregate;
 rawCounts=$rawCounts;policyOnly=$true;id7=$false;capture=$capture;retired=$retired;
 manualPixelReviewRequired=$true;ownedColumnsRestored=$columnsRestored;ownedViewRestored=$viewRestored
}
if($issue -or $exit -ne 0 -or $null -eq $capture -or $null -eq $retired -or !$columnsRestored -or !$viewRestored){
 throw "HOLD real policy visual scope ($issue); retain own evidence, no replay"
}
