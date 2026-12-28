# Owned Windows 11 / Server 2025 x64 Explorer visual acceptance controller for P1 x P2 Joint V3
# real production DataPack (marker2 -> ID5/-243), large-file Split (marker4 -> ID7/-245),
# and negative controls (single-chunk V4 below wire threshold & unpacked singleton with pack:true).
# Strictly kept separate from V2 policy-only acceptance; no compositing, no global settings,
# exact column & view restoration, and 4-way SyncRoot unregistration verification.
param(
 [ValidateSet('Plan','Run','PureSelfTest')][string]$Mode='Plan',
 [string]$RootGo='',
 [string]$TestExePath='',
 [string]$DesktopIconExePath='',
 [string]$OutputDir='',
 [string]$P2SourceCommit='',
 [string]$P2SourceTree=''
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest

$Selector='joint_v3_actual_marker2_id5_marker4_id7_negatives_and_clean_retirement'
$ObserverBlob='56f9f209c40cdc6bc55e00795e598d30d2f48c45'
$WidePrimitiveSha='7CF246FEC61D2C0C9368365632A8F093E453EC574FC306BA426C86B44DE13D32'
$WidePrimitiveBytes=39314
$WidePrimitiveBlob='a5ef4e7eaf715ed8c1c45f3b15d33a34bdae4f56'
$DefaultObserverPath=Join-Path $PSScriptRoot 'windows-explorer-native-status-observation.ps1'
$DefaultPrimitivesPath=Join-Path $PSScriptRoot 'windows-explorer-wide-policy-primitives.ps1'

$V3RoleTemplates=[ordered]@{
 actual_marker2_datapack=[ordered]@{
  ids=@('1','3','4','5','6')
  values=@(
   'Included in sync scope / 已纳入同步范围',
   'Encryption enabled / 已启用加密',
   'Compression enabled / 已启用压缩',
   'Packing enabled / 已启用打包',
   'Self-hosted preview enabled / 已启用自托管缩略图'
  )
  resources=@(202,241,242,243,244)
  expectedGlyphClusters=6
  id5Expected=$true
  id7Expected=$false
 }
 actual_marker4_split=[ordered]@{
  ids=@('1','3','4','6','7')
  values=@(
   'Included in sync scope / 已纳入同步范围',
   'Encryption enabled / 已启用加密',
   'Compression enabled / 已启用压缩',
   'Self-hosted preview enabled / 已启用自托管缩略图',
   'Large-file splitting active / 已采用大文件分片'
  )
  resources=@(202,241,242,244,245)
  expectedGlyphClusters=6
  id5Expected=$false
  id7Expected=$true
 }
 negative_control_no_id5_no_id7=[ordered]@{
  ids=@('1','3','4','6')
  values=@(
   'Included in sync scope / 已纳入同步范围',
   'Encryption enabled / 已启用加密',
   'Compression enabled / 已启用压缩',
   'Self-hosted preview enabled / 已启用自托管缩略图'
  )
  resources=@(202,241,242,244)
  expectedGlyphClusters=5
  id5Expected=$false
  id7Expected=$false
 }
}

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

function Assert-VerifiedGitBlobScript([string]$p,[string]$expectedBlob){
 $f=Get-Item -LiteralPath $p -Force
 if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -lt 1 -or $f.Length -gt 2MB){
  throw "HOLD invalid script helper: $p"
 }
 $raw=[IO.File]::ReadAllBytes($f.FullName)
 if([Array]::IndexOf($raw,[byte]0) -ge 0 -or (Get-GitLfBlobSha1 $raw) -cne $expectedBlob){
  throw "HOLD script git blob mismatch on $p (expected $expectedBlob)"
 }
 $text=[Text.UTF8Encoding]::new($false,$true).GetString($raw)
 if($text.Length -gt 0 -and $text[0] -eq [char]0xfeff){$text=$text.Substring(1)}
 return $text
}

function Strip-VerbatimPrefix([string]$p){
 if([string]::IsNullOrWhiteSpace($p)){throw 'HOLD empty stage path'}
 if($p.StartsWith('\\?\',[StringComparison]::Ordinal)){return $p.Substring(4)}
 return $p
}

function Save-NewJson([string]$p,$value){
 $f=[IO.File]::Open($p,'CreateNew','Write','None')
 try{
  $b=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 16))
  $f.Write($b,0,$b.Length);$f.Flush($true)
 }finally{$f.Dispose()}
}

function Read-ExactObserverDefinitionsV3([string]$text){
 $tok=$null;$err=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tok,[ref]$err)
 if($err.Count){throw 'HOLD observer AST'}
 $statements=@($ast.EndBlock.Statements)
 $native=@($statements|Where-Object{$_ -is [Management.Automation.Language.IfStatementAst] -and
   $_.Extent.Text.StartsWith("if (-not ('CloudSyncA3Native' -as [type])) {",[StringComparison]::Ordinal)})
 $needed=@('Assert-ObservedCustomStateVector','Classify-StatusPixels','Save-ExplorerWindowAndCrop')
 $functions=@($statements|Where-Object{$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $needed})
 if($native.Count -ne 1 -or $functions.Count -ne $needed.Count -or ('CloudSyncA3Native' -as [type])){
  throw "HOLD exact V3 observer definitions unavailable ($($functions.Count)/$($needed.Count))"
 }
 return (($native[0].Extent.Text)+[char]10+(($functions|ForEach-Object{$_.Extent.Text})-join[char]10))
}

function Invoke-V3WinRtSyncRootDualQuery([string]$FolderPath){
 $scriptText=@'
param([string]$TargetPath)
$ErrorActionPreference = 'Stop'
$null = [Windows.Storage.Provider.StorageProviderSyncRootManager, Windows.Storage.Provider, ContentType = WindowsRuntime]
$null = [Windows.Storage.StorageFolder, Windows.Storage, ContentType = WindowsRuntime]
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await-WinRt($op, [Type]$t) {
    $task = $asTaskGeneric.MakeGenericMethod($t).Invoke($null, @($op))
    $task.Wait()
    return $task.Result
}
function Normalize-Dos([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return '' }
    if ($s.StartsWith('\\?\', [StringComparison]::Ordinal)) { $s = $s.Substring(4) }
    return [IO.Path]::GetFullPath($s).TrimEnd('\')
}
$normTarget = Normalize-Dos $TargetPath
$regBase = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
$matchedId = ''
$regPresent = $false
$regCustomStateIds = @()
if (Test-Path -LiteralPath $regBase) {
    foreach ($k in Get-ChildItem -LiteralPath $regBase -ErrorAction SilentlyContinue) {
        $us = Join-Path $k.PSPath 'UserSyncRoots'
        if (Test-Path -LiteralPath $us) {
            $props = Get-ItemProperty -LiteralPath $us -ErrorAction SilentlyContinue
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                if ($p.Value -is [string]) {
                    try {
                        if ((Normalize-Dos $p.Value) -ieq $normTarget) {
                            $matchedId = $k.PSChildName
                            $regPresent = $true
                        }
                    } catch {}
                }
            }
        }
    }
    if ($regPresent -and $matchedId) {
        $csKey = Join-Path (Join-Path $regBase $matchedId) 'CustomStates'
        if (Test-Path -LiteralPath $csKey) {
            foreach ($sub in Get-ChildItem -LiteralPath $csKey -ErrorAction SilentlyContinue) {
                $n = 0
                if ([int]::TryParse($sub.PSChildName, [ref]$n)) { $regCustomStateIds += $n }
            }
            $regCustomStateIds = @($regCustomStateIds | Sort-Object)
        }
    }
}
$folder = Await-WinRt ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync($normTarget)) ([Windows.Storage.StorageFolder])
$byFolderFound = $false; $byFolderHr = '0x00000000'; $byFolderId = ''; $byFolderProps = @()
try {
    $infoF = [Windows.Storage.Provider.StorageProviderSyncRootManager]::GetSyncRootInformationForFolder($folder)
    if ($infoF) {
        $byFolderFound = $true
        $byFolderId = [string]$infoF.Id
        if (-not $matchedId) { $matchedId = $byFolderId }
        foreach ($d in $infoF.StorageProviderItemPropertyDefinitions) { $byFolderProps += [int]$d.Id }
    }
} catch {
    $hr = if ($_.Exception.InnerException) { $_.Exception.InnerException.HResult } else { $_.Exception.HResult }
    $byFolderHr = ('0x{0:X8}' -f ($hr -band 0xFFFFFFFF))
}
$byIdFound = $false; $byIdHr = '0x00000000'; $byIdId = ''; $byIdProps = @()
if ($matchedId) {
    try {
        $infoI = [Windows.Storage.Provider.StorageProviderSyncRootManager]::GetSyncRootInformationForId($matchedId)
        if ($infoI) {
            $byIdFound = $true
            $byIdId = [string]$infoI.Id
            foreach ($d in $infoI.StorageProviderItemPropertyDefinitions) { $byIdProps += [int]$d.Id }
        }
    } catch {
        $hr = if ($_.Exception.InnerException) { $_.Exception.InnerException.HResult } else { $_.Exception.HResult }
        $byIdHr = ('0x{0:X8}' -f ($hr -band 0xFFFFFFFF))
    }
}
[ordered]@{
    registryPresent = $regPresent
    registryCustomStateIds = $regCustomStateIds
    syncRootId = $matchedId
    byFolderFound = $byFolderFound
    byFolderHr = $byFolderHr
    byFolderId = $byFolderId
    byFolderPropertyIds = $byFolderProps
    byIdFound = $byIdFound
    byIdHr = $byIdHr
    byIdId = $byIdId
    byIdPropertyIds = $byIdProps
} | ConvertTo-Json -Compress -Depth 6
'@
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("& { $scriptText } -TargetPath '$($FolderPath.Replace("'","''"))'"))
 $raw=& powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded
 if($LASTEXITCODE -ne 0){throw "V3 WinRT sync-root query failed: $raw"}
 $jsonLine=@($raw -split "\r?\n"|Where-Object{$_.Trim().StartsWith('{')})[-1]
 $parsed=$jsonLine|ConvertFrom-Json
 $cfHr=[CloudSyncA3Native]::QueryCfSyncRootHr($FolderPath)
 return [ordered]@{
  registryPresent=[bool]$parsed.registryPresent
  registryCustomStateIds=@($parsed.registryCustomStateIds)
  syncRootId=[string]$parsed.syncRootId
  cfapiHr=('0x{0:X8}' -f ($cfHr -band 0xFFFFFFFF))
  cfapiRegistered=($cfHr -eq 0)
  winrtByIdFound=[bool]$parsed.byIdFound
  winrtByIdHr=[string]$parsed.byIdHr
  winrtByIdPropertyIds=@($parsed.byIdPropertyIds)
  winrtByFolderFound=[bool]$parsed.byFolderFound
  winrtByFolderHr=[string]$parsed.byFolderHr
  winrtByFolderPropertyIds=@($parsed.byFolderPropertyIds)
 }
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

function Invoke-V3VisualPureSelfTest {
 [void](Assert-VerifiedGitBlobScript $DefaultObserverPath $ObserverBlob)
 [void](Assert-VerifiedGitBlobScript $DefaultPrimitivesPath $WidePrimitiveBlob)
 $primResult=(& $DefaultPrimitivesPath -Mode PureSelfTest)|ConvertFrom-Json
 if($primResult.result -cne 'PURE_SHAPE_ONLY'){throw 'HOLD wide primitives PureSelfTest failed'}
 if(($V3RoleTemplates.actual_marker2_datapack.ids -join ',') -cne '1,3,4,5,6' -or
    ($V3RoleTemplates.actual_marker4_split.ids -join ',') -cne '1,3,4,6,7' -or
    ($V3RoleTemplates.negative_control_no_id5_no_id7.ids -join ',') -cne '1,3,4,6'){
  throw 'HOLD V3 role vector templates malformed'
 }
 [ordered]@{
  result='PURE_V3_VISUAL_SELF_TEST_PASSED'
  primitivesCases=$primResult.cases
  roles=@($V3RoleTemplates.Keys)
  nativeObservation=$false
  captureAttempted=$false
 }|ConvertTo-Json -Depth 5
}

if($Mode -ceq 'PureSelfTest'){Invoke-V3VisualPureSelfTest;return}
if($Mode -ceq 'Plan'){
 [ordered]@{
  status='PLAN_ONLY'
  selector=$Selector
  baselineSource='7dd4a8dbef4f123c8fe49588a64632bf75ec26ad'
  observerBlob=$ObserverBlob
  widePrimitiveBlob=$WidePrimitiveBlob
  v3PropertyDefinitionIds=@(1,2,3,4,5,6,7)
  supportedWindowsSkus=@(
   'Windows 11 Client x64 (ProductType=1, Build>=22000)',
   'Windows Server 2025 x64 (ProductType=3, Build>=26100)'
  )
  roles=$V3RoleTemplates
  views=@('details-all5','properties-details-split','large','medium','small')
  minStatusPhysicalPixels=480
  ownedWindowOnly=$true
  noCompositing=$true
  registrationAttempted=$false
  captureAttempted=$false
 }|ConvertTo-Json -Depth 6
 return
}

if($RootGo -cne 'EXACT_WVM_OWNED_V3_VISUAL_RUN_GO'){throw 'HOLD exact V3 visual Run approval absent'}
if([string]::IsNullOrWhiteSpace($TestExePath) -or [string]::IsNullOrWhiteSpace($DesktopIconExePath) -or [string]::IsNullOrWhiteSpace($OutputDir)){
 throw 'HOLD TestExePath, DesktopIconExePath, and OutputDir are required in Run mode'
}

$os=Get-CimInstance Win32_OperatingSystem
$osBuildNum=0
if(![int]::TryParse([string]$os.BuildNumber,[ref]$osBuildNum)){throw 'HOLD OS build number invalid'}
$osProductType=[int]$os.ProductType
$skuQualified=(($osProductType -eq 1 -and $osBuildNum -ge 22000) -or ($osProductType -eq 3 -and $osBuildNum -ge 26100))
if(!$skuQualified -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -cne 'X64' -or ![Environment]::UserInteractive){
 throw 'HOLD qualified Win11/Server2025 x64 interactive desktop required'
}
$currentSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Assert-FreshV3VisualScope {
 $active=@(Get-Process -ErrorAction SilentlyContinue|Where-Object{
  $_.ProcessName -in @('CloudSyncDesktop','CloudSyncResidentWorker','CloudSyncSelectionSettings','explorer-visual-test') -or
  $_.ProcessName -like 'explorer_joint_v3*'
 })
 if($active.Count){throw "HOLD competing CloudSync/visual process active: $(($active|ForEach-Object{$_.ProcessName+':'+$_.Id}) -join ',')"}
 $reg='HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
 if(!(Test-Path -LiteralPath $reg) -or @(Get-ChildItem -LiteralPath $reg -ErrorAction Stop|Where-Object{$_.PSChildName -like 'CloudSync!*'}).Count){
  throw 'HOLD existing CloudSync!* SyncRoot registered before V3 visual capture'
 }
}

function Ensure-PrivateEmptyOutputDir([string]$p,[string]$sid){
 if(Test-Path -LiteralPath $p){
  $existing=Get-Item -LiteralPath $p -Force
  if(!$existing.PSIsContainer -or @(Get-ChildItem -LiteralPath $p -Force).Count -gt 0){
   throw "HOLD OutputDir must be fresh or empty directory: $p"
  }
 }else{
  [void](New-Item -ItemType Directory -Path $p -Force)
 }
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetOwner([Security.Principal.SecurityIdentifier]$sid)
 $acl.SetAccessRuleProtection($true,$false)
 foreach($id in @($sid,'S-1-5-18','S-1-5-32-544')){
  $rule=New-Object Security.AccessControl.FileSystemAccessRule(
   ([Security.Principal.SecurityIdentifier]$id),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $acl.AddAccessRule($rule)
 }
 Set-Acl -LiteralPath $p -AclObject $acl
}

function Initialize-OwnedWindowIdentityV3 {
 if('ExplorerInput' -as [type]){throw 'HOLD ExplorerInput already loaded'}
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
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr LoadLibraryExW(string path,IntPtr hFile,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool FreeLibrary(IntPtr hMod);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr FindResourceW(IntPtr hMod,IntPtr lpName,IntPtr lpType);
 public static bool VerifyIconResources(string modulePath,int[] resourceIds){
   IntPtr h=LoadLibraryExW(modulePath,IntPtr.Zero,0x22);
   if(h==IntPtr.Zero)return false;
   try{
     foreach(int id in resourceIds){
       if(FindResourceW(h,new IntPtr(id),new IntPtr(14))==IntPtr.Zero)return false;
     }
     return true;
   }finally{FreeLibrary(h);}
 }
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
   ShowWindow(hwnd,9);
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
     SendMessage(dlg,0x0465,new IntPtr(i),IntPtr.Zero);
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
  var h=CreateFileW(p,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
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

function ShellWindowsSnapshot($shell){
 $result=@{}
 foreach($w in @($shell.Windows())){
  try{$h=[long]$w.HWND;$path=[string]$w.Document.Folder.Self.Path;if($h -gt 0 -and $path){$result[[string]$h]=$path}}catch{}
 }
 return $result
}

function New-OwnedExplorerWindow($shell,[string]$folder){
 $prior=ShellWindowsSnapshot $shell
 if(@($prior.Values|Where-Object{$_ -ceq $folder}).Count){throw 'HOLD target already has an Explorer window'}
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

function Read-P2VisualStage($child,$stdout,$transcript,[ref]$offset,[string]$expectedStage,[int]$seconds){
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $buffer=New-Object byte[] 8192
 do{
  $text=[Text.Encoding]::UTF8.GetString($transcript.ToArray())
  $lineEnd=$text.IndexOf([char]10,$offset.Value)
  while($lineEnd -ge 0){
   $line=$text.Substring($offset.Value,$lineEnd-$offset.Value).TrimEnd([char]13);$offset.Value=$lineEnd+1
   $idx=$line.IndexOf('P2_VISUAL_JSON:',[StringComparison]::Ordinal)
   if($idx -ge 0){
    $v=$line.Substring($idx+15)|ConvertFrom-Json
    if($v.stage -cne $expectedStage){throw "HOLD unexpected P2 visual stage '$($v.stage)' (expected '$expectedStage')"}
    return $v
   }
   $lineEnd=$text.IndexOf([char]10,$offset.Value)
  }
  if($transcript.Length -gt 2MB){throw 'HOLD V3 fixture transcript bound'}
  $left=[int][Math]::Max(1,($seconds-$clock.Elapsed.TotalSeconds)*1000)
  $task=$child.StandardOutput.BaseStream.ReadAsync($buffer,0,$buffer.Length)
  if(!$task.Wait($left)){
   $script:V3PendingRead=$task;$script:V3PendingBuffer=$buffer
   throw "HOLD V3 visual stage '$expectedStage' deadline (${seconds}s)"
  }
  $n=$task.Result
  if(!$n){throw "HOLD V3 fixture ended before stage '$expectedStage' (exit=$($child.ExitCode))"}
  $stdout.Write($buffer,0,$n);$stdout.Flush();$transcript.Write($buffer,0,$n)
 }while($clock.Elapsed.TotalSeconds -lt $seconds)
 throw "HOLD V3 visual stage '$expectedStage' deadline"
}

function Measure-HorizontalGlyphClusters([string]$CellPngPath){
 $bmp=[Drawing.Bitmap]::new($CellPngPath)
 try{
  $w=$bmp.Width;$h=$bmp.Height
  $bg=$bmp.GetPixel([Math]::Max(0,$w-8),[int]($h/2))
  $yStart=[Math]::Max(4,[int][Math]::Floor($h*0.18))
  $yEnd=[Math]::Min($h-4,[int][Math]::Ceiling($h*0.82))
  $colActive=New-Object bool[] $w
  $colMinY=New-Object int[] $w
  $colMaxY=New-Object int[] $w
  for($x=0;$x -lt $w;$x++){$colMinY[$x]=$h;$colMaxY[$x]=-1}
  for($x=4;$x -lt ($w-4);$x++){
   for($y=$yStart;$y -le $yEnd;$y++){
    $c=$bmp.GetPixel($x,$y)
    $delta=[Math]::Max([Math]::Abs([int]$c.R-[int]$bg.R),[Math]::Max([Math]::Abs([int]$c.G-[int]$bg.G),[Math]::Abs([int]$c.B-[int]$bg.B)))
    if($delta -gt 14){
     $colActive[$x]=$true
     if($y -lt $colMinY[$x]){$colMinY[$x]=$y}
     if($y -gt $colMaxY[$x]){$colMaxY[$x]=$y}
    }
   }
  }
  $clusters=@();$inCluster=$false;$startX=0;$prevEnd=-1
  for($x=0;$x -lt $w;$x++){
   if($colActive[$x] -and !$inCluster){$inCluster=$true;$startX=$x}
   elseif(!$colActive[$x] -and $inCluster){
    $endX=$x-1;$inCluster=$false
    if(($endX-$startX+1) -ge 4){
     $minY=$h;$maxY=-1;$opaque=0;$maxSat=-1;$peakHex='#000000'
     for($cx=$startX;$cx -le $endX;$cx++){
      if($colMinY[$cx] -lt $minY){$minY=$colMinY[$cx]}
      if($colMaxY[$cx] -gt $maxY){$maxY=$colMaxY[$cx]}
      for($cy=$colMinY[$cx];$cy -le $colMaxY[$cx];$cy++){
       $px=$bmp.GetPixel($cx,$cy)
       $d=[Math]::Max([Math]::Abs([int]$px.R-[int]$bg.R),[Math]::Max([Math]::Abs([int]$px.G-[int]$bg.G),[Math]::Abs([int]$px.B-[int]$bg.B)))
       if($d -gt 24){
        $opaque++
        $mx=[Math]::Max([int]$px.R,[Math]::Max([int]$px.G,[int]$px.B))
        $mn=[Math]::Min([int]$px.R,[Math]::Min([int]$px.G,[int]$px.B))
        $score=($mx-$mn)*3 + (765 - ([int]$px.R+[int]$px.G+[int]$px.B))
        if($score -gt $maxSat){
         $maxSat=$score
         $peakHex=('#{0:X2}{1:X2}{2:X2}' -f $px.R,$px.G,$px.B)
        }
       }
      }
     }
     $gap=if($prevEnd -ge 0){$startX-$prevEnd-1}else{$null}
     $prevEnd=$endX
     $clusters+=[ordered]@{
      index=$clusters.Count
      xRange="$startX..$endX"
      xMin=$startX;xMax=$endX
      width=($endX-$startX+1)
      gapFromPrev=$gap
      yRange="$minY..$maxY"
      yMin=$minY;yMax=$maxY
      height=($maxY-$minY+1)
      opaquePixels=$opaque
      peakColorHex=$peakHex
     }
    }
   }
  }
  $rightMargin=if($prevEnd -ge 0){$w-1-$prevEnd}else{$w}
  return [ordered]@{
   width=$w;height=$h
   backgroundHex=('#{0:X2}{1:X2}{2:X2}' -f $bg.R,$bg.G,$bg.B)
   clusterCount=$clusters.Count
   rightTrailingMarginPx=$rightMargin
   clusters=$clusters
  }
 }finally{$bmp.Dispose()}
}

Assert-FreshV3VisualScope
$observerText=Assert-VerifiedGitBlobScript $DefaultObserverPath $ObserverBlob
$primitiveText=Assert-VerifiedGitBlobScript $DefaultPrimitivesPath $WidePrimitiveBlob

$testFile=Get-Item -LiteralPath $TestExePath -Force
$desktopFile=Get-Item -LiteralPath $DesktopIconExePath -Force
if($testFile.PSIsContainer -or ($testFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
   $desktopFile.PSIsContainer -or ($desktopFile.Attributes -band [IO.FileAttributes]::ReparsePoint)){
 throw 'HOLD V3 test or desktop icon binary invalid'
}
$testSha=(Get-FileHash -LiteralPath $testFile.FullName -Algorithm SHA256).Hash
$desktopSha=(Get-FileHash -LiteralPath $desktopFile.FullName -Algorithm SHA256).Hash

Ensure-PrivateEmptyOutputDir $OutputDir $currentSid
$outputCanonical=(Get-Item -LiteralPath $OutputDir -Force).FullName

Initialize-OwnedWindowIdentityV3
if(![ExplorerInput]::VerifyIconResources($desktopFile.FullName,@(202,231,232,233,241,242,243,244,245))){
 throw 'HOLD CloudSyncDesktop.exe missing required V3 RT_GROUP_ICON resources (-202, -231..-233, -241..-245)'
}

$env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST='1'
. ([scriptblock]::Create((Read-ExactObserverDefinitionsV3 $observerText)))
. ([scriptblock]::Create((Import-WidePrimitives $primitiveText)))
Initialize-WideColumnHelper

$script:ExpectedFileSpecs=@{}
function New-ActualItemVectorSnapshot([string]$Target,[string]$ExpectedIdentityJson,[string]$ExpectedFqid,[string]$ExpectedModule){
 if(!$script:ExpectedFileSpecs.ContainsKey($Target)){throw "HOLD unexpected V3 target item: $Target"}
 $spec=$script:ExpectedFileSpecs[$Target]
 $before=[CloudSyncA3Native]::GetFileIdentityJson($Target)
 if($before -cne $ExpectedIdentityJson){throw "HOLD exact V3 target physical identity changed: $Target"}
 $properties=[CloudSyncA3Native]::ReadShellProperties($Target)
 $icons=@($spec.resources|ForEach-Object{$ExpectedModule+',-'+$_})
 Assert-ObservedCustomStateVector $properties $ExpectedFqid $spec.ids $spec.values $icons|Out-Null
 $after=[CloudSyncA3Native]::GetFileIdentityJson($Target)
 Assert-WideExactSnapshotIdentity $before $after $ExpectedFqid ([string]$properties['CustomStatesStrictObservation'].fqid)
 return [ordered]@{
  identity=$after;fqid=$ExpectedFqid;role=$spec.role;key=$spec.key;
  ids=$spec.ids;values=$spec.values;resources=$spec.resources;icons=$icons;
  id5Published=$spec.id5Expected;id7Published=$spec.id7Expected;
  nativeStatus=$properties['PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)']
 }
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
 return [ordered]@{
  dpi=$g.Dpi;dpiScale=([Math]::Round([double]$g.Dpi/96.0,4));
  win=@($g.Window.Left,$g.Window.Top,$g.Window.Right,$g.Window.Bottom);
  dwm=@($g.Dwm.Left,$g.Dwm.Top,$g.Dwm.Right,$g.Dwm.Bottom);
  uia=@($r.Left,$r.Top,$r.Right,$r.Bottom);
  context='PER_MONITOR_AWARE_V2'
 }
}

$script:ActiveIdentityLeases=@{}
function Close-ActiveIdentityLeases {
 foreach($h in $script:ActiveIdentityLeases.Values){try{$h.Dispose()}catch{}}
 $script:ActiveIdentityLeases.Clear()
}

$shell=New-Object -ComObject Shell.Application
$testLease=[IO.File]::Open($testFile.FullName,'Open','Read','Read')
$desktopLease=[IO.File]::Open($desktopFile.FullName,'Open','Read','Read')
$stdout=[WideBoundedRaw]::new([IO.File]::Open((Join-Path $outputCanonical 'stdout.raw'),'CreateNew','Write','Read'),2MB)
$stderr=[WideBoundedRaw]::new([IO.File]::Open((Join-Path $outputCanonical 'stderr.raw'),'CreateNew','Write','Read'),2MB)
$transcript=[IO.MemoryStream]::new()

$child=[Diagnostics.Process]::new()
$psi=[Diagnostics.ProcessStartInfo]::new($testFile.FullName)
$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
$psi.WorkingDirectory=$outputCanonical
$psi.Arguments="--exact $Selector --nocapture"
$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.RedirectStandardInput=$true
foreach($key in @($psi.EnvironmentVariables.Keys)){
 if($key -match '^(CLOUDSYNC_|CS_|WPS_|NWAFU_|RESTIC_|AWS_|CARGO_|RUST)'){$psi.EnvironmentVariables.Remove($key)}
}
$psi.EnvironmentVariables['CLOUDSYNC_CFAPI_TEST']='1'
$psi.EnvironmentVariables['CLOUDSYNC_EXPLORER_TEST']='1'
$psi.EnvironmentVariables['CLOUDSYNC_P2_VISUAL_HOLD']='1'
$psi.EnvironmentVariables['CLOUDSYNC_DESKTOP_ICON_EXE']=$desktopFile.FullName
$child.StartInfo=$psi

$started=$false;$errTask=$null;$window=$null;$hwnd=0;$ownerPid=0;$birth=0;$offset=0
$columnsRestored=$false;$viewRestored=$false;$originalViewMode=0;$originalIconSize=0
$originalColumnsDesc=@();$restoredColumnsDesc=@()
$capture=$null;$retired=$null;$ready=$null;$issue=$null;$exit=$null;$dpiPrevious=[IntPtr]::Zero
$script:V3PendingRead=$null;$script:V3PendingBuffer=$null
$workspaceDir=''

try{
 Assert-FreshV3VisualScope
 if(!$child.Start()){throw 'HOLD V3 test child failed to start'}
 $started=$true
 $errTask=$child.StandardError.BaseStream.CopyToAsync($stderr)
 Save-NewJson (Join-Path $outputCanonical 'start.json') ([ordered]@{
  p2SourceCommit=$P2SourceCommit;p2SourceTree=$P2SourceTree;
  selector=$Selector;pid=$child.Id;birthUtc=$child.StartTime.ToUniversalTime().ToString('o');
  testArtifact=[ordered]@{path=$testFile.FullName;bytes=$testFile.Length;sha=$testSha};
  desktopIconModule=[ordered]@{path=$desktopFile.FullName;bytes=$desktopFile.Length;sha=$desktopSha}
 })

 $ready=Read-P2VisualStage $child $stdout $transcript ([ref]$offset) 'ready' 120
 $syncRootDir=Strip-VerbatimPrefix ([string]$ready.sync_root)
 $rawWorkspaceDir=Strip-VerbatimPrefix ([string]$ready.workspace)
 $firstTargetPath=Strip-VerbatimPrefix ([string]$ready.files.pack_a)
 $workspaceDir=[IO.Path]::GetDirectoryName($firstTargetPath)
 if([string]::IsNullOrWhiteSpace($workspaceDir) -or !$workspaceDir.StartsWith($syncRootDir,[StringComparison]::OrdinalIgnoreCase)){
  throw "HOLD V3 resident display folder '$workspaceDir' is not inside sync_root '$syncRootDir'"
 }
 $generationHex=[string]$ready.generation
 if($generationHex -notmatch '^[0-9a-fA-F-]{32,36}$'){throw "HOLD unexpected V3 generation hex: $generationHex"}

 $dual=Invoke-V3WinRtSyncRootDualQuery $syncRootDir
 if(!$dual.registryPresent -or !$dual.cfapiRegistered -or !$dual.winrtByIdFound -or !$dual.winrtByFolderFound -or
    ($dual.registryCustomStateIds -join ',') -cne '1,2,3,4,5,6,7' -or
    ($dual.winrtByIdPropertyIds -join ',') -cne '1,2,3,4,5,6,7' -or
    ($dual.winrtByFolderPropertyIds -join ',') -cne '1,2,3,4,5,6,7'){
  throw "HOLD V3 7-definition SyncRoot dual query mismatch: $($dual|ConvertTo-Json -Compress)"
 }
 $v3Fqid=[string]$dual.syncRootId
 $expectedRootLegacy=[ExplorerInput]::LegacyIdentity($syncRootDir)
 $expectedFqid='CloudSync!'+$currentSid+'!'+($expectedRootLegacy.Replace(':','-'))
 if($v3Fqid -cne $expectedFqid){throw "HOLD V3 FQID '$v3Fqid' differs from physical root FQID '$expectedFqid'"}

 $fileMatrix=@(
  [ordered]@{key='pack_a';slug='v3-pack-a';path=(Strip-VerbatimPrefix ([string]$ready.files.pack_a));role='actual_marker2_datapack'},
  [ordered]@{key='pack_b';slug='v3-pack-b';path=(Strip-VerbatimPrefix ([string]$ready.files.pack_b));role='actual_marker2_datapack'},
  [ordered]@{key='split';slug='v3-split';path=(Strip-VerbatimPrefix ([string]$ready.files.split));role='actual_marker4_split'},
  [ordered]@{key='single';slug='v3-single-control';path=(Strip-VerbatimPrefix ([string]$ready.files.single));role='negative_control_no_id5_no_id7'},
  [ordered]@{key='unpacked';slug='v3-unpacked-control';path=(Strip-VerbatimPrefix ([string]$ready.files.unpacked));role='negative_control_no_id5_no_id7'}
 )

 $script:ActiveIdentityLeases[$syncRootDir]=[ExplorerInput]::HoldIdentity($syncRootDir)
 $script:ActiveIdentityLeases[$workspaceDir]=[ExplorerInput]::HoldIdentity($workspaceDir)

 foreach($entry in $fileMatrix){
  $p=[string]$entry.path
  if(!(Test-Path -LiteralPath $p) -or [IO.Path]::GetDirectoryName($p) -cne $workspaceDir){
   throw "HOLD V3 target file missing or outside workspace: $p"
  }
  $tmpl=$V3RoleTemplates[$entry.role]
  $idJson=[CloudSyncA3Native]::GetFileIdentityJson($p)
  $legacyId=[ExplorerInput]::LegacyIdentity($p)
  $script:ActiveIdentityLeases[$p]=[ExplorerInput]::HoldIdentity($p)
  if([ExplorerInput]::HeldLegacyIdentity($script:ActiveIdentityLeases[$p]) -cne $legacyId){
   throw "HOLD held NTFS FileID drift on $p"
  }
  $entry['identityJson']=$idJson
  $entry['legacyId']=$legacyId
  $script:ExpectedFileSpecs[$p]=[ordered]@{
   key=$entry.key;role=$entry.role;
   ids=$tmpl.ids;values=$tmpl.values;resources=$tmpl.resources;
   expectedGlyphClusters=$tmpl.expectedGlyphClusters;
   id5Expected=$tmpl.id5Expected;id7Expected=$tmpl.id7Expected
  }
  [void](New-ActualItemVectorSnapshot $p $idJson $v3Fqid $desktopFile.FullName)
 }

 $dpiPrevious=[ExplorerInput]::EnterPhysical()
 $window=New-OwnedExplorerWindow $shell $workspaceDir
 $hwnd=[long]$window.HWND;[uint32]$ownerPid=0
 if([ExplorerInput]::GetAncestor([IntPtr]$hwnd,2) -ne [IntPtr]$hwnd -or
    ![ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$ownerPid)){
  throw 'HOLD new V3 Explorer HWND owner unavailable'
 }
 $proc=Get-Process -Id $ownerPid -ErrorAction Stop
 if($proc.ProcessName -ne 'explorer' -or $proc.SessionId -ne $currentSession){
  throw 'HOLD V3 Explorer HWND process/session differs'
 }
 $birth=$proc.StartTime.ToUniversalTime().Ticks
 $screen=[System.Windows.Forms.Screen]::FromHandle([IntPtr]$hwnd).WorkingArea
 [ExplorerInput]::ArrangeOwnedExplorerWindow([IntPtr]$hwnd,$screen.Width,$screen.Height)
 Start-Sleep -Milliseconds 350
 $originalViewMode=[int]$window.Document.CurrentViewMode
 $originalIconSize=[int]$window.Document.IconSize

 $makeOwner={
  param($entry)
  return [ordered]@{
   token=$generationHex;hwnd=$hwnd;pid=$ownerPid;birthUtcTicks=$birth;
   rootIdentity=$expectedRootLegacy;targetIdentityJson=$entry.identityJson;
   fqid=$v3Fqid;folder=$workspaceDir;target=$entry.path;module=$desktopFile.FullName;
   outputRoot=$outputCanonical;dialogHwnd=0;dialogTitle=''
  }
 }
 $verifyBlock={
  param($expected)
  if($child.HasExited){throw 'HOLD V3 test child exited prematurely during capture'}
  if([CloudSyncA3Native]::QueryCfSyncRootHr($syncRootDir) -ne 0){throw 'HOLD V3 CF SyncRoot registration lost'}
  $w=@($shell.Windows()|Where-Object{[long]$_.HWND -eq $hwnd -and [string]$_.Document.Folder.Self.Path -ceq $workspaceDir})
  if($w.Count -ne 1){throw 'HOLD owned V3 Explorer window changed'}
  [uint32]$pidNow=0
  if(![ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$pidNow)){throw 'HOLD V3 HWND PID unavailable'}
  $pNow=Get-Process -Id $pidNow -ErrorAction Stop
  $props=New-ActualItemVectorSnapshot $expected.target $expected.targetIdentityJson $v3Fqid $desktopFile.FullName
  [ordered]@{
   token=$generationHex;hwnd=[long]$w[0].HWND;pid=$pidNow;birthUtcTicks=$pNow.StartTime.ToUniversalTime().Ticks;
   rootIdentity=[ExplorerInput]::HeldLegacyIdentity($script:ActiveIdentityLeases[$syncRootDir]);
   targetIdentityJson=$props.identity;fqid=$props.fqid;
   folder=[string]$w[0].Document.Folder.Self.Path;target=$expected.target;module=$desktopFile.FullName;
   outputRoot=$outputCanonical;dialogHwnd=0;dialogTitle=''
  }
 }

 # 1. Switch to Details view (Mode=4), widen Status column to 480 px at ordinal 1, and clear selection for clean #FFFFFF rows.
 $window.Document.CurrentViewMode=4
 Start-Sleep -Milliseconds 350
 $originalColumnsDesc=@([CloudSyncWideVisualColumn]::DescribeVisible($window))
 $widenedWidth=[CloudSyncWideVisualColumn]::ReadOrWiden($window,480,$false)
 Start-Sleep -Milliseconds 500
 foreach($selItem in @($window.Document.SelectedItems())){
  try{$window.Document.SelectItem($selItem,0)}catch{}
 }
 Start-Sleep -Milliseconds 250

 $splitEntry=@($fileMatrix|Where-Object{$_.key -ceq 'split'})[0]
 $splitOwner=& $makeOwner $splitEntry
 $geometryBefore=Get-PhysicalCaptureGeometry $splitOwner $verifyBlock

 # Stabilize all 5 rows simultaneously before taking one shared PrintWindow(2) full-window frame.
 $rowsBefore=@{};$rowsStable=@{};$ownersByKey=@{}
 foreach($entry in $fileMatrix){
  $ow=& $makeOwner $entry
  $ownersByKey[$entry.key]=$ow
  $rowsBefore[$entry.key]=Get-WideExactTargetRow $window $ow 4 0 $verifyBlock
 }
 Start-Sleep -Milliseconds 220
 foreach($entry in $fileMatrix){
  $ow=$ownersByKey[$entry.key]
  $rowsStable[$entry.key]=Get-WideExactTargetRow $window $ow 4 0 $verifyBlock
  Assert-WideFrameStable $rowsBefore[$entry.key] $rowsStable[$entry.key]
 }

 # Capture ONE shared PrintWindow(2) full Details screenshot + split row crop, then crop all 5 rows & status cells from that exact same frame!
 $all5FullPng=Join-Path $outputCanonical 'v3-details-all5-full.png'
 $splitRowPng=Join-Path $outputCanonical 'v3-split-row.png'
 $sharedSaved=Save-ExplorerWindowAndCrop ([IntPtr]$hwnd) $rowsStable['split'].rowBounds $all5FullPng $splitRowPng
 if($sharedSaved.captureSource -cne 'PrintWindow'){throw 'HOLD V3 shared Details capture was not PrintWindow'}
 Assert-WideNonblankPng $all5FullPng;Assert-WideNonblankPng $splitRowPng

 # Re-verify all 5 rows and PKEY vectors immediately after the shared PrintWindow(2) frame!
 foreach($entry in $fileMatrix){
  $ow=$ownersByKey[$entry.key]
  $afterRow=Get-WideExactTargetRow $window $ow 4 0 $verifyBlock
  Assert-WideFrameStable $rowsStable[$entry.key] $afterRow
 }

 $wr=[ExplorerInput]::WindowPhysicalRect([IntPtr]$hwnd)
 $fullBmp=[Drawing.Bitmap]::new($all5FullPng)
 $detailsFilesReport=[ordered]@{}
 try{
  foreach($entry in $fileMatrix){
   $k=$entry.key;$st=$rowsStable[$k]
   $rowPng=Join-Path $outputCanonical ($entry.slug+'-row.png')
   $cellPng=Join-Path $outputCanonical ($entry.slug+'-status-cell.png')
   if($k -cne 'split'){
    $rLeft=[int][Math]::Floor($st.rowBounds.Left)-$wr.Left
    $rTop=[int][Math]::Floor($st.rowBounds.Top)-$wr.Top
    $rRight=[int][Math]::Ceiling($st.rowBounds.Right)-$wr.Left
    $rBottom=[int][Math]::Ceiling($st.rowBounds.Bottom)-$wr.Top
    $rCrop=$fullBmp.Clone([Drawing.Rectangle]::new($rLeft,$rTop,$rRight-$rLeft,$rBottom-$rTop),$fullBmp.PixelFormat)
    try{
     $fs=[IO.File]::Open($rowPng,'CreateNew','Write','None')
     try{$rCrop.Save($fs,[Drawing.Imaging.ImageFormat]::Png)}finally{$fs.Dispose()}
    }finally{$rCrop.Dispose()}
    Assert-WideNonblankPng $rowPng
   }
   $rowBmp=[Drawing.Bitmap]::new($rowPng)
   try{
    $rowLeftFloor=[int][Math]::Floor($st.rowBounds.Left)
    $rowTopFloor=[int][Math]::Floor($st.rowBounds.Top)
    $cLeft=[Math]::Max(0,[int][Math]::Floor($st.cellBounds.Left)-$rowLeftFloor)
    $cTop=[Math]::Max(0,[int][Math]::Floor($st.cellBounds.Top)-$rowTopFloor)
    $cRight=[int][Math]::Ceiling($st.cellBounds.Right)-$rowLeftFloor
    $cBottom=[int][Math]::Ceiling($st.cellBounds.Bottom)-$rowTopFloor
    if($cRight -gt $rowBmp.Width -and ($cRight-$rowBmp.Width) -le 2){$cRight=$rowBmp.Width}
    if($cBottom -gt $rowBmp.Height -and ($cBottom-$rowBmp.Height) -le 2){$cBottom=$rowBmp.Height}
    $cCrop=$rowBmp.Clone([Drawing.Rectangle]::new($cLeft,$cTop,$cRight-$cLeft,$cBottom-$cTop),$rowBmp.PixelFormat)
    try{
     $fs=[IO.File]::Open($cellPng,'CreateNew','Write','None')
     try{$cCrop.Save($fs,[Drawing.Imaging.ImageFormat]::Png)}finally{$fs.Dispose()}
    }finally{$cCrop.Dispose()}
   }finally{$rowBmp.Dispose()}
   Assert-WideNonblankPng $cellPng

   $clusters=Measure-HorizontalGlyphClusters $cellPng
   $expectedClusters=[int]$script:ExpectedFileSpecs[$entry.path].expectedGlyphClusters
   if($clusters.clusterCount -ne $expectedClusters){
    throw "HOLD glyph cluster count mismatch on $($entry.slug): observed $($clusters.clusterCount), expected $expectedClusters"
   }
   if($clusters.rightTrailingMarginPx -lt 180){
    throw "HOLD insufficient right trailing margin on $($entry.slug): $($clusters.rightTrailingMarginPx) px"
   }
   $detailsFilesReport[$k]=[ordered]@{
    fileName=[IO.Path]::GetFileName($entry.path)
    legacyFileId=$entry.legacyId
    role=$entry.role
    nativePkey=$st.native
    rowBoundsPhysical=$st.rowBounds
    statusCellBoundsPhysical=$st.cellBounds
    cellBinding=$st.cellBinding
    rowPng=[ordered]@{
     name=[IO.Path]::GetFileName($rowPng)
     bytes=(Get-Item -LiteralPath $rowPng).Length
     sha256=(Get-FileHash -LiteralPath $rowPng -Algorithm SHA256).Hash
    }
    statusCellPng=[ordered]@{
     name=[IO.Path]::GetFileName($cellPng)
     bytes=(Get-Item -LiteralPath $cellPng).Length
     sha256=(Get-FileHash -LiteralPath $cellPng -Algorithm SHA256).Hash
     pixelClusters=$clusters
    }
   }
  }
 }finally{$fullBmp.Dispose()}

 # 2. Capture Properties -> Details (详细信息) on 03-split-multichunk.bin (the V3 ID7/-245 file)
 $propertiesCapture=Save-WideOwnedPropertiesDetails $window $splitOwner $verifyBlock `
   (Join-Path $outputCanonical 'v3-split-properties-details-full.png') `
   (Join-Path $outputCanonical 'v3-split-properties-details-page.png')

 # 3. Restore original Details columns while still in ViewMode 4 and verify exact readback
 [CloudSyncWideVisualColumn]::RestoreOriginal($window);$columnsRestored=$true
 Start-Sleep -Milliseconds 250
 $restoredColumnsDesc=@([CloudSyncWideVisualColumn]::DescribeVisible($window))
 if(($originalColumnsDesc -join '|') -cne ($restoredColumnsDesc -join '|')){
  throw 'HOLD V3 restored Details column list/widths differ from original'
 }

 # 4. Large Icons (96), Medium Icons (48), and Small Icons (16) views on the V3 workspace (binding 03-split-multichunk.bin)
 $window.Document.CurrentViewMode=1;$window.Document.IconSize=96
 Start-Sleep -Milliseconds 400
 $largeCapture=Save-WideOwnedView $window $splitOwner 1 96 $verifyBlock `
   (Join-Path $outputCanonical 'v3-large-icons-full.png') `
   (Join-Path $outputCanonical 'v3-split-large-icons-item.png') ''

 $window.Document.CurrentViewMode=1;$window.Document.IconSize=48
 Start-Sleep -Milliseconds 400
 $mediumCapture=Save-WideOwnedView $window $splitOwner 1 48 $verifyBlock `
   (Join-Path $outputCanonical 'v3-medium-icons-full.png') `
   (Join-Path $outputCanonical 'v3-split-medium-icons-item.png') ''

 $window.Document.CurrentViewMode=2;$window.Document.IconSize=16
 Start-Sleep -Milliseconds 400
 $smallCapture=Save-WideOwnedView $window $splitOwner 2 16 $verifyBlock `
   (Join-Path $outputCanonical 'v3-small-icons-full.png') `
   (Join-Path $outputCanonical 'v3-split-small-icons-item.png') ''

 # 5. Restore original folder view mode & icon size
 $window.Document.CurrentViewMode=$originalViewMode
 if($originalIconSize -gt 0){$window.Document.IconSize=$originalIconSize}
 Start-Sleep -Milliseconds 250
 if([int]$window.Document.CurrentViewMode -ne $originalViewMode){throw 'HOLD V3 original view mode restore differs'}
 $viewRestored=$true

 $geometryAfterAll=Get-PhysicalCaptureGeometry $splitOwner $verifyBlock
 if(($geometryBefore|ConvertTo-Json -Compress) -cne ($geometryAfterAll|ConvertTo-Json -Compress)){
  throw 'HOLD V3 physical coordinate space drift across views'
 }

 $capture=[ordered]@{
  v3SyncRoot=[ordered]@{
   fqid=$v3Fqid
   generation=$generationHex
   syncRootLegacyId=$expectedRootLegacy
   winrtAndCfDualReadback=$dual
  }
  sharedDetailsFullPng=[ordered]@{
   name=[IO.Path]::GetFileName($all5FullPng)
   bytes=(Get-Item -LiteralPath $all5FullPng).Length
   sha256=(Get-FileHash -LiteralPath $all5FullPng -Algorithm SHA256).Hash
   windowWidth=$sharedSaved.windowWidth
   windowHeight=$sharedSaved.windowHeight
   captureSource=$sharedSaved.captureSource
   statusColumnOrdinal=[CloudSyncWideVisualColumn]::LastStatusOrdinal
   statusColumnPhysicalWidth=$widenedWidth
  }
  detailsItems=$detailsFilesReport
  splitPropertiesDetails=$propertiesCapture
  largeIcons=$largeCapture
  mediumIcons=$mediumCapture
  smallIcons=$smallCapture
  columnRestoration=[ordered]@{
   restored=$columnsRestored
   widenedPhysicalWidth=$widenedWidth
   originalStatusWasVisible=[CloudSyncWideVisualColumn]::OriginalStatusWasVisible
   originalStatusWidth=[CloudSyncWideVisualColumn]::OriginalWidth
   originalStatusState=[CloudSyncWideVisualColumn]::OriginalState
   beforeColumns=$originalColumnsDesc
   afterRestoreColumns=$restoredColumnsDesc
  }
  viewRestoration=[ordered]@{
   restored=$viewRestored
   originalViewMode=$originalViewMode
   originalIconSize=$originalIconSize
  }
 }

 Save-NewJson (Join-Path $outputCanonical 'capture.json') ([ordered]@{
  schema='CloudSync.P1.JointV3ActualId5Id7VisualCapture.v1'
  separatedFromV2PolicyAcceptance=$true
  p2SourceCommit=$P2SourceCommit
  p2SourceTree=$P2SourceTree
  host=$os.Caption
  osVersion=$os.Version
  osBuild=$os.BuildNumber
  osProductType=$osProductType
  physicalGeometry=$geometryAfterAll
  capture=$capture
  ownedColumnsRestored=$columnsRestored
  ownedViewRestored=$viewRestored
  noCompositing=$true
 })

 # Close owned Explorer window and release NTFS handles so V3 test fixture can complete mutation negative checks & clean SyncRoot unregistration.
 $window.Quit();$window=$null
 Close-ActiveIdentityLeases
 Start-Sleep -Milliseconds 300
 $child.StandardInput.WriteLine('capture-complete');$child.StandardInput.Flush()
 $retired=Read-P2VisualStage $child $stdout $transcript ([ref]$offset) 'retired' 90
 if($retired.registry_absent -ne $true -or $retired.winrt_by_id_absent -ne $true -or
    $retired.winrt_by_folder_absent -ne $true -or $retired.cf_definitely_absent -ne $true -or
    $retired.content_preserved -ne $true){
  throw "HOLD V3 retirement incomplete: $($retired|ConvertTo-Json -Compress)"
 }
}catch{$issue=$_.Exception.Message}
finally{
 if($window -and [CloudSyncWideVisualColumn]::HasOriginal){
  try{$window.Document.CurrentViewMode=4;Start-Sleep -Milliseconds 150;[CloudSyncWideVisualColumn]::RestoreOriginal($window);$columnsRestored=$true}
  catch{if(!$issue){$issue='V3 owned original columns restore unknown'}}
 }
 Close-ActiveIdentityLeases
 if($window -and $hwnd -gt 0 -and $ownerPid -gt 0 -and $birth -gt 0){
  try{
   [uint32]$actual=0
   if([long]$window.HWND -eq $hwnd -and [ExplorerInput]::GetWindowThreadProcessId([IntPtr]$hwnd,[ref]$actual) -and
      $actual -eq $ownerPid -and (Get-Process -Id $actual -ErrorAction Stop).StartTime.ToUniversalTime().Ticks -eq $birth){
    $window.Quit()
   }
  }catch{if(!$issue){$issue='V3 owned window close unknown'}}
 }
 if($started){
  try{$child.StandardInput.Close()}catch{}
  if($null -ne $script:V3PendingRead){
   try{
    while(!$script:V3PendingRead.Wait(1000)){}
    $n=$script:V3PendingRead.Result
    if($n){$stdout.Write($script:V3PendingBuffer,0,$n);$stdout.Flush()}
   }catch{if(!$issue){$issue='V3 pending stdout drain failed'}}
  }
  try{$child.StandardOutput.BaseStream.CopyTo($stdout)}catch{if(!$issue){$issue='V3 stdout terminal drain failed'}}
  $child.WaitForExit();$exit=$child.ExitCode
  if($null -ne $errTask){try{[void]$errTask.GetAwaiter().GetResult()}catch{if(!$issue){$issue='V3 stderr terminal drain failed'}}}
 }
 if($started -and $null -ne $retired){
  try{Assert-FreshV3VisualScope}catch{if(!$issue){$issue='post-retirement CloudSync!* SyncRoot census HOLD'}}
 }
 if($dpiPrevious -ne [IntPtr]::Zero){
  try{[ExplorerInput]::RestorePhysical($dpiPrevious)}catch{if(!$issue){$issue='V3 thread DPI restore unknown'}}
 }
 $stdout.FlushExact();$stderr.FlushExact()
 $rawCounts=[ordered]@{
  stdoutObserved=$stdout.Observed;stdoutRetained=$stdout.Retained;
  stderrObserved=$stderr.Observed;stderrRetained=$stderr.Retained;
  overflow=($stdout.Overflow -or $stderr.Overflow)
 }
 if($rawCounts.overflow -and !$issue){$issue='V3 bounded raw overflow'}
 $stdout.Dispose();$stderr.Dispose();$transcript.Dispose()
 $testLease.Dispose();$desktopLease.Dispose();$child.Dispose()
}

Save-NewJson (Join-Path $outputCanonical 'terminal.json') ([ordered]@{
 p2SourceCommit=$P2SourceCommit;p2SourceTree=$P2SourceTree;
 naturalExit=$started;exit=$exit;issue=$issue;
 rawCounts=$rawCounts;retired=$retired;
 ownedColumnsRestored=$columnsRestored;ownedViewRestored=$viewRestored
})
if($issue -or $exit -ne 0 -or $null -eq $capture -or $null -eq $retired -or !$columnsRestored -or !$viewRestored){
 throw "HOLD V3 visual acceptance ($issue, exit=$exit)"
}
