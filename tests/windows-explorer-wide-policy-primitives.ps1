# Detached live primitives and pure contract gates for P1 owned Explorer visual capture.
# Plan is inert; Run holds before any host inspection, Add-Type, child, registration,
# UIA, registry or window action unless imported by the authorized owned controller.
param([ValidateSet('Plan','Run','PureSelfTest')][string]$Mode='Plan')
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$Pins=$null
$ObserverBlob='2bd31b5416b5a55baf5607cb1cfb093bf89fe1bb'
$ExpectedIds=@('1','3','4','5','6')
$ExpectedValues=@(
 'Included in sync scope / 已纳入同步范围',
 'Encryption enabled / 已启用加密',
 'Compression enabled / 已启用压缩',
 'Packing enabled / 已启用打包',
 'Self-hosted preview enabled / 已启用自托管缩略图')
$ResourceIds=@(202,241,242,243,244)
$Views=@(
 [ordered]@{name='details';mode=4;size=0},
 [ordered]@{name='large';mode=1;size=96},
 [ordered]@{name='medium';mode=1;size=48},
 [ordered]@{name='small';mode=2;size=16})
function Assert-WideExactSnapshotIdentity([string]$ExpectedIdentity,[string]$ObservedIdentity,
 [string]$ExpectedFqid,[string]$ObservedFqid) {
 if([string]::IsNullOrWhiteSpace($ExpectedIdentity) -or [string]::IsNullOrWhiteSpace($ExpectedFqid) -or
    $ExpectedIdentity -cne $ObservedIdentity -or $ExpectedFqid -cne $ObservedFqid){
   throw 'HOLD: exact wide-status physical identity or FQID changed'
 }
}
function Resolve-WideStatusCellLayout([int]$CmOrdinal,[int]$VisibleColumnCount,[bool]$CellOffscreen,
 [double]$CellLeft,[double]$CellTop,[double]$CellWidth,[double]$CellHeight,
 $GridColumn,$GridColumnSpan,[bool]$HeaderExposed,[double]$HeaderLeft,[double]$HeaderRight,
 [double]$RowLeft,[double]$RowTop,[double]$RowRight,[double]$RowBottom,
 [uint32]$CmWidthPixels,[double]$DpiScale,[uint32]$MinPixelWidth=360) {
 if($CmOrdinal -lt 0 -or $VisibleColumnCount -le 0 -or $CmOrdinal -ge $VisibleColumnCount){
   throw 'HOLD: exact visible status ordinal out of range'
 }
 if($DpiScale -lt 0.5 -or $DpiScale -gt 8.0){throw 'HOLD: invalid physical DPI scale'}
 # Under PMv2 DPI awareness, Windows IColumnManager uWidth is already in physical pixels
 # matching UIA BoundingRectangle width (e.g. SetColumnInfo(420) -> uWidth=420, UIA Header Width=420 at 168 DPI).
 if($CmWidthPixels -lt $MinPixelWidth){throw "HOLD: IColumnManager status width ($CmWidthPixels) below pixel floor ($MinPixelWidth)"}
 $minPhysicalPixels=[double]$MinPixelWidth - 4.0
 $rowWidth=$RowRight-$RowLeft;$rowHeight=$RowBottom-$RowTop
 if($rowWidth -lt 4.0 -or $rowHeight -lt 4.0){throw 'HOLD: invalid row geometry'}
 $gridValid=($null -ne $GridColumn -and [int]$GridColumn -eq $CmOrdinal -and [int]$GridColumnSpan -eq 1)
 $cellRectValid=(!$CellOffscreen -and $CellWidth -ge $minPhysicalPixels -and $CellHeight -ge 4.0 -and
   ([Math]::Abs($CellWidth - [double]$CmWidthPixels) -le 8.0) -and
   $CellLeft -ge ($RowLeft - 2.0) -and ($CellLeft + $CellWidth) -le ($RowRight + 2.0) -and
   $CellTop -ge ($RowTop - 2.0) -and ($CellTop + $CellHeight) -le ($RowBottom + 2.0))
 if($null -ne $GridColumn -and !$CellOffscreen -and !$gridValid){
   throw 'HOLD: on-screen UIA status cell grid ordinal differs from IColumnManager ordinal'
 }
 $headerWidth=$HeaderRight-$HeaderLeft
 $headerValid=($HeaderExposed -and $headerWidth -ge $minPhysicalPixels -and
   ([Math]::Abs($headerWidth - [double]$CmWidthPixels) -le 8.0) -and
   $HeaderLeft -ge ($RowLeft - 96.0) -and $HeaderRight -le ($RowRight + 16.0))
 if($cellRectValid){
   if($HeaderExposed -and ([Math]::Abs($CellLeft - $HeaderLeft) -gt 4.0 -or [Math]::Abs(($CellLeft + $CellWidth) - $HeaderRight) -gt 4.0)){
     throw 'HOLD: exposed header and on-screen status cell horizontal bounds disagree'
   }
   $binding=if($HeaderExposed -and $gridValid){'actual-header+onscreen-property-cell+UIA-grid+CM-ordinal'}
     elseif($HeaderExposed){'actual-header+onscreen-property-cell+CM-ordinal'}
     elseif($gridValid){'header-not-exposed; onscreen-property-cell+UIA-grid+CM-ordinal'}
     else{'header-not-exposed; onscreen-property-cell+CM-ordinal'}
   return [ordered]@{
     left=$CellLeft;top=$CellTop;right=($CellLeft+$CellWidth);bottom=($CellTop+$CellHeight);
     width=$CellWidth;height=$CellHeight;binding=$binding;
     uiaCellDeferred=$false;staleOffscreenGridColumn=$null;headerAligned=$HeaderExposed;gridVerified=$gridValid
   }
 }
 # Win11 / Server 2025 UIItemsView defers non-text StorageProviderUIStatus UIA cell bounds
 # (IsOffscreen=True, BoundingRectangle=Empty, stale GridItem.Column) until text edit focus,
 # while exposing the exact SplitButton column header with AutomationId=System.StorageProviderUIStatus.
 if($headerValid){
   $derivedLeft=[Math]::Max($RowLeft,$HeaderLeft)
   $derivedRight=[Math]::Min($RowRight,$HeaderRight)
   $derivedWidth=$derivedRight-$derivedLeft
   if($derivedWidth -lt $minPhysicalPixels -or ($HeaderRight - $RowRight) -gt 8.0){
     throw 'HOLD: status header extends beyond visible row bounds (clipped or horizontally scrolled)'
   }
   return [ordered]@{
     left=$derivedLeft;top=$RowTop;right=$derivedRight;bottom=$RowBottom;
     width=$derivedWidth;height=$rowHeight;
     binding='actual-property-header+row-intersection+CM-ordinal (UIA-cell-deferred-empty)';
     uiaCellDeferred=$true;staleOffscreenGridColumn=$GridColumn;headerAligned=$true;gridVerified=$false
   }
 }
 throw 'HOLD: neither on-screen UIA status cell nor exposed full-width status header available'
}
function Invoke-WideIdentityPureSelfTest {
 $key='0123456789abcdef:0000000000000001';$fqid='CloudSync!synthetic'
 Assert-WideExactSnapshotIdentity $key $key $fqid $fqid
 foreach($bad in @(
   [pscustomobject]@{identity='0123456789abcdef:0000000000000002';fqid=$fqid},
   [pscustomobject]@{identity=$key;fqid='OtherProvider'},
   [pscustomobject]@{identity='';fqid=$fqid},
   [pscustomobject]@{identity=$key;fqid=''})){
   $rejected=$false
   try{Assert-WideExactSnapshotIdentity $key $bad.identity $fqid $bad.fqid}
   catch{$rejected=$true}
   if(!$rejected){throw 'wide-status pure stale identity accepted'}
 }
 # Case 6: Direct on-screen UIA cell + matching GridItem.Column + exposed header
 $direct=Resolve-WideStatusCellLayout 1 5 $false 788 435 420 34 1 1 $true 788 1208 337 430 1803 473 420 1.0 360
 if($direct.uiaCellDeferred -ne $false -or $direct.width -ne 420){throw 'direct cell layout failed'}
 # Case 7: Win11/Server 2025 deferred UIA cell (offscreen, empty rect, stale grid=1 while CM ordinal=4) + exposed header
 $deferred=Resolve-WideStatusCellLayout 4 5 $true 0 0 0 0 1 1 $true 1410 1830 357 450 1835 493 420 1.0 360
 if($deferred.uiaCellDeferred -ne $true -or $deferred.left -ne 1410 -or $deferred.right -ne 1830 -or $deferred.staleOffscreenGridColumn -ne 1){
   throw 'deferred UIA cell header-intersection layout failed'
 }
 # Case 8: Clipped header beyond row right edge must fail closed
 $clippedRejected=$false
 try{[void](Resolve-WideStatusCellLayout 4 5 $true 0 0 0 0 1 1 $true 1410 1830 357 450 1650 493 420 1.0 360)}
 catch{$clippedRejected=$true}
 if(!$clippedRejected){throw 'clipped status column erroneously accepted'}
 # Case 9: On-screen UIA cell with mismatched GridItem.Column must fail closed
 $badGridRejected=$false
 try{[void](Resolve-WideStatusCellLayout 4 5 $false 1410 455 420 34 1 1 $true 1410 1830 357 450 1835 493 420 1.0 360)}
 catch{$badGridRejected=$true}
 if(!$badGridRejected){throw 'onscreen mismatched grid column erroneously accepted'}
 # Case 10: HiDPI (168 DPI = 1.75x) where IColumnManager uWidth=480 physical px matches UIA header Width=480 physical px
 $hidpi=Resolve-WideStatusCellLayout 1 5 $true 0 0 0 0 1 1 $true 788 1268 337 430 1863 473 480 1.75 360
 if($hidpi.uiaCellDeferred -ne $true -or $hidpi.width -ne 480){throw 'HiDPI PMv2 physical pixel layout failed'}
 [ordered]@{result='PURE_SHAPE_ONLY';cases=10;nativeObservation=$false;captureAttempted=$false}
}
if($Mode -eq 'PureSelfTest'){Invoke-WideIdentityPureSelfTest | ConvertTo-Json;return}
if($Mode -eq 'Plan'){
 [ordered]@{result='PLAN_ONLY';selector='registered_joint_same_file_wide_policy_visual';
  source='7dd4a8dbef4f123c8fe49588a64632bf75ec26ad';observerBlob=$ObserverBlob;
  actualX64DesktopRequired=$true;qualifiedOwner=$false;activeExecution=$false;
  ids=$ExpectedIds;resourceIds=$ResourceIds;views=$Views;detailsMinLogicalWidth=360;
  noForegroundForce=$true;noGlobalSettings=$true;propertiesTab='Details';
  id7Expected=$false;registrationAttempted=$false;captureAttempted=$false} | ConvertTo-Json -Depth 5
 return
}
if($null -eq $Pins){throw 'HOLD: exact final source, artifact, disposable x64 owner and independent native admission pins absent'}
throw 'HOLD: standalone Run is disabled on primitives helper; invoke windows-explorer-wide-policy-controller.ps1'

function Assert-WideOwnedShellWindow($Window,[IntPtr]$Hwnd,[uint32]$PidExpected,
    [long]$BirthUtcTicks,[string]$Directory,[int]$View,[int]$IconSize) {
    if($Hwnd -eq [IntPtr]::Zero -or $PidExpected -eq 0 -or $BirthUtcTicks -le 0){throw 'HOLD: window identity absent'}
    [uint32]$actualPid=0
    if([ExplorerInput]::GetAncestor([IntPtr]([long]$Window.HWND),2) -ne $Hwnd -or
       [ExplorerInput]::GetWindowThreadProcessId($Hwnd,[ref]$actualPid) -eq 0 -or $actualPid -ne $PidExpected -or
       [string]$Window.Document.Folder.Self.Path -cne $Directory -or
       [int]$Window.Document.CurrentViewMode -ne $View -or
       ($IconSize -gt 0 -and [int]$Window.Document.IconSize -ne $IconSize)){throw 'HOLD: shell window identity/view drift'}
    $process=Get-Process -Id $PidExpected -ErrorAction Stop
    if($process.StartTime.ToUniversalTime().Ticks -ne $BirthUtcTicks){throw 'HOLD: window process birth drift'}
    $root=[Windows.Automation.AutomationElement]::FromHandle($Hwnd)
    if(!$root -or $root.Current.ProcessId -ne $PidExpected -or [long]$root.Current.NativeWindowHandle -ne [long]$Hwnd){
       throw 'HOLD: UIA window identity drift'
    }
    return $root
}
function Assert-WideCellGeometry([System.Windows.Rect]$WindowRect,[System.Windows.Rect]$Row,$Header,
    [System.Windows.Rect]$Cell,[uint32]$ReadbackColumnWidth,[double]$DpiScale,[uint32]$MinPixelWidth=360) {
  $minPhysical=[double]$MinPixelWidth - 4.0
  if($ReadbackColumnWidth -lt $MinPixelWidth -or $Cell.IsEmpty -or $Row.IsEmpty -or $WindowRect.IsEmpty -or
       $Cell.Width -lt $minPhysical -or !$WindowRect.Contains($Cell) -or
       $Cell.Left -lt ($Row.Left - 2.0) -or $Cell.Right -gt ($Row.Right + 2.0) -or
       $Cell.Top -lt ($Row.Top - 2.0) -or $Cell.Bottom -gt ($Row.Bottom + 2.0)){
        throw 'HOLD: wide Details status cell not full visible physical width inside row and window'
  }
  if([Math]::Abs($Cell.Width - [double]$ReadbackColumnWidth) -gt 8.0){
    throw 'HOLD: wide Details status cell width disagrees with IColumnManager physical pixel readback'
  }
  if($null -ne $Header -and ($Header.IsEmpty -or [Math]::Abs($Cell.Left - $Header.Left) -gt 4.0 -or
       [Math]::Abs($Cell.Right - $Header.Right) -gt 4.0)){throw 'HOLD: exposed actual header geometry differs'}
}
function Initialize-WideColumnHelper {
 if('CloudSyncWideVisualColumn' -as [type]){throw 'HOLD: unexpected preloaded helper type'}
 Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class CloudSyncWideVisualColumn {
 [StructLayout(LayoutKind.Sequential,Pack=4)] public struct Key {public Guid fmtid;public uint pid;}
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] public struct Info {
  public uint cbSize, dwMask, dwState, uWidth, uDefaultWidth,uIdealWidth;
  [MarshalAs(UnmanagedType.ByValTStr,SizeConst=80)]public string wszName;
 }
 [ComImport,Guid("6d5140c1-7436-11ce-8034-00aa006009fa"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
 interface Service { [PreserveSig]int QueryService(ref Guid service,ref Guid iid,out IntPtr ppv); }
 [ComImport,Guid("d8ec27bb-3f3b-4042-b10a-4acfd924d453"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
 interface Columns {
  [PreserveSig]int SetColumnInfo(ref Key key,ref Info info);
  [PreserveSig]int GetColumnInfo(ref Key key,ref Info info);
  [PreserveSig]int GetColumnCount(uint flags,out uint count);
  [PreserveSig]int GetColumns(uint flags,[Out,MarshalAs(UnmanagedType.LPArray,SizeParamIndex=2)]Key[] keys,uint count);
  [PreserveSig]int SetColumns([In,MarshalAs(UnmanagedType.LPArray,SizeParamIndex=1)]Key[] keys,uint count);
 }
 static Info Blank(){ return new Info{cbSize=(uint)Marshal.SizeOf(typeof(Info)),dwMask=0x11}; }
 static Key[] original,changedExpected;static Info originalInfo;static bool originalStatusVisible;
 static bool Same(Key a,Key b){return a.fmtid==b.fmtid&&a.pid==b.pid;}
 static bool SameList(Key[] a,Key[] b){if(a==null||b==null||a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(!Same(a[i],b[i]))return false;return true;}
 static Key[] Visible(Columns cm){uint count;if(cm.GetColumnCount(2,out count)!=0||count==0||count>256)throw new InvalidOperationException("visible column count");var keys=new Key[count];if(cm.GetColumns(2,keys,count)!=0)throw new InvalidOperationException("visible columns");return keys;}
 static int s_lastOrd=-1,s_lastVis=0;static string s_lastName="";static uint s_origW=0,s_origSt=0;
 public static bool HasOriginal {get{return original!=null;}}
 public static int LastStatusOrdinal {get{return s_lastOrd;}}
 public static int LastVisibleCount {get{return s_lastVis;}}
 public static string LastStatusName {get{return s_lastName;}}
 public static uint OriginalWidth {get{return s_origW;}}
 public static uint OriginalState {get{return s_origSt;}}
 public static bool OriginalStatusWasVisible {get{return originalStatusVisible;}}
 public static string[] DescribeVisible([MarshalAs(UnmanagedType.IDispatch)]object ownedView) {
  var s=ownedView as Service;if(s==null)throw new InvalidOperationException("owned service missing");
  var top=new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");var sid=new Guid("6d5140c1-7436-11ce-8034-00aa006009fa");IntPtr pTop;
  if(s.QueryService(ref top,ref sid,out pTop)!=0||pTop==IntPtr.Zero)throw new InvalidOperationException("top service missing");
  try{var svc=(Service)Marshal.GetObjectForIUnknown(pTop);var folder=new Guid("cde725b0-ccc9-4519-917e-325d72fab4ce");var cmid=new Guid("d8ec27bb-3f3b-4042-b10a-4acfd924d453");IntPtr pc;
   if(svc.QueryService(ref folder,ref cmid,out pc)!=0||pc==IntPtr.Zero)throw new InvalidOperationException("column manager missing");
   try{var cm=(Columns)Marshal.GetObjectForIUnknown(pc);var cur=Visible(cm);var list=new List<string>();
    for(int i=0;i<cur.Length;i++){var inf=new Info{cbSize=(uint)Marshal.SizeOf(typeof(Info)),dwMask=0x19};cm.GetColumnInfo(ref cur[i],ref inf);
     list.Add(string.Format("{0}:{1}:{2}:{3}:0x{4:X}",i,cur[i].fmtid,cur[i].pid,inf.uWidth,inf.dwState));}
    return list.ToArray();
   }finally{Marshal.Release(pc);}
  }finally{Marshal.Release(pTop);}
 }
 public static void RestoreOriginal([MarshalAs(UnmanagedType.IDispatch)]object ownedView) {
  if(original==null)return;
  var service=ownedView as Service;if(service==null)throw new InvalidOperationException("owned service missing");
  var top=new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");var sid=new Guid("6d5140c1-7436-11ce-8034-00aa006009fa");IntPtr pTop;
  if(service.QueryService(ref top,ref sid,out pTop)!=0||pTop==IntPtr.Zero)throw new InvalidOperationException("top service missing");
  try{var svc=(Service)Marshal.GetObjectForIUnknown(pTop);var folder=new Guid("cde725b0-ccc9-4519-917e-325d72fab4ce");var cmid=new Guid("d8ec27bb-3f3b-4042-b10a-4acfd924d453");IntPtr pc;
   if(svc.QueryService(ref folder,ref cmid,out pc)!=0||pc==IntPtr.Zero)throw new InvalidOperationException("column manager missing");
   try{var cm=(Columns)Marshal.GetObjectForIUnknown(pc);var current=Visible(cm);
    if(!SameList(current,original)&&!SameList(current,changedExpected))throw new InvalidOperationException("owned column restoration drift");
    var key=new Key{fmtid=new Guid("E77E90DF-6271-4F5B-834F-2DD1F245DDA4"),pid=2};
    var prior=new Info{cbSize=(uint)Marshal.SizeOf(typeof(Info)),dwMask=0x03,dwState=originalInfo.dwState,uWidth=originalInfo.uWidth};
    if(cm.SetColumnInfo(ref key,ref prior)!=0)throw new InvalidOperationException("owned original width/state restore failed");
    if(!SameList(Visible(cm),original)&&cm.SetColumns(original,(uint)original.Length)!=0)throw new InvalidOperationException("owned columns restore failed");
    var read=Blank();if(cm.GetColumnInfo(ref key,ref read)!=0||read.uWidth!=originalInfo.uWidth||((read.dwState&1)!=0)!=originalStatusVisible)
      throw new InvalidOperationException("owned original status restore readback differs");
    if(!SameList(Visible(cm),original))throw new InvalidOperationException("owned original column list restore differs");
    original=null;changedExpected=null;
   }finally{Marshal.Release(pc);}
  }finally{Marshal.Release(pTop);}
 }
 public static uint ReadOrWiden([MarshalAs(UnmanagedType.IDispatch)]object ownedView,uint width,bool queryOnly) {
  if(width<360||width>1200)throw new InvalidOperationException("owned column width bound");
  var s=ownedView as Service;if(s==null)throw new InvalidOperationException("owned service missing");
  var top=new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");
  var sid=new Guid("6d5140c1-7436-11ce-8034-00aa006009fa");
  IntPtr pTop;if(s.QueryService(ref top,ref sid,out pTop)!=0||pTop==IntPtr.Zero)throw new InvalidOperationException("top service missing");
  try {
   var svc=(Service)Marshal.GetObjectForIUnknown(pTop);
   var folder=new Guid("cde725b0-ccc9-4519-917e-325d72fab4ce");
   var cmid=new Guid("d8ec27bb-3f3b-4042-b10a-4acfd924d453");
   IntPtr pColumns;if(svc.QueryService(ref folder,ref cmid,out pColumns)!=0||pColumns==IntPtr.Zero)throw new InvalidOperationException("column manager missing");
   try {
    var cm=(Columns)Marshal.GetObjectForIUnknown(pColumns);
    var key=new Key{fmtid=new Guid("E77E90DF-6271-4F5B-834F-2DD1F245DDA4"),pid=2};
    var existing=Visible(cm); int matches=0;foreach(var col in existing)if(Same(col,key))matches++;
    if(matches>1)throw new InvalidOperationException("status column ambiguous");
    var expected=existing;
    if(!queryOnly){
      if(original!=null)throw new InvalidOperationException("owned column original already retained");
      originalStatusVisible=matches==1;originalInfo=Blank();
      if(cm.GetColumnInfo(ref key,ref originalInfo)!=0||((originalInfo.dwState&1)!=0)!=originalStatusVisible)
        throw new InvalidOperationException("original visible/hidden status readback unavailable");
      s_origW=originalInfo.uWidth;s_origSt=originalInfo.dwState;
      original=existing;
      // Place Status at ordinal 1 (immediately after Name) so narrow/HiDPI views never clip or horizontally scroll it off-row.
      var list=new List<Key>(existing);
      list.RemoveAll(k=>Same(k,key));
      int insertAt=list.Count>=1?1:0;
      list.Insert(insertAt,key);
      expected=list.ToArray();
      if(!SameList(existing,expected)){
        if(cm.SetColumns(expected,(uint)expected.Length)!=0)throw new InvalidOperationException("owned status column enable/order failed");
      }
      changedExpected=expected;
    } else if(matches!=1)throw new InvalidOperationException("status column not visible");
    var old=Blank();if(cm.GetColumnInfo(ref key,ref old)!=0)throw new InvalidOperationException("status info unavailable");
    if(queryOnly&&((old.dwState&1)==0||old.uWidth<width))throw new InvalidOperationException("status width/visibility insufficient");
    if(!queryOnly&&((old.dwState&1)==0||old.uWidth<width)){
      var next=new Info{cbSize=(uint)Marshal.SizeOf(typeof(Info)),dwMask=0x03,dwState=old.dwState|1,uWidth=Math.Max(old.uWidth,width)};
      if(cm.SetColumnInfo(ref key,ref next)!=0)throw new InvalidOperationException("owned width/visibility request failed");}
    var read=Blank();if(cm.GetColumnInfo(ref key,ref read)!=0||(read.dwState&1)==0||read.uWidth<width)
      throw new InvalidOperationException("actual width readback failed");
    var actual=Visible(cm);
    if(!queryOnly&&!SameList(actual,expected))throw new InvalidOperationException("owned visible column list changed");
    s_lastVis=actual.Length;
    s_lastOrd=Array.FindIndex(actual,k=>Same(k,key));if(s_lastOrd<0)throw new InvalidOperationException("actual status ordinal absent");
    var named=Blank();named.dwMask=0x19;s_lastName=cm.GetColumnInfo(ref key,ref named)==0?(named.wszName??""):"";
    return read.uWidth;
   }finally{Marshal.Release(pColumns);}
  }finally{Marshal.Release(pTop);}
 }
}
"@
}
function Assert-WideOwnerFence($Owner,[scriptblock]$VerifyOwner) {
 if(!$Owner -or !$VerifyOwner -or [string]::IsNullOrWhiteSpace($Owner.token)){throw 'HOLD: independent owner absent'}
 $actual=&$VerifyOwner $Owner
 if(!$actual -or @($actual).Count -ne 1){throw 'HOLD: independent owner unavailable'}
 foreach($required in @('token','rootIdentity','targetIdentityJson','fqid','folder','target','module','outputRoot')){if([string]::IsNullOrWhiteSpace([string]$Owner.$required)){throw 'HOLD: incomplete owner binding'}}
 foreach($name in @('token','hwnd','pid','birthUtcTicks','rootIdentity','targetIdentityJson','fqid','folder','target','module','outputRoot','dialogHwnd','dialogTitle')){
   if([string]$actual.$name -cne [string]$Owner.$name){throw "HOLD: independent current owner $name differs"}
 }
}
function Get-WideExactTargetRow($Window,$Owner,[int]$View,[int]$Size,[scriptblock]$VerifyOwner) {
 Assert-WideOwnerFence $Owner $VerifyOwner
 $root=Assert-WideOwnedShellWindow $Window ([IntPtr]([long]$Owner.hwnd)) ([uint32]$Owner.pid) ([long]$Owner.birthUtcTicks) $Owner.folder $View $Size
 $rootBounds=$root.Current.BoundingRectangle
 if($rootBounds.IsEmpty){throw 'HOLD: owned window UIA bounds empty'}
 $dpi=[ExplorerInput]::WindowDpi([IntPtr]([long]$Owner.hwnd))
 $dpiScale=[double]$dpi / 96.0
 $leaf=[IO.Path]::GetFileName($Owner.target)
 if([IO.Path]::Combine($Owner.folder,$leaf) -cne $Owner.target){throw 'HOLD: target not direct owned folder child'}
 $item=$Window.Document.Folder.ParseName($leaf)
 if(!$item -or [string]$item.Path -cne $Owner.target){throw 'HOLD: Shell target path differs'}
 $names=@([string]$item.Name,$leaf,[IO.Path]::GetFileNameWithoutExtension($leaf)) | Select-Object -Unique
 $rows=@{}
 foreach($name in $names){
  $match=[Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,$name)
  foreach($el in $root.FindAll([Windows.Automation.TreeScope]::Descendants,$match)){
   if($el.Current.IsOffscreen -or $el.Current.ProcessId -ne [uint32]$Owner.pid -or
      $el.Current.ControlType -notin @([Windows.Automation.ControlType]::ListItem,[Windows.Automation.ControlType]::DataItem)){continue}
   $rid=@($el.GetRuntimeId()) -join ','
   if(!$rid){throw 'HOLD: row runtime ID absent'};$rows[$rid]=$el
  }
 }
 if($rows.Count -ne 1){throw 'HOLD: target row missing or ambiguous'}
 $row=@($rows.Values)[0];$rowId=@($rows.Keys)[0];$rowBounds=$row.Current.BoundingRectangle
 if($rowBounds.IsEmpty -or $rowBounds.Width -lt 4 -or $rowBounds.Height -lt 4 -or !$rootBounds.Contains($rowBounds)){throw 'HOLD: invalid or clipped actual row'}
 $cellBounds=[System.Windows.Rect]::Empty;$cellId='';$headerBounds=$null;$headerId='';$width=0;$headerExposed=$false
 $columnOrdinal=-1;$visibleColumnCount=0;$gridColumn=$null;$gridSpan=0;$columnName='';$cellBinding='';$uiaCellDeferred=$false
 if($View -eq 4){
  $width=[CloudSyncWideVisualColumn]::ReadOrWiden($Window,360,$true)
  $columnOrdinal=[CloudSyncWideVisualColumn]::LastStatusOrdinal
  $visibleColumnCount=[CloudSyncWideVisualColumn]::LastVisibleCount
  $columnName=[CloudSyncWideVisualColumn]::LastStatusName
  if($columnOrdinal -lt 0){throw 'HOLD: exact visible status ordinal unknown'}
  # Inspect both on-screen and deferred off-screen status property cells under the exact target row.
  $cells=@{}
  foreach($el in $row.FindAll([Windows.Automation.TreeScope]::Children,[Windows.Automation.Condition]::TrueCondition)){
   if($el.Current.ProcessId -eq [uint32]$Owner.pid -and $el.Current.AutomationId -ceq 'System.StorageProviderUIStatus'){
    $rid=@($el.GetRuntimeId()) -join ','
    if(!$rid){throw 'HOLD: cell runtime ID absent'};$cells[$rid]=$el
   }
  }
  if($cells.Count -gt 1){throw 'HOLD: ambiguous status property cells on target row'}
  $cellOffscreen=$true;$rawCellRect=[System.Windows.Rect]::Empty;$table=$null
  if($cells.Count -eq 1){
    $cell=@($cells.Values)[0];$cellId=@($cells.Keys)[0]
    $cellOffscreen=[bool]$cell.Current.IsOffscreen
    $rawCellRect=$cell.Current.BoundingRectangle
    $grid=$null
    if($cell.TryGetCurrentPattern([Windows.Automation.GridItemPattern]::Pattern,[ref]$grid)){
      $gridColumn=[int]$grid.Current.Column
      $gridSpan=[int]$grid.Current.ColumnSpan
    }
    [void]$cell.TryGetCurrentPattern([Windows.Automation.TableItemPattern]::Pattern,[ref]$table)
  }
  # Discover exposed column header: first by exact AutomationId=System.StorageProviderUIStatus,
  # then TableItemPattern header items, then localized IColumnManager column name.
  $headers=@{}
  foreach($el in $root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)){
    if($el.Current.IsOffscreen -or $el.Current.ProcessId -ne [uint32]$Owner.pid){continue}
    $ct=$el.Current.ControlType
    if($ct -notin @([Windows.Automation.ControlType]::HeaderItem,[Windows.Automation.ControlType]::SplitButton,[Windows.Automation.ControlType]::Button)){continue}
    $aid=$el.Current.AutomationId
    $nm=$el.Current.Name
    $isStatusHeader=($aid -ceq 'System.StorageProviderUIStatus') -or
      ([string]::IsNullOrWhiteSpace($aid) -and ![string]::IsNullOrWhiteSpace($columnName) -and $nm -ceq $columnName)
    if(!$isStatusHeader){continue}
    $rect=$el.Current.BoundingRectangle
    if($rect.IsEmpty -or $rect.Bottom -gt ($rowBounds.Top + 2.0)){continue}
    $rid=@($el.GetRuntimeId()) -join ','
    if($rid){$headers[$rid]=$el}
  }
  if($headers.Count -eq 0 -and $null -ne $table){
    foreach($el in @($table.Current.GetColumnHeaderItems())){
      if($null -eq $el -or $el.Current.IsOffscreen -or $el.Current.ProcessId -ne [uint32]$Owner.pid){continue}
      if(![string]::IsNullOrWhiteSpace($el.Current.AutomationId) -and $el.Current.AutomationId -cne 'System.StorageProviderUIStatus'){continue}
      if([string]::IsNullOrWhiteSpace($el.Current.AutomationId) -and ![string]::IsNullOrWhiteSpace($columnName) -and $el.Current.Name -cne $columnName){continue}
      $rect=$el.Current.BoundingRectangle
      if($rect.IsEmpty -or $rect.Bottom -gt ($rowBounds.Top + 2.0)){continue}
      $rid=@($el.GetRuntimeId()) -join ','
      if($rid){$headers[$rid]=$el}
    }
  }
  if($headers.Count -gt 1){throw 'HOLD: ambiguous actual status header'}
  $hLeft=0.0;$hRight=0.0
  if($headers.Count -eq 1){
    $header=@($headers.Values)[0];$headerId=@($headers.Keys)[0]
    $headerBounds=$header.Current.BoundingRectangle;$headerExposed=$true
    $hLeft=$headerBounds.Left;$hRight=$headerBounds.Right
  }
  $cLeft=if($rawCellRect.IsEmpty){0.0}else{$rawCellRect.Left}
  $cTop=if($rawCellRect.IsEmpty){0.0}else{$rawCellRect.Top}
  $cWidth=if($rawCellRect.IsEmpty){0.0}else{$rawCellRect.Width}
  $cHeight=if($rawCellRect.IsEmpty){0.0}else{$rawCellRect.Height}
  $resolved=Resolve-WideStatusCellLayout $columnOrdinal $visibleColumnCount $cellOffscreen `
    $cLeft $cTop $cWidth $cHeight $gridColumn $gridSpan $headerExposed $hLeft $hRight `
    $rowBounds.Left $rowBounds.Top $rowBounds.Right $rowBounds.Bottom $width $dpiScale 360
  $cellBounds=[System.Windows.Rect]::new([double]$resolved.left,[double]$resolved.top,[double]$resolved.width,[double]$resolved.height)
  $cellBinding=[string]$resolved.binding
  $uiaCellDeferred=[bool]$resolved.uiaCellDeferred
  Assert-WideCellGeometry $rootBounds $rowBounds $headerBounds $cellBounds $width $dpiScale 360
 }
 $native=New-ActualItemVectorSnapshot $Owner.target $Owner.targetIdentityJson $Owner.fqid $Owner.module
 Assert-WideOwnerFence $Owner $VerifyOwner
 return [pscustomobject]@{
   rowId=$rowId;rowBounds=$rowBounds;cellId=$cellId;cellBounds=$cellBounds;
   headerId=$headerId;headerBounds=$headerBounds;headerExposed=$headerExposed;
   columnOrdinal=$columnOrdinal;visibleColumnCount=$visibleColumnCount;gridColumn=$gridColumn;
   uiaCellDeferred=$uiaCellDeferred;columnName=$columnName;cellBinding=$cellBinding;
   width=$width;dpi=$dpi;dpiScale=$dpiScale;native=$native
 }
}
function Assert-WideFrameStable($Before,$After) {
 foreach($name in @('rowId','rowBounds','cellId','cellBounds','headerId','headerBounds','headerExposed','columnOrdinal','visibleColumnCount','gridColumn','uiaCellDeferred','columnName','cellBinding','width','dpi')){
  if($Before.$name -ne $After.$name){throw "HOLD: target row/status geometry drift ($name)"}
 }
 Assert-WideExactSnapshotIdentity $Before.native.identity $After.native.identity $Before.native.fqid $After.native.fqid
 if($Before.native.nativeStatus -ne $After.native.nativeStatus -or
    ($Before.native.icons -join '|') -cne ($After.native.icons -join '|')){throw 'HOLD: native status/vector drift'}
}
function Assert-WideFreshCapturePaths($Owner,[string[]]$Paths) {
 if(!$Owner.outputRoot -or $Paths.Count -eq 0){throw 'HOLD: exact owned output absent'}
 $seen=@{}
 foreach($path in $Paths){
  if([IO.Path]::GetDirectoryName($path) -cne $Owner.outputRoot -or [IO.Path]::GetExtension($path) -cne '.png' -or
     $seen.ContainsKey($path) -or (Test-Path -LiteralPath $path)){throw 'HOLD: capture not fresh exact owned leaf'}
  $seen[$path]=$true
 }
}
function Assert-WideNonblankPng([string]$Path) {
 $bitmap=[Drawing.Bitmap]::new($Path)
 try{
  if($bitmap.Width -lt 4 -or $bitmap.Height -lt 4 -or $bitmap.Width -gt 8192 -or $bitmap.Height -gt 8192){throw 'HOLD: actual PNG dimensions'}
  $colors=[Collections.Generic.HashSet[int]]::new()
  $stepX=[Math]::Max(1,[int][Math]::Floor($bitmap.Width/128));$stepY=[Math]::Max(1,[int][Math]::Floor($bitmap.Height/128))
  for($y=0;$y -lt $bitmap.Height;$y+=$stepY){for($x=0;$x -lt $bitmap.Width;$x+=$stepX){[void]$colors.Add($bitmap.GetPixel($x,$y).ToArgb())}}
  if($colors.Count -lt 4){throw 'HOLD: actual PNG blank/flat'}
 }finally{$bitmap.Dispose()}
}
function Save-WideOwnedView($Window,$Owner,[int]$View,[int]$Size,[scriptblock]$VerifyOwner,
 [string]$Full,[string]$RowCrop,[string]$CellCrop) {
 if($env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST -cne '1'){throw 'HOLD: owned PrintWindow-only gate absent'}
 $paths=@($Full,$RowCrop);if($View -eq 4 -and ![string]::IsNullOrWhiteSpace($CellCrop)){$paths+=@($CellCrop)}
 Assert-WideFreshCapturePaths $Owner $paths
 $before=Get-WideExactTargetRow $Window $Owner $View $Size $VerifyOwner
 Start-Sleep -Milliseconds 200
 $stable=Get-WideExactTargetRow $Window $Owner $View $Size $VerifyOwner
 Assert-WideFrameStable $before $stable
 $saved=Save-ExplorerWindowAndCrop ([IntPtr]([long]$Owner.hwnd)) $stable.rowBounds $Full $RowCrop
 if($saved.captureSource -cne 'PrintWindow'){throw 'HOLD: non-owned capture source'}
 Assert-WideNonblankPng $Full;Assert-WideNonblankPng $RowCrop
 $after=Get-WideExactTargetRow $Window $Owner $View $Size $VerifyOwner
 Assert-WideFrameStable $stable $after
 $cellReceipt=$null
 if($View -eq 4 -and ![string]::IsNullOrWhiteSpace($CellCrop)){
  # Same-row crop from the actual saved row frame, never a second screenshot or composite.
  $rowLeftFloor=[int][Math]::Floor($stable.rowBounds.Left)
  $rowTopFloor=[int][Math]::Floor($stable.rowBounds.Top)
  $left=[int][Math]::Floor($stable.cellBounds.Left) - $rowLeftFloor
  $top=[int][Math]::Floor($stable.cellBounds.Top) - $rowTopFloor
  $right=[int][Math]::Ceiling($stable.cellBounds.Right) - $rowLeftFloor
  $bottom=[int][Math]::Ceiling($stable.cellBounds.Bottom) - $rowTopFloor
  $bitmap=[Drawing.Bitmap]::new($RowCrop)
  try{
   if($left -lt 0){$left=0}
   if($top -lt 0){$top=0}
   if($right -gt $bitmap.Width -and ($right - $bitmap.Width) -le 2){$right=$bitmap.Width}
   if($bottom -gt $bitmap.Height -and ($bottom - $bitmap.Height) -le 2){$bottom=$bitmap.Height}
   if($left -lt 0 -or $top -lt 0 -or $right -gt $bitmap.Width -or $bottom -gt $bitmap.Height -or
      $right -le $left -or $bottom -le $top){throw 'HOLD: actual cell crop outside row frame'}
   $crop=$bitmap.Clone([Drawing.Rectangle]::new($left,$top,$right-$left,$bottom-$top),$bitmap.PixelFormat)
   try{
    $f=[IO.File]::Open($CellCrop,'CreateNew','Write','None')
    try{$crop.Save($f,[Drawing.Imaging.ImageFormat]::Png)}finally{$f.Dispose()}
   }finally{$crop.Dispose()}
  }finally{$bitmap.Dispose()}
  Assert-WideNonblankPng $CellCrop
  $cellReceipt=[ordered]@{name=[IO.Path]::GetFileName($CellCrop);sha=(Get-InstallerBlake3 -Path $CellCrop);
     bytes=(Get-Item -LiteralPath $CellCrop).Length;width=($right-$left);height=($bottom-$top);
     cropInRow=[ordered]@{left=$left;top=$top;width=($right-$left);height=($bottom-$top)};
     source='same-row-frame';manualGlyphReviewRequired=$true}
 }
 Assert-WideOwnerFence $Owner $VerifyOwner
 return [ordered]@{
  actualOwnedFrame=$saved;statusCell=$cellReceipt;view=$View;size=$Size;
  dpi=$stable.dpi;dpiScale=$stable.dpiScale;native=$stable.native;
  rowId=$stable.rowId;rowBounds=$stable.rowBounds;cellId=$stable.cellId;
  headerExposed=$stable.headerExposed;headerId=$stable.headerId;headerBounds=$stable.headerBounds;
  columnOrdinal=$stable.columnOrdinal;visibleColumnCount=$stable.visibleColumnCount;
  gridColumn=$stable.gridColumn;uiaCellDeferred=$stable.uiaCellDeferred;
  columnName=$stable.columnName;cellBinding=$stable.cellBinding;
  actualColumnWidth=$stable.width;physicalCell=$stable.cellBounds;
  fullVectorPixelsVerified=$false;manualGlyphReviewRequired=$true
 }
}
function Save-WideOwnedPropertiesDetails($Window,$Owner,[scriptblock]$VerifyOwner,[string]$DialogFullPng,[string]$PageCropPng) {
 if($env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST -cne '1'){throw 'HOLD: owned PrintWindow-only gate absent'}
 Assert-WideFreshCapturePaths $Owner @($DialogFullPng,$PageCropPng)
 Assert-WideOwnerFence $Owner $VerifyOwner
 $null=Assert-WideOwnedShellWindow $Window ([IntPtr]([long]$Owner.hwnd)) ([uint32]$Owner.pid) ([long]$Owner.birthUtcTicks) $Owner.folder 4 0
 $leaf=[IO.Path]::GetFileName($Owner.target)
 $item=$Window.Document.Folder.ParseName($leaf)
 if(!$item -or [string]$item.Path -cne $Owner.target){throw 'HOLD: Properties target item differs'}
 $priorDialogs=@([ExplorerInput]::FindProcessPropertyDialogs([uint32]$Owner.pid))
 $Window.Document.SelectItem($item,29)
 Start-Sleep -Milliseconds 150
 $selected=$Window.Document.SelectedItems()
 if($selected.Count -ne 1 -or [string]$selected.Item(0).Path -cne $Owner.target){throw 'HOLD: Properties target selection differs'}
 $item.InvokeVerb('properties')
 $dlgHwnd=[IntPtr]::Zero
 $clock=[Diagnostics.Stopwatch]::StartNew()
 do{
  Start-Sleep -Milliseconds 120
  $nowDialogs=@([ExplorerInput]::FindProcessPropertyDialogs([uint32]$Owner.pid) | Where-Object { $_ -notin $priorDialogs })
  if($nowDialogs.Count -gt 1){throw 'HOLD: ambiguous newly opened Properties dialogs'}
  if($nowDialogs.Count -eq 1){$dlgHwnd=$nowDialogs[0];break}
 }while($clock.Elapsed.TotalSeconds -lt 10)
 if($dlgHwnd -eq [IntPtr]::Zero){throw 'HOLD: owned Properties dialog did not open'}
 $dlgReceipt=$null
 try{
  [uint32]$dlgPid=0
  if(![ExplorerInput]::GetWindowThreadProcessId($dlgHwnd,[ref]$dlgPid) -or $dlgPid -ne [uint32]$Owner.pid){
    throw 'HOLD: Properties dialog process differs from owned Explorer'
  }
  $dlgTitle=[ExplorerInput]::WindowTitle($dlgHwnd)
  if([string]::IsNullOrWhiteSpace($dlgTitle) -or !$dlgTitle.Contains($leaf)){
    throw "HOLD: Properties dialog title '$dlgTitle' does not bind '$leaf'"
  }
  $ownerHwnd=[ExplorerInput]::WindowOwner($dlgHwnd)
  $ownerClass=if($ownerHwnd -ne [IntPtr]::Zero){[ExplorerInput]::WindowClass($ownerHwnd)}else{''}
  [uint32]$ownerWinPid=0
  if($ownerHwnd -ne [IntPtr]::Zero){[void][ExplorerInput]::GetWindowThreadProcessId($ownerHwnd,[ref]$ownerWinPid)}
  if($ownerHwnd -ne [IntPtr]([long]$Owner.hwnd) -and !($ownerWinPid -eq [uint32]$Owner.pid -and $ownerClass -ceq 'StubWindow32')){
    throw "HOLD: Properties dialog owner unqualified (class='$ownerClass', pid=$ownerWinPid)"
  }
  $selectedTab=[ExplorerInput]::SelectPropertySheetDetailsPage($dlgHwnd)
  if($selectedTab.index -lt 0 -or $selectedTab.pageHwnd -eq [IntPtr]::Zero){
    throw 'HOLD: Details / 详细信息 tab unavailable on owned Properties dialog'
  }
  Start-Sleep -Milliseconds 250
  $pageTitle=[ExplorerInput]::ActivePropertyPageTitle($dlgHwnd)
  if($pageTitle -notin @('Details','详细信息')){throw "HOLD: active Properties page drift ('$pageTitle')"}
  $pr=[ExplorerInput]::WindowPhysicalRect($selectedTab.pageHwnd)
  $pageBounds=[System.Windows.Rect]::new([double]$pr.Left,[double]$pr.Top,[double]($pr.Right-$pr.Left),[double]($pr.Bottom-$pr.Top))
  $beforeNative=New-ActualItemVectorSnapshot $Owner.target $Owner.targetIdentityJson $Owner.fqid $Owner.module
  $saved=Save-ExplorerWindowAndCrop $dlgHwnd $pageBounds $DialogFullPng $PageCropPng
  if($saved.captureSource -cne 'PrintWindow'){throw 'HOLD: non-owned Properties dialog capture source'}
  Assert-WideNonblankPng $DialogFullPng;Assert-WideNonblankPng $PageCropPng
  $afterPageTitle=[ExplorerInput]::ActivePropertyPageTitle($dlgHwnd)
  if($afterPageTitle -cne $pageTitle){throw 'HOLD: Properties active page changed during capture'}
  $afterNative=New-ActualItemVectorSnapshot $Owner.target $Owner.targetIdentityJson $Owner.fqid $Owner.module
  Assert-WideExactSnapshotIdentity $beforeNative.identity $afterNative.identity $beforeNative.fqid $afterNative.fqid
  $dlgEl=[Windows.Automation.AutomationElement]::FromHandle($dlgHwnd)
  $exposedEntries=@()
  if($dlgEl){
    foreach($el in $dlgEl.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)){
      try{
        if($el.Current.ProcessId -eq [uint32]$Owner.pid -and $el.Current.ControlType -in @([Windows.Automation.ControlType]::ListItem,[Windows.Automation.ControlType]::DataItem)){
          $nm=[string]$el.Current.Name
          if(![string]::IsNullOrWhiteSpace($nm)){$exposedEntries+=$nm}
        }
      }catch{}
    }
  }
  $dlgReceipt=[ordered]@{
    dialogHwnd=[long]$dlgHwnd;dialogTitle=$dlgTitle;ownerHwnd=[long]$ownerHwnd;ownerClass=$ownerClass;
    tabCount=$selectedTab.tabCount;selectedTabIndex=$selectedTab.index;activePageTitle=$pageTitle;
    actualOwnedFrame=$saved;uiaExposedPropertyRows=$exposedEntries;
    customProviderIconsExposedInStandardDetailsSheet=$false;
    nativePkeyEvidence=$afterNative;manualReviewRequired=$true
  }
 }finally{
  [void][ExplorerInput]::ClosePropertyDialog($dlgHwnd,5000)
 }
 Assert-WideOwnerFence $Owner $VerifyOwner
 return $dlgReceipt
}
