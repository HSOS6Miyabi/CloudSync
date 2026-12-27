param(
  [Parameter(Mandatory)][switch]$RunDisposableHosted,
  [Parameter(Mandatory)][string]$ExpectedComputerName,
  [Parameter(Mandatory)][string]$TestExe,
  [Parameter(Mandatory)][string]$TestSha256,
  [Parameter(Mandatory)][string]$DesktopExe,
  [Parameter(Mandatory)][string]$DesktopSha256,
  [switch]$StableGlyphsOnly
)
$ErrorActionPreference='Stop'
if(!$RunDisposableHosted -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:COMPUTERNAME -ne $ExpectedComputerName){throw 'Requires explicitly designated disposable hosted machine'}
function Pin($Path,$Expected){$p=(Resolve-Path -LiteralPath $Path).Path;if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $Expected){throw 'Artifact hash mismatch'};return $p}
$TestExe=Pin $TestExe $TestSha256
$DesktopExe=Pin $DesktopExe $DesktopSha256
if(!$DesktopExe.StartsWith((Join-Path $env:ProgramFiles 'CloudSync\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Expected installed shipping desktop'}
$nonce=[Guid]::NewGuid().ToString('N')
$control=Join-Path $env:RUNNER_TEMP "cs-a3-$nonce"
if(Test-Path -LiteralPath $control){throw 'Control already exists'}
[void](New-Item -ItemType Directory -Path $control)
# Child Observer must see an empty control directory before its first marker.
# Start-Process creates redirected stream files before the child starts, so
# keep those files in a separate exact, fresh sibling retained as evidence.
$streams=Join-Path $env:RUNNER_TEMP "cs-a3-$nonce-streams"
if(Test-Path -LiteralPath $streams){throw 'Stream directory already exists'}
[void](New-Item -ItemType Directory -Path $streams)
if((Get-Item -LiteralPath $streams -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Stream directory not ordinary'}
Add-Type -AssemblyName System.Windows.Forms,System.Drawing,UIAutomationClient,UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class A3Window {
 [StructLayout(LayoutKind.Sequential)] public struct RECT {public int Left,Top,Right,Bottom;}
 [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h,int attribute,out RECT rect,int size);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int mode);
 [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h,System.Text.StringBuilder s,int n);
}
"@
[void][A3Window]::SetThreadDpiAwarenessContext([IntPtr](-4))
function Normal([string]$p){if($p.StartsWith('\\?\')){$p=$p.Substring(4)};return [IO.Path]::GetFullPath($p).TrimEnd('\')}
function WaitActual([scriptblock]$Probe,[int]$Seconds=10){
 $until=[DateTime]::UtcNow.AddSeconds($Seconds)
 do {$r=& $Probe;if($r){return $r};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $until)
 throw 'Actual Explorer state not observed before deadline'
}
$shell=New-Object -ComObject Shell.Application
$window=$null;$ownedHwnd=[IntPtr]::Zero;$ownedPid=[uint32]0
function CurrentWindow($Folder){
 if(!$window -or [IntPtr]([int64]$window.HWND) -ne $ownedHwnd){throw 'Explorer HWND changed'}
 $class=New-Object Text.StringBuilder 128
 [void][A3Window]::GetClassName($ownedHwnd,$class,128)
 $p=[uint32]0;[void][A3Window]::GetWindowThreadProcessId($ownedHwnd,[ref]$p)
 if($class.ToString() -ne 'CabinetWClass' -or $p -ne $ownedPid){throw 'Explorer window identity changed'}
 try{$path=[string]$window.Document.Folder.Self.Path;if(!$path){return $false};return ((Normal $path) -eq (Normal $Folder))}catch [Runtime.InteropServices.COMException]{return $false}
}
function GoFolder($Folder){
 if(!$window){
  $before=@($shell.Windows()|ForEach-Object{[int64]$_.HWND})
  # /n requests a new window; never reuse an existing window.
  Start-Process explorer.exe -ArgumentList @('/n,',('"{0}"' -f $Folder))
  $script:window=WaitActual { @($shell.Windows()|Where-Object{[int64]$_.HWND -notin $before -and (Normal $_.Document.Folder.Self.Path) -eq (Normal $Folder)})|Select-Object -First 1 } 10
  $script:ownedHwnd=[IntPtr]([int64]$window.HWND)
  [void][A3Window]::GetWindowThreadProcessId($ownedHwnd,[ref]$script:ownedPid)
 }elseif(!(CurrentWindow $Folder)){ $window.Navigate2($Folder);[void](WaitActual {CurrentWindow $Folder} 8) }
 if(!(CurrentWindow $Folder)){throw 'Actual Explorer folder differs'}
}
function Shoot($Folder,$Names,$Stage,$Label,$Mode,$Size){
 GoFolder $Folder
 $doc=$window.Document
 $doc.CurrentViewMode=$Mode
 if($Size){$doc.IconSize=$Size}
 [void](WaitActual { (CurrentWindow $Folder) -and [int]$window.Document.CurrentViewMode -eq $Mode -and (!$Size -or [int]$window.Document.IconSize -eq $Size) } 5)
 [void][A3Window]::ShowWindow($ownedHwnd,3);[void][A3Window]::BringWindowToTop($ownedHwnd);[void][A3Window]::SetForegroundWindow($ownedHwnd)
 [void](WaitActual {[A3Window]::GetForegroundWindow() -eq $ownedHwnd} 3)
 $ae=[Windows.Automation.AutomationElement]::FromHandle($ownedHwnd)
 $headers=@();$statusVisible=$true;$resizeFailed=$false;$columnSetupFailed=$false;$statusNames=@('Status','Availability status','状态','可用性状态')
 if($Mode -eq 4){
  $cond=New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty,[Windows.Automation.ControlType]::HeaderItem)
  $status=@($ae.FindAll([Windows.Automation.TreeScope]::Descendants,$cond)|Where-Object{!$_.Current.IsOffscreen -and $_.Current.Name -in $statusNames})
  # Reuse the external A3 scoped IColumnManager implementation only when
  # Status is absent or too narrow. It changes view columns, not item state.
  if($status.Count -ne 1 -or $status[0].Current.BoundingRectangle.Width -lt 160){
   try{
    if(!(CurrentWindow $Folder)){throw 'Folder changed before column setup'}
    if(-not ('CloudSyncA3Native' -as [type])){. "$PSScriptRoot/windows-explorer-native-status-observation.ps1"}
    if(![CloudSyncA3Native]::EnableStatusColumns($window)){$columnSetupFailed=$true}
    Start-Sleep -Milliseconds 200
    if(!(CurrentWindow $Folder)){throw 'Folder changed after column setup'}
    $status=@($ae.FindAll([Windows.Automation.TreeScope]::Descendants,$cond)|Where-Object{!$_.Current.IsOffscreen -and $_.Current.Name -in $statusNames})
   }catch{$columnSetupFailed=$true}
  }
  # Optional semantic UIA resize only, never global pointer or keyboard.
  if($status.Count -eq 1 -and $status[0].Current.BoundingRectangle.Width -lt 160){
   $pattern=$null
   if($status[0].TryGetCurrentPattern([Windows.Automation.TransformPattern]::Pattern,[ref]$pattern) -and $pattern.Current.CanResize){
    try{$pattern.Resize(200,$status[0].Current.BoundingRectangle.Height)}catch [InvalidOperationException]{$resizeFailed=$true}catch [Runtime.InteropServices.COMException]{$resizeFailed=$true}
   }
  }
  $headers=@($ae.FindAll([Windows.Automation.TreeScope]::Descendants,$cond)|Where-Object{!$_.Current.IsOffscreen}|ForEach-Object{@{name=$_.Current.Name;width=$_.Current.BoundingRectangle.Width}})
  $statusVisible=@($headers|Where-Object{$_.name -in $statusNames -and $_.width -gt 0}).Count -gt 0
 }
 $visible=@();$rowBounds=@()
 foreach($name in $Names){
  if(!(Test-Path -LiteralPath (Join-Path $Folder $name))){throw 'Actual screenshot target missing'}
  $shellItem=$doc.Folder.ParseName($name)
  if(!$shellItem -or (Normal $shellItem.Path) -ne (Normal (Join-Path $Folder $name))){throw "Actual folder item path mismatch"}
  # Require a unique visible data row from this owned Explorer process,
  # using its exact COM-resolved display name or exact filename.
  $displayNames=@([string]$shellItem.Name,$name)|Select-Object -Unique
  $row=WaitActual {
   foreach($display in $displayNames){
    try{
     $cond=New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty,$display)
     $rows=@($ae.FindAll([Windows.Automation.TreeScope]::Descendants,$cond)|Where-Object{
      !$_.Current.IsOffscreen -and $_.Current.ProcessId -eq $ownedPid -and $_.Current.ControlType -in @([Windows.Automation.ControlType]::ListItem,[Windows.Automation.ControlType]::DataItem) -and
      $_.Current.BoundingRectangle.Width -gt 0 -and $_.Current.BoundingRectangle.Height -gt 0
     })
     if($rows.Count -eq 1){return $rows[0]}
    }catch [Windows.Automation.ElementNotAvailableException]{}
   }
  } 8
  $rr=$row.Current.BoundingRectangle
  $rowBounds+=@{name=$name;x=$rr.Left;y=$rr.Top;width=$rr.Width;height=$rr.Height}
  $visible+=$name
 }
 $r=New-Object A3Window+RECT;if([A3Window]::DwmGetWindowAttribute($ownedHwnd,9,[ref]$r,16) -ne 0){throw 'Actual Explorer bounds unavailable'}
 $b=[Windows.Forms.Screen]::FromHandle($ownedHwnd).Bounds
 # Maximized Win32 window may extend invisible borders; crop to physical screen.
 $left=[Math]::Max($r.Left,$b.Left);$top=[Math]::Max($r.Top,$b.Top);$width=[Math]::Min($r.Right,$b.Right)-$left;$height=[Math]::Min($r.Bottom,$b.Bottom)-$top
 if($width -lt 640 -or $height -lt 480){throw 'Actual visible desktop too small'}
 foreach($rowRect in $rowBounds){if([Math]::Min($rowRect.x+$rowRect.width,$left+$width)-le[Math]::Max($rowRect.x,$left) -or [Math]::Min($rowRect.y+$rowRect.height,$top+$height)-le[Math]::Max($rowRect.y,$top)){throw "Actual data row outside captured window: $($rowRect.name)"}}
 Start-Sleep -Milliseconds 100
 if([A3Window]::GetForegroundWindow() -ne $ownedHwnd -or !(CurrentWindow $Folder)){throw 'Explorer lost foreground before screenshot'}
 $png=Join-Path $control "$Stage-$Label.png";$bmp=New-Object Drawing.Bitmap $width,$height;$g=[Drawing.Graphics]::FromImage($bmp)
 try{$g.CopyFromScreen($left,$top,0,0,[Drawing.Size]::new($width,$height));$bmp.Save($png,[Drawing.Imaging.ImageFormat]::Png)}finally{$g.Dispose();$bmp.Dispose()}
 if([A3Window]::GetForegroundWindow() -ne $ownedHwnd -or !(CurrentWindow $Folder)){throw 'Explorer lost foreground during screenshot'}
 return @{png=[IO.Path]::GetFileName($png);sha256=(Get-FileHash -LiteralPath $png -Algorithm SHA256).Hash;view=[int]$doc.CurrentViewMode;iconSize=[int]$doc.IconSize;visible=$visible;headers=$headers;rowBounds=$rowBounds;statusVisible=$statusVisible;resizeFailed=$resizeFailed;columnSetupFailed=$columnSetupFailed;window=("{0:X}" -f $ownedHwnd.ToInt64());pid=$ownedPid;width=$width;height=$height}
}
$oldEnv=@{}
foreach($name in @('CLOUDSYNC_CFAPI_TEST','CLOUDSYNC_EXPLORER_TEST','CLOUDSYNC_DESKTOP_ICON_EXE','CLOUDSYNC_A3_CONTROL','CLOUDSYNC_A3_NONCE')){$oldEnv[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
$proc=$null;$seen=@{};$rootPath=$null;$rootId=$null
try{
$env:CLOUDSYNC_CFAPI_TEST='1';$env:CLOUDSYNC_EXPLORER_TEST='1';$env:CLOUDSYNC_DESKTOP_ICON_EXE=$DesktopExe;$env:CLOUDSYNC_A3_CONTROL=$control;$env:CLOUDSYNC_A3_NONCE=$nonce
$selector=if($StableGlyphsOnly){'real_native_stable_joint_glyphs_four_views_only'}else{'real_native_cloud_files_sync_drives_exclusion_conflict_error_folder_progress_and_joint_custom_properties'}
$arguments=@($selector,'--exact','--nocapture','--test-threads=1')
if($StableGlyphsOnly){$arguments+='--ignored'}
$allowedStages=if($StableGlyphsOnly){@('glyphs')}else{@('active-upload','glyphs','excluded','reincluded','conflict','permanent-error','error-recovered')}
$expectedStages=@($allowedStages).Count
$proc=Start-Process -FilePath $TestExe -ArgumentList $arguments -PassThru -RedirectStandardOutput (Join-Path $streams 'stdout.log') -RedirectStandardError (Join-Path $streams 'stderr.log')
 $until=[DateTime]::UtcNow.AddMinutes(12)
 do{
  foreach($file in @(Get-ChildItem -LiteralPath $control -Filter '*.ready.json' -File)){
   $m=Get-Content -LiteralPath $file.FullName -Raw|ConvertFrom-Json
   if($m.stage -notin $allowedStages -or $m.nonce -ne $nonce -or $m.pid -ne $proc.Id){throw 'Invalid actual fixture marker'}
   if($seen.ContainsKey($m.stage)){continue}
   $expectedTargets=switch($m.stage){
    'active-upload' {@('vault','vault/secret-a.bin')}
    'glyphs' {@('vault','vault/secret-a.bin','compressed.bin','plain.txt','status-online.bin')}
    'excluded' {@('excluded.txt')}
    'reincluded' {@('excluded.txt')}
    'conflict' {@('conflict.txt')}
    'permanent-error' {@('forbidden.txt')}
    'error-recovered' {@('forbidden.txt')}
   }
   $expectedTargets=@($expectedTargets)
   $actualTargets=@($m.targets|ForEach-Object{[string]$_.relative})
   if($m.schema -ne 1 -or !$m.root_id -or $m.active -ne ($m.stage -eq 'active-upload') -or $actualTargets.Count -ne $expectedTargets.Count -or ($actualTargets -join '|') -cne ($expectedTargets -join '|')){throw 'Wrong exact real stage/target set'}
   $root=Normal $m.root;$parent=Split-Path -Parent $root
   if((Split-Path -Leaf $root) -ne 'workspace' -or (Split-Path -Leaf $parent) -notlike 'shell-real-cf-sync-*' -or !(Test-Path -LiteralPath $root)){throw 'Not exact synthetic root'}
   $base=Normal (Split-Path -Parent $parent);$expectedBases=@((Normal ([IO.Path]::GetTempPath())),(Normal (Join-Path $env:USERPROFILE '.cloudsync-cf-tmp')))
   if($base -notin $expectedBases -or ((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Fixture parent is not a permitted ordinary temporary root'}
   if(!$rootPath){$rootPath=$root;$rootId=$m.root_id}elseif($rootPath -ne $root -or $rootId -ne $m.root_id){throw 'Fixture root changed'}
   $groups=@($m.targets|Group-Object {Split-Path -Parent ($_.relative.Replace('/','\'))})
   $captures=@()
   foreach($group in $groups){
    $folder=if($group.Name){Join-Path $root $group.Name}else{$root}
    if(!((Normal $folder) -eq $root -or (Normal $folder).StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase))){throw 'Out-of-root capture'}
    $names=@($group.Group|ForEach-Object{Split-Path -Leaf $_.relative.Replace('/','\')})
    $suffix=if($group.Name){'nested'}else{'root'}
    $captures+=Shoot $folder $names $m.stage "$suffix-details" 4 0
    if($m.stage -eq 'glyphs'){
      $captures+=Shoot $folder $names $m.stage "$suffix-large" 1 96
      $captures+=Shoot $folder $names $m.stage "$suffix-medium" 1 48
      $captures+=Shoot $folder $names $m.stage "$suffix-small" 2 16
    }
   }
   $expectedDetails=if($m.stage -in @('active-upload','glyphs')){2}else{1}
   $expectedCaptures=if($m.stage -eq 'glyphs'){8}else{$expectedDetails}
   $allDetailsVisible=$captures.Count -eq $expectedCaptures -and @($captures|Where-Object{$_.view -eq 4 -and $_.statusVisible}).Count -eq $expectedDetails
   $receipt=@{stage=$m.stage;nonce=$nonce;pid=$proc.Id;captured=$allDetailsVisible;captures=$captures}
   $tmp=Join-Path $control "$($m.stage).ack.tmp";$ack=Join-Path $control "$($m.stage).ack.json"
   [IO.File]::WriteAllText($tmp,($receipt|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false));[IO.File]::Move($tmp,$ack)
   $seen[$m.stage]=$true
  }
  $proc.Refresh();if(!$proc.HasExited){Start-Sleep -Milliseconds 100}
 }while(!$proc.HasExited -and [DateTime]::UtcNow -lt $until)
 if(!$proc.HasExited){throw 'Actual fixture did not exit naturally; retained evidence'}
 $proc.WaitForExit()
 if($proc.ExitCode -ne 0 -or $seen.Count -ne $expectedStages){throw "Actual test failed or incomplete: exit=$($proc.ExitCode), stages=$($seen.Count)"}
 foreach($s in $seen.Keys){if(!(Test-Path -LiteralPath (Join-Path $control "$s.native-after.json"))){throw "Missing actual post-capture native proof: $s"}}
 Write-Host "A3 actual capture completed (stableGlyphsOnly=$StableGlyphsOnly). Human/agent screenshot inspection still required: $control"
 return $control
}finally{
 foreach($name in $oldEnv.Keys){[Environment]::SetEnvironmentVariable($name,$oldEnv[$name],'Process')}
 if($proc -and !$proc.HasExited -and !$proc.WaitForExit(100000)){Write-Warning 'Fixture did not exit naturally; retain state and evidence'}
 if($window -and $rootPath){try{$folder=Normal $window.Document.Folder.Self.Path;if(($folder -eq $rootPath -or $folder.StartsWith($rootPath+'\',[StringComparison]::OrdinalIgnoreCase)) -and (CurrentWindow $folder)){$window.Quit()}}catch{Write-Warning 'Owned window cleanup not observed'}}
}
