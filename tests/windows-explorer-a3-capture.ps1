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
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out RECT rect);
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h,IntPtr dc,uint flags);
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
function Normal([string]$p){if([string]::IsNullOrWhiteSpace($p)){return ''};if($p.StartsWith('\\?\')){$p=$p.Substring(4)};return [IO.Path]::GetFullPath($p).TrimEnd('\')}
function ShellCensus([string]$Phase){
 $win=@();foreach($w in $shell.Windows()){
  try{$h=[IntPtr]([int64]$w.HWND);$pidValue=[uint32]0;[void][A3Window]::GetWindowThreadProcessId($h,[ref]$pidValue);$cls=New-Object Text.StringBuilder 128;[void][A3Window]::GetClassName($h,$cls,128)
      $win+=@{hwnd=("{0:X}" -f $h.ToInt64());pid=$pidValue;class=$cls.ToString()}}
  catch{}
 }
 $processes=@(Get-Process explorer -ErrorAction SilentlyContinue|ForEach-Object{@{pid=$_.Id;session=$_.SessionId}})
 $diag=@{phase=$Phase;observerPid=$PID;observerSession=(Get-Process -Id $PID).SessionId;explorers=$processes;windows=$win;ownedHwnd=("{0:X}" -f $ownedHwnd.ToInt64());ownedPid=$ownedPid}
 Write-Host ("A3_OBSERVER_CENSUS "+($diag|ConvertTo-Json -Compress -Depth 5))
}
function WaitActual([scriptblock]$Probe,[int]$Seconds,[string]$Phase){
 Write-Host "A3_OBSERVER_PHASE begin=$Phase deadlineSeconds=$Seconds"
 $until=[DateTime]::UtcNow.AddSeconds($Seconds)
 do{try{$r=& $Probe;if($r){Write-Host "A3_OBSERVER_PHASE pass=$Phase";return $r}}catch [Runtime.InteropServices.COMException]{}catch [Windows.Automation.ElementNotAvailableException]{}
  Start-Sleep -Milliseconds 100
 }while([DateTime]::UtcNow -lt $until)
 ShellCensus $Phase
 throw "Actual Explorer state not observed: $Phase"
}
$shell=New-Object -ComObject Shell.Application
$window=$null;$ownedHwnd=[IntPtr]::Zero;$ownedPid=[uint32]0
function ActualFolder($Candidate,$Folder){
 try{
  $actual=[string]$Candidate.Document.Folder.Self.Path
  $url=[uri]$Candidate.LocationURL
  return ($url.IsFile -and (Normal $actual) -eq (Normal $Folder) -and (Normal $url.LocalPath) -eq (Normal $Folder))
 }catch{return $false}
}
function ControlPanelHost($Candidate){
 try{return ([string]$Candidate.FullName -ieq (Join-Path $env:WINDIR 'explorer.exe') -and [string]$Candidate.Document.Folder.Self.Path -like '::{26EE0668-A00A-44D7-9371-BEB064C98683}*')}catch{return $false}
}
function CurrentWindow($Folder){
 if(!$window -or [IntPtr]([int64]$window.HWND) -ne $ownedHwnd){throw 'Explorer HWND changed'}
 $class=New-Object Text.StringBuilder 128
 [void][A3Window]::GetClassName($ownedHwnd,$class,128)
 $p=[uint32]0;[void][A3Window]::GetWindowThreadProcessId($ownedHwnd,[ref]$p)
 if($class.ToString() -ne 'CabinetWClass' -or $p -ne $ownedPid){throw 'Explorer window identity changed'}
 return (ActualFolder $window $Folder)
}
function GoFolder($Folder){
 if(!$window){
  $before=@($shell.Windows()|ForEach-Object{[int64]$_.HWND})
  # W29 actually observed this new exact host + Navigate2 path. Never take
  # over any pre-existing window, even if it happens to show the same folder.
  Start-Process -WindowStyle Normal -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList 'shell:ControlPanelFolder'
  $browser=WaitActual {
   $matches=@($shell.Windows()|Where-Object{[int64]$_.HWND -notin $before -and (ControlPanelHost $_)})
   if($matches.Count-gt1){throw 'More than one new matching ControlPanel shell host; hold'}
   if($matches.Count-eq1){return $matches[0]}
  } 18 'new-ControlPanel-COM-host'
  $browserHwnd=[int64]$browser.HWND
  if($browserHwnd-in$before -or !(ControlPanelHost $browser)){throw 'New ControlPanel host changed before Navigate2'}
  try{
   $browser.Navigate2($Folder)
   $script:window=WaitActual {
    $matches=@($shell.Windows()|Where-Object{[int64]$_.HWND -notin $before -and [string]$_.FullName -ieq (Join-Path $env:WINDIR 'explorer.exe') -and (ActualFolder $_ $Folder)})
    if($matches.Count-gt1){throw 'More than one new matching synthetic Explorer window; hold'}
    if($matches.Count-eq1){return $matches[0]}
   } 18 'new-owned-folder-Navigate2-LocationURL'
  }finally{if((!$window -or $window.HWND-ne$browserHwnd) -and [int64]$browser.HWND-eq$browserHwnd -and $browserHwnd-notin$before -and (ControlPanelHost $browser)){$browser.Quit()}}
  $script:ownedHwnd=[IntPtr]([int64]$window.HWND)
  [void][A3Window]::GetWindowThreadProcessId($ownedHwnd,[ref]$script:ownedPid)
  if(!$ownedPid){throw 'Owned Explorer PID absent'}
  ShellCensus 'new-owned-folder-window'
 }elseif(!(CurrentWindow $Folder)){ $window.Navigate2($Folder);[void](WaitActual {CurrentWindow $Folder} 12 'owned-window-Navigate2-LocationURL') }
 if(!(CurrentWindow $Folder)){throw 'Actual Explorer folder differs'}
}
function CaptureOwnedWindow($Folder,[string]$Leaf){
 if(!(CurrentWindow $Folder)){throw 'Wrong owned folder before PrintWindow'}
 $r=New-Object A3Window+RECT
 if(![A3Window]::GetWindowRect($ownedHwnd,[ref]$r)){throw 'Owned Explorer bounds unavailable'}
 $width=$r.Right-$r.Left;$height=$r.Bottom-$r.Top
 if($width-lt640 -or $height-lt480 -or $width-gt8192 -or $height-gt8192){throw 'Actual window geometry outside capture bounds'}
 $png=Join-Path $control $Leaf
 if(Test-Path -LiteralPath $png){throw 'Actual PNG already exists'}
 $bmp=New-Object Drawing.Bitmap $width,$height
 try{
  $g=[Drawing.Graphics]::FromImage($bmp)
  try{
   $hdc=$g.GetHdc()
   try{if(![A3Window]::PrintWindow($ownedHwnd,$hdc,2)){throw 'Actual owned PrintWindow failed'}}
   finally{$g.ReleaseHdc($hdc)}
  }finally{$g.Dispose()}
  if(!(CurrentWindow $Folder)){throw 'Owned window changed during PrintWindow'}
  $bmp.Save($png,[Drawing.Imaging.ImageFormat]::Png)
 }finally{$bmp.Dispose()}
 return @{png=$Leaf;sha256=(Get-FileHash -LiteralPath $png -Algorithm SHA256).Hash;width=$width;height=$height;left=$r.Left;top=$r.Top}
}
function ShootQualified($Folder,$Names,$Stage,$Label,$Mode,$Size){
 GoFolder $Folder
 $doc=$window.Document
 $doc.CurrentViewMode=$Mode
 if($Size){$doc.IconSize=$Size}
 [void](WaitActual { (CurrentWindow $Folder) -and [int]$window.Document.CurrentViewMode -eq $Mode -and (!$Size -or [int]$window.Document.IconSize -eq $Size) } 8 "view-$Label-mode-$Mode-size-$Size")
 [void][A3Window]::ShowWindow($ownedHwnd,3);[void][A3Window]::BringWindowToTop($ownedHwnd);[void][A3Window]::SetForegroundWindow($ownedHwnd)
 $foregroundObserved=[A3Window]::GetForegroundWindow() -eq $ownedHwnd;Write-Host "A3_OBSERVER_PHASE foreground=$foregroundObserved view=$Label (PrintWindow owned HWND does not require foreground)"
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
  } 10 "typed-data-row-$Label-$name"
  $rr=$row.Current.BoundingRectangle
  $rowBounds+=@{name=$name;x=$rr.Left;y=$rr.Top;width=$rr.Width;height=$rr.Height}
  $visible+=$name
 }
 if(!(CurrentWindow $Folder)){throw 'Wrong owned folder before actual capture'}
 $image=CaptureOwnedWindow $Folder "$Stage-$Label.png"
 foreach($rowRect in $rowBounds){
  if([Math]::Min($rowRect.x+$rowRect.width,$image.left+$image.width)-le[Math]::Max($rowRect.x,$image.left) -or [Math]::Min($rowRect.y+$rowRect.height,$image.top+$image.height)-le[Math]::Max($rowRect.y,$image.top)){
   throw "Actual data row outside captured window: $($rowRect.name)"
  }
 }
 return @{png=$image.png;sha256=$image.sha256;view=[int]$doc.CurrentViewMode;iconSize=[int]$doc.IconSize;visible=$visible;headers=$headers;rowBounds=$rowBounds;statusVisible=$statusVisible;resizeFailed=$resizeFailed;columnSetupFailed=$columnSetupFailed;window=("{0:X}" -f $ownedHwnd.ToInt64());pid=$ownedPid;width=$image.width;height=$image.height;captureMethod='actual-owned-PrintWindow';foregroundObserved=$foregroundObserved}
}
function Shoot($Folder,$Names,$Stage,$Label,$Mode,$Size){
 try{return (ShootQualified $Folder $Names $Stage $Label $Mode $Size)}
 catch{
  $failure=$_
  ShellCensus "failed-$Label"
  try{
   if($window -and (CurrentWindow $Folder)){
    $negative=CaptureOwnedWindow $Folder "$Stage-$Label-negative.png"
    Write-Host ("A3_NEGATIVE_ACTUAL_WINDOW "+($negative|ConvertTo-Json -Compress))
   }
  }catch{Write-Warning 'Owned negative window capture unavailable'}
  throw $failure
 }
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
