#requires -Version 7.0
# Exact artifact reuse; already-elevated disposable hosted *ordinary* UI only.
# Never manipulates UAC, policies, users, tokens, secure desktop, global input or process termination.
[CmdletBinding()]param(
 [Parameter(Mandatory)][switch]$RunDisposableHosted,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidateSet('english','chinesesimplified')][string]$Language,
 [Parameter(Mandatory)][string]$BaselineSetup,
 [Parameter(Mandatory)][string]$CandidateSetup,
 [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
if(!$IsWindows -or !$RunDisposableHosted -or $env:GITHUB_ACTIONS-cne'true' -or $env:RUNNER_ENVIRONMENT-cne'github-hosted' -or $env:RUNNER_OS-cne'Windows' -or $env:RUNNER_ARCH-cne'X64' -or $env:COMPUTERNAME-cne$ExpectedComputerName -or [Diagnostics.Process]::GetCurrentProcess().SessionId-eq0 -or ![Environment]::UserInteractive){throw 'HOLD: exact disposable interactive hosted x64 required'}
if(Test-Path Env:GH_TOKEN){throw 'HOLD: download credential must not be inherited by installer'}
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,Accessibility
Add-Type -Path "$PSScriptRoot/B1VisibleOwnedJob.cs"
$token=(& "$PSScriptRoot/windows-setup-token-diagnostic.ps1")|ConvertFrom-Json
if(!$token.effectiveAdministrators -or !$token.tokenElevated -or $token.tokenElevationType-notin @('Default','Full') -or ![B1VisibleOwnedJob]::DefaultInputDesktop()){throw 'HOLD: already elevated ordinary active Default desktop required; no UAC or privilege action'}
$session=[Diagnostics.Process]::GetCurrentProcess().SessionId
function Ordinary([string]$Path,[bool]$Directory){
 if(![IO.Path]::IsPathFullyQualified($Path)){throw 'Absolute path required'}
 $i=Get-Item -LiteralPath ([IO.Path]::GetFullPath($Path)) -Force
 if($i.PSIsContainer -ne $Directory){throw 'Wrong path type'}
 for($q=$i.FullName;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q) -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse path rejected'}}
 return $i
}
function Pin([string]$Path){if(!(Test-Path -LiteralPath $Path)){return $null};$i=Ordinary $Path $false;return [ordered]@{bytes=$i.Length;sha256=(Get-FileHash -LiteralPath $i.FullName -Algorithm SHA256).Hash}}
function RequirePin([string]$Path,[string]$SHA,[long]$Bytes){$p=Pin $Path;if(!$p -or $p.sha256-ine$SHA -or $p.bytes-ne$Bytes){throw 'Exact artifact pin differs'};return $p}
$oldSHA='05CE2BE6ADAFE125A18BF5BF372B7AEF0FA9FFCADC130ED9A2135EBEE03C5DD2';$newSHA='F1309CBEA421DE9A97DE2808F3BABC17924FDD8D532098E3603BC20A35DC79DB'
$oldGen='84870223e11651f4bf94ce9042fb6745d3eafab50d8907cdf6d7ca30cf0ec129';$newGen='299777c113ae1a7a5d14821c06df4a45d774e57a328f3d50d093870aed272260'
$oldAgent='B232FC8A64BB0BD6E9E2FD69C029334A107E828E78945AB5393A3F1BD3E628A4';$newAgent='D50BE4CBFE5D041314EFE6F2D91DA825A61FA7606B6EF6C164D81AC2E9ED6218'
$oldDesktop='B6C877E57FB753B6B2E96FF1480AE4F1DE07031F0FA179A9007538900EC1E02F';$newDesktop='4A6ED9DCE926D20192E80E3D2324CC9D23E6496D19CEB492A0D6F8751C60C726'


$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync';$data=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$marker='Software\CloudSync\MachineInstallV1';$uninstall='Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1'
$machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64');$user=[Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser','Registry64')
function KeyValue($base,[string]$key,[string]$name){$k=$base.OpenSubKey($key,$false);if(!$k){return $null};try{return $k.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$k.Dispose()}}
function Present($base,[string]$key){$k=$base.OpenSubKey($key,$false);if(!$k){return $false};$k.Dispose();return $true}
function MachineState(){
 $g=KeyValue $machine $marker 'ShellGeneration';if($g -and $g-cnotmatch '^[0-9a-f]{64}$'){throw 'Unexpected generation marker'}
 $com=[ordered]@{};foreach($suffix in '41','42','43','44','45','46','47','50'){$id='{c41ee697-c171-4b53-bc66-d48830897a'+$suffix+'}';$com[$id]=KeyValue $machine "Software\Classes\CLSID\$id\InprocServer32" ''}
 $files=[ordered]@{};foreach($leaf in 'cloudsync.exe','CloudSyncDesktop.exe','unins000.exe','unins000.dat'){$files[$leaf]=Pin (Join-Path $install $leaf)}
 $generationManifest=if($g){Pin (Join-Path $install "shell-generations\$g\shell-generation.manifest")}else{$null}
 $generationMembers=[ordered]@{};if($g){foreach($leaf in 'CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll'){$generationMembers[$leaf]=Pin (Join-Path $install "shell-generations\$g\$leaf")}}
 $verbs=[ordered]@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive')};$verbValues=[ordered]@{}
 foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$key="Software\Classes\$t\shell\CloudSync.$v";$verbValues[$key]=KeyValue $machine $key 'ExplorerCommandHandler'}}
 $shortcut=Pin (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CloudSync.lnk');$desktopShortcut=Pin (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CloudSync.lnk')
 $state=[ordered]@{version=(KeyValue $machine $uninstall 'DisplayVersion');language=(KeyValue $machine $uninstall 'Inno Setup: Language');marker=(Present $machine $marker);installDirectory=(KeyValue $machine $marker 'InstallDirectory');generation=$g;pending=(KeyValue $machine $marker 'PendingGeneration');removal=(KeyValue $machine $marker 'RemovalGeneration');uninstallEntry=(Present $machine $uninstall);installTree=(Test-Path -LiteralPath $install);machineStore=(Test-Path -LiteralPath $data);userSettings=(Present $user 'Software\CloudSync');com=$com;verbs=$verbValues;files=$files;generationManifest=$generationManifest;generationMembers=$generationMembers;shortcut=$shortcut;desktopShortcut=$desktopShortcut;admissionLock=(Pin (Join-Path $data 'MachineRegistrationV1\admission.lock'))}
 $state['baselineExact']=($g-ceq$oldGen -and $state.version-ceq'0.0.99' -and $files['cloudsync.exe'] -and $files['cloudsync.exe'].sha256-ieq$oldAgent -and $files['CloudSyncDesktop.exe'] -and $files['CloudSyncDesktop.exe'].sha256-ieq$oldDesktop)
 $state['candidateExact']=($g-ceq$newGen -and $state.version-ceq'0.1.0' -and $files['cloudsync.exe'] -and $files['cloudsync.exe'].sha256-ieq$newAgent -and $files['CloudSyncDesktop.exe'] -and $files['CloudSyncDesktop.exe'].sha256-ieq$newDesktop)
 $state['comGenerationExact']=($null-ne$g -and $null-ne$generationManifest -and $generationManifest.sha256-ieq$g -and $generationMembers.Count-eq3 -and @($generationMembers.Values|Where-Object{!$_}).Count-eq0 -and @($com.Keys|Where-Object{$leaf=if($_.EndsWith('50}')){'CloudSyncThumbnail.dll'}else{'CloudSyncShell.dll'};$com[$_] -ine (Join-Path $install "shell-generations\$g\$leaf")}).Count-eq0)
 return $state
}

$parent=Ordinary $env:RUNNER_TEMP $true
if([IO.Path]::GetFullPath($EvidenceDirectory)-ine(Join-Path $parent.FullName 'p0-hosted-visible-evidence') -or (Test-Path -LiteralPath $EvidenceDirectory)){throw 'Fresh exact hosted evidence directory required'}
[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
function Save([string]$Name,$Value){$f=[IO.File]::Open((Join-Path $EvidenceDirectory $Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 12));$f.Write($b);$f.Flush($true)}finally{$f.Dispose()}}
function Same($a,$b){return ($a|ConvertTo-Json -Depth 12 -Compress)-ceq($b|ConvertTo-Json -Depth 12 -Compress)}
function KnownProcesses(){return @(Get-Process cloudsync,CloudSyncDesktop,CloudSyncShellHost,CloudSyncResidentWorker,cloudsync-mount-helper -ErrorAction SilentlyContinue).Count-ne0}
function RequireInstalled($state,[bool]$New){
 if(!$state.marker -or !$state.uninstallEntry -or $state.installDirectory-ine$install -or $state.pending -or $state.removal -or !$state.comGenerationExact -or $state.userSettings -or !$state.admissionLock -or !$state.shortcut -or $state.language-cne$Language -or ($New -and !$state.candidateExact) -or (!$New -and !$state.baselineExact)){throw 'Actual installed identity/state differs'}
}
function Normalize([string]$s){return ($s.Replace('&','') -replace '\s*\([A-Za-z]\)\s*','' -replace '[<>＞＜]','').Trim()}
function IsLocalized([string]$s,[string]$English,[string]$Chinese){$n=Normalize $s;return $n-ceq$(if($Language-eq'english'){$English}else{$Chinese})}
function GetOwnedRoot($job,$window){
 $p=[Diagnostics.Process]::GetProcessById([int]$window.Pid)
 try{if($p.HasExited -or $p.SessionId-ne$session -or !$job.ValidateWindow([IntPtr]$window.Hwnd,[uint32]$p.Id,$p.Handle) -or ![B1VisibleOwnedJob]::Elevated($p.Handle)){throw 'Owned elevated normal desktop window not confirmed'}
  $root=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$window.Hwnd)
  if(!$root -or $root.Current.ProcessId-ne$p.Id -or $root.Current.NativeWindowHandle-ne$window.Hwnd -or $root.Current.IsOffscreen){throw 'UIA window identity/visibility differs'};return [pscustomobject]@{Process=$p;Root=$root;Birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()}
 }catch{$p.Dispose();throw}
}
function VisibleElements($root,$type){$cond=[System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty,$type);return @($root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$cond)|Where-Object{!$_.Current.IsOffscreen -and $_.Current.IsEnabled})}
function ObserveJobMembers($job,$ids){
 $rows=@();foreach($idValue in $ids){$member=$null;try{$member=[Diagnostics.Process]::GetProcessById([int]$idValue);if($member.HasExited -or !$job.Contains($member.Handle)){throw 'Membership expired'};$leaf=[IO.Path]::GetFileName($member.MainModule.FileName);$rows+=@([ordered]@{pid=$member.Id;birth=$member.StartTime.ToUniversalTime().ToFileTimeUtc();session=$member.SessionId;imageLeaf=$leaf;jobMember=$true;elevated=[B1VisibleOwnedJob]::Elevated($member.Handle)})}catch{$rows+=@([ordered]@{pid=$idValue;jobMember=$false;state='terminal-or-unknown'})}finally{if($member){$member.Dispose()}}};return $rows
}
function ObserveUi($job,$window,$owned){
 if(!$job.ValidateWindow([IntPtr]$window.Hwnd,[uint32]$owned.Process.Id,$owned.Process.Handle)){throw 'Owned window changed before observation'}
 $types=@([System.Windows.Automation.ControlType]::Text,[System.Windows.Automation.ControlType]::Button,[System.Windows.Automation.ControlType]::Pane)
 $rows=@();foreach($type in $types){$cond=[System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty,$type);$found=$owned.Root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$cond)
  foreach($el in $found){if($rows.Count-ge64){break};try{if($el.Current.ProcessId-ne$owned.Process.Id){continue};$name=[string]$el.Current.Name;if($name.Length-gt240){$name=$name.Substring(0,240)};$invoke=$null;$rows+=@([ordered]@{control=$type.ProgrammaticName;name=$name;enabled=$el.Current.IsEnabled;offscreen=$el.Current.IsOffscreen;invokeAvailable=$el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern,[ref]$invoke)})}catch{}}
 }
 return $rows
}
function LegacyButton($job,$window,$owned,$element,[bool]$Invoke){
 $actualName=[string]$element.Current.Name;$normalized=Normalize $actualName
 $allowed=if($Language-eq'english'){@('Next','Install','Finish','Cancel','No','Yes','OK')}else{@('下一步','安装','完成','取消','否','是','确定')}
 if($normalized-cnotin$allowed){return $null}
 $proof=[ordered]@{name=$actualName;nativeHwnd=[long]$element.Current.NativeWindowHandle;class='';role=$null;state=$null;defaultAction=$null;qualified=$false}
 if($element.Current.ProcessId-ne$owned.Process.Id-or$element.Current.IsOffscreen-or!$element.Current.IsEnabled){return $proof}
 $h=[IntPtr]$proof.nativeHwnd;$proof.class=$job.ExactButtonClass([IntPtr]$window.Hwnd,$h,[uint32]$owned.Process.Id,$owned.Process.Handle);if(!$proof.class){return $proof}
 $object=[B1VisibleOwnedJob]::AccessibleClient($h);if(!$object){return $proof}
 try{
  $acc=[Accessibility.IAccessible]$object;$self=[object]0
  $proof.role=[int]$acc.get_accRole($self);$proof.state=[int]$acc.get_accState($self);$proof.defaultAction=[string]$acc.get_accDefaultAction($self);$proof.msaaName=[string]$acc.get_accName($self)
  # ROLE_SYSTEM_PUSHBUTTON (0x2b), no unavailable/invisible/offscreen, exact
  # same allowlisted localized name, known semantic press action. Never use
  # raw BM_CLICK, mouse, key, or an unknown accessibility default action.
  $proof.qualified=($proof.role-eq0x2b-and($proof.state-band0x18001)-eq0-and(Normalize $proof.msaaName)-ceq$normalized-and$proof.defaultAction-cin@('Press','Click','按下','点击','按'))
  if($Invoke){if(!$proof.qualified-or$job.ExactButtonClass([IntPtr]$window.Hwnd,$h,[uint32]$owned.Process.Id,$owned.Process.Handle)-cne$proof.class){throw 'HOLD: exact MSAA pushbutton no longer qualified'};$acc.accDoDefaultAction($self)}
  return $proof
 }catch{if($Invoke){throw};return $proof}finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($object)}
}
function InvokeExact($job,$window,$owned,$button){
 if(!$job.ValidateWindow([IntPtr]$window.Hwnd,[uint32]$owned.Process.Id,$owned.Process.Handle) -or $owned.Process.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$owned.Birth -or $button.Current.ProcessId-ne$owned.Process.Id -or $button.Current.IsOffscreen -or !$button.Current.IsEnabled){throw 'UI action scope changed'}
 # Re-find the exact active button beneath the same owned UIA root immediately.
 $kind=$button.Current.ControlType
 if($kind-eq[System.Windows.Automation.ControlType]::Pane){
  $same=@(VisibleElements $owned.Root ([System.Windows.Automation.ControlType]::Pane)|Where-Object{[System.Windows.Automation.Automation]::Compare($_,$button)})
  if($same.Count-ne1){throw 'Exact owned legacy UIA pane no longer unique'}
  # Same process, exact actual child HWND and actual MSAA pushbutton evidence
  # are checked immediately before one standard semantic default action.
  $probe=LegacyButton $job $window $owned $button $false;if(!$probe-or!$probe.qualified){throw 'HOLD: MSAA action not qualified'}
  [void](LegacyButton $job $window $owned $button $true);return
 }
 $same=@(VisibleElements $owned.Root ([System.Windows.Automation.ControlType]::Button)|Where-Object{[System.Windows.Automation.Automation]::Compare($_,$button)})
 if($same.Count-ne1){throw 'Exact UIA button no longer unique'};$pattern=$null
 if(!$button.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern,[ref]$pattern)){throw 'HOLD: semantic UIA InvokePattern unavailable; no raw input fallback'}
 $pattern.Invoke()
}
function WaitTree($job,$wizard,[string]$tag){
 $sw=[Diagnostics.Stopwatch]::StartNew();$zero=$false
 do{$event=$job.Next(100);if($event -and $event.Message-eq4){$zero=$true};if($job.Pids().Count-eq0 -and $job.RootExited() -and $wizard.HasExited){break}}while($sw.Elapsed.TotalSeconds-lt45)
 $natural=$job.RootExited() -and $wizard.HasExited -and $job.Pids().Count-eq0
 Save "$tag-terminal.json" ([ordered]@{rootPid=$job.RootPid;wizardPid=$wizard.Id;rootNatural=$job.RootExited();wizardNatural=$wizard.HasExited;activeJobProcesses=$job.Pids().Count;activeProcessZeroEvent=$zero;rootExit=if($job.RootExited()){$job.RootExit()}else{$null};wizardExit=if($wizard.HasExited){$wizard.ExitCode}else{$null};noForce=$true;ordinaryElevated=$true;uacProven=$false})
 if(!$natural){throw 'HOLD: job tree not naturally terminal; no force'};return [pscustomobject]@{root=$job.RootExit();wizard=$wizard.ExitCode}
}
function RunVisible([string]$Exe,[string]$Tag,[ValidateSet('install','cancel-uninstall','uninstall')][string]$Mode){
 if(KnownProcesses){throw 'Unexpected current product process; no setup launch'}
 [void](Ordinary $Exe $false);if(![B1VisibleOwnedJob]::DefaultInputDesktop()){throw 'HOLD: ordinary active desktop missing'}
 $log=Join-Path $EvidenceDirectory "$Tag.log";$args=@("/LANG=$Language",'/NORESTART','/RESTARTEXITCODE=3010',"/LOG=$log")
 if($Mode-eq'install'){$args+=@('/TASKS=desktopicon')}
 $cmd='"'+$Exe+'" '+(($args|ForEach-Object{if($_.Contains('"') -or $_.EndsWith('\')){throw 'Invalid setup argument'};'"'+$_+'"'})-join' ')
 $job=[B1VisibleOwnedJob]::new();$wizard=$null;$observations=[Collections.Generic.List[object]]::new();$clock=[Diagnostics.Stopwatch]::StartNew();$stage=0;$nextCount=0;$finish=$false;$lastClick=0.0;$legacyMissingSince=-1.0;$jobSeen=[Collections.Generic.HashSet[string]]::new();$uiSeen=[Collections.Generic.HashSet[string]]::new();$jobSampleCount=0;$uiSampleCount=0;$lastJobSample=-5.0;$lastUiSample=-5.0
 try{
  [void]$job.Start($Exe,$cmd,(Split-Path $Exe -Parent),$false)
  while($clock.Elapsed.TotalSeconds-lt240){
   if(![B1VisibleOwnedJob]::DefaultInputDesktop()){throw 'HOLD: non-Default input desktop, no action'}
   $jobWindows=@($job.Windows());$currentMembers=@($job.Pids());$jobView=[ordered]@{pids=$currentMembers;members=@(ObserveJobMembers $job $currentMembers);windows=@($jobWindows|Select-Object Hwnd,Pid,Class,Title);rootExited=$job.RootExited()};$jobKey=$jobView|ConvertTo-Json -Depth 4 -Compress
   if($jobSampleCount-lt64 -and ($jobSeen.Add($jobKey) -or $clock.Elapsed.TotalSeconds-$lastJobSample-ge5)){$jobSampleCount++;$lastJobSample=$clock.Elapsed.TotalSeconds;$jobView.elapsedSeconds=$lastJobSample;Save "$Tag-job-observation-$jobSampleCount.json" $jobView}
   if(@($jobWindows|Where-Object{$_.Class-eq'#32770' -and $_.Title-notmatch 'CloudSync'}).Count){throw 'HOLD: unknown actual owned dialog; no input'};$windows=@($jobWindows|Where-Object{$_.Class-in @('TWizardForm','#32770','TUninstallProgressForm') -and $_.Title-match 'CloudSync'})
   if($windows.Count-gt1){throw 'HOLD: ambiguous owned setup dialogs'}
   if($windows.Count-eq0){if($job.RootExited() -and $job.Pids().Count-eq0){break};Start-Sleep -Milliseconds 300;continue}
   $window=$windows[0];$owned=GetOwnedRoot $job $window
   try{
    $buttons=@(VisibleElements $owned.Root ([System.Windows.Automation.ControlType]::Button));$texts=@(VisibleElements $owned.Root ([System.Windows.Automation.ControlType]::Text)|ForEach-Object{$_.Current.Name});$legacyProof=@()
    if(!$buttons.Count){
     $panes=@(VisibleElements $owned.Root ([System.Windows.Automation.ControlType]::Pane));$texts+=@($panes|ForEach-Object{$_.Current.Name})
     foreach($pane in $panes){$proof=LegacyButton $job $window $owned $pane $false;if($proof){$legacyProof+=@($proof);if($proof.qualified){$buttons+=@($pane)}}}
    }
    $names=@($buttons|ForEach-Object{$_.Current.Name});$joined=$texts-join' '
    # Actual raw semantic shape from exact own normal window, even if no action
    # qualifies. Never use observations to widen the allowlisted action gate.
    $ui=[ordered]@{pid=$owned.Process.Id;birth=$owned.Birth;hwnd=$window.Hwnd;class=$window.Class;title=$window.Title;stage=$stage;buttons=$names;text=$texts;legacy=$legacyProof;controls=@(ObserveUi $job $window $owned)};$uiKey=$ui|ConvertTo-Json -Depth 5 -Compress
    if($uiSampleCount-lt64 -and ($uiSeen.Add($uiKey) -or $clock.Elapsed.TotalSeconds-$lastUiSample-ge5)){$uiSampleCount++;$lastUiSample=$clock.Elapsed.TotalSeconds;$ui.elapsedSeconds=$lastUiSample;Save "$Tag-ui-observation-$uiSampleCount.json" $ui}
    $action=$null;$button=$null
    if($Mode-eq'install'){
     if($window.Class-cne'TWizardForm' -or $window.Title-cnotmatch $(if($Language-eq'english'){'^Setup - CloudSync(?:\s|$)'}else{'^安装 - CloudSync(?:\s|$)'})){throw 'HOLD: unexpected modal or non-localized title during install; no action'}
     $finishButtons=@($buttons|Where-Object{IsLocalized $_.Current.Name 'Finish' '完成'});$installButtons=@($buttons|Where-Object{IsLocalized $_.Current.Name 'Install' '安装'});$nextButtons=@($buttons|Where-Object{IsLocalized $_.Current.Name 'Next' '下一步'})
     if($stage-eq0 -and $nextButtons.Count-eq1 -and $nextCount-lt2 -and $joined-match $(if($Language-eq'english'){'(?i)Select Additional Tasks|Welcome'}else{'选择附加任务|选择附加的任务|欢迎'})){$action='next';$button=$nextButtons[0];$nextCount++}
     elseif($stage-eq0 -and $installButtons.Count-eq1 -and $joined-match $(if($Language-eq'english'){'(?i)Ready to Install|ready to begin'}else{'准备安装|准备好安装|即将安装'})){$action='install';$button=$installButtons[0];$stage=1}
     elseif($stage-eq1 -and $finishButtons.Count-eq1 -and $joined-match $(if($Language-eq'english'){'(?i)Completing|Setup has finished|successfully installed'}else{'完成.*安装|安装.*完成|已成功安装'})){$action='finish';$button=$finishButtons[0];$stage=2;$finish=$true}
    }else{
     if($window.Class-eq'#32770' -and $stage-eq0 -and $joined-match 'CloudSync' -and $joined-match $(if($Language-eq'english'){'(?i)completely remove|uninstall'}else{'完全删除|完全移除|完全卸载|卸载'})){
      $chosen=if($Mode-eq'cancel-uninstall'){@($buttons|Where-Object{IsLocalized $_.Current.Name 'No' '否'})}else{@($buttons|Where-Object{IsLocalized $_.Current.Name 'Yes' '是'})}
      if($chosen.Count-ne1){throw 'HOLD: exact confirmation button unavailable'};$button=$chosen[0];$action=if($Mode-eq'cancel-uninstall'){'no'}else{'yes'};$stage=1
     }elseif($Mode-eq'uninstall' -and $stage-eq1 -and $window.Class-eq'#32770' -and $joined-match 'CloudSync' -and $joined-match $(if($Language-eq'english'){'(?i)successfully removed|successfully uninstalled'}else{'成功删除|成功移除|成功卸载|已从.*删除'})){
      $chosen=@($buttons|Where-Object{IsLocalized $_.Current.Name 'OK' '确定'});if($chosen.Count-ne1){throw 'HOLD: exact terminal dialog button unavailable'};$button=$chosen[0];$action='ok';$stage=2
     }
    }
    if(!$action -and $legacyProof.Count -gt 0 -and !$buttons.Count){
     if($legacyMissingSince-lt0){$legacyMissingSince=$clock.Elapsed.TotalSeconds}
     elseif($clock.Elapsed.TotalSeconds-$legacyMissingSince-ge5){throw 'HOLD: actual visible legacy pushbutton/default action unsupported; no fallback'}
    }else{$legacyMissingSince=-1.0}
    if($action){
     # Distinct exact page/control state required; allow no repeated click on same page.
     $fingerprint=$window.Class+'|'+$window.Title+'|'+($texts-join'|')+'|'+($names-join'|')
     if(@($observations|Where-Object{$_.fingerprint-ceq$fingerprint}).Count){throw 'HOLD: repeated unchanged UI page; no retry'}
     $observations.Add([ordered]@{action=$action;pid=$owned.Process.Id;birth=$owned.Birth;hwnd=$window.Hwnd;class=$window.Class;title=$window.Title;visible=$true;buttons=$names;text=$texts;legacy=$legacyProof;otherOwnedVisible=@($jobWindows|Where-Object{$_.Hwnd-ne$window.Hwnd}|Select-Object Pid,Class);fingerprint=$fingerprint;elapsed=$clock.Elapsed.TotalSeconds})
     if($wizard -and $wizard.Id-ne$owned.Process.Id){throw 'HOLD: different wizard process; no false terminal'}
     if(!$wizard -or $wizard.Id-ne$owned.Process.Id){if($wizard){$wizard.Dispose()};$wizard=[Diagnostics.Process]::GetProcessById($owned.Process.Id);[void]$wizard.Handle;if($wizard.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$owned.Birth){throw 'Wizard process changed'}}
     Save "$Tag-action-$($observations.Count).json" $observations[$observations.Count-1]
     InvokeExact $job $window $owned $button;$lastClick=$clock.Elapsed.TotalSeconds;Start-Sleep -Milliseconds 800
     if($finish -or ($Mode-eq'cancel-uninstall' -and $stage-eq1) -or ($Mode-eq'uninstall' -and $stage-eq2)){break}
    }elseif($window.Class-eq'#32770' -and $Mode-ne'install' -and $clock.Elapsed.TotalSeconds-$lastClick-gt3){throw 'HOLD: unknown uninstall modal; no action'}
   }finally{$owned.Process.Dispose()}
   Start-Sleep -Milliseconds 300
  }
  if(!$wizard -or ($Mode-eq'install' -and !$finish) -or ($Mode-eq'cancel-uninstall' -and $stage-ne1) -or ($Mode-eq'uninstall' -and $stage-lt1)){throw 'HOLD: expected actual visible wizard sequence incomplete'}
  $exit=WaitTree $job $wizard $Tag
  if($Mode-ne'cancel-uninstall' -and ($exit.root-ne0 -or $exit.wizard-ne0)){throw 'Actual setup requested restart or failed; no restart/force'}
  return $exit
 }catch{
  # Preserve distinguishing observations even when no action/terminal qualified.
  # No prior receipt overwritten, no retry and no process termination.
  try{Save "$Tag-hold.json" ([ordered]@{status='HOLD';rootPid=$job.RootPid;rootExited=$job.RootExited();remainingJobPids=@($job.Pids());actions=$observations.Count;jobObservations=$jobSampleCount;uiObservations=$uiSampleCount;naturalTerminalProven=$false;noForce=$true})}catch{}
  throw
 }finally{if($wizard){$wizard.Dispose()};$job.Dispose()}
}
function TryExplorer([string]$Folder,[string]$Label){
 # Normal shell navigation only; no context menu injection, settings changes,
 # extension registration, synthetic loader or global input. Absence is HOLD.
 $shell=$null
 try{
  if(![B1VisibleOwnedJob]::DefaultInputDesktop()){throw 'Normal desktop missing'}
  $shell=New-Object -ComObject Shell.Application;$prior=@($shell.Windows()|ForEach-Object{[long]$_.HWND});$shell.Explore($Folder);$sw=[Diagnostics.Stopwatch]::StartNew()
  do{$added=@($shell.Windows()|Where-Object{[long]$_.HWND-notin$prior});if($added.Count-eq1){
    $entry=$added[0];$h=[long]$entry.HWND;$root=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$h)
    if(!$root -or $root.Current.ClassName-cne'CabinetWClass' -or $root.Current.IsOffscreen -or ([IO.Path]::GetFullPath([string]$entry.Document.Folder.Self.Path))-ine$Folder){throw 'New Explorer window did not bind exact synthetic folder'}
    $p=[Diagnostics.Process]::GetProcessById($root.Current.ProcessId)
    try{if($p.MainModule.FileName-ine(Join-Path ([Environment]::GetFolderPath('Windows')) 'explorer.exe') -or $p.SessionId-ne$session -or ![B1VisibleOwnedJob]::VisibleWindow([IntPtr]$h,[uint32]$p.Id)){throw 'Exact Explorer identity not confirmed'}
      $result=[pscustomobject]@{hwnd=$h;pid=$p.Id;birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc();folder=$Folder};Save "$Label-window.json" $result;return $result
    }finally{$p.Dispose()}
  };Start-Sleep -Milliseconds 500}while($sw.Elapsed.TotalSeconds-lt12)
  throw 'No unique new synthetic Explorer window'
 }catch{Save "$Label-hold.json" ([ordered]@{status='HOLD';reason='No exact new synthetic Explorer window';noForce=$true});return $null}finally{if($shell){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)}}
}
function ExplorerModules($w,[string]$Label){
 if(!$w){return @()};$p=$null
 try{$p=[Diagnostics.Process]::GetProcessById([int]$w.pid);if($p.HasExited -or $p.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$w.birth -or ![B1VisibleOwnedJob]::VisibleWindow([IntPtr]$w.hwnd,[uint32]$p.Id)){throw 'Explorer identity changed'}
  $list=@();foreach($m in $p.Modules){if($m.ModuleName-in @('CloudSyncShell.dll','CloudSyncThumbnail.dll')){$path=[IO.Path]::GetFullPath($m.FileName);$re='^'+[regex]::Escape((Join-Path $install 'shell-generations'))+'\\([0-9a-f]{64})\\(CloudSyncShell\.dll|CloudSyncThumbnail\.dll)$';$match=[regex]::Match($path,$re,[Text.RegularExpressions.RegexOptions]::IgnoreCase);if(!$match.Success -or $match.Groups[1].Value-notin @($oldGen,$newGen)){throw 'Unknown loaded generation'};$pin=Pin $path;if(!$pin){throw 'Backing file unavailable'};$list+=@([ordered]@{module=$m.ModuleName;generation=$match.Groups[1].Value;backingFile=$pin})}}
  Save "$Label-modules.json" ([ordered]@{pid=$w.pid;birth=$w.birth;hwnd=$w.hwnd;modules=$list;actualModuleTable=$true;memoryHashClaim=$false});return $list
 }catch{Save "$Label-modules-hold.json" ([ordered]@{status='HOLD';reason='Exact Explorer backing module observation unavailable'});return @()}finally{if($p){$p.Dispose()}}
}
function CloseExplorer($w){if(!$w){return};$p=$null;$shell=$null;try{$p=[Diagnostics.Process]::GetProcessById([int]$w.pid);if($p.HasExited -or $p.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$w.birth){return};if(![B1VisibleOwnedJob]::VisibleWindow([IntPtr]$w.hwnd,[uint32]$p.Id)){return};$shell=New-Object -ComObject Shell.Application;$found=@($shell.Windows()|Where-Object{[long]$_.HWND-eq$w.hwnd});if($found.Count-ne1 -or ([IO.Path]::GetFullPath([string]$found[0].Document.Folder.Self.Path))-ine$w.folder){throw 'Exact owned Explorer window changed; no close'};$root=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$w.hwnd);$pattern=$null;if(!$root -or $root.Current.ProcessId-ne$p.Id -or !$root.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern,[ref]$pattern)){throw 'Normal owned window close unavailable'};$pattern.Close()}finally{if($shell){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)};if($p){$p.Dispose()}}}
try{
 Save 'host-qualified.json' ([ordered]@{actualHosted=$true;session=$session;ordinaryElevated=$true;token=$token;uacProven=$false;noPolicyChange=$true;noInputDesktopSwitch=$true})
 [void](RequirePin $BaselineSetup $oldSHA 249914331);[void](RequirePin $CandidateSetup $newSHA 250638787)
 if(KnownProcesses){throw 'Unexpected pre-existing product process'}
 $before=MachineState;Save 'machine-before.json' $before
 if($before.marker -or $before.installTree -or $before.machineStore -or $before.userSettings -or $before.uninstallEntry -or @($before.com.Values|Where-Object{$_}).Count -or @($before.verbs.Values|Where-Object{$_}).Count -or $before.shortcut -or $before.desktopShortcut){throw 'Disposable machine not clean'}
 $fixture=Join-Path $EvidenceDirectory ('cs-b1-visible-fixture-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory -Path $fixture);$witness=Join-Path $fixture 'preserve-synthetic.txt';[IO.File]::WriteAllBytes($witness,[Text.Encoding]::UTF8.GetBytes('B1 ordinary visible upgrade synthetic witness v1'));$filePin=Pin $witness
 [void](RunVisible $BaselineSetup 'baseline' 'install');$old=MachineState;Save 'machine-baseline.json' $old;RequireInstalled $old $false
 if(!(Same $filePin (Pin $witness))){throw 'Synthetic witness bytes changed'}
 # Actual ordinary synthetic Explorer navigation and read-only module observation.
 # If no real loaded module this is separate HOLD, not a fabricated load.
 $oldWindow=TryExplorer $fixture 'old-explorer';$oldModules=@(ExplorerModules $oldWindow 'old-before-upgrade')
 [void](RunVisible $CandidateSetup 'candidate' 'install');$new=MachineState;Save 'machine-candidate.json' $new;RequireInstalled $new $true
 $oldAfter=@(ExplorerModules $oldWindow 'old-after-upgrade');$newFixture=Join-Path $EvidenceDirectory ('cs-b1-visible-fixture-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory -Path $newFixture);$newFile=Join-Path $newFixture 'preserve-synthetic.txt';[IO.File]::Copy($witness,$newFile,$false)
 $newWindow=TryExplorer $newFixture 'new-explorer';$newModules=@(ExplorerModules $newWindow 'new-after-upgrade')
 $loadedObserved=($null-ne$oldWindow -and $null-ne$newWindow -and $oldWindow.pid-ne$newWindow.pid -and @($oldModules|Where-Object{$_.generation-ceq$oldGen}).Count-gt0 -and @($oldAfter|Where-Object{$_.generation-ceq$oldGen}).Count-gt0 -and @($newModules|Where-Object{$_.generation-ceq$newGen}).Count-gt0)
 Save 'loaded-generation-scope.json' ([ordered]@{status='HOLD';actualOldNewModuleObservation=$loadedObserved;reason='Independent actual shell and thumbnail functionality and old process natural lifecycle still required; module paths only';noForcedLoad=$true;noForce=$true})
 CloseExplorer $newWindow;CloseExplorer $oldWindow
 if(!(Same $filePin (Pin $witness))){throw 'Synthetic witness bytes changed'}
 $uninstaller=(Ordinary (Join-Path $install 'unins000.exe') $false).FullName
 [void](RunVisible $uninstaller 'cancel-uninstall' 'cancel-uninstall');$cancel=MachineState;Save 'machine-after-cancel.json' $cancel
 if(!(Same $new $cancel) -or !(Same $filePin (Pin $witness))){throw 'Visible cancellation mutated machine or synthetic bytes'}
 [void](RunVisible $uninstaller 'uninstall' 'uninstall');$after=MachineState;Save 'machine-after.json' $after
 if(!(Same $before $after) -or !(Same $filePin (Pin $witness)) -or (KnownProcesses)){throw 'Actual post-removal state differs'}
 Save 'ordinary-visible-result.json' ([ordered]@{status='PASS';language=$Language;oldVersion='0.0.99';newVersion='0.1.0';actualVisibleOrdinaryInstall=$true;actualVisibleUpgrade=$true;actualVisibleCancelUninstall=$true;actualVisibleUninstall=$true;machineBeforeAfterSame=$true;syntheticBytesSame=$true;uac='HOLD_HUMAN';loadedGeneration='HOLD_NO_WITNESS';noRestart=$true;noForce=$true;ordinaryElevated=$true})
}finally{$machine.Dispose();$user.Dispose()}