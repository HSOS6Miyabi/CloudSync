#requires -Version 7.0
# Read-only witness for a human-operated, disposable x64 B1 visible lifecycle.
# No installer launch, UI input, privilege/policy/account changes, or force stop.
# Receipts are observations only; the companion protocol defines complete PASS.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][switch]$RunDisposableMachine,
 [Parameter(Mandatory)][switch]$OperatorPresent,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidateSet('Preflight','State','Window','Terminal','ExplorerModules')][string]$Phase,
 [Parameter(Mandatory)][string]$EvidenceDirectory,
 [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{1,48}$')][string]$Label,
 [string]$BaselineSetup, [string]$CandidateSetup,
 [string]$FixtureRoot, [string]$FixtureFile, [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$FixtureSHA256,
 [int]$RootPid, [long]$RootBirth, [int]$WindowPid, [long]$WindowBirth, [long]$Hwnd,
 [int]$ModulePid, [long]$ModuleBirth,
 [ValidateSet('baseline','candidate','uninstall')][string]$PackageRole='candidate'
)
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
if(!$IsWindows -or !$RunDisposableMachine -or !$OperatorPresent -or !$ExpectedComputerName -or $env:COMPUTERNAME -cne $ExpectedComputerName){throw 'HOLD: explicit disposable machine and physically present operator required'}
if([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64 -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or ![Environment]::UserInteractive){throw 'HOLD: actual interactive x64 desktop required'}
# Explicitly do not switch desktop or alter its security policy. A hosted runner
# without a human operator cannot satisfy this gate and should not execute.
if($env:GITHUB_ACTIONS -ceq 'true' -or $env:RUNNER_ENVIRONMENT -ceq 'github-hosted'){throw 'HOLD: unattended hosted runner is not the human-operated UAC witness'}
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
$dir=Ordinary $EvidenceDirectory $true
if($dir.Name -cnotmatch '^cs-b1-visible-[0-9a-f]{32}$'){throw 'Unique disposable evidence directory required'}
function Save($value){
 $dest=Join-Path $dir.FullName ($Label+'.json');$stream=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 12));$stream.Write($bytes);$stream.Flush($true)}finally{$stream.Dispose()}
 Write-Output "OBSERVATION ONLY: $dest"
}
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class CsB1VisibleWitness {
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll")] public static extern IntPtr GetThreadDesktop(uint t);
 [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
 [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool GetUserObjectInformation(IntPtr h,int i,StringBuilder s,int n,out int needed);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint a,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr t,int c,out int v,int n,out int r);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 public static int Elevation(IntPtr p){IntPtr t;if(!OpenProcessToken(p,8,out t))return -1;try{int v,r;return GetTokenInformation(t,20,out v,4,out r)&&r==4?v:-1;}finally{CloseHandle(t);}}
 public static string Desktop(){var s=new StringBuilder(256);int r;return GetUserObjectInformation(GetThreadDesktop(GetCurrentThreadId()),2,s,512,out r)?s.ToString():"";}
}
"@
if([CsB1VisibleWitness]::Desktop() -cne 'Default'){throw 'HOLD: normal desktop only; never observe secure desktop'}
$session=[Diagnostics.Process]::GetCurrentProcess().SessionId
function ExactProcess([int]$Id,[long]$Birth){
 if($Id-le0 -or $Birth-le0){throw 'Exact PID/birth required'}
 $p=[Diagnostics.Process]::GetProcessById($Id)
 try{if($p.HasExited -or $p.SessionId-ne$session -or $p.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$Birth){throw 'Process identity/session changed'};[void]$p.Handle;return $p}catch{$p.Dispose();throw}
}
function ReadWindow($p,[long]$Handle){
 $h=[IntPtr]$Handle;$owner=[uint32]0
 if(!$Handle -or ![CsB1VisibleWitness]::GetWindowThreadProcessId($h,[ref]$owner) -or $owner-ne$p.Id -or ![CsB1VisibleWitness]::IsWindowVisible($h)){throw 'Owned visible window not confirmed'}
 $class=[Text.StringBuilder]::new(256);$title=[Text.StringBuilder]::new(512);[void][CsB1VisibleWitness]::GetClassName($h,$class,256);[void][CsB1VisibleWitness]::GetWindowText($h,$title,512)
 return [ordered]@{hwnd=$Handle;class=$class.ToString();title=$title.ToString();elevation=[CsB1VisibleWitness]::Elevation($p.Handle)}
}
function DescendsFrom($leaf,$root){
 # Fail closed on ambiguous ancestry (including AppInfo brokered process).
 $cur=$leaf;$seen=[Collections.Generic.HashSet[int]]::new()
 try{for($n=0;$n-lt12;$n++){
  if($cur.Id-eq$root.Id){return $cur.StartTime.ToUniversalTime().ToFileTimeUtc()-eq$root.StartTime.ToUniversalTime().ToFileTimeUtc()}
  if(!$seen.Add($cur.Id)){return $false}
  $row=Get-CimInstance Win32_Process -Filter "ProcessId=$($cur.Id)";if(!$row -or !$row.ParentProcessId){return $false}
  $parent=[Diagnostics.Process]::GetProcessById([int]$row.ParentProcessId)
  if($parent.HasExited -or $parent.SessionId-ne$session -or $parent.StartTime-gt$cur.StartTime){$parent.Dispose();return $false}
  if($cur-ne$leaf){$cur.Dispose()};$cur=$parent
 };return $false}catch{return $false}finally{if($cur-ne$leaf){$cur.Dispose()}}
}
function WitnessFile(){
 if(!$FixtureRoot -or !$FixtureFile -or !$FixtureSHA256){throw 'Supply exact synthetic fixture root, file, SHA'}
 $r=Ordinary $FixtureRoot $true;if($r.Name-cnotmatch '^cs-b1-visible-fixture-[0-9a-f]{32}$'){throw 'Synthetic fixture root name required'}
 $f=Ordinary $FixtureFile $false;if(!$f.FullName.StartsWith($r.FullName+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Fixture file outside root'}
 $p=Pin $f.FullName;if($p.sha256-ine$FixtureSHA256){throw 'Fixture bytes changed'};return $p
}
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
try{
 $policyPath='Software\Microsoft\Windows\CurrentVersion\Policies\System';$policy=[ordered]@{};foreach($name in 'EnableLUA','ConsentPromptBehaviorAdmin','ConsentPromptBehaviorUser','PromptOnSecureDesktop','FilterAdministratorToken'){$policy[$name]=KeyValue $machine $policyPath $name}
 $token=(& "$PSScriptRoot/windows-setup-token-diagnostic.ps1")|ConvertFrom-Json
 $base=[ordered]@{schema=1;observationOnly=$true;phase=$Phase;label=$Label;session=$session;token=$token;uacPolicy=$policy;utc=[DateTime]::UtcNow.ToString('o')}
 if($Phase-eq'Preflight'){
  $base.baseline=RequirePin $BaselineSetup $oldSHA 249914331;$base.candidate=RequirePin $CandidateSetup $newSHA 250638787
  $base.state=MachineState;$base.fixture=WitnessFile
  # An elevated token may observe later phases but cannot establish natural UAC.
  $consentConfigured=if($token.tokenElevationType-ceq'Limited'){$policy.ConsentPromptBehaviorAdmin-in @(1,2,3,4,5)}else{$policy.ConsentPromptBehaviorUser-in @(1,3)}
  $base.naturalUacEligible=($policy.EnableLUA-eq1 -and $policy.PromptOnSecureDesktop-eq1 -and $consentConfigured -and !$token.tokenElevated -and !$token.effectiveAdministrators -and $token.tokenElevationType-in @('Limited','Default'))
  $base.cleanMachine=(!$base.state.marker -and !$base.state.installTree -and !$base.state.machineStore -and !$base.state.userSettings -and !$base.state.uninstallEntry -and @($base.state.com.Values|Where-Object{$_}).Count-eq0 -and @($base.state.verbs.Values|Where-Object{$_}).Count-eq0 -and !$base.state.shortcut -and !$base.state.desktopShortcut)
  Save $base;if(!$base.naturalUacEligible -or !$base.cleanMachine){throw 'HOLD: genuine non-elevated interactive clean desktop required'}
 }elseif($Phase-eq'State'){$base.state=MachineState;$base.fixture=WitnessFile;Save $base}
 elseif($Phase-in @('Window','Terminal')){
  $root=ExactProcess $RootPid $RootBirth;$win=$null
  try{$win=ExactProcess $WindowPid $WindowBirth
   if($PackageRole-eq'baseline'){$expected=Ordinary $BaselineSetup $false;[void](RequirePin $expected.FullName $oldSHA 249914331)}elseif($PackageRole-eq'candidate'){$expected=Ordinary $CandidateSetup $false;[void](RequirePin $expected.FullName $newSHA 250638787)}else{$state=MachineState;if(!$state.candidateExact -or !$state.comGenerationExact){throw 'Expected exact candidate installed before uninstall'};$expected=Ordinary (Join-Path $install 'unins000.exe') $false}
   if($root.MainModule.FileName-ine$expected.FullName -or !(DescendsFrom $win $root)){throw 'HOLD: exact launcher ancestry unavailable; never classify a title-only or brokered unknown window'}
   $window=ReadWindow $win $Hwnd;if($window.class-notin @('TWizardForm','TUninstallProgressForm','#32770')){throw 'Unexpected setup window class'}
   if($window.title-notmatch 'CloudSync'){throw 'Expected actual CloudSync window'}
   $base.role=$PackageRole;$base.rootPid=$RootPid;$base.rootBirth=$RootBirth;$base.rootElevation=[CsB1VisibleWitness]::Elevation($root.Handle);$base.windowPid=$WindowPid;$base.windowBirth=$WindowBirth;$base.window=$window
   if($Phase-eq'Terminal'){
    # Operator now completes or cancels the actual wizard. Held exact handles,
    # bounded natural observation only; unknown descendants are not classified.
    $clock=[Diagnostics.Stopwatch]::StartNew();$rootNatural=$root.WaitForExit(240000);$remain=[Math]::Max(0,240000-[int]$clock.ElapsedMilliseconds);$windowNatural=$win.WaitForExit($remain)
    $base.rootNatural=$rootNatural;$base.windowNatural=$windowNatural;$base.rootExit=if($rootNatural){$root.ExitCode}else{$null};$base.windowExit=if($windowNatural){$win.ExitCode}else{$null};$base.elapsedMilliseconds=$clock.ElapsedMilliseconds;$base.completeTreeProven=$false
    Save $base;if(!$rootNatural -or !$windowNatural){throw 'HOLD: natural terminal unconfirmed; preserve processes'}
   }else{Save $base}
  }finally{if($win){$win.Dispose()};$root.Dispose()}
 }else{
  $base.fixture=WitnessFile;$win=ExactProcess $WindowPid $WindowBirth;$module=$null;$shell=$null
  try{
   $sys=[Environment]::GetFolderPath('Windows');if($win.MainModule.FileName-ine(Join-Path $sys 'explorer.exe')){throw 'Expected exact Windows Explorer image'}
   $window=ReadWindow $win $Hwnd;if($window.class-cne'CabinetWClass'){throw 'Actual visible Explorer CabinetWClass required'}
   $shell=New-Object -ComObject Shell.Application;$matching=$null;foreach($candidate in $shell.Windows()){if([long]$candidate.HWND-eq$Hwnd){$matching=$candidate;break}}
   if(!$matching -or ([IO.Path]::GetFullPath([string]$matching.Document.Folder.Self.Path))-ine(Ordinary $FixtureRoot $true).FullName){throw 'HOLD: Explorer window not bound to synthetic folder'}
   $module=ExactProcess $ModulePid $ModuleBirth;$moduleImage=$module.MainModule.FileName
   if($module.Id-ne$win.Id -and $moduleImage-ine(Join-Path $sys 'System32\dllhost.exe')){throw 'Expected selected Explorer or native COM surrogate'}
   $modules=@();foreach($m in $module.Modules){if($m.ModuleName-in @('CloudSyncShell.dll','CloudSyncThumbnail.dll')){
    $path=[IO.Path]::GetFullPath($m.FileName);$match=[regex]::Match($path,('^'+[regex]::Escape((Join-Path $install 'shell-generations'))+'\\([0-9a-f]{64})\\(CloudSyncShell\.dll|CloudSyncThumbnail\.dll)$'),[Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if(!$match.Success -or $match.Groups[1].Value-notin @($oldGen,$newGen)){throw 'Unknown module generation'}
    $pin=Pin $path;if(!$pin){throw 'Loaded backing file unavailable; HOLD'};$modules+=@([ordered]@{leaf=$m.ModuleName;generation=$match.Groups[1].Value;backingFile=$pin})
   }}
   if(!$modules.Count){throw 'HOLD: actual CloudSync module not observed'}
   $base.windowPid=$WindowPid;$base.windowBirth=$WindowBirth;$base.window=$window;$base.modulePid=$ModulePid;$base.moduleBirth=$ModuleBirth;$base.modules=$modules;Save $base
  }finally{if($module){$module.Dispose()};$win.Dispose();if($shell){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)}}
 }
}finally{$machine.Dispose();$user.Dispose()}
