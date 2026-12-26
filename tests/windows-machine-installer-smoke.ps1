#requires -Version 7.4
# Machine installer acceptance smoke. Not a replacement for the full interactive
# cancellation, loaded Explorer upgrade, Cloud Files root/leaf, console and restart UAT.
[CmdletBinding(DefaultParameterSetName='Fixture')]
param(
 [Parameter(Mandatory,ParameterSetName='Fixture')][switch]$SelfTest,
 [Parameter(Mandatory,ParameterSetName='Machine')][switch]$RunDisposableMachine,
 [Parameter(Mandatory,ParameterSetName='Machine')][string]$ExpectedComputerName,
 [Parameter(Mandatory,ParameterSetName='Machine')][string]$Setup,
 [Parameter(Mandatory,ParameterSetName='Machine')][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$SetupSHA256,
 [Parameter(Mandatory,ParameterSetName='Machine')][string]$EvidenceDirectory,
 [Parameter(ParameterSetName='Machine')][switch]$RequireSigning
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Assert-EntryGate([bool]$Explicit,[string]$Expected,[string]$Actual,[bool]$Admin,[bool]$Existing,[bool]$Busy) {
 if(!$Explicit -or !$Expected -or $Expected -cne $Actual -or !$Admin -or $Existing -or $Busy){throw 'Disposable machine gate refused; no mutation'}
}
function Assert-SnapshotEqual($Before,$After,[string]$Stage) {
 if(($Before|ConvertTo-Json -Depth 12 -Compress) -cne ($After|ConvertTo-Json -Depth 12 -Compress)){throw "State changed: $Stage; preserve evidence"}
}
function Assert-Census([string]$Json,[int]$Code) {
 if($Code -ne 0){throw 'Census exit nonzero'}
 $j=$Json|ConvertFrom-Json -AsHashtable
 if($j.Count -ne 5 -or @('schema','status','pending_owner_directories','shell_registrations','known_processes_idle'|Where-Object {!$j.Contains($_)}).Count -ne 0 -or $j.schema -ne 1 -or $j.status -cne 'clear' -or $j.pending_owner_directories -ne 0 -or $j.shell_registrations -ne 0 -or $j.known_processes_idle -isnot [bool] -or !$j.known_processes_idle){throw 'Census not clear'}
}
if($SelfTest){
 $passed=0
 function NeedReject([scriptblock]$Action){try{&$Action}catch{$script:passed++;return};throw 'Expected rejection'}
 Assert-EntryGate $true 'fixture' 'fixture' $true $false $false;$passed++
 NeedReject{Assert-EntryGate $false 'fixture' 'fixture' $true $false $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'other' $true $false $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'fixture' $false $false $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'fixture' $true $true $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'fixture' $true $false $true}
 $base=[ordered]@{marker='one';generation='one';file='a';com='a';shortcut=$true}
 Assert-SnapshotEqual $base $base 'unchanged';$passed++
 foreach($field in $base.Keys){
  $changed=[ordered]@{};foreach($k in $base.Keys){$changed[$k]=$base[$k]};$changed[$field]='different'
  NeedReject{Assert-SnapshotEqual $base $changed 'changed'}
 }
 $clear='{"schema":1,"status":"clear","pending_owner_directories":0,"shell_registrations":0,"known_processes_idle":true}'
 Assert-Census $clear 0;$passed++
 NeedReject{Assert-Census $clear 1}
 NeedReject{Assert-Census ($clear.Replace('"status":"clear"','"status":"hold"')) 0}
 NeedReject{Assert-Census ($clear.Replace('"pending_owner_directories":0','"pending_owner_directories":1')) 0}
 NeedReject{Assert-Census ($clear.Replace('"shell_registrations":0','"shell_registrations":1')) 0}
 NeedReject{Assert-Census ($clear.Replace('"known_processes_idle":true','"known_processes_idle":false')) 0}
 NeedReject{Assert-Census '{"schema":1,"status":"clear"}' 0}
 NeedReject{Assert-Census ($clear.Replace('"schema":1','"schema":1,"unknown":1')) 0}
 Write-Output "PASS $passed synthetic admission/snapshot/census checks; no registry or setup operations";exit 0
}
# Deliberately refuse ordinary development machines. A separately reviewed clean
# interactive VM run is needed for the full real lifecycle fixture.
if(!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Only disposable GitHub-hosted Windows runner allowed by this smoke'}
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$data=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$userData=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'CloudSync'
$shortcut=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CloudSync.lnk'
$desktopShortcut=Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CloudSync.lnk'
$machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
$user=[Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser','Registry64')
$markerKey='Software\CloudSync\MachineInstallV1'
$uninstallKey='Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1'
$ids=@('41','42','43','44','45','46','47','50')|ForEach-Object {'{c41ee697-c171-4b53-bc66-d48830897a'+$_+'}'}
$verbs=[ordered]@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive')}
$comKeys=@($ids|ForEach-Object {'Software\Classes\CLSID\'+$_})
foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$comKeys+="Software\Classes\$t\shell\CloudSync.$v"}}
function Key-Present($Base,[string]$Name){$k=$Base.OpenSubKey($Name,$false);if(!$k){return $false};$k.Dispose();return $true}
function Key-Value([string]$Key,[string]$Name){$k=$machine.OpenSubKey($Key,$false);if(!$k){return $null};try{return $k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$k.Dispose()}}
function Known-Processes {return @(Get-Process -ErrorAction Stop|Where-Object ProcessName -in @('cloudsync','CloudSyncDesktop','CloudSyncShellHost','CloudSyncResidentWorker','cloudsync-mount-helper')).Count -ne 0}
function Assert-Ordinary([string]$Path,[bool]$Directory){
 if(![IO.Path]::IsPathFullyQualified($Path)){throw 'Absolute path required'}
 $p=[IO.Path]::GetFullPath($Path);$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop
 if($i.PSIsContainer -ne $Directory){throw 'Wrong path type'}
 for($q=$p;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q) -band [IO.FileAttributes]::ReparsePoint){throw 'Linked path prohibited'}}
 return $i
}
function File-Pin([string]$Path){
 if(!(Test-Path -LiteralPath $Path)){return $null};$i=Assert-Ordinary $Path $false
 return [ordered]@{bytes=$i.Length;sha256=(Get-FileHash -LiteralPath $i.FullName -Algorithm SHA256).Hash}
}
function Snapshot {
 $generation=Key-Value $markerKey 'ShellGeneration'
 if($generation -and $generation -cnotmatch '^[0-9a-f]{64}$'){throw 'Unexpected generation marker'}
 $files=[ordered]@{};foreach($leaf in 'cloudsync.exe','CloudSyncDesktop.exe','unins000.exe','unins000.dat','register-shell-machine.ps1','Initialize-MachineRegistration.ps1'){$files[$leaf]=File-Pin (Join-Path $install $leaf)}
 $com=[ordered]@{};foreach($id in $ids){$com[$id]=Key-Value "Software\Classes\CLSID\$id\InprocServer32" ''}
 $verbValues=[ordered]@{};foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$key="Software\Classes\$t\shell\CloudSync.$v";$verbValues[$key]=Key-Value $key 'ExplorerCommandHandler'}}
 return [ordered]@{marker=(Key-Present $machine $markerKey);installDirectory=(Key-Value $markerKey 'InstallDirectory');generation=$generation;pending=(Key-Value $markerKey 'PendingGeneration');uninstallEntry=(Key-Present $machine $uninstallKey);installTreePresent=(Test-Path -LiteralPath $install);machineStorePresent=(Test-Path -LiteralPath $data);currentUserSettingsPresent=(Key-Present $user 'Software\CloudSync');files=$files;com=$com;verbs=$verbValues;shortcut=(File-Pin $shortcut);desktopShortcut=(File-Pin $desktopShortcut);admissionLock=(File-Pin (Join-Path $data 'MachineRegistrationV1\admission.lock'));generationManifest=$(if($generation){File-Pin (Join-Path $install "shell-generations\$generation\shell-generation.manifest")})}
}
function Invoke-OwnedSetup([string]$File,[string[]]$Arguments,[string]$Stage){
 if(Known-Processes){throw 'Existing app process; no launch'}
 # Inno copies its uninstaller into a temporary child. Waiting only on the
 # original process would permit a false snapshot while removal is still live.
 # Start-Process -Wait waits its process tree on Windows. The disposable runner
 # supplies the outer job timeout; never terminate the uninstaller ourselves.
 if([IO.Path]::GetFileName($File) -ieq 'unins000.exe'){
  foreach($arg in $Arguments){if($arg.Contains('"') -or $arg.Contains([char]0) -or $arg.EndsWith('\')){throw 'Invalid uninstaller argument'}}
  $quoted=($Arguments|ForEach-Object {'"'+$_+'"'}) -join ' '
  $p=Start-Process -FilePath $File -ArgumentList $quoted -Wait -PassThru -WindowStyle Hidden
  return $p.ExitCode
 }
 $psi=[Diagnostics.ProcessStartInfo]::new($File);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
 foreach($arg in $Arguments){$psi.ArgumentList.Add($arg)}
 $p=[Diagnostics.Process]::Start($psi);try{if(!$p.WaitForExit(300000)){throw "Timeout $Stage; retain process and machine"};return $p.ExitCode}finally{$p.Dispose()}
}
function Save-Evidence([string]$Name,$Value){
 $f=[IO.File]::Open((Join-Path $EvidenceDirectory $Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 12));$f.Write($bytes)}finally{$f.Dispose()}
}
try{
 $admin=([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
 $existing=(Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $userData) -or (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut) -or (Key-Present $machine 'Software\CloudSync') -or (Key-Present $user 'Software\CloudSync') -or (Key-Present $machine $uninstallKey) -or (Key-Present $user $uninstallKey)
 foreach($k in $comKeys){if((Key-Present $machine $k) -or (Key-Present $user $k)){$existing=$true}}
 Assert-EntryGate ([bool]$RunDisposableMachine) $ExpectedComputerName $env:COMPUTERNAME $admin $existing (Known-Processes)
 $setupItem=Assert-Ordinary $Setup $false
 if($setupItem.Name -notmatch '^CloudSync-Setup-[\w.-]+-(x64|arm64)\.exe$' -or (Get-FileHash -LiteralPath $setupItem.FullName).Hash -ne $SetupSHA256){throw 'Artifact mismatch'}
 if($RequireSigning){$sig=Get-AuthenticodeSignature -LiteralPath $setupItem.FullName;if($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate){throw 'Invalid setup signature'}}
 if(![IO.Path]::IsPathFullyQualified($EvidenceDirectory) -or (Test-Path -LiteralPath $EvidenceDirectory)){throw 'Fresh absolute evidence required'}
 [void](Assert-Ordinary (Split-Path -Parent $EvidenceDirectory) $true);[void](New-Item -ItemType Directory -Path $EvidenceDirectory -ErrorAction Stop)
 $before=Snapshot;Save-Evidence 'machine-before.json' $before
 $args=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/RESTARTEXITCODE=3010')
 $log=Join-Path $EvidenceDirectory 'install.log'
 $code=Invoke-OwnedSetup $setupItem.FullName ($args+@('/TASKS=desktopicon',"/LOG=$log")) 'install'
 if($code -ne 0){throw "Install exit $code; no retry/restart"}
 $installed=Snapshot;Save-Evidence 'machine-installed.json' $installed
 if(!$installed.marker -or $installed.installDirectory -ine $install -or !$installed.generation -or $installed.pending -or !$installed.uninstallEntry -or !$installed.shortcut -or !$installed.desktopShortcut -or !$installed.admissionLock -or $installed.currentUserSettingsPresent){throw 'Machine ownership contract not satisfied'}
 if(!$installed.generationManifest -or $installed.generationManifest.sha256 -ine $installed.generation){throw 'Generation marker/manifest mismatch'}
 foreach($id in $ids){$leaf=if($id.EndsWith('50}')){'CloudSyncThumbnail.dll'}else{'CloudSyncShell.dll'};$expected=Join-Path $install "shell-generations\$($installed.generation)\$leaf";if($installed.com[$id] -ine $expected -or !(File-Pin $expected)){throw 'COM generation mismatch'}}
 $stdout=& (Join-Path $install 'cloudsync.exe') machine-uninstall-census
 Assert-Census ($stdout -join [Environment]::NewLine) $LASTEXITCODE
 Assert-SnapshotEqual $installed (Snapshot) 'read-only census'
 # Real admission lock; not a simulated CF root. Product must refuse removal
 # without mutating fixed app files, marker, COM and shortcuts.
 $lock=[IO.File]::Open((Join-Path $data 'MachineRegistrationV1\admission.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
 try{$lock.Lock(0,1);$log=Join-Path $EvidenceDirectory 'uninstall-busy.log';$code=Invoke-OwnedSetup (Join-Path $install 'unins000.exe') ($args+@("/LOG=$log")) 'uninstall-locked';if($code -eq 0 -or $code -eq 3010){throw 'Admission denial did not protect install'}}finally{$lock.Dispose()}
 Assert-SnapshotEqual $installed (Snapshot) 'admission refusal';Save-Evidence 'machine-after-denial.json' (Snapshot)
 $log=Join-Path $EvidenceDirectory 'uninstall.log';$code=Invoke-OwnedSetup (Join-Path $install 'unins000.exe') ($args+@("/LOG=$log")) 'uninstall'
 if($code -ne 0){throw "Uninstall exit $code; preserve evidence, no restart"}
 $after=Snapshot;Save-Evidence 'machine-after.json' $after
 Assert-SnapshotEqual $before $after 'ordinary uninstall post-state'
 Write-Output 'PASS machine smoke only: fixed global install, real census, admission refusal unchanged, normal removal. NOT full release acceptance.'
}finally{$machine.Dispose();$user.Dispose()}
