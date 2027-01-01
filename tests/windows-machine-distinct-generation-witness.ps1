#requires -Version 7.4
# Read-only attended witness. Never installs, elevates, closes Explorer, or removes files.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][switch]$AttendedDisposableMachine,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidateSet('OldLoaded','NewWithOldActor','AfterCancel','NewLoaded','AfterUninstall')][string]$Phase,
 [Parameter(Mandatory)][string]$OldManifest,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$OldGeneration,
 [Parameter(Mandatory)][string]$NewManifest,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$NewGeneration,
 [ValidateSet('CloudSyncThumbnail.dll','CloudSyncShell.dll')][string]$Provider='CloudSyncThumbnail.dll',
 [string]$OldVersion,
 [string]$NewVersion,
 [Parameter(Mandatory)][int]$ActorPid,
 [Parameter(Mandatory)][long]$ActorBirthFileTime
)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or !$AttendedDisposableMachine -or $env:COMPUTERNAME -cne $ExpectedComputerName -or $OldGeneration -ieq $NewGeneration){throw 'Explicit correct attended disposable machine and distinct generation pair required'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try{if(!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Normal administrator token required; no elevation attempted'}}finally{$identity.Dispose()}
$localSession=(Get-Process -Id $PID).SessionId
if($localSession -eq 0){throw 'Interactive session required'}
$arch=[Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
if($arch -notin 'x64','arm64' -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -ine $arch){throw 'Native x64 or arm64 PowerShell required'}
$crossVersion=$PSBoundParameters.ContainsKey('OldVersion') -or $PSBoundParameters.ContainsKey('NewVersion')
if($crossVersion){
 foreach($v in @($OldVersion,$NewVersion)){
  if($v -cnotmatch '^[0-9]+(?:\.[0-9]+){1,3}$'){throw 'Both numeric release versions required'}
 }
 if([version]($NewVersion+'.0'*(4-$NewVersion.Split('.').Count)) -le [version]($OldVersion+'.0'*(4-$OldVersion.Split('.').Count))){throw 'Increasing release versions required'}
}
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$old=$OldGeneration.ToLowerInvariant();$new=$NewGeneration.ToLowerInvariant()
function Ordinary([string]$path,[bool]$Directory){
 if(![IO.Path]::IsPathFullyQualified($path) -or [IO.Path]::GetFullPath($path)-cne$path){throw 'Exact absolute path required'}
 $i=Get-Item -LiteralPath $path -Force
 if($i.PSIsContainer-ne$Directory){throw 'Wrong input kind'}
 for($q=$path;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q)-band[IO.FileAttributes]::ReparsePoint){throw 'Redirected path prohibited'}}
 return $i
}
function Read-Manifest([string]$path,[string]$generation){
 $i=Ordinary $path $false
 if($i.Length-lt1 -or $i.Length-gt65536 -or (Get-InstallerBlake3 -Path $path) -ine $generation){throw 'Manifest pin mismatch'}
 $lines=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($path)).Split([char]10)
 if($lines.Count-lt7 -or $lines.Count-gt70 -or $lines[0]-cne'CS-SHELL-GENERATION-2-BLAKE3' -or $lines[1]-cne"arch=$arch" -or $lines[-1]-cne''){throw 'Manifest framing/arch mismatch'}
 $m=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
 for($j=2;$j-lt$lines.Count-1;$j++){$r=$lines[$j].Split([char]9);if($r.Count-ne4 -or $r[1]-cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.(dll|exe)$' -or $r[2]-cnotmatch '^[1-9][0-9]{0,8}$' -or $r[3]-cnotmatch '^[0-9a-f]{64}$' -or ($r[0]-cne$r[1] -and $r[0]-cne('crt/'+$r[1])) -or $m.ContainsKey($r[1])){throw 'Invalid generation member'};$m.Add($r[1],@{bytes=[long]$r[2];blake3=$r[3]})}
 foreach($name in 'CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll','vcruntime140.dll'){if(!$m.ContainsKey($name)){throw 'Required manifest member absent'}}
 return $m
}
$oldRows=Read-Manifest $OldManifest $old;$newRows=Read-Manifest $NewManifest $new
if($oldRows[$Provider].blake3 -eq $newRows[$Provider].blake3){throw 'Selected provider must have distinct actual binaries'}
function Verify-Generation([string]$generation,$rows){
 $dir=Join-Path $install "shell-generations\$generation";[void](Ordinary $dir $true)
 $actual=@(Get-ChildItem -LiteralPath $dir -Force)
 if($actual.Count-ne($rows.Count+1)){throw 'Generation inventory mismatch'}
 foreach($item in $actual){[void](Ordinary $item.FullName $false);if($item.Name-ceq'shell-generation.manifest'){if((Get-InstallerBlake3 -Path $item.FullName)-ine$generation){throw 'Installed manifest changed'};continue};if(!$rows.ContainsKey($item.Name)){throw 'Unknown generation member'};$r=$rows[$item.Name];if($item.Length-ne$r.bytes -or (Get-InstallerBlake3 -Path $item.FullName)-ine$r.blake3){throw 'Installed member changed'}}
 return $dir
}
$machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
function Read-Machine([string]$key,[string]$name){$k=$machine.OpenSubKey($key,$false);if(!$k){return $null};try{return $k.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$k.Dispose()}}
function Exists-Machine([string]$key){$k=$machine.OpenSubKey($key,$false);if(!$k){return $false};$k.Dispose();return $true}
try{
 $marker='Software\CloudSync\MachineInstallV1';$rootMenuId='{c41ee697-c171-4b53-bc66-d48830897a40}'
 $allIds=@('40','41','42','43','44','45','46','47','48','50')|ForEach-Object {'{c41ee697-c171-4b53-bc66-d48830897a'+$_+'}'}
 $legacyIds=@('41','42','43','44','45','46','47','48','50')|ForEach-Object {'{c41ee697-c171-4b53-bc66-d48830897a'+$_+'}'}
 $com=[ordered]@{};foreach($id in $allIds){$key="Software\Classes\CLSID\$id";$com[$id]=[ordered]@{exists=(Exists-Machine $key);path=(Read-Machine "$key\InprocServer32" '')}}
 $rootTypes=@('*','Directory','Drive')
 $rootVerbState=[ordered]@{};foreach($rt in $rootTypes){$key="Software\Classes\$rt\shell\CloudSync";$rootVerbState[$key]=[ordered]@{exists=(Exists-Machine $key);value=(Read-Machine $key 'ExplorerCommandHandler');expected=$rootMenuId}}
 $verbs=[ordered]@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive');ProcessorPolicy=@('*','Directory')}
 $legacyVerbState=[ordered]@{};$index=0
 foreach($verb in $verbs.Keys){$id=$legacyIds[$index++];foreach($kind in $verbs[$verb]){$key="Software\Classes\$kind\shell\CloudSync.$verb";$legacyVerbState[$key]=[ordered]@{exists=(Exists-Machine $key);value=(Read-Machine $key 'ExplorerCommandHandler');expected=$id}}}
 $arp='Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1'
 if($Phase-eq'AfterUninstall'){
  if(Exists-Machine $arp){throw 'Machine uninstall entry still present'}
  if((Exists-Machine $marker) -or @($com.Values|Where-Object {$_.exists -or $_.path}).Count -or @($rootVerbState.Values|Where-Object {$_.exists -or $_.value}).Count -or @($legacyVerbState.Values|Where-Object {$_.exists -or $_.value}).Count){throw 'Machine marker/COM still present; HOLD'}
  # A retained old owned loaded DLL may await a natural restart. Do not delete or force.
  [ordered]@{phase=$Phase;markerAbsent=$true;machineComAbsent=$true;machineVerbsAbsent=$true;oldGenerationDirectoryPresent=(Test-Path -LiteralPath (Join-Path $install "shell-generations\$old"));newGenerationDirectoryPresent=(Test-Path -LiteralPath (Join-Path $install "shell-generations\$new"));notProofOfUserRootRemoval=$true;noMutation=$true}|ConvertTo-Json -Depth 5;return
 }
 $current=if($Phase-eq'OldLoaded'){$old}else{$new}
 $currentRows=if($Phase-eq'OldLoaded'){$oldRows}else{$newRows}
 $displayVersion=Read-Machine $arp 'DisplayVersion'
 $expectedVersion=if($Phase-eq'OldLoaded'){$OldVersion}else{$NewVersion}
 if($crossVersion -and $displayVersion -cne $expectedVersion){throw 'Installed release version mismatch'}
 $active=Read-Machine $marker 'InstallDirectory';$generation=Read-Machine $marker 'ShellGeneration';$pending=Read-Machine $marker 'PendingGeneration'
 if($active-ine$install -or $generation-cne$current -or $pending){throw 'Machine ownership state mismatch'}
 $dir=Verify-Generation $current $currentRows
 $oldUsesLegacyFlat=$Phase-eq'OldLoaded' -and !$com[$rootMenuId].exists
 $activeIds=if($oldUsesLegacyFlat){$legacyIds}else{$allIds}
 foreach($id in $activeIds){$name=if($id.EndsWith('50}')){'CloudSyncThumbnail.dll'}else{'CloudSyncShell.dll'};if(!$com[$id].exists -or $com[$id].path-ine(Join-Path $dir $name)){throw 'COM generation mismatch'}}
 if($oldUsesLegacyFlat){
  foreach($row in $legacyVerbState.Values){if(!$row.exists -or $row.value-ine$row.expected){throw 'Machine legacy verb generation mismatch'}}
 }else{
  foreach($row in $rootVerbState.Values){if(!$row.exists -or $row.value-ine$row.expected){throw 'Machine cascading verb generation mismatch'}}
  if(@($legacyVerbState.Values|Where-Object {$_.exists -or $_.value}).Count){throw 'Legacy flat verbs remained alongside cascading menu'}
 }
 $core=[ordered]@{}
 foreach($leaf in 'cloudsync.exe','CloudSyncDesktop.exe','unins000.exe','unins000.dat','register-shell-machine.ps1','Initialize-MachineRegistration.ps1'){
  $file=Ordinary (Join-Path $install $leaf) $false;$core[$leaf]=[ordered]@{bytes=$file.Length;blake3=(Get-InstallerBlake3 -Path $file.FullName)}
 }
 $newLoaded=$Phase -eq 'NewLoaded'
 $loadedDir=if($newLoaded -or $Phase -eq 'OldLoaded'){$dir}else{Verify-Generation $old $oldRows}
 $loadedRows=if($newLoaded){$newRows}else{$oldRows}
 $actor=Get-Process -Id $ActorPid -ErrorAction Stop
 try{
  if($actor.SessionId-ne$localSession -or $actor.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$ActorBirthFileTime){throw 'Actor identity changed; HOLD'}
  $actorPath=$actor.Path;$allowed=@((Join-Path $env:WINDIR 'explorer.exe'),(Join-Path $env:WINDIR 'System32\dllhost.exe'))
  if($allowed -inotcontains $actorPath){throw 'Actor not the exact Windows Explorer or COM surrogate'}
  # Only return the one matching CloudSync module, never names/paths of unrelated modules.
  $expectedModule=Join-Path $loadedDir $Provider
  $modules=@($actor.Modules|Where-Object {$_.ModuleName -ieq $Provider})
  $matching=@($modules|Where-Object {$_.FileName -ieq $expectedModule})
  if($matching.Count -ne 1 -or ($newLoaded -and $modules.Count -ne 1)){throw 'Required provider absent or new actor has mixed modules; HOLD'}
  if($actor.HasExited){throw 'Actor exited during inspection'}
  $result=[ordered]@{
   phase=$Phase;architecture=$arch;displayVersion=$displayVersion;versionChecked=$crossVersion
   activeGeneration=$current;oldGeneration=$old;newGeneration=$new
   actorPid=$ActorPid;actorBirthFileTime=$ActorBirthFileTime;actorKind=$actor.ProcessName
   loadedModule=$expectedModule;loadedModuleBlake3=$loadedRows[$Provider].blake3
   oldAndCurrentGenerationRawVerified=(!$newLoaded);machineCom=$com;machineVerbs=$verbState
   currentCore=$core;noMutation=$true;notProofOfNewModuleLoad=(!$newLoaded)
  }
  if(!$newLoaded){
   $result['oldLoadedModule']=$expectedModule
   $result['oldLoadedModuleBlake3']=$oldRows[$Provider].blake3
  }
  $result|ConvertTo-Json -Depth 6
 }finally{$actor.Dispose()}
}finally{$machine.Dispose()}
