param([Parameter(Mandatory=$true)][string]$InstallDirectory,
      [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ShellGeneration,
      [Parameter(Mandatory=$true)][ValidateSet('x64','arm64')][string]$Architecture,
      [switch]$Preflight,[switch]$Remove,[switch]$Existing,[switch]$OwnedPreflightDiagnostic)
$ErrorActionPreference='Stop'
# Diagnostic switch never grants authority and is passed only by the
# disposable compile-time probe. All existing checks/throws remain.
$script:OwnedShellDiag=($OwnedPreflightDiagnostic -and $Preflight -and -not $Remove)
$script:OwnedShellStage='entry'
$script:OwnedShellDetail='none'
$script:OwnedAclCause='unknown'
$script:OwnedAclHr='00000000'
# Never record Exception.Message, ErrorRecord, target object, or arbitrary type
# name. Bounded wrapper descent selects the deepest recognized fixed category.
function Set-OwnedAclFailure([Exception]$Failure){
 if(!$script:OwnedShellDiag -or $script:OwnedShellStage -cne 'programfiles_parent'){return}
 try{
   $selected=$Failure
   $category='unknown'
   for($i=0;$i -lt 4 -and $null -ne $Failure;$i++){
     $next=if($Failure -is [Management.Automation.CommandNotFoundException]){'command_not_found'}
       elseif($Failure -is [Management.Automation.ProviderNotFoundException]){'provider_not_found'}
       elseif($Failure -is [UnauthorizedAccessException]){'access_denied'}
       elseif($Failure -is [Security.SecurityException]){'security'}
       elseif($Failure -is [IO.FileLoadException]){'file_load'}
       elseif($Failure -is [BadImageFormatException]){'bad_image'}
       elseif($Failure -is [IO.IOException]){'io'}
       elseif($Failure -is [NotSupportedException]){'not_supported'}
       elseif($Failure -is [ArgumentException]){'argument'}
       else{'unknown'}
     if($next -cne 'unknown'){$selected=$Failure;$category=$next}
     $Failure=$Failure.InnerException
   }
   if($null -ne $selected){$script:OwnedAclHr=('{0:X8}' -f [int]$selected.HResult)}
   $script:OwnedAclCause=$category
 }catch{
   $script:OwnedAclCause='unknown';$script:OwnedAclHr='00000000'
 }
}
function Set-OwnedShellStage([string]$Stage){
 if($script:OwnedShellDiag){$script:OwnedShellStage=$Stage;$script:OwnedShellDetail='none'}
}
function Set-OwnedShellDetail([string]$Detail){
 if($script:OwnedShellDiag){$script:OwnedShellDetail=$Detail}
}
try{
Set-OwnedShellStage 'administrator'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Machine install requires administrator'}
Set-OwnedShellStage 'active_process'
if($Preflight -or $Remove){
  $active=@(Get-Process -Name 'CloudSyncDesktop','CloudSyncShellHost','cloudsync','cloudsync-mount-helper' -ErrorAction SilentlyContinue)
  if($active.Count){throw 'A CloudSync process is active; close CloudSync normally before machine maintenance'}
}
Set-OwnedShellStage 'protected_path'
$base=[IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
$expected=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'CloudSync'
if(-not [string]::Equals($base,$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'Machine installation must use protected Program Files CloudSync directory'}
$trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$writeMask=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
function Assert-MachineProtected([string]$Path,[bool]$MayBeAbsent){
  Set-OwnedShellDetail 'path_read'
  try{$item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop}catch [Management.Automation.ItemNotFoundException]{if($MayBeAbsent){return};throw}
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){Set-OwnedShellDetail 'path_reparse';throw 'Redirected machine install path'}
  Set-OwnedShellDetail 'acl_read'
  if($script:OwnedShellDiag -and $script:OwnedShellStage -ceq 'programfiles_parent'){
    try{$acl=Get-Acl -LiteralPath $Path}catch{Set-OwnedAclFailure $_.Exception;throw}
  }else{
    $acl=Get-Acl -LiteralPath $Path
  }
  Set-OwnedShellDetail 'owner_read'
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($trusted -notcontains $owner){Set-OwnedShellDetail 'owner_untrusted';throw 'Unexpected machine file owner'}
  Set-OwnedShellDetail 'acl_rules_read'
  foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($ace.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){continue}
    if($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly){continue}
    if(($ace.FileSystemRights -band $writeMask) -and $trusted -notcontains $ace.IdentityReference.Value){Set-OwnedShellDetail 'write_ace_untrusted';throw 'Machine code path permits untrusted write'}
  }
}
Set-OwnedShellStage 'programfiles_parent'
Assert-MachineProtected ([IO.Path]::GetDirectoryName($base)) $false
Set-OwnedShellStage 'application_directory'
Assert-MachineProtected $base $Preflight.IsPresent
Set-OwnedShellStage 'fresh_directory'
if($Preflight -and -not $Existing -and (Test-Path -LiteralPath $base) -and @(Get-ChildItem -LiteralPath $base -Force).Count){throw 'Clean machine installation requires a fresh empty application directory'}
$dir=Join-Path (Join-Path $base 'shell-generations') $ShellGeneration
Set-OwnedShellStage 'generations_directory'
Assert-MachineProtected (Join-Path $base 'shell-generations') $Preflight.IsPresent
Set-OwnedShellStage 'generation_directory'
Assert-MachineProtected $dir $Preflight.IsPresent
if(-not $Preflight -and -not $Remove){
  Assert-MachineProtected (Join-Path $base 'Validate-ShellGeneration.ps1') $false
  & (Join-Path $base 'Validate-ShellGeneration.ps1') -InstallDirectory $base -Generation $ShellGeneration -ManifestPath (Join-Path $dir 'shell-generation.manifest') -Architecture $Architecture
  foreach($f in Get-ChildItem -LiteralPath $dir -Force){Assert-MachineProtected $f.FullName $false}
  foreach($name in @('CloudSyncDesktop.exe','cloudsync.exe','cloudsync-mount-helper.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll','register-shell-machine.ps1','Validate-ShellGeneration.ps1')){Assert-MachineProtected (Join-Path $base $name) $false}
  # Every root-level installed member must be protected; generation validation
  # already checks the exact digest of each root CRT listed in the manifest.
  foreach($member in Get-ChildItem -LiteralPath $base -Force){Assert-MachineProtected $member.FullName $false}
  foreach($line in [IO.File]::ReadAllLines((Join-Path $dir 'shell-generation.manifest'))){
    if($line.StartsWith('crt/')){$parts=$line.Split([char]9);if($parts.Count-ne4){throw 'Invalid CRT manifest row'};Assert-MachineProtected (Join-Path $base $parts[1]) $false}
  }
}
$verbs=@(
@{Name='Exclude';Id='c41ee697-c171-4b53-bc66-d48830897a41';Types=@('*','Directory')},
@{Name='Include';Id='c41ee697-c171-4b53-bc66-d48830897a42';Types=@('*','Directory')},
@{Name='History';Id='c41ee697-c171-4b53-bc66-d48830897a43';Types=@('*')},
@{Name='Mount';Id='c41ee697-c171-4b53-bc66-d48830897a44';Types=@('*','Directory')},
@{Name='Unmount';Id='c41ee697-c171-4b53-bc66-d48830897a45';Types=@('Drive','Directory')},
@{Name='Open';Id='c41ee697-c171-4b53-bc66-d48830897a46';Types=@('*','Directory','Drive')},
@{Name='Pin';Id='c41ee697-c171-4b53-bc66-d48830897a47';Types=@('Directory','Drive')})
$thumb='{c41ee697-c171-4b53-bc66-d48830897a50}'
Set-OwnedShellStage 'registry_open'
$machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$classes='Software\Classes'
$shortcutPaths=@((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'CloudSync.lnk'),(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)) 'CloudSync.lnk'))
$ownedShortcuts=@()
foreach($path in $shortcutPaths){
  Set-OwnedShellStage 'common_shortcut'
  try{$item=Get-Item -LiteralPath $path -Force -ErrorAction Stop}catch [System.Management.Automation.ItemNotFoundException]{continue}
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (-not $Existing -and -not $Remove)){throw 'Unexpected common CloudSync shortcut'}
  Assert-MachineProtected $path $false
  $shell=New-Object -ComObject WScript.Shell
  try{$link=$shell.CreateShortcut($path);try{if(-not [string]::Equals($link.TargetPath,(Join-Path $base 'CloudSyncDesktop.exe'),[StringComparison]::OrdinalIgnoreCase) -or $link.Arguments){throw 'Unknown common CloudSync shortcut target'};$ownedShortcuts+= $path}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)}
}
$allowedGenerations=@($ShellGeneration)
if($Existing -or $Remove){
    Set-OwnedShellStage 'existing_marker'
    $marker=$machine.OpenSubKey('Software\CloudSync\MachineInstallV1',$false)
    if(-not $marker){throw 'Existing machine marker missing'}
    try{
        $prior=$marker.GetValue('ShellGeneration');$pending=$marker.GetValue('PendingGeneration')
        if($prior -cnotmatch '^[0-9a-f]{64}$' -or ($pending -and $pending -cne $ShellGeneration)){throw 'Unknown machine generation marker'}
        $allowedGenerations=@($prior,$ShellGeneration)
    }finally{$marker.Dispose()}
}
function Get-Value([string]$Key,[string]$Name){
  $k=$machine.OpenSubKey($Key,$false);if(-not $k){return $null}
  try{return $k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$k.Dispose()}
}
function Assert-Shape([string]$Key,[string[]]$Values,[string[]]$Children){
  $k=$machine.OpenSubKey($Key,$false);if(-not $k){return}
  try{if($Preflight -and -not $Existing){throw "Machine COM/verb key already exists; clean install refuses unknown previous ownership"};foreach($v in $k.GetValueNames()){if($Values -notcontains $v){throw 'Unknown machine COM/verb value'}};foreach($c in $k.GetSubKeyNames()){if($Children -notcontains $c){throw 'Unknown machine COM/verb child'}}}finally{$k.Dispose()}
}
function Assert-Owned([string]$Value,[string]$Name){
  if(-not $Value){return}
  $full=[IO.Path]::GetFullPath($Value);$parent=[IO.Path]::GetDirectoryName($full);$gen=[IO.Path]::GetFileName($parent)
  if($gen -cnotmatch '^[0-9a-f]{64}$' -or $allowedGenerations -cnotcontains $gen -or -not [string]::Equals([IO.Path]::GetDirectoryName($parent),(Join-Path $base 'shell-generations'),[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -ine $Name){throw 'Existing machine COM registration not owned by this global install'}
  Assert-MachineProtected $parent $false;Assert-MachineProtected $full $false
  $manifest=Join-Path $parent 'shell-generation.manifest'
  Assert-MachineProtected $manifest $false
  if((Get-Item -LiteralPath $manifest).Length-gt65536 -or (Get-FileHash -LiteralPath $manifest).Hash-ne$gen){throw 'Existing owned generation manifest differs'}
  $rows=@([IO.File]::ReadAllLines($manifest)|Where-Object{$_.Split([char]9)[0] -ceq $Name})
  if($rows.Count-ne1){throw 'Existing registered DLL manifest row absent'}
  $parts=$rows[0].Split([char]9)
  if($parts.Count-ne4 -or $parts[1] -cne $Name -or $parts[2] -notmatch '^[1-9][0-9]{0,8}$' -or $parts[3] -cnotmatch '^[0-9a-f]{64}$' -or (Get-Item -LiteralPath $full).Length-ne[long]$parts[2] -or (Get-FileHash -LiteralPath $full).Hash-ne$parts[3]){throw 'Existing registered DLL bytes differ'}
  if($Remove -and $full -ine (Join-Path $dir $Name)){throw 'Another machine generation is registered'}
}
function Set-Value([string]$Key,[string]$Name,$Value,[Microsoft.Win32.RegistryValueKind]$Kind){
  $k=$machine.CreateSubKey($Key,$true);try{$k.SetValue($Name,$Value,$Kind)}finally{$k.Dispose()}
}
try{
  foreach($v in $verbs){
    $id='{'+$v.Id+'}';$class="$classes\CLSID\$id";$inproc="$class\InprocServer32"
    Set-OwnedShellStage 'verb_class'
    Assert-Shape $class @() @('InprocServer32')
    Set-OwnedShellStage 'verb_inproc'
    Assert-Shape $inproc @('','ThreadingModel') @()
    Set-OwnedShellStage 'verb_owned'
    Assert-Owned (Get-Value $inproc '') 'CloudSyncShell.dll'
    Set-OwnedShellStage 'verb_threading'
    $thread=Get-Value $inproc 'ThreadingModel';if($thread -and $thread -ine 'Apartment'){throw 'Unknown threading model'}
    foreach($type in $v.Types){
      $key="$classes\$type\shell\CloudSync.$($v.Name)"
      Set-OwnedShellStage 'verb_mapping'
      Assert-Shape $key @('ExplorerCommandHandler') @()
      $current=Get-Value $key 'ExplorerCommandHandler';if($current -and $current -ine $id){throw 'Unknown machine verb'}
    }
  }
  $class="$classes\CLSID\$thumb";$inproc="$class\InprocServer32"
  Set-OwnedShellStage 'thumbnail_class'
  Assert-Shape $class @('','DisableProcessIsolation') @('InprocServer32')
  Set-OwnedShellStage 'thumbnail_inproc'
  Assert-Shape $inproc @('','ThreadingModel') @()
  Set-OwnedShellStage 'thumbnail_owned'
  Assert-Owned (Get-Value $inproc '') 'CloudSyncThumbnail.dll'
  if($Preflight){return}
  if($Remove){
    foreach($v in $verbs){$id='{'+$v.Id+'}';foreach($type in $v.Types){$machine.DeleteSubKeyTree("$classes\$type\shell\CloudSync.$($v.Name)",$false)};$machine.DeleteSubKeyTree("$classes\CLSID\$id",$false)}
    $machine.DeleteSubKeyTree("$classes\CLSID\$thumb",$false)
    foreach($path in $ownedShortcuts){
      Assert-MachineProtected $path $false
      $shell=New-Object -ComObject WScript.Shell
      try{$link=$shell.CreateShortcut($path);try{if(-not [string]::Equals($link.TargetPath,(Join-Path $base 'CloudSyncDesktop.exe'),[StringComparison]::OrdinalIgnoreCase) -or $link.Arguments){throw 'Common shortcut changed before removal'}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)}
      Remove-Item -LiteralPath $path -ErrorAction Stop
    }
    return
  }
  foreach($v in $verbs){
    $id='{'+$v.Id+'}';$inproc="$classes\CLSID\$id\InprocServer32"
    Set-Value $inproc '' (Join-Path $dir 'CloudSyncShell.dll') String
    Set-Value $inproc 'ThreadingModel' 'Apartment' String
    foreach($type in $v.Types){Set-Value "$classes\$type\shell\CloudSync.$($v.Name)" 'ExplorerCommandHandler' $id String}
  }
  Set-Value "$classes\CLSID\$thumb" '' 'CloudSync Cloud Thumbnail Provider' String
  Set-Value "$classes\CLSID\$thumb\InprocServer32" '' (Join-Path $dir 'CloudSyncThumbnail.dll') String
  Set-Value "$classes\CLSID\$thumb\InprocServer32" 'ThreadingModel' 'Apartment' String
  # Register the machine class only. Never overwrite per-user thumbnail
  # associations or elevated HKCU, and do not set global provider ownership.
  Write-Output "MACHINE_SHELL_GENERATION_COMPLETE $ShellGeneration"
}catch{
  if(-not $Preflight -and -not $Remove){Write-Output "MACHINE_SHELL_PARTIAL_HOLD $ShellGeneration"}
  throw
}finally{$machine.Dispose()}
}catch{
 if($script:OwnedShellDiag){
   $marker='CS_SHELL_PREFLIGHT_FAILURE stage='+$script:OwnedShellStage+' detail='+$script:OwnedShellDetail
   if($script:OwnedShellStage -ceq 'programfiles_parent' -and $script:OwnedShellDetail -ceq 'acl_read'){
     $marker+=' cause='+$script:OwnedAclCause+' hr='+$script:OwnedAclHr
   }
   Write-Output $marker
 }
 throw
}
