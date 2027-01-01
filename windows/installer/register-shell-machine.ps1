param([Parameter(Mandatory=$true)][string]$InstallDirectory,
      [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ShellGeneration,
      [Parameter(Mandatory=$true)][ValidateSet('x64','arm64')][string]$Architecture,
      [switch]$Preflight,[switch]$Remove,[switch]$Existing,[switch]$StampOwnedShortcutIdentity)
$ErrorActionPreference='Stop'
if($StampOwnedShortcutIdentity -and ($Preflight -or $Remove)){throw 'Shortcut identity stamping is a distinct post-install action'}
. (Join-Path $PSScriptRoot 'InstallerBlake3.ps1')
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Machine install requires administrator'}
if($Preflight -or $Remove -or $StampOwnedShortcutIdentity){
  $active=@(Get-Process -Name 'CloudSyncDesktop','CloudSyncShellHost','cloudsync','cloudsync-mount-helper' -ErrorAction SilentlyContinue)
  if($active.Count){throw 'A CloudSync process is active; close CloudSync normally before machine maintenance'}
}
$base=[IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
$expected=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'CloudSync'
if(-not [string]::Equals($base,$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'Machine installation must use protected Program Files CloudSync directory'}
$trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$writeMask=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
function Assert-MachineProtected([string]$Path,[bool]$MayBeAbsent){
  try{$item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop}catch [Management.Automation.ItemNotFoundException]{if($MayBeAbsent){return};throw}
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected machine install path'}
  # The installer uses Windows PowerShell. Read the same owner/group/DACL
  # sections through the filesystem object, without a cmdlet/module dependency.
  # Do not switch readers on a permission/read failure; it remains fatal.
  if($item -isnot [IO.DirectoryInfo] -and $item -isnot [IO.FileInfo]){throw 'Machine code path is not an ordinary filesystem item'}
  $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
  if($PSVersionTable.PSEdition -eq 'Desktop'){
    $acl=$item.GetAccessControl($sections)
  }elseif($PSVersionTable.PSEdition -eq 'Core'){
    $acl=[IO.FileSystemAclExtensions]::GetAccessControl($item,$sections)
  }else{throw 'Unsupported PowerShell edition for machine ACL read'}
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($trusted -notcontains $owner){throw 'Unexpected machine file owner'}
  foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($ace.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){continue}
    if($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly){continue}
    if(($ace.FileSystemRights -band $writeMask) -and $trusted -notcontains $ace.IdentityReference.Value){throw 'Machine code path permits untrusted write'}
  }
}
Assert-MachineProtected ([IO.Path]::GetDirectoryName($base)) $false
Assert-MachineProtected $base $Preflight.IsPresent
if($Preflight -and -not $Existing -and (Test-Path -LiteralPath $base) -and @(Get-ChildItem -LiteralPath $base -Force).Count){throw 'Clean machine installation requires a fresh empty application directory'}
$dir=Join-Path (Join-Path $base 'shell-generations') $ShellGeneration
Assert-MachineProtected (Join-Path $base 'shell-generations') $Preflight.IsPresent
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
$rootVerb=@{Key='CloudSync';Id='c41ee697-c171-4b53-bc66-d48830897a40';Types=@('*','Directory','Drive','lnkfile')}
$mappedExt='.clsy'
$mappedProgId='CloudSync.MappedFile'
$legacyVerbs=@(
@{Name='Exclude';Id='c41ee697-c171-4b53-bc66-d48830897a41';Types=@('*','Directory')},
@{Name='Include';Id='c41ee697-c171-4b53-bc66-d48830897a42';Types=@('*','Directory')},
@{Name='History';Id='c41ee697-c171-4b53-bc66-d48830897a43';Types=@('*')},
@{Name='Mount';Id='c41ee697-c171-4b53-bc66-d48830897a44';Types=@('*','Directory')},
@{Name='Unmount';Id='c41ee697-c171-4b53-bc66-d48830897a45';Types=@('Drive','Directory')},
@{Name='Open';Id='c41ee697-c171-4b53-bc66-d48830897a46';Types=@('*','Directory','Drive')},
@{Name='Pin';Id='c41ee697-c171-4b53-bc66-d48830897a47';Types=@('Directory','Drive')},
@{Name='ProcessorPolicy';Id='c41ee697-c171-4b53-bc66-d48830897a48';Types=@('*','Directory')})
$shellClasses=@(@{Id=$rootVerb.Id})+$legacyVerbs
$thumb='{c41ee697-c171-4b53-bc66-d48830897a50}'
$machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$classes='Software\Classes'
$shortcutPaths=@((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'CloudSync.lnk'),(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)) 'CloudSync.lnk'))
$ownedShortcuts=@()
foreach($path in $shortcutPaths){
  try{$item=Get-Item -LiteralPath $path -Force -ErrorAction Stop}catch [System.Management.Automation.ItemNotFoundException]{continue}
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (-not $Existing -and -not $Remove -and -not $StampOwnedShortcutIdentity)){throw 'Unexpected common CloudSync shortcut'}
  Assert-MachineProtected $path $false
  $shell=New-Object -ComObject WScript.Shell
  try{$link=$shell.CreateShortcut($path);try{if(-not [string]::Equals($link.TargetPath,(Join-Path $base 'CloudSyncDesktop.exe'),[StringComparison]::OrdinalIgnoreCase) -or $link.Arguments){throw 'Unknown common CloudSync shortcut target'};$ownedShortcuts+= $path}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)}
}
if($StampOwnedShortcutIdentity){
  # Called only after normal VerifyMachineRoot/VerifyShellGeneration and
  # ConfigureMachineShell, and after CreateShellLink. The protected, fixed
  # common shortcut paths and exact target/empty arguments were checked above.
  # Never touch a user's taskbar pin or overwrite a different explicit AppID.
  $source=@'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class CsOwnedShortcutAppId {
    [StructLayout(LayoutKind.Sequential)] struct Key { public Guid fmtid; public uint pid; }
    // PROPVARIANT's largest union member is 16 bytes on the supported x64/ARM64
    // installer, beginning at offset 8. Use the full layout for GetValue.
    [StructLayout(LayoutKind.Explicit, Size=24)] struct Variant {
        [FieldOffset(0)] public ushort vt;
        [FieldOffset(8)] public IntPtr str;
    }
    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface Store {
        [PreserveSig] int GetCount(out uint count);
        [PreserveSig] int GetAt(uint index, out Key key);
        [PreserveSig] int GetValue(ref Key key, out Variant value);
        [PreserveSig] int SetValue(ref Key key, ref Variant value);
        [PreserveSig] int Commit();
    }
    [DllImport("ole32.dll")] static extern int PropVariantClear(ref Variant v);
    static Key AppId() { return new Key {fmtid=new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),pid=5}; }
    static object Open(string path,uint mode) {
        object link=Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("00021401-0000-0000-C000-000000000046")));
        try { ((IPersistFile)link).Load(path,(int)mode); return link; }
        catch { Marshal.FinalReleaseComObject(link); throw; }
    }
    static string Read(Store store) {
        Key key=AppId(); Variant value;
        Marshal.ThrowExceptionForHR(store.GetValue(ref key,out value));
        try {
            if(value.vt==0 || value.vt==1) return null;
            if(value.vt!=31 || value.str==IntPtr.Zero) throw new InvalidOperationException("Unexpected shortcut AppUserModelID type");
            return Marshal.PtrToStringUni(value.str);
        } finally { PropVariantClear(ref value); }
    }
    public static string ReadAppId(string path) {
        object link=Open(path,0); try { return Read((Store)link); } finally { Marshal.FinalReleaseComObject(link); }
    }
    public static void Stamp(string path) {
        const string expected="CloudSync.Desktop";
        object link=Open(path,2);
        try {
            Store store=(Store)link; string old=Read(store);
            if(old==expected) return;
            if(!String.IsNullOrEmpty(old)) throw new InvalidOperationException("Different explicit AppUserModelID; leave shortcut unchanged");
            Key key=AppId(); Variant value=new Variant {vt=31,str=Marshal.StringToCoTaskMemUni(expected)};
            try { Marshal.ThrowExceptionForHR(store.SetValue(ref key,ref value)); }
            finally { PropVariantClear(ref value); }
            Marshal.ThrowExceptionForHR(store.Commit());
            ((IPersistFile)link).Save(path,true);
        } finally { Marshal.FinalReleaseComObject(link); }
        if(ReadAppId(path)!=expected) throw new InvalidOperationException("Shortcut AppUserModelID readback mismatch");
    }
}
'@
  Add-Type -TypeDefinition $source -ErrorAction Stop
  foreach($path in $ownedShortcuts){
    Assert-MachineProtected $path $false
    [CsOwnedShortcutAppId]::Stamp($path)
  }
  $machine.Dispose()
  return
}
$allowedGenerations=@($ShellGeneration)
$finalizerResidue=$false
if($Existing -or $Remove){
    $marker=$machine.OpenSubKey('Software\CloudSync\MachineInstallV1',$false)
    if(-not $marker){throw 'Existing machine marker missing'}
    try{
        $names=@($marker.GetValueNames())
        $hasActive=$names -ccontains 'InstallDirectory'
        $hasCurrent=$names -ccontains 'ShellGeneration'
        $hasPending=$names -ccontains 'PendingGeneration'
        $hasRemoval=$names -ccontains 'RemovalGeneration'
        $prior=if($hasCurrent){$marker.GetValue('ShellGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
        $pending=if($hasPending){$marker.GetValue('PendingGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
        $removal=if($hasRemoval){$marker.GetValue('RemovalGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
        if(-not $hasCurrent -or $prior -cnotmatch '^[0-9a-f]{64}$' -or ($hasPending -and $pending -cne $ShellGeneration)){throw 'Unknown machine generation marker'}
        if($hasRemoval -and $removal -cnotmatch '^[0-9a-f]{64}$'){throw 'Unknown machine removal generation marker'}
        if(-not $Remove){
            if($hasRemoval -or ($Preflight -and $hasPending -and -not (Test-Path -LiteralPath $base))){
                $unins=$machine.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1',$false)
                if($unins){$unins.Dispose()}
                if($Preflight -and -not $hasActive -and (-not $hasPending -or $pending -ceq $ShellGeneration) -and (-not $hasRemoval -or $removal -ceq $prior) -and -not (Test-Path -LiteralPath $base) -and -not $ownedShortcuts.Count -and -not $unins){
                    $finalizerResidue=$true
                }else{
                    throw 'Machine removal intent is active; refusing shell setup or upgrade'
                }
            }
        }else{
            if($prior -cne $ShellGeneration -or $hasPending){throw 'Machine shell removal requires matching generation without pending upgrade'}
            if($hasRemoval -and $removal -cne $ShellGeneration){throw 'Foreign machine removal generation'}
            if($Preflight){
                if(-not $hasActive -and -not $hasRemoval){throw 'Legacy inactive machine state cannot authorize shell removal preflight'}
            }else{
                if($hasActive -or -not $hasRemoval -or $removal -cne $ShellGeneration){throw 'Machine shell removal requires committed CLOSED_INTENT state'}
            }
        }
        $allowedGenerations=if($finalizerResidue){@($ShellGeneration)}else{@($prior,$ShellGeneration)}
    }finally{$marker.Dispose()}
}
function Get-Value([string]$Key,[string]$Name){
  $k=$machine.OpenSubKey($Key,$false);if(-not $k){return $null}
  try{return $k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$k.Dispose()}
}
function Assert-Shape([string]$Key,[string[]]$Values,[string[]]$Children){
  $k=$machine.OpenSubKey($Key,$false);if(-not $k){return}
  try{if($Preflight -and (-not $Existing -or $finalizerResidue)){throw "Machine COM/verb key already exists; clean install refuses unknown previous ownership"};foreach($v in $k.GetValueNames()){if($Values -notcontains $v){throw 'Unknown machine COM/verb value'}};foreach($c in $k.GetSubKeyNames()){if($Children -notcontains $c){throw 'Unknown machine COM/verb child'}}}finally{$k.Dispose()}
}
function Assert-Owned([string]$Value,[string]$Name){
  if(-not $Value){return}
  $full=[IO.Path]::GetFullPath($Value);$parent=[IO.Path]::GetDirectoryName($full);$gen=[IO.Path]::GetFileName($parent)
  if($gen -cnotmatch '^[0-9a-f]{64}$' -or $allowedGenerations -cnotcontains $gen -or -not [string]::Equals([IO.Path]::GetDirectoryName($parent),(Join-Path $base 'shell-generations'),[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -ine $Name){throw 'Existing machine COM registration not owned by this global install'}
  Assert-MachineProtected $parent $false;Assert-MachineProtected $full $false
  $manifest=Join-Path $parent 'shell-generation.manifest'
  Assert-MachineProtected $manifest $false
  $legacy=Test-LegacyGeneration $manifest
  if((Get-Item -LiteralPath $manifest).Length-gt65536 -or (Get-OwnedGenerationHash $manifest $legacy)-ne$gen){throw 'Existing owned generation manifest differs'}
  $rows=@([IO.File]::ReadAllLines($manifest)|Where-Object{$_.Split([char]9)[0] -ceq $Name})
  if($rows.Count-ne1){throw 'Existing registered DLL manifest row absent'}
  $parts=$rows[0].Split([char]9)
  if($parts.Count-ne4 -or $parts[1] -cne $Name -or $parts[2] -notmatch '^[1-9][0-9]{0,8}$' -or $parts[3] -cnotmatch '^[0-9a-f]{64}$' -or (Get-Item -LiteralPath $full).Length-ne[long]$parts[2] -or (Get-OwnedGenerationHash $full $legacy)-ne$parts[3]){throw 'Existing registered DLL bytes differ'}
  if($Remove -and $full -ine (Join-Path $dir $Name)){throw 'Another machine generation is registered'}
}
function Set-Value([string]$Key,[string]$Name,$Value,[Microsoft.Win32.RegistryValueKind]$Kind){
  $k=$machine.CreateSubKey($Key,$true);try{$k.SetValue($Name,$Value,$Kind)}finally{$k.Dispose()}
}
try{
  $rootId='{'+$rootVerb.Id+'}'
  foreach($sc in $shellClasses){
    $id='{'+$sc.Id+'}';$class="$classes\CLSID\$id";$inproc="$class\InprocServer32"
    Assert-Shape $class @() @('InprocServer32')
    Assert-Shape $inproc @('','ThreadingModel') @()
    Assert-Owned (Get-Value $inproc '') 'CloudSyncShell.dll'
    $thread=Get-Value $inproc 'ThreadingModel';if($thread -and $thread -ine 'Apartment'){throw 'Unknown threading model'}
  }
  foreach($type in $rootVerb.Types){
    $key="$classes\$type\shell\$($rootVerb.Key)"
    Assert-Shape $key @('ExplorerCommandHandler','MultiSelectModel') @()
    $current=Get-Value $key 'ExplorerCommandHandler';if($current -and $current -ine $rootId){throw 'Unknown machine verb'}
    $msm=Get-Value $key 'MultiSelectModel';if($msm -and $msm -ine 'Player'){throw 'Unknown machine MultiSelectModel'}
  }
  foreach($v in $legacyVerbs){
    $id='{'+$v.Id+'}'
    foreach($type in $v.Types){
      $key="$classes\$type\shell\CloudSync.$($v.Name)"
      Assert-Shape $key @('ExplorerCommandHandler') @()
      $current=Get-Value $key 'ExplorerCommandHandler';if($current -and $current -ine $id){throw 'Unknown machine verb'}
    }
  }
  $class="$classes\CLSID\$thumb";$inproc="$class\InprocServer32"
  Assert-Shape $class @('','DisableProcessIsolation') @('InprocServer32')
  Assert-Shape $inproc @('','ThreadingModel') @()
  Assert-Owned (Get-Value $inproc '') 'CloudSyncThumbnail.dll'
  $existingMappedExt=Get-Value "$classes\$mappedExt" ''
  $existingMappedProg=Get-Value "$classes\$mappedProgId" ''
  if($Preflight -and (-not $Existing -or $finalizerResidue)){
    if($existingMappedProg){throw 'Machine mapped file ProgID already exists; clean install refuses unknown previous ownership'}
    if($existingMappedExt -and $existingMappedExt -ieq $mappedProgId){throw 'Machine .clsy association already points to CloudSync; clean install refuses unknown previous ownership'}
  }
  if($Preflight){return}
  if($Remove){
    foreach($type in $rootVerb.Types){$machine.DeleteSubKeyTree("$classes\$type\shell\$($rootVerb.Key)",$false)}
    foreach($v in $legacyVerbs){foreach($type in $v.Types){$machine.DeleteSubKeyTree("$classes\$type\shell\CloudSync.$($v.Name)",$false)}}
    foreach($sc in $shellClasses){$id='{'+$sc.Id+'}';$machine.DeleteSubKeyTree("$classes\CLSID\$id",$false)}
    $machine.DeleteSubKeyTree("$classes\CLSID\$thumb",$false)
    if($existingMappedExt -ieq $mappedProgId){$machine.DeleteSubKeyTree("$classes\$mappedExt",$false)}
    $machine.DeleteSubKeyTree("$classes\$mappedProgId",$false)
    foreach($path in $ownedShortcuts){
      Assert-MachineProtected $path $false
      $shell=New-Object -ComObject WScript.Shell
      try{$link=$shell.CreateShortcut($path);try{if(-not [string]::Equals($link.TargetPath,(Join-Path $base 'CloudSyncDesktop.exe'),[StringComparison]::OrdinalIgnoreCase) -or $link.Arguments){throw 'Common shortcut changed before removal'}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)}
      Remove-Item -LiteralPath $path -ErrorAction Stop
    }
    return
  }
  foreach($sc in $shellClasses){
    $id='{'+$sc.Id+'}';$inproc="$classes\CLSID\$id\InprocServer32"
    Set-Value $inproc '' (Join-Path $dir 'CloudSyncShell.dll') String
    Set-Value $inproc 'ThreadingModel' 'Apartment' String
  }
  foreach($v in $legacyVerbs){foreach($type in $v.Types){$machine.DeleteSubKeyTree("$classes\$type\shell\CloudSync.$($v.Name)",$false)}}
  foreach($type in $rootVerb.Types){
    Set-Value "$classes\$type\shell\$($rootVerb.Key)" 'ExplorerCommandHandler' $rootId String
    Set-Value "$classes\$type\shell\$($rootVerb.Key)" 'MultiSelectModel' 'Player' String
  }
  Set-Value "$classes\CLSID\$thumb" '' 'CloudSync Cloud Thumbnail Provider' String
  Set-Value "$classes\CLSID\$thumb" 'DisableProcessIsolation' 1 DWord
  Set-Value "$classes\CLSID\$thumb\InprocServer32" '' (Join-Path $dir 'CloudSyncThumbnail.dll') String
  Set-Value "$classes\CLSID\$thumb\InprocServer32" 'ThreadingModel' 'Apartment' String
  $desktopExe=Join-Path $base 'CloudSyncDesktop.exe'
  Set-Value "$classes\$mappedProgId" '' 'CloudSync Mapped File' String
  Set-Value "$classes\$mappedProgId\DefaultIcon" '' ($desktopExe+',0') String
  Set-Value "$classes\$mappedProgId\shell\open" '' 'Restore extension with CloudSync' String
  Set-Value "$classes\$mappedProgId\shell\open\command" '' ('"'+$desktopExe+'" --restore-mapped-file "%1"') String
  if(-not $existingMappedExt -or $existingMappedExt -ieq $mappedProgId){
    Set-Value "$classes\$mappedExt" '' $mappedProgId String
  }
  # Register the machine class only. Never overwrite per-user thumbnail
  # associations or elevated HKCU, and do not set global provider ownership.
  Write-Output "MACHINE_SHELL_GENERATION_COMPLETE $ShellGeneration"
}catch{
  if(-not $Preflight -and -not $Remove){Write-Output "MACHINE_SHELL_PARTIAL_HOLD $ShellGeneration"}
  throw
}finally{$machine.Dispose()}
