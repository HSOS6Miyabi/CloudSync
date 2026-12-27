param([Parameter(Mandatory=$true)][string]$InstallDirectory,[Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Generation,[ValidateSet('Probe','BeginUpgrade','Complete','BeginRemove','FinishRemove')][string]$Mode='Probe')
$ErrorActionPreference='Stop'
$admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$users=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Machine registration provisioning requires administrator'}
$install=[IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
$expected=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'CloudSync'
if(-not [string]::Equals($install,$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'Machine install location mismatch'}
$data=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$parent=Join-Path $data 'CloudSync';$base=Join-Path $parent 'MachineRegistrationV1';$lock=Join-Path $base 'admission.lock'
function Assert-Absent([string]$Path){try{$null=Get-Item -LiteralPath $Path -Force -ErrorAction Stop;throw 'Machine registration path already exists; refusing unqualified reuse'}catch [System.Management.Automation.ItemNotFoundException]{return}}
function Assert-Ordinary([string]$Path,[bool]$Directory){
 $i=Get-Item -LiteralPath $Path -Force
 if($i.PSIsContainer-ne$Directory -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Machine registration path redirected or wrong type'}
 return $i
}
function New-FileAcl([bool]$Directory,[int]$UserMask){
 if($Directory){$a=[Security.AccessControl.DirectorySecurity]::new()}else{$a=[Security.AccessControl.FileSecurity]::new()}
 $a.SetOwner($admin);$a.SetAccessRuleProtection($true,$false)
 foreach($entry in @(@($system,0x1f01ff),@($admin,0x1f01ff),@($users,$UserMask))){
  $r=[Security.AccessControl.FileSystemAccessRule]::new($entry[0],[Security.AccessControl.FileSystemRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
  $a.AddAccessRule($r)
 }
 return $a
}
# Installer Windows PowerShell may not resolve Get-FileHash. Use the same
# literal read-only file stream and SHA256 bytes, never retry or import a module.
function Get-MachineRegistrationFileSha256([string]$Path){
  $stream=[IO.File]::OpenRead($Path)
  try {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
    finally { $sha.Dispose() }
  } finally { $stream.Dispose() }
}
function Assert-FileAcl([string]$Path,[int]$UserMask){
 # Windows PowerShell may not resolve the ACL cmdlet under installer launch.
 # Read the same owner/group/DACL directly from an ordinary filesystem item.
 # No alternative reader is attempted on failure.
 $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item -isnot [IO.DirectoryInfo] -and $item -isnot [IO.FileInfo])){throw 'Machine registration ACL path redirected or not ordinary'}
 $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
 if($PSVersionTable.PSEdition -eq 'Desktop'){
  $a=$item.GetAccessControl($sections)
 }elseif($PSVersionTable.PSEdition -eq 'Core'){
  $a=[IO.FileSystemAclExtensions]::GetAccessControl($item,$sections)
 }else{throw 'Unsupported PowerShell edition for machine registration ACL read'}
 if(-not $a.AreAccessRulesProtected -or @($admin.Value,$system.Value) -notcontains $a.GetOwner([Security.Principal.SecurityIdentifier]).Value){throw 'Machine registration ACL owner/protection mismatch'}
 $rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($rules.Count-ne3){throw 'Machine registration ACL count mismatch'}
 $seen=@{}
 foreach($r in $rules){
  $sid=$r.IdentityReference.Value
  if($seen.ContainsKey($sid) -or $r.IsInherited -or $r.InheritanceFlags -ne 'None' -or $r.PropagationFlags -ne 'None' -or $r.AccessControlType -ne 'Allow'){throw 'Machine registration ACL shape mismatch'}
  $seen[$sid]=$true
  $rights=if($sid -eq $users.Value){$UserMask}elseif(@($admin.Value,$system.Value)-contains$sid){0x1f01ff}else{throw 'Unexpected machine ACL principal'}
  if([int]$r.FileSystemRights-ne$rights){throw 'Machine registration ACL rights mismatch'}
 }
}
function Remove-QualifiedEmptyMachineOwners {
 # Caller has already retained the exact installer exclusive admission byte lock and
 # completed native census. This is machine witness metadata, never a user profile.
 $entries=@(Get-ChildItem -LiteralPath $base -Force)
 $owners=@($entries|Where-Object {$_.Name -cne 'admission.lock'})
 if($owners.Count -gt 1024){throw 'Too many machine witness owners; preserve store'}
 if(-not $owners.Count){return 0}
 foreach($item in $owners){
  if(-not $item.PSIsContainer -or ($item.Attributes-band[IO.FileAttributes]::ReparsePoint) -or $item.Name-cnotmatch '^S-1-[0-9]+(?:-[0-9]+){1,15}$'){throw 'Unqualified machine witness directory; preserve store'}
  try{$sid=[Security.Principal.SecurityIdentifier]::new($item.Name)}catch{throw 'Invalid machine witness owner SID; preserve store'}
  if($sid.Value-cne$item.Name -or @($admin.Value,$system.Value)-contains$sid.Value){throw 'Unqualified machine witness owner; preserve store'}
 }
 Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
public static class CSMachineEmptyWitness {
 [StructLayout(LayoutKind.Sequential)] struct Overlapped { public IntPtr Internal,InternalHigh; public uint Offset,OffsetHigh; public IntPtr Event; }
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string p,uint a,uint sh,IntPtr sa,uint disp,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out] byte[] data,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder s,uint cap,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,ref byte data,uint size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool LockFileEx(SafeFileHandle h,uint flags,uint reserved,uint low,uint high,ref Overlapped o);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UnlockFileEx(SafeFileHandle h,uint reserved,uint low,uint high,ref Overlapped o);
 [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h,int type,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
 [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
 static Exception Hold(){return new IOException("Machine witness physical or ACL qualification failed; preserve store");}
 static SafeFileHandle Open(string p,uint access,uint flags){var h=CreateFileW(p,access,3,IntPtr.Zero,3,flags,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw Hold();}return h;}
 static byte[] Info(SafeFileHandle h,int cls,int size){var a=new byte[size];if(!GetFileInformationByHandleEx(h,cls,a,(uint)size))throw Hold();return a;}
 static byte[] Identity(SafeFileHandle h){var id=Info(h,18,24);bool nonzero=false;for(int n=8;n<id.Length;n++)if(id[n]!=0){nonzero=true;break;}if(!nonzero)throw Hold();return id;} static void Same(byte[] a,byte[] b){if(a.Length!=b.Length)throw Hold();for(int n=0;n<a.Length;n++)if(a[n]!=b[n])throw Hold();}
 static void Physical(SafeFileHandle h,string p,bool directory){uint attr=BitConverter.ToUInt32(Info(h,9,8),0);if(((attr&16)!=0)!=directory||(attr&(0x400u|0x1000u|0x40000u|0x400000u))!=0)throw Hold();var s=new StringBuilder(32768);uint n=GetFinalPathNameByHandleW(h,s,(uint)s.Capacity,0);if(n==0||n>=s.Capacity||!String.Equals(s.ToString(),@"\\?\"+Path.GetFullPath(p),StringComparison.OrdinalIgnoreCase))throw Hold();}
 static byte[] ACL(SafeFileHandle h,SecurityIdentifier expected){IntPtr owner,group,dacl,sacl,sd;uint rc=GetSecurityInfo(h,1,5,out owner,out group,out dacl,out sacl,out sd);if(rc!=0||sd==IntPtr.Zero)throw Hold();try{uint n=GetSecurityDescriptorLength(sd);if(n<20||n>65536)throw Hold();var raw=new byte[(int)n];Marshal.Copy(sd,raw,0,(int)n);var r=new RawSecurityDescriptor(raw,0);if(r.Owner==null||!r.Owner.Equals(expected)||(r.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||r.DiscretionaryAcl==null||r.DiscretionaryAcl.Count!=3)throw Hold();bool own=false,sys=false,adm=false;foreach(GenericAce ga in r.DiscretionaryAcl){var a=ga as CommonAce;if(a==null||a.IsCallback||a.AceQualifier!=AceQualifier.AccessAllowed||a.AceFlags!=(AceFlags.ObjectInherit|AceFlags.ContainerInherit)||a.AccessMask!=0x1f01ff)throw Hold();var v=a.SecurityIdentifier.Value;if(a.SecurityIdentifier.Equals(expected)){if(own)throw Hold();own=true;}else if(v=="S-1-5-18"){if(sys)throw Hold();sys=true;}else if(v=="S-1-5-32-544"){if(adm)throw Hold();adm=true;}else throw Hold();}if(!own||!sys||!adm)throw Hold();return raw;}finally{LocalFree(sd);}}
 static void Empty(string p){using(var e=Directory.EnumerateFileSystemEntries(p).GetEnumerator()){if(e.MoveNext())throw Hold();}}
 public static void RequireExclusive(string p){using(var h=Open(p,0xc0000000u,0x200000u)){Physical(h,p,false);var a=Identity(h);var o=new Overlapped();if(LockFileEx(h,1,0,1,0,ref o)){UnlockFileEx(h,0,1,0,ref o);throw Hold();}if(Marshal.GetLastWin32Error()!=33)throw Hold();Same(a,Identity(h));}}
 public static string QualifyOrDelete(string p,string sid,bool remove,string expectedId){var expected=new SecurityIdentifier(sid);if(!String.Equals(Path.GetFileName(p),expected.Value,StringComparison.Ordinal)||sid=="S-1-5-18"||sid=="S-1-5-32-544")throw Hold();using(var h=Open(p,0x00030081u,0x02200000u)){Physical(h,p,true);var id=Identity(h);string idText=Convert.ToBase64String(id);if(remove&&!String.Equals(idText,expectedId,StringComparison.Ordinal))throw Hold();var acl=ACL(h,expected);Empty(p);Physical(h,p,true);Same(id,Identity(h));Same(acl,ACL(h,expected));if(remove){byte yes=1;if(!SetFileInformationByHandle(h,4,ref yes,1))throw Hold();}return idText;}}
}
"@
 [CSMachineEmptyWitness]::RequireExclusive($lock)
 $ids=@{};foreach($item in $owners){$id=[CSMachineEmptyWitness]::QualifyOrDelete($item.FullName,$item.Name,$false,$null);if($ids.Values -ccontains $id){throw 'Duplicate physical witness identity; preserve store'};$ids.Add($item.Name,$id)}
 $removed=0
 foreach($item in $owners){[CSMachineEmptyWitness]::RequireExclusive($lock);$null=[CSMachineEmptyWitness]::QualifyOrDelete($item.FullName,$item.Name,$true,$ids[$item.Name]);$removed++}
 $left=@(Get-ChildItem -LiteralPath $base -Force)
 if($left.Count-ne1-or$left[0].Name-cne'admission.lock'){throw 'Machine witness cleanup incomplete; preserve remaining store'}
 return $removed
}
function New-RegAcl {
 $a=[Security.AccessControl.RegistrySecurity]::new()
 $a.SetOwner($admin);$a.SetAccessRuleProtection($true,$false)
 foreach($entry in @(@($system,0xf003f),@($admin,0xf003f),@($users,0x20019))){
  $a.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($entry[0],[Security.AccessControl.RegistryRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
 }
 return $a
}
function Assert-RegAcl($key){
 $a=$key.GetAccessControl()
 if(-not $a.AreAccessRulesProtected -or @($admin.Value,$system.Value)-notcontains$a.GetOwner([Security.Principal.SecurityIdentifier]).Value){throw 'Machine marker ACL owner/protection mismatch'}
 $rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($rules.Count-ne3){throw 'Machine marker ACL count mismatch'}
 $seen=@{}
 foreach($r in $rules){
  $sid=$r.IdentityReference.Value
  if($seen.ContainsKey($sid) -or $r.IsInherited -or $r.InheritanceFlags-ne'None' -or $r.PropagationFlags-ne'None' -or $r.AccessControlType-ne'Allow'){throw 'Machine marker ACL shape mismatch'}
  $seen[$sid]=$true
  $rights=if($sid -eq $users.Value){0x20019}elseif(@($admin.Value,$system.Value)-contains$sid){0xf003f}else{throw 'Unexpected machine marker principal'}
  if([int]$r.RegistryRights-ne$rights){throw 'Machine marker ACL rights mismatch'}
 }
}
$null=Assert-Ordinary $data $true
$reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
try{
 $existing=$reg.OpenSubKey('Software\CloudSync',$false)
 if($existing){
  try{
   Assert-RegAcl $existing
   $marker=$reg.OpenSubKey('Software\CloudSync\MachineInstallV1',($Mode -ne 'Probe'))
   if(-not $marker){throw 'Incomplete machine registration marker; refusing unknown reuse'}
   try{
    Assert-RegAcl $marker
    if($marker.SubKeyCount-ne0){throw 'Unexpected marker child'}
    foreach($key in $marker.GetValueNames()){if($key -notin @('InstallDirectory','ShellGeneration','PendingGeneration')){throw 'Unknown machine marker value'};if($marker.GetValueKind($key)-ne[Microsoft.Win32.RegistryValueKind]::String){throw 'Machine marker value type mismatch'}}
    $active=$marker.GetValue('InstallDirectory');$current=$marker.GetValue('ShellGeneration');$pending=$marker.GetValue('PendingGeneration')
    if($current -cnotmatch '^[0-9a-f]{64}$' -or ($pending -and $pending -cnotmatch '^[0-9a-f]{64}$')){throw 'Machine generation marker invalid'}
    if($active -and $active -cne $install){throw 'Machine marker path mismatch'}
    if($pending -and $pending -cne $Generation){throw 'Different pending machine upgrade; refusing overwrite'}
    if(-not $active -and -not $pending -and $current -cne $Generation){throw 'Unqualified partial machine setup'}
    $null=Assert-Ordinary $parent $true;Assert-FileAcl $parent 0x1200a9
    $null=Assert-Ordinary $base $true;Assert-FileAcl $base 0x1200ad
    $i=Assert-Ordinary $lock $false;if($i.Length-ne0){throw 'Admission lock not empty'};Assert-FileAcl $lock 0x12019f
    if($Mode -eq 'FinishRemove'){
      if($active -or $pending -or $current -cne $Generation){throw 'Machine removal state mismatch'}
      if($existing.ValueCount-ne0 -or $existing.SubKeyCount-ne1 -or $existing.GetSubKeyNames()[0] -cne 'MachineInstallV1'){throw 'Unexpected machine registry parent content'}
      $contents=@(Get-ChildItem -LiteralPath $base -Force)
      if($contents.Count-ne1 -or $contents[0].Name-cne'admission.lock' -or $contents[0].PSIsContainer -or ($contents[0].Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Machine owner markers or unknown store entries remain'}
      $parentContents=@(Get-ChildItem -LiteralPath $parent -Force)
      if($parentContents.Count-ne1 -or $parentContents[0].Name-cne'MachineRegistrationV1' -or -not $parentContents[0].PSIsContainer -or ($parentContents[0].Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected machine store parent entries'}
      # Installer has already completed binary removal and released its
      # exclusive lock. InstallDirectory is absent, so new machine admission
      # remains closed. Remove exact owned empty machine state only.
      [IO.File]::Delete($lock)
      [IO.Directory]::Delete($base,$false)
      [IO.Directory]::Delete($parent,$false)
      $marker.Dispose();$marker=$null
      $regWritable=$reg.OpenSubKey('Software\CloudSync',$true)
      try{$regWritable.DeleteSubKey('MachineInstallV1',$true);if($regWritable.ValueCount-ne0 -or $regWritable.SubKeyCount-ne0){throw 'Machine registry parent no longer empty'}}finally{$regWritable.Dispose()}
      $existing.Dispose();$existing=$null
      $reg.DeleteSubKey('Software\CloudSync',$true)
      Write-Output 'MACHINE_REGISTRATION_REMOVED';return
    }
    $old=Join-Path (Join-Path $install 'shell-generations') $current
    $null=Assert-Ordinary $old $true
    $manifest=Get-Item -LiteralPath (Join-Path $old 'shell-generation.manifest') -Force
    if($manifest.PSIsContainer -or ($manifest.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-MachineRegistrationFileSha256 $manifest.FullName)-ne$current){throw 'Owned machine generation manifest missing or changed'}
    if($Mode -eq 'Probe'){Write-Output 'MACHINE_EXISTING_OWNED';return}
    # BeginUpgrade/BeginRemove require caller-retained exclusive admission lock.
    if($Mode -eq 'BeginUpgrade'){
      $marker.SetValue('PendingGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String)
      if($active){$marker.DeleteValue('InstallDirectory',$false)}
      $marker.Flush();Write-Output 'MACHINE_MAINTENANCE_HOLD';return
    }
    if($Mode -eq 'BeginRemove'){
      if(-not $active -or $pending -or $current -cne $Generation){throw 'Machine removal requires complete current generation'}
      $removed=Remove-QualifiedEmptyMachineOwners
      Write-Output ('MACHINE_EMPTY_OWNER_DIRS_REMOVED '+$removed)
      $marker.DeleteValue('InstallDirectory',$false);$marker.Flush();Write-Output 'MACHINE_REMOVAL_HOLD';return
    }
    if($active -or ($pending -and $pending -cne $Generation)){throw 'Upgrade marker not in maintenance'}
    $new=Join-Path (Join-Path $install 'shell-generations') $Generation
    $newManifest=Get-Item -LiteralPath (Join-Path $new 'shell-generation.manifest') -Force
    if($newManifest.PSIsContainer -or ($newManifest.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-MachineRegistrationFileSha256 $newManifest.FullName)-ne$Generation){throw 'Target generation manifest mismatch'}
    $marker.SetValue('ShellGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String)
    $marker.DeleteValue('PendingGeneration',$false)
    $marker.SetValue('InstallDirectory',$install,[Microsoft.Win32.RegistryValueKind]::String)
    $marker.Flush();Write-Output 'MACHINE_REGISTRATION_ADMISSION_READY';return
   }finally{if($marker){$marker.Dispose()}}
  }finally{if($existing){$existing.Dispose()}}
 }
 Assert-Absent $parent
 if($Mode -eq 'Probe'){Write-Output 'MACHINE_FRESH';return}
 if($Mode -ne 'Complete'){throw 'No existing complete machine install'}
 $null=Assert-Ordinary $install $true
 # Create directly with protected ACL, never create then broaden an inherited DACL.
 $null=[IO.Directory]::CreateDirectory($parent,(New-FileAcl $true 0x1200a9))
 $null=Assert-Ordinary $parent $true;Assert-FileAcl $parent 0x1200a9
 if(@(Get-ChildItem -LiteralPath $parent -Force).Count){throw 'Unexpected machine registration parent content'}
 $null=[IO.Directory]::CreateDirectory($base,(New-FileAcl $true 0x1200ad))
 $null=Assert-Ordinary $base $true;Assert-FileAcl $base 0x1200ad
 if(@(Get-ChildItem -LiteralPath $base -Force).Count){throw 'Unexpected machine registration base content'}
 $f=[IO.FileStream]::new($lock,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,(New-FileAcl $false 0x12019f))
 try{$f.Flush($true)}finally{$f.Dispose()}
 $i=Assert-Ordinary $lock $false;if($i.Length-ne0){throw 'Admission lock is not empty'};Assert-FileAcl $lock 0x12019f
 if(@(Get-ChildItem -LiteralPath $base -Force).Count-ne1){throw 'Unexpected machine registration base content'}
 $owner=$reg.CreateSubKey('Software\CloudSync',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,[Microsoft.Win32.RegistryOptions]::None,(New-RegAcl))
 try{
  Assert-RegAcl $owner
  if($owner.SubKeyCount-ne0 -or $owner.ValueCount-ne0){throw 'Unexpected machine registration key content'}
  $marker=$owner.CreateSubKey('MachineInstallV1',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,[Microsoft.Win32.RegistryOptions]::None,(New-RegAcl))
  try{
   Assert-RegAcl $marker
   if($marker.ValueCount-ne0 -or $marker.SubKeyCount-ne0){throw 'Unexpected machine marker content'}
   # Publish the exact installed directory only after all durable state exists.
   $marker.SetValue('ShellGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String)
   $marker.SetValue('InstallDirectory',$install,[Microsoft.Win32.RegistryValueKind]::String)
   $marker.Flush()
   if($marker.GetValue('InstallDirectory')-cne$install -or $marker.GetValueKind('InstallDirectory')-ne[Microsoft.Win32.RegistryValueKind]::String){throw 'Machine marker readback failed'}
  }finally{$marker.Dispose()}
 }finally{$owner.Dispose()}
 Write-Output 'MACHINE_REGISTRATION_ADMISSION_READY'
}finally{$reg.Dispose()}