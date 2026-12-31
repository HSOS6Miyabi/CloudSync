param([Parameter(Mandatory=$true)][string]$InstallDirectory,[Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Generation,[ValidateSet('Probe','BeginUpgrade','RetireFinalizerResidue','Complete','ProbeRemove','PrepareRemove','BeginRemove','CleanEmptyOwners','FinishRemove')][string]$Mode='Probe',[string]$SelectionSettingsReceiptPath,[string]$SelectionSettingsReceiptSHA,[string]$SelectionSettingsGuardSHA,[ValidateSet('x64','arm64')][string]$SelectionSettingsArchitecture='x64')
$ErrorActionPreference='Stop'
if ([bool]$SelectionSettingsReceiptPath -ne [bool]$SelectionSettingsReceiptSHA -or ($SelectionSettingsReceiptPath -and $Mode -ne 'Complete')){throw 'Invalid selection settings publication intent'}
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
function Assert-ProgramFilesInstallAcl([string]$Path,[int]$UserRequiredMask,[bool]$IsDirectory){
 $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
 $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
 $a=if($PSVersionTable.PSEdition -eq 'Desktop'){$item.GetAccessControl($sections)}elseif($PSVersionTable.PSEdition -eq 'Core'){[IO.FileSystemAclExtensions]::GetAccessControl($item,$sections)}else{throw 'Unsupported PowerShell edition for ProgramFiles ACL read'}
 $tiSid='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
 $privOwners=@($admin.Value,$system.Value,$tiSid)
 if($privOwners -notcontains $a.GetOwner([Security.Principal.SecurityIdentifier]).Value){throw 'ProgramFiles install ACL owner mismatch'}
 $rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($rules.Count -lt 3){throw 'ProgramFiles install ACL count too small'}
 $hasSystem=$false;$hasAdmin=$false;$hasUsers=$false
 $forbiddenWriteMask=0x500D0116 # GENERIC_WRITE|GENERIC_ALL|DELETE|WRITE_DAC|WRITE_OWNER|FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES
 $allowedReadExecMask=-1609432919 # 0xA01200A9: GENERIC_READ|GENERIC_EXECUTE|SYNCHRONIZE|FILE_GENERIC_READ|FILE_GENERIC_EXECUTE
 foreach($r in $rules){
  if($r.AccessControlType -ne 'Allow'){throw 'ProgramFiles install ACL non-Allow ACE'}
  $sid=$r.IdentityReference.Value;$mask=[int]$r.FileSystemRights;$inheritOnly=(($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
  if($sid -eq $system.Value){if(-not $inheritOnly -and (($mask -band 0x1301bf) -eq 0x1301bf -or ($mask -band 0x10000000) -ne 0)){$hasSystem=$true}}
  elseif($sid -eq $admin.Value){if(-not $inheritOnly -and (($mask -band 0x1301bf) -eq 0x1301bf -or ($mask -band 0x10000000) -ne 0)){$hasAdmin=$true}}
  elseif($sid -eq $tiSid){}
  elseif($sid -eq 'S-1-3-0'){if(-not $IsDirectory -or -not $inheritOnly){throw 'ProgramFiles CREATOR OWNER ACE must be directory InheritOnly'}}
  elseif(@($users.Value,'S-1-15-2-1','S-1-15-2-2') -contains $sid){
   if(($mask -band $forbiddenWriteMask) -ne 0 -or ($mask -band (-bnot $allowedReadExecMask)) -ne 0){throw 'ProgramFiles read-only principal holds mutation bit'}
   if($sid -eq $users.Value -and -not $inheritOnly -and (($mask -band $UserRequiredMask) -eq $UserRequiredMask)){$hasUsers=$true}
  }else{throw "Unexpected ProgramFiles ACL principal: $sid"}
 }
 if(-not ($hasSystem -and $hasAdmin -and $hasUsers)){throw 'ProgramFiles install ACL missing required effective SYSTEM/Administrators/Users rule'}
}
function Set-FileAcl([IO.FileInfo]$Item,[Security.AccessControl.FileSecurity]$Acl){
 if($PSVersionTable.PSEdition -eq 'Desktop'){
  $Item.SetAccessControl($Acl)
 }elseif($PSVersionTable.PSEdition -eq 'Core'){
  [IO.FileSystemAclExtensions]::SetAccessControl($Item,$Acl)
 }else{throw 'Unsupported PowerShell edition for machine registration ACL write'}
}
# The new receipt is independent of the legacy registry and owner store.
# Only an exact externally qualified package may supply it. Existing protected
# receipt retirement affects only this optional owned directory, never payloads.
function Get-SelectionReceiptDirectory { return (Join-Path $install 'CompanionSettingsHostV1') }
function Load-SelectionReceiptGuard {
 $p=Join-Path $PSScriptRoot 'selection-settings-package-guard.ps1'
 if($SelectionSettingsGuardSHA -cnotmatch '^[0-9a-fA-F]{64}$'){throw 'Selection receipt guard must be pinned by the installer'}
 $null=Assert-Ordinary $p $false
 if((Get-MachineRegistrationFileSha256 $p)-ine$SelectionSettingsGuardSHA){throw 'Selection receipt guard changed'}
 return $p
}
function Open-SelectionOrdinary([string]$Path,[int]$Mask){
 $null=Assert-Ordinary $Path $false
 $f=[IO.File]::Open($Path,'Open','Read','Read')
 try{Ensure-MachineWitnessNative;[CSMachineEmptyWitness]::SelectionFile($f.SafeFileHandle,$Path);Assert-FileAcl $Path $Mask;return $f}catch{$f.Dispose();throw}
}
function Open-SelectionInstalledBinary([string]$Path,[int]$Mask){
 $null=Assert-Ordinary $Path $false
 $f=[IO.File]::Open($Path,'Open','Read','Read')
 try{Ensure-MachineWitnessNative;[CSMachineEmptyWitness]::SelectionFile($f.SafeFileHandle,$Path);Assert-ProgramFilesInstallAcl $Path $Mask $false;return $f}catch{$f.Dispose();throw}
}
function Open-SelectionInstalledBinaries($Claims){
 $held=[Collections.Generic.List[IO.FileStream]]::new();$ok=$false
 try{
  $names=@{Desktop='CloudSyncDesktop.exe';Companion='cloudsync.exe';SettingsHost='CloudSyncSelectionSettings.exe';Bootstrap='Microsoft.WindowsAppRuntime.Bootstrap.dll'}
  foreach($k in 'Desktop','Companion','SettingsHost','Bootstrap'){
   $f=Open-SelectionInstalledBinary (Join-Path $install $names[$k]) 0x1200a9;$held.Add($f)
   Assert-SelectionSettingsBinary $f $Claims[$k+'Sha256'] ([long]$Claims[$k+'Bytes']) $Claims.Architecture ($k-ceq'Bootstrap')
  }
  $ok=$true;return $held.ToArray()
 }finally{if(!$ok){foreach($f in $held){$f.Dispose()}}}
}
function Assert-SelectionInstallRoot{
 # No ACL rewrite of the legacy installation. A normal protected layout must
 # independently qualify before the new optional host receipt can be published.
 for($p=$install;$p;$p=[IO.Path]::GetDirectoryName($p)){$null=Assert-Ordinary $p $true}
 Assert-ProgramFilesInstallAcl $install 0x1200a9 $true
}
function Get-SelectionReceiptFile([string]$Dir){
 $null=Assert-Ordinary $Dir $true;Assert-FileAcl $Dir 0x1200a9
 $entries=@(Get-ChildItem -LiteralPath $Dir -Force)
 if($entries.Count-ne1-or$entries[0].Name-cne'pair.txt'){throw 'Unknown selection receipt directory content; preserve it'}
 return $entries[0].FullName
}
function Retire-SelectionSettingsReceipt {
 $dir=Get-SelectionReceiptDirectory
 try{$null=Get-Item -LiteralPath $dir -Force -ErrorAction Stop}catch [System.Management.Automation.ItemNotFoundException]{return}
 Assert-ExclusiveAdmissionLock;Assert-SelectionInstallRoot
 . (Load-SelectionReceiptGuard)
 $path=Get-SelectionReceiptFile $dir
 $f=Open-SelectionOrdinary $path 0x120089;$held=@()
 try{
  $h=[Security.Cryptography.SHA256]::Create();try{$pin=[BitConverter]::ToString($h.ComputeHash($f)).Replace('-','')}finally{$h.Dispose()}
  $f.Position=0;$arch=$SelectionSettingsArchitecture
  $claims=Read-SelectionSettingsPair $f $pin $arch
  $held=@(Open-SelectionInstalledBinaries $claims)
  Assert-ExclusiveAdmissionLock;$null=Get-SelectionReceiptFile $dir
 }finally{$f.Dispose();foreach($b in $held){$b.Dispose()}}
 # Protected root, same retained exclusive maintenance and exact prior bytes.
 # No recursive deletion, arbitrary path or unknown entry is allowed.
 if((Get-MachineRegistrationFileSha256 $path)-ine$pin){throw 'Selection receipt changed before retirement'}
 [IO.File]::Delete($path);[IO.Directory]::Delete($dir,$false)
}
function Publish-SelectionSettingsReceipt {
 if(!$SelectionSettingsReceiptPath){return}
 Assert-SelectionInstallRoot
 . (Load-SelectionReceiptGuard)
 $arch=$SelectionSettingsArchitecture
 $null=Assert-Ordinary $SelectionSettingsReceiptPath $false
 $src=[IO.File]::Open($SelectionSettingsReceiptPath,'Open','Read','Read');$held=@()
 try{
  $claims=Read-SelectionSettingsPair $src $SelectionSettingsReceiptSHA $arch
  $held=@(Open-SelectionInstalledBinaries $claims)
  $dir=Get-SelectionReceiptDirectory;Assert-Absent $dir
  $null=[IO.Directory]::CreateDirectory($dir,(New-FileAcl $true 0x1200a9))
  $null=Assert-Ordinary $dir $true;Assert-FileAcl $dir 0x1200a9
  if(@(Get-ChildItem -LiteralPath $dir -Force).Count){throw 'Selection receipt directory unexpectedly occupied'}
  $path=Join-Path $dir 'pair.txt'
  $out=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,(New-FileAcl $false 0x120089))
  try{$src.Position=0;$src.CopyTo($out);$out.Flush($true)}finally{$out.Dispose()}
  $readback=Open-SelectionOrdinary $path 0x120089
  try{$null=Read-SelectionSettingsPair $readback $SelectionSettingsReceiptSHA $arch;$null=Get-SelectionReceiptFile $dir}finally{$readback.Dispose()}
 }finally{$src.Dispose();foreach($b in $held){$b.Dispose()}}
}
function Protect-OwnedMachineShortcuts {
 $targetExe=Join-Path $install 'CloudSyncDesktop.exe'
 $null=Assert-Ordinary $targetExe $false
 foreach($sp in @((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'CloudSync.lnk'),(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)) 'CloudSync.lnk'))){
  try{$si=Get-Item -LiteralPath $sp -Force -ErrorAction Stop}catch [System.Management.Automation.ItemNotFoundException]{continue}
  if($si.PSIsContainer -or ($si.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $si -isnot [IO.FileInfo]){throw 'Unexpected common CloudSync shortcut type'}
  $ws=New-Object -ComObject WScript.Shell
  try{$lnk=$ws.CreateShortcut($sp);try{if(-not [string]::Equals($lnk.TargetPath,$targetExe,[StringComparison]::OrdinalIgnoreCase) -or $lnk.Arguments){throw 'Unknown common CloudSync shortcut target'}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($lnk)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($ws)}
  $curSec=if($PSVersionTable.PSEdition -eq 'Desktop'){$si.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner)}else{[IO.FileSystemAclExtensions]::GetAccessControl($si,[Security.AccessControl.AccessControlSections]::Owner)}
  $newSec=[Security.AccessControl.FileSecurity]::new()
  if(@($admin.Value,$system.Value) -notcontains $curSec.GetOwner([Security.Principal.SecurityIdentifier]).Value){$newSec.SetOwner($admin)}
  $newSec.SetAccessRuleProtection($true,$false)
  foreach($entry in @(@($system,0x1f01ff),@($admin,0x1f01ff),@($users,0x1200a9))){
   $newSec.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($entry[0],[Security.AccessControl.FileSystemRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
  }
  Set-FileAcl $si $newSec
  Assert-FileAcl $sp 0x1200a9
 }
}
function Ensure-MachineWitnessNative {
 if('CSMachineEmptyWitness' -as [type]){return}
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
 public static void SelectionFile(SafeFileHandle h,string p){Physical(h,p,false);var a=Info(h,1,24);if(BitConverter.ToUInt32(a,16)!=1||a[21]!=0)throw Hold();Identity(h);}
 public static SafeFileHandle HoldFreshSelectionLock(string p){var h=Open(p,0xc0000000u,0x200000u);try{Physical(h,p,false);var a=Identity(h);var o=new Overlapped();if(!LockFileEx(h,3,0,1,0,ref o))throw Hold();Same(a,Identity(h));return h;}catch{h.Dispose();throw;}}
 public static void RequireExclusive(string p){using(var h=Open(p,0xc0000000u,0x200000u)){Physical(h,p,false);var a=Identity(h);var o=new Overlapped();if(LockFileEx(h,1,0,1,0,ref o)){UnlockFileEx(h,0,1,0,ref o);throw Hold();}if(Marshal.GetLastWin32Error()!=33)throw Hold();Same(a,Identity(h));}}
 public static void RequireUnlocked(string p){using(var h=Open(p,0xc0000000u,0x200000u)){Physical(h,p,false);var a=Identity(h);var o=new Overlapped();if(!LockFileEx(h,3,0,1,0,ref o))throw Hold();UnlockFileEx(h,0,1,0,ref o);Same(a,Identity(h));}}
 public static string QualifyOrDelete(string p,string sid,bool remove,string expectedId){var expected=new SecurityIdentifier(sid);if(!String.Equals(Path.GetFileName(p),expected.Value,StringComparison.Ordinal)||sid=="S-1-5-18"||sid=="S-1-5-32-544")throw Hold();using(var h=Open(p,0x00030081u,0x02200000u)){Physical(h,p,true);var id=Identity(h);string idText=Convert.ToBase64String(id);if(remove&&!String.Equals(idText,expectedId,StringComparison.Ordinal))throw Hold();var acl=ACL(h,expected);Empty(p);Physical(h,p,true);Same(id,Identity(h));Same(acl,ACL(h,expected));if(remove){byte yes=1;if(!SetFileInformationByHandle(h,4,ref yes,1))throw Hold();}return idText;}}
}
"@
}
function Assert-ExclusiveAdmissionLock {
 Ensure-MachineWitnessNative
 [CSMachineEmptyWitness]::RequireExclusive($lock)
}
function Assert-UnlockedAdmissionLock {
 Ensure-MachineWitnessNative
 [CSMachineEmptyWitness]::RequireUnlocked($lock)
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
 Ensure-MachineWitnessNative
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
function Assert-NoCompletedUninstallResidue([Microsoft.Win32.RegistryKey]$Hive){
 Assert-Absent $install
 foreach($sp in @((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'CloudSync.lnk'),(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)) 'CloudSync.lnk'))){Assert-Absent $sp}
 $rk=@('Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1')
 foreach($s in @('40','41','42','43','44','45','46','47','48','50')){$rk+=('Software\Classes\CLSID\{c41ee697-c171-4b53-bc66-d48830897a'+$s+'}')}
 foreach($rt in @('*','Directory','Drive','lnkfile')){$rk+="Software\Classes\$rt\shell\CloudSync"}
 $rk+='Software\Classes\CloudSync.MappedFile'
 $vmap=@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive');ProcessorPolicy=@('*','Directory')}
 foreach($vn in $vmap.Keys){foreach($vt in $vmap[$vn]){$rk+="Software\Classes\$vt\shell\CloudSync.$vn"}}
 foreach($sub in $rk){$k=$Hive.OpenSubKey($sub,$false);if($k){$k.Dispose();throw 'Machine uninstall or COM registration still present'}}
 $clsy=$Hive.OpenSubKey('Software\Classes\.clsy',$false)
 if($clsy){try{if($clsy.GetValue('',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -ieq 'CloudSync.MappedFile'){throw 'Machine .clsy association still present'}}finally{$clsy.Dispose()}}
}
function Get-FinalizerRegistrationTreeState([bool]$AllowLock,[string]$LockRequirement){
 try{$pi=Get-Item -LiteralPath $parent -Force -ErrorAction Stop}catch [System.Management.Automation.ItemNotFoundException]{return 'ABSENT'}
 $null=Assert-Ordinary $parent $true;Assert-FileAcl $parent 0x1200a9
 $pItems=@(Get-ChildItem -LiteralPath $parent -Force)
 if(-not $pItems.Count){return 'EMPTY_PARENT'}
 if($pItems.Count-ne1 -or $pItems[0].Name-cne'MachineRegistrationV1'){throw 'Unexpected machine store parent entries'}
 $null=Assert-Ordinary $base $true;Assert-FileAcl $base 0x1200ad
 $bItems=@(Get-ChildItem -LiteralPath $base -Force)
 if(-not $bItems.Count){return 'EMPTY_BASE'}
 if(-not $AllowLock -or $bItems.Count-ne1 -or $bItems[0].Name-cne'admission.lock'){throw 'Machine owner markers or unknown store entries remain'}
 $li=Assert-Ordinary $lock $false;if($li.Length-ne0){throw 'Admission lock not empty'};Assert-FileAcl $lock 0x12019f
 if($LockRequirement -ceq 'HELD'){Assert-ExclusiveAdmissionLock}elseif($LockRequirement -ceq 'UNLOCKED'){Assert-UnlockedAdmissionLock}
 return 'LOCK_ONLY'
}
$null=Assert-Ordinary $data $true
$freshSelectionLock=$null
$reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
try{
 $existing=$reg.OpenSubKey('Software\CloudSync',$false)
 if($existing){
  try{
   Assert-RegAcl $existing
   $marker=$reg.OpenSubKey('Software\CloudSync\MachineInstallV1',($Mode -notin @('Probe','ProbeRemove')))
   if(-not $marker){
    if($existing.ValueCount-ne0 -or $existing.SubKeyCount-ne0){throw 'Incomplete machine registration marker; refusing unknown reuse'}
    Assert-Absent $parent
    if($Mode -eq 'FinishRemove'){
     $existing.Dispose();$existing=$null
     $reg.DeleteSubKey('Software\CloudSync',$true)
     Write-Output 'MACHINE_REGISTRATION_REMOVED';return
    }
    if($Mode -in @('Probe','RetireFinalizerResidue')){
     Assert-NoCompletedUninstallResidue $reg
     if($Mode -eq 'Probe'){Write-Output 'MACHINE_FINALIZER_RESIDUE';return}
     $existing.Dispose();$existing=$null
     $reg.DeleteSubKey('Software\CloudSync',$true)
     Write-Output 'MACHINE_FINALIZER_RETIRED';return
    }
    throw 'Incomplete machine registration marker; refusing unknown reuse'
   }
   try{
    Assert-RegAcl $marker
    if($marker.SubKeyCount-ne0){throw 'Unexpected marker child'}
    $valueNames=@($marker.GetValueNames())
    foreach($key in $valueNames){if($key -cnotin @('InstallDirectory','ShellGeneration','PendingGeneration','RemovalGeneration')){throw 'Unknown machine marker value'};if($marker.GetValueKind($key)-ne[Microsoft.Win32.RegistryValueKind]::String){throw 'Machine marker value type mismatch'}}
    $hasActive=$valueNames -ccontains 'InstallDirectory';$hasCurrent=$valueNames -ccontains 'ShellGeneration';$hasPending=$valueNames -ccontains 'PendingGeneration';$hasRemoval=$valueNames -ccontains 'RemovalGeneration'
    $active=if($hasActive){$marker.GetValue('InstallDirectory',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
    $current=if($hasCurrent){$marker.GetValue('ShellGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
    $pending=if($hasPending){$marker.GetValue('PendingGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
    $removal=if($hasRemoval){$marker.GetValue('RemovalGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
    if(-not $hasCurrent -or $current -cnotmatch '^[0-9a-f]{64}$' -or ($hasPending -and $pending -cnotmatch '^[0-9a-f]{64}$') -or ($hasRemoval -and $removal -cnotmatch '^[0-9a-f]{64}$')){throw 'Machine generation marker invalid'}
    if($hasActive -and $active -cne $install){throw 'Machine marker path mismatch'}
    # A finalizer handoff can stop on either side of deleting RemovalGeneration.
    # Only setup for the recorded target may resume, before any files are copied.
    $resumeFinalizer=$Mode -in @('Probe','BeginUpgrade') -and $hasPending -and -not $hasActive -and $pending -ceq $Generation -and ($hasRemoval -or -not (Test-Path -LiteralPath $install))
    if($hasPending -and $hasRemoval -and -not $resumeFinalizer){throw 'Conflicting machine upgrade and removal markers'}
    if($Mode -eq 'FinishRemove'){
      if($hasActive -or $hasPending -or -not $hasRemoval -or $removal -cne $Generation -or $current -cne $Generation){throw 'Machine removal state mismatch'}
      if($existing.ValueCount-ne0 -or $existing.SubKeyCount-ne1 -or $existing.GetSubKeyNames()[0] -cne 'MachineInstallV1'){throw 'Unexpected machine registry parent content'}
      $treeState=Get-FinalizerRegistrationTreeState $true 'UNLOCKED'
      if($treeState -ceq 'LOCK_ONLY'){[IO.File]::Delete($lock)}
      if($treeState -cin @('LOCK_ONLY','EMPTY_BASE')){[IO.Directory]::Delete($base,$false)}
      if($treeState -cin @('LOCK_ONLY','EMPTY_BASE','EMPTY_PARENT')){[IO.Directory]::Delete($parent,$false)}
      $marker.Dispose();$marker=$null
      $regWritable=$reg.OpenSubKey('Software\CloudSync',$true)
      try{$regWritable.DeleteSubKey('MachineInstallV1',$true);if($regWritable.ValueCount-ne0 -or $regWritable.SubKeyCount-ne0){throw 'Machine registry parent no longer empty'}}finally{$regWritable.Dispose()}
      $existing.Dispose();$existing=$null
      $reg.DeleteSubKey('Software\CloudSync',$true)
      Write-Output 'MACHINE_REGISTRATION_REMOVED';return
    }
    if($Mode -in @('Probe','BeginUpgrade','RetireFinalizerResidue') -and ($hasRemoval -or $resumeFinalizer)){
      if($hasActive -or ($hasRemoval -and $removal -cne $current)){throw 'Machine removal already in progress; refusing ordinary setup'}
      if($existing.ValueCount-ne0 -or $existing.SubKeyCount-ne1 -or $existing.GetSubKeyNames()[0] -cne 'MachineInstallV1'){throw 'Unexpected machine registry parent content'}
      Assert-NoCompletedUninstallResidue $reg
      if($Mode -eq 'Probe'){
        $treeState=Get-FinalizerRegistrationTreeState $true 'ANY'
        if($resumeFinalizer -and $treeState -cne 'LOCK_ONLY'){throw 'Interrupted finalizer upgrade requires admission lock'}
        Write-Output 'MACHINE_FINALIZER_RESIDUE';return
      }
      if($Mode -eq 'BeginUpgrade'){
        $treeState=Get-FinalizerRegistrationTreeState $true 'HELD'
        if($treeState -cne 'LOCK_ONLY'){throw 'Finalizer residue upgrade requires held admission lock'}
        $marker.SetValue('PendingGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String)
        $marker.Flush()
        if($marker.GetValue('PendingGeneration') -cne $Generation){throw 'Finalizer target readback failed'}
        $marker.DeleteValue('RemovalGeneration',$false)
        $marker.Flush()
        if($marker.GetValueNames() -contains 'RemovalGeneration' -or $marker.GetValue('PendingGeneration') -cne $Generation){throw 'Finalizer transition readback failed'}
        Write-Output 'MACHINE_MAINTENANCE_HOLD';return
      }
      $treeState=Get-FinalizerRegistrationTreeState $false 'NONE'
      if($treeState -ceq 'EMPTY_BASE'){[IO.Directory]::Delete($base,$false)}
      if($treeState -cin @('EMPTY_BASE','EMPTY_PARENT')){[IO.Directory]::Delete($parent,$false)}
      $marker.Dispose();$marker=$null
      $regWritable=$reg.OpenSubKey('Software\CloudSync',$true)
      try{$regWritable.DeleteSubKey('MachineInstallV1',$true);if($regWritable.ValueCount-ne0 -or $regWritable.SubKeyCount-ne0){throw 'Machine registry parent no longer empty'}}finally{$regWritable.Dispose()}
      $existing.Dispose();$existing=$null
      $reg.DeleteSubKey('Software\CloudSync',$true)
      Write-Output 'MACHINE_FINALIZER_RETIRED';return
    }
    if($Mode -eq 'RetireFinalizerResidue'){throw 'RetireFinalizerResidue requires completed removal residue'}
    if($Mode -in @('Probe','BeginUpgrade','Complete')){
      if($hasRemoval){throw 'Machine removal already in progress; refusing ordinary setup'}
      if($hasPending -and $pending -cne $Generation){throw 'Different pending machine upgrade; refusing overwrite'}
      if(-not $hasActive -and -not $hasPending -and $current -cne $Generation){throw 'Unqualified partial machine setup'}
    }else{
      if($hasPending){throw 'Machine upgrade in progress; refusing removal'}
      if($current -cne $Generation){throw 'Machine generation mismatch for removal'}
      if($hasRemoval -and $removal -cne $Generation){throw 'Different machine removal generation; refusing overwrite'}
      if($existing.ValueCount-ne0 -or $existing.SubKeyCount-ne1 -or $existing.GetSubKeyNames()[0] -cne 'MachineInstallV1'){throw 'Unexpected machine registry parent content'}
    }
    $null=Assert-Ordinary $parent $true;Assert-FileAcl $parent 0x1200a9
    $null=Assert-Ordinary $base $true;Assert-FileAcl $base 0x1200ad
    $i=Assert-Ordinary $lock $false;if($i.Length-ne0){throw 'Admission lock not empty'};Assert-FileAcl $lock 0x12019f
    $old=Join-Path (Join-Path $install 'shell-generations') $current
    $pendingMissingPrior=$Mode -in @('Probe','BeginUpgrade','Complete') -and $hasPending -and -not $hasActive -and $pending -ceq $Generation -and -not (Test-Path -LiteralPath $old)
    if($pendingMissingPrior){
      if(Test-Path -LiteralPath $install){$null=Assert-Ordinary $install $true}
    }else{
      $null=Assert-Ordinary $old $true
      $manifest=Get-Item -LiteralPath (Join-Path $old 'shell-generation.manifest') -Force
      if($manifest.PSIsContainer -or ($manifest.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-MachineRegistrationFileSha256 $manifest.FullName)-ne$current){throw 'Owned machine generation manifest missing or changed'}
    }
    if($Mode -eq 'Probe'){Write-Output 'MACHINE_EXISTING_OWNED';return}
    if($Mode -eq 'ProbeRemove'){
      if($hasActive -and -not $hasRemoval){Write-Output 'MACHINE_REMOVE_PHASE_ACTIVE';return}
      if($hasActive -and $hasRemoval -and $removal -ceq $Generation){Write-Output 'MACHINE_REMOVE_PHASE_PREPARED';return}
      if(-not $hasActive -and $hasRemoval -and $removal -ceq $Generation){Write-Output 'MACHINE_REMOVE_PHASE_CLOSED_INTENT';return}
      throw 'Unqualified machine removal state; preserve install'
    }
    # BeginUpgrade/PrepareRemove/BeginRemove/CleanEmptyOwners require caller-retained exclusive admission lock.
    if($Mode -eq 'BeginUpgrade'){
      Retire-SelectionSettingsReceipt
      $marker.SetValue('PendingGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String)
      if($active){$marker.DeleteValue('InstallDirectory',$false)}
      $marker.Flush();Write-Output 'MACHINE_MAINTENANCE_HOLD';return
    }
    if($Mode -eq 'PrepareRemove'){
      if(-not $hasActive -or $hasPending -or $hasRemoval -or $current -cne $Generation){throw 'Machine removal prepare requires active current generation'}
      Assert-ExclusiveAdmissionLock
      $marker.SetValue('RemovalGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String);$marker.Flush()
      if($marker.GetValue('RemovalGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $Generation -or $marker.GetValueKind('RemovalGeneration') -ne [Microsoft.Win32.RegistryValueKind]::String -or $marker.GetValue('InstallDirectory',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $install){throw 'Machine removal prepare readback failed'}
      Write-Output 'MACHINE_REMOVE_PREPARED';return
    }
    if($Mode -eq 'BeginRemove'){
      if(-not $hasActive -or $hasPending -or -not $hasRemoval -or $removal -cne $Generation -or $current -cne $Generation){throw 'Machine removal commit requires prepared current generation'}
      Assert-ExclusiveAdmissionLock
      $marker.DeleteValue('InstallDirectory',$false);$marker.Flush()
      $afterNames=@($marker.GetValueNames())
      if(($afterNames -ccontains 'InstallDirectory') -or ($afterNames -cnotcontains 'RemovalGeneration') -or $marker.GetValue('RemovalGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $Generation -or $marker.GetValueKind('RemovalGeneration') -ne [Microsoft.Win32.RegistryValueKind]::String){throw 'Machine removal commit readback failed'}
      Write-Output 'MACHINE_REMOVE_CLOSED_INTENT';return
    }
    if($Mode -eq 'CleanEmptyOwners'){
      if($hasActive -or $hasPending -or -not $hasRemoval -or $removal -cne $Generation -or $current -cne $Generation){throw 'Machine empty witness cleanup requires closed removal intent'}
      Assert-ExclusiveAdmissionLock
      Retire-SelectionSettingsReceipt
      $removed=Remove-QualifiedEmptyMachineOwners
      Write-Output ('MACHINE_EMPTY_OWNER_DIRS_REMOVED '+$removed);return
    }
    if($hasActive -or ($hasPending -and $pending -cne $Generation)){throw 'Upgrade marker not in maintenance'}
    $new=Join-Path (Join-Path $install 'shell-generations') $Generation
    $newManifest=Get-Item -LiteralPath (Join-Path $new 'shell-generation.manifest') -Force
    if($newManifest.PSIsContainer -or ($newManifest.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-MachineRegistrationFileSha256 $newManifest.FullName)-ne$Generation){throw 'Target generation manifest mismatch'}
    Protect-OwnedMachineShortcuts
    if($SelectionSettingsReceiptPath){Assert-ExclusiveAdmissionLock;Publish-SelectionSettingsReceipt}
    $marker.SetValue('ShellGeneration',$Generation,[Microsoft.Win32.RegistryValueKind]::String)
    $marker.DeleteValue('PendingGeneration',$false)
    $marker.SetValue('InstallDirectory',$install,[Microsoft.Win32.RegistryValueKind]::String)
    $marker.Flush();Write-Output 'MACHINE_REGISTRATION_ADMISSION_READY';return
   }finally{if($marker){$marker.Dispose()}}
  }finally{if($existing){$existing.Dispose()}}
 }
 Assert-Absent $parent
 if($Mode -eq 'FinishRemove'){Write-Output 'MACHINE_REGISTRATION_REMOVED';return}
 if($Mode -eq 'Probe'){Write-Output 'MACHINE_FRESH';return}
 if($Mode -ne 'Complete'){throw 'No existing complete machine install'}
 $null=Assert-Ordinary $install $true
 Protect-OwnedMachineShortcuts
 if($SelectionSettingsReceiptPath){Assert-SelectionInstallRoot}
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
 if($SelectionSettingsReceiptPath){Ensure-MachineWitnessNative;$freshSelectionLock=[CSMachineEmptyWitness]::HoldFreshSelectionLock($lock);Assert-ExclusiveAdmissionLock;Publish-SelectionSettingsReceipt}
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
}finally{if($freshSelectionLock){$freshSelectionLock.Dispose()};$reg.Dispose()}