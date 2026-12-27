#requires -Version 7.4
param(
  [Parameter(Mandatory)][switch]$RunDisposableMachine,
  [Parameter(Mandatory)][string]$ExpectedComputerName,
  [Parameter(Mandatory)][string]$Setup,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$SetupSHA256,
  [Parameter(Mandatory)][long]$SetupBytes,
  [Parameter(Mandatory)][string]$InstalledMemberEvidence,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$InstalledMemberEvidenceSHA256,
  [Parameter(Mandatory)][long]$InstalledMemberEvidenceBytes,
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$')][string]$ExpectedRunId,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCheckoutSha,
  [Parameter(Mandatory)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# This intentionally has no general local entry point. A separate exact
# first-created hosted review workflow must explicitly bind this invocation.
if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64') {
  throw 'Only disposable GitHub-hosted Windows x64 runner allowed'
}
if (!$RunDisposableMachine -or !$ExpectedComputerName -or $ExpectedComputerName -cne $env:COMPUTERNAME -or
    $env:GITHUB_REPOSITORY -cne 'HSOS6Miyabi/CloudSync' -or $env:GITHUB_REF -cne 'refs/heads/review/hosted-b3-recovery-8515-r1' -or
    $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or $env:GITHUB_RUN_ID -cne $ExpectedRunId -or
    $env:GITHUB_SHA -cne $ExpectedCheckoutSha -or $SetupBytes -le 0) { throw 'Exact disposable review gate mismatch' }
$event=Get-Content -LiteralPath $env:GITHUB_EVENT_PATH -Raw|ConvertFrom-Json
if($event.created-isnot[bool] -or !$event.created -or $event.deleted-isnot[bool] -or $event.deleted -or $event.forced-isnot[bool] -or $event.forced -or
   $event.ref-cne$env:GITHUB_REF -or $event.after-cne$ExpectedCheckoutSha -or $event.before-cne('0'*40)){throw 'Exact first-created push required'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($identity.IsSystem -or !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Enabled non-SYSTEM administrator token required; no elevation'}
function Assert-Ordinary([string]$Path,[bool]$Directory) {
  if(![IO.Path]::IsPathFullyQualified($Path) -or [IO.Path]::GetFullPath($Path)-cne$Path -or (Resolve-Path -LiteralPath $Path).ProviderPath-cne$Path){throw 'Exact ordinary path required'}
  $i=Get-Item -LiteralPath $Path -Force
  if($i.PSIsContainer-ne$Directory -or $i.FullName-cne$Path){throw 'Wrong ordinary item type'}
  for($q=$Path;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q)-band[IO.FileAttributes]::ReparsePoint){throw 'Linked path prohibited'}}
  return $i
}
$checkout=(Assert-Ordinary $env:GITHUB_WORKSPACE $true).FullName
if($PSScriptRoot-cne(Join-Path $checkout 'tests') -or (git.exe -C $checkout rev-parse HEAD).Trim()-cne$ExpectedCheckoutSha -or $LASTEXITCODE-ne0 -or @(git.exe -C $checkout status --porcelain --untracked-files=no).Count-ne0 -or $LASTEXITCODE-ne0){throw 'Exact clean tracked checkout required'}
$artifactDir=(Assert-Ordinary (Join-Path $checkout 'dist\installer') $true).FullName
$setupItem=Assert-Ordinary $Setup $false
if($setupItem.DirectoryName-cne$artifactDir -or $setupItem.Name-cnotmatch'^CloudSync-Setup-[0-9]+\.[0-9]+\.[0-9]+-x64\.exe$'){throw 'Exact x64 artifact scope required'}
$sidecar=Assert-Ordinary ($Setup+'.sha256') $false
$artifactEntries=@(Get-ChildItem -LiteralPath $artifactDir -Force)
if($artifactEntries.Count-ne2 -or @($artifactEntries|Where-Object{$_.FullName-cnotin@($Setup,$sidecar.FullName)}).Count){throw 'Exact setup and sidecar only required'}
function Assert-SetupPin {
  $a=Assert-Ordinary $Setup $false;$b=Assert-Ordinary ($Setup+'.sha256') $false
  if($a.Length-ne$SetupBytes -or (Get-FileHash -LiteralPath $a.FullName).Hash.ToLowerInvariant()-cne$SetupSHA256 -or $b.Length-le0 -or $b.Length-gt256 -or (Get-AuthenticodeSignature -LiteralPath $a.FullName).Status-ne'NotSigned'){throw 'Bound unsigned setup artifact differs'}
  $record=(Get-Content -LiteralPath $b.FullName -Raw).TrimEnd("`r","`n")
  if($record-cne($SetupSHA256+'  '+$a.Name)){throw 'Bound setup sidecar differs'}
}
Assert-SetupPin
# HOLD unless an independent, root-pinned companion has proven exact installed
# member bytes for this very package, including the runtime-created Inno
# uninstaller and its data. Compiler input membership alone is insufficient.
# No producer of this evidence is installed by this candidate.
function Exact-JsonFields($Object,[string[]]$Fields) {
  $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($prop in $Object.EnumerateObject()){if(!$names.Add($prop.Name)){throw 'Duplicate evidence property'}}
  if(!$names.SetEquals($Fields)){throw 'Evidence schema differs'}
}
function Read-MemberEvidence {
  if($InstalledMemberEvidence-cne(Join-Path $checkout 'dist\b3-installed-member-pins.json') -or $InstalledMemberEvidenceBytes-le0 -or $InstalledMemberEvidenceBytes-gt16384){throw 'HOLD exact companion member evidence required'}
  $item=Assert-Ordinary $InstalledMemberEvidence $false
  if($item.Length-ne$InstalledMemberEvidenceBytes -or (Get-FileHash -LiteralPath $item.FullName).Hash.ToLowerInvariant()-cne$InstalledMemberEvidenceSHA256){throw 'HOLD companion evidence pin differs'}
  $doc=[System.Text.Json.JsonDocument]::Parse([IO.File]::ReadAllText($item.FullName))
  try{
    $r=$doc.RootElement
    Exact-JsonFields $r @('schema','checkout_sha','setup_sha256','setup_bytes','generation','qualification','qualification_receipt_sha256','files')
    if($r.GetProperty('schema').GetInt32()-ne1 -or $r.GetProperty('checkout_sha').GetString()-cne$ExpectedCheckoutSha -or
       $r.GetProperty('setup_sha256').GetString()-cne$SetupSHA256 -or $r.GetProperty('setup_bytes').GetInt64()-ne$SetupBytes -or
       $r.GetProperty('qualification').GetString()-cne'INDEPENDENT_EXACT_INSTALLED_MEMBER_READBACK' -or
       $r.GetProperty('qualification_receipt_sha256').GetString()-cnotmatch'^[0-9a-f]{64}$'){throw 'HOLD unqualified companion evidence'}
    $gen=$r.GetProperty('generation').GetString()
    if($gen-cnotmatch'^[0-9a-f]{64}$'){throw 'HOLD invalid exact generation pin'}
    $members=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $expected=@('cloudsync.exe','Initialize-MachineRegistration.ps1','register-shell-machine.ps1','Validate-ShellGeneration.ps1','unins000.exe','unins000.dat')
    foreach($f in $r.GetProperty('files').EnumerateArray()){
      Exact-JsonFields $f @('name','bytes','sha256')
      $name=$f.GetProperty('name').GetString();$bytes=$f.GetProperty('bytes').GetInt64();$sha=$f.GetProperty('sha256').GetString()
      if($name-cnotin$expected -or $bytes-le0 -or $sha-cnotmatch'^[0-9a-f]{64}$' -or $members.ContainsKey($name)){throw 'HOLD invalid member pin'}
      $members.Add($name,[pscustomobject]@{Bytes=$bytes;Sha=$sha})
    }
    if($members.Count-ne$expected.Count){throw 'HOLD incomplete member evidence'}
    # Root's metadata must also bind an existing independently produced
    # readback receipt. This script cannot generate or substitute that receipt.
    $readback=Assert-Ordinary (Join-Path $checkout 'dist\b3-installed-member-readback.json') $false
    if($readback.Length-le0 -or $readback.Length-gt16384 -or (Get-FileHash -LiteralPath $readback.FullName).Hash.ToLowerInvariant()-cne$r.GetProperty('qualification_receipt_sha256').GetString()){throw 'HOLD companion readback receipt pin differs'}
    $proof=[System.Text.Json.JsonDocument]::Parse([IO.File]::ReadAllText($readback.FullName))
    try{
      $v=$proof.RootElement
      Exact-JsonFields $v @('schema','status','checkout_sha','setup_sha256','setup_bytes','generation','files')
      if($v.GetProperty('schema').GetInt32()-ne1 -or $v.GetProperty('status').GetString()-cne'INDEPENDENT_EXACT_INSTALLED_MEMBER_READBACK' -or
         $v.GetProperty('checkout_sha').GetString()-cne$ExpectedCheckoutSha -or $v.GetProperty('setup_sha256').GetString()-cne$SetupSHA256 -or
         $v.GetProperty('setup_bytes').GetInt64()-ne$SetupBytes -or $v.GetProperty('generation').GetString()-cne$gen){throw 'HOLD companion receipt binding differs'}
      $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
      foreach($file in $v.GetProperty('files').EnumerateArray()){
        Exact-JsonFields $file @('name','bytes','sha256')
        $n=$file.GetProperty('name').GetString()
        if(!$members.ContainsKey($n) -or !$seen.Add($n) -or $file.GetProperty('bytes').GetInt64()-ne$members[$n].Bytes -or
           $file.GetProperty('sha256').GetString()-cne$members[$n].Sha){throw 'HOLD companion receipt member differs'}
      }
      if($seen.Count-ne$members.Count){throw 'HOLD incomplete readback receipt'}
    }finally{$proof.Dispose()}
    return [pscustomobject]@{Generation=$gen;Members=$members}
  }finally{$doc.Dispose()}
}
$memberEvidence=Read-MemberEvidence
$runnerTemp=(Assert-Ordinary $env:RUNNER_TEMP $true).FullName
if([IO.Path]::GetDirectoryName($EvidenceRoot)-cne$runnerTemp -or [IO.Path]::GetFileName($EvidenceRoot)-cnotmatch('^b3-recovery-evidence-'+[regex]::Escape($ExpectedRunId)+'-[0-9a-f]{32}$') -or (Test-Path -LiteralPath $EvidenceRoot)){throw 'Fresh exact runner TEMP evidence required'}
$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$userData=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'CloudSync'
$baseStore = Join-Path $data 'MachineRegistrationV1'
$lockPath = Join-Path $baseStore 'admission.lock'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CloudSync.lnk'
$desktopShortcut = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CloudSync.lnk'
$markerKey = 'Software\CloudSync\MachineInstallV1'
$uninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1'
$ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$setupArgs = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/RESTARTEXITCODE=3010','/LANG=english')

$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')

$user = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser','Registry64')
$ids=@('41','42','43','44','45','46','47','50')|ForEach-Object {'{c41ee697-c171-4b53-bc66-d48830897a'+$_+'}'}
$verbs=[ordered]@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive')}
$comKeys=@($ids|ForEach-Object {'Software\Classes\CLSID\'+$_})
foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$comKeys+="Software\Classes\$t\shell\CloudSync.$v"}}
function Key-Present($Base,[string]$Name) { $k = $Base.OpenSubKey($Name, $false); if (!$k) { return $false }; $k.Dispose(); return $true }
function Key-Value([string]$Key,[string]$Name) {
  $k = $machine.OpenSubKey($Key, $false); if (!$k) { return $null }
  try { return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $k.Dispose() }
}
function Assert-InstalledFiles {
  $again=Read-MemberEvidence
  if($again.Generation-cne$memberEvidence.Generation){throw 'Companion generation changed'}
  foreach($name in $memberEvidence.Members.Keys){
    $pin=$memberEvidence.Members[$name];$fresh=$again.Members[$name]
    if($null-eq$fresh -or $fresh.Bytes-ne$pin.Bytes -or $fresh.Sha-cne$pin.Sha){throw 'Companion member changed'}
    $item=Assert-Ordinary (Join-Path $install $name) $false
    if($item.Length-ne$pin.Bytes -or (Get-FileHash -LiteralPath $item.FullName).Hash.ToLowerInvariant()-cne$pin.Sha){throw 'Exact installed member pin differs'}
  }
  if((Key-Value $markerKey 'ShellGeneration')-cne$memberEvidence.Generation){throw 'Exact installed generation differs'}
  $manifest=Assert-Ordinary (Join-Path $install ('shell-generations\'+$memberEvidence.Generation+'\shell-generation.manifest')) $false
  if((Get-FileHash -LiteralPath $manifest.FullName).Hash.ToLowerInvariant()-cne$memberEvidence.Generation){throw 'Exact generation manifest differs'}
}
function Marker-Snapshot([bool]$Active){
  $marker=$machine.OpenSubKey($markerKey,$false)
  if(!$marker){throw 'Machine marker unavailable'}
  try{
    if($marker.SubKeyCount-ne0){throw 'Unexpected marker child'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($n in $marker.GetValueNames()){if(!$names.Add($n) -or $marker.GetValueKind($n)-ne[Microsoft.Win32.RegistryValueKind]::String){throw 'Unexpected marker type'}}
    $expected=if($Active){@('ShellGeneration','InstallDirectory','RemovalGeneration')}else{@('ShellGeneration','RemovalGeneration')}
    if(!$names.SetEquals([string[]]$expected)){throw 'Unexpected active/pending/removal marker set'}
    $gen=$marker.GetValue('ShellGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $rem=$marker.GetValue('RemovalGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $active=$marker.GetValue('InstallDirectory',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if($gen-cne$memberEvidence.Generation -or $rem-cne$gen -or ($Active -and $active-cne$install) -or (!$Active -and $null-ne$active)){throw 'Exact marker phase differs'}
    return ([ordered]@{generation=$gen;active=$active;removal=$rem;pending=$null}|ConvertTo-Json -Compress)
  }finally{$marker.Dispose()}
}
function Assert-RefusalLog([string]$Path,[int]$Code){
  if($Code-in@(0,3010)){throw 'Setup unexpectedly succeeded'}
  $item=Assert-Ordinary $Path $false
  if($item.Length-le0 -or $item.Length-gt16MB){throw 'Bounded refusal evidence unavailable'}
  $lines=@(Get-Content -LiteralPath $item.FullName -ErrorAction Stop|Where-Object{$_.Contains('CS_SETUP blocked stage=')})
  if($lines.Count-ne1){throw 'Missing unique setup refusal marker'}
  $m=[regex]::Match($lines[0],'^\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\s+)?CS_SETUP blocked stage=owner_probe_before helper=admission child_exit=(-?[0-9]{1,10})$')
  $child=0
  if(!$m.Success -or ![int]::TryParse($m.Groups[1].Value,[ref]$child) -or $child-eq0){throw 'Expected exact admission refusal not established'}
}
function Known-Processes {return @(Get-Process -ErrorAction Stop|Where-Object ProcessName -in @('cloudsync','CloudSyncDesktop','CloudSyncShellHost','CloudSyncResidentWorker','cloudsync-mount-helper')).Count-ne0}
function Assert-CleanMachine([string]$Label) {
  if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $userData) -or (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut) -or
      (Key-Present $machine 'Software\CloudSync') -or (Key-Present $user 'Software\CloudSync') -or (Key-Present $machine $uninstallKey) -or (Key-Present $user $uninstallKey) -or (Known-Processes)) {throw "Machine not clean at $Label"}
  foreach($k in $comKeys){if((Key-Present $machine $k) -or (Key-Present $user $k)){throw "Machine shell not clean at $Label"}}
}
function Assert-CensusState([string]$Json,[int]$Code,[int]$ExpectedCode,[string]$Status,[int]$OwnerCount,[int]$ShellCount,[bool]$Idle) {
  if($Code-ne$ExpectedCode){throw 'Unexpected census exit'}
  $doc=[System.Text.Json.JsonDocument]::Parse($Json)
  try{
    $root=$doc.RootElement;$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($prop in $root.EnumerateObject()){if(!$names.Add($prop.Name)){throw 'Duplicate census property'}}
    if($names.Count-ne5 -or !$names.SetEquals([string[]]@('schema','status','pending_owner_directories','shell_registrations','known_processes_idle')) -or
       $root.GetProperty('schema').GetInt32()-ne1 -or $root.GetProperty('status').GetString()-cne$Status -or
       $root.GetProperty('pending_owner_directories').GetInt32()-ne$OwnerCount -or $root.GetProperty('shell_registrations').GetInt32()-ne$ShellCount -or
       $root.GetProperty('known_processes_idle').GetBoolean()-ne$Idle){throw 'Census state does not match exact expected values'}
  }finally{$doc.Dispose()}
}
function Run-Exe([string]$File,[string[]]$ArgsList) {
  if(Known-Processes){throw 'Existing app process; no launch'}
  [void](Assert-Ordinary $File $false)
  if($File-ceq$Setup){Assert-SetupPin}
  elseif($File-ceq(Join-Path $install 'unins000.exe')){Assert-InstalledFiles}
  else{throw 'Unexpected executable scope'}
  foreach($arg in $ArgsList){if($arg.Contains('"') -or $arg.Contains([char]0) -or $arg.EndsWith('\')){throw 'Invalid setup argument'}}
  if ([IO.Path]::GetFileName($File) -ieq 'unins000.exe') {
    $quoted = ($ArgsList | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $p = Start-Process -FilePath $File -ArgumentList $quoted -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode
  }
  $psi = [Diagnostics.ProcessStartInfo]::new($File)
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  foreach ($a in $ArgsList) { $psi.ArgumentList.Add($a) }
  $p = [Diagnostics.Process]::Start($psi)
  try { if (!$p.WaitForExit(300000)) { throw "Timeout running $File" }; return $p.ExitCode } finally { $p.Dispose() }
}
function New-ProtectedDirAcl([int]$UserMask) {
  $a = [Security.AccessControl.DirectorySecurity]::new()
  $a.SetOwner($admin); $a.SetAccessRuleProtection($true, $false)
  foreach ($entry in @(@($system,0x1f01ff),@($admin,0x1f01ff),@($users,$UserMask))) {
    $a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($entry[0],[Security.AccessControl.FileSystemRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
  }
  return $a
}
function New-ProtectedFileAcl([int]$UserMask) {
  $a = [Security.AccessControl.FileSecurity]::new()
  $a.SetOwner($admin); $a.SetAccessRuleProtection($true, $false)
  foreach ($entry in @(@($system,0x1f01ff),@($admin,0x1f01ff),@($users,$UserMask))) {
    $a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($entry[0],[Security.AccessControl.FileSystemRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
  }
  return $a
}
function New-ProtectedRegAcl {
  $a = [Security.AccessControl.RegistrySecurity]::new()
  $a.SetOwner($admin); $a.SetAccessRuleProtection($true, $false)
  foreach ($entry in @(@($system,0xf003f),@($admin,0xf003f),@($users,0x20019))) {
    $a.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($entry[0],[Security.AccessControl.RegistryRights]$entry[1],[Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
  }
  return $a
}

# Native creation is atomic with the intended security descriptor. Never
# create/open an existing object and then alter its security descriptor.
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
public static class B3FreshFixture {
 [StructLayout(LayoutKind.Sequential)] struct SA { public uint Length; public IntPtr Descriptor; public int Inherit; }
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateDirectoryW(string path, ref SA s);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string path, uint access, uint share, ref SA s, uint disposition, uint flags, IntPtr template);
 [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern int RegCreateKeyExW(SafeRegistryHandle parent, string name, int reserved, string cls, int options, int access, ref SA s, out SafeRegistryHandle result, out int disposition);
 static SA Security(byte[] bytes, out GCHandle pin) {
   if(bytes==null || bytes.Length==0) throw new IOException("Missing fixture descriptor");
   pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
   return new SA{Length=(uint)Marshal.SizeOf<SA>(),Descriptor=pin.AddrOfPinnedObject(),Inherit=0};
 }
 public static void DirectoryOnly(string path,byte[] descriptor) {
   GCHandle pin;var s=Security(descriptor,out pin);
   try { if(!CreateDirectoryW(path,ref s)) throw new Win32Exception(Marshal.GetLastWin32Error()); } finally { pin.Free(); }
 }
 public static void EmptyFileOnly(string path,byte[] descriptor) {
   GCHandle pin;var s=Security(descriptor,out pin);
   try { using(var h=CreateFileW(path,0xC0000000u,0,ref s,1,0x80u,IntPtr.Zero)){if(h.IsInvalid)throw new Win32Exception(Marshal.GetLastWin32Error());} } finally { pin.Free(); }
 }
 public static RegistryKey KeyOnly(RegistryKey parent,string name,byte[] descriptor) {
   GCHandle pin;var s=Security(descriptor,out pin);
   try {
     SafeRegistryHandle result;int disposition;
     int rc=RegCreateKeyExW(parent.Handle,name,0,null,0,0x2011f,ref s,out result,out disposition);
     if(rc!=0){if(result!=null)result.Dispose();throw new Win32Exception(rc);}
     if(disposition!=1){result.Dispose();throw new IOException("Fixture registry key already exists");}
     return RegistryKey.FromHandle(result,RegistryView.Registry64);
   } finally { pin.Free(); }
 }
}
"@
function Assert-Absent([string]$Path) {
  try{$null=Get-Item -LiteralPath $Path -Force -ErrorAction Stop;throw 'Fixture path already exists'}
  catch [System.Management.Automation.ItemNotFoundException] {return}
}
function New-FreshDirectory([string]$Path,$Acl) {
  $allowed=@($data,$baseStore)
  if($script:witnessPath){$allowed+=@($script:witnessPath)}
  if($Path-cnotin$allowed){throw 'Unexpected fresh directory scope'}
  [void](Assert-Ordinary ([IO.Path]::GetDirectoryName($Path)) $true);Assert-Absent $Path
  [B3FreshFixture]::DirectoryOnly($Path,$Acl.GetSecurityDescriptorBinaryForm())
  [void](Assert-Ordinary $Path $true)
}
function New-FreshLock($Acl) {
  [void](Assert-Ordinary $baseStore $true);Assert-Absent $lockPath
  [B3FreshFixture]::EmptyFileOnly($lockPath,$Acl.GetSecurityDescriptorBinaryForm())
  if((Assert-Ordinary $lockPath $false).Length-ne0){throw 'Fresh lock not empty'}
}
# Retain the actual newly-created RegistryKey object as the only eligible
# parent for its child; do not infer identity from FromHandle.Name.
$script:ownedParent=$null
function New-FreshKey($Parent,[string]$Name) {
  $isRoot=[object]::ReferenceEquals($Parent,$software) -and $Name-ceq'CloudSync'
  $isChild=$null-ne$script:ownedParent -and [object]::ReferenceEquals($Parent,$script:ownedParent) -and $Name-ceq'MachineInstallV1'
  if(!$isRoot -and !$isChild){throw 'Unexpected fixture registry parent/name'}
  if(Key-Present $Parent $Name){throw 'Fixture registry key already exists'}
  $key=[B3FreshFixture]::KeyOnly($Parent,$Name,(New-ProtectedRegAcl).GetSecurityDescriptorBinaryForm())
  if($isRoot){$script:ownedParent=$key}
  return $key
}
$script:witnessPath=$null
$software=$null
try {
  Assert-CleanMachine 'b3-entry'
  $software=$machine.OpenSubKey('Software',$true)
  if(!$software -or $software.Name -cne 'HKEY_LOCAL_MACHINE\Software'){throw 'Existing exact machine Software parent required'}
  [void](New-Item -ItemType Directory -Path $EvidenceRoot -ErrorAction Stop)
  [void](Assert-Ordinary $EvidenceRoot $true)

  # =====================================================================
  # Phase 2A: Controlled PREPARED interruption, refusal checks, & recovery
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2a_install_start'
  $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2a-install.log')"))
  if ($code -ne 0) { throw "2a install failed: $code" }
  Assert-InstalledFiles
  $gen = Key-Value $markerKey 'ShellGeneration'
  if ($gen -cnotmatch '^[0-9a-f]{64}$') { throw '2a missing generation' }
  $initPs1 = Join-Path $install 'Initialize-MachineRegistration.ps1'

  if((Assert-Ordinary $lockPath $false).Length-ne0){throw 'Exact admission lock not empty'}
  $lk = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
  try {
    $lk.Lock(0, 1)
    Assert-InstalledFiles
    [void](Assert-Ordinary $ps51 $false)
    $out = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode PrepareRemove
    if ($LASTEXITCODE -ne 0 -or ($out -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw '2a PrepareRemove failed' }
  } finally { $lk.Dispose() }

  if ((Key-Value $markerKey 'InstallDirectory') -cne $install -or (Key-Value $markerKey 'RemovalGeneration') -cne $gen) {
    throw '2a PREPARED marker state mismatch'
  }
  Assert-InstalledFiles
  [void](Assert-Ordinary $ps51 $false)
  $probeOut = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if ($LASTEXITCODE -ne 0 -or ($probeOut -join '').Trim() -cne 'MACHINE_REMOVE_PHASE_PREPARED') { throw '2a ProbeRemove mismatch' }

  # Ordinary setup/reinstall MUST refuse PREPARED without mutating state.
  $preparedBefore=Marker-Snapshot $true
  $refusalLog=Join-Path $EvidenceRoot '2a-setup-refused.log'
  $reCode = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$refusalLog"))
  Assert-RefusalLog $refusalLog $reCode
  if((Marker-Snapshot $true)-cne$preparedBefore){throw '2a refused setup mutated PREPARED marker'}
  Assert-InstalledFiles
  [void](Assert-Ordinary $ps51 $false)
  $probeAfter=& $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if($LASTEXITCODE-ne0 -or ($probeAfter-join'').Trim()-cne'MACHINE_REMOVE_PHASE_PREPARED'){throw '2a refusal phase changed'}

  # Re-running unins000.exe MUST recover from PREPARED and remove cleanly
  $unCode = Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2a-recover-uninstall.log')"))
  if ($unCode -ne 0) { throw "2a recovery uninstall failed: $unCode" }
  Assert-CleanMachine '2a-post-recovery'
  Write-Output 'CS_B3_STAGE phase=2a_prepared_recovery_pass'

  # =====================================================================
  # Phase 2B: Controlled CLOSED_INTENT interruption + narrow census + empty witness cleanup
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2b_install_start'
  $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2b-install.log')"))
  if ($code -ne 0) { throw "2b install failed: $code" }
  Assert-InstalledFiles
  $gen = Key-Value $markerKey 'ShellGeneration'
  if ($gen -cnotmatch '^[0-9a-f]{64}$') { throw '2b missing generation' }
  $initPs1 = Join-Path $install 'Initialize-MachineRegistration.ps1'
  $cliExe = Join-Path $install 'cloudsync.exe'

  # Create a real qualified empty user witness directory for current non-system/non-builtin-admin user SID
  $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
  if ($userSid.Value -cin @('S-1-5-18','S-1-5-32-544')) { throw 'Expected distinct local user SID on hosted runner' }
  $witnessDir = Join-Path $baseStore $userSid.Value
  $wAcl = [Security.AccessControl.DirectorySecurity]::new()
  $wAcl.SetOwner($userSid)
  $wAcl.SetAccessRuleProtection($true, $false)
  $inh = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
  foreach ($s in @($userSid, $system, $admin)) {
    $wAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($s, [Security.AccessControl.FileSystemRights]0x1f01ff, $inh, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
  }
  $script:witnessPath=$witnessDir
  New-FreshDirectory $witnessDir $wAcl

  if((Assert-Ordinary $lockPath $false).Length-ne0){throw 'Exact admission lock not empty'}
  $lk = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
  try {
    $lk.Lock(0, 1)
    Assert-InstalledFiles
    [void](Assert-Ordinary $ps51 $false)
    $o1 = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode PrepareRemove
    if ($LASTEXITCODE -ne 0 -or ($o1 -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw '2b PrepareRemove failed' }
    Assert-InstalledFiles
    [void](Assert-Ordinary $ps51 $false)
    $o2 = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode BeginRemove
    if ($LASTEXITCODE -ne 0 -or ($o2 -join '').Trim() -cne 'MACHINE_REMOVE_CLOSED_INTENT') { throw '2b BeginRemove failed' }

    # Under held exclusive admission lock, narrow census MUST succeed with clear / 0 pending owners
    Assert-InstalledFiles
    $cJson = (& $cliExe machine-uninstall-census --closed-removal-generation $gen) -join ''
    Assert-CensusState $cJson $LASTEXITCODE 0 'clear' 0 0 $true
  } finally { $lk.Dispose() }

  if ($null -ne (Key-Value $markerKey 'InstallDirectory') -or (Key-Value $markerKey 'RemovalGeneration') -cne $gen) {
    throw '2b CLOSED_INTENT marker state mismatch'
  }
  # Without held lock, BOTH normal census and narrow census MUST fail closed
  Assert-InstalledFiles
  $null = & $cliExe machine-uninstall-census 2>$null
  if ($LASTEXITCODE -eq 0) { throw '2b normal census unexpectedly succeeded in CLOSED_INTENT' }
  Assert-InstalledFiles
  $null = & $cliExe machine-uninstall-census --closed-removal-generation $gen 2>$null
  if ($LASTEXITCODE -eq 0) { throw '2b narrow census unexpectedly succeeded without held lock' }

  # Ordinary setup MUST refuse CLOSED_INTENT when {app} binaries still exist.
  $closedBefore=Marker-Snapshot $false
  $refusalLog=Join-Path $EvidenceRoot '2b-setup-refused.log'
  $reCode = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$refusalLog"))
  Assert-RefusalLog $refusalLog $reCode
  if((Marker-Snapshot $false)-cne$closedBefore){throw '2b refused setup mutated CLOSED_INTENT marker'}
  Assert-InstalledFiles
  [void](Assert-Ordinary $ps51 $false)
  $probeAfter=& $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if($LASTEXITCODE-ne0 -or ($probeAfter-join'').Trim()-cne'MACHINE_REMOVE_PHASE_CLOSED_INTENT'){throw '2b refusal phase changed'}

  # Re-running unins000.exe MUST recover from CLOSED_INTENT, delete qualified empty witness dir, COM, files, and marker
  $unCode = Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2b-recover-uninstall.log')"))
  if ($unCode -ne 0) { throw "2b recovery uninstall failed: $unCode" }
  Assert-CleanMachine '2b-post-recovery'
  Write-Output 'CS_B3_STAGE phase=2b_closed_intent_recovery_pass'

  # =====================================================================
  # Phase 2C: Post-File-Deletion Finalizer Residue Recovery (Suffix 0 & Suffix 2)
  # =====================================================================
  # Suffix 0: {app}, COM, shortcuts, Uninstall entry absent; MachineInstallV1 in CLOSED_INTENT (old foreign gen) + empty 0-byte admission.lock present
  # Replay both durable handoff boundaries with synthetic prior markers and real setup.
  foreach($phase in @('removal','same-dual','same-pending','cross-dual','cross-pending')){
    $oldGen0 = if($phase -like 'same-*'){$memberEvidence.Generation}else{'a' * 64}
    Assert-CleanMachine "2c-suffix0-$phase-before-fixture"
    New-FreshDirectory $data (New-ProtectedDirAcl 0x1200a9)
    New-FreshDirectory $baseStore (New-ProtectedDirAcl 0x1200ad)
    New-FreshLock (New-ProtectedFileAcl 0x12019f)
    $rkOwner = New-FreshKey $software 'CloudSync'
    try {
      $rkMarker = (New-FreshKey $rkOwner 'MachineInstallV1')
      try {
        $rkMarker.SetValue('ShellGeneration', $oldGen0, [Microsoft.Win32.RegistryValueKind]::String)
        $rkMarker.SetValue('RemovalGeneration', $oldGen0, [Microsoft.Win32.RegistryValueKind]::String)
        if($phase -ne 'removal'){
          $rkMarker.SetValue('PendingGeneration', $memberEvidence.Generation, [Microsoft.Win32.RegistryValueKind]::String)
          $rkMarker.Flush()
          if($phase -like '*-pending'){$rkMarker.DeleteValue('RemovalGeneration',$true)}
        }
        $rkMarker.Flush()
      } finally { $rkMarker.Dispose() }
    } finally { $rkOwner.Dispose() }

    $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot ('2c-suffix0-'+$phase+'-install.log'))"))
    if ($code -ne 0) { throw "2c Suffix-0 reinstall failed: $code" }
    Assert-InstalledFiles
    if ((Key-Value $markerKey 'InstallDirectory') -cne $install -or $null -ne (Key-Value $markerKey 'RemovalGeneration') -or $null -ne (Key-Value $markerKey 'PendingGeneration')) {
      throw '2c Suffix-0 active state not restored'
    }
    $unCode = Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot ('2c-suffix0-'+$phase+'-uninstall.log'))"))
    if ($unCode -ne 0) { throw "2c Suffix-0 uninstall failed: $unCode" }
    Assert-CleanMachine "2c-suffix0-$phase-clean"
    Write-Output "CS_B3_STAGE phase=2c_suffix0_$phase"
  }

  # Suffix 2: {app}, COM, shortcuts, Uninstall entry, admission.lock, MachineRegistrationV1 all absent; empty ProgramData\CloudSync + CLOSED_INTENT MachineInstallV1
  $oldGen2 = 'b' * 64
  Assert-CleanMachine '2c-suffix2-before-fixture'
  New-FreshDirectory $data (New-ProtectedDirAcl 0x1200a9)
  $rkOwner = New-FreshKey $software 'CloudSync'
  try {
    $rkMarker = (New-FreshKey $rkOwner 'MachineInstallV1')
    try {
      $rkMarker.SetValue('ShellGeneration', $oldGen2, [Microsoft.Win32.RegistryValueKind]::String)
      $rkMarker.SetValue('RemovalGeneration', $oldGen2, [Microsoft.Win32.RegistryValueKind]::String)
      $rkMarker.Flush()
    } finally { $rkMarker.Dispose() }
  } finally { $rkOwner.Dispose() }

  $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2c-suffix2-install.log')"))
  if ($code -ne 0) { throw "2c Suffix-2 reinstall failed: $code" }
  Assert-InstalledFiles
  if ((Key-Value $markerKey 'InstallDirectory') -cne $install -or $null -ne (Key-Value $markerKey 'RemovalGeneration')) {
    throw '2c Suffix-2 active state not restored'
  }
  $unCode = Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2c-suffix2-uninstall.log')"))
  if ($unCode -ne 0) { throw "2c Suffix-2 uninstall failed: $unCode" }
  Assert-CleanMachine '2c-suffix2-clean'
  Write-Output 'CS_B3_STAGE phase=2c_finalizer_recovery_pass'
  $global:LASTEXITCODE = 0
  Write-Output 'PASS_B3_DISPOSABLE_RECOVERY_ALL'
} finally {
  if($software){$software.Dispose()};$user.Dispose();$machine.Dispose()
}