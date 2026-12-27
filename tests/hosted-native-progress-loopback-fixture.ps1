#requires -Version 7.4
# Narrow hosted Windows x64 admission derived from hosted-storage-quota-fixture.ps1.
# Sole native two-client fixture; do not route through any broad test selector.
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
# Fixed source-assigned categories only; do not emit an ErrorRecord, path, SID,
# exception message or arbitrary Cargo output. The original failure rethrows.
$script:stage='admission';$script:cause='hosted'
function Set-FixtureStage([string]$Stage,[string]$Cause){$script:stage=$Stage;$script:cause=$Cause}
try{
if(!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64'){throw 'Genuine disposable hosted Windows x64 required'}
Set-FixtureStage 'admission' 'review_event'
if($env:GITHUB_REPOSITORY -cne 'HSOS6Miyabi/CloudSync' -or $env:GITHUB_REF -cne 'refs/heads/review/hosted-native-progress-owner-split-06345cb-r1' -or $env:GITHUB_EVENT_NAME -cne 'push'){throw 'Exact dedicated hosted review event required'}
Set-FixtureStage 'temp_root' 'qualified_path'
if([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or ![IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)){throw 'Runner TEMP is not a fully qualified local path'}
$base=[IO.Path]::GetFullPath($env:RUNNER_TEMP)
function Assert-OrdinaryAncestors([string]$Path){
 foreach($current in @([IO.DirectoryInfo]::new($Path))){
  for($q=$current;$null-ne$q;$q=$q.Parent){
   $item=Get-Item -LiteralPath $q.FullName -Force
   if(!$item.PSIsContainer -or ($item.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Runner TEMP ancestry is not an ordinary directory'}
  }
 }
}
Set-FixtureStage 'temp_root' 'ordinary_ancestry'
Assert-OrdinaryAncestors $base
Set-FixtureStage 'temp_root' 'drive'
if([IO.Path]::GetPathRoot($base) -cne 'D:\'){throw 'Fixture requires genuine hosted D: TEMP; no alternate path'}
Set-FixtureStage 'temp_root' 'fixed_ntfs'
$volume=Get-Volume -DriveLetter D
if($volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed'){throw 'Fixture requires actual fixed NTFS'}
Set-FixtureStage 'parent' 'current_owner'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
if($sid.Value -in @('S-1-5-18','S-1-5-32-544')){throw 'Fixture requires current ordinary user owner'}
Set-FixtureStage 'parent' 'fresh_directory'
$parent=Join-Path $base ('cs-native-progress-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $parent){throw 'Private fixture parent already exists'}
New-Item -ItemType Directory -Path $parent -ErrorAction Stop|Out-Null
Set-FixtureStage 'parent' 'acl_construct'
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
foreach($id in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){
 $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
Set-FixtureStage 'parent' 'acl_write'
Set-Acl -LiteralPath $parent -AclObject $acl
# TOKEN_QUERY on this process only. Compare internally, never report either
# SID or token content. Failure is observational "unknown", not admission.
function Get-ProcessDefaultOwnerRelation {
 try{
  Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NativeProgressTokenOwnerObservation {
 [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr p,uint access,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int kind,IntPtr data,uint cap,out uint used);
 [DllImport("advapi32.dll")] static extern bool IsValidSid(IntPtr sid);
 [DllImport("advapi32.dll")] static extern bool EqualSid(IntPtr a,IntPtr b);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 static IntPtr Query(IntPtr token,int kind,out IntPtr buffer){
  buffer=IntPtr.Zero;uint needed;
  if(GetTokenInformation(token,kind,IntPtr.Zero,0,out needed)||Marshal.GetLastWin32Error()!=122||needed<(uint)IntPtr.Size||needed>4096)return IntPtr.Zero;
  buffer=Marshal.AllocHGlobal((int)needed);
  uint used;if(!GetTokenInformation(token,kind,buffer,needed,out used)||used<(uint)IntPtr.Size||used>needed)return IntPtr.Zero;
  IntPtr sid=Marshal.ReadIntPtr(buffer);long offset=sid.ToInt64()-buffer.ToInt64();
  if(offset<0||offset>(long)used-8)return IntPtr.Zero;
  int count=Marshal.ReadByte(sid,1);if(count>15||offset+8+4L*count>used||!IsValidSid(sid))return IntPtr.Zero;
  return sid;
 }
 public static int Observe(){
  IntPtr token; if(!OpenProcessToken(GetCurrentProcess(),8,out token))return -1;
  IntPtr userBuffer=IntPtr.Zero,ownerBuffer=IntPtr.Zero;
  try{
   var user=Query(token,1,out userBuffer);var owner=Query(token,4,out ownerBuffer);
   if(user==IntPtr.Zero||owner==IntPtr.Zero)return -1;
   return EqualSid(user,owner)?1:0;
  } finally{
   if(userBuffer!=IntPtr.Zero)Marshal.FreeHGlobal(userBuffer);
   if(ownerBuffer!=IntPtr.Zero)Marshal.FreeHGlobal(ownerBuffer);
   CloseHandle(token);
  }
 }
}
"@ -ErrorAction Stop
  $relation=[NativeProgressTokenOwnerObservation]::Observe()
  if($relation-eq1){return 'true'}elseif($relation-eq0){return 'false'}else{return 'unknown'}
 }catch{return 'unknown'}
}
function Assert-ExactOwnerAcl([string]$Path,[bool]$Protected){
 $script:cause='acl_read'
 $actual=Get-Acl -LiteralPath $Path
 $script:cause='acl_owner_protection_count'
 if($script:stage-ceq'child'){
  $ownerCurrent=$actual.GetOwner([Security.Principal.SecurityIdentifier])-eq$sid
  $exactCount=$actual.Access.Count-eq3
  $isProtected=[bool]$actual.AreAccessRulesProtected
  $allInherited=$actual.Access.Count-gt0 -and @($actual.Access|Where-Object {!$_.IsInherited}).Count-eq0
  $tokenOwner=Get-ProcessDefaultOwnerRelation
  $bit={param([bool]$x)if($x){'true'}else{'false'}}
  Write-Output ('OWNED_NATIVE_PROGRESS_CHILD_ACL owner_current='+(& $bit $ownerCurrent)+' count_exact='+(& $bit $exactCount)+' protected='+(& $bit $isProtected)+' all_inherited='+(& $bit $allInherited)+' process_default_owner_is_user='+$tokenOwner)
  if(!$ownerCurrent){$script:cause='acl_owner_current'}
  elseif(!$exactCount){$script:cause='acl_count'}
  elseif($Protected-and!$isProtected){$script:cause='acl_protection'}
 }
 if(($Protected-and!$actual.AreAccessRulesProtected)-or $actual.GetOwner([Security.Principal.SecurityIdentifier])-ne$sid -or $actual.Access.Count-ne3){throw 'Private fixture owner/ACL not established'}
 $script:cause='acl_identities'
 $actualIds=@($actual.Access|ForEach-Object {$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value})
 if(@($actualIds|Sort-Object -Unique).Count-ne3 -or $sid.Value-notin$actualIds -or 'S-1-5-18'-notin$actualIds -or 'S-1-5-32-544'-notin$actualIds){throw 'Private fixture ACL identities mismatch'}
 $script:cause='acl_rights'
 if(@($actual.Access|Where-Object {$_.AccessControlType-ne'Allow' -or ($Protected-and$_.IsInherited) -or $_.FileSystemRights-ne'FullControl'}).Count){throw 'Private fixture ACL rights mismatch'}
}
Set-FixtureStage 'parent' 'ordinary_ancestry'
Assert-OrdinaryAncestors $parent
Assert-ExactOwnerAcl $parent $true
Set-FixtureStage 'parent' 'empty_directory'
if(@(Get-ChildItem -LiteralPath $parent -Force).Count){throw 'Fixture parent not empty'}
# Independent inherited child owner/readback before any Cargo or product launch.
Set-FixtureStage 'child' 'create'
$probe=Join-Path $parent 'owner-probe';New-Item -ItemType Directory -Path $probe|Out-Null
Set-FixtureStage 'child' 'ordinary_ancestry'
Assert-OrdinaryAncestors $probe;Assert-ExactOwnerAcl $probe $false
Set-FixtureStage 'leaf' 'create'
$leaf=Join-Path $probe 'synthetic.probe';$f=[IO.File]::Open($leaf,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
Set-FixtureStage 'leaf' 'write_flush'
try{$f.WriteByte(42);$f.Flush($true)}finally{$f.Dispose()}
Set-FixtureStage 'leaf' 'ordinary_size'
$item=Get-Item -LiteralPath $leaf -Force
if($item.PSIsContainer -or ($item.Attributes-band[IO.FileAttributes]::ReparsePoint) -or $item.Length-ne1){throw 'Private fixture leaf not ordinary'}
Assert-ExactOwnerAcl $leaf $false
Set-FixtureStage 'leaf' 'byte_readback'
if([IO.File]::ReadAllBytes($leaf)[0]-ne42){throw 'Private fixture leaf readback mismatch'}
# The Rust fixture uses tempfile::tempdir(); bind its real TEMP to the private parent.
$selector='ordinary_native_loopback_progress_positive_and_noop'
Set-FixtureStage 'cargo' 'fresh_target'
$target=Join-Path $parent 'cargo-target'
if(Test-Path -LiteralPath $target){throw 'Fresh Cargo target required'}
Set-FixtureStage 'cargo' 'temp_bind'
$keys=@('TEMP','TMP','TMPDIR','CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT','CLOUDSYNC_USN_ACCESS')
$old=@{};foreach($k in $keys){$old[$k]=[Environment]::GetEnvironmentVariable($k,'Process')}
$count=[ordered]@{running=0;selected=0;passed=0;failed=0}
try{
 foreach($k in 'TEMP','TMP','TMPDIR','CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT'){[Environment]::SetEnvironmentVariable($k,$parent,'Process')}
 $env:CLOUDSYNC_USN_ACCESS='off'
 $cargoArgs=@('test','--locked','--target-dir',$target,'--test','sync',$selector,'--','--exact','--test-threads=1')
 # Stream arbitrary output into a fixed counter only. No raw path/body/token or
 # collected output, no force-stop. Only report a genuine single exact outcome.
 Set-FixtureStage 'cargo' 'start_or_stream'
 & cargo @cargoArgs 2>&1|ForEach-Object {
  $line=$_.ToString()
  if($line-ceq'running 1 test'){$count.running++}
  if($line-ceq"test $selector ... ok"){$count.selected++}
  if($line-cmatch'^test result: ok\. 1 passed; 0 failed; 0 ignored;'){$count.passed++}
  if($line-cmatch'^test result: FAILED\. 0 passed; 1 failed; 0 ignored;'){$count.failed++}
 }
 $code=$LASTEXITCODE
 Set-FixtureStage 'cargo' 'result'
}finally{foreach($k in $keys){[Environment]::SetEnvironmentVariable($k,$old[$k],'Process')}}
if($code-ne0){
 if($count.running-eq0){Set-FixtureStage 'cargo' 'exit_nonzero_no_test'}
 elseif($count.running-eq1-and$count.failed-eq1){Set-FixtureStage 'cargo' 'selected_failed'}
 else{Set-FixtureStage 'cargo' 'exit_nonzero'}
}elseif($count.running-ne1 -or $count.selected-ne1 -or $count.passed-ne1 -or $count.failed-ne0){Set-FixtureStage 'cargo' 'result_mismatch'}
if($code-ne0 -or $count.running-ne1 -or $count.selected-ne1 -or $count.passed-ne1 -or $count.failed-ne0){throw 'Required exact hosted Native progress fixture failed or evidence unqualified; no retry'}
Write-Output 'OWNED_NATIVE_PROGRESS_HOSTED_FIXTURE_PASS'
# Do not recursively delete; the genuine disposable runner owns its lifecycle.
}catch{
 Write-Output ('OWNED_NATIVE_PROGRESS_HOSTED_FIXTURE_FAILURE stage='+$script:stage+' cause='+$script:cause)
 throw
}
