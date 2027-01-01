#requires -Version 7.4
# Synthetic ACL qualification only. No production code, registry, real root or UAC.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureRoot)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or ![IO.Path]::IsPathFullyQualified($FixtureRoot)){throw 'Explicit absolute Windows fixture required'}
$root=[IO.Path]::GetFullPath($FixtureRoot)
if($root -cne $FixtureRoot -or (Test-Path -LiteralPath $root)){throw 'Fixture must be absent and exact'}
for($q=[IO.Path]::GetDirectoryName($root);$q;$q=[IO.Path]::GetDirectoryName($q)){
  $i=Get-Item -LiteralPath $q -Force
  if(!$i.PSIsContainer -or ($i.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Unqualified fixture ancestor'}
}
$drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($root));if($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ine 'NTFS'){throw 'Owned fixture requires local fixed NTFS'}
[void](New-Item -ItemType Directory -Path $root -ErrorAction Stop)
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try {
  $owner=$identity.User
  $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
  $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
  $dest=Join-Path $root 'ordinary-parent';$work=Join-Path $root 'protected-work'
  foreach($d in $dest,$work){[void](New-Item -ItemType Directory -Path $d -ErrorAction Stop)}
  # Both owned directories are synthetic. Their children inherit different
  # owner/group/DACL shapes. No protected or ordinary user's real file is changed.
  function Set-OwnParentAcl([string]$Path,[bool]$IncludeAdmins){
    $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($owner);$acl.SetAccessRuleProtection($true,$false)
    $sids=@($owner,$system);if($IncludeAdmins){$sids+= $admins}
    foreach($sid in $sids){
      $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
      $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
  }
  Set-OwnParentAcl $dest $true;Set-OwnParentAcl $work $false
  $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
  function Descriptor([string]$Path){
    $i=Get-Item -LiteralPath $Path -Force
    if($i.PSIsContainer -or ($i.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Expected ordinary synthetic file'}
    $a=Get-Acl -LiteralPath $Path
    $sddl=$a.GetSecurityDescriptorSddlForm($sections)
    $sha=(Get-InstallerBlake3 -InputObject ([Text.Encoding]::Unicode.GetBytes($sddl)))
    [ordered]@{sha=$sha;protected=$a.AreAccessRulesProtected;inheritedCount=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object IsInherited).Count;currentOwner=($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $owner.Value)}
  }
  function Create-New([string]$Path,[byte[]]$Data){$file=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$file.Write($Data);$file.Flush($true)}finally{$file.Dispose()}}
  $active=Join-Path $dest 'file.txt';$same=Join-Path $dest '.cloudsync-localapply-stage-fixture.tmp';$private=Join-Path $work 'private-stage.tmp'
  $old=[Text.Encoding]::UTF8.GetBytes('synthetic prior');$new=[Text.Encoding]::UTF8.GetBytes('synthetic new')
  Create-New $active $old
  Create-New $same ([byte[]]@());Create-New $private ([byte[]]@())
  $a=Descriptor $active;$b=Descriptor $same;$c=Descriptor $private
  if(!$a.currentOwner -or !$b.currentOwner -or !$c.currentOwner -or $a.protected -or $b.protected -or $a.inheritedCount -lt 1 -or $b.inheritedCount -lt 1){throw 'Inherited fixture shape not qualified'}
  if($a.sha -cne $b.sha){throw 'Ordinary same-parent ACL descriptors differ; HOLD'}
  if($a.sha -ceq $c.sha){throw 'Negative private-work control unexpectedly equal; HOLD'}
  # Only matched sibling is written. The private-stage mismatch never receives data.
  $ss=[IO.File]::Open($same,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$ss.Write($new);$ss.Flush($true)}finally{$ss.Dispose()}
  $moved=Join-Path $dest 'same-parent-readback.tmp';[IO.File]::Move($same,$moved,$false)
  $after=Descriptor $moved;$aAfter=Descriptor $active
  if($after.sha-cne$a.sha -or $aAfter.sha-cne$a.sha -or (Get-Content -LiteralPath $active -Raw)-cne'synthetic prior' -or (Get-Content -LiteralPath $moved -Raw)-cne'synthetic new' -or (Get-Item -LiteralPath $private).Length-ne0){throw 'Descriptor/content postcondition failed'}
  # No replacement is attempted; this is not a CAS or crash-recovery test.
  [ordered]@{state='ACTUAL_OWNED_NTFS_ACL_QUALIFICATION';sameParentEqual=$true;privateWorkMismatch=$true;afterSameParentNoReplaceEqual=$true;originalPreserved=$true;privateStageEmpty=$true;descriptorEvidence=[ordered]@{active=$a;sameParent=$b;privateWork=$c;afterRename=$after};notProduction=$true;notHandleCAS=$true;notCrashQualified=$true;fixtureRetained=$true}|ConvertTo-Json -Depth 6
} finally {$identity.Dispose()}
