param([ValidateSet('','aarch64-pc-windows-msvc')][string]$Target='',
      [ValidateSet('history_restore_stage_quota_failure_preserves_live_history_and_retry_identity','complete_stage_cancel_before_commit_preserves_old_version_over_loopback_reopen','durable_commit_with_unreceived_loopback_reply_retries_without_second_publication','ordinary_native_localized_edit_counts_chunk_requests_and_preserves_history','ordinary_native_two_clients_same_baseline_keep_both_conflicting_edits')][string]$Fixture='history_restore_stage_quota_failure_preserves_live_history_and_retry_identity')
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') { throw 'Requires genuine disposable GitHub-hosted runner' }
$nativeTransport = $Fixture -cne 'history_restore_stage_quota_failure_preserves_live_history_and_retry_identity'
if($nativeTransport -and !$IsWindows) { throw 'Native transport fixture requires Windows' }
if([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or ![IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) { throw 'Runner TEMP is not a fully qualified local path' }
$base=[IO.Path]::GetFullPath($env:RUNNER_TEMP)
function Assert-OrdinaryAncestors([string]$Path) {
    for($current=[IO.DirectoryInfo]::new($Path); $null -ne $current; $current=$current.Parent) {
        $item=Get-Item -LiteralPath $current.FullName -Force
        if(!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Runner TEMP ancestry is not an ordinary directory' }
    }
}
Assert-OrdinaryAncestors $base
$prefix=if($nativeTransport){'cs-native-transport-'}else{'cs-quota-restore-'}
$parent=Join-Path $base ($prefix+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $parent) { throw 'Private fixture parent already exists' }
if($IsWindows) {
    if([IO.Path]::GetPathRoot($base) -cne 'D:\') { throw 'Fixture requires genuine hosted D: TEMP; no alternate path' }
    $volume=Get-Volume -DriveLetter D
    if($volume.FileSystem -ne 'NTFS' -or $volume.DriveType -ne 'Fixed') { throw 'Fixture requires actual fixed NTFS' }
    New-Item -ItemType Directory -Path $parent -ErrorAction Stop | Out-Null
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true,$false)
    foreach($id in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $parent -AclObject $acl
    $actual=Get-Acl -LiteralPath $parent
    if(!$actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or $actual.Access.Count -ne 3) { throw 'Private fixture ACL not established' }
    $actualIds=@($actual.Access|ForEach-Object {$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value})
    if(@($actualIds|Sort-Object -Unique).Count -ne 3 -or $sid.Value -notin $actualIds -or 'S-1-5-18' -notin $actualIds -or 'S-1-5-32-544' -notin $actualIds) { throw 'Private fixture ACL identities mismatch' }
    if(@($actual.Access|Where-Object {$_.AccessControlType -ne 'Allow' -or $_.IsInherited -or $_.FileSystemRights -ne 'FullControl'}).Count) { throw 'Private fixture ACL rights mismatch' }
} elseif($IsLinux -or $IsMacOS) {
    if($IsLinux) {
        $mount=@(& findmnt -n -o FSTYPE,SOURCE -T $base)
        if($LASTEXITCODE -ne 0 -or $mount.Count -ne 1 -or $mount[0] -notmatch '^(ext4|xfs|btrfs)\s+/dev/[^\s]+$') { throw 'Runner TEMP is not verified local disk filesystem' }
    } else {
        $mount=@(& df -P $base)
        if($LASTEXITCODE -ne 0 -or $mount.Count -ne 2 -or $mount[1] -notmatch '^/dev/disk\S+\s') { throw 'Runner TEMP is not verified local disk filesystem' }
    }
    & python3 -c 'import os,stat,sys,pathlib; p=pathlib.Path(sys.argv[1]); assert p.is_absolute(); assert all(stat.S_ISDIR(q.lstat().st_mode) for q in p.parent.parents); assert stat.S_ISDIR(p.parent.lstat().st_mode); os.mkdir(p,0o700); s=p.lstat(); assert stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700' $parent
    if($LASTEXITCODE -ne 0) { throw 'Private fixture mode/owner not established' }
} else { throw 'Unsupported disposable runner OS' }
Assert-OrdinaryAncestors $parent
if(@(Get-ChildItem -LiteralPath $parent -Force).Count) { throw 'Fixture parent not empty' }
$test=$Fixture
$binary=if($nativeTransport){'native_transport_receipt_candidate'}else{'storage'}
$cargoArgs=@('test','--locked')
if($Target) { $cargoArgs+=@('--target',$Target) }
$cargoArgs+=@('--test',$binary,$test,'--','--exact','--nocapture','--test-threads=1')
$old=$env:CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT
try {
    $env:CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT=$parent
    $PSNativeCommandUseErrorActionPreference=$false
    $output=@(& cargo @cargoArgs 2>&1|ForEach-Object {$_.ToString()})
    $code=$LASTEXITCODE
    $output|Write-Output
    if($code -ne 0 -or @($output -cmatch '^running 1 test$').Count -ne 1 -or @($output -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;').Count -ne 1) { throw 'Required exact owned defensive fixture failed or was not executed' }
} finally { $env:CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT=$old }
# No recursive deletion: the genuine disposable runner owns its lifecycle.
