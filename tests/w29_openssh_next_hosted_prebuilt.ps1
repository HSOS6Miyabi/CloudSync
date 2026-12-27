#requires -Version 7.4
# Source-only future owned hosted OpenSSH minimal once. No build/install/service changes.
param(
 [Parameter(Mandatory)][string]$SourceWorktree,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedSource,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedTree,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedProductBase,
 [Parameter(Mandatory)][string]$CliReceipt,
 [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$CliReceiptSHA,
 [Parameter(Mandatory)][string]$TestReceipt,
 [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$TestReceiptSHA,
 [Parameter(Mandatory)][string]$BuildReceipt,
 [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$BuildReceiptSHA,
 [Parameter(Mandatory)][string]$RootGo,
 [Parameter(Mandatory)][ValidateSet('Preflight','Run')][string]$Phase,
 [Parameter(Mandatory)][ValidateSet('Mapped','Copy','Reconnect','Rotated')][string]$Scope,
 [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64' -or $env:GITHUB_ACTIONS -cne 'true'){throw 'HOLD: not a disposable hosted Windows x64 runner'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($id)
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $env:USERNAME -cnotmatch '^[a-zA-Z0-9_-]+$' -or $id.Name -ine ($env:COMPUTERNAME+'\'+$env:USERNAME)){throw 'HOLD: disposable local admin not qualified'}
if($env:GITHUB_RUN_ATTEMPT-cne'1'-or$env:GITHUB_REPOSITORY-cne'HSOS6Miyabi/CloudSync'-or$env:GITHUB_EVENT_NAME-cne'push'-or$env:GITHUB_REF-cne'refs/heads/review/w29-openssh-next-standard-866b-r2-shadow-fix'){throw 'HOLD: exact authorized hosted branch/event/attempt required'}
$event=Get-Content -LiteralPath $env:GITHUB_EVENT_PATH -Raw|ConvertFrom-Json
if($event.created-ne$true-or$event.deleted-ne$false-or$event.forced-ne$false-or$event.before-cne'0000000000000000000000000000000000000000'-or$event.after-cne$ExpectedSource-or$event.ref-cne$env:GITHUB_REF){throw 'HOLD: exact one-time branch creation evidence required'}
if($ExpectedProductBase-cne'866b7845060768a745186a45ffa0fc6cdf95eb26'){throw 'product base changed; independently re-pin before dispatch'}
if($RootGo -cne 'OWNED_OPENSSH_NEXT_SCOPE_ONCE_AFTER_ROOT_GO'){throw 'Root release absent'}
function OrdinaryDir([string]$p){
 $q=Get-Item -LiteralPath $p -Force
 if($q -isnot [IO.DirectoryInfo] -or $q.FullName -cne $p){throw 'exact ordinary directory unavailable'}
 for($d=$q;$null -ne $d;$d=$d.Parent){if($d.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'directory ancestry not ordinary'}}
}
function Pin([string]$p){
 $f=Get-Item -LiteralPath $p -Force
 if($f -isnot [IO.FileInfo] -or $f.FullName -cne $p -or ($f.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'exact ordinary file unavailable'}
 OrdinaryDir $f.Directory.FullName
 @{sha=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash;bytes=$f.Length;path=$f.FullName}
}
function Save([string]$p,$v){
 $f=[IO.File]::Open($p,[IO.FileMode]::CreateNew)
 try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($v|ConvertTo-Json -Depth 10));$f.Write($b);$f.Flush($true)}finally{$f.Dispose()}
}
function SourcePin{
 OrdinaryDir $SourceWorktree
 $head=(& git -C $SourceWorktree rev-parse HEAD).Trim();if($LASTEXITCODE -ne 0){throw 'git source'}
 $tree=(& git -C $SourceWorktree rev-parse 'HEAD^{tree}').Trim();if($LASTEXITCODE -ne 0){throw 'git tree'}
 if((& git -C $SourceWorktree rev-parse 'HEAD~1').Trim()-cne'278e7ed7471e3c84302a3f05fd1e69c0f89f4ae0'-or$LASTEXITCODE-ne0){throw 'reviewed producer parent mismatch'}
 if($head -cne $ExpectedSource -or $tree -cne $ExpectedTree -or $env:GITHUB_SHA -cne $ExpectedSource){throw 'source/tree/host pin mismatch'}
 if(@(& git -C $SourceWorktree status --porcelain --untracked-files=normal).Count -ne 0 -or $LASTEXITCODE -ne 0){throw 'checkout not clean'}
 & git -C $SourceWorktree merge-base --is-ancestor $ExpectedProductBase $ExpectedSource
 if($LASTEXITCODE -ne 0){throw 'product ancestry not qualified'}
 $paths=@(& git -C $SourceWorktree diff --name-only $ExpectedProductBase $ExpectedSource)
 $allowed=@('tests/w29_openssh_next_hosted.rs','tests/w29_openssh_next_hosted_prebuilt.ps1','.github/workflows/w29-openssh-next-hosted.yml')
 if($LASTEXITCODE-ne0-or$paths.Count-ne3-or'tests/w29_openssh_next_hosted.rs'-cnotin$paths-or'tests/w29_openssh_next_hosted_prebuilt.ps1'-cnotin$paths-or'.github/workflows/w29-openssh-next-hosted.yml'-cnotin$paths-or@($paths|Where-Object {$_-cnotin$allowed}).Count){throw 'product closure differs from exact three-file hosted source closure'}
 if((& git -C $SourceWorktree rev-parse 'HEAD:tests/w29_openssh_next_hosted.rs').Trim()-cne'85b611ff773564027eeecab98ffd99d7b2532879'-or$LASTEXITCODE){throw 'exact standalone fixture blob differs'}
}
function Artifact([string]$receipt,[string]$hash,[string]$target,[bool]$test){
 if((Pin $receipt).sha -cne $hash){throw 'external artifact receipt SHA differs'}
 $r=Get-Content -LiteralPath $receipt -Raw|ConvertFrom-Json
  if($r.source-cne$ExpectedSource-or$r.tree-cne$ExpectedTree-or$r.product_base-cne$ExpectedProductBase-or$r.target-cne$target-or$r.profile_test-ne$test-or[string]$r.opt_level-cne'3'-or$r.fresh-ne$false-or$r.natural_exit-ne0-or@($r.features).Count-ne1-or$r.features[0]-cne'webdav-http3'){throw 'actual nonfresh Release artifact provenance differs'}
 $expectedTarget=if($test){Join-Path $SourceWorktree 'tests\w29_openssh_next_hosted.rs'}else{Join-Path $SourceWorktree 'src\main.rs'}
 if($r.target_src_path-cne$expectedTarget-or$r.manifest_path-cne(Join-Path $SourceWorktree 'Cargo.toml')-or$r.package_id-cne('path+file:///'+$SourceWorktree.Replace('\','/')+'#cloudsync@0.1.0')){throw 'exact compiler package/manifest/target differs'}
 if($test){if(@($r.kind)-cnotcontains'test'){throw 'test executable kind differs'}}elseif(@($r.kind)-cnotcontains'bin'){throw 'normal product kind differs'}
 $p=Pin $r.path
 if($p.sha -ine $r.sha256 -or $p.bytes-ne[long]$r.bytes){throw 'artifact bytes or SHA mismatch'}
 if(!$p.path.StartsWith((Join-Path $SourceWorktree 'target\x86_64-pc-windows-msvc\release')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'artifact outside exact hosted build tree'}
 $p
}
function BuildPin{
 if((Pin $BuildReceipt).sha -cne $BuildReceiptSHA){throw 'build receipt SHA differs'}
 $b=Get-Content -LiteralPath $BuildReceipt -Raw|ConvertFrom-Json
  if($b.source-cne$ExpectedSource-or$b.tree-cne$ExpectedTree-or$b.product_base-cne$ExpectedProductBase-or$b.targeted_test_compile-ne$true-or$b.shipping_feature_profile-ne$true-or$b.normal_natural_exit-ne0-or$b.test_natural_exit-ne0-or$b.normal_artifact_receipt_sha-cne$CliReceiptSHA-or$b.test_artifact_receipt_sha-cne$TestReceiptSHA){throw 'actual build gate not qualified'}
 $rawPath=Join-Path ([IO.Path]::GetDirectoryName($BuildReceipt)) 'cargo-terminal.json'
 if((Pin $rawPath).sha-cne$b.cargo_terminal_sha){throw 'actual cargo terminal receipt differs'}
 $raw=Get-Content -LiteralPath $rawPath -Raw|ConvertFrom-Json
 $argv=@('test','--locked','--release','--target','x86_64-pc-windows-msvc','--features','cloudsync/webdav-http3','--test','w29_openssh_next_hosted','--no-run','--message-format=json')
 if($raw.prior_hosted_compile_red_run-ne52185957437-or$raw.prior_hosted_terminal_sha-cne'C75822FAF507D67F8E04FF5D12FD3C05BB8A0747DD88D9F231B356DA62E0DB1E'-or$raw.prior_local_typecheck_red_sha-cne'A67087816001A33F61C41D3FDCC56D1E902D18F35F1090882BFE375F001D956D'-or$raw.corrected_local_typecheck_terminal_sha-cne'CA4E65A6250901A8E142E1A1E3FB3CEC62E3D332446103415DAD3AFB115CB269'-or$raw.local_evidence_assertion-cne'reviewed_external_metadata_not_hosted_local_readback'-or$raw.source-cne$ExpectedSource-or$raw.tree-cne$ExpectedTree-or$raw.natural_exit-ne0-or$raw.rustflags-cne'--cfg reqwest_unstable'-or($raw.argv-join [char]0)-cne($argv-join [char]0)-or$raw.stdout_sha-cnotmatch'^[A-F0-9]{64}$'-or$raw.stderr_sha-cnotmatch'^[A-F0-9]{64}$'){throw 'actual targeted compile receipt differs'}
 foreach($pair in @(@('cargo.jsonl',$raw.stdout_sha),@('cargo.stderr',$raw.stderr_sha))){if((Pin (Join-Path ([IO.Path]::GetDirectoryName($BuildReceipt)) $pair[0])).sha-cne$pair[1]){throw 'raw cargo capture differs'}}
}
function NativePin{
 # Match the fixed native Rust fixture binary root, never a different installation.
 if($env:SystemRoot-cne'C:\Windows'){throw 'HOLD: unexpected Windows installation root'}
 OrdinaryDir $env:SystemRoot
 $list=@()
 foreach($n in @('sshd.exe','sftp-server.exe','ssh-keygen.exe')){
  $p=Join-Path $env:SystemRoot ('System32\OpenSSH\'+$n)
  $f=Pin $p
  $sig=Get-AuthenticodeSignature -LiteralPath $p
  if($sig.Status-ne'Valid' -or $sig.SignerCertificate.Subject-notmatch'(^|,\s*)O=Microsoft Corporation(,|$)'){throw 'existing OpenSSH signature not qualified'}
  $list+=@{name=$n;sha=$f.sha;bytes=$f.bytes;version=(Get-Item -LiteralPath $p).VersionInfo.FileVersion}
 }
 $list
}
SourcePin;BuildPin
$cli=Artifact $CliReceipt $CliReceiptSHA 'cloudsync' $false
$test=Artifact $TestReceipt $TestReceiptSHA 'w29_openssh_next_hosted' $true
$native=NativePin
$runnerTemp=(Get-Item -LiteralPath $env:RUNNER_TEMP).FullName;OrdinaryDir $runnerTemp
$evidence=Get-Item -LiteralPath $EvidenceDirectory
if($evidence.FullName -cne $EvidenceDirectory -or $evidence.Parent.FullName -cne $runnerTemp -or $evidence.Name-cne('w29-openssh-next-evidence-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT+'-'+$Scope)){throw 'evidence scope invalid'}
OrdinaryDir $EvidenceDirectory
if(@(Get-ChildItem -LiteralPath $EvidenceDirectory -Force).Count-ne0){throw 'prior evidence/claims present; no repeat'}
$free=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($runnerTemp)).AvailableFreeSpace
if($free-lt(1GB+64MB)){throw 'fixture disk reserve unavailable'}
$proof=@{source=$ExpectedSource;tree=$ExpectedTree;product_base=$ExpectedProductBase;cli_receipt_sha=$CliReceiptSHA;test_receipt_sha=$TestReceiptSHA;build_receipt_sha=$BuildReceiptSHA;cli_sha=$cli.sha;cli_bytes=$cli.bytes;test_sha=$test.sha;test_bytes=$test.bytes;native=$native;hosted=$true;admin=$true;free=$free;scope=$Scope;scopeKind='one distinct owned actual IPv4 standard OpenSSH scope; no real NAS/old minimal repeat'}
Save (Join-Path $EvidenceDirectory 'preflight.json') $proof
if($Phase-ceq'Preflight'){exit 0}
# One shot only. Private fixture path is separate from shareable evidence.
$root=Join-Path $runnerTemp ('w29-openssh-next-private-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $root){throw 'private path exists'}
[IO.Directory]::CreateDirectory($root)|Out-Null
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($id.User);$acl.SetAccessRuleProtection($true,$false)
foreach($sid in @($id.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
Set-Acl -LiteralPath $root -AclObject $acl
$actual=Get-Acl -LiteralPath $root
if(!$actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value-cne$id.User.Value -or @($actual.Access|Where-Object { $_.AccessControlType-ne'Allow' -or $_.IsInherited -or $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -cnotin @($id.User.Value,'S-1-5-18') }).Count-ne0){throw 'private fixture ACL readback failed'}
OrdinaryDir $root
$claim=[IO.File]::Open((Join-Path $EvidenceDirectory 'selector.once'),[IO.FileMode]::CreateNew);$claim.Dispose()
$scopeMap=@{
 Mapped=@{selector='w29_sftp_openssh_mapped_initial_only';go='MAPPED_INITIAL_ONLY';passTag='OPENSSH_NEXT_MAPPED_INITIAL_PASS bytes=8193';phases=@('mapped-init');required=@('OPENSSH_NEXT_MAPPING_QUALIFIED')}
 Copy=@{selector='w29_sftp_openssh_server_copy_new_duplicate_only';go='SERVER_COPY_NEW_DUPLICATE_ONLY';passTag='OPENSSH_NEXT_VERIFIED_SERVER_COPY_PASS bytes=131089 copies=1 client_full_digest=true';phases=@('copy-init','copy-new');required=@('OPENSSH_NEXT_COPY_PREREQUISITE')}
 Reconnect=@{selector='w29_sftp_openssh_same_host_reconnect_only';go='SAME_HOST_RECONNECT_ONLY';passTag='OPENSSH_NEXT_SAME_HOST_RECONNECT_PASS';phases=@('reconnect-init','reconnect-live');required=@('OPENSSH_NEXT_PRIOR_JOB_RETIRED','OPENSSH_NEXT_TYPED_TRANSPORT_LOSS','OPENSSH_NEXT_RESTARTED_OWNED_JOB')}
 Rotated=@{selector='w29_sftp_openssh_rotated_binding_rejection_only';go='ROTATED_BINDING_ONLY';passTag='OPENSSH_NEXT_ROTATED_BINDING_HOLD_PASS';phases=@('reconnect-init','reconnect-live');required=@('OPENSSH_NEXT_PRIOR_JOB_RETIRED','OPENSSH_NEXT_TYPED_TRANSPORT_LOSS','OPENSSH_NEXT_RESTARTED_OWNED_JOB')}
}
$spec=$scopeMap[$Scope];$selector=$spec.selector
$i=[Diagnostics.ProcessStartInfo]::new($test.path);$i.UseShellExecute=$false;$i.CreateNoWindow=$true;$i.RedirectStandardOutput=$true;$i.RedirectStandardError=$true;$i.WorkingDirectory=$root
foreach($k in @($i.Environment.Keys)){if($k-match'^(CLOUDSYNC_|CS_|WPS_|NWAFU_|RESTIC_|AWS_|HTTP_PROXY$|HTTPS_PROXY$|ALL_PROXY$)'){[void]$i.Environment.Remove($k)}}
$i.Environment['CLOUDSYNC_W29_HOSTED_OPENSSH_ONLY']='1';$i.Environment['CLOUDSYNC_W29_NEXT_GO']=$spec.go;$i.Environment['CLOUDSYNC_W29_HOSTED_CLI']=$cli.path;$i.Environment['TEMP']=$root;$i.Environment['TMP']=$root;$i.Environment['CLOUDSYNC_W29_NEXT_PRIVATE_ROOT']=$root
foreach($a in @($selector,'--ignored','--exact','--nocapture','--test-threads=1','--color','never')){$i.ArgumentList.Add($a)}
$proc=[Diagnostics.Process]::new();$proc.StartInfo=$i
$start=[IO.File]::Open((Join-Path $EvidenceDirectory 'start.json'),[IO.FileMode]::CreateNew)
$lifecycle=[IO.File]::Open((Join-Path $EvidenceDirectory 'terminal.json'),[IO.FileMode]::CreateNew)
$start.Flush($true);$lifecycle.Flush($true)
$pid2=$null;$birth=$null;$imageVerified=$false;$terminal=$null;$errorType=$null;$drains=@();$pass=$false;$markers=$null;$features=$null;$continuationSafe=$false
$held=[Collections.Generic.List[IO.FileStream]]::new()
function CheckHeld($stream,$pin){
 if($stream.Length-ne$pin.bytes){throw 'held executable extent differs'}
 $stream.Position=0;if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))-cne$pin.sha-or(Pin $pin.path).sha-cne$pin.sha){throw 'held executable SHA differs'}
 $stream.Position=0
}
try{
 foreach($pin in @($cli,$test)){
  $h=[IO.File]::Open($pin.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$held.Add($h);CheckHeld $h $pin
 }
 if(!$proc.Start()){throw 'owned selector spawn failed'}
 $pid2=$proc.Id;$birth=$proc.StartTime.ToUniversalTime().ToFileTimeUtc()
 $imageVerified=[IO.Path]::GetFullPath($proc.MainModule.FileName) -ieq $test.path
 if(!$imageVerified){throw 'owned selector image mismatch'}
 $startBytes=[Text.UTF8Encoding]::new($false).GetBytes((@{selector=$selector;pid=$pid2;birth=$birth;image_verified=$imageVerified}|ConvertTo-Json));$start.Write($startBytes);$start.Flush($true)
 foreach($stream in @($proc.StandardOutput.BaseStream,$proc.StandardError.BaseStream)){
  $buf=[byte[]]::new(65536);$name=if($drains.Count-eq0){'stdout'}else{'stderr'}
  $file=[IO.File]::Open((Join-Path $root ($name+'.prefix')),[IO.FileMode]::CreateNew)
  $drains+=@{name=$name;stream=$stream;buffer=$buf;file=$file;task=$stream.ReadAsync($buf,0,$buf.Length);total=[long]0;stored=[long]0;done=$false;writeError=$false}
 }
 $deadline=[DateTime]::UtcNow.AddSeconds(420);$drainDeadline=$null
 while($true){
  foreach($d in $drains){
   if(!$d.done -and $d.task.IsCompleted){
    $n=$d.task.GetAwaiter().GetResult()
    if($n-eq0){$d.done=$true;continue}
    $d.total += $n;$keep=[int][Math]::Min($n,2MB-$d.stored)
    if($keep-gt0 -and !$d.writeError){try{$d.file.Write($d.buffer,0,$keep);$d.stored+=$keep}catch{$d.writeError=$true}}
    $d.task=$d.stream.ReadAsync($d.buffer,0,$d.buffer.Length)
   }
  }
  if($null-eq$terminal -and $proc.HasExited){$terminal=$proc.ExitCode;$drainDeadline=[DateTime]::UtcNow.AddSeconds(10)}
  if($null-ne$terminal -and @($drains|Where-Object{!$_.done}).Count-eq0){break}
  if(($null-eq$terminal -and [DateTime]::UtcNow-ge$deadline) -or ($null-ne$terminal -and [DateTime]::UtcNow-ge$drainDeadline)){throw 'owned natural terminal or drain deadline HOLD'}
  Start-Sleep -Milliseconds 20
 }
 foreach($d in $drains){$d.file.Flush($true);$d.file.Dispose()}
 $complete=@($drains|Where-Object{!$_.done -or $_.writeError -or $_.total-ne$_.stored -or $_.total-gt2MB}).Count-eq0
 if(!$complete){throw 'owned selector capture overflow HOLD'}
 $text=[Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes((Join-Path $root 'stdout.prefix')))
 # Only fixed marker flags/numeric values; raw logs and keys never copied.
 $markers=@{job_absent=($text-match'(?m)^OPENSSH_NEXT_OWNED_JOB_ABSENT\r?$');one_test=($text-match'(?m)^running 1 test\r?$');test_pass=($text-match'(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;');scope_pass=($text-match('(?m)^'+[regex]::Escape($spec.passTag)+'\r?$'))}
 $spawned=@([regex]::Matches($text,'(?m)^OPENSSH_NEXT_CLI_SPAWNED phase=([a-z-]+)\r?$')|ForEach-Object{$_.Groups[1].Value})
 $natural=@([regex]::Matches($text,'(?m)^OPENSSH_NEXT_CLI_TERMINAL phase=([a-z-]+)\r?$')|ForEach-Object{$_.Groups[1].Value})
 $required=@{};foreach($tag in $spec.required){$required[$tag]=($text-match('(?m)^'+[regex]::Escape($tag)+'\r?$'))}
 $exactLifecycle=($spawned.Count-eq$spec.phases.Count-and($spawned-join '|')-ceq($spec.phases-join '|')-and($natural-join '|')-ceq($spawned-join '|'))
 $knownRetired=$markers.job_absent-and$spawned.Count-gt0-and$spawned.Count-le$spec.phases.Count-and($natural-join '|')-ceq($spawned-join '|')
 for($i2=0;$i2-lt$spawned.Count;$i2++){if($spawned[$i2]-cne$spec.phases[$i2]){$knownRetired=$false}}
 $features=@{spawned=$spawned;natural=$natural;required=$required;exactLifecycle=$exactLifecycle;knownRetired=$knownRetired;server_hash_qualified=$false}
 # Requalify even a naturally RED case before any subsequent independent scope.
 CheckHeld $held[0] $cli;CheckHeld $held[1] $test;SourcePin;BuildPin
 if((Artifact $CliReceipt $CliReceiptSHA 'cloudsync' $false).sha-cne$cli.sha -or (Artifact $TestReceipt $TestReceiptSHA 'w29_openssh_next_hosted' $true).sha-cne$test.sha){throw 'post-run artifact differs'}
 $postNative=@(NativePin);if($postNative.Count-ne$native.Count){throw 'post-run native tools differ'};for($j=0;$j-lt$native.Count;$j++){foreach($key in @('name','sha','bytes','version')){if($postNative[$j][$key]-cne$native[$j][$key]){throw 'post-run native tools differ'}}}
 $continuationSafe=$null-ne$terminal-and$knownRetired
 $pass=$terminal-eq0-and@($markers.Values|Where-Object{!$_}).Count-eq0-and@($required.Values|Where-Object{!$_}).Count-eq0-and$exactLifecycle
 if(!$pass){throw 'owned selector natural RED or unresolved HOLD; no retry'}
}catch{$errorType=$_.Exception.GetType().Name;$pass=$false}
finally{
 $rows=@();foreach($d in $drains){$d.file.Dispose();$rows+=@{stream=$d.name;total=$d.total;stored=$d.stored;done=$d.done;truncated=($d.total-gt2MB);write_error=$d.writeError}}
 $r=@{scope=$Scope;selector=$selector;continuationSafe=$continuationSafe;pid=$pid2;birth=$birth;image_verified=$imageVerified;natural_exit=$terminal;pass=$pass;error_type=$errorType;streams=$rows;markers=$markers;observed_features=$features;preflight_sha=(Get-FileHash -LiteralPath (Join-Path $EvidenceDirectory 'preflight.json')).Hash;raw_shared=$false}
 $b=[Text.UTF8Encoding]::new($false).GetBytes(($r|ConvertTo-Json -Depth 8));$lifecycle.Write($b);$lifecycle.Flush($true);$start.Dispose();$lifecycle.Dispose();$proc.Dispose();foreach($h in $held){$h.Dispose()}
}
if(!$pass){exit 1};exit 0
