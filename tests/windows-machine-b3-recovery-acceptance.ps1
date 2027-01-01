#requires -Version 7.4
param(
  [Parameter(Mandatory)][switch]$RunDisposableMachine,
  [Parameter(Mandatory)][string]$ExpectedComputerName,
  [Parameter(Mandatory)][string]$Setup,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$SetupBLAKE3,
  [Parameter(Mandatory)][long]$SetupBytes,
  [Parameter(Mandatory)][string]$InstalledMemberEvidence,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$InstalledMemberEvidenceBLAKE3,
  [Parameter(Mandatory)][long]$InstalledMemberEvidenceBytes,
  [Parameter(Mandatory)][string]$BaselineSetup,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$BaselineSetupBLAKE3,
  [Parameter(Mandatory)][long]$BaselineSetupBytes,
  [Parameter(Mandatory)][string]$BaselineMemberEvidence,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$BaselineMemberEvidenceBLAKE3,
  [Parameter(Mandatory)][long]$BaselineMemberEvidenceBytes,
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$')][string]$ExpectedRunId,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCheckoutSha,
  [Parameter(Mandatory)][string]$EvidenceRoot
)
. (Join-Path $PSScriptRoot 'windows-machine-b3-admission.ps1')
if($env:GITHUB_JOB -cne 'recovery'){throw 'Exact disposable recovery job required'}

$baselineArtifactDir=(Assert-Ordinary (Join-Path $checkout 'dist\baseline-installer') $true).FullName
$baselineSetupItem=Assert-Ordinary $BaselineSetup $false
if($baselineSetupItem.DirectoryName-cne$baselineArtifactDir -or $baselineSetupItem.Name-cnotmatch'^CloudSync-Setup-[0-9]+\.[0-9]+\.[0-9]+-x64\.exe$'){throw 'Exact baseline x64 artifact scope required'}
$baselineSidecar=Assert-Ordinary ($BaselineSetup+'.blake3') $false
$baselineEntries=@(Get-ChildItem -LiteralPath $baselineArtifactDir -Force)
if($baselineEntries.Count-ne2 -or @($baselineEntries|Where-Object{$_.FullName-cnotin@($BaselineSetup,$baselineSidecar.FullName)}).Count){throw 'Exact baseline setup and sidecar only required'}
function Assert-BaselineSetupPin {
  $a=Assert-Ordinary $BaselineSetup $false;$b=Assert-Ordinary ($BaselineSetup+'.blake3') $false
  if($BaselineSetupBytes-le0 -or $a.Length-ne$BaselineSetupBytes -or (Get-InstallerBlake3 -Path $a.FullName).ToLowerInvariant()-cne$BaselineSetupBLAKE3 -or $b.Length-le0 -or $b.Length-gt256 -or (Get-AuthenticodeSignature -LiteralPath $a.FullName).Status-ne'NotSigned'){throw 'Bound unsigned baseline setup artifact differs'}
  $record=(Get-Content -LiteralPath $b.FullName -Raw).TrimEnd("`r","`n")
  if($record-cne($BaselineSetupBLAKE3+'  '+$a.Name)){throw 'Bound baseline setup sidecar differs'}
}
Assert-BaselineSetupPin

# HOLD unless an independent, root-pinned companion has proven exact installed
# member bytes for each package, including the runtime-created Inno uninstaller
# and its data. Compiler input membership alone is insufficient.
function Exact-JsonFields($Object,[string[]]$Fields) {
  $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($prop in $Object.EnumerateObject()){if(!$names.Add($prop.Name)){throw 'Duplicate evidence property'}}
  if(!$names.SetEquals($Fields)){throw 'Evidence schema differs'}
}
function Open-PinnedJson($Item,[string]$ExpectedHash) {
  $stream=[IO.File]::OpenRead($Item.FullName)
  try{
    if($stream.Length-ne$Item.Length -or $stream.Length-le0 -or $stream.Length-gt16384){throw 'HOLD companion length differs'}
    $raw=[byte[]]::new([int]$stream.Length)
    $stream.ReadExactly($raw,0,$raw.Length)
  }finally{$stream.Dispose()}
  if((Get-InstallerBlake3 -InputObject $raw).ToLowerInvariant()-cne$ExpectedHash){throw 'HOLD companion digest differs'}
  return [System.Text.Json.JsonDocument]::Parse([Text.UTF8Encoding]::new($false,$true).GetString($raw))
}
function Read-MemberEvidence {
  param(
    [string]$Role = 'candidate'
  )
  $isBaseline = $Role -ceq 'baseline'
  $expectedPinPath = Join-Path $checkout $(if($isBaseline){'dist\b3-baseline-member-pins.json'}else{'dist\b3-installed-member-pins.json'})
  $expectedReadbackPath = Join-Path $checkout $(if($isBaseline){'dist\b3-baseline-member-readback.json'}else{'dist\b3-installed-member-readback.json'})
  $actualPinPath = if($isBaseline){$BaselineMemberEvidence}else{$InstalledMemberEvidence}
  $pinBlake3 = if($isBaseline){$BaselineMemberEvidenceBLAKE3}else{$InstalledMemberEvidenceBLAKE3}
  $pinBytes = if($isBaseline){$BaselineMemberEvidenceBytes}else{$InstalledMemberEvidenceBytes}
  $pkgBlake3 = if($isBaseline){$BaselineSetupBLAKE3}else{$SetupBLAKE3}
  $pkgBytes = if($isBaseline){$BaselineSetupBytes}else{$SetupBytes}

  if($actualPinPath-cne$expectedPinPath -or $pinBytes-le0 -or $pinBytes-gt16384){throw "HOLD exact companion member evidence required for $Role"}
  $item=Assert-Ordinary $actualPinPath $false
  if($item.Length-ne$pinBytes){throw "HOLD companion evidence pin differs for $Role"}
  $doc=Open-PinnedJson $item $pinBlake3
  try{
    $r=$doc.RootElement
    Exact-JsonFields $r @('schema','checkout_sha','setup_blake3','setup_bytes','generation','qualification','qualification_receipt_blake3','files')
    if($r.GetProperty('schema').GetInt32()-ne1 -or $r.GetProperty('checkout_sha').GetString()-cne$ExpectedCheckoutSha -or
       $r.GetProperty('setup_blake3').GetString()-cne$pkgBlake3 -or $r.GetProperty('setup_bytes').GetInt64()-ne$pkgBytes -or
       $r.GetProperty('qualification').GetString()-cne'INDEPENDENT_EXACT_INSTALLED_MEMBER_READBACK' -or
       $r.GetProperty('qualification_receipt_blake3').GetString()-cnotmatch'^[0-9a-f]{64}$'){throw "HOLD unqualified companion evidence for $Role"}
    $gen=$r.GetProperty('generation').GetString()
    if($gen-cnotmatch'^[0-9a-f]{64}$'){throw "HOLD invalid exact generation pin for $Role"}
    $members=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $expected=@('cloudsync.exe','Initialize-MachineRegistration.ps1','register-shell-machine.ps1','Validate-ShellGeneration.ps1','InstallerBlake3.ps1','selection-settings-package-guard.ps1','cloudsync-release-hash.exe','unins000.exe','unins000.dat')
    foreach($f in $r.GetProperty('files').EnumerateArray()){
      Exact-JsonFields $f @('name','bytes','blake3')
      $name=$f.GetProperty('name').GetString();$bytes=$f.GetProperty('bytes').GetInt64();$digest=$f.GetProperty('blake3').GetString()
      if($name-cnotin$expected -or $bytes-le0 -or $digest-cnotmatch'^[0-9a-f]{64}$' -or $members.ContainsKey($name)){throw "HOLD invalid member pin for $Role"}
      $members.Add($name,[pscustomobject]@{Bytes=$bytes;Blake3=$digest})
    }
    if($members.Count-ne$expected.Count){throw "HOLD incomplete member evidence for $Role"}
    $readback=Assert-Ordinary $expectedReadbackPath $false
    if($readback.Length-le0 -or $readback.Length-gt16384){throw "HOLD companion readback receipt pin differs for $Role"}
    $proof=Open-PinnedJson $readback ($r.GetProperty('qualification_receipt_blake3').GetString())
    try{
      $v=$proof.RootElement
      Exact-JsonFields $v @('schema','status','checkout_sha','setup_blake3','setup_bytes','generation','files')
      if($v.GetProperty('schema').GetInt32()-ne1 -or $v.GetProperty('status').GetString()-cne'INDEPENDENT_EXACT_INSTALLED_MEMBER_READBACK' -or
         $v.GetProperty('checkout_sha').GetString()-cne$ExpectedCheckoutSha -or $v.GetProperty('setup_blake3').GetString()-cne$pkgBlake3 -or
         $v.GetProperty('setup_bytes').GetInt64()-ne$pkgBytes -or $v.GetProperty('generation').GetString()-cne$gen){throw "HOLD companion receipt binding differs for $Role"}
      $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
      foreach($file in $v.GetProperty('files').EnumerateArray()){
        Exact-JsonFields $file @('name','bytes','blake3')
        $n=$file.GetProperty('name').GetString()
        if(!$members.ContainsKey($n) -or !$seen.Add($n) -or $file.GetProperty('bytes').GetInt64()-ne$members[$n].Bytes -or
           $file.GetProperty('blake3').GetString()-cne$members[$n].Blake3){throw "HOLD companion receipt member differs for $Role"}
      }
      if($seen.Count-ne$members.Count){throw "HOLD incomplete readback receipt for $Role"}
    }finally{$proof.Dispose()}
    return [pscustomobject]@{
      Role=$Role
      Version=$(if($isBaseline){'0.0.99'}else{'0.1.4'})
      SetupPath=$(if($isBaseline){$BaselineSetup}else{$Setup})
      SetupBlake3=$pkgBlake3
      SetupBytes=$pkgBytes
      PinBlake3=$pinBlake3
      ReceiptBlake3=$r.GetProperty('qualification_receipt_blake3').GetString()
      Generation=$gen
      Members=$members
    }
  }finally{$doc.Dispose()}
}

$script:transactionData=$null
$script:installedRole=$null
function Get-RoleEvidence([string]$Role) {
  if($Role -ceq 'baseline'){return $baselineEvidence}
  if($Role -ceq 'candidate'){return $memberEvidence}
  throw "Unknown package role $Role"
}
function Install-PackageAndBind([string]$Role,[string]$LogName,[switch]$AllowExistingInstall) {
  $ev=Get-RoleEvidence $Role
  $logPath=Join-Path $EvidenceRoot $LogName
  if((Test-Path -LiteralPath $logPath) -or (!$AllowExistingInstall -and (Test-Path -LiteralPath $install))){throw "Fresh setup and log required for $LogName"}
  $script:transactionData=$null
  $script:installedRole=$null
  $result=Run-Exe $ev.SetupPath ($setupArgs + @('/TASKS=desktopicon', "/LOG=$logPath"))
  if($result-ne0){throw "Setup failed for $LogName ($Role) with exit $result"}
  if($Role -ceq 'baseline'){Assert-BaselineSetupPin}else{Assert-SetupPin}
  $proof=Read-SetupUninstallProof $logPath $ev.Generation
  if($proof.Exe -cne $ev.Members['unins000.exe'].Blake3){throw "Setup committed a different uninstaller for $Role"}
  $script:transactionData=$proof
  $script:installedRole=$Role
  Assert-InstalledFiles $Role
  if((Key-Value $uninstallKey 'DisplayVersion')-cne$ev.Version){throw "DisplayVersion mismatch for $Role"}
}
function Install-FreshAndBind([string]$LogName) {
  Install-PackageAndBind 'candidate' $LogName
}
function Assert-InstalledFiles([string]$Role = 'candidate') {
  $ev=Get-RoleEvidence $Role
  $again=Read-MemberEvidence -Role $Role
  if($again.Generation-cne$ev.Generation){throw 'Companion generation changed'}
  foreach($name in $ev.Members.Keys){
    $pin=$ev.Members[$name];$fresh=$again.Members[$name]
    if($null-eq$fresh -or $fresh.Bytes-ne$pin.Bytes -or $fresh.Blake3-cne$pin.Blake3){throw 'Companion member changed'}
    if($name -ceq 'unins000.dat'){
      if($null-eq$script:transactionData -or $script:installedRole-cne$Role){throw 'Missing setup transaction data proof'}
      $pin=$script:transactionData
    }
    $item=Assert-Ordinary (Join-Path $install $name) $false
    if($item.Length-ne$pin.Bytes -or (Get-InstallerBlake3 -Path $item.FullName).ToLowerInvariant()-cne$pin.Blake3){throw "Exact installed member pin differs for $name ($Role)"}
  }
  if((Key-Value $markerKey 'ShellGeneration')-cne$ev.Generation){throw "Exact installed generation differs for $Role"}
  $manifest=Assert-Ordinary (Join-Path $install ('shell-generations\'+$ev.Generation+'\shell-generation.manifest')) $false
  if((Get-InstallerBlake3 -Path $manifest.FullName).ToLowerInvariant()-cne$ev.Generation){throw "Exact generation manifest differs for $Role"}
}
function Assert-ActiveComAndCensus([string]$Role = 'candidate') {
  $ev=Get-RoleEvidence $Role
  $roleIds=if($Role -ceq 'baseline'){@($ids|Where-Object{!$_.EndsWith('40}')})}else{$ids}
  foreach($id in $roleIds){
    $leaf=if($id.EndsWith('50}')){'CloudSyncThumbnail.dll'}else{'CloudSyncShell.dll'}
    $expectedTarget=Join-Path $install ('shell-generations\'+$ev.Generation+'\'+$leaf)
    $actualTarget=Key-Value "Software\Classes\CLSID\$id\InprocServer32" ''
    if($actualTarget -cne $expectedTarget -or !(Test-Path -LiteralPath $expectedTarget)){
      throw "COM InprocServer32 mismatch for $id ($Role)"
    }
  }
  if($Role -ceq 'baseline'){
    $hasRoot=Key-Value 'Software\Classes\*\shell\CloudSync' 'ExplorerCommandHandler'
    if($hasRoot){
      foreach($rt in $rootVerbTypes){if((Key-Value "Software\Classes\$rt\shell\CloudSync" 'ExplorerCommandHandler') -ine '{c41ee697-c171-4b53-bc66-d48830897a40}'){throw "Baseline cascading verb mismatch on $rt"}}
    }else{
      foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){if(!(Key-Value "Software\Classes\$t\shell\CloudSync.$v" 'ExplorerCommandHandler')){throw "Missing baseline Explorer verb handler CloudSync.$v on $t"}}}
    }
  }else{
    foreach($rt in $rootVerbTypes){
      $handler=Key-Value "Software\Classes\$rt\shell\CloudSync" 'ExplorerCommandHandler'
      if($handler -ine '{c41ee697-c171-4b53-bc66-d48830897a40}'){throw "Missing cascading Explorer verb handler CloudSync on $rt"}
    }
    foreach($v in $verbs.Keys){
      foreach($t in $verbs[$v]){
        if($null -ne (Key-Value "Software\Classes\$t\shell\CloudSync.$v" 'ExplorerCommandHandler')){throw "Legacy flat verb CloudSync.$v remained on $t"}
      }
    }
  }
  $cliExe=Join-Path $install 'cloudsync.exe'
  $cJson=(& $cliExe machine-uninstall-census) -join ''
  Assert-CensusState $cJson $LASTEXITCODE 0 'clear' 0 0 $true
}
function Marker-Snapshot([bool]$ExpectActive,[string]$ExpectedGeneration = ''){
  if(!$ExpectedGeneration){$ExpectedGeneration=$memberEvidence.Generation}
  $marker=$machine.OpenSubKey($markerKey,$false)
  if(!$marker){throw 'Machine marker unavailable'}
  try{
    if($marker.SubKeyCount-ne0){throw 'Unexpected marker child'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($n in $marker.GetValueNames()){if(!$names.Add($n) -or $marker.GetValueKind($n)-ne[Microsoft.Win32.RegistryValueKind]::String){throw 'Unexpected marker type'}}
    $expected=if($ExpectActive){@('ShellGeneration','InstallDirectory','RemovalGeneration')}else{@('ShellGeneration','RemovalGeneration')}
    if(!$names.SetEquals([string[]]$expected)){throw 'Unexpected active/pending/removal marker set'}
    $gen=$marker.GetValue('ShellGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $rem=$marker.GetValue('RemovalGeneration',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $activeDirectory=$marker.GetValue('InstallDirectory',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if($gen-cne$ExpectedGeneration -or $rem-cne$gen -or ($ExpectActive -and $activeDirectory-cne$install) -or (!$ExpectActive -and $null-ne$activeDirectory)){throw 'Exact marker phase differs'}
    return ([ordered]@{generation=$gen;active=$activeDirectory;removal=$rem;pending=$null}|ConvertTo-Json -Compress)
  }finally{$marker.Dispose()}
}
function Raw-MarkerState {
  $marker=$machine.OpenSubKey($markerKey,$false)
  if(!$marker){return $null}
  try{
    $map=[ordered]@{}
    foreach($n in @('ShellGeneration','InstallDirectory','PendingGeneration','RemovalGeneration')){
      $map[$n]=$marker.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    return $map
  }finally{$marker.Dispose()}
}
function Get-ProgramDataTreeSummary {
  if(!(Test-Path -LiteralPath $data)){return 'ABSENT'}
  $pItems=@(Get-ChildItem -LiteralPath $data -Force)
  if($pItems.Count-eq0){return 'EMPTY_PARENT'}
  if(!(Test-Path -LiteralPath $baseStore)){return 'OTHER_PARENT'}
  $bItems=@(Get-ChildItem -LiteralPath $baseStore -Force)
  if($bItems.Count-eq0){return 'EMPTY_BASE'}
  if($bItems.Count-eq1 -and $bItems[0].Name-ceq'admission.lock'){return 'LOCK_ONLY'}
  return ('LOCK_AND_ENTRIES:'+($bItems.Name -join ','))
}
function Capture-FullMachineSnapshot([string]$StageLabel,[string]$MemberRole = '') {
  $comMap=[ordered]@{}
  $comPresentCount=0
  foreach($id in $ids){
    $val=Key-Value "Software\Classes\CLSID\$id\InprocServer32" ''
    if($null-ne$val){$comPresentCount++}
    $comMap[$id]=$val
  }
  $verbPresentCount=0
  foreach($v in $verbs.Keys){
    foreach($t in $verbs[$v]){
      if(Key-Present $machine "Software\Classes\$t\shell\CloudSync.$v"){$verbPresentCount++}
    }
  }
  $genDirs=@()
  $genParent=Join-Path $install 'shell-generations'
  if(Test-Path -LiteralPath $genParent){
    $genDirs=@(Get-ChildItem -LiteralPath $genParent -Directory -Force | Sort-Object Name | ForEach-Object Name)
  }
  $memberPins=$null
  if($MemberRole -in @('candidate','baseline') -and (Test-Path -LiteralPath $install)){
    $ev=Get-RoleEvidence $MemberRole
    $memberPins=[ordered]@{}
    foreach($name in 'cloudsync.exe','Initialize-MachineRegistration.ps1','register-shell-machine.ps1','Validate-ShellGeneration.ps1','InstallerBlake3.ps1','selection-settings-package-guard.ps1','cloudsync-release-hash.exe','unins000.exe','unins000.dat'){
      $p=Join-Path $install $name
      if(Test-Path -LiteralPath $p){
        $fi=Assert-Ordinary $p $false
        $memberPins[$name]=[ordered]@{bytes=$fi.Length;blake3=(Get-InstallerBlake3 -Path $fi.FullName).ToLowerInvariant()}
      }else{
        $memberPins[$name]=$null
      }
    }
  }
  $censusSummary=$null
  $cliPath=Join-Path $install 'cloudsync.exe'
  if((Test-Path -LiteralPath $cliPath) -and $null-ne(Key-Value $markerKey 'InstallDirectory') -and $null-eq(Key-Value $markerKey 'RemovalGeneration')){
    $cOut=(& $cliPath machine-uninstall-census 2>$null) -join ''
    $censusSummary=[ordered]@{exit_code=$LASTEXITCODE;raw=$cOut}
  }
  return [ordered]@{
    stage=$StageLabel
    timestamp_utc=[DateTimeOffset]::UtcNow.ToString('o')
    display_version=(Key-Value $uninstallKey 'DisplayVersion')
    setup_language=(Key-Value $uninstallKey 'Inno Setup: Language')
    reg_cloudsync_present=(Key-Present $machine 'Software\CloudSync')
    marker_present=(Key-Present $machine $markerKey)
    marker=(Raw-MarkerState)
    uninstall_entry_present=(Key-Present $machine $uninstallKey)
    hkcu_clean=(!(Key-Present $user 'Software\CloudSync') -and !(Key-Present $user $uninstallKey) -and !(Test-Path -LiteralPath $userData))
    install_dir_present=(Test-Path -LiteralPath $install)
    shell_generation_dirs=$genDirs
    programdata_state=(Get-ProgramDataTreeSummary)
    admission_lock_bytes=$(if(Test-Path -LiteralPath $lockPath){(Assert-Ordinary $lockPath $false).Length}else{$null})
    shortcuts=[ordered]@{
      start_menu=(Test-Path -LiteralPath $shortcut)
      desktop=(Test-Path -LiteralPath $desktopShortcut)
    }
    com_server_registrations=[ordered]@{
      clsid_count=$comPresentCount
      verb_count=$verbPresentCount
      inproc_servers=$comMap
    }
    members=$memberPins
    census=$censusSummary
    processes_idle=(!(Known-Processes))
  }
}
function Assert-RefusalLog([string]$Path,[int]$Code,[string]$ExpectedStage='owner_probe_before'){
  if($Code-in@(0,3010)){throw 'Setup unexpectedly succeeded'}
  $item=Assert-Ordinary $Path $false
  if($item.Length-le0 -or $item.Length-gt16MB){throw 'Bounded refusal evidence unavailable'}
  $lines=@(Get-Content -LiteralPath $item.FullName -ErrorAction Stop|Where-Object{$_.Contains('CS_SETUP blocked stage=')})
  if($lines.Count-ne1){throw 'Missing unique setup refusal marker'}
  $m=[regex]::Match($lines[0],'^\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\s+)?CS_SETUP blocked stage='+[regex]::Escape($ExpectedStage)+' helper=admission child_exit=(-?[0-9]{1,10})$')
  $child=0
  if(!$m.Success -or ![int]::TryParse($m.Groups[1].Value,[ref]$child) -or $child-eq0){throw "Expected exact admission refusal ($ExpectedStage) not established"}
  return [ordered]@{kind='setup';exit_code=$Code;stage=$ExpectedStage;helper='admission';child_exit=$child}
}
function Assert-UninstallRefusalLog([string]$Path,[int]$Code,[string]$ExpectedStage='owner-probe-before-lock'){
  if($Code-in@(0,3010)){throw 'Uninstaller unexpectedly succeeded'}
  $item=Assert-Ordinary $Path $false
  if($item.Length-le0 -or $item.Length-gt16MB){throw 'Bounded uninstall refusal evidence unavailable'}
  $lines=@(Get-Content -LiteralPath $item.FullName -ErrorAction Stop|Where-Object{$_.Contains('CS_UNINSTALL blocked stage=')})
  if($lines.Count-ne1){throw 'Missing unique uninstall refusal marker'}
  $m=[regex]::Match($lines[0],'^\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\s+)?CS_UNINSTALL blocked stage='+[regex]::Escape($ExpectedStage)+'$')
  if(!$m.Success){throw "Expected exact uninstall refusal ($ExpectedStage) not established"}
  return [ordered]@{kind='uninstaller';exit_code=$Code;stage=$ExpectedStage}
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
function Run-Exe([string]$File,[string[]]$ArgsList,[string]$InstalledRole='candidate') {
  if(Known-Processes){throw 'Existing app process; no launch'}
  [void](Assert-Ordinary $File $false)
  if($File-ceq$Setup){Assert-SetupPin}
  elseif($File-ceq$BaselineSetup){Assert-BaselineSetupPin}
  elseif($File-ceq(Join-Path $install 'unins000.exe')){Assert-InstalledFiles $InstalledRole}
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

# Real out-of-process abrupt crash / power-loss simulation while holding exclusive
# byte lock on admission.lock after flushing durable machine registration transitions.
function Invoke-AbruptKilledLockTransition([string]$Label,[string]$TransitionMode,[string]$CurrentGeneration,[string]$TargetGeneration='') {
  if((Assert-Ordinary $lockPath $false).Length-ne0){throw "Exact admission lock not empty before $Label"}
  $workerPath=Join-Path $EvidenceRoot ("abrupt-worker-"+$Label+".ps1")
  $checkoutInit=Join-Path $checkout 'windows\installer\Initialize-MachineRegistration.ps1'
  $installedInit=Join-Path $install 'Initialize-MachineRegistration.ps1'
  $initScript=if(Test-Path -LiteralPath $installedInit){$installedInit}else{$checkoutInit}
  $regShellScript=Join-Path $install 'register-shell-machine.ps1'
  $cliPath=Join-Path $install 'cloudsync.exe'
  $workerBody=@'
param(
  [string]$LockFile,
  [string]$ModeName,
  [string]$Ps51Path,
  [string]$InitScriptPath,
  [string]$RegShellPath,
  [string]$CliExePath,
  [string]$InstallDir,
  [string]$CurGen,
  [string]$TgtGen,
  [string]$MarkerKeyPath
)
$ErrorActionPreference = 'Stop'
$lk = [IO.File]::Open($LockFile, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
$lk.Lock(0, 1)
if ($ModeName -ceq 'PrepareRemove') {
  $o1 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $CurGen -Mode PrepareRemove
  if ($LASTEXITCODE -ne 0 -or ($o1 -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw 'Worker PrepareRemove failed' }
} elseif ($ModeName -ceq 'BeginRemove') {
  $o1 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $CurGen -Mode PrepareRemove
  if ($LASTEXITCODE -ne 0 -or ($o1 -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw 'Worker PrepareRemove failed' }
  $o2 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $CurGen -Mode BeginRemove
  if ($LASTEXITCODE -ne 0 -or ($o2 -join '').Trim() -cne 'MACHINE_REMOVE_CLOSED_INTENT') { throw 'Worker BeginRemove failed' }
  $cJson = (& $CliExePath machine-uninstall-census --closed-removal-generation $CurGen) -join ''
  [Console]::Out.WriteLine("WORKER_CENSUS_EXIT=$LASTEXITCODE")
  [Console]::Out.WriteLine("WORKER_CENSUS_JSON=$cJson")
} elseif ($ModeName -ceq 'PostComRemove') {
  $o1 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $CurGen -Mode PrepareRemove
  if ($LASTEXITCODE -ne 0 -or ($o1 -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw 'Worker PrepareRemove failed' }
  $o2 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $CurGen -Mode BeginRemove
  if ($LASTEXITCODE -ne 0 -or ($o2 -join '').Trim() -cne 'MACHINE_REMOVE_CLOSED_INTENT') { throw 'Worker BeginRemove failed' }
  $o3 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $CurGen -Mode CleanEmptyOwners
  if ($LASTEXITCODE -ne 0 -or ($o3 -join '').Trim() -cnotmatch '^MACHINE_EMPTY_OWNER_DIRS_REMOVED [0-9]+$') { throw 'Worker CleanEmptyOwners failed' }
  $null = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $RegShellPath -InstallDirectory $InstallDir -ShellGeneration $CurGen -Architecture x64 -Existing -Remove
  if ($LASTEXITCODE -ne 0) { throw 'Worker COM remove failed' }
} elseif ($ModeName -ceq 'BeginUpgrade') {
  $o1 = & $Ps51Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InitScriptPath -InstallDirectory $InstallDir -Generation $TgtGen -Mode BeginUpgrade
  if ($LASTEXITCODE -ne 0 -or ($o1 -join '').Trim() -cne 'MACHINE_MAINTENANCE_HOLD') { throw 'Worker BeginUpgrade failed' }
} elseif ($ModeName -ceq 'FinalizerDual') {
  $mBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
  try {
    $mk = $mBase.OpenSubKey($MarkerKeyPath, $true)
    if (!$mk) { throw 'Worker marker missing' }
    try {
      $mk.SetValue('PendingGeneration', $TgtGen, [Microsoft.Win32.RegistryValueKind]::String)
      $mk.Flush()
    } finally { $mk.Dispose() }
  } finally { $mBase.Dispose() }
} else {
  throw "Unknown worker mode $ModeName"
}
[Console]::Out.WriteLine('WORKER_READY_HOLDING_LOCK')
[Console]::Out.Flush()
while ($true) { Start-Sleep -Milliseconds 250 }
'@
  [IO.File]::WriteAllText($workerPath,$workerBody,[Text.UTF8Encoding]::new($false))
  $pwshExe=(Get-Process -Id $PID).Path
  $psi=[Diagnostics.ProcessStartInfo]::new($pwshExe)
  $psi.UseShellExecute=$false
  $psi.CreateNoWindow=$true
  $psi.RedirectStandardOutput=$true
  $psi.RedirectStandardError=$true
  foreach($a in @('-NoProfile','-NonInteractive','-File',$workerPath,'-LockFile',$lockPath,'-ModeName',$TransitionMode,'-Ps51Path',$ps51,'-InitScriptPath',$initScript,'-RegShellPath',$regShellScript,'-CliExePath',$cliPath,'-InstallDir',$install,'-CurGen',$CurrentGeneration,'-TgtGen',$TargetGeneration,'-MarkerKeyPath',$markerKey)){
    $psi.ArgumentList.Add($a)
  }
  $proc=[Diagnostics.Process]::Start($psi)
  $censusExit=$null
  $censusJson=$null
  $killedExit=$null
  try{
    $ready=$false
    while(!$ready){
      $readTask=$proc.StandardOutput.ReadLineAsync()
      if(!$readTask.Wait(60000)){
        try{$proc.Kill()}catch{}
        throw "Lock worker timed out for $Label"
      }
      $line=$readTask.Result
      if($null -eq $line){
        $errText=$proc.StandardError.ReadToEnd()
        throw "Lock worker exited prematurely for $Label (code=$($proc.ExitCode)): $errText"
      }
      if($line.StartsWith('WORKER_CENSUS_EXIT=')){$censusExit=[int]$line.Substring('WORKER_CENSUS_EXIT='.Length)}
      elseif($line.StartsWith('WORKER_CENSUS_JSON=')){$censusJson=$line.Substring('WORKER_CENSUS_JSON='.Length)}
      elseif($line -ceq 'WORKER_READY_HOLDING_LOCK'){$ready=$true}
    }
    if($proc.HasExited){throw "Worker exited instead of holding lock for $Label"}
    # Prove byte 0 of admission.lock is genuinely locked by the live child process
    $probeStream=[IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
    try{
      $lockContended=$false
      try{$probeStream.Lock(0,1);$probeStream.Unlock(0,1)}catch [IO.IOException]{$lockContended=$true}
      if(!$lockContended){throw "Expected exclusive byte lock contention before killing worker in $Label"}
    }finally{$probeStream.Dispose()}
    # Forcefully kill the lock-holding worker (abrupt process crash / power-loss simulation)
    $proc.Kill()
    if(!$proc.WaitForExit(15000)){throw "Killed worker did not terminate within 15s in $Label"}
    $killedExit=$proc.ExitCode
    if($killedExit -eq 0){throw "Killed worker unexpectedly exited 0 in $Label"}
  }finally{$proc.Dispose()}
  # Prove kernel released the byte lock while preserving 0-byte lock file
  if((Assert-Ordinary $lockPath $false).Length-ne0){throw "Admission lock non-empty after abrupt kill in $Label"}
  $verifyStream=[IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
  try{$verifyStream.Lock(0,1);$verifyStream.Unlock(0,1)}finally{$verifyStream.Dispose()}
  return [pscustomobject]@{KilledExitCode=$killedExit;CensusExit=$censusExit;CensusJson=$censusJson}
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
function New-QualifiedWitnessDirectory {
  $userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User
  if($userSid.Value -cin @('S-1-5-18','S-1-5-32-544')){throw 'Expected distinct local user SID on hosted runner'}
  $witnessDir=Join-Path $baseStore $userSid.Value
  $wAcl=[Security.AccessControl.DirectorySecurity]::new()
  $wAcl.SetOwner($userSid)
  $wAcl.SetAccessRuleProtection($true,$false)
  $inh=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
  foreach($s in @($userSid,$system,$admin)){
    $wAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($s,[Security.AccessControl.FileSystemRights]0x1f01ff,$inh,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
  }
  $script:witnessPath=$witnessDir
  New-FreshDirectory $witnessDir $wAcl
  return $witnessDir
}

$scenarios=[Collections.Generic.List[object]]::new()
function Save-ScenarioEvidence($Record,[string]$ExportDir) {
  $scenarios.Add($Record)
  $path=Join-Path $ExportDir ($Record.scenario+'.json')
  $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Record|ConvertTo-Json -Depth 10))
  $fs=[IO.File]::Open($path,'CreateNew','Write','Read')
  try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
}

$script:witnessPath=$null
$software=$null
try {
  $memberEvidence=Read-MemberEvidence
  $baselineEvidence=Read-MemberEvidence -Role 'baseline'
  if($memberEvidence.Generation -ceq $baselineEvidence.Generation -or $memberEvidence.SetupBlake3 -ceq $baselineEvidence.SetupBlake3){
    throw 'HOLD baseline 0.0.99 and candidate 0.1.4 must have distinct shell generations and setup digests'
  }
  Assert-CleanMachine 'b3-entry'
  $software=$machine.OpenSubKey('Software',$true)
  if(!$software -or $software.Name -cne 'HKEY_LOCAL_MACHINE\Software'){throw 'Existing exact machine Software parent required'}
  [void](New-Item -ItemType Directory -Path $EvidenceRoot -ErrorAction Stop)
  [void](Assert-Ordinary $EvidenceRoot $true)
  $snapshotOutDir=Join-Path $checkout 'dist\b3-recovery-snapshots'
  if(Test-Path -LiteralPath $snapshotOutDir){throw 'Snapshot output directory already exists'}
  [void](New-Item -ItemType Directory -Path $snapshotOutDir -ErrorAction Stop)
  [void](Assert-Ordinary $snapshotOutDir $true)

  # =====================================================================
  # Phase 2A: PREPARED interruption via abrupt killed worker, same & cross refusals, uninstaller recovery
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2a_install_start'
  Install-FreshAndBind '2a-install.log'
  Assert-ActiveComAndCensus 'candidate'
  $snap2aActive=Capture-FullMachineSnapshot '2a_active_installed' 'candidate'
  $gen=$memberEvidence.Generation
  $initPs1=Join-Path $install 'Initialize-MachineRegistration.ps1'

  $kill2a=Invoke-AbruptKilledLockTransition '2a-prepared' 'PrepareRemove' $gen
  if((Key-Value $markerKey 'InstallDirectory')-cne$install -or (Key-Value $markerKey 'RemovalGeneration')-cne$gen){
    throw '2a PREPARED marker state mismatch'
  }
  Assert-InstalledFiles 'candidate'
  [void](Assert-Ordinary $ps51 $false)
  $probeOut=& $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if($LASTEXITCODE-ne0 -or ($probeOut-join'').Trim()-cne'MACHINE_REMOVE_PHASE_PREPARED'){throw '2a ProbeRemove mismatch'}
  $preparedBefore=Marker-Snapshot $true $gen
  $snap2aInterrupted=Capture-FullMachineSnapshot '2a_prepared_interrupted' 'candidate'

  $refusalLog2a1=Join-Path $EvidenceRoot '2a-same-setup-refused.log'
  $reCode2a1=Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refusalLog2a1"))
  $ref2a1=Assert-RefusalLog $refusalLog2a1 $reCode2a1
  if((Marker-Snapshot $true $gen)-cne$preparedBefore){throw '2a refused same-version setup mutated PREPARED marker'}

  $refusalLog2a2=Join-Path $EvidenceRoot '2a-cross-setup-refused.log'
  $reCode2a2=Run-Exe $BaselineSetup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refusalLog2a2"))
  $ref2a2=Assert-RefusalLog $refusalLog2a2 $reCode2a2
  if((Marker-Snapshot $true $gen)-cne$preparedBefore){throw '2a refused cross-version setup mutated PREPARED marker'}
  Assert-InstalledFiles 'candidate'
  $probeAfter=& $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if($LASTEXITCODE-ne0 -or ($probeAfter-join'').Trim()-cne'MACHINE_REMOVE_PHASE_PREPARED'){throw '2a refusal phase changed'}

  $unCode2a=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2a-recover-uninstall.log')")) 'candidate'
  if($unCode2a-ne0){throw "2a recovery uninstall failed: $unCode2a"}
  Assert-CleanMachine '2a-post-recovery'
  $snap2aClean=Capture-FullMachineSnapshot '2a_recovered_clean'
  Save-ScenarioEvidence ([ordered]@{
    scenario='2a_prepared_abrupt_kill_recovery'
    interruption='abrupt_process_kill_holding_lock_in_PREPARED'
    killed_worker_exit_code=$kill2a.KilledExitCode
    marker_snapshot_json=$preparedBefore
    before_interruption=$snap2aActive
    interrupted_before_recovery=$snap2aInterrupted
    refusals=@($ref2a1,$ref2a2)
    recovery_action='unins000.exe'
    recovery_exit_code=$unCode2a
    after_recovery=$snap2aClean
    clean_machine_verified=$true
  }) $snapshotOutDir
  Write-Output 'CS_B3_STAGE phase=2a_prepared_recovery_pass'

  # =====================================================================
  # Phase 2B-1: CLOSED_INTENT interruption (with live empty user witness + COM present) via abrupt killed worker
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2b_install_start'
  Install-FreshAndBind '2b1-install.log'
  Assert-ActiveComAndCensus 'candidate'
  $initPs1=Join-Path $install 'Initialize-MachineRegistration.ps1'
  $cliExe=Join-Path $install 'cloudsync.exe'
  $witnessDir2b1=New-QualifiedWitnessDirectory
  $snap2b1Active=Capture-FullMachineSnapshot '2b1_active_with_witness' 'candidate'

  $kill2b1=Invoke-AbruptKilledLockTransition '2b1-closed-intent' 'BeginRemove' $gen
  Assert-CensusState $kill2b1.CensusJson $kill2b1.CensusExit 0 'clear' 0 0 $true
  if($null-ne(Key-Value $markerKey 'InstallDirectory') -or (Key-Value $markerKey 'RemovalGeneration')-cne$gen){
    throw '2b1 CLOSED_INTENT marker state mismatch'
  }
  if(!(Test-Path -LiteralPath $witnessDir2b1)){throw '2b1 witness unexpectedly deleted before CleanEmptyOwners'}
  Assert-InstalledFiles 'candidate'
  $null=& $cliExe machine-uninstall-census 2>$null
  if($LASTEXITCODE-eq0){throw '2b1 normal census unexpectedly succeeded in CLOSED_INTENT'}
  $null=& $cliExe machine-uninstall-census --closed-removal-generation $gen 2>$null
  if($LASTEXITCODE-eq0){throw '2b1 narrow census unexpectedly succeeded without held lock'}

  $closedBefore2b1=Marker-Snapshot $false $gen
  $snap2b1Interrupted=Capture-FullMachineSnapshot '2b1_closed_intent_interrupted' 'candidate'
  $refusalLog2b1a=Join-Path $EvidenceRoot '2b1-same-setup-refused.log'
  $reCode2b1a=Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refusalLog2b1a"))
  $ref2b1a=Assert-RefusalLog $refusalLog2b1a $reCode2b1a
  $refusalLog2b1b=Join-Path $EvidenceRoot '2b1-cross-setup-refused.log'
  $reCode2b1b=Run-Exe $BaselineSetup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refusalLog2b1b"))
  $ref2b1b=Assert-RefusalLog $refusalLog2b1b $reCode2b1b
  if((Marker-Snapshot $false $gen)-cne$closedBefore2b1){throw '2b1 refused setup mutated CLOSED_INTENT marker'}
  Assert-InstalledFiles 'candidate'
  $probeAfter2b1=& $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if($LASTEXITCODE-ne0 -or ($probeAfter2b1-join'').Trim()-cne'MACHINE_REMOVE_PHASE_CLOSED_INTENT'){throw '2b1 refusal phase changed'}

  $unCode2b1=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2b1-recover-uninstall.log')")) 'candidate'
  if($unCode2b1-ne0){throw "2b1 recovery uninstall failed: $unCode2b1"}
  Assert-CleanMachine '2b1-post-recovery'
  $snap2b1Clean=Capture-FullMachineSnapshot '2b1_recovered_clean'
  Save-ScenarioEvidence ([ordered]@{
    scenario='2b1_closed_intent_with_witness_abrupt_kill_recovery'
    interruption='abrupt_process_kill_holding_lock_in_CLOSED_INTENT_before_COM_removal'
    killed_worker_exit_code=$kill2b1.KilledExitCode
    held_lock_narrow_census=$kill2b1.CensusJson
    marker_snapshot_json=$closedBefore2b1
    before_interruption=$snap2b1Active
    interrupted_before_recovery=$snap2b1Interrupted
    refusals=@($ref2b1a,$ref2b1b)
    recovery_action='unins000.exe'
    recovery_exit_code=$unCode2b1
    after_recovery=$snap2b1Clean
    clean_machine_verified=$true
  }) $snapshotOutDir

  # =====================================================================
  # Phase 2B-2: CLOSED_INTENT interruption AFTER CleanEmptyOwners & COM/shortcut removal, BEFORE file deletion
  # =====================================================================
  Install-FreshAndBind '2b2-install.log'
  Assert-ActiveComAndCensus 'candidate'
  $witnessDir2b2=New-QualifiedWitnessDirectory
  $snap2b2Active=Capture-FullMachineSnapshot '2b2_active_with_witness' 'candidate'
  $kill2b2=Invoke-AbruptKilledLockTransition '2b2-post-com-remove' 'PostComRemove' $gen
  if((Test-Path -LiteralPath $witnessDir2b2) -or (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut)){
    throw '2b2 witness or shortcuts still present after PostComRemove'
  }
  foreach($k in $comKeys){if(Key-Present $machine $k){throw "2b2 COM key still present: $k"}}
  Assert-InstalledFiles 'candidate'
  $closedBefore2b2=Marker-Snapshot $false $gen
  $snap2b2Interrupted=Capture-FullMachineSnapshot '2b2_closed_intent_post_com_interrupted' 'candidate'
  $refusalLog2b2=Join-Path $EvidenceRoot '2b2-setup-refused.log'
  $reCode2b2=Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refusalLog2b2"))
  $ref2b2=Assert-RefusalLog $refusalLog2b2 $reCode2b2
  if((Marker-Snapshot $false $gen)-cne$closedBefore2b2){throw '2b2 refused setup mutated CLOSED_INTENT marker'}

  $unCode2b2=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2b2-recover-uninstall.log')")) 'candidate'
  if($unCode2b2-ne0){throw "2b2 recovery uninstall failed: $unCode2b2"}
  Assert-CleanMachine '2b2-post-recovery'
  $snap2b2Clean=Capture-FullMachineSnapshot '2b2_recovered_clean'
  Save-ScenarioEvidence ([ordered]@{
    scenario='2b2_closed_intent_post_com_removal_abrupt_kill_recovery'
    interruption='abrupt_process_kill_holding_lock_after_CleanEmptyOwners_and_COM_removal'
    killed_worker_exit_code=$kill2b2.KilledExitCode
    marker_snapshot_json=$closedBefore2b2
    before_interruption=$snap2b2Active
    interrupted_before_recovery=$snap2b2Interrupted
    refusals=@($ref2b2)
    recovery_action='unins000.exe'
    recovery_exit_code=$unCode2b2
    after_recovery=$snap2b2Clean
    clean_machine_verified=$true
  }) $snapshotOutDir
  Write-Output 'CS_B3_STAGE phase=2b_closed_intent_recovery_pass'

  # =====================================================================
  # Phase 2C: Post-File-Deletion Finalizer Residue Recovery Across All 5 Tiers (Suffix 0..4) + Mid-Copy Crash
  # =====================================================================
  foreach($phase in @('same-removal','same-dual','same-pending','cross-removal','cross-dual','cross-pending')){
    $oldGen0=if($phase -like 'same-*'){$memberEvidence.Generation}else{$baselineEvidence.Generation}
    Assert-CleanMachine "2c-suffix0-$phase-before-fixture"
    New-FreshDirectory $data (New-ProtectedDirAcl 0x1200a9)
    New-FreshDirectory $baseStore (New-ProtectedDirAcl 0x1200ad)
    New-FreshLock (New-ProtectedFileAcl 0x12019f)
    $script:ownedParent=$null
    $rkOwner=New-FreshKey $software 'CloudSync'
    try{
      $rkMarker=(New-FreshKey $rkOwner 'MachineInstallV1')
      try{
        $rkMarker.SetValue('ShellGeneration',$oldGen0,[Microsoft.Win32.RegistryValueKind]::String)
        $rkMarker.SetValue('RemovalGeneration',$oldGen0,[Microsoft.Win32.RegistryValueKind]::String)
        $rkMarker.Flush()
      }finally{$rkMarker.Dispose()}
    }finally{$rkOwner.Dispose();$script:ownedParent=$null}

    $killInfo=$null
    if($phase -like '*-dual'){
      $killInfo=Invoke-AbruptKilledLockTransition "2c-$phase" 'FinalizerDual' $oldGen0 $memberEvidence.Generation
    }elseif($phase -like '*-pending'){
      $killInfo=Invoke-AbruptKilledLockTransition "2c-$phase" 'BeginUpgrade' $oldGen0 $memberEvidence.Generation
    }
    $snapBefore2c=Capture-FullMachineSnapshot "2c_suffix0_${phase}_interrupted"
    $refusals2c=@()
    if($phase -notlike '*-removal'){
      $markerBeforeRef=(Raw-MarkerState|ConvertTo-Json -Compress)
      $refLog2c=Join-Path $EvidenceRoot "2c-suffix0-$phase-foreign-refused.log"
      $refCode2c=Run-Exe $BaselineSetup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refLog2c"))
      $refusals2c+=@(Assert-RefusalLog $refLog2c $refCode2c)
      if((Raw-MarkerState|ConvertTo-Json -Compress)-cne$markerBeforeRef){throw "2c $phase foreign refusal mutated marker"}
    }

    Install-FreshAndBind ('2c-suffix0-'+$phase+'-install.log')
    if((Key-Value $markerKey 'InstallDirectory')-cne$install -or $null-ne(Key-Value $markerKey 'RemovalGeneration') -or $null-ne(Key-Value $markerKey 'PendingGeneration')){
      throw "2c Suffix-0 $phase active state not restored"
    }
    Assert-ActiveComAndCensus 'candidate'
    $snapRecovered2c=Capture-FullMachineSnapshot "2c_suffix0_${phase}_recovered_active" 'candidate'
    $unCode2c=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot ('2c-suffix0-'+$phase+'-uninstall.log'))")) 'candidate'
    if($unCode2c-ne0){throw "2c Suffix-0 $phase uninstall failed: $unCode2c"}
    Assert-CleanMachine "2c-suffix0-$phase-clean"
    $snapClean2c=Capture-FullMachineSnapshot "2c_suffix0_${phase}_final_clean"
    Save-ScenarioEvidence ([ordered]@{
      scenario="2c_suffix0_$phase"
      interruption=$(if($killInfo){'abrupt_process_kill_holding_lock_during_finalizer_transition'}else{'post_file_deletion_finalizer_LOCK_ONLY'})
      killed_worker_exit_code=$(if($killInfo){$killInfo.KilledExitCode}else{$null})
      interrupted_before_recovery=$snapBefore2c
      refusals=$refusals2c
      recovery_action='CloudSync-Setup-0.1.4-x64.exe'
      after_recovery=$snapRecovered2c
      reuninstall_exit_code=$unCode2c
      final_clean=$snapClean2c
      clean_machine_verified=$true
    }) $snapshotOutDir
    Write-Output "CS_B3_STAGE phase=2c_suffix0_$phase"
  }

  # Suffix-0 Mid-Copy Crash: PendingGeneration=GenNew, ShellGeneration=GenOld, {app} partially extracted without shell-generations\<GenOld>
  Assert-CleanMachine '2c-suffix0-midcopy-before'
  Install-FreshAndBind '2c-suffix0-midcopy-seed.log'
  Remove-Item -LiteralPath (Join-Path $install ('shell-generations\'+$memberEvidence.Generation)) -Recurse -Force -ErrorAction Stop
  foreach($sp in @($shortcut,$desktopShortcut)){if(Test-Path -LiteralPath $sp){Remove-Item -LiteralPath $sp -Force -ErrorAction Stop}}
  foreach($k in $comKeys){$machine.DeleteSubKeyTree($k,$false)}
  $machine.DeleteSubKeyTree($uninstallKey,$false)
  $mkMid=$machine.OpenSubKey($markerKey,$true)
  try{
    $mkMid.SetValue('ShellGeneration',$baselineEvidence.Generation,[Microsoft.Win32.RegistryValueKind]::String)
    $mkMid.SetValue('PendingGeneration',$memberEvidence.Generation,[Microsoft.Win32.RegistryValueKind]::String)
    $mkMid.DeleteValue('InstallDirectory',$false)
    $mkMid.Flush()
  }finally{$mkMid.Dispose()}
  $snapMidInterrupted=Capture-FullMachineSnapshot '2c_suffix0_cross_pending_midcopy_interrupted'
  $markerMidBefore=(Raw-MarkerState|ConvertTo-Json -Compress)
  $refLogMid=Join-Path $EvidenceRoot '2c-suffix0-midcopy-foreign-refused.log'
  $refCodeMid=Run-Exe $BaselineSetup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$refLogMid"))
  $refMid=Assert-RefusalLog $refLogMid $refCodeMid
  if((Raw-MarkerState|ConvertTo-Json -Compress)-cne$markerMidBefore){throw '2c midcopy foreign refusal mutated marker'}

  Install-PackageAndBind 'candidate' '2c-suffix0-midcopy-recover.log' -AllowExistingInstall
  if((Key-Value $markerKey 'InstallDirectory')-cne$install -or $null-ne(Key-Value $markerKey 'PendingGeneration') -or $null-ne(Key-Value $markerKey 'RemovalGeneration')){
    throw '2c midcopy active state not restored'
  }
  Assert-ActiveComAndCensus 'candidate'
  $snapMidRecovered=Capture-FullMachineSnapshot '2c_suffix0_cross_pending_midcopy_recovered' 'candidate'
  $unCodeMid=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2c-suffix0-midcopy-uninstall.log')")) 'candidate'
  if($unCodeMid-ne0){throw "2c midcopy uninstall failed: $unCodeMid"}
  Assert-CleanMachine '2c-suffix0-midcopy-clean'
  $snapMidClean=Capture-FullMachineSnapshot '2c_suffix0_cross_pending_midcopy_clean'
  Save-ScenarioEvidence ([ordered]@{
    scenario='2c_suffix0_cross_pending_midcopy'
    interruption='mid_ssInstall_crash_after_partial_app_extraction_without_prior_generation_manifest'
    interrupted_before_recovery=$snapMidInterrupted
    refusals=@($refMid)
    recovery_action='CloudSync-Setup-0.1.4-x64.exe'
    after_recovery=$snapMidRecovered
    reuninstall_exit_code=$unCodeMid
    final_clean=$snapMidClean
    clean_machine_verified=$true
  }) $snapshotOutDir
  Write-Output 'CS_B3_STAGE phase=2c_suffix0_cross-pending-midcopy'

  # Suffix 1 (EMPTY_BASE), Suffix 2 (EMPTY_PARENT), Suffix 3 (ABSENT + MachineInstallV1), Suffix 4 (ABSENT + empty Software\CloudSync)
  foreach($tier in @('suffix1_empty_base','suffix2_empty_parent','suffix3_reg_marker_only','suffix4_reg_parent_only')){
    Assert-CleanMachine "2c-$tier-before-fixture"
    if($tier -in @('suffix1_empty_base','suffix2_empty_parent')){
      New-FreshDirectory $data (New-ProtectedDirAcl 0x1200a9)
    }
    if($tier -ceq 'suffix1_empty_base'){
      New-FreshDirectory $baseStore (New-ProtectedDirAcl 0x1200ad)
    }
    $script:ownedParent=$null
    $rkOwner=New-FreshKey $software 'CloudSync'
    try{
      if($tier -cne 'suffix4_reg_parent_only'){
        $rkMarker=(New-FreshKey $rkOwner 'MachineInstallV1')
        try{
          $rkMarker.SetValue('ShellGeneration',$baselineEvidence.Generation,[Microsoft.Win32.RegistryValueKind]::String)
          $rkMarker.SetValue('RemovalGeneration',$baselineEvidence.Generation,[Microsoft.Win32.RegistryValueKind]::String)
          $rkMarker.Flush()
        }finally{$rkMarker.Dispose()}
      }
    }finally{$rkOwner.Dispose();$script:ownedParent=$null}

    $snapTierInterrupted=Capture-FullMachineSnapshot "2c_${tier}_interrupted"
    Install-FreshAndBind "2c-$tier-install.log"
    if((Key-Value $markerKey 'InstallDirectory')-cne$install -or $null-ne(Key-Value $markerKey 'RemovalGeneration') -or $null-ne(Key-Value $markerKey 'PendingGeneration')){
      throw "2c $tier active state not restored"
    }
    Assert-ActiveComAndCensus 'candidate'
    $snapTierRecovered=Capture-FullMachineSnapshot "2c_${tier}_recovered_active" 'candidate'
    $unCodeTier=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot "2c-$tier-uninstall.log")")) 'candidate'
    if($unCodeTier-ne0){throw "2c $tier uninstall failed: $unCodeTier"}
    Assert-CleanMachine "2c-$tier-clean"
    $snapTierClean=Capture-FullMachineSnapshot "2c_${tier}_final_clean"
    Save-ScenarioEvidence ([ordered]@{
      scenario="2c_$tier"
      interruption="post_file_deletion_finalizer_$tier"
      interrupted_before_recovery=$snapTierInterrupted
      refusals=@()
      recovery_action='CloudSync-Setup-0.1.4-x64.exe'
      after_recovery=$snapTierRecovered
      reuninstall_exit_code=$unCodeTier
      final_clean=$snapTierClean
      clean_machine_verified=$true
    }) $snapshotOutDir
    Write-Output "CS_B3_STAGE phase=2c_$tier"
  }
  Write-Output 'CS_B3_STAGE phase=2c_finalizer_recovery_pass'

  # =====================================================================
  # Phase 2D-1: Same-version (0.1.4) interrupted upgrade maintenance repair + re-uninstall
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2d1_same_version_repair_start'
  Install-FreshAndBind '2d1-install.log'
  Assert-ActiveComAndCensus 'candidate'
  $snap2d1Before=Capture-FullMachineSnapshot '2d1_active_before_maintenance' 'candidate'
  $kill2d1=Invoke-AbruptKilledLockTransition '2d1-same-maintenance' 'BeginUpgrade' $memberEvidence.Generation $memberEvidence.Generation
  if($null-ne(Key-Value $markerKey 'InstallDirectory') -or (Key-Value $markerKey 'PendingGeneration')-cne$memberEvidence.Generation){
    throw '2d1 MAINTENANCE_HOLD marker mismatch'
  }
  $snap2d1Interrupted=Capture-FullMachineSnapshot '2d1_maintenance_hold_interrupted' 'candidate'
  $marker2d1Before=(Raw-MarkerState|ConvertTo-Json -Compress)

  $unRefLog2d1=Join-Path $EvidenceRoot '2d1-unins-refused.log'
  $unRefCode2d1=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$unRefLog2d1")) 'candidate'
  $ref2d1Unins=Assert-UninstallRefusalLog $unRefLog2d1 $unRefCode2d1 'owner-probe-before-lock'
  Assert-InstalledFiles 'candidate'

  $setupRefLog2d1=Join-Path $EvidenceRoot '2d1-foreign-setup-refused.log'
  $setupRefCode2d1=Run-Exe $BaselineSetup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$setupRefLog2d1"))
  $ref2d1Setup=Assert-RefusalLog $setupRefLog2d1 $setupRefCode2d1
  if((Raw-MarkerState|ConvertTo-Json -Compress)-cne$marker2d1Before){throw '2d1 refusals mutated maintenance marker'}

  Install-PackageAndBind 'candidate' '2d1-same-version-repair.log' -AllowExistingInstall
  if((Key-Value $markerKey 'InstallDirectory')-cne$install -or $null-ne(Key-Value $markerKey 'PendingGeneration')){
    throw '2d1 same-version repair did not restore active state'
  }
  Assert-ActiveComAndCensus 'candidate'
  $snap2d1Repaired=Capture-FullMachineSnapshot '2d1_same_version_repaired_active' 'candidate'
  $unCode2d1=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2d1-uninstall.log')")) 'candidate'
  if($unCode2d1-ne0){throw "2d1 uninstall failed: $unCode2d1"}
  Assert-CleanMachine '2d1-clean'
  $snap2d1Clean=Capture-FullMachineSnapshot '2d1_final_clean'
  Save-ScenarioEvidence ([ordered]@{
    scenario='2d1_same_version_maintenance_hold_abrupt_kill_repair'
    interruption='abrupt_process_kill_holding_lock_in_MACHINE_MAINTENANCE_HOLD_same_generation'
    killed_worker_exit_code=$kill2d1.KilledExitCode
    before_interruption=$snap2d1Before
    interrupted_before_recovery=$snap2d1Interrupted
    refusals=@($ref2d1Unins,$ref2d1Setup)
    recovery_action='CloudSync-Setup-0.1.4-x64.exe (same-version repair)'
    after_recovery=$snap2d1Repaired
    reuninstall_exit_code=$unCode2d1
    final_clean=$snap2d1Clean
    clean_machine_verified=$true
  }) $snapshotOutDir
  Write-Output 'CS_B3_STAGE phase=2d1_same_version_repair_pass'

  # =====================================================================
  # Phase 2D-2: Real 0.0.99 -> 0.1.4 cross-version upgrade interruption, takeover & re-uninstall
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2d2_cross_version_takeover_start'
  Install-PackageAndBind 'baseline' '2d2-baseline-0.0.99-install.log'
  Assert-ActiveComAndCensus 'baseline'
  $snap2d2Baseline=Capture-FullMachineSnapshot '2d2_baseline_0_0_99_active' 'baseline'

  $kill2d2=Invoke-AbruptKilledLockTransition '2d2-cross-maintenance' 'BeginUpgrade' $baselineEvidence.Generation $memberEvidence.Generation
  if($null-ne(Key-Value $markerKey 'InstallDirectory') -or (Key-Value $markerKey 'ShellGeneration')-cne$baselineEvidence.Generation -or (Key-Value $markerKey 'PendingGeneration')-cne$memberEvidence.Generation){
    throw '2d2 cross-version MAINTENANCE_HOLD marker mismatch'
  }
  $snap2d2Interrupted=Capture-FullMachineSnapshot '2d2_cross_version_maintenance_interrupted' 'baseline'
  $marker2d2Before=(Raw-MarkerState|ConvertTo-Json -Compress)

  $oldSetupRefLog=Join-Path $EvidenceRoot '2d2-old-setup-refused.log'
  $oldSetupRefCode=Run-Exe $BaselineSetup ($setupArgs + @('/TASKS=desktopicon',"/LOG=$oldSetupRefLog"))
  $ref2d2OldSetup=Assert-RefusalLog $oldSetupRefLog $oldSetupRefCode

  $oldUninsRefLog=Join-Path $EvidenceRoot '2d2-old-unins-refused.log'
  $oldUninsRefCode=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$oldUninsRefLog")) 'baseline'
  $ref2d2OldUnins=Assert-UninstallRefusalLog $oldUninsRefLog $oldUninsRefCode 'owner-probe-before-lock'
  if((Raw-MarkerState|ConvertTo-Json -Compress)-cne$marker2d2Before){throw '2d2 old-generation refusals mutated pending upgrade marker'}
  Assert-InstalledFiles 'baseline'

  Install-PackageAndBind 'candidate' '2d2-candidate-0.1.4-takeover.log' -AllowExistingInstall
  if((Key-Value $uninstallKey 'DisplayVersion')-cne'0.1.4' -or (Key-Value $markerKey 'ShellGeneration')-cne$memberEvidence.Generation -or
     (Key-Value $markerKey 'InstallDirectory')-cne$install -or $null-ne(Key-Value $markerKey 'PendingGeneration') -or $null-ne(Key-Value $markerKey 'RemovalGeneration')){
    throw '2d2 0.1.4 cross-version takeover did not establish clean active 0.1.4 generation'
  }
  Assert-ActiveComAndCensus 'candidate'
  $snap2d2TakenOver=Capture-FullMachineSnapshot '2d2_candidate_0_1_0_taken_over_active' 'candidate'

  $unCode2d2=Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2d2-candidate-0.1.4-reuninstall.log')")) 'candidate'
  if($unCode2d2-ne0){throw "2d2 cross-version takeover re-uninstall failed: $unCode2d2"}
  Assert-CleanMachine '2d2-post-reuninstall-clean'
  $snap2d2Clean=Capture-FullMachineSnapshot '2d2_post_reuninstall_final_clean'
  Save-ScenarioEvidence ([ordered]@{
    scenario='2d2_cross_version_0_0_99_to_0_1_0_takeover_and_reuninstall'
    interruption='abrupt_process_kill_holding_lock_during_0.0.99_to_0.1.4_BeginUpgrade'
    killed_worker_exit_code=$kill2d2.KilledExitCode
    before_interruption=$snap2d2Baseline
    interrupted_before_recovery=$snap2d2Interrupted
    refusals=@($ref2d2OldSetup,$ref2d2OldUnins)
    recovery_action='CloudSync-Setup-0.1.4-x64.exe (cross-version takeover)'
    after_recovery=$snap2d2TakenOver
    reuninstall_exit_code=$unCode2d2
    final_clean=$snap2d2Clean
    clean_machine_verified=$true
  }) $snapshotOutDir
  Write-Output 'CS_B3_STAGE phase=2d2_cross_version_takeover_pass'

  $summaryReceipt=[ordered]@{
    schema=1
    run_id=$ExpectedRunId
    checkout_sha=$ExpectedCheckoutSha
    computer_name=$env:COMPUTERNAME
    os_version=[Environment]::OSVersion.VersionString
    architecture=$env:RUNNER_ARCH
    completed_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    candidate_package=[ordered]@{
      version=$memberEvidence.Version
      name=[IO.Path]::GetFileName($Setup)
      bytes=$SetupBytes
      blake3=$SetupBLAKE3
      generation=$memberEvidence.Generation
      member_pins_blake3=$memberEvidence.PinBlake3
      readback_receipt_blake3=$memberEvidence.ReceiptBlake3
    }
    baseline_package=[ordered]@{
      version=$baselineEvidence.Version
      name=[IO.Path]::GetFileName($BaselineSetup)
      bytes=$BaselineSetupBytes
      blake3=$BaselineSetupBLAKE3
      generation=$baselineEvidence.Generation
      member_pins_blake3=$baselineEvidence.PinBlake3
      readback_receipt_blake3=$baselineEvidence.ReceiptBlake3
    }
    total_scenarios=$scenarios.Count
    passed_scenarios=$scenarios.Count
    failed_scenarios=0
    final_clean_machine=$true
    terminal_status='PASS_B3_DISPOSABLE_RECOVERY_ALL'
    scenarios=$scenarios
  }
  $summaryPath=Join-Path $snapshotOutDir 'b3-recovery-matrix-receipt.json'
  $summaryBytes=[Text.UTF8Encoding]::new($false).GetBytes(($summaryReceipt|ConvertTo-Json -Depth 12))
  $sfs=[IO.File]::Open($summaryPath,'CreateNew','Write','Read')
  try{$sfs.Write($summaryBytes,0,$summaryBytes.Length);$sfs.Flush($true)}finally{$sfs.Dispose()}
  $summaryBlake3=(Get-InstallerBlake3 -Path $summaryPath).ToLowerInvariant()
  Write-Output "CS_B3_RECEIPT scenarios=$($scenarios.Count) bytes=$($summaryBytes.Length) blake3=$summaryBlake3"

  $global:LASTEXITCODE = 0
  Write-Output 'PASS_B3_DISPOSABLE_RECOVERY_ALL'
} finally {
  if($software){$software.Dispose()};$user.Dispose();$machine.Dispose()
}
