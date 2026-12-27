#requires -Version 7.4
# Machine installer acceptance smoke. Not a replacement for the full interactive
# cancellation, loaded Explorer upgrade, Cloud Files root/leaf, console and restart UAT.
[CmdletBinding(DefaultParameterSetName='Fixture')]
param(
 [Parameter(Mandatory,ParameterSetName='Fixture')][switch]$SelfTest,
 [Parameter(Mandatory,ParameterSetName='Machine')][switch]$RunDisposableMachine,
 [Parameter(Mandatory,ParameterSetName='Machine')][string]$ExpectedComputerName,
 [Parameter(Mandatory,ParameterSetName='Machine')][string]$Setup,
 [Parameter(Mandatory,ParameterSetName='Machine')][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$SetupSHA256,
 [Parameter(Mandatory,ParameterSetName='Machine')][string]$EvidenceDirectory,
 [Parameter(ParameterSetName='Machine')][switch]$RequireSigning,
 [Parameter(ParameterSetName='Machine')][ValidateSet('english','chinesesimplified')][string]$Language='english',
 [Parameter(ParameterSetName='Machine')][string]$UpgradeFrom,
 [Parameter(ParameterSetName='Machine')][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$UpgradeFromSHA256,
 [Parameter(ParameterSetName='Machine')][switch]$CloudFilesLifecycle,
 [Parameter(ParameterSetName='Machine')][switch]$N2WizardRetry,
 [Parameter(ParameterSetName='Machine')][string]$N2Observer,
 [Parameter(ParameterSetName='Machine')][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$N2ObserverSHA256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($N2WizardRetry -and (!$RunDisposableMachine -or $CloudFilesLifecycle -or $UpgradeFrom -or $UpgradeFromSHA256 -or !$N2Observer -or !$N2ObserverSHA256 -or $env:GITHUB_ACTIONS-cne'true' -or $env:RUNNER_ENVIRONMENT-cne'github-hosted')){throw 'N2 fresh normal hosted scope only'}
if(!$N2WizardRetry -and ($N2Observer -or $N2ObserverSHA256)){throw 'Unexpected N2 arguments'}
function Get-UpgradeVersions([string]$OldName,[string]$NewName,[string]$Architecture){
 $pattern='^CloudSync-Setup-([0-9]+\.[0-9]+\.[0-9]+)-(x64|arm64)\.exe$'
 if($OldName -cnotmatch $pattern -or $Matches[2] -cne $Architecture){throw 'Wrong baseline installer name or architecture'}
 $old=$Matches[1]
 if($NewName -cnotmatch $pattern -or $Matches[2] -cne $Architecture){throw 'Wrong candidate installer name or architecture'}
 $new=$Matches[1]
 if([version]$new -le [version]$old){throw 'Expected an increasing installer version'}
 return @{old=$old;new=$new}
}
function Assert-EntryGate([bool]$Explicit,[string]$Expected,[string]$Actual,[bool]$Admin,[bool]$Existing,[bool]$Busy) {
 if(!$Explicit -or !$Expected -or $Expected -cne $Actual -or !$Admin -or $Existing -or $Busy){throw 'Disposable machine gate refused; no mutation'}
}
function Assert-SnapshotEqual($Before,$After,[string]$Stage) {
 if(($Before|ConvertTo-Json -Depth 12 -Compress) -cne ($After|ConvertTo-Json -Depth 12 -Compress)){throw "State changed: $Stage; preserve evidence"}
}
function Assert-CensusState([string]$Json,[int]$Code,[int]$ExpectedCode,[string]$Status,[int]$OwnerCount,[int]$ShellCount,[bool]$Idle) {
 if($Code -ne $ExpectedCode){throw 'Unexpected census exit'}
 $doc=[System.Text.Json.JsonDocument]::Parse($Json)
 try{
  $root=$doc.RootElement
  $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($prop in $root.EnumerateObject()){if(!$names.Add($prop.Name)){throw 'Duplicate census property'}}
  if($names.Count -ne 5 -or !$names.SetEquals([string[]]@('schema','status','pending_owner_directories','shell_registrations','known_processes_idle')) -or
     $root.GetProperty('schema').GetInt32() -ne 1 -or $root.GetProperty('status').GetString() -cne $Status -or
     $root.GetProperty('pending_owner_directories').GetInt32() -ne $OwnerCount -or $root.GetProperty('shell_registrations').GetInt32() -ne $ShellCount -or
     $root.GetProperty('known_processes_idle').GetBoolean() -ne $Idle){throw 'Census state does not match exact expected values'}
 } finally{$doc.Dispose()}
}
function Assert-Census([string]$Json,[int]$Code){Assert-CensusState $Json $Code 0 'clear' 0 0 $true}
# Exact fixed setup diagnostic. No raw message, path, command or helper output
# leaves this parser. An absent, duplicated or malformed marker is unknown.
function Get-SetupFailureDiagnostic([string[]]$Lines) {
 $unknown=[ordered]@{stage='unknown';helper='none';child_exit=-1}
 $candidates=@($Lines|Where-Object {$_.Contains('CS_SETUP blocked stage=')})
 if($candidates.Count -ne 1){return $unknown}
 $m=[regex]::Match($candidates[0],'^\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\s+)?CS_SETUP blocked stage=(protected_path|owner_probe_before|existing_admission|generation_preflight|runtime_start|runtime_exit|owner_probe_after|begin_maintenance) helper=(none|admission|shell_configure|generation_verify|runtime) child_exit=(-?[0-9]{1,10})$')
 if(!$m.Success){return $unknown}
 $stage=$m.Groups[1].Value;$helper=$m.Groups[2].Value;$child=0
 if(![int]::TryParse($m.Groups[3].Value,[ref]$child)){return $unknown}
 $valid=switch -CaseSensitive ($stage) {
  'protected_path' {$helper -ceq 'none' -and $child -eq -1}
  'owner_probe_before' {$helper -ceq 'admission' -and $child -ne 0}
  'existing_admission' {($helper -ceq 'none' -and $child -eq -1) -or ($helper -ceq 'admission' -and $child -ne 0)}
  'generation_preflight' {$helper -cin @('shell_configure','generation_verify') -and $child -ne 0}
  'runtime_start' {$helper -ceq 'none' -and $child -eq -1}
  'runtime_exit' {$helper -ceq 'runtime' -and $child -notin @(0,3010)}
  'owner_probe_after' {($helper -ceq 'none' -and $child -eq -1) -or ($helper -ceq 'admission' -and $child -ne 0)}
  'begin_maintenance' {$helper -ceq 'admission' -and $child -ne 0}
  default {$false}
 }
 if(!$valid){return $unknown}
 return [ordered]@{stage=$stage;helper=$helper;child_exit=$child}
}
# Only a unique fixed child marker may refine the confirmed helper failure.
function Get-GenerationVerifyFailurePhase([string[]]$Lines){
 $candidates=@($Lines|Where-Object {$_.Contains('CS_GENERATION_VERIFY_FAILURE')})
 if($candidates.Count-ne1){return 'unknown'}
 $phase='install_path|manifest_item|manifest_identity|manifest_decode|manifest_framing|manifest_architecture|ancestor_directories|app_directory|generation_parent|generation_directory|row_fields|member_name|member_path|fixed_payload|member_size|generation_member|root_crt_member|required_members|installed_manifest|directory_records|directory_member|directory_count'
 $m=[regex]::Match($candidates[0],'^\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\s+)?(?:Output:\s+)?CS_GENERATION_VERIFY_FAILURE phase=('+ $phase +')$')
 if(!$m.Success){return 'unknown'}
 return $m.Groups[1].Value
}
# Pure source-order regression. This deliberately does not start Inno, query a
# registry or simulate a privileged write. The real machine gate remains below.
function Assert-RuntimeBeforeMaintenance([string]$Iss){
 $body=[regex]::Match($Iss,'(?s)function PrepareToInstall\(var NeedsRestart: Boolean\): String;\s*(.*?)\s*procedure CurStepChanged\(')
 if(!$body.Success){throw 'Cannot identify exact PrepareToInstall body'}
 $code=[regex]::Replace($body.Groups[1].Value,'(?s)\{\s+.*?\}','')
 # Ignore only the new fixed diagnostic statements, not any old guard.
 $code=[regex]::Replace($code,"(?m)^\s*(?:ResetSetupFailure\(\);|LogSetupBlocked\('(protected_path|owner_probe_before|existing_admission|generation_preflight|runtime_start|runtime_exit|owner_probe_after|begin_maintenance)'\);|SetupFailureHelper := 'runtime'; SetupFailureChildExit := ExitCode;)\s*$",'')
 $code=[regex]::Replace($code,'\s+',' ')
 $ordered=@(
  "if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\CloudSync')) <> 0 then",
  "if not ConfigureMachineAdmission('Probe') then",
  "if not AcquireAdmission() or not ConfigureMachineAdmission('Probe') then",
  "if not ConfigureMachineShell(True, False) or not VerifyShellGeneration(True) then",
  "if not Exec(ExpandConstant('{tmp}\WindowsAppRuntimeInstall-{#AppArch}.exe'), '--quiet', ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then begin ReleaseAdmission(); Result := CustomMessage('RuntimeStartFailed'); exit; end;",
  "if (ExitCode <> 0) and (ExitCode <> 3010) then begin ReleaseAdmission(); Result := FmtMessage(CustomMessage('RuntimeFailed'), [IntToStr(ExitCode)]); exit; end;",
  'if ExitCode = 3010 then NeedsRestart := True;',
  "if ((RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1') and FileExists(ExpandConstant('{commonappdata}\CloudSync\MachineRegistrationV1\admission.lock'))) <> MachineExisting) or (MachineExisting and not AdmissionLocked) or not ConfigureMachineAdmission('Probe') then begin ReleaseAdmission(); Result := CustomMessage('OwnerAdmission'); exit; end;",
  "if MachineExisting and not ConfigureMachineAdmission('BeginUpgrade') then begin ReleaseAdmission(); Result := CustomMessage('BeginMaintenance'); exit; end;",
  "if not MachineExisting and RegKeyExists(HKLM64, 'Software\CloudSync') and not ConfigureMachineAdmission('RetireFinalizerResidue') then begin ReleaseAdmission(); Result := CustomMessage('BeginMaintenance'); exit; end;"
 )
 $pos=-1
 foreach($fragment in $ordered){$next=$code.IndexOf($fragment,[StringComparison]::Ordinal);if($next -le $pos){throw "Missing or reordered prerequisite gate: $fragment"};$pos=$next}
 if([regex]::Matches($code,"ConfigureMachineAdmission\('BeginUpgrade'\)").Count -ne 1 -or [regex]::Matches($code,"ConfigureMachineAdmission\('RetireFinalizerResidue'\)").Count -ne 1 -or [regex]::Matches($code,"WindowsAppRuntimeInstall-\{#AppArch\}\.exe'\), '--quiet'").Count -ne 1){throw 'Runtime/maintenance call count changed'}
}
# Pure source fence: ensure the cmdlet-independent reader still applies the
# old protected-path checks, never changes ACLs, and does not retry errors.
function Assert-MachineShellAclReadSource([string]$Source){
 $body=[regex]::Match($Source,'(?ms)^function Assert-MachineProtected\(.*?^\}').Value
 if(!$body){throw 'Machine shell ACL source missing'}
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
 if(@($errors).Count){throw 'Machine shell ACL source parse failed'}
 $commands=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst]},$true))
 if($commands.Count-ne1 -or $commands[0].GetCommandName()-cne'Get-Item'){throw 'Machine shell ACL dependency or mutation changed'}
 $need=@(
  'Get-Item -LiteralPath $Path -Force -ErrorAction Stop',
  'catch [Management.Automation.ItemNotFoundException]{if($MayBeAbsent){return};throw}',
  '[IO.FileAttributes]::ReparsePoint',
  '$item -isnot [IO.DirectoryInfo] -and $item -isnot [IO.FileInfo]',
  '[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access',
  '$PSVersionTable.PSEdition -eq ''Desktop''',
  '$acl=$item.GetAccessControl($sections)',
  '$PSVersionTable.PSEdition -eq ''Core''',
  '$acl=[IO.FileSystemAclExtensions]::GetAccessControl($item,$sections)',
  'else{throw ''Unsupported PowerShell edition for machine ACL read''}',
  '$owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value',
  '$trusted -notcontains $owner',
  '$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])',
  '$ace.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow',
  '$ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly',
  '($ace.FileSystemRights -band $writeMask) -and $trusted -notcontains $ace.IdentityReference.Value'
 )
 $at=-1;foreach($part in $need){$next=$body.IndexOf($part,[StringComparison]::Ordinal);if($next-le$at){throw 'Machine shell ACL source guard/order changed'};$at=$next}
 if([regex]::Matches($body,'\bcatch\b').Count-ne1 -or [regex]::Matches($body,'GetAccessControl\(').Count-ne2){throw 'Machine shell ACL reader fallback/shape changed'}
}
# Independent admission ACL read fence. It deliberately does not invoke the
# provisioner, check a real ACL, or access registry/installer state.
function Assert-MachineAdmissionAclReadSource([string]$Source){
 $body=[regex]::Match($Source,'(?ms)^function Assert-FileAcl\(.*?^\}').Value
 if(!$body){throw 'Machine admission ACL source missing'}
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
 if(@($errors).Count){throw 'Machine admission ACL source parse failed'}
 $commands=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst]},$true))
 if($commands.Count-ne1 -or $commands[0].GetCommandName()-cne'Get-Item'){throw 'Machine admission ACL dependency or mutation changed'}
 $need=@(
  'Get-Item -LiteralPath $Path -Force -ErrorAction Stop',
  '($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item -isnot [IO.DirectoryInfo] -and $item -isnot [IO.FileInfo])',
  '[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access',
  '$PSVersionTable.PSEdition -eq ''Desktop''',
  '$a=$item.GetAccessControl($sections)',
  '$PSVersionTable.PSEdition -eq ''Core''',
  '$a=[IO.FileSystemAclExtensions]::GetAccessControl($item,$sections)',
  'else{throw ''Unsupported PowerShell edition for machine registration ACL read''}',
  '-not $a.AreAccessRulesProtected -or @($admin.Value,$system.Value) -notcontains $a.GetOwner([Security.Principal.SecurityIdentifier]).Value',
  '$a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])',
  '$rules.Count-ne3',
  '$seen.ContainsKey($sid) -or $r.IsInherited -or $r.InheritanceFlags -ne ''None'' -or $r.PropagationFlags -ne ''None'' -or $r.AccessControlType -ne ''Allow''',
  '$seen[$sid]=$true',
  '$rights=if($sid -eq $users.Value){$UserMask}elseif(@($admin.Value,$system.Value)-contains$sid){0x1f01ff}else{throw ''Unexpected machine ACL principal''}',
  '[int]$r.FileSystemRights-ne$rights'
 )
 $at=-1;foreach($part in $need){$next=$body.IndexOf($part,[StringComparison]::Ordinal);if($next-le$at){throw 'Machine admission ACL source guard/order changed'};$at=$next}
 if([regex]::Matches($body,'\bcatch\b').Count-ne0 -or [regex]::Matches($body,'GetAccessControl\(').Count-ne2){throw 'Machine admission ACL reader fallback/shape changed'}
}
# A source-only guard, not a claim that interrupted registry mutations were
# recovered. Only a qualified setup retry may enter the residue branch.
function Assert-FinalizerResidueConflictSource([string]$Source){
 $tokens=$null;$errors=$null
 $ast=[Management.Automation.Language.Parser]::ParseInput($Source,[ref]$tokens,[ref]$errors)
 if(@($errors).Count){throw 'Machine removal transition syntax invalid'}
 $ifs=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.IfStatementAst]},$true))
 $conflict=@($ifs|Where-Object {$_.Clauses.Count-eq1 -and $_.Clauses[0].Item1.Extent.Text-ceq'$hasPending -and $hasRemoval -and -not $resumeFinalizer'})
 $residue=@($ifs|Where-Object {$_.Clauses.Count-eq1 -and $_.Clauses[0].Item1.Extent.Text-ceq'$Mode -in @(''Probe'',''BeginUpgrade'',''RetireFinalizerResidue'') -and ($hasRemoval -or $resumeFinalizer)'})
 if($conflict.Count-ne1 -or $residue.Count-ne1){throw 'Missing exact dual-marker or residue condition'}
 $retry=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$resumeFinalizer'},$true))
 if($retry.Count-ne1 -or $retry[0].Right.Extent.Text -cne '$Mode -in @(''Probe'',''BeginUpgrade'') -and $hasPending -and -not $hasActive -and $pending -ceq $Generation -and ($hasRemoval -or -not (Test-Path -LiteralPath $install))' -or
    $retry[0].Extent.EndOffset-ge$conflict[0].Extent.StartOffset -or ![object]::ReferenceEquals($retry[0].Parent,$conflict[0].Parent)){throw 'Finalizer retry requires inactive matching setup target'}
 $reject=$conflict[0];$branch=$residue[0];$rejectStatements=@($reject.Clauses[0].Item2.Statements)
 if($reject.ElseClause -or $rejectStatements.Count-ne1 -or $rejectStatements[0]-isnot[Management.Automation.Language.ThrowStatementAst] -or
    ![object]::ReferenceEquals($reject.Parent,$branch.Parent) -or $reject.Extent.EndOffset-ge$branch.Extent.StartOffset){throw 'Dual-marker refusal must precede residue dispatch in same statement block'}
 $body=$branch.Clauses[0].Item2
 $statements=@($body.Statements)
 $begin=@($statements|Where-Object {$_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses.Count-eq1 -and $_.Clauses[0].Item1.Extent.Text-ceq'$Mode -eq ''BeginUpgrade'''})
 if($begin.Count-ne1 -or $begin[0].ElseClause){throw 'Exact residue upgrade dispatch missing'}
 $pre=@($statements|Where-Object {$_.Extent.Text-ceq'Assert-NoCompletedUninstallResidue $reg'})
 if($pre.Count-ne1 -or $pre[0].Extent.EndOffset-ge$begin[0].Extent.StartOffset){throw 'Residue upgrade must require completed-uninstall absence'}
 $code=$begin[0].Clauses[0].Item2.Extent.Text
 $held=$code.IndexOf('$treeState=Get-FinalizerRegistrationTreeState $true ''HELD''',[StringComparison]::Ordinal)
 $lock=$code.IndexOf('if($treeState -cne ''LOCK_ONLY''){throw ',[StringComparison]::Ordinal)
 $mutate=$code.IndexOf('$marker.SetValue(''PendingGeneration''',[StringComparison]::Ordinal)
 $clear=$code.IndexOf('$marker.DeleteValue(''RemovalGeneration''',[StringComparison]::Ordinal)
 if($held-lt0 -or $lock-le$held -or $mutate-le$lock -or $clear-le$mutate){throw 'Residue transition must require exact held lock before either marker mutation'}
}
function Assert-RemovalRecoveryOrder([string]$Iss){
 $body=[regex]::Match($Iss,'(?s)function PrepareConfirmedMachineRemoval\(\): Boolean;\s*(.*?)\s*function InitializeUninstall\(\): Boolean;')
 if(!$body.Success){throw 'Cannot identify exact PrepareConfirmedMachineRemoval body'}
 $code=[regex]::Replace($body.Groups[1].Value,'(?s)\{\s+.*?\}','')
 $code=[regex]::Replace($code,'\s+',' ')
 $ordered=@(
  "if not ProbeMachineRemovalPhase('owner-probe-before-lock', PhaseBefore) then",
  "if not AcquireAdmission() then",
  "if not ProbeMachineRemovalPhase('owner-probe-after-lock', Phase) or (Phase <> PhaseBefore) then",
  "if not RunMachineUninstallCensus(Phase = 'CLOSED_INTENT', Reason) then",
  "if not ConfigureMachineShell(True, False) then",
  "if Phase = 'ACTIVE' then begin if not ConfigureMachineAdmission('PrepareRemove') then",
  "if Phase = 'PREPARED' then begin if not ConfigureMachineAdmission('BeginRemove') then",
  "if Phase <> 'CLOSED_INTENT' then",
  "if not ConfigureMachineAdmission('CleanEmptyOwners') then",
  "if not ConfigureMachineShell(False, True) then"
 )
 $pos=-1
 foreach($fragment in $ordered){$next=$code.IndexOf($fragment,[StringComparison]::Ordinal);if($next -le $pos){throw "Missing or reordered removal recovery gate: $fragment"};$pos=$next}
 if([regex]::Matches($code,"ConfigureMachineAdmission\('PrepareRemove'\)").Count -ne 1 -or [regex]::Matches($code,"ConfigureMachineAdmission\('BeginRemove'\)").Count -ne 1 -or [regex]::Matches($code,"ConfigureMachineAdmission\('CleanEmptyOwners'\)").Count -ne 1 -or [regex]::Matches($code,"ConfigureMachineShell\(False, True\)").Count -ne 1){throw 'Removal recovery call count changed'}
}
if($SelfTest){
 $passed=0
 # Capture and readback must run before the recovery receipt can exist.
 $common=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows-machine-b3-admission.ps1'))
 $recover=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows-machine-b3-recovery-acceptance.ps1'))
 $reader=$recover.IndexOf('function Read-MemberEvidence {',[StringComparison]::Ordinal)
 $pin=$recover.IndexOf('$memberEvidence=Read-MemberEvidence',[StringComparison]::Ordinal)
 $entry=$recover.IndexOf("Assert-CleanMachine 'b3-entry'",[StringComparison]::Ordinal)
 if($common.Contains('Read-MemberEvidence') -or $reader -lt 0 -or $pin -le $reader -or $entry -le $pin){
   throw 'Evidence must be read only in recovery, after reader definition and before fixture creation'
 }
 $passed++
 function NeedReject([scriptblock]$Action){try{&$Action}catch{$script:passed++;return};throw 'Expected rejection'}
 $iss=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../windows/installer/CloudSyncMachine.iss'))
 Assert-RuntimeBeforeMaintenance $iss;$passed++
 $shell=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../windows/installer/register-shell-machine.ps1'))
 Assert-MachineShellAclReadSource $shell;$passed++
 NeedReject{Assert-MachineShellAclReadSource ($shell.Replace('[Security.AccessControl.AccessControlSections]::Owner -bor ',''))}
 NeedReject{Assert-MachineShellAclReadSource ($shell.Replace('GetAccessRules($true,$true','GetAccessRules($true,$false'))}
 NeedReject{Assert-MachineShellAclReadSource ($shell.Replace('$acl=$item.GetAccessControl($sections)','$acl=Get-Acl -LiteralPath $Path'))}
 $admission=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../windows/installer/Initialize-MachineRegistration.ps1'))
 Assert-MachineAdmissionAclReadSource $admission;$passed++
 NeedReject{Assert-MachineAdmissionAclReadSource ($admission.Replace('-not $a.AreAccessRulesProtected -or ',''))}
 NeedReject{Assert-MachineAdmissionAclReadSource ($admission.Replace('$rules.Count-ne3','$rules.Count-lt3'))}
 NeedReject{Assert-MachineAdmissionAclReadSource ($admission.Replace('GetAccessRules($true,$true','GetAccessRules($true,$false'))}
 NeedReject{Assert-MachineAdmissionAclReadSource ($admission.Replace('[int]$r.FileSystemRights-ne$rights','[int]$r.FileSystemRights-lt$rights'))}
 NeedReject{Assert-MachineAdmissionAclReadSource ($admission.Replace('$a=$item.GetAccessControl($sections)','$a=Get-Acl -LiteralPath $Path'))}
 Assert-FinalizerResidueConflictSource $admission;$passed++
 function Assert-PendingMissingPriorSource([string]$Source){
  $tokens=$null;$errors=$null
  $ast=[Management.Automation.Language.Parser]::ParseInput($Source,[ref]$tokens,[ref]$errors)
  if(@($errors).Count){throw 'Machine registration syntax invalid'}
  $assigns=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$pendingMissingPrior'},$true))
  if($assigns.Count-ne1 -or $assigns[0].Right.Extent.Text -cne '$Mode -in @(''Probe'',''BeginUpgrade'',''Complete'') -and $hasPending -and -not $hasActive -and $pending -ceq $Generation -and -not (Test-Path -LiteralPath $old)'){
    throw 'Pending missing-prior guard must cover Probe, BeginUpgrade, and Complete'
  }
  $ifs=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses.Count-eq1 -and $node.Clauses[0].Item1.Extent.Text -ceq '$pendingMissingPrior'},$true))
  if($ifs.Count-ne1 -or !$ifs[0].ElseClause -or $ifs[0].Clauses[0].Item2.Extent.Text -notmatch 'Assert-Ordinary \$install \$true'){
    throw 'Pending missing-prior branch must verify ordinary install directory and preserve else manifest check'
  }
 }
 Assert-PendingMissingPriorSource $admission;$passed++
 NeedReject{Assert-PendingMissingPriorSource ($admission.Replace('@(''Probe'',''BeginUpgrade'',''Complete'')','@(''Complete'')'))}
 NeedReject{Assert-PendingMissingPriorSource ($admission.Replace('Assert-Ordinary $install $true','Test-Path -LiteralPath $install'))}
 function Assert-NoParamLocalCaseCollision([string]$Source){
  $tokens=$null;$errors=$null
  $ast=[Management.Automation.Language.Parser]::ParseInput($Source,[ref]$tokens,[ref]$errors)
  if(@($errors).Count){throw 'Recovery script syntax invalid'}
  $funcs=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
  if($funcs.Count-lt5){throw 'Expected recovery helper functions'}
  foreach($fn in $funcs){
   $paramNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
   $params=@()
   if($fn.Parameters){$params+=@($fn.Parameters)}
   if($fn.Body.ParamBlock -and $fn.Body.ParamBlock.Parameters){$params+=@($fn.Body.ParamBlock.Parameters)}
   foreach($p in $params){[void]$paramNames.Add($p.Name.VariablePath.UserPath)}
   $assigns=@($fn.Body.FindAll({param($node)$node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [Management.Automation.Language.VariableExpressionAst]},$false))
   foreach($a in $assigns){
    $lhs=$a.Left.VariablePath.UserPath
    if($paramNames.Contains($lhs) -and $params.Where({$_.Name.VariablePath.UserPath -ceq $lhs}).Count -eq 0){
     throw "Case-insensitive parameter/local collision in $($fn.Name): $lhs"
    }
   }
  }
 }
 Assert-NoParamLocalCaseCollision $recover;$passed++
 NeedReject{Assert-NoParamLocalCaseCollision 'function f1([bool]$Active){$active=$null};function f2{};function f3{};function f4{};function f5{}'}
 NeedReject{Assert-FinalizerResidueConflictSource ($admission.Replace('$hasPending -and -not $hasActive -and $pending -ceq $Generation -and ($hasRemoval','$hasPending -and ($hasRemoval'))}
 NeedReject{Assert-FinalizerResidueConflictSource ($admission.Replace('if($hasPending -and $hasRemoval -and -not $resumeFinalizer){throw ''Conflicting machine upgrade and removal markers''}',''))}
 NeedReject{Assert-FinalizerResidueConflictSource ($admission.Replace('$hasPending -and $hasRemoval -and -not $resumeFinalizer','$hasPending -or $hasRemoval'))}
 NeedReject{Assert-FinalizerResidueConflictSource ($admission.Replace('Assert-NoCompletedUninstallResidue $reg',''))}
 NeedReject{Assert-FinalizerResidueConflictSource ($admission.Replace('Get-FinalizerRegistrationTreeState $true ''HELD''','Get-FinalizerRegistrationTreeState $true ''ANY'''))}
 Assert-RemovalRecoveryOrder $iss;$passed++
 $prepBlock=[regex]::Match($iss,"(?ms)^  if Phase = 'ACTIVE' then begin.*?^  end;").Value
 $beginBlock=[regex]::Match($iss,"(?ms)^  if Phase = 'PREPARED' then begin.*?^  end;").Value
 $cleanBlock=[regex]::Match($iss,"(?ms)^  if not ConfigureMachineAdmission\('CleanEmptyOwners'\) then begin.*?^  end;").Value
 $comRemBlock=[regex]::Match($iss,"(?ms)^  if not ConfigureMachineShell\(False, True\) then begin.*?^  end;").Value
 if(!$prepBlock -or !$beginBlock -or !$cleanBlock -or !$comRemBlock){throw 'Cannot identify removal recovery mutation anchors'}
 $swapped=$iss.Replace($prepBlock+"`r`n"+$beginBlock,$beginBlock+"`r`n"+$prepBlock).Replace($prepBlock+"`n"+$beginBlock,$beginBlock+"`n"+$prepBlock)
 if($swapped -ceq $iss){throw 'Swap mutation did not modify source'}
 NeedReject{Assert-RemovalRecoveryOrder $swapped}
 NeedReject{Assert-RemovalRecoveryOrder ($iss.Replace($cleanBlock,'').Replace($beginBlock,$cleanBlock+"`n"+$beginBlock))}
 NeedReject{Assert-RemovalRecoveryOrder ($iss.Replace($comRemBlock,'').Replace($beginBlock,$comRemBlock+"`n"+$beginBlock))}
 NeedReject{Assert-RemovalRecoveryOrder ($iss.Replace("or (Phase <> PhaseBefore) then","then"))}
 foreach($scriptRel in @('../windows/installer/Initialize-MachineRegistration.ps1','../windows/installer/register-shell-machine.ps1')){
  $tokens=$null;$parseErrors=$null
  [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $scriptRel),[ref]$tokens,[ref]$parseErrors)
  if($parseErrors.Count -gt 0){throw "PowerShell syntax error in $scriptRel"};$passed++
 }
 $marker='2026-12-26 12:34:56.789   CS_SETUP blocked stage=generation_preflight helper=generation_verify child_exit=1'
 $d=Get-SetupFailureDiagnostic @($marker)
 if($d.stage -cne 'generation_preflight' -or $d.helper -cne 'generation_verify' -or $d.child_exit -ne 1){throw 'Fixed setup stage parser positive'};$passed++
 foreach($bad in @(@('unrelated line'),@($marker,$marker),@($marker+' private'),@($marker.Replace('generation_verify','untrusted')), @($marker.Replace('child_exit=1','child_exit=0')))){
  if((Get-SetupFailureDiagnostic $bad).stage -cne 'unknown'){throw 'Fixed setup stage parser negative'};$passed++
 }
 $gmarker='2026-12-26 12:34:56.789   CS_GENERATION_VERIFY_FAILURE phase=manifest_identity'
 if((Get-GenerationVerifyFailurePhase @($gmarker))-cne'manifest_identity'){throw 'Fixed generation phase positive'};$passed++
 if((Get-GenerationVerifyFailurePhase @($gmarker.Replace('CS_GENERATION','Output: CS_GENERATION')))-cne'manifest_identity'){throw 'Fixed generation output prefix positive'};$passed++
 foreach($bad in @(@('unrelated line'),@($gmarker,$gmarker),@($gmarker+' private'),@($gmarker.Replace('manifest_identity','untrusted')), @($gmarker.Replace('phase=','detail=')))){
  if((Get-GenerationVerifyFailurePhase $bad)-cne'unknown'){throw 'Fixed generation phase negative'};$passed++
 }
 # In-memory mutations prove the ordering regression fails if BeginUpgrade
 # precedes runtime, a failure releases but does not exit, or the re-probe disappears.
 $begin=[regex]::Match($iss,"(?s)  if MachineExisting and not ConfigureMachineAdmission\('BeginUpgrade'\) then.*?  end;").Value
 if(!$begin){throw 'Cannot identify mutation anchor'}
 NeedReject{Assert-RuntimeBeforeMaintenance ($iss.Replace($begin,'').Replace("  WizardForm.StatusLabel.Caption := CustomMessage('RuntimeInstalling');", $begin+"`n  WizardForm.StatusLabel.Caption := CustomMessage('RuntimeInstalling');"))}
 NeedReject{Assert-RuntimeBeforeMaintenance ([regex]::Replace($iss,"(?s)(Result := CustomMessage\('RuntimeStartFailed'\);)\s*exit;",'$1',1))}
 NeedReject{Assert-RuntimeBeforeMaintenance ([regex]::Replace($iss,"(?s)(Result := FmtMessage\(CustomMessage\('RuntimeFailed'\), \[IntToStr\(ExitCode\)\]\);)\s*exit;",'$1',1))}
 NeedReject{Assert-RuntimeBeforeMaintenance ($iss.Replace("(MachineExisting and not AdmissionLocked) or not ConfigureMachineAdmission('Probe') then","(MachineExisting and not AdmissionLocked) then"))}
 $retire=[regex]::Match($iss,"(?s)  if not MachineExisting and RegKeyExists\(HKLM64, 'Software\\CloudSync'\) and not ConfigureMachineAdmission\('RetireFinalizerResidue'\) then.*?  end;").Value
 if(!$retire){throw 'Cannot identify finalizer retire mutation anchor'}
 NeedReject{Assert-RuntimeBeforeMaintenance ($iss.Replace($retire,'').Replace("  WizardForm.StatusLabel.Caption := CustomMessage('RuntimeInstalling');", $retire+"`n  WizardForm.StatusLabel.Caption := CustomMessage('RuntimeInstalling');"))}
 Assert-EntryGate $true 'fixture' 'fixture' $true $false $false;$passed++
 NeedReject{Assert-EntryGate $false 'fixture' 'fixture' $true $false $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'other' $true $false $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'fixture' $false $false $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'fixture' $true $true $false}
 NeedReject{Assert-EntryGate $true 'fixture' 'fixture' $true $false $true}
 $base=[ordered]@{marker='one';generation='one';file='a';com='a';shortcut=$true}
 Assert-SnapshotEqual $base $base 'unchanged';$passed++
 foreach($field in $base.Keys){
  $changed=[ordered]@{};foreach($k in $base.Keys){$changed[$k]=$base[$k]};$changed[$field]='different'
  NeedReject{Assert-SnapshotEqual $base $changed 'changed'}
 }
 $clear='{"schema":1,"status":"clear","pending_owner_directories":0,"shell_registrations":0,"known_processes_idle":true}'
 Assert-Census $clear 0;$passed++
 NeedReject{Assert-Census $clear 1}
 NeedReject{Assert-Census ($clear.Replace('"status":"clear"','"status":"hold"')) 0}
 NeedReject{Assert-Census ($clear.Replace('"pending_owner_directories":0','"pending_owner_directories":1')) 0}
 NeedReject{Assert-Census ($clear.Replace('"shell_registrations":0','"shell_registrations":1')) 0}
 NeedReject{Assert-Census ($clear.Replace('"known_processes_idle":true','"known_processes_idle":false')) 0}
 NeedReject{Assert-Census '{"schema":1,"status":"clear"}' 0}
 NeedReject{Assert-Census ($clear.Replace('"schema":1','"schema":1,"unknown":1')) 0}
 NeedReject{Assert-Census ($clear.Replace('"schema":1','"schema":1,"schema":1')) 0}
 NeedReject{Assert-Census ($clear.Replace('"shell_registrations":0','"shell_registrations":"0"')) 0}
 NeedReject{Assert-Census ($clear.Replace('"known_processes_idle":true','"known_processes_idle":"true"')) 0}
 $hold='{"schema":1,"status":"hold","pending_owner_directories":1,"shell_registrations":1,"known_processes_idle":true}'
 Assert-CensusState $hold 1 1 'hold' 1 1 $true;$passed++
 NeedReject{Assert-CensusState $hold 2 1 'hold' 1 1 $true}
 NeedReject{Assert-CensusState ($hold.Replace('"known_processes_idle":true','"known_processes_idle":false')) 1 1 'hold' 1 1 $true}
 NeedReject{Assert-CensusState ($hold.Replace('"shell_registrations":1','"shell_registrations":"1"')) 1 1 'hold' 1 1 $true}
 NeedReject{Assert-CensusState ($hold.Replace('"status":"hold"','"status":"hold","status":"hold"')) 1 1 'hold' 1 1 $true}
 $pair=Get-UpgradeVersions 'CloudSync-Setup-0.0.99-x64.exe' 'CloudSync-Setup-0.1.0-x64.exe' 'x64'
 if($pair.old -cne '0.0.99' -or $pair.new -cne '0.1.0'){throw 'Upgrade versions changed'};$passed++
 foreach($invalid in '0.0.99-x64','0.0.98-x64','0.1.0-arm64','0.1-x64'){
  NeedReject{Get-UpgradeVersions 'CloudSync-Setup-0.0.99-x64.exe' "CloudSync-Setup-$invalid.exe" 'x64'}
 }
 function Assert-ScriptAstHygiene([string]$ScriptText,[string]$Label){
  $kw=@('if','else','elseif','foreach','for','while','do','until','switch','try','catch','finally','trap','return','throw','break','continue','exit','function','filter','param','begin','process','end')
  $tok=$null;$err=$null
  $ast=[System.Management.Automation.Language.Parser]::ParseInput($ScriptText,[ref]$tok,[ref]$err)
  if($err -and $err.Count -gt 0){throw "AST parse error in $Label"}
  foreach($cmd in $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]},$true)){
   $cn=$cmd.GetCommandName()
   if($null -ne $cn -and ($kw -contains $cn.ToLowerInvariant())){throw "Keyword parsed as command in ${Label}:$($cmd.Extent.StartLineNumber) ($cn)"}
  }
  foreach($fd in $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true)){
   $pm=@{}
   $pa=@();if($fd.Parameters){$pa+=$fd.Parameters};if($fd.Body -and $fd.Body.ParamBlock -and $fd.Body.ParamBlock.Parameters){$pa+=$fd.Body.ParamBlock.Parameters}
   foreach($p in $pa){$pn=$p.Name.VariablePath.UserPath;$pm[$pn.ToLowerInvariant()]=$pn}
   foreach($as in $fd.Body.FindAll({param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst]},$true)){
    if($as.Left -is [System.Management.Automation.Language.VariableExpressionAst]){
     $vn=$as.Left.VariablePath.UserPath;$lk=$vn.ToLowerInvariant()
     if($pm.ContainsKey($lk) -and $pm[$lk] -cne $vn){throw "Case-insensitive param/local collision in ${Label}:$($fd.Name) ($($pm[$lk]) vs $vn)"}
    }
   }
  }
 }
 foreach($rel in @('../windows/installer/Initialize-MachineRegistration.ps1','../windows/installer/register-shell-machine.ps1','../windows/installer/Validate-ShellGeneration.ps1','../windows/installer/New-ShellGenerationManifest.ps1','windows-machine-b3-admission.ps1','windows-machine-b3-companion.ps1','windows-machine-b3-recovery-acceptance.ps1','windows-machine-installer-smoke.ps1')){
  $p=Join-Path $PSScriptRoot $rel
  if(Test-Path -LiteralPath $p){Assert-ScriptAstHygiene (Get-Content -LiteralPath $p -Raw -ErrorAction Stop) $rel;$passed++}
 }
 NeedReject{Assert-ScriptAstHygiene 'Join-Path $a (if($b){"x"}else{"y"})' 'synthetic-kw-cmd'}
 NeedReject{Assert-ScriptAstHygiene 'function F([bool]$Active){$active="C:\Program Files\CloudSync"}' 'synthetic-case-collision'}
 Write-Output "PASS $passed synthetic admission/snapshot/census/source-order checks; no registry or setup operations";exit 0
}
# Deliberately refuse ordinary development machines. A separately reviewed clean
# interactive VM run is needed for the full real lifecycle fixture.
if(!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Only disposable GitHub-hosted Windows runner allowed by this smoke'}
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$data=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$userData=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'CloudSync'
$shortcut=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CloudSync.lnk'
$desktopShortcut=Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CloudSync.lnk'
$machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
$user=[Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser','Registry64')
$markerKey='Software\CloudSync\MachineInstallV1'
$uninstallKey='Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1'
$ids=@('41','42','43','44','45','46','47','50')|ForEach-Object {'{c41ee697-c171-4b53-bc66-d48830897a'+$_+'}'}
$verbs=[ordered]@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive')}
$comKeys=@($ids|ForEach-Object {'Software\Classes\CLSID\'+$_})
foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$comKeys+="Software\Classes\$t\shell\CloudSync.$v"}}
function Key-Present($Base,[string]$Name){$k=$Base.OpenSubKey($Name,$false);if(!$k){return $false};$k.Dispose();return $true}
function Key-Value([string]$Key,[string]$Name){$k=$machine.OpenSubKey($Key,$false);if(!$k){return $null};try{return $k.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$k.Dispose()}}
function Known-Processes {return @(Get-Process -ErrorAction Stop|Where-Object ProcessName -in @('cloudsync','CloudSyncDesktop','CloudSyncShellHost','CloudSyncResidentWorker','cloudsync-mount-helper')).Count -ne 0}
function Assert-Ordinary([string]$Path,[bool]$Directory){
 if(![IO.Path]::IsPathFullyQualified($Path)){throw 'Absolute path required'}
 $p=[IO.Path]::GetFullPath($Path);$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop
 if($i.PSIsContainer -ne $Directory){throw 'Wrong path type'}
 for($q=$p;$q;$q=[IO.Path]::GetDirectoryName($q)){if([IO.File]::GetAttributes($q) -band [IO.FileAttributes]::ReparsePoint){throw 'Linked path prohibited'}}
 return $i
}
function File-Pin([string]$Path){
 if(!(Test-Path -LiteralPath $Path)){return $null};$i=Assert-Ordinary $Path $false
 return [ordered]@{bytes=$i.Length;sha256=(Get-FileHash -LiteralPath $i.FullName -Algorithm SHA256).Hash}
}
function Snapshot {
 $generation=Key-Value $markerKey 'ShellGeneration'
 if($generation -and $generation -cnotmatch '^[0-9a-f]{64}$'){throw 'Unexpected generation marker'}
 $files=[ordered]@{};foreach($leaf in 'cloudsync.exe','CloudSyncDesktop.exe','unins000.exe','unins000.dat','register-shell-machine.ps1','Initialize-MachineRegistration.ps1'){$files[$leaf]=File-Pin (Join-Path $install $leaf)}
 $com=[ordered]@{};foreach($id in $ids){$com[$id]=Key-Value "Software\Classes\CLSID\$id\InprocServer32" ''}
 $verbValues=[ordered]@{};foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$key="Software\Classes\$t\shell\CloudSync.$v";$verbValues[$key]=Key-Value $key 'ExplorerCommandHandler'}}
 return [ordered]@{displayVersion=(Key-Value $uninstallKey 'DisplayVersion');setupLanguage=(Key-Value $uninstallKey 'Inno Setup: Language');marker=(Key-Present $machine $markerKey);installDirectory=(Key-Value $markerKey 'InstallDirectory');generation=$generation;pending=(Key-Value $markerKey 'PendingGeneration');removal=(Key-Value $markerKey 'RemovalGeneration');uninstallEntry=(Key-Present $machine $uninstallKey);installTreePresent=(Test-Path -LiteralPath $install);machineStorePresent=(Test-Path -LiteralPath $data);currentUserSettingsPresent=(Key-Present $user 'Software\CloudSync');files=$files;com=$com;verbs=$verbValues;shortcut=(File-Pin $shortcut);desktopShortcut=(File-Pin $desktopShortcut);admissionLock=(File-Pin (Join-Path $data 'MachineRegistrationV1\admission.lock'));generationManifest=$(if($generation){File-Pin (Join-Path $install "shell-generations\$generation\shell-generation.manifest")})}
}
function Invoke-OwnedSetup([string]$File,[string[]]$Arguments,[string]$Stage){
 if(Known-Processes){throw 'Existing app process; no launch'}
 # Inno copies its uninstaller into a temporary child. Waiting only on the
 # original process would permit a false snapshot while removal is still live.
 # Start-Process -Wait waits its process tree on Windows. The disposable runner
 # supplies the outer job timeout; never terminate the uninstaller ourselves.
 if([IO.Path]::GetFileName($File) -ieq 'unins000.exe'){
  foreach($arg in $Arguments){if($arg.Contains('"') -or $arg.Contains([char]0) -or $arg.EndsWith('\')){throw 'Invalid uninstaller argument'}}
  $quoted=($Arguments|ForEach-Object {'"'+$_+'"'}) -join ' '
  $p=Start-Process -FilePath $File -ArgumentList $quoted -Wait -PassThru -WindowStyle Hidden
  return $p.ExitCode
 }
 $psi=[Diagnostics.ProcessStartInfo]::new($File);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
 foreach($arg in $Arguments){$psi.ArgumentList.Add($arg)}
 $p=[Diagnostics.Process]::Start($psi);try{if(!$p.WaitForExit(300000)){throw "Timeout $Stage; retain process and machine"};return $p.ExitCode}finally{$p.Dispose()}
}
function Save-Evidence([string]$Name,$Value){
 $f=[IO.File]::Open((Join-Path $EvidenceDirectory $Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 12));$f.Write($bytes)}finally{$f.Dispose()}
}
function Assert-MaintenanceDenied([string]$stage,$expectedState){
 if((Get-FileHash -LiteralPath $setupItem.FullName).Hash -ine $SetupSHA256){throw 'Setup changed before admission test'}
 $upgradeLock=[IO.File]::Open((Join-Path $data 'MachineRegistrationV1\admission.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
 try{
  $upgradeLock.Lock(0,1)
  $log=Join-Path $EvidenceDirectory "$stage-busy.log"
  $code=Invoke-OwnedSetup $setupItem.FullName ($setupArgs+@('/TASKS=desktopicon',"/LOG=$log")) "$stage-locked"
  if($code -eq 0 -or $code -eq 3010){throw 'Admission-denied maintenance unexpectedly proceeded'}
  $denialLog=Get-Content -LiteralPath $log -Raw -ErrorAction Stop
  $busyMessage=if($Language -eq 'chinesesimplified'){'CloudSync 正在使用，或计算机级准入锁尚未就绪'}else{'CloudSync is in use or its machine admission lock is not ready'}
  if(!$denialLog.Contains($busyMessage)){throw 'Maintenance failure not attributable to admission denial'}
  Save-Evidence "$stage-denial-terminal.json" ([ordered]@{exit=$code;log=File-Pin $log;reason='machine admission denial'})
 }finally{$upgradeLock.Dispose()}
 Assert-SnapshotEqual $expectedState (Snapshot) "$stage admission denial"
 Save-Evidence "machine-after-$stage-denial.json" (Snapshot)
}
try{
 $admin=([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
 $existing=(Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $userData) -or (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut) -or (Key-Present $machine 'Software\CloudSync') -or (Key-Present $user 'Software\CloudSync') -or (Key-Present $machine $uninstallKey) -or (Key-Present $user $uninstallKey)
 foreach($k in $comKeys){if((Key-Present $machine $k) -or (Key-Present $user $k)){$existing=$true}}
 Assert-EntryGate ([bool]$RunDisposableMachine) $ExpectedComputerName $env:COMPUTERNAME $admin $existing (Known-Processes)
 $setupItem=Assert-Ordinary $Setup $false
 if($setupItem.Name -notmatch '^CloudSync-Setup-[\w.-]+-(x64|arm64)\.exe$' -or (Get-FileHash -LiteralPath $setupItem.FullName).Hash -ne $SetupSHA256){throw 'Artifact mismatch'}
 $publisher=$null
 if($RequireSigning){$sig=Get-AuthenticodeSignature -LiteralPath $setupItem.FullName;if($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate){throw 'Invalid setup signature'};$publisher=$sig.SignerCertificate.Thumbprint}
 if([bool]$UpgradeFrom -ne [bool]$UpgradeFromSHA256){throw 'Both baseline installer and digest required'}
 if($UpgradeFrom){
  $baseline=Assert-Ordinary $UpgradeFrom $false
  $versions=Get-UpgradeVersions $baseline.Name $setupItem.Name ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant())
  if($UpgradeFromSHA256 -ieq $SetupSHA256 -or (Get-FileHash -LiteralPath $baseline.FullName).Hash -ine $UpgradeFromSHA256){throw 'Baseline artifact mismatch'}
  if($RequireSigning){
   $sig=Get-AuthenticodeSignature -LiteralPath $baseline.FullName
   if($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or $sig.SignerCertificate.Thumbprint -ne $publisher){throw 'Baseline publisher/timestamp mismatch'}
  }
 }
 if(![IO.Path]::IsPathFullyQualified($EvidenceDirectory) -or (Test-Path -LiteralPath $EvidenceDirectory)){throw 'Fresh absolute evidence required'}
 [void](Assert-Ordinary (Split-Path -Parent $EvidenceDirectory) $true);[void](New-Item -ItemType Directory -Path $EvidenceDirectory -ErrorAction Stop)
 $before=Snapshot;Save-Evidence 'machine-before.json' $before
 $setupArgs=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/RESTARTEXITCODE=3010',"/LANG=$Language")
 if($UpgradeFrom){
  $baselineLog=Join-Path $EvidenceDirectory 'baseline.log'
  $code=Invoke-OwnedSetup $baseline.FullName ($setupArgs+@('/TASKS=desktopicon',"/LOG=$baselineLog")) 'baseline'
  if($code -ne 0){throw "Baseline install exit $code; no retry/restart"}
  $prior=Snapshot
  Save-Evidence 'machine-baseline.json' $prior
  if($prior.displayVersion -cne $versions.old -or $prior.setupLanguage -cne $Language -or !$prior.marker -or $prior.installDirectory -ine $install -or !$prior.admissionLock -or $prior.pending -or $prior.removal -or !$prior.shortcut -or !$prior.desktopShortcut -or $prior.currentUserSettingsPresent -or !$prior.generationManifest -or $prior.generationManifest.sha256 -ine $prior.generation){throw 'Baseline version, language or ownership mismatch'}
  $stdout=& (Join-Path $install 'cloudsync.exe') machine-uninstall-census
  Assert-Census ($stdout -join [Environment]::NewLine) $LASTEXITCODE
  Assert-SnapshotEqual $prior (Snapshot) 'baseline census'
  Assert-MaintenanceDenied 'upgrade' $prior
  if((Get-FileHash -LiteralPath $setupItem.FullName).Hash -ine $SetupSHA256){throw 'Candidate changed during baseline installation'}
 }
 $log=Join-Path $EvidenceDirectory 'install.log'
 $code=Invoke-OwnedSetup $setupItem.FullName ($setupArgs+@('/TASKS=desktopicon',"/LOG=$log")) 'install'
 if($code -ne 0){
  $diagnostic=[ordered]@{stage='unknown';helper='none';child_exit=-1}
  $generationPhase='unknown'
  try{
   $logItem=Assert-Ordinary $log $false
   if($logItem.Length -le 16MB){
    $lines=@(Get-Content -LiteralPath $log -ErrorAction Stop)
    $diagnostic=Get-SetupFailureDiagnostic $lines
    if($diagnostic.stage-ceq'generation_preflight' -and $diagnostic.helper-ceq'generation_verify' -and $diagnostic.child_exit-ne0){
     $generationPhase=Get-GenerationVerifyFailurePhase $lines
    }
   }
   Save-Evidence 'install-failure-terminal.json' ([ordered]@{exit=$code;stage=$diagnostic.stage;helper=$diagnostic.helper;child_exit=$diagnostic.child_exit;generation_phase=$generationPhase;log=File-Pin $log})
  }catch{} # Diagnostic unavailable cannot replace the original failure.
  Write-Output ("CS_SETUP_FAILURE exit={0} stage={1} helper={2} child_exit={3}" -f $code,$diagnostic.stage,$diagnostic.helper,$diagnostic.child_exit)
  if($diagnostic.stage-ceq'generation_preflight' -and $diagnostic.helper-ceq'generation_verify' -and $diagnostic.child_exit-ne0){
   Write-Output ("CS_GENERATION_PREFLIGHT_DIAGNOSTIC phase={0}" -f $generationPhase)
  }
  throw "Install exit $code; no retry/restart"
 }
 $installed=Snapshot;Save-Evidence 'machine-installed.json' $installed
 if($UpgradeFrom){
  if($installed.displayVersion -cne $versions.new -or $installed.setupLanguage -cne $Language -or $installed.files['cloudsync.exe'].sha256 -ieq $prior.files['cloudsync.exe'].sha256){throw 'Upgrade version, language or agent replacement mismatch'}
  Write-Output "CS_UPGRADE old=$($versions.old) new=$($versions.new) language=$Language agent_changed=true"
 }
 if(!$installed.marker -or $installed.installDirectory -ine $install -or !$installed.generation -or $installed.pending -or $installed.removal -or !$installed.uninstallEntry -or !$installed.shortcut -or !$installed.desktopShortcut -or !$installed.admissionLock -or $installed.currentUserSettingsPresent){throw 'Machine ownership contract not satisfied'}
 if(!$installed.generationManifest -or $installed.generationManifest.sha256 -ine $installed.generation){throw 'Generation marker/manifest mismatch'}
 foreach($id in $ids){$leaf=if($id.EndsWith('50}')){'CloudSyncThumbnail.dll'}else{'CloudSyncShell.dll'};$expected=Join-Path $install "shell-generations\$($installed.generation)\$leaf";if($installed.com[$id] -ine $expected -or !(File-Pin $expected)){throw 'COM generation mismatch'}}
 if($publisher){
  foreach($leaf in 'CloudSyncDesktop.exe','cloudsync.exe','unins000.exe',"shell-generations\$($installed.generation)\CloudSyncShell.dll","shell-generations\$($installed.generation)\CloudSyncShellHost.exe","shell-generations\$($installed.generation)\CloudSyncThumbnail.dll"){
   $sig=Get-AuthenticodeSignature -LiteralPath (Join-Path $install $leaf)
   if($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or $sig.SignerCertificate.Thumbprint -ne $publisher){throw 'Installed signer/timestamp differs'}
  }
 }
 $stdout=& (Join-Path $install 'cloudsync.exe') machine-uninstall-census
 Assert-Census ($stdout -join [Environment]::NewLine) $LASTEXITCODE
 Assert-SnapshotEqual $installed (Snapshot) 'read-only census'
 if($N2WizardRetry){
  & "$PSScriptRoot/windows-n2-installed-wizard-retry.ps1" -RunDisposableHosted -ExpectedComputerName $ExpectedComputerName -Observer $N2Observer -ObserverSHA256 $N2ObserverSHA256 -EvidenceDirectory (Join-Path $EvidenceDirectory 'n2')
  $stdout=& (Join-Path $install 'cloudsync.exe') machine-uninstall-census
  Assert-Census ($stdout -join [Environment]::NewLine) $LASTEXITCODE
  # Ordinary GUI creates its exact synthetic HKCU profile; unlike smoke's
  # internally volatile fixture this is expected to persist. No cleanup or
  # unexplained scope exclusion: compare every other machine field and retain
  # complete raw snapshots plus explicit profile readback without token bytes.
  $terminal=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'n2/terminal.json') -Raw|ConvertFrom-Json -AsHashtable
  if($terminal.status-cne'PASS_N2_SAME_ARMED_FAILURE_MANUAL_RETRY_DURABLE_SUCCESS_DETACH'-or$terminal.profile-cnotmatch'^dot-first-use-native-retry-[a-f0-9]{32}$'-or$terminal.fixture-cne(Join-Path $env:USERPROFILE ('cs-n2-'+$terminal.profile.Substring('dot-first-use-native-retry-'.Length)))){throw 'Exact ordinary synthetic profile receipt differs'}
  function MachineFields($snap){$copy=[ordered]@{};foreach($key in $snap.Keys){if($key-cne'currentUserSettingsPresent'){$copy[$key]=$snap[$key]}};return $copy}
  function N2UserScope([string]$label,[bool]$required){
   $base=$user.OpenSubKey('Software\CloudSync\Desktop',$false);$profiles=$user.OpenSubKey('Software\CloudSync\Desktop\Profiles',$false)
   try{
    $names=@(if($profiles){$profiles.GetSubKeyNames()})
    if(@($names|Where-Object{$_-cne$terminal.profile}).Count-or$names.Count-gt1){throw 'Unexpected nonfixture profile'}
    if($base-and([string]$base.GetValue('Root','')-or[string]$base.GetValue('State',''))){throw 'Unexpected default workspace setup'}
    $exists=$names.Count-eq1
    if($required-and!$exists){throw 'Expected exact retained ordinary profile'}
    $record=[ordered]@{profile=$terminal.profile;exists=$exists;otherProfilesAbsent=$true;defaultWorkspaceAbsent=$true}
    if($exists){$k=$profiles.OpenSubKey($terminal.profile,$false);try{
      $record.rootMatches=([string]$k.GetValue('Root','')-ieq(Join-Path $terminal.fixture 'workspace'))
      $record.stateMatches=([string]$k.GetValue('State','')-ieq(Join-Path $terminal.fixture 'workspace\.cloudsync-work\index'))
      $record.registeredAbsent=([string]$k.GetValue('RegisteredRoot','')-ceq'')
      $record.completed=([string]$k.GetValue('SetupWizardCompleted','')-ceq'1')
      if(!$record.rootMatches-or!$record.stateMatches-or!$record.registeredAbsent-or!$record.completed){throw 'Exact retained synthetic profile scope differs'}
    }finally{$k.Dispose()}}
    Save-Evidence "$label.json" $record
   }finally{if($profiles){$profiles.Dispose()};if($base){$base.Dispose()}}
  }
  $afterWizard=Snapshot;Save-Evidence 'machine-after-wizard.json' $afterWizard
  if($installed.currentUserSettingsPresent-or!$afterWizard.currentUserSettingsPresent){throw 'Expected only new ordinary synthetic user settings'}
  N2UserScope 'n2-user-after-wizard' $true
  Assert-SnapshotEqual (MachineFields $installed) (MachineFields $afterWizard) 'N2 wizard did not mutate fixed installed machine state'
  $log=Join-Path $EvidenceDirectory 'uninstall.log';$code=Invoke-OwnedSetup (Join-Path $install 'unins000.exe') ($setupArgs+@("/LOG=$log")) 'uninstall'
  if($code-ne0){throw 'N2 ordinary uninstall did not naturally succeed'}
  $after=Snapshot;Save-Evidence 'machine-after.json' $after
  N2UserScope 'n2-user-after-uninstall' $false
  Assert-SnapshotEqual (MachineFields $before) (MachineFields $after) 'N2 normal uninstall machine post-state'
  Write-Output 'N2_ACTUAL_SAME_ARMED_FAILURE_RETRY_AND_UNINSTALL_PASS'
  return
 }
 # Exercise the normal existing-generation maintenance entry. It must refuse
 # a held real admission lock and not terminate processes or change machine
 # state; a later same-artifact reinstallation is not a distinct-generation
 # Explorer-loaded upgrade and is reported separately.
 Assert-MaintenanceDenied 'reinstall' $installed
 $log=Join-Path $EvidenceDirectory 'reinstall.log'
 if((Get-FileHash -LiteralPath $setupItem.FullName).Hash -ine $SetupSHA256){throw 'Original setup changed'}
 $code=Invoke-OwnedSetup $setupItem.FullName ($setupArgs+@('/TASKS=desktopicon',"/LOG=$log")) 'same-generation-reinstall'
 if($code -ne 0){throw "Reinstall exit $code; preserve evidence, no restart"}
 $reinstalled=Snapshot;Save-Evidence 'machine-reinstalled.json' $reinstalled
 foreach($key in 'displayVersion','setupLanguage','marker','installDirectory','generation','pending','removal','uninstallEntry','installTreePresent','machineStorePresent','currentUserSettingsPresent','com','verbs','shortcut','desktopShortcut','admissionLock','generationManifest'){
  Assert-SnapshotEqual $installed[$key] $reinstalled[$key] "reinstall stable $key"
 }
 foreach($name in 'cloudsync.exe','CloudSyncDesktop.exe','register-shell-machine.ps1','Initialize-MachineRegistration.ps1'){
  Assert-SnapshotEqual $installed.files[$name] $reinstalled.files[$name] "same-generation member $name"
 }
 $installed=$reinstalled
 $stdout=& (Join-Path $install 'cloudsync.exe') machine-uninstall-census
 Assert-Census ($stdout -join [Environment]::NewLine) $LASTEXITCODE
 Assert-SnapshotEqual $installed (Snapshot) 'reinstalled read-only census'
 $cfProof=$null
 if($CloudFilesLifecycle){
  . "$PSScriptRoot/windows-machine-installed-cf-lifecycle.ps1"
  $cfProof=Invoke-OwnedMachineCloudFilesGate $install $EvidenceDirectory {
    $protectedBefore=Snapshot;Save-Evidence 'machine-before-root-refusal.json' $protectedBefore
    $log=Join-Path $EvidenceDirectory 'uninstall-registered-root-refused.log'
    $code=Invoke-OwnedSetup (Join-Path $install 'unins000.exe') ($setupArgs+@("/LOG=$log")) 'uninstall-registered-root'
    if($code -eq 0 -or $code -eq 3010){throw 'Actual registered-root uninstall unexpectedly proceeded'}
    $denialLog=Get-Content -LiteralPath $log -Raw -ErrorAction Stop
    if($denialLog -notmatch 'CS_UNINSTALL census owner_pending=1 shell_registrations=1 known_processes_idle=true' -or $denialLog -notmatch 'CS_UNINSTALL blocked stage=census'){throw 'Uninstaller refusal not attributable to root/witness census'}
    Save-Evidence 'root-refusal-terminal.json' ([ordered]@{exit=$code;log=File-Pin $log;reason='exact root/witness census'})
    $protectedAfter=Snapshot;Save-Evidence 'machine-after-root-refusal.json' $protectedAfter
    Assert-SnapshotEqual $protectedBefore $protectedAfter 'actual registered-root refusal'
  }
  $installed=Snapshot;Save-Evidence 'machine-after-cf-detach.json' $installed
 }
 # Real admission lock; not a simulated CF root. Product must refuse removal
 # without mutating fixed app files, marker, COM and shortcuts.
 $lock=[IO.File]::Open((Join-Path $data 'MachineRegistrationV1\admission.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
 try{
  $lock.Lock(0,1);$log=Join-Path $EvidenceDirectory 'uninstall-busy.log';$code=Invoke-OwnedSetup (Join-Path $install 'unins000.exe') ($setupArgs+@("/LOG=$log")) 'uninstall-locked'
  if($code -eq 0 -or $code -eq 3010){throw 'Admission denial did not protect install'}
  $denialLog=Get-Content -LiteralPath $log -Raw -ErrorAction Stop
  if($denialLog -notmatch 'CS_UNINSTALL blocked stage=exclusive-admission'){throw 'Uninstall failure not attributable to exclusive admission'}
  Save-Evidence 'uninstall-denial-terminal.json' ([ordered]@{exit=$code;log=File-Pin $log;reason='exclusive admission denial'})
 }finally{$lock.Dispose()}
 Assert-SnapshotEqual $installed (Snapshot) 'admission refusal';Save-Evidence 'machine-after-denial.json' (Snapshot)
 $log=Join-Path $EvidenceDirectory 'uninstall.log';$code=Invoke-OwnedSetup (Join-Path $install 'unins000.exe') ($setupArgs+@("/LOG=$log")) 'uninstall'
 if($code -ne 0){throw "Uninstall exit $code; preserve evidence, no restart"}
 $after=Snapshot;Save-Evidence 'machine-after.json' $after
 Assert-SnapshotEqual $before $after 'ordinary uninstall post-state'
 if($CloudFilesLifecycle){
  if(!$cfProof -or @($cfProof.PreservedFiles).Count -ne 4){throw 'Missing real CF data-preservation receipt'}
  $rootFinal=[CsInstalledCfFixtureNative]::Read($cfProof.Root,$false)
  $leafFinal=[CsInstalledCfFixtureNative]::Read($cfProof.Leaf,$true)
  if(!$rootFinal.RootDefinitelyAbsent -or $rootFinal.PhysicalId -cne $cfProof.RootPhysicalId -or $leafFinal.PhysicalId -cne $cfProof.LeafPhysicalId -or $rootFinal.CfState -ne 0 -or $leafFinal.CfState -ne 0 -or ($rootFinal.Attributes -band 0x441400) -ne 0 -or ($leafFinal.Attributes -band 0x441400) -ne 0){throw 'Final uninstall altered own detached root/leaf or identity'}
  foreach($r in $cfProof.PreservedFiles){Assert-SnapshotEqual $r.Pin (File-Pin $r.Path) 'post-uninstall fixture bytes'}
  Save-Evidence 'machine-final-cf-data-preserved.json' ([ordered]@{root=$rootFinal;leaf=$leafFinal;preservedFiles=$cfProof.PreservedFiles;fixture=$cfProof.Fixture;noDeletion=$true})
 }
 if($CloudFilesLifecycle){Write-Output 'PASS installed machine CF lifecycle: real root/leaf, witness-only refusal, own detach bytes, admission lock refusal and normal removal. Loaded distinct-generation Explorer and interactive cancel remain separate release gates.'}
 else{Write-Output 'PASS machine smoke only: fixed global install, same-generation reinstall, real census, admission refusals unchanged, normal removal. NOT full release acceptance.'}
}finally{$machine.Dispose();$user.Dispose()}
