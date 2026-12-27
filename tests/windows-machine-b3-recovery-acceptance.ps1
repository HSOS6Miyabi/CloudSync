#requires -Version 7.4
param(
  [Parameter(Mandatory)][switch]$RunDisposableMachine,
  [Parameter(Mandatory)][string]$ExpectedComputerName,
  [Parameter(Mandatory)][string]$Setup,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$SetupSHA256,
  [Parameter(Mandatory)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
  throw 'Only disposable GitHub-hosted Windows runner allowed'
}
if (!$RunDisposableMachine -or $ExpectedComputerName -cne $env:COMPUTERNAME) {
  throw 'Computer gate mismatch'
}

$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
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

function Key-Present([string]$Name) { $k = $machine.OpenSubKey($Name, $false); if (!$k) { return $false }; $k.Dispose(); return $true }
function Key-Value([string]$Key,[string]$Name) {
  $k = $machine.OpenSubKey($Key, $false); if (!$k) { return $null }
  try { return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $k.Dispose() }
}
function Assert-CleanMachine([string]$Label) {
  if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut) -or (Key-Present 'Software\CloudSync') -or (Key-Present $uninstallKey)) {
    throw "Machine not clean at $Label"
  }
}
function Run-Exe([string]$File,[string[]]$ArgsList) {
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

try {
  New-Item -ItemType Directory -Path $EvidenceRoot -Force | Out-Null
  Assert-CleanMachine 'b3-entry'

  # =====================================================================
  # Phase 2A: Controlled PREPARED interruption, refusal checks, & recovery
  # =====================================================================
  Write-Output 'CS_B3_STAGE phase=2a_install_start'
  $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2a-install.log')"))
  if ($code -ne 0) { throw "2a install failed: $code" }
  $gen = Key-Value $markerKey 'ShellGeneration'
  if ($gen -cnotmatch '^[0-9a-f]{64}$') { throw '2a missing generation' }
  $initPs1 = Join-Path $install 'Initialize-MachineRegistration.ps1'

  $lk = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
  try {
    $lk.Lock(0, 1)
    $out = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode PrepareRemove
    if ($LASTEXITCODE -ne 0 -or ($out -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw '2a PrepareRemove failed' }
  } finally { $lk.Dispose() }

  if ((Key-Value $markerKey 'InstallDirectory') -cne $install -or (Key-Value $markerKey 'RemovalGeneration') -cne $gen) {
    throw '2a PREPARED marker state mismatch'
  }
  $probeOut = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode ProbeRemove
  if ($LASTEXITCODE -ne 0 -or ($probeOut -join '').Trim() -cne 'MACHINE_REMOVE_PHASE_PREPARED') { throw '2a ProbeRemove mismatch' }

  # Ordinary setup/reinstall MUST refuse PREPARED without mutating state
  $reCode = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2a-setup-refused.log')"))
  if ($reCode -eq 0 -or $reCode -eq 3010) { throw '2a ordinary setup unexpectedly succeeded during PREPARED' }
  if ((Key-Value $markerKey 'InstallDirectory') -cne $install -or (Key-Value $markerKey 'RemovalGeneration') -cne $gen) {
    throw '2a refused setup mutated PREPARED marker'
  }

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
  $gen = Key-Value $markerKey 'ShellGeneration'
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
  [void][IO.Directory]::CreateDirectory($witnessDir)
  $wItem = Get-Item -LiteralPath $witnessDir -Force
  [IO.FileSystemAclExtensions]::SetAccessControl($wItem, $wAcl)

  $lk = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
  try {
    $lk.Lock(0, 1)
    $o1 = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode PrepareRemove
    if ($LASTEXITCODE -ne 0 -or ($o1 -join '').Trim() -cne 'MACHINE_REMOVE_PREPARED') { throw '2b PrepareRemove failed' }
    $o2 = & $ps51 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $initPs1 -InstallDirectory $install -Generation $gen -Mode BeginRemove
    if ($LASTEXITCODE -ne 0 -or ($o2 -join '').Trim() -cne 'MACHINE_REMOVE_CLOSED_INTENT') { throw '2b BeginRemove failed' }

    # Under held exclusive admission lock, narrow census MUST succeed with clear / 0 pending owners
    $cJson = (& $cliExe machine-uninstall-census --closed-removal-generation $gen) -join ''
    if ($LASTEXITCODE -ne 0 -or $cJson -notmatch '"status":"clear"' -or $cJson -notmatch '"pending_owner_directories":0') {
      throw '2b narrow census under held lock failed'
    }
  } finally { $lk.Dispose() }

  if ($null -ne (Key-Value $markerKey 'InstallDirectory') -or (Key-Value $markerKey 'RemovalGeneration') -cne $gen) {
    throw '2b CLOSED_INTENT marker state mismatch'
  }
  # Without held lock, BOTH normal census and narrow census MUST fail closed
  $null = & $cliExe machine-uninstall-census 2>$null
  if ($LASTEXITCODE -eq 0) { throw '2b normal census unexpectedly succeeded in CLOSED_INTENT' }
  $null = & $cliExe machine-uninstall-census --closed-removal-generation $gen 2>$null
  if ($LASTEXITCODE -eq 0) { throw '2b narrow census unexpectedly succeeded without held lock' }

  # Ordinary setup MUST refuse CLOSED_INTENT when {app} binaries still exist
  $reCode = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2b-setup-refused.log')"))
  if ($reCode -eq 0 -or $reCode -eq 3010) { throw '2b ordinary setup unexpectedly succeeded during CLOSED_INTENT' }

  # Re-running unins000.exe MUST recover from CLOSED_INTENT, delete qualified empty witness dir, COM, files, and marker
  $unCode = Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2b-recover-uninstall.log')"))
  if ($unCode -ne 0) { throw "2b recovery uninstall failed: $unCode" }
  Assert-CleanMachine '2b-post-recovery'
  Write-Output 'CS_B3_STAGE phase=2b_closed_intent_recovery_pass'

  # =====================================================================
  # Phase 2C: Post-File-Deletion Finalizer Residue Recovery (Suffix 0 & Suffix 2)
  # =====================================================================
  # Suffix 0: {app}, COM, shortcuts, Uninstall entry absent; MachineInstallV1 in CLOSED_INTENT (old foreign gen) + empty 0-byte admission.lock present
  $oldGen0 = 'a' * 64
  [void][IO.Directory]::CreateDirectory($data)
  [IO.FileSystemAclExtensions]::SetAccessControl((Get-Item -LiteralPath $data -Force), (New-ProtectedDirAcl 0x1200a9))
  [void][IO.Directory]::CreateDirectory($baseStore)
  [IO.FileSystemAclExtensions]::SetAccessControl((Get-Item -LiteralPath $baseStore -Force), (New-ProtectedDirAcl 0x1200ad))
  $fs = [IO.File]::Open($lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
  $fs.Dispose()
  [IO.FileSystemAclExtensions]::SetAccessControl((Get-Item -LiteralPath $lockPath -Force), (New-ProtectedFileAcl 0x12019f))

  $rkOwner = $machine.CreateSubKey('Software\CloudSync', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None, (New-ProtectedRegAcl))
  try {
    $rkMarker = $rkOwner.CreateSubKey('MachineInstallV1', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None, (New-ProtectedRegAcl))
    try {
      $rkMarker.SetValue('ShellGeneration', $oldGen0, [Microsoft.Win32.RegistryValueKind]::String)
      $rkMarker.SetValue('RemovalGeneration', $oldGen0, [Microsoft.Win32.RegistryValueKind]::String)
      $rkMarker.Flush()
    } finally { $rkMarker.Dispose() }
  } finally { $rkOwner.Dispose() }

  $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2c-suffix0-install.log')"))
  if ($code -ne 0) { throw "2c Suffix-0 reinstall failed: $code" }
  if ((Key-Value $markerKey 'InstallDirectory') -cne $install -or $null -ne (Key-Value $markerKey 'RemovalGeneration') -or (Key-Value $markerKey 'ShellGeneration') -ceq $oldGen0) {
    throw '2c Suffix-0 active state not restored'
  }
  $unCode = Run-Exe (Join-Path $install 'unins000.exe') ($setupArgs + @("/LOG=$(Join-Path $EvidenceRoot '2c-suffix0-uninstall.log')"))
  if ($unCode -ne 0) { throw "2c Suffix-0 uninstall failed: $unCode" }
  Assert-CleanMachine '2c-suffix0-clean'

  # Suffix 2: {app}, COM, shortcuts, Uninstall entry, admission.lock, MachineRegistrationV1 all absent; empty ProgramData\CloudSync + CLOSED_INTENT MachineInstallV1
  $oldGen2 = 'b' * 64
  [void][IO.Directory]::CreateDirectory($data)
  [IO.FileSystemAclExtensions]::SetAccessControl((Get-Item -LiteralPath $data -Force), (New-ProtectedDirAcl 0x1200a9))
  $rkOwner = $machine.CreateSubKey('Software\CloudSync', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None, (New-ProtectedRegAcl))
  try {
    $rkMarker = $rkOwner.CreateSubKey('MachineInstallV1', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None, (New-ProtectedRegAcl))
    try {
      $rkMarker.SetValue('ShellGeneration', $oldGen2, [Microsoft.Win32.RegistryValueKind]::String)
      $rkMarker.SetValue('RemovalGeneration', $oldGen2, [Microsoft.Win32.RegistryValueKind]::String)
      $rkMarker.Flush()
    } finally { $rkMarker.Dispose() }
  } finally { $rkOwner.Dispose() }

  $code = Run-Exe $Setup ($setupArgs + @('/TASKS=desktopicon', "/LOG=$(Join-Path $EvidenceRoot '2c-suffix2-install.log')"))
  if ($code -ne 0) { throw "2c Suffix-2 reinstall failed: $code" }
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
  $machine.Dispose()
}