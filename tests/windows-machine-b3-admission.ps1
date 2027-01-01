#requires -Version 7.4
# Shared admission for exact, disposable setup and recovery jobs.
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# This intentionally has no general local entry point. A separate exact
# first-created hosted review workflow must explicitly bind this invocation.
if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64') {
  throw 'Only disposable GitHub-hosted Windows x64 runner allowed'
}
if (!$RunDisposableMachine -or !$ExpectedComputerName -or $ExpectedComputerName -cne $env:COMPUTERNAME -or
    $env:GITHUB_REPOSITORY -cne 'HSOS6Miyabi/CloudSync' -or $env:GITHUB_REF -cnotmatch '^refs/heads/review/hosted-b3-recovery-[A-Za-z0-9._-]+$' -or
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
$expectedArtifactRel=if((Get-Variable -Name PackageRole -Scope 0 -ErrorAction SilentlyContinue) -and $PackageRole -ceq 'baseline'){'dist\baseline-installer'}else{'dist\installer'}
$artifactDir=(Assert-Ordinary (Join-Path $checkout $expectedArtifactRel) $true).FullName
$setupItem=Assert-Ordinary $Setup $false
if($setupItem.DirectoryName-cne$artifactDir -or $setupItem.Name-cnotmatch'^CloudSync-Setup-[0-9]+\.[0-9]+\.[0-9]+-x64\.exe$'){throw 'Exact x64 artifact scope required'}
$sidecar=Assert-Ordinary ($Setup+'.blake3') $false
$artifactEntries=@(Get-ChildItem -LiteralPath $artifactDir -Force)
if($artifactEntries.Count-ne2 -or @($artifactEntries|Where-Object{$_.FullName-cnotin@($Setup,$sidecar.FullName)}).Count){throw 'Exact setup and sidecar only required'}
function Assert-SetupPin {
  $a=Assert-Ordinary $Setup $false;$b=Assert-Ordinary ($Setup+'.blake3') $false
  if($a.Length-ne$SetupBytes -or (Get-InstallerBlake3 -Path $a.FullName).ToLowerInvariant()-cne$SetupBLAKE3 -or $b.Length-le0 -or $b.Length-gt256 -or (Get-AuthenticodeSignature -LiteralPath $a.FullName).Status-ne'NotSigned'){throw 'Bound unsigned setup artifact differs'}
  $record=(Get-Content -LiteralPath $b.FullName -Raw).TrimEnd("`r","`n")
  if($record-cne($SetupBLAKE3+'  '+$a.Name)){throw 'Bound setup sidecar differs'}
}
Assert-SetupPin
# Installation qualification runs before any member receipt exists.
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
$ids=@('40','41','42','43','44','45','46','47','48','50')|ForEach-Object {'{c41ee697-c171-4b53-bc66-d48830897a'+$_+'}'}
$rootVerbTypes=@('*','Directory','Drive')
$verbs=[ordered]@{Exclude=@('*','Directory');Include=@('*','Directory');History=@('*');Mount=@('*','Directory');Unmount=@('Drive','Directory');Open=@('*','Directory','Drive');Pin=@('Directory','Drive');ProcessorPolicy=@('*','Directory')}
$comKeys=@($ids|ForEach-Object {'Software\Classes\CLSID\'+$_})
foreach($rt in $rootVerbTypes){$comKeys+="Software\Classes\$rt\shell\CloudSync"}
foreach($v in $verbs.Keys){foreach($t in $verbs[$v]){$comKeys+="Software\Classes\$t\shell\CloudSync.$v"}}
function Key-Present($Base,[string]$Name) { $k = $Base.OpenSubKey($Name, $false); if (!$k) { return $false }; $k.Dispose(); return $true }
function Key-Value([string]$Key,[string]$Name) {
  $k = $machine.OpenSubKey($Key, $false); if (!$k) { return $null }
  try { return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $k.Dispose() }
}
function Known-Processes {return @(Get-Process -ErrorAction Stop|Where-Object ProcessName -in @('cloudsync','CloudSyncDesktop','CloudSyncShellHost','CloudSyncResidentWorker','cloudsync-mount-helper')).Count-ne0}
function Assert-CleanMachine([string]$Label) {
  if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $userData) -or (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut) -or
      (Key-Present $machine 'Software\CloudSync') -or (Key-Present $user 'Software\CloudSync') -or (Key-Present $machine $uninstallKey) -or (Key-Present $user $uninstallKey) -or (Known-Processes)) {throw "Machine not clean at $Label"}
  foreach($k in $comKeys){if((Key-Present $machine $k) -or (Key-Present $user $k)){throw "Machine shell not clean at $Label"}}
}

function Read-SetupUninstallProof([string]$Path,[string]$Target) {
  if([IO.Path]::GetDirectoryName($Path)-cne$EvidenceRoot){throw 'Unexpected setup evidence scope'}
  $item=Assert-Ordinary $Path $false
  if($item.Length-le0 -or $item.Length-gt16MB){throw 'Setup evidence outside expected bounds'}
  $lines=@(Get-Content -LiteralPath $Path | Where-Object {$_.Contains('CS_INSTALL completed ')})
  if($lines.Count-ne1){throw 'Expected one committed setup uninstall digest'}
  $m=[regex]::Match($lines[0],'^\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\s+)?CS_INSTALL completed generation=([0-9a-f]{64}) uninstaller=([0-9a-fA-F]{64}) data=([0-9a-fA-F]{64})$')
  if(!$m.Success -or $m.Groups[1].Value-cne$Target){throw 'Setup uninstall proof generation differs'}
  $exe=Assert-Ordinary (Join-Path $install 'unins000.exe') $false
  $dat=Assert-Ordinary (Join-Path $install 'unins000.dat') $false
  if($exe.Length-le0 -or $dat.Length-le0 -or (Get-InstallerBlake3 -Path $exe.FullName)-ine$m.Groups[2].Value -or
     (Get-InstallerBlake3 -Path $dat.FullName)-ine$m.Groups[3].Value){throw 'Installed uninstall pair differs from setup commit'}
  return [pscustomobject]@{Exe=$m.Groups[2].Value.ToLowerInvariant();Blake3=$m.Groups[3].Value.ToLowerInvariant();Bytes=$dat.Length}
}
