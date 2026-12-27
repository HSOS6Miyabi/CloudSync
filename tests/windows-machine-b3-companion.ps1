#requires -Version 7.4
param(
  [Parameter(Mandatory)][switch]$RunDisposableMachine,
  [Parameter(Mandatory)][string]$ExpectedComputerName,
  [Parameter(Mandatory)][string]$Setup,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$SetupSHA256,
  [Parameter(Mandatory)][long]$SetupBytes,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$AgentSHA256,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$Generation,
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$')][string]$ExpectedRunId,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCheckoutSha,
  [Parameter(Mandatory)][string]$EvidenceRoot,
  [ValidateSet('candidate','baseline')][string]$PackageRole = 'candidate'
)
. (Join-Path $PSScriptRoot 'windows-machine-b3-admission.ps1')
# No fixture mutation, maintenance or uninstaller launch on either qualification VM.
# The capture job exports only a commitment. Readback must measure a second install.
function Write-NewProof([string]$Name,$Document) {
  $path=Join-Path $checkout "dist\$Name"
  $bytes=[Text.Encoding]::UTF8.GetBytes(($Document|ConvertTo-Json -Depth 5 -Compress))
  if(!$bytes.Length -or $bytes.Length-gt16384){throw 'Invalid proof length'}
  $stream=[IO.File]::Open($path,'CreateNew','Write','None')
  try{$stream.Write($bytes);$stream.Flush($true)}finally{$stream.Dispose()}
  $item=Assert-Ordinary $path $false
  $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
  if($item.Length-ne$bytes.Length -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()-cne$sha){throw 'Written proof differs'}
  return $sha
}
try {
  $expectedCaptureJob = if ($PackageRole -ceq 'baseline') { 'capture-baseline' } else { 'capture-candidate' }
  $expectedReadbackJob = if ($PackageRole -ceq 'baseline') { 'readback-baseline' } else { 'readback-candidate' }
  $readback = $env:GITHUB_JOB -ceq $expectedReadbackJob
  if(!$readback -and $env:GITHUB_JOB -cne $expectedCaptureJob){throw 'Exact qualification job required'}
  if($readback -and $env:CAPTURE_SHA256 -cnotmatch '^[0-9a-f]{64}$'){throw 'Missing independent commitment'}
  $expectedDisplayVersion = if ($PackageRole -ceq 'baseline') { '0.0.99' } else { '0.1.0' }
  Assert-CleanMachine 'companion-entry'
  [void](New-Item -ItemType Directory -Path $EvidenceRoot -ErrorAction Stop)
  [void](Assert-Ordinary $EvidenceRoot $true)
  $psi=[Diagnostics.ProcessStartInfo]::new($Setup)
  $psi.UseShellExecute=$false
  $psi.CreateNoWindow=$true
  foreach($arg in ($setupArgs + @('/TASKS=desktopicon',"/LOG=$(Join-Path $EvidenceRoot 'qualification.log')"))){$psi.ArgumentList.Add($arg)}
  Assert-SetupPin
  $p=[Diagnostics.Process]::Start($psi)
  try{if(!$p.WaitForExit(300000) -or $p.ExitCode-ne0){throw 'Qualification install failed'}}finally{$p.Dispose()}
  Assert-SetupPin
  if((Known-Processes) -or !(Key-Present $machine $uninstallKey) -or
     (Key-Value $uninstallKey 'DisplayVersion')-cne$expectedDisplayVersion -or
     (Key-Value $markerKey 'InstallDirectory')-cne$install -or (Key-Value $markerKey 'ShellGeneration')-cne$Generation -or
     $null-ne(Key-Value $markerKey 'PendingGeneration') -or $null-ne(Key-Value $markerKey 'RemovalGeneration')){throw 'Expected clean active generation'}
  $manifest=Assert-Ordinary (Join-Path $install "shell-generations\$Generation\shell-generation.manifest") $false
  if((Get-FileHash -LiteralPath $manifest.FullName).Hash.ToLowerInvariant()-cne$Generation){throw 'Build manifest differs'}
  $committed=Read-SetupUninstallProof (Join-Path $EvidenceRoot 'qualification.log') $Generation
  $files=foreach($name in 'cloudsync.exe','Initialize-MachineRegistration.ps1','register-shell-machine.ps1','Validate-ShellGeneration.ps1','unins000.exe','unins000.dat'){
    $item=Assert-Ordinary (Join-Path $install $name) $false
    if($item.Length-le0){throw 'Empty installed member'}
    if($readback){
      $stream=[IO.File]::OpenRead($item.FullName)
      try{
        if($stream.Length-ne$item.Length){throw 'Member length changed'}
        $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
      }finally{$stream.Dispose()}
    }else{$hash=(Get-FileHash -LiteralPath $item.FullName).Hash.ToLowerInvariant()}
    if($name -ceq 'cloudsync.exe' -and $hash -cne $AgentSHA256){throw 'Build agent differs'}
    if($name.EndsWith('.ps1') -and (Get-FileHash -LiteralPath (Join-Path $checkout "windows\installer\$name")).Hash.ToLowerInvariant()-cne$hash){throw 'Checkout script differs'}
    if($name -ceq 'unins000.exe' -and $hash -cne $committed.Exe){throw 'Uninstaller changed after setup proof'}
    if($name -ceq 'unins000.dat' -and ($hash -cne $committed.Sha -or $item.Length-ne$committed.Bytes)){throw 'Uninstall data changed after setup proof'}
    Write-Host "CS_B3_MEMBER role=$PackageRole name=$name bytes=$($item.Length) sha256=$hash"
    [ordered]@{name=$name;bytes=$item.Length;sha256=$hash}
  }
  $record=[ordered]@{schema=1;checkout_sha=$ExpectedCheckoutSha;setup_sha256=$SetupSHA256;setup_bytes=$SetupBytes;generation=$Generation;files=$files}
  # Cross-machine identity covers all executable members. Inno's transaction
  # data is instead bound to the exact setup commit on each VM, never omitted
  # from the six-member companion or from subsequent local byte comparisons.
  $stable=[ordered]@{};foreach($key in $record.Keys){$stable[$key]=$record[$key]}
  $stable.files=@($files | Where-Object {$_.name -cne 'unins000.dat'})
  if($stable.files.Count-ne5){throw 'Unexpected stable member set'}
  $canonical=[Text.Encoding]::UTF8.GetBytes(($stable|ConvertTo-Json -Depth 5 -Compress))
  $commitment=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($canonical)).ToLowerInvariant()
  if(!$readback){
    "capture_sha256=$commitment" >> $env:GITHUB_OUTPUT
    return
  }
  if($commitment -cne $env:CAPTURE_SHA256){throw 'HOLD independent executable member commitments differ'}
  $status='INDEPENDENT_EXACT_INSTALLED_MEMBER_READBACK'
  $readbackFile = if ($PackageRole -ceq 'baseline') { 'b3-baseline-member-readback.json' } else { 'b3-installed-member-readback.json' }
  $pinsFile = if ($PackageRole -ceq 'baseline') { 'b3-baseline-member-pins.json' } else { 'b3-installed-member-pins.json' }
  $receipt=Write-NewProof $readbackFile ($record + @{status=$status})
  $pin=Write-NewProof $pinsFile ($record + @{qualification=$status;qualification_receipt_sha256=$receipt})
  "pin_sha256=$pin" >> $env:GITHUB_OUTPUT
  "pin_bytes=$((Get-Item -LiteralPath (Join-Path $checkout "dist\$pinsFile")).Length)" >> $env:GITHUB_OUTPUT
} finally {
  $user.Dispose()
  $machine.Dispose()
}
