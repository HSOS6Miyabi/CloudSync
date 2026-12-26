#requires -Version 7.4
# Pure metadata fixture. No PFX, certificate store, signing or credentials.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../windows/installer/package-signer-preservation.ps1"
$passed=0
function Need([bool]$Value,[string]$Label){if(!$Value){throw $Label};$script:passed++}
function NeedReject([scriptblock]$Action,[string]$Label){try{&$Action}catch{$script:passed++;return};throw "Expected refusal: $Label"}
$a='A'*40;$b='B'*40;$c='C'*40
$existing=[pscustomobject]@{Thumbprint=$a;HasPrivateKey=$true}
$other=[pscustomobject]@{Thumbprint=$b;HasPrivateKey=$false}
$reuse=Get-PackageSignerDecision @($a.ToLowerInvariant()) @($b) @($existing,$other)
Need ($reuse.mode -ceq 'ReuseExactExisting' -and $reuse.thumbprint -ceq $a -and $reuse.preExisting -and !$reuse.cleanupAllowed) 'existing exact signer reused, no import'
Need (!(Test-PackageSignerCleanup $reuse $a $a $true)) 'existing never cleaned'
$new=Get-PackageSignerDecision @($a) @($c) @($other)
Need ($new.mode -ceq 'ImportNew' -and !$new.preExisting -and $new.cleanupAllowed) 'new signer eligible import'
Need (Test-PackageSignerCleanup $new $a.ToLowerInvariant() $a $true) 'exact new imported signer cleanup'
Need (!(Test-PackageSignerCleanup $new $b $a $true)) 'wrong import not cleaned'
Need (!(Test-PackageSignerCleanup $new $a $b $true)) 'wrong current not cleaned'
Need (!(Test-PackageSignerCleanup $new $a $a $false)) 'current key absent no cleanup'
Need (!(Test-PackageSignerCleanup $new '' $a $true)) 'unknown import no cleanup'
Need (!(Test-PackageSignerCleanup $null $a $a $true)) 'no decision no cleanup'
NeedReject {Get-PackageSignerDecision @() @() @()} 'no exact leaf'
NeedReject {Get-PackageSignerDecision @($a,$b) @() @()} 'multiple leaves'
NeedReject {Get-PackageSignerDecision @('wrong') @() @()} 'malformed leaf'
NeedReject {Get-PackageSignerDecision @($a) @('wrong') @()} 'malformed chain'
NeedReject {Get-PackageSignerDecision @($a) @() @([pscustomobject]@{Thumbprint=$a;HasPrivateKey=$false})} 'existing cert without key preserved'
NeedReject {Get-PackageSignerDecision @($a) @($b) @($other)} 'chain overlaps pre-existing'
NeedReject {Get-PackageSignerDecision @($a) @() @($existing,$existing)} 'ambiguous pre-existing'
NeedReject {Get-PackageSignerDecision @($a) @() @([pscustomobject]@{Thumbprint=$a;HasPrivateKey='true'})} 'invalid metadata'
Write-Output "PASS $passed synthetic signer-preservation decisions; no real certificate or credential operations"
