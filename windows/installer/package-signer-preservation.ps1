# Pure metadata decisions for package signing. No certificate-store access here.
# Actual Get-PfxData, lookup/import and SignTool remain in build.ps1.
function Get-PackageSignerDecision([string[]]$EndEntityThumbprints,[string[]]$OtherThumbprints,[object[]]$Existing) {
    $end=@($EndEntityThumbprints|ForEach-Object{
        if($_ -notmatch '^[0-9A-Fa-f]{40}$'){throw 'PFX signer identity invalid'}
        $_.ToUpperInvariant()
    })
    if($end.Count -ne 1){throw 'PFX must identify exactly one end entity signer'}
    $other=@($OtherThumbprints|ForEach-Object{
        if($_ -notmatch '^[0-9A-Fa-f]{40}$'){throw 'PFX chain identity invalid'}
        $_.ToUpperInvariant()
    })
    $prior=@{}
    foreach($row in $Existing){
        $h=[string]$row.Thumbprint
        if($h -notmatch '^[0-9A-Fa-f]{40}$' -or $row.HasPrivateKey -isnot [bool]){throw 'Certificate-store metadata invalid'}
        $h=$h.ToUpperInvariant()
        if($prior.ContainsKey($h)){throw 'Ambiguous pre-existing certificate identity'}
        $prior[$h]=[bool]$row.HasPrivateKey
    }
    $signer=$end[0]
    if($prior.ContainsKey($signer)){
        # Never re-import over an existing certificate or attach/replace its
        # private key. The same explicitly supplied PFX was parsed first.
        if(!$prior[$signer]){throw 'Pre-existing signer has no private key; preserve it and use an isolated signing environment'}
        return [pscustomobject]@{mode='ReuseExactExisting';thumbprint=$signer;preExisting=$true;cleanupAllowed=$false}
    }
    # Import-PfxCertificate imports certificate properties too. Do not import
    # a chain that would touch another pre-existing CurrentUser My entry.
    foreach($h in $other){if($prior.ContainsKey($h)){throw 'PFX chain overlaps pre-existing signing store; preserve it and use an isolated signing environment'}}
    return [pscustomobject]@{mode='ImportNew';thumbprint=$signer;preExisting=$false;cleanupAllowed=$true}
}
function Test-PackageSignerCleanup($Decision,[string]$ImportedThumbprint,[string]$CurrentThumbprint,[bool]$CurrentHasPrivateKey) {
    if($null -eq $Decision -or $Decision.mode -cne 'ImportNew' -or $Decision.preExisting -or !$Decision.cleanupAllowed){return $false}
    if($ImportedThumbprint -notmatch '^[0-9A-Fa-f]{40}$' -or $CurrentThumbprint -notmatch '^[0-9A-Fa-f]{40}$'){return $false}
    return $CurrentHasPrivateKey -and $ImportedThumbprint.ToUpperInvariant() -ceq $Decision.thumbprint -and $CurrentThumbprint.ToUpperInvariant() -ceq $Decision.thumbprint
}
