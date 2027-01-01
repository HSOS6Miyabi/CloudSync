# Functions only. No package, certificate, account, registry or file mutation.
. (Join-Path $PSScriptRoot 'InstallerBlake3.ps1')
function Assert-AgentIdentityOrdinary([string]$Path,[bool]$Directory) {
    if (!$Path -or ![IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\') -or [IO.Path]::GetFullPath($Path) -cne $Path) { throw 'Expected canonical local path' }
    $item=Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.FullName -cne $Path -or [bool]$item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Ordinary path required' }
    $above=if($Directory){$item.Parent}else{$item.Directory}
    while($above){if($above.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse ancestor refused'};$above=$above.Parent}
    return $item
}
function Assert-AgentIdentityAbsent([string]$Path) {
    [void](Assert-AgentIdentityOrdinary ([IO.Path]::GetDirectoryName($Path)) $true)
    try {
        $null=Get-Item -LiteralPath $Path -ErrorAction Stop
        throw 'Expected fresh path; overwrite refused'
    } catch [System.Management.Automation.ItemNotFoundException] {}
}
function Get-AgentIdentityBoundJson([string]$Path,[string]$Blake3) {
    if($Blake3 -cnotmatch '^[0-9A-F]{64}$'){throw 'Exact owner digest required'}
    $item=Assert-AgentIdentityOrdinary $Path $false
    if($item.Length -le 0 -or $item.Length -gt 65536){throw 'Owner context size refused'}
    $bytes=[IO.File]::ReadAllBytes($Path)
    $actual=(Get-InstallerBlake3 -InputObject $bytes)
    if($actual -cne $Blake3 -or $bytes.Length -ne $item.Length){throw 'Owner context hash mismatch'}
    return ([Text.UTF8Encoding]::new($false,$true).GetString($bytes)|ConvertFrom-Json)
}
function Assert-AgentIdentityPin($Context,[string]$Name,[string]$Path) {
    $matches=@($Context.pins|Where-Object { $_.name -ceq $Name })
    if($matches.Count-ne1 -or $matches[0].path-cne$Path){throw 'Exact named input pin required'}
    $item=Assert-AgentIdentityOrdinary $Path $false
    if($item.Length-ne$matches[0].bytes-or(Get-InstallerBlake3 -Path $Path)-cne$matches[0].blake3){throw 'Exact input pin mismatch'}
}
function Get-AgentIdentityOwnerContext([string]$ContextPath,[string]$ContextBlake3,[string]$StageDirectory) {
    $context=Get-AgentIdentityBoundJson $ContextPath $ContextBlake3
    if($context.schema-ne1-or$context.state-cne'OWNER_APPROVED_ISOLATED_AGENT_IDENTITY_TEST'-or$context.actualDisposablePrincipalVerified-ne$true-or$context.allowDownloads-ne$false-or$context.allowProductionSigning-ne$false-or$context.allowInstall-ne$false){throw 'Owner context not authorized for isolated packaging only'}
    if($context.sid-cnotmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$'){throw 'Verified disposable SID required'}
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if($id.User.Value-cne$context.sid-or([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Wrong or elevated principal'}
    }finally{$id.Dispose()}
    if(@(Get-AppxPackage -Name 'CloudSync.Shell' -ErrorAction Stop).Count-ne0){throw 'Existing package on this disposable principal'}
    $install=[IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData),'Programs','CloudSync')
    if(Test-Path -LiteralPath $install){throw 'Existing product install on this disposable principal'}
    if(Test-Path -LiteralPath 'HKCU:\Software\CloudSync'){throw 'Existing product profile on this disposable principal'}
    $owner=[string]$context.ownerRoot
    if(!$owner.StartsWith('D:\',[StringComparison]::OrdinalIgnoreCase)){throw 'Owned D fixture required'}
    [void](Assert-AgentIdentityOrdinary $owner $true)
    if([IO.Path]::GetDirectoryName($ContextPath)-cne$owner-or
       [IO.Path]::GetDirectoryName([string]$context.buildDirectory)-cne$owner-or
       [IO.Path]::GetDirectoryName([string]$context.outputDirectory)-cne$owner-or
       [IO.Path]::Combine([string]$context.buildDirectory,'installer-stage')-cne$StageDirectory-or
       [string]$context.stageDirectory-cne$StageDirectory){throw 'Context roots not bound to owned fixture'}
    [void](Assert-AgentIdentityOrdinary ([string]$context.buildDirectory) $true)
    if($context.architecture-cne'x64'-or$context.publisher-cnotmatch '^CN=CloudSync CI Test '){throw 'Isolated x64 test publisher required'}
    return $context
}
function Assert-AgentIdentityParentProof($Context,[string]$ContextBlake3,[string]$StageDirectory,[string]$ProofPath,[string]$ProofBlake3) {
    $proof=Get-AgentIdentityBoundJson $ProofPath $ProofBlake3
    $current=[Diagnostics.Process]::GetCurrentProcess()
    try{
        if($proof.state-cne'ACTUAL_PARENT_STAGED_EXACT_AGENT'-or$proof.contextBlake3-cne$ContextBlake3-or
           $proof.stageDirectory-cne$StageDirectory-or$proof.pid-ne$current.Id-or
           [string]$proof.startFiletime-cne[string]$current.StartTime.ToUniversalTime().ToFileTimeUtc()-or
           [IO.Path]::GetDirectoryName($ProofPath)-cne$Context.ownerRoot){throw 'Parent staging proof mismatch'}
    }finally{$current.Dispose()}
    [void](Assert-AgentIdentityOrdinary $StageDirectory $true)
    $cli=[IO.Path]::Combine($StageDirectory,'cloudsync.exe')
    $pin=@($Context.pins|Where-Object name -CEQ 'agent')
    if($pin.Count-ne1-or$proof.agentBlake3-cne$pin[0].blake3-or$proof.agentBytes-ne$pin[0].bytes){throw 'Parent agent lineage mismatch'}
    $item=Assert-AgentIdentityOrdinary $cli $false
    if($item.Length-ne$proof.agentBytes-or(Get-InstallerBlake3 -Path $cli)-cne$proof.agentBlake3){throw 'Staged agent changed'}
}
