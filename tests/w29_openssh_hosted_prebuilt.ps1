# Standalone consumer of prebuilt, provenance-pinned Windows CI artifacts.
# No Cargo, installation, account or system service changes; no production endpoint.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CliReceipt,
    [Parameter(Mandatory)][string]$TestReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedProductSource,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedTestSource,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or $env:GITHUB_ACTIONS -cne 'true') {
    throw 'Requires a disposable GitHub-hosted Windows runner'
}
$evidence=Get-Item -LiteralPath $EvidenceDirectory
if (!$evidence.PSIsContainer -or ($evidence.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $evidence.Parent.FullName -ine (Get-Item -LiteralPath $env:RUNNER_TEMP).FullName -or
    $evidence.Name -cnotmatch '^w29-openssh-evidence-[0-9]+-[0-9]+$') {
    throw 'Evidence path outside qualified runner-owned scope'
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Runner token cannot qualify private sshd' }
if ($env:USERNAME -cnotmatch '^[a-zA-Z0-9_-]+$' -or $identity.Name -ine ($env:COMPUTERNAME+'\'+$env:USERNAME)) { throw 'Unexpected disposable local runner identity' }
$root=Join-Path $env:RUNNER_TEMP ('cs-w29-openssh-'+[Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $root) { throw 'Fixture path already exists' }
[IO.Directory]::CreateDirectory($root) | Out-Null
# Restrict this newly created fixture only. No existing ACLs or services touched.
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($identity.User)
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
    $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $root -AclObject $acl
Write-Host "Private test evidence: $root"
function Read-PinnedArtifact([string]$Receipt,[string]$Source) {
    $r=Get-Content -LiteralPath $Receipt -Raw | ConvertFrom-Json
    if ($r.source -cne $Source -or $r.sha256 -cnotmatch '^[A-Fa-f0-9]{64}$') { throw 'Artifact source or digest not qualified' }
    $f=Get-Item -LiteralPath $r.path
    if (!$f.Exists -or $f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -ne [long]$r.bytes) { throw 'Artifact file metadata mismatch' }
    if ((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ine $r.sha256) { throw 'Artifact digest mismatch' }
    return $f.FullName
}
$cli=Read-PinnedArtifact $CliReceipt $ExpectedProductSource
$test=Read-PinnedArtifact $TestReceipt $ExpectedTestSource
# Receipt producer must independently bind the test binary to this exact source and
# the shipping CLI to the normal product build. This script checks those pins,
# not an arbitrary path inferred from a filename.
$openSsh=Join-Path $env:SystemRoot 'System32\OpenSSH'
$native=@()
foreach($name in @('sshd.exe','sftp-server.exe','ssh-keygen.exe')) {
    $p=Join-Path $openSsh $name
    $f=Get-Item -LiteralPath $p
    if (!$f.Exists -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Missing ordinary OpenSSH binary' }
    $sig=Get-AuthenticodeSignature -FilePath $f.FullName
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw 'Existing OpenSSH binary is not Microsoft signature-qualified'
    }
    $native += [ordered]@{ name=$name; sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash; version=$f.VersionInfo.FileVersion; signed=$true }
}
$selectors=@(
    'w29_sftp_openssh_extensions_windows_drive_mapping_and_statvfs',
    'w29_sftp_openssh_symlink_and_junction_escape_rejected',
    'w29_sftp_disconnect_reconnect_and_identity_change_rejection'
)
$env:CLOUDSYNC_W29_HOSTED_OPENSSH_ONLY='1'
$env:CLOUDSYNC_W29_HOSTED_CLI=$cli
$env:TEMP=$root
$env:TMP=$root
$rows=@()
foreach($selector in $selectors) {
    $log=Join-Path $root ($selector+'.log')
    $PSNativeCommandUseErrorActionPreference=$false
    $lines=@(& $test $selector --ignored --exact --test-threads=1 --color never 2>&1 | ForEach-Object { $_.ToString() })
    $code=$LASTEXITCODE
    [IO.File]::WriteAllLines($log,[string[]]$lines,[Text.UTF8Encoding]::new($false))
    $pass=$code -eq 0 -and @($lines -cmatch '^running 1 test$').Count -eq 1 -and @($lines -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;').Count -eq 1
    Copy-Item -LiteralPath $log -Destination (Join-Path $evidence.FullName ($selector+'.log')) -ErrorAction Stop
    $rows += [ordered]@{ selector=$selector; exit=$code; pass=$pass; log_sha256=(Get-FileHash -LiteralPath $log -Algorithm SHA256).Hash }
}
$summary=[ordered]@{
    product_source=$ExpectedProductSource; test_source=$ExpectedTestSource
    product_sha256=(Get-FileHash -LiteralPath $cli -Algorithm SHA256).Hash
    test_sha256=(Get-FileHash -LiteralPath $test -Algorithm SHA256).Hash
    openssh=$native; cases=$rows
    scope='IPv4 literal loopback, real Windows OpenSSH only. No controlled volume1, dual-stack, NAS or F0 claim.'
    pass=(@($rows | Where-Object { !$_.pass }).Count -eq 0)
}
$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $root 'receipt.json') -Encoding UTF8
Copy-Item -LiteralPath (Join-Path $root 'receipt.json') -Destination (Join-Path $evidence.FullName 'receipt.json') -ErrorAction Stop
if (!$summary.pass) { exit 1 }
