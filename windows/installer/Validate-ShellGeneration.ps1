param([Parameter(Mandatory=$true)][string]$InstallDirectory,
      [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Generation,
      [Parameter(Mandatory=$true)][string]$ManifestPath,
      [switch]$Preflight,[ValidateSet("x64","arm64")][string]$Architecture)
$ErrorActionPreference='Stop'
$rootCrtMismatch=$false
$phase='install_path'
try {
$base=[IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
$parent=Join-Path $base 'shell-generations'
$generationDir=Join-Path $parent $Generation
function Get-OrdinaryEntry([string]$Path,[bool]$MayBeAbsent){
  try { return Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
  catch [System.Management.Automation.ItemNotFoundException] { if($MayBeAbsent){return $null};throw }
}
function Assert-Directory([string]$Path,[bool]$MayBeAbsent){
  $i=Get-OrdinaryEntry $Path $MayBeAbsent
  if($null -eq $i){return}
  if(-not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Expected ordinary generation directory'}
}
# Windows PowerShell may not resolve Get-FileHash under installer launch.
# Read the same literal file bytes with the same File.OpenRead sharing behavior,
# no module import and no alternative reader on failure.
function Get-GenerationFileSha256([string]$Path){
  $stream=[IO.File]::OpenRead($Path)
  try {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
    finally { $sha.Dispose() }
  } finally { $stream.Dispose() }
}
function Assert-File([string]$Path,[long]$Bytes,[string]$Hash,[bool]$MayBeAbsent){
  $i=Get-OrdinaryEntry $Path $MayBeAbsent
  if($null -eq $i){return}
  if($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $i.Length -ne $Bytes -or (Get-GenerationFileSha256 $Path) -ne $Hash){throw 'Generation member differs; refusing overwrite or registration'}
}
# Preflight only: distinguish a positively read ordinary but different
# app-local CRT from missing/unknown/locked/redirected files. Keep the old
# failure for any observation uncertainty; never overwrite a runtime.
function Test-RootCrtPreflightMismatch([string]$Path,[long]$Bytes,[string]$Hash){
  $i=Get-OrdinaryEntry $Path $true
  if($null -eq $i){return $false}
  if($i -isnot [IO.FileInfo] -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $i.Length -gt 134217728){throw 'Root CRT observation unavailable'}
  $length=$i.Length;$lastWrite=$i.LastWriteTimeUtc
  $stream=[IO.File]::OpenRead($Path)
  try {
    if($stream.Length -ne $length){throw 'Root CRT observation changed'}
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
    finally { $sha.Dispose() }
    $after=Get-OrdinaryEntry $Path $false
    if($stream.Position -ne $length -or $stream.Length -ne $length -or $after -isnot [IO.FileInfo] -or
       ($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $after.Length -ne $length -or
       $after.LastWriteTimeUtc -ne $lastWrite){throw 'Root CRT observation changed'}
    return ($length -ne $Bytes -or $actual -ne $Hash)
  } finally { $stream.Dispose() }
}
$phase='manifest_item'
$mi=Get-Item -LiteralPath $ManifestPath -Force
$phase='manifest_identity'
if($mi.PSIsContainer -or ($mi.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $mi.Length -lt 1 -or $mi.Length -gt 65536 -or (Get-GenerationFileSha256 $ManifestPath) -ne $Generation){throw 'Generation manifest mismatch'}
$phase='manifest_decode'
$text=[Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($ManifestPath))
$lines=$text.Split([char]10)
$phase='manifest_framing'
if($lines.Count -lt 7 -or $lines.Count -gt 70 -or $lines[0] -cne 'CS-SHELL-GENERATION-1' -or $lines[1] -cnotmatch '^arch=(x64|arm64)$' -or $lines[-1] -cne ''){throw 'Generation manifest framing mismatch'}
$seen=@{};$exact=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$fixed=@('CloudSyncShell.dll','CloudSyncThumbnail.dll','CloudSyncShellHost.exe')
$phase='manifest_architecture'
if($Architecture -and $lines[1] -cne "arch=$Architecture"){throw 'Generation architecture mismatch'}
# Reject redirected existing ancestors, including the app root and reserved generation parent.
$phase='ancestor_directories'
$ancestor=$base
while($ancestor){Assert-Directory $ancestor $Preflight.IsPresent;$next=[IO.Path]::GetDirectoryName($ancestor);if($next -eq $ancestor){break};$ancestor=$next}
$phase='app_directory'
Assert-Directory $base $Preflight.IsPresent
$phase='generation_parent'
Assert-Directory $parent $Preflight.IsPresent
$phase='generation_directory'
Assert-Directory $generationDir $Preflight.IsPresent
for($i=2;$i -lt $lines.Count-1;$i++){
  $phase='row_fields'
  $parts=$lines[$i].Split([char]9)
  if($parts.Count-ne4 -or $parts[3] -cnotmatch '^[0-9a-f]{64}$' -or $parts[2] -notmatch '^[1-9][0-9]{0,8}$'){throw 'Generation manifest row mismatch'}
  $relative,$name,$length,$hash=$parts
  $phase='member_name'
  if($name -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.(dll|exe)$' -or $seen.ContainsKey($name)){throw 'Invalid or duplicate member name'}
  $phase='member_path'
  if($relative -cne $name -and $relative -cne "crt/$name"){throw 'Invalid member source path'}
  $phase='fixed_payload'
  if($relative -ceq $name -and $fixed -cnotcontains $name){throw 'Unknown fixed payload'}
  if($fixed -contains $name -and $relative -cne $name){throw 'Fixed payload cannot be sourced from CRT'}
  if($relative.StartsWith('crt/') -and $name -notmatch '\.dll$'){throw 'Invalid CRT member'}
  $phase='member_size'
  if([long]$length -gt 134217728){throw 'Generation member too large'}
  $seen[$name]=$true;[void]$exact.Add($name)
  $phase='generation_member'
  Assert-File (Join-Path $generationDir $name) ([long]$length) $hash $Preflight.IsPresent
  # The root CRT is also needed for Desktop and CLI. Never overwrite an
  # existing different runtime in this upgrade path; a separately qualified
  # runtime transition is required. Identical locked root CRTs can be skipped.
  $phase='root_crt_member'
  if($relative.StartsWith('crt/')){
    $rootCrt=Join-Path $base $name
    if($Preflight.IsPresent -and (Test-RootCrtPreflightMismatch $rootCrt ([long]$length) $hash)){
      # Preserve HOLD, but let all other manifest/census checks finish before
      # assigning the specific diagnostic. Any other uncertainty stays generic.
      $rootCrtMismatch=$true
    }else{
      Assert-File $rootCrt ([long]$length) $hash $Preflight.IsPresent
    }
  }
}
$phase='required_members'
foreach($name in $fixed+@('vcruntime140.dll')){if(-not $seen.ContainsKey($name)){throw 'Required generation member absent'}}
$phase='installed_manifest'
$installedManifest=Join-Path $generationDir 'shell-generation.manifest'
Assert-File $installedManifest $mi.Length $Generation $Preflight.IsPresent
$seen['shell-generation.manifest']=$true;[void]$exact.Add('shell-generation.manifest')
$phase='directory_records'
$dir=Get-OrdinaryEntry $generationDir $Preflight.IsPresent
if($null -ne $dir){
    $members=@(Get-ChildItem -LiteralPath $generationDir -Force -ErrorAction Stop)
    foreach($member in $members){
        $phase='directory_member'
        if($member.PSIsContainer -or ($member.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $exact.Contains($member.Name)){throw 'Unknown or redirected generation member'}
    }
    $phase='directory_count'
    if(-not $Preflight -and $members.Count -ne $seen.Count){throw 'Incomplete generation directory'}
}
if($rootCrtMismatch){
  # Reserved exact setup diagnostic code, never an admission success.
  try{[Console]::WriteLine('CS_GENERATION_VERIFY_FAILURE phase=root_crt_member')}catch{}
  exit 23
}
} catch {
  # Emit only one static phase on the existing failing preflight path.
  # Do not include exception text, filename, hash, ACL, or other context.
  # Keep the original exception and exit behavior; logging is best-effort.
  if($Preflight.IsPresent){
    try{[Console]::WriteLine('CS_GENERATION_VERIFY_FAILURE phase='+$phase)}catch{}
  }
  throw
}
