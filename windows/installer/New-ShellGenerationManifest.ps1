param([Parameter(Mandatory=$true)][string]$StageDirectory,
      [Parameter(Mandatory=$true)][string]$OutputDirectory,
      [Parameter(Mandatory=$true)][ValidateSet('x64','arm64')][string]$Architecture)
$ErrorActionPreference='Stop'
$stage=[IO.Path]::GetFullPath($StageDirectory)
$out=[IO.Path]::GetFullPath($OutputDirectory)
foreach($dir in @($stage,$out,(Join-Path $stage 'crt'))){
  $item=Get-Item -LiteralPath $dir -Force
  if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Ordinary generation directories required'}
}
$files=@('CloudSyncShell.dll','CloudSyncThumbnail.dll','CloudSyncShellHost.exe')
$crt=@(Get-ChildItem -LiteralPath (Join-Path $stage 'crt') -File -Force)
if($crt.Count -lt 1 -or $crt.Count -gt 64){throw 'Unexpected CRT member count'}
foreach($f in $crt){
  if($f.Name -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.dll$'){throw 'Unexpected CRT member'}
  $files+='crt/'+$f.Name
}
[string[]]$files=$files
[Array]::Sort($files,[StringComparer]::Ordinal)
if(@($files|ForEach-Object{[IO.Path]::GetFileName($_).ToLowerInvariant()}|Sort-Object -Unique).Count -ne $files.Count){throw 'Duplicate destination basename'}
$lines=[Collections.Generic.List[string]]::new()
$lines.Add("CS-SHELL-GENERATION-1")
$lines.Add("arch=$Architecture")
$rows=[Collections.Generic.List[object]]::new()
foreach($relative in $files){
  $source=Join-Path $stage $relative
  $item=Get-Item -LiteralPath $source -Force
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or $item.Length -gt 134217728){throw 'Unexpected generation file type or size'}
  $hash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
  $again=Get-Item -LiteralPath $source -Force
  if($again.Length -ne $item.Length -or $again.LastWriteTimeUtc -ne $item.LastWriteTimeUtc){throw 'Generation input changed'}
  $name=[IO.Path]::GetFileName($relative)
  $length=$item.Length.ToString([Globalization.CultureInfo]::InvariantCulture)
  $lines.Add([string]::Join([char]9,@($relative,$name,$length,$hash)))
  $rows.Add([pscustomobject]@{relative=$relative;name=$name;length=$item.Length;sha=$hash})
}
if(-not ($files -contains 'crt/vcruntime140.dll')){throw 'Required CRT missing'}
$manifest=[Text.UTF8Encoding]::new($false).GetBytes(($lines -join [char]10)+[char]10)
$sha=[Security.Cryptography.SHA256]::Create()
try{$generation=([BitConverter]::ToString($sha.ComputeHash($manifest))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
$manifestPath=Join-Path $out "shell-generation-$generation.manifest"
$stream=[IO.File]::Open($manifestPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$stream.Write($manifest,0,$manifest.Length);$stream.Flush($true)}finally{$stream.Dispose()}
# ISCC caller supplies this exact manifest path and generation digest.
[pscustomobject]@{generation=$generation;manifest=$manifestPath;architecture=$Architecture;rows=$rows.ToArray()}