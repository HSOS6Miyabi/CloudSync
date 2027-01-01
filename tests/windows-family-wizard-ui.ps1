# Explicit, isolated WinUI test launcher; no account/sign-in/install or DPI change.
param(
  [Parameter(Mandatory=$true)][string]$Executable,
  [ValidateRange(0,768)][int]$ExpectedDpi=0,
  [ValidateRange(20,300)][int]$TimeoutSeconds=90
)
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $Executable).Path
$root=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$dir=Join-Path $root ('cloudsync-family-ui-result-'+[Guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $dir){throw 'Result directory already existed'}
New-Item -ItemType Directory -Path $dir|Out-Null
$entry=Get-Item -LiteralPath $dir -Force
if(!$entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid result directory'}
$result=Join-Path $dir 'result.txt'
$previous=$env:CLOUDSYNC_UI_TEST_RESULT
$p=$null
try{
    $env:CLOUDSYNC_UI_TEST_RESULT=$result
    $p=Start-Process -FilePath $exe -ArgumentList '--smoke-family-wizard-only' -PassThru
    if(!$p.WaitForExit($TimeoutSeconds*1000)){throw 'Owned wizard deadline exceeded'}
    $entry=Get-Item -LiteralPath $result -Force
    if($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.Length -gt 128){throw 'Invalid result leaf'}
    $text=[IO.File]::ReadAllText($result,[Text.UTF8Encoding]::new($false,$true)).Trim()
    if($text -notmatch '^(PASS|FAIL): family_ui cases=([0-9]+) stage=([0-9]+) dpi=([0-9]+)(?: predicate=([0-9]+) last=([0-9]+))?$'){throw 'Malformed fixed result'}
    $classification=$Matches[1];$cases=[int]$Matches[2];$stage=[int]$Matches[3];$dpi=[int]$Matches[4]
    Write-Host "FAMILY_UI classification=$classification actual_cases=$cases stage=$stage actual_dpi=$dpi predicate=$($Matches[5]) last=$($Matches[6]) exit=$($p.ExitCode)"
    if($p.ExitCode -ne 0 -or $classification -ne 'PASS' -or $cases -ne 20 -or $stage -ne 7){throw 'Family wizard fixture failed'}
    if($ExpectedDpi -gt 0 -and $dpi -ne $ExpectedDpi){throw 'Actual monitor DPI does not match requested acceptance; no DPI changed'}
}finally{
    if($null -eq $previous){Remove-Item Env:CLOUDSYNC_UI_TEST_RESULT -ErrorAction SilentlyContinue}
    else{$env:CLOUDSYNC_UI_TEST_RESULT=$previous}
    if($p -and !$p.HasExited){Stop-Process -Id $p.Id -Force}
    # Retain result for independent readback; low acceptance seat handles cleanup.
}
