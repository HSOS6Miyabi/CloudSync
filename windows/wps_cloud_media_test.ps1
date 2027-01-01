# E2E check for the desktop WPS cloud-media companion server contract.
# - a primary "cloudsync server" holds the root/state instance locks (like the WPS agent);
# - a second server with --shared-workspace must start beside it on loopback;
# - endpoints require the generated token, and cloud-media.stop.request exits it cleanly.
param([string]$Executable = 'target/release/cloudsync.exe')
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $Executable).Path
$dir = Join-Path ([IO.Path]::GetTempPath()) ('cloudsync-wps-cloud-e2e-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $dir 'root'; $state = Join-Path $dir 'state'
New-Item -ItemType Directory -Path $root,$state -Force | Out-Null
Set-Content -Path (Join-Path $root 'hello.txt') -Value 'hello cloud media' -Encoding utf8
$token1 = 'primary-' + [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$token2 = 'shared-' + [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$wps = Join-Path $dir 'wps.json'
[IO.File]::WriteAllText($wps, (@{ backend='wps';processor_family='cloudsync'; options=@{ cookie='wps_sid=test-cookie; csrf=test'; thumbnail_policy='cloud_first' }; credentials=@{} } | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
$primary = $null; $shared = $null; $ok = $false
function Start-Server([string]$name,[string]$token,[string[]]$extra,[string]$wpsPath,[string]$out,[string]$err) {
    $env:CLOUDSYNC_TOKEN = $token; if($wpsPath){$env:CLOUDSYNC_WPS_STORAGE = $wpsPath}else{Remove-Item Env:CLOUDSYNC_WPS_STORAGE -ErrorAction SilentlyContinue}
    $argv = @('server','--root',$root,'--state',$state,'--listen','127.0.0.1:0') + $extra
    Start-Process -FilePath $exe -ArgumentList $argv -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err
}
function Wait-Listening([string]$out,[string]$err,[int]$seconds=25) {
    for($i=0;$i -lt ($seconds*10);$i++){
        Start-Sleep -Milliseconds 100
        foreach($f in $out,$err){ if(Test-Path $f){ $m = Select-String -Path $f -Pattern 'CloudSync listening on 127\.0\.0\.1:(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1; if($m){ return [int]$m.Matches[0].Groups[1].Value } } }
    }
    return 0
}
try {
    $primary = Start-Server 'primary' $token1 @() $null (Join-Path $dir 'primary.out') (Join-Path $dir 'primary.err')
    $p1 = Wait-Listening (Join-Path $dir 'primary.out') (Join-Path $dir 'primary.err')
    if(!$p1){ throw "primary server did not listen: $(Get-Content (Join-Path $dir 'primary.err') -ErrorAction SilentlyContinue | Select-Object -Last 4)" }
    Write-Output "primary listening 127.0.0.1:$p1 (workspace locks held)"
    $shared = Start-Server 'shared' $token2 @('--shared-workspace') $wps (Join-Path $dir 'shared.out') (Join-Path $dir 'shared.err')
    $p2 = Wait-Listening (Join-Path $dir 'shared.out') (Join-Path $dir 'shared.err')
    if(!$p2){ throw "shared server did not listen beside the lock owner: $(Get-Content (Join-Path $dir 'shared.err') -ErrorAction SilentlyContinue | Select-Object -Last 6)" }
    if($p2 -eq $p1){ throw 'shared server reused the primary port' }
    Write-Output "shared listening 127.0.0.1:$p2 alongside the lock owner (ephemeral port, distinct)"
    $env:CLOUDSYNC_TOKEN = $null; Remove-Item Env:CLOUDSYNC_TOKEN -ErrorAction SilentlyContinue
    $unauth = try { Invoke-WebRequest -Uri "http://127.0.0.1:$p2/v1/snapshot" -SkipHttpErrorCheck -TimeoutSec 10 } catch { $_.Exception.Response }
    if($unauth.StatusCode -ne 401){ throw "unauthenticated snapshot returned $($unauth.StatusCode), expected 401" }
    Write-Output "unauthenticated /v1/snapshot => 401"
    $auth = @{ Authorization = "Bearer $token2" }
    $snap = Invoke-WebRequest -Uri "http://127.0.0.1:$p2/v1/snapshot" -Headers $auth -TimeoutSec 15
    if($snap.StatusCode -ne 200 -or ($snap.Content | ConvertFrom-Json).entries -eq $null){ throw "authenticated snapshot was not a snapshot: $($snap.StatusCode)" }
    Write-Output "authenticated /v1/snapshot => 200"
    $entries = ($snap.Content | ConvertFrom-Json).entries
    $entry = $entries.'hello.txt'
    if(-not $entry){ throw 'snapshot did not index hello.txt' }
    $query = "path=hello.txt&modified=$($entry.modified)&size=$($entry.size)&hash=$($entry.hash)"
    $props = Invoke-WebRequest -Uri "http://127.0.0.1:$p2/v1/wps/properties?$query" -Headers $auth -SkipHttpErrorCheck -TimeoutSec 15
    if($props.StatusCode -ne 404){ throw "unmapped properties returned $($props.StatusCode), expected 404 (WPS media enabled, no mapping): $($props.Content)" }
    Write-Output "cloud media enabled via CLOUDSYNC_WPS_STORAGE; /v1/wps/properties for unmapped file => 404"
    $wrong = @{ Authorization = 'Bearer wrong-token-wrong-token-wrong-token' }
    $rejected = Invoke-WebRequest -Uri "http://127.0.0.1:$p2/v1/snapshot" -Headers $wrong -SkipHttpErrorCheck -TimeoutSec 10
    if($rejected.StatusCode -ne 401){ throw "wrong token returned $($rejected.StatusCode), expected 401" }
    Write-Output "wrong bearer token => 401"
    Set-Content -Path (Join-Path $state 'cloud-media.stop.request') -Value 'stop'
    if(!$shared.WaitForExit(5000)){ throw 'shared server did not exit after cloud-media.stop.request' }
    Write-Output "cloud-media.stop.request => shared server exited with code $($shared.ExitCode)"
    if($shared.ExitCode -ne 0){ throw "shared server exit code $($shared.ExitCode)" }
    if($primary.HasExited){ throw 'primary server exited unexpectedly after shared server stopped' }
    $snap2 = Invoke-WebRequest -Uri "http://127.0.0.1:$p1/v1/snapshot" -Headers @{ Authorization = "Bearer $token1" } -TimeoutSec 15
    if($snap2.StatusCode -ne 200){ throw 'primary server no longer serves after shared stop' }
    Write-Output 'primary server still serves; no lock theft/orphan; shared stop file cleaned'
    if(Test-Path (Join-Path $state 'cloud-media.stop.request')){ throw 'shared stop file was not cleaned up' }
    $ok = $true
} finally {
    foreach($p in $shared,$primary){ if($p -and !$p.HasExited){ try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} } }
    Remove-Item Env:CLOUDSYNC_WPS_STORAGE -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
if($ok){ Write-Output 'PASS: WPS cloud media shared-server E2E'; exit 0 }
exit 1
