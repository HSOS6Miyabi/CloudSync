# Synthetic source-only policy/receipt tests. Run explicitly in an isolated
# test process only. No signer, worker launch, registry, filesystem copy or
# external provider/account is used.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\windows\installer\resident-worker-package-guard.ps1')
function MustThrow([scriptblock]$Case){$denied=$false;try{& $Case}catch{$denied=$true};if(!$denied){throw 'negative unexpectedly accepted'}}
Assert-ResidentWorkerPackagingIntent $false $false $false $false $false $true $true
Assert-ResidentWorkerPackagingIntent $true $true $false $false $false $false $false
MustThrow {Assert-ResidentWorkerPackagingIntent $true $false $false $false $false $false $false}
MustThrow {Assert-ResidentWorkerPackagingIntent $true $true $true $false $false $false $false}
MustThrow {Assert-ResidentWorkerPackagingIntent $true $true $false $true $false $false $false}
MustThrow {Assert-ResidentWorkerPackagingIntent $true $true $false $false $true $false $false}
MustThrow {Assert-ResidentWorkerPackagingIntent $true $true $false $false $false $true $false}
MustThrow {Assert-ResidentWorkerPackagingIntent $true $true $false $false $false $false $true}
# Pure validator fixture only, never a production authority or fake live PE proof.
$hash='A'*64
$proof=[pscustomobject]@{state='ACTUAL_NORMAL_WORKER_IMPORT_CLOSURE_VERIFIED';workerSHA=$hash;architecture='x64';delayImportsEnumerated=$true;transitiveCoverageVerified=$true;unclassifiedCount=0;imports=@(
 [pscustomobject]@{name='kernel32.dll';kind='system';systemTargetPresenceVerified=$true},
 [pscustomobject]@{name='vcruntime140.dll';kind='crt';sha=('B'*64);bytes=1024}
)}
Assert-ResidentWorkerImportPlan $proof 'x64' $hash
MustThrow {Assert-ResidentWorkerImportPlan $proof 'arm64' $hash}
MustThrow {Assert-ResidentWorkerImportPlan $proof 'x64' ('C'*64)}
$bad=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json;$bad.delayImportsEnumerated=$false
MustThrow {Assert-ResidentWorkerImportPlan $bad 'x64' $hash}
$bad=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json;$bad.imports[0].name='unapproved.dll'
MustThrow {Assert-ResidentWorkerImportPlan $bad 'x64' $hash}
$bad=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json;$bad.imports[1].name='..\foreign.dll'
MustThrow {Assert-ResidentWorkerImportPlan $bad 'x64' $hash}
$bad=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json;$bad.imports[1].name='KERNEL32.dll'
MustThrow {Assert-ResidentWorkerImportPlan $bad 'x64' $hash}
$bad=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json;$bad.imports[1].bytes=0
MustThrow {Assert-ResidentWorkerImportPlan $bad 'x64' $hash}
$bad=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json;$bad.imports[0].systemTargetPresenceVerified=$false
MustThrow {Assert-ResidentWorkerImportPlan $bad 'x64' $hash}
# New R6 pure path tests; no native Add-Type, stage creation, or build.
Assert-WorkerStageName 'tools/wps-email-login/node_modules/@scope/package/file.js'
Assert-WorkerStageName 'CloudSyncDesktop.exe'
foreach($bad in @('','../x','a/../x','a\b','a//b','a:stream','x/CON.txt','x/file.','x/file ')){
    MustThrow {Assert-WorkerStageName $bad}
}
Write-Output 'synthetic Worker packaging intent, import-plan and stage-path contract PASS'