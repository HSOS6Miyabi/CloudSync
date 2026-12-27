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
# A structurally valid app-local CRT receipt is insufficient for the signed
# Worker copied alone into the isolated install. The generic classifier's
# prior acceptance remains intact; only the isolated route rejects it.
MustThrow {Assert-IsolatedResidentWorkerImportPlan $proof 'x64' $hash}
$isolated=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json
$isolated.imports=@($isolated.imports|Where-Object {$_.kind-ceq'system'})
Assert-IsolatedResidentWorkerImportPlan $isolated 'x64' $hash
$systemApi=$isolated|ConvertTo-Json -Depth 5|ConvertFrom-Json
$systemApi.imports[0].name='api-ms-win-shcore-stream-winrt-l1-1-0.dll'
Assert-IsolatedResidentWorkerImportPlan $systemApi 'x64' $hash
$systemApi.imports[0].systemTargetPresenceVerified=$false
MustThrow {Assert-IsolatedResidentWorkerImportPlan $systemApi 'x64' $hash}
$masquerade=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json
$masquerade.imports[1].kind='system'
$masquerade.imports[1]|Add-Member -NotePropertyName systemTargetPresenceVerified -NotePropertyValue $true
MustThrow {Assert-IsolatedResidentWorkerImportPlan $masquerade 'x64' $hash}
MustThrow {Assert-IsolatedResidentWorkerImportPlan $isolated 'arm64' $hash}
MustThrow {Assert-IsolatedResidentWorkerImportPlan $isolated 'x64' ('C'*64)}
# Independent ARM64 receipt shape, not an observed ARM64 binary/import proof.
$armHash='D'*64
$arm=$isolated|ConvertTo-Json -Depth 5|ConvertFrom-Json
$arm.architecture='arm64';$arm.workerSHA=$armHash
Assert-IsolatedResidentWorkerImportPlan $arm 'arm64' $armHash
MustThrow {Assert-IsolatedResidentWorkerImportPlan $arm 'x64' $armHash}
MustThrow {Assert-IsolatedResidentWorkerImportPlan $arm 'arm64' $hash}
$armCrt=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json
$armCrt.architecture='arm64';$armCrt.workerSHA=$armHash
Assert-ResidentWorkerImportPlan $armCrt 'arm64' $armHash
MustThrow {Assert-IsolatedResidentWorkerImportPlan $armCrt 'arm64' $armHash}
# Non-executable, header-only bytes: no COFF optional header, section table,
# executable code or actual Worker. Test the machine gate only, not PE validity.
function Test-OwnedMachineHeader([uint16]$Machine,[string]$Wanted,[string]$Other){
    $header=[byte[]]::new(134)
    $header[0]=0x4d;$header[1]=0x5a;$header[60]=128
    $header[128]=0x50;$header[129]=0x45
    $header[132]=[byte]($Machine-band255);$header[133]=[byte]($Machine-shr8)
    $path=Join-Path ([IO.Path]::GetTempPath()) ("cs-worker-header-"+[guid]::NewGuid().ToString('N')+".bin")
    $created=$false
    try {
        $writer=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $created=$true
        try{$writer.Write($header,0,$header.Length)}finally{$writer.Dispose()}
        Assert-ResidentWorkerMachine $path $Wanted
        MustThrow {Assert-ResidentWorkerMachine $path $Other}
        MustThrow {Assert-ResidentWorkerMachine $path 'unsupported'}
        # Header-only truncation of the machine field must be rejected.
        $writer=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$writer.SetLength(133)}finally{$writer.Dispose()}
        MustThrow {Assert-ResidentWorkerMachine $path $Wanted}
    } finally {
        if($created){[IO.File]::Delete($path)}
    }
}
Test-OwnedMachineHeader 0x8664 'x64' 'arm64'
Test-OwnedMachineHeader 0xaa64 'arm64' 'x64'
# Synthetic allowlist shape only; actual system target proof must still be
# provided by the independent import verifier (not by this fixture).
$knownSystem=$proof|ConvertTo-Json -Depth 5|ConvertFrom-Json
$knownSystem.imports[0].name='api-ms-win-shcore-stream-winrt-l1-1-0.dll'
Assert-ResidentWorkerImportPlan $knownSystem 'x64' $hash
$knownSystem.imports[0].systemTargetPresenceVerified=$false
MustThrow {Assert-ResidentWorkerImportPlan $knownSystem 'x64' $hash}
$knownSystem.imports[0].systemTargetPresenceVerified=$true
$knownSystem.imports[0].name='api-ms-win-shcore-stream-winrt-l1-1-1.dll'
MustThrow {Assert-ResidentWorkerImportPlan $knownSystem 'x64' $hash}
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
# Owned, synthetic non-authority JSON file. Test the held read/pin boundary
# separately from the full package gate (no signer, registry or Worker launch).
$proofPath=Join-Path ([IO.Path]::GetTempPath()) ("cs-worker-proof-"+[guid]::NewGuid().ToString('N')+".json")
function Write-OwnedProof([byte[]]$Bytes) {
    $x=[IO.File]::Open($proofPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$x.Write($Bytes,0,$Bytes.Length)}finally{$x.Dispose()}
}
try {
    Write-OwnedProof ([Text.UTF8Encoding]::new($false).GetBytes('{"kind":"synthetic","generation":7}'))
    $pin=@{path=$proofPath;sha=(Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash;bytes=(Get-Item -LiteralPath $proofPath).Length}
    $parsed=Get-ResidentWorkerPinnedJson $pin $proofPath
    if($parsed.kind-cne'synthetic'-or$parsed.generation-ne7){throw 'held JSON parse mismatch'}
    MustThrow {Get-ResidentWorkerPinnedJson $pin ($proofPath+'.other')}
    MustThrow {Get-ResidentWorkerPinnedJson $pin $proofPath 1}
    $bad=$pin.Clone();$bad.sha='0'*64;MustThrow {Get-ResidentWorkerPinnedJson $bad $proofPath}
    $bad=$pin.Clone();$bad.bytes+=1;MustThrow {Get-ResidentWorkerPinnedJson $bad $proofPath}
    $writer=[IO.File]::Open($proofPath,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{MustThrow {Get-ResidentWorkerPinnedJson $pin $proofPath}}finally{$writer.Dispose()}
    [IO.File]::Delete($proofPath)
    Write-OwnedProof ([byte[]](@(0xef,0xbb,0xbf)+[Text.UTF8Encoding]::new($false).GetBytes('{"kind":"bom"}')))
    $pin=@{path=$proofPath;sha=(Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash;bytes=(Get-Item -LiteralPath $proofPath).Length}
    if((Get-ResidentWorkerPinnedJson $pin $proofPath).kind-cne'bom'){throw 'UTF-8 BOM compatibility lost'}
    [IO.File]::Delete($proofPath)
    Write-OwnedProof ([byte[]]@(0xff,0xfe,0x7b))
    $pin=@{path=$proofPath;sha=(Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash;bytes=(Get-Item -LiteralPath $proofPath).Length}
    MustThrow {Get-ResidentWorkerPinnedJson $pin $proofPath}
} finally {
    if([IO.File]::Exists($proofPath)){[IO.File]::Delete($proofPath)}
}
Write-Output 'synthetic Worker packaging intent, import-plan, stage-path and held JSON contract PASS'