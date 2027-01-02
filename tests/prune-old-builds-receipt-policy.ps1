param([string]$HashToolPath,[string]$HashToolSha256)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('cs-prune-receipt-fixture-'+[Guid]::NewGuid().ToString('N'))
# Only this fresh isolated synthetic fixture is touched. Preserve its logs and
# paths for inspection, never invoke the planner on the real checkout.
[IO.Directory]::CreateDirectory((Join-Path $fixture 'scripts'))|Out-Null
$script=Join-Path $fixture 'scripts/prune-old-builds.ps1'
Copy-Item -LiteralPath (Join-Path $repo 'scripts/prune-old-builds.ps1') -Destination $script
$names=@(
 'target/p0-old/win-package-dist-verified/CloudSync-Setup-verified.exe',
 'target/p0-old/win-package-dist-verified/verified-receipt.json',
 'target/p0-new/win-package-dist-unverified/CloudSync-Setup-unverified.exe',
 'target/p0-old/v1-cargo/deep/nested/held.obj',
 'target/debug/build/cloudsync/old-hash/out/working.obj',
 'target/debug/build/cloudsync/new-hash/out/unverified.obj'
)
foreach($name in $names){
 $path=Join-Path $fixture $name
 [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))|Out-Null
 [IO.File]::WriteAllText($path,"owned synthetic $name")
}
$old=Join-Path $fixture $names[0]
$legacyReceipt=Join-Path $fixture $names[1]
# Reproduce earlier peer fixture: old verified basename + illustrative
# same-directory receipt is NOT a trusted acceptance authority.
[IO.File]::WriteAllText($legacyReceipt,(@{verified=$true;sha256=(Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash}|ConvertTo-Json -Compress))
$aged=(Get-Date).AddHours(-4)
foreach($index in @(0,1,4)){(Get-Item -LiteralPath (Join-Path $fixture $names[$index])).LastWriteTime=$aged}
foreach($name in @('target/p0-old/win-package-dist-verified','target/p0-old/v1-cargo','target/p0-old/v1-cargo/deep','target/p0-old/v1-cargo/deep/nested','target/debug/build/cloudsync/old-hash','target/debug/build/cloudsync/old-hash/out')){
 (Get-Item -LiteralPath (Join-Path $fixture $name)).LastWriteTime=$aged
}
$before=@{};foreach($name in $names){$before[$name]=(Get-FileHash -LiteralPath (Join-Path $fixture $name) -Algorithm SHA256).Hash}
$held=[IO.File]::Open((Join-Path $fixture $names[3]),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try {
 foreach($dry in @($true,$false)){
   $lines=(& $script -WhatIf:$dry 6>&1 | Out-String)
   if($lines -notmatch '\[HOLD\]' -or $lines -notmatch 'removedDirs=0 removedFiles=0' -or $lines -match '\[WHATIF-RM\]|\[REMOVED-'){throw 'Unsafe no-receipt pruning proposal'}
 }
 $failed=$false
 try { & $script -AcceptanceReceiptPath $legacyReceipt 6>&1|Out-Null } catch { $failed=$true }
 if(-not $failed){throw 'Unpinned receipt unexpectedly accepted'}
} finally {$held.Dispose()}
foreach($name in $names){if((Get-FileHash -LiteralPath (Join-Path $fixture $name) -Algorithm SHA256).Hash -cne $before[$name]){throw "Original fixture changed: $name"}}
# Optional complete receipt planner test. The independent bootstrap pin must
# come from the already built trusted host verifier, never an artifact.
if($HashToolPath -or $HashToolSha256){
 if(-not $HashToolPath -or $HashToolSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Both independently pinned verifier values required'}
 if((Get-FileHash -LiteralPath $HashToolPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $HashToolSha256){throw 'Fixture tool pin differs'}
 function B3([string]$path){$v=& $HashToolPath $path;if($LASTEXITCODE -ne 0 -or $v -cnotmatch '^[a-f0-9]{64}$'){throw 'Fixture B3 tool failed'};return $v}
 function Identity([string]$name){$path=Join-Path $fixture $name;return @{role='installer';path=$name;bytes=(Get-Item -LiteralPath $path).Length;blake3=(B3 $path)}}
 $obsolete='dist/installer/CloudSync-Setup-obsolete.exe';$obsoletePath=Join-Path $fixture $obsolete
 [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($obsoletePath))|Out-Null;[IO.File]::WriteAllText($obsoletePath,'owned retired fixture file')
 $accept=Join-Path $fixture 'owned-acceptance.json';$owner=Join-Path $fixture 'owned-retirement.json'
 $testReceipt=Join-Path $fixture 'owned-test-result.txt';[IO.File]::WriteAllText($testReceipt,'synthetic positive test evidence')
 [IO.File]::WriteAllText($accept,(@{schema='cloudsync-production-acceptance-v1';source_commit=('a'*40);artifacts=@((Identity $names[0]));checks=@(@{name='isolated fixture';exit_code=0;receipt_blake3=(B3 $testReceipt)})}|ConvertTo-Json -Depth 6))
 $acceptDigest=B3 $accept
 [IO.File]::WriteAllText($owner,(@{schema='cloudsync-build-owner-retirement-v1';acceptance_blake3=$acceptDigest;retired_files=@((Identity $obsolete),(Identity $names[2]));active_roots=@('target/p0-new/win-package-dist-unverified','target/p0-old/v1-cargo')}|ConvertTo-Json -Depth 6))
 $ownerDigest=B3 $owner
 $lines=(& $script -WhatIf -AcceptanceReceiptPath $accept -AcceptanceReceiptBlake3 $acceptDigest -OwnerRetirementReceiptPath $owner -OwnerRetirementReceiptBlake3 $ownerDigest -HashToolPath $HashToolPath -HashToolSha256 $HashToolSha256 6>&1|Out-String)
 if($lines -notmatch '\[KEEP-VERIFIED-RECEIPT\].*CloudSync-Setup-verified.exe' -or $lines -notmatch '\[KEEP-ACTIVE-ROOT\].*CloudSync-Setup-unverified.exe' -or $lines -notmatch '\[HOLD-EXACT-RETIREMENT-EVIDENCE\].*CloudSync-Setup-obsolete.exe' -or $lines -notmatch 'removedDirs=0 removedFiles=0'){throw "Qualified receipt planning differed: $lines"}
 if(-not (Test-Path -LiteralPath $obsoletePath)){throw 'Receipt planner deleted obsolete artifact without held authority'}
 foreach($name in $names){if((Get-FileHash -LiteralPath (Join-Path $fixture $name) -Algorithm SHA256).Hash -cne $before[$name]){throw "Receipt planner changed original fixture: $name"}}
}
Write-Host "PASS: six original synthetic files unchanged; three historical unsafe candidates retained; fixture=$fixture"
