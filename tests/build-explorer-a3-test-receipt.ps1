#requires -Version 7.4
# Called only by the SAME dedicated hosted job after the normal package build.
# Adds the exact Release integration test; never rebuilds GUI/setup.
[CmdletBinding()]param(
 [Parameter(Mandatory)][switch]$RunMatchingHostedBuild,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$SourceCommit,
 [Parameter(Mandatory)][string]$NativeToolReceipt,
 [Parameter(Mandatory)][string]$NativeCargo,
 [Parameter(Mandatory)][string]$NativeRustc,
 [Parameter(Mandatory)][string]$NativeRustdoc,
 [Parameter(Mandatory)][string]$NormalSetup,
 [Parameter(Mandatory)][string]$PackageBuildLog,
 [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$RunMatchingHostedBuild -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_SHA -ine $SourceCommit){throw 'Only exact same-source dedicated hosted build job'}
$src=Split-Path -Parent $PSScriptRoot
$tool=Get-Content -LiteralPath $NativeToolReceipt -Raw|ConvertFrom-Json
if($tool.source -ine $SourceCommit -or $tool.host -cne 'x86_64-pc-windows-msvc'){throw 'Native x64 same-source tool receipt mismatch'}
function CheckTool([string]$Path,$Record,[string]$Leaf){
 $p=Get-Item -LiteralPath $Path -Force
 if(!$p.Exists -or $p.PSIsContainer -or $p.Name -ine $Leaf -or ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $p.Length -ne $Record.bytes -or (Get-FileHash -LiteralPath $p.FullName).Hash -ine $Record.sha){throw 'Bound tool pin mismatch'}
 return $p.FullName
}
$NativeCargo=CheckTool $NativeCargo $tool.cargo 'cargo.exe'
$NativeRustc=CheckTool $NativeRustc $tool.rustc 'rustc.exe'
$NativeRustdoc=CheckTool $NativeRustdoc $tool.rustdoc 'rustdoc.exe'
if([IO.Path]::GetDirectoryName($NativeCargo) -ine [IO.Path]::GetDirectoryName($NativeRustc) -or [IO.Path]::GetDirectoryName($NativeCargo) -ine [IO.Path]::GetDirectoryName($NativeRustdoc)){throw 'Native toolchain split'}
function SourceAndTools {
 if((git -C $src rev-parse HEAD).Trim() -ine $SourceCommit){throw 'Source changed'}
 git -C $src diff --quiet HEAD --
 if($LASTEXITCODE -ne 0){throw 'Tracked source changed'}
 [void](CheckTool $NativeCargo $tool.cargo 'cargo.exe');[void](CheckTool $NativeRustc $tool.rustc 'rustc.exe');[void](CheckTool $NativeRustdoc $tool.rustdoc 'rustdoc.exe')
}
SourceAndTools
$setup=Get-Item -LiteralPath $NormalSetup -Force
if($setup.PSIsContainer -or $setup.Name -cnotmatch '^CloudSync-Setup-[0-9]+\.[0-9]+\.[0-9]+-x64\.exe$' -or ($setup.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-AuthenticodeSignature -LiteralPath $setup.FullName).Status -ne 'NotSigned'){throw 'Expected normal unsigned x64 setup'}
$stage=(Resolve-Path -LiteralPath (Join-Path $src 'windows/build/installer-stage')).ProviderPath
$agent=(Resolve-Path -LiteralPath (Join-Path $src 'target/x86_64-pc-windows-msvc/release/cloudsync.exe')).ProviderPath
$cliSha=(Get-FileHash -LiteralPath $agent).Hash
if((Get-FileHash -LiteralPath (Join-Path $stage 'cloudsync.exe')).Hash -ine $cliSha){throw 'Normal staged CLI differs from actual shipping build'}
$desktopSha=(Get-FileHash -LiteralPath (Join-Path $stage 'CloudSyncDesktop.exe')).Hash
if(![IO.Path]::IsPathFullyQualified($EvidenceDirectory) -or (Test-Path -LiteralPath $EvidenceDirectory)){throw 'Fresh absolute artifact directory required'}
[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
$verified=& "$PSScriptRoot/verify-machine-package-inputs.ps1" -Stage $stage -Log $PackageBuildLog -InstallerSource (Resolve-Path -LiteralPath (Join-Path $src 'windows/installer')).ProviderPath -Setup $setup.FullName
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'normal-package-inputs.json'),($verified -join [Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$setupSha=(Get-FileHash -LiteralPath $setup.FullName).Hash
$old=@{};foreach($n in @('RUSTC','RUSTDOC','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','PATH')){$old[$n]=[Environment]::GetEnvironmentVariable($n,'Process')}
if((Test-Path Env:RUSTC_WRAPPER) -or (Test-Path Env:RUSTC_WORKSPACE_WRAPPER)){throw 'Unexpected compiler wrapper'}
$messages=Join-Path $EvidenceDirectory 'shell-lifetime-build.jsonl'
try{
 $env:RUSTC=$NativeRustc;$env:RUSTDOC=$NativeRustdoc;$env:RUSTFLAGS='--cfg reqwest_unstable'
 Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
 $env:PATH=[IO.Path]::GetDirectoryName($NativeRustc)+';'+$old.PATH
 Push-Location -LiteralPath $src
 try{
  & $NativeCargo test --locked --release --target x86_64-pc-windows-msvc -p cloudsync --features cloudsync/webdav-http3 --test shell_lifetime --no-run --message-format=json > $messages
  if($LASTEXITCODE -ne 0){throw 'Actual Release shell_lifetime integration build failed'}
 }finally{Pop-Location}
}finally{foreach($n in $old.Keys){[Environment]::SetEnvironmentVariable($n,$old[$n],'Process')}}
SourceAndTools
if((Get-FileHash -LiteralPath $setup.FullName).Hash -ine $setupSha -or (Get-FileHash -LiteralPath (Join-Path $stage 'cloudsync.exe')).Hash -ine $cliSha -or (Get-FileHash -LiteralPath (Join-Path $stage 'CloudSyncDesktop.exe')).Hash -ine $desktopSha){throw 'Normal package or shipping stage changed'}
$built=@(Get-Content -LiteralPath $messages|ForEach-Object{$_|ConvertFrom-Json -AsHashtable}|Where-Object{$_.reason -ceq 'compiler-artifact' -and $_.target.name -ceq 'shell_lifetime' -and $_.target.kind -contains 'test' -and $_.profile.test -and $_.executable})
if($built.Count -ne 1){throw 'Expected one exact actual Release shell_lifetime integration executable'}
$test=Get-Item -LiteralPath $built[0].executable -Force
if($test.PSIsContainer -or ($test.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$test.FullName.StartsWith((Join-Path $src 'target\x86_64-pc-windows-msvc\release\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Integration test outside actual Release target'}
$testSha=(Get-FileHash -LiteralPath $test.FullName).Hash
$testOutput=Join-Path $EvidenceDirectory 'shell_lifetime.exe'
$setupOutput=Join-Path $EvidenceDirectory $setup.Name
[IO.File]::Copy($test.FullName,$testOutput,$false);[IO.File]::Copy($setup.FullName,$setupOutput,$false)
if((Get-FileHash -LiteralPath $testOutput).Hash -ine $testSha -or (Get-FileHash -LiteralPath $setupOutput).Hash -ine $setupSha){throw 'Frozen artifact mismatch'}
$receipt=[ordered]@{schema=1;source=$SourceCommit;normal_unsigned=$true;shipping_features='cloudsync/webdav-http3';setup_sha256=$setupSha;integration_test_sha256=$testSha;cli_sha256=$cliSha;desktop_sha256=$desktopSha;test_target='shell_lifetime';test_profile='release';compiler_artifact_sha256=(Get-FileHash -LiteralPath $messages).Hash;tool_receipt_sha256=(Get-FileHash -LiteralPath $NativeToolReceipt).Hash}
$receipt|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'same-source-build-receipt.json') -Encoding utf8
Write-Host "Actual same-source normal x64 package and integration artifact frozen: $EvidenceDirectory"
