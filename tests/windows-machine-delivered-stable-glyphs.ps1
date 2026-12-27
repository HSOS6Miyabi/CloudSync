#requires -Version 7.4
[CmdletBinding()]param(
 [Parameter(Mandatory)][switch]$RunDisposableHosted,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ObserverSource,
 [Parameter(Mandatory)][string]$PackageDirectory,
 [Parameter(Mandatory)][string]$IntegrationDirectory,
 [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$RunDisposableHosted -or $env:GITHUB_ACTIONS-cne'true' -or $env:RUNNER_ENVIRONMENT-cne'github-hosted' -or $env:COMPUTERNAME-cne$ExpectedComputerName){throw 'Explicit fresh hosted machine only'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Installed package requires administrator'}
$repo=Split-Path -Parent $PSScriptRoot
$FixtureSource='25a66bd9f16054f7903d9335dc530c8d9f91fc2a'
if((git -C $repo rev-parse HEAD).Trim()-cne$ObserverSource -or (git -C $repo rev-parse HEAD^).Trim()-cne$FixtureSource){throw 'Observer-only correction over exact compiled fixture source required'}
$expected=@('.github/workflows/hosted-delivered-stable-observer-reuse.yml','tests/windows-explorer-a3-capture.ps1','tests/windows-machine-delivered-stable-glyphs.ps1')
$delta=@(git -C $repo diff --name-only HEAD^ HEAD)
if($delta.Count-ne$expected.Count -or @($delta|Where-Object{$_-cnotin$expected}).Count -or @(git -C $repo status --porcelain --untracked-files=all).Count){throw 'Observer cannot change product or compiled fixture source'}
function Pin([string]$Path,[string]$Expected,[long]$Bytes=0){
 if($Expected-cnotmatch'^[A-Fa-f0-9]{64}$' -or ![IO.Path]::IsPathFullyQualified($Path)){throw 'Exact absolute pin required'}
 $item=Get-Item -LiteralPath $Path -Force
 if($item.PSIsContainer -or ($item.Attributes-band[IO.FileAttributes]::ReparsePoint) -or ($Bytes-gt0 -and $item.Length-ne$Bytes) -or (Get-FileHash -LiteralPath $item.FullName).Hash-ine$Expected){throw "Artifact pin mismatch: $($item.Name)"}
 return $item.FullName
}
$packageReceipt=Pin (Join-Path $PackageDirectory 'build.json') '9BFB78CFFC0759964368BA3613DA3EA2C16C815BA6846B5D11A2386E2BB9F8C8' 1432
$pkg=Get-Content -LiteralPath $packageReceipt -Raw|ConvertFrom-Json -AsHashtable
if($pkg.Count-ne11 -or $pkg.source-cne'8c65de74cc414497ec628c88079ea5cfccf807d9' -or $pkg.productSource-cne'263f4937949fbb1ddf9638ca7a29ddbf505b9f00' -or $pkg.agentSource-cne'249f2a4a40f787cadceaaf00ea0ff57017a6ac1f' -or $pkg.agentArtifact-ne17984786490 -or $pkg.shippingFeatures-cne'cloudsync/webdav-http3' -or $pkg.agentBytes-ne42835968){throw 'Delivered product package lineage differs'}
$setup=Pin (Join-Path $PackageDirectory 'CloudSync-Setup-0.1.0-x64.exe') 'F1309CBEA421DE9A97DE2808F3BABC17924FDD8D532098E3603BC20A35DC79DB' 250638787
if($pkg.sha-ine(Get-FileHash -LiteralPath $setup).Hash -or (Get-AuthenticodeSignature -LiteralPath $setup).Status-ne'NotSigned'){throw 'Expected exact delivered unsigned normal setup'}
$receiptPin=Pin (Join-Path $IntegrationDirectory 'fixture-build.json') 'C5A80DDAA0FD23D30BD54361EA76403489E9079F0D73C2E0E20F5B6F9937818D' 1075
$testReceipt=Get-Content -LiteralPath $receiptPin -Raw|ConvertFrom-Json -AsHashtable
if($testReceipt.schema-ne1 -or $testReceipt.fixtureSource-cne$FixtureSource -or $testReceipt.productSource-cne$pkg.productSource -or $testReceipt.agentSource-cne$pkg.agentSource -or $testReceipt.packageArtifact-ne17986610123 -or $testReceipt.target-cne'explorer_stable_glyphs' -or $testReceipt.profile-cne'release' -or $testReceipt.shippingFeatures-cne$pkg.shippingFeatures -or $testReceipt.toolchain.host-cne'x86_64-pc-windows-msvc'){throw 'Test-only actual Release fixture lineage differs'}
$testPin=Pin (Join-Path $IntegrationDirectory 'explorer_stable_glyphs.exe') '855673D96C5DAC2C975A695B41BFFC7779F7D397315FE1A9760D0FDB09CDC5E7' 26370560
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$marker='HKLM:\Software\CloudSync\MachineInstallV1';$data=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$roots='HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
if((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $data) -or @(Get-Process -Name cloudsync,CloudSyncDesktop -ErrorAction SilentlyContinue).Count){throw 'Non-fresh machine'}
if((Test-Path -LiteralPath $roots) -and @(Get-ChildItem -LiteralPath $roots|Where-Object PSChildName -like 'CloudSync!*').Count){throw 'Existing CloudSync root'}
if(![IO.Path]::IsPathFullyQualified($EvidenceDirectory) -or (Test-Path -LiteralPath $EvidenceDirectory)){throw 'Fresh evidence path required'}
$ep=Get-Item -LiteralPath (Split-Path -Parent $EvidenceDirectory) -Force
if(!$ep.PSIsContainer -or ($ep.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Evidence parent not ordinary'}
[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
function Invoke-Owned([string]$Exe,[string[]]$Arguments,[string]$Label,[int]$Seconds){
 $stdout=Join-Path $EvidenceDirectory "$Label.stdout";$stderr=Join-Path $EvidenceDirectory "$Label.stderr"
 $child=Start-Process -FilePath $Exe -ArgumentList $Arguments -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
 if(!$child.WaitForExit($Seconds*1000)){throw "$Label did not exit naturally; preserve evidence"}
 return @{exit=$child.ExitCode;stdout=$stdout}
}
$terminal=[ordered]@{schema=1;scope='delivered-263f-stable-glyphs-only';fixture_source=$FixtureSource;observer_source=$ObserverSource;integration_artifact=17987227139;product_source=$pkg.productSource;agent_source=$pkg.agentSource;artifact=17986610123;setup_sha256=$pkg.sha;test_sha256=$testReceipt.sha256;progress_tested=$false;actual_visual_capture=$false;visual_pixels_reviewed=$false;install_exit=$null;staging_removed=$false;census_clear=$false;uninstall_exit=$null;completed=$false}
try{
 $r=Invoke-Owned $setup @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/RESTARTEXITCODE=3010','/LANG=chinesesimplified',('/LOG="'+(Join-Path $EvidenceDirectory 'install.log')+'"')) 'install' 300
 $terminal.install_exit=$r.exit
 if($r.exit-ne0 -or !(Test-Path -LiteralPath $marker)){throw 'Natural normal installation not observed'}
 $actual=Get-Item -LiteralPath $install -Force
 if(!$actual.PSIsContainer -or ($actual.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Installed path changed'}
 $registered=(Get-ItemProperty -LiteralPath $marker -Name InstallDirectory).InstallDirectory
 if(![IO.Path]::GetFullPath($registered).Equals([IO.Path]::GetFullPath($install),[StringComparison]::OrdinalIgnoreCase)){throw 'Wrong installed directory'}
 $agent=Pin (Join-Path $install 'cloudsync.exe') $pkg.pins['cloudsync.exe'] 42835968
 $desktop=Pin (Join-Path $install 'CloudSyncDesktop.exe') $pkg.pins['CloudSyncDesktop.exe']
 [void](Pin (Join-Path $install 'nwafu-captcha.exe') $pkg.pins['nwafu-captcha.exe'] 1113088)
 $staged=Join-Path $install ('cs-delivered-stable-glyphs-'+[Guid]::NewGuid().ToString('N')+'.exe')
 [IO.File]::Copy($testPin,$staged,$false);[void](Pin $staged $testReceipt.sha256 $testReceipt.bytes)
 $control=& "$PSScriptRoot/windows-explorer-a3-capture.ps1" -RunDisposableHosted -ExpectedComputerName $ExpectedComputerName -TestExe $staged -TestSha256 $testReceipt.sha256 -DesktopExe $desktop -DesktopSha256 $pkg.pins['CloudSyncDesktop.exe'] -StableGlyphsOnly
 if(@($control).Count-ne1 -or (Split-Path -Parent $control)-ine$env:RUNNER_TEMP -or (Split-Path -Leaf $control)-cnotmatch'^cs-a3-[0-9a-f]{32}$'){throw 'Wrong actual visual scope'}
 $terminal.actual_visual_capture=$true;$terminal.control_leaf=Split-Path -Leaf $control
 [void](Pin $staged $testReceipt.sha256 $testReceipt.bytes);Remove-Item -LiteralPath $staged
 $terminal.staging_removed=!(Test-Path -LiteralPath $staged)
 [void](Pin $agent $pkg.pins['cloudsync.exe'] 42835968);[void](Pin $desktop $pkg.pins['CloudSyncDesktop.exe'])
 $c=Invoke-Owned $agent @('machine-uninstall-census') 'census' 30
 if($c.exit-ne0){throw 'Machine census failed; no uninstall'}
 $doc=Get-Content -LiteralPath $c.stdout -Raw|ConvertFrom-Json
 if($doc.schema-ne1 -or $doc.status-cne'clear' -or $doc.pending_owner_directories-ne0 -or $doc.shell_registrations-ne0 -or !$doc.known_processes_idle){throw 'Machine census not clear; no uninstall'}
 $terminal.census_clear=$true
 $uninstall=Get-Item -LiteralPath (Join-Path $install 'unins000.exe') -Force
 if($uninstall.PSIsContainer -or ($uninstall.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Uninstaller not ordinary'}
 $u=Invoke-Owned $uninstall.FullName @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') 'uninstall' 300
 $terminal.uninstall_exit=$u.exit
 if($u.exit-ne0 -or (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $install)){throw 'Actual uninstall not verified'}
 $terminal.completed=$true
}finally{$terminal|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'terminal.json') -Encoding utf8}
