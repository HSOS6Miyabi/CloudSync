#requires -Version 7.4
# Same-source normal installed package plus the exact shell_lifetime test artifact.
# This script is for a fresh explicitly designated hosted runner only.
[CmdletBinding()]param(
 [Parameter(Mandatory)][switch]$RunDisposableHosted,
 [Parameter(Mandatory)][string]$ExpectedComputerName,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$SourceCommit,
 [Parameter(Mandatory)][string]$BuildReceipt,
 [Parameter(Mandatory)][string]$Setup,
 [Parameter(Mandatory)][string]$IntegrationTestExe,
 [Parameter(Mandatory)][string]$EvidenceDirectory,
 [switch]$StableGlyphsOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$RunDisposableHosted -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:COMPUTERNAME -cne $ExpectedComputerName){throw 'Explicit matching disposable hosted runner required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Installed package acceptance requires administrator'}
$head=(git -C (Split-Path -Parent $PSScriptRoot) rev-parse HEAD).Trim()
if($LASTEXITCODE -ne 0 -or $head -ine $SourceCommit){throw 'Source mismatch'}
$receipt=Get-Content -LiteralPath $BuildReceipt -Raw|ConvertFrom-Json
if($receipt.schema -ne 1 -or $receipt.source -ine $head -or $receipt.normal_unsigned -ne $true -or $receipt.shipping_features -cne 'cloudsync/webdav-http3' -or $receipt.test_target -cne 'shell_lifetime' -or $receipt.test_profile -cne 'release'){throw 'Exact same-source normal package and integration test receipt required'}
function Pin([string]$Path,[string]$Expected){
 if($Expected -cnotmatch '^[0-9A-Fa-f]{64}$' -or ![IO.Path]::IsPathFullyQualified($Path)){throw 'Exact absolute artifact pin required'}
 $item=Get-Item -LiteralPath $Path -Force
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $item.FullName).Hash -ine $Expected){throw 'Artifact pin mismatch'}
 return $item.FullName
}
$setupPin=Pin $Setup $receipt.setup_sha256
if([IO.Path]::GetFileName($setupPin) -cnotmatch '^CloudSync-Setup-[0-9]+\.[0-9]+\.[0-9]+-x64\.exe$' -or (Get-AuthenticodeSignature -LiteralPath $setupPin).Status -ne 'NotSigned'){throw 'Expected normal unsigned x64 setup'}
$testPin=Pin $IntegrationTestExe $receipt.integration_test_sha256
$install=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$marker='HKLM:\Software\CloudSync\MachineInstallV1'
$data=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$roots='HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
if((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $data) -or @(Get-Process -Name cloudsync,CloudSyncDesktop -ErrorAction SilentlyContinue).Count){throw 'Non-fresh machine; no mutation'}
if((Test-Path -LiteralPath $roots) -and @(Get-ChildItem -LiteralPath $roots|Where-Object PSChildName -like 'CloudSync!*').Count){throw 'Existing CloudSync root; no mutation'}
if(![IO.Path]::IsPathFullyQualified($EvidenceDirectory) -or (Test-Path -LiteralPath $EvidenceDirectory)){throw 'Fresh absolute evidence directory required'}
$ep=Get-Item -LiteralPath (Split-Path -Parent $EvidenceDirectory) -Force
if(!$ep.PSIsContainer -or ($ep.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Evidence parent not ordinary'}
[void](New-Item -ItemType Directory -Path $EvidenceDirectory)
function Invoke-Owned([string]$Exe,[string[]]$Arguments,[string]$Label,[int]$Seconds){
 $stdout=Join-Path $EvidenceDirectory "$Label.stdout";$stderr=Join-Path $EvidenceDirectory "$Label.stderr"
 $child=Start-Process -FilePath $Exe -ArgumentList $Arguments -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
 if(!$child.WaitForExit($Seconds*1000)){throw "$Label did not exit naturally; preserve state"}
 return @{exit=$child.ExitCode;stdout=$stdout}
}
$terminal=[ordered]@{schema=1;source=$head;setup_sha256=$receipt.setup_sha256;integration_test_sha256=$receipt.integration_test_sha256;install_exit=$null;actual_visual_capture=$false;visual_pixels_reviewed=$false;stable_glyphs_only=[bool]$StableGlyphsOnly;staging_removed=$false;census_clear=$false;uninstall_exit=$null;completed=$false}
try{
 $r=Invoke-Owned $setupPin @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/RESTARTEXITCODE=3010','/LANG=english',('/LOG="'+(Join-Path $EvidenceDirectory 'install.log')+'"')) 'install' 300
 $terminal.install_exit=$r.exit
 if($r.exit -ne 0 -or !(Test-Path -LiteralPath $marker)){throw 'Natural installed machine setup not observed'}
 $actual=Get-Item -LiteralPath $install -Force
 if(!$actual.PSIsContainer -or ($actual.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Install path changed'}
 $registered=(Get-ItemProperty -LiteralPath $marker -Name InstallDirectory).InstallDirectory
 if(![IO.Path]::GetFullPath($registered).Equals([IO.Path]::GetFullPath($install),[StringComparison]::OrdinalIgnoreCase)){throw 'Wrong installed directory'}
 $cli=Pin (Join-Path $install 'cloudsync.exe') $receipt.cli_sha256
 $desktop=Pin (Join-Path $install 'CloudSyncDesktop.exe') $receipt.desktop_sha256
 $staged=Join-Path $install ('cs-explorer-a3-fixture-'+[Guid]::NewGuid().ToString('N')+'.exe')
 [IO.File]::Copy($testPin,$staged,$false)
 [void](Pin $staged $receipt.integration_test_sha256)
 # Capture script launches only this uniquely staged same-source integration
 # executable. On timeout/failure preserve exact evidence, no uninstall.
 $control=& "$PSScriptRoot/windows-explorer-a3-capture.ps1" -RunDisposableHosted -ExpectedComputerName $ExpectedComputerName -TestExe $staged -TestSha256 $receipt.integration_test_sha256 -DesktopExe $desktop -DesktopSha256 $receipt.desktop_sha256 -StableGlyphsOnly:$StableGlyphsOnly
 if(@($control).Count -ne 1 -or (Split-Path -Parent $control) -ine $env:RUNNER_TEMP -or (Split-Path -Leaf $control) -cnotmatch '^cs-a3-[0-9a-f]{32}$'){throw 'Wrong visual evidence directory'}
 $terminal.actual_visual_capture=$true;$terminal.control_leaf=Split-Path -Leaf $control
 [void](Pin $staged $receipt.integration_test_sha256);Remove-Item -LiteralPath $staged
 $terminal.staging_removed=!(Test-Path -LiteralPath $staged)
 [void](Pin $cli $receipt.cli_sha256);[void](Pin $desktop $receipt.desktop_sha256)
 $c=Invoke-Owned $cli @('machine-uninstall-census') 'census' 30
 if($c.exit -ne 0){throw 'Machine census failed; no uninstall'}
 $doc=Get-Content -LiteralPath $c.stdout -Raw|ConvertFrom-Json
 if($doc.schema -ne 1 -or $doc.status -cne 'clear' -or $doc.pending_owner_directories -ne 0 -or $doc.shell_registrations -ne 0 -or !$doc.known_processes_idle){throw 'Machine census not clear; no uninstall'}
 $terminal.census_clear=$true
 $uninstall=Get-Item -LiteralPath (Join-Path $install 'unins000.exe') -Force
 if($uninstall.PSIsContainer -or ($uninstall.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Uninstaller not ordinary'}
 $u=Invoke-Owned $uninstall.FullName @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') 'uninstall' 300
 $terminal.uninstall_exit=$u.exit
 if($u.exit -ne 0 -or (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $install)){throw 'Actual uninstall did not verify clean removal'}
 $terminal.completed=$true
}finally{
 $terminal|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'terminal.json') -Encoding utf8
}
