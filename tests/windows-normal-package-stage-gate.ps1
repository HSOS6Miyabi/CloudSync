#requires -Version 7.4
# Pure filesystem fixture; builds only the BLAKE3 tool. No setup compiler, product,
# registry, networking or installation. Retain exact new fixture for diagnosis.
param([Parameter(Mandatory)][string]$FixtureRoot)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../windows/installer/normal-machine-package-stage-guard.ps1"
if(!$IsWindows){throw 'Windows normal package fixture required'}
$root=Get-NormalPackagePath $FixtureRoot
Assert-NormalPackageAbsent $root
[void](New-NormalPackageDirectory $root)
$passed=0
function Need([bool]$Ok,[string]$Label){if(!$Ok){throw $Label};$script:passed++}
function NeedReject([scriptblock]$Action,[string]$Label){try{&$Action}catch{$script:passed++;return};throw "Expected refusal: $Label"}
$build=Join-Path $root 'build';$output=Join-Path $root 'output';$oldStage=Join-Path $build 'installer-stage'
[void](New-NormalPackageDirectory $build);[void](New-NormalPackageDirectory $oldStage)
$sentinel=Join-Path $oldStage 'keep.bin';[IO.File]::WriteAllBytes($sentinel,[byte[]](7,8,9))
$pin=(Get-InstallerBlake3 -Path $sentinel)
NeedReject {Initialize-NormalPackageStage $build $oldStage $output 'CloudSync-Setup-0.1.0-x64.exe'} 'existing stage'
Need ((Get-InstallerBlake3 -Path $sentinel) -ceq $pin -and !(Test-Path -LiteralPath $output)) 'existing stage unchanged'
NeedReject {Resolve-NormalPackageStage $build (Join-Path $root 'installer-stage-elsewhere')} 'outside build'
NeedReject {Resolve-NormalPackageStage $build (Join-Path $build 'Release')} 'non-stage name'
$stage=Resolve-NormalPackageStage $build (Join-Path $build 'installer-stage-repeat1')
NeedReject {Initialize-NormalPackageStage $build $stage (Join-Path $stage 'output') 'CloudSync-Setup-0.1.0-x64.exe'} 'overlap'
Initialize-NormalPackageStage $build $stage $output 'CloudSync-Setup-0.1.0-x64.exe'
Need ((Test-Path -LiteralPath (Join-Path $stage 'crt') -PathType Container) -and (Test-Path -LiteralPath $output -PathType Container)) 'fresh stage'
Need ((Resolve-NormalPackageStage $build '') -ceq $oldStage) 'default unchanged'
$outFile=Join-Path $output 'CloudSync-Setup-0.1.0-x64.exe';[IO.File]::WriteAllBytes($outFile,[byte[]](1,2,3,4))
$outHash=(Get-InstallerBlake3 -Path $outFile)
$stage2=Join-Path $build 'installer-stage-repeat2'
NeedReject {Initialize-NormalPackageStage $build $stage2 $output 'CloudSync-Setup-0.1.0-x64.exe'} 'existing output'
Need (!(Test-Path -LiteralPath $stage2) -and (Get-InstallerBlake3 -Path $outFile) -ceq $outHash) 'output preserved'
$src=Join-Path $root 'source';[void](New-NormalPackageDirectory $src)
$tree=Join-Path $src 'node_modules';[void](New-NormalPackageDirectory $tree)
$paths=@('onnxruntime-node/bin/napi-v6/darwin','onnxruntime-node/bin/napi-v6/linux','onnxruntime-node/bin/napi-v6/win32/x64','onnxruntime-node/bin/napi-v6/win32/arm64','other/darwin','onnxruntime-node/bin/napi-v6/win32/x64-extra')
foreach($relative in $paths){$d=(Ensure-NormalPackageDirectory (Join-Path $tree $relative)).FullName;[IO.File]::WriteAllText((Join-Path $d 'marker.txt'),$relative)}
$sourcePins=@(Get-ChildItem -LiteralPath $tree -File -Recurse|Sort-Object FullName|ForEach-Object {(Get-InstallerBlake3 -Path $_.FullName)})
foreach($arch in 'x64','arm64'){
 $target=Join-Path $stage "tree-$arch";$drop=if($arch -eq 'x64'){'arm64'}else{'x64'}
 Copy-NormalPackageTree $tree $target @('onnxruntime-node/bin/napi-v6/darwin','onnxruntime-node/bin/napi-v6/linux',"onnxruntime-node/bin/napi-v6/win32/$drop")
 foreach($p in @('onnxruntime-node/bin/napi-v6/darwin','onnxruntime-node/bin/napi-v6/linux',"onnxruntime-node/bin/napi-v6/win32/$drop")){Need (!(Test-Path -LiteralPath (Join-Path $target $p))) "exclude $arch $p"}
 foreach($p in @("onnxruntime-node/bin/napi-v6/win32/$arch",'other/darwin','onnxruntime-node/bin/napi-v6/win32/x64-extra')){Need ([IO.File]::ReadAllText((Join-Path (Join-Path $target $p) 'marker.txt')) -ceq $p) "preserve exact $arch $p"}
 NeedReject {Copy-NormalPackageTree $tree $target @()} 'tree destination collision'
}
$after=@(Get-ChildItem -LiteralPath $tree -File -Recurse|Sort-Object FullName|ForEach-Object {(Get-InstallerBlake3 -Path $_.FullName)})
Need (!(Compare-Object $sourcePins $after -CaseSensitive)) 'source untouched'
$f=Join-Path $root 'file.bin';[IO.File]::WriteAllBytes($f,[byte[]](3,0,2));$to=Join-Path $stage 'copied.bin';Copy-NormalPackageFile $f $to
Need (((Get-InstallerBlake3 -Path $f)) -ceq ((Get-InstallerBlake3 -Path $to))) 'exact bytes copied'
NeedReject {Copy-NormalPackageFile $sentinel $to} 'file destination exists'
Need (((Get-InstallerBlake3 -Path $f)) -ceq ((Get-InstallerBlake3 -Path $to))) 'destination not overwritten'
NeedReject {Copy-NormalPackageTree $tree (Join-Path $stage 'bad-exclusion') @('../other')} 'traversal'
NeedReject {Copy-NormalPackageTree $tree (Join-Path $stage 'depth-bound') @() -DepthLimit 2} 'recursion depth bound'
NeedReject {Copy-NormalPackageTree $tree (Join-Path $stage 'entry-bound') @() -EntryLimit 2} 'entry count bound'
NeedReject {Copy-NormalPackageTree $tree (Join-Path $stage 'byte-bound') @() -ByteLimit 1} 'byte bound'
$outside=Join-Path $root 'outside';[void](New-NormalPackageDirectory $outside);$outsideFile=Join-Path $outside 'outside.bin';[IO.File]::WriteAllBytes($outsideFile,[byte[]](8,6,4));$outsideHash=(Get-InstallerBlake3 -Path $outsideFile)
$link=Join-Path $tree 'linked-directory';[void](New-Item -ItemType Junction -Path $link -Target $outside -ErrorAction Stop)
NeedReject {Copy-NormalPackageTree $tree (Join-Path $stage 'linked-copy')} 'reparse source rejected'
Need ((Get-InstallerBlake3 -Path $outsideFile) -ceq $outsideHash) 'linked target unchanged'
NeedReject {Ensure-NormalPackageDirectory $link} 'linked destination rejected'
Need ((Get-InstallerBlake3 -Path $sentinel) -ceq $pin) 'old stage sentinel retained'
Write-Output "PASS $passed synthetic normal package stage assertions; retained $root"
