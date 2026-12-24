# Run only within the single approved build window. The project remains read-only
# to this runner; the standalone synthetic test executable goes to explicit scratch.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Rustc,
    [Parameter(Mandatory=$true)][string]$Scratch
)
$ErrorActionPreference = 'Stop'
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\restic_cached_selection.rs'
$rust = Get-Item -LiteralPath $Rustc -Force
$work = Get-Item -LiteralPath $Scratch -Force
$repo = Get-Item -LiteralPath (Split-Path -Parent $PSScriptRoot) -Force
if ($rust.PSIsContainer -or $rust.Name -ine 'rustc.exe' -or ($rust.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Provide the trusted actual rustc.exe, not a reparse target.'
}
if (-not $work.PSIsContainer -or
    $work.FullName -notmatch '^[A-Za-z]:\\' -or
    $work.FullName -ieq $repo.FullName -or
    $work.FullName.StartsWith($repo.FullName.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Provide an existing local scratch folder outside the project checkout.'
}
for($ancestor=$work;$null -ne $ancestor;$ancestor=$ancestor.Parent){
    if($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Scratch has a reparse ancestor.'}
}
$base = Join-Path $work.FullName ('dot-restic-cache-tree-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$exe = Join-Path $base 'restic_cached_selection_test.exe'
try {
    & $rust.FullName --edition=2021 --test --crate-name cloudsync_restic_cached_selection_test $source -o $exe
    if ($LASTEXITCODE -ne 0) { throw 'Standalone attached-snapshot-directory test failed to compile.' }
    & $exe
    if ($LASTEXITCODE -ne 0) { throw 'Standalone attached-snapshot-directory assertions failed.' }
} finally {
    $check=Get-Item -LiteralPath $base -Force
    if($check.FullName -ine $base -or $check.Parent.FullName -ine $work.FullName -or
        ($check.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Scratch output path changed.'}
    foreach($file in @($exe,(Join-Path $base 'restic_cached_selection_test.pdb'))){
        if(Test-Path -LiteralPath $file){
            $x=Get-Item -LiteralPath $file -Force
            if($x.FullName -ine $file -or $x.PSIsContainer -or ($x.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected test output state.'}
            Remove-Item -LiteralPath $file
        }
    }
    if(@(Get-ChildItem -LiteralPath $base -Force).Count -eq 0){Remove-Item -LiteralPath $base}
}
