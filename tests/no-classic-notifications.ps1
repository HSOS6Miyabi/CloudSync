#requires -Version 7.0
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$sourceRoots = @('windows', 'native', 'src') | ForEach-Object { Join-Path $root $_ }
$extensions = @('.c', '.cc', '.cpp', '.h', '.hh', '.hpp', '.inl', '.ipp', '.rs')
$patterns = @(
    '\bNIF_INFO\b',
    '\bNIIF_[A-Z0-9_]+\b',
    '\bNIN_BALLOON[A-Z0-9_]*\b',
    '\bShowBalloonTip\b',
    '\bszInfo(?:Title)?\b'
)

$violations = [Collections.Generic.List[object]]::new()
foreach ($sourceRoot in $sourceRoots) {
    if (-not (Test-Path -LiteralPath $sourceRoot -PathType Container)) { continue }
    foreach ($file in Get-ChildItem -LiteralPath $sourceRoot -File -Recurse -ErrorAction Stop) {
        if ($file.Extension -notin $extensions) { continue }
        $lineNumber = 0
        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
            ++$lineNumber
            foreach ($pattern in $patterns) {
                foreach ($match in [regex]::Matches($line, $pattern)) {
                    $violations.Add([pscustomobject]@{
                        Path = [IO.Path]::GetRelativePath($root, $file.FullName)
                        Line = $lineNumber
                        Token = $match.Value
                    })
                }
            }
        }
    }
}

if ($violations.Count -gt 0) {
    $violations | Format-Table -AutoSize | Out-String | Write-Error
    exit 1
}

Write-Output 'No classic notification balloon API or NOTIFYICONDATA info fields found.'
