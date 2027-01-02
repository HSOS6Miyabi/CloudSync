[CmdletBinding()]
param(
    [switch]$SelfTest,
    [switch]$IncludeDeferred
)
$ErrorActionPreference = 'Stop'

# Deferred files overlapping incoming origin/main (fixed in Phase 2 right after merge).
$deferredFiles = @(
    'windows/main.cpp',
    'windows/dual_capacity_view.h',
    'windows/setup_wizard.h'
)

# Canonical shared helper and pure unit-test files excluded from runtime UI checks.
$excludedFiles = @(
    'windows/theme_brushes.h',
    'windows/theme_brush_real_ui_fixture.h'
)

$bareBrushLookupPattern = [regex]::new(
    '(?:\.\s*(?:TryLookup|Lookup)\s*\([^;\r\n]*(?:Brush|Color)\b|\b(?:res|dict|resources|Resources\(\))\s*\.\s*(?:TryLookup|Lookup)\s*\(\s*(?:resKey|box_value\s*\(\s*(?:bgKey|fgKey|resourceKey|key)\s*\)))',
    [Text.RegularExpressions.RegexOptions]::None
)

$matchedThemeDictGuard = [regex]::new(
    '\b(?:themeDict|td)\s*\.\s*TryLookup\s*\(',
    [Text.RegularExpressions.RegexOptions]::None
)

$hardcodedColorPattern = [regex]::new(
    '(?:\bColorHelper::FromArgb\s*\(|\bColors::[A-Za-z0-9_]+\b|\bSolidColorBrush\s*\(|\bColor\s*\{)',
    [Text.RegularExpressions.RegexOptions]::None
)

$themeGuardPattern = [regex]::new(
    '(?:ElementTheme::(?:Dark|Light)|\bdark\s*\?|\bdarkFallback\b|\blightFallback\b|\beffective\s*==|\btheme\s*==|\brootTheme\s*==)',
    [Text.RegularExpressions.RegexOptions]::None
)

$transparentOnlyPattern = [regex]::new(
    '\b(?:Color\s*\{\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\}|ColorHelper::FromArgb\s*\(\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\)|Colors::Transparent\b)',
    [Text.RegularExpressions.RegexOptions]::None
)

function Test-WindowsThemeColorLine([string]$Line) {
    $trimmed = $Line.Trim()
    if ($trimmed.Length -eq 0) { return @() }
    if ($trimmed -match '^(?://|/\*|\*)') { return @() }

    $hits = [Collections.Generic.List[object]]::new()

    if ($bareBrushLookupPattern.IsMatch($Line) -and -not $matchedThemeDictGuard.IsMatch($Line)) {
        $m = $bareBrushLookupPattern.Match($Line)
        $hits.Add([pscustomobject]@{
            Rule  = 'BareThemeUnawareLookup'
            Token = $m.Value.Trim()
        })
    }

    if ($hardcodedColorPattern.IsMatch($Line)) {
        if (-not $themeGuardPattern.IsMatch($Line) -and -not $transparentOnlyPattern.IsMatch($Line)) {
            # Ignore function signatures / declarations / type aliases (e.g., SolidColorBrush const& fallback)
            if ($trimmed -notmatch '^(?:static\s+|inline\s+|virtual\s+)?(?:winrt::)?(?:Microsoft::UI::Xaml::Media::)?SolidColorBrush\b.*(?:const&|fallback\)|\(\s*uint8_t\b)' -and
                $trimmed -notmatch 'lookup_theme_brush\s*\(') {
                $m = $hardcodedColorPattern.Match($Line)
                $hits.Add([pscustomobject]@{
                    Rule  = 'HardcodedUnguardedColor'
                    Token = $m.Value.Trim()
                })
            }
        }
    }

    return $hits
}

if ($SelfTest) {
    $positive = @(
        'if (auto found = app.Resources().TryLookup(box_value(L"CardBackgroundFillColorDefaultBrush"))) {}',
        'if (auto found = app.Resources().TryLookup(box_value(L"TextFillColorSecondaryBrush"))) {}',
        'if (auto found = dict.TryLookup(resKey)) { return b; }',
        'if (auto bg = res.TryLookup(box_value(bgKey)).try_as<Brush>()) pill.Background(bg);',
        'card.Background(SolidColorBrush(ColorHelper::FromArgb(255, 240, 240, 240)));',
        'label.Foreground(SolidColorBrush(Colors::Black()));',
        'headerCard.Background(SolidColorBrush(Color{255, 255, 255, 255}));'
    )
    $negative = @(
        '// app.Resources().TryLookup(box_value(L"CardBackgroundFillColorDefaultBrush")) is banned',
        'if (auto found = themeDict.TryLookup(resKey)) { return b; }',
        'if (auto foundTheme = td.TryLookup(themeKey)) {}',
        'if (auto found = app.Resources().TryLookup(box_value(L"AccentButtonStyle"))) {}',
        'if (auto obj = json.Lookup(L"report")) {}',
        'card.Background(theme_brushes::card_background_brush(theme));',
        'return SolidColorBrush(theme == ElementTheme::Dark ? darkFallback : lightFallback);',
        'btn.Background(SolidColorBrush(Colors::Transparent()));'
    )
    foreach ($line in $positive) {
        if (@(Test-WindowsThemeColorLine $line).Count -eq 0) {
            throw "windows-theme-colors scanner missed positive fixture: $line"
        }
    }
    foreach ($line in $negative) {
        if (@(Test-WindowsThemeColorLine $line).Count -ne 0) {
            throw "windows-theme-colors scanner rejected negative fixture: $line"
        }
    }
    Write-Output "windows-theme-colors scanner self-test passed ($($positive.Count + $negative.Count) cases)."
    return
}

$root = Split-Path -Parent $PSScriptRoot
$paths = @(git -C $root -c core.quotePath=false ls-files --cached --others --exclude-standard -- windows/)
if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate windows/ source files using git.' }

$activeViolations = [Collections.Generic.List[object]]::new()
$deferredViolations = [Collections.Generic.List[object]]::new()

foreach ($relativePath in ($paths | Sort-Object -Unique)) {
    $norm = $relativePath -replace '\\', '/'
    if ($norm -notmatch '\.(?:h|hpp|cpp|cc|cxx|inl|inc)$') { continue }
    if ($norm -match '_test\.cpp$') { continue }
    if ($norm -in $excludedFiles) { continue }
    $fullPath = Join-Path $root $relativePath
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { continue }

    $isDeferred = ($norm -in $deferredFiles)
    $lineNumber = 0
    foreach ($line in [IO.File]::ReadLines($fullPath)) {
        ++$lineNumber
        foreach ($hit in @(Test-WindowsThemeColorLine $line)) {
            $entry = [pscustomobject]@{
                Path  = $norm
                Line  = $lineNumber
                Rule  = $hit.Rule
                Token = $hit.Token
            }
            if ($isDeferred -and -not $IncludeDeferred) {
                $deferredViolations.Add($entry)
            } else {
                $activeViolations.Add($entry)
            }
        }
    }
}

if ($deferredViolations.Count -gt 0) {
    Write-Output "Deferred Phase-2 hits ($($deferredViolations.Count) in origin/main-overlapping files; pass -IncludeDeferred to enforce):"
    $deferredViolations | Format-Table -AutoSize | Out-String | Write-Output
}

if ($activeViolations.Count -gt 0) {
    $activeViolations | Format-Table -AutoSize | Out-String | Write-Error
    exit 1
}

if ($IncludeDeferred) {
    Write-Output 'All windows/ UI files passed theme-brush and color guards (including Phase-2 files).'
} else {
    Write-Output 'All Phase-1 windows/ UI files passed theme-brush and color guards.'
}
