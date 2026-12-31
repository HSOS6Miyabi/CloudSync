#requires -Version 7.0
[CmdletBinding()]
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'

# Catch both actual calls and references/exports usable through aliases or
# GetProcAddress. Ordinary modern UI (ContentDialog, TaskDialog), shell shortcut
# creation, and Inno /SUPPRESSMSGBOXES are intentionally not prohibited.
$patterns = @(
    '\b(?:__imp_)?MessageBox(?:Ex|Indirect|Timeout|Check)?[AW]?\b',
    '\b(?:AfxMessageBox|ShellMessageBox|SHMessageBoxCheck|WTSSendMessage)[AW]?\b',
    '\b(?:MsgBox|SuppressibleMsgBox|showMessageBox(?:Sync)?)\b',
    '\.\s*Popup\b',
    '\b(?:InvokeMember|GetMethod)\s*\(\s*["'']Popup["'']',
    '\bmsg\.exe\b'
)

$scanner = [regex]::new(($patterns -join '|'), [Text.RegularExpressions.RegexOptions]::IgnoreCase)

function Find-ClassicMessageBoxToken([string]$Line) {
    # Documentation-only full-line comments cannot invoke anything. Do not strip
    # inline comments/strings: dynamic API resolution names often appear quoted.
    if ($Line -match '^\s*(?://|/\*|\*\s|#(?:\s|$)|;|REM\s|::\s)') { return }
    foreach ($match in $scanner.Matches($Line)) {
        $match.Value
    }
}

if ($SelfTest) {
    $positive = @(
        'MessageBoxW(nullptr, L"Error", L"App", 0);',
        'using windows::Win32::UI::WindowsAndMessaging::MessageBoxW;',
        'GetProcAddress(h, "MessageBoxTimeoutW")',
        'let function = MessageBoxIndirectA;',
        'extern "system" fn MessageBoxA();',
        'auto pointer = __imp_MessageBoxW;',
        'AfxMessageBox(L"Error");',
        'WTSSendMessageW(h, session, ...);',
        '[System.Windows.Forms.MessageBox]::Show("Error")',
        '[Windows.MessageBox]::Show("Error")',
        '$ws.Popup("Error")',
        '$ws.InvokeMember("Popup", $args)',
        'MsgBox(Reason, mbError, MB_OK);',
        'SuppressibleMsgBox(Reason, mbError, MB_OK, IDOK);',
        'dialog.showMessageBox(options)',
        'Start-Process msg.exe'
    )
    $negative = @(
        '// MessageBoxW is no longer used.',
        '; MsgBox(Reason, mbError, MB_OK);',
        '# MessageBox API replaced.',
        '$args = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"',
        '$shell = New-Object -ComObject WScript.Shell',
        '$shell.CreateShortcut($path)',
        'Add-Type -AssemblyName System.Windows.Forms',
        '[System.Windows.Forms.Screen]::PrimaryScreen.Bounds',
        'TaskDialogIndirect(&config, &button, nullptr, nullptr);',
        'TaskDialogMsgBox("Modern", ..., MB_OK);',
        'ContentDialog dialog;',
        'Set-Content -LiteralPath $log -Value "A regular error"'
    )
    foreach ($line in $positive) {
        if (@(Find-ClassicMessageBoxToken $line).Count -eq 0) {
            throw "Classic message-box scanner missed positive fixture: $line"
        }
    }
    foreach ($line in $negative) {
        if (@(Find-ClassicMessageBoxToken $line).Count -ne 0) {
            throw "Classic message-box scanner rejected negative fixture: $line"
        }
    }
    Write-Output "Classic message-box scanner self-test passed ($($positive.Count + $negative.Count) cases)."
    return
}

$root = Split-Path -Parent $PSScriptRoot
$extensions = @('.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.inl', '.ipp', '.inc',
    '.rs', '.ps1', '.psm1', '.iss', '.vbs', '.vbe', '.wsf', '.bat', '.cmd', '.cs', '.vb', '.fs',
    '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.java', '.kt', '.py', '.go', '.sh', '.yml', '.yaml')
# Git gives us owned source plus untracked work in progress, not build output or
# installed/vendor binaries. Explicit vendor trees can be tracked nevertheless.
$paths = @(git -C $root -c core.quotePath=false ls-files --cached --others --exclude-standard)
if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate first-party source files using git.' }

$violations = [Collections.Generic.List[object]]::new()
foreach ($relativePath in ($paths | Sort-Object -Unique)) {
    if ($relativePath -eq 'tests/no-classic-messageboxes.ps1') { continue }
    if ($relativePath -match '(?:^|/)(?:node_modules|vendor|vendored|third_party|third-party|\.winapp|target|dist)(?:/|$)') { continue }
    if ([IO.Path]::GetExtension($relativePath) -notin $extensions) { continue }
    $path = Join-Path $root $relativePath
    # Deleted tracked files do not remain part of the candidate source tree.
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    # Most files contain none of these APIs; scan once in .NET before walking
    # lines in PowerShell to keep this check inexpensive on the whole repository.
    $contents = [IO.File]::ReadAllText($path)
    if (-not $scanner.IsMatch($contents)) { continue }
    $lineNumber = 0
    foreach ($line in ($contents -split '\r?\n')) {
        ++$lineNumber
        foreach ($token in @(Find-ClassicMessageBoxToken $line)) {
            $violations.Add([pscustomobject]@{
                Path = $relativePath
                Line = $lineNumber
                Token = $token
            })
        }
    }
}

if ($violations.Count -gt 0) {
    $violations | Format-Table -AutoSize | Out-String | Write-Error
    exit 1
}
Write-Output 'No classic message-box APIs or indirect native message-box references found in first-party source.'

