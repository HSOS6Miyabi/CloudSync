#requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidateSet('Debug', 'Release')][string]$Configuration
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) { throw 'This routing check requires Windows.' }
$binary = Get-Item -LiteralPath $Executable
if ($binary.PSIsContainer -or $binary.Extension -ine '.exe') {
    throw 'Executable must name a Windows .exe file.'
}

function Invoke-GuiCommand([string]$Case, [string[]]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new($binary.FullName)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }

    $child = [Diagnostics.Process]::Start($start)
    try {
        $child.StandardInput.Close()
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(15000)) {
            throw "$Case timed out (PID $($child.Id)); process was left running. Inspect it before retrying."
        }
        $null = $stdout.GetAwaiter().GetResult()
        $null = $stderr.GetAwaiter().GetResult()
        return $child.ExitCode
    }
    finally {
        $child.Dispose()
    }
}

function Assert-ExitCode([string]$Case, [string[]]$Arguments, [int]$Expected) {
    $actual = Invoke-GuiCommand $Case $Arguments
    if ($actual -ne $Expected) {
        throw "$Case returned $actual; expected $Expected."
    }
    Write-Output "PASS $Case ($actual)"
}

$profile = 'cs-probe-' + [guid]::NewGuid().ToString('N')
$folder = 'CloudSync-Acceptance-' + [guid]::NewGuid().ToString('N')
$largeProbe = @('--profile', $profile, '--wps-probe-folder', $folder, 'sync-large')
$validProbe = @('--profile', $profile, '--wps-probe-folder', $folder, 'check')

# SDK connection tests use a 16-character lowercase hexadecimal nonce.
Assert-ExitCode 'status without configuration' @('--profile', $profile, '--wps-test-status', 'cloudsync-connection-test-0123456789abcdef.txt') 65
foreach ($nonce in '0123456789abcde','0123456789abcdef0000','0123456789abcdeg','0123456789abcdeF') {
    Assert-ExitCode 'invalid status nonce' @('--profile', $profile, '--wps-test-status', "cloudsync-connection-test-$nonce.txt") 64
}
$space = @('--profile', $profile, '--wps-probe-space', $folder, 'write-direct')
Assert-ExitCode 'explicit space probe without configuration' $space $(if ($Configuration -eq 'Release') {64} else {65})
$malformed = @(
    @{ Name = 'space probe requires a random child'; Args = @('--profile', $profile, '--wps-probe-space', 'CloudSync-Other', 'write-direct') },
    @{ Name = 'large non-acceptance scope'; Args = @('--profile', $profile, '--wps-probe-folder', 'CloudSync-Other', 'sync-large') },
    @{ Name = 'large nonhex suffix'; Args = @('--profile', $profile, '--wps-probe-folder', ($folder.Substring(0,$folder.Length-1) + 'x'), 'sync-large') },
    @{ Name = 'large extra switch'; Args = $largeProbe + @('--background') },
    @{ Name = 'probe missing mode'; Args = @('--profile', $profile, '--wps-probe-folder', $folder) },
    @{ Name = 'probe extra arguments'; Args = @('--profile', $profile, '--wps-probe-folder', $folder, 'check', 'extra') },
    @{ Name = 'probe invalid folder'; Args = @('--profile', $profile, '--wps-probe-folder', 'Invalid_Folder', 'check') },
    @{ Name = 'probe invalid sync scope'; Args = @('--profile', $profile, '--wps-probe-folder', 'CloudSync-Other', 'sync-placeholder') },
    @{ Name = 'profile contains switch'; Args = @('--profile', '--background', '--wps-readonly-test') },
    @{ Name = 'probe invalid mode'; Args = @('--profile', $profile, '--wps-probe-folder', $folder, 'unknown') },
    @{ Name = 'status missing name'; Args = @('--profile', $profile, '--wps-test-status') },
    @{ Name = 'status extra arguments'; Args = @('--profile', $profile, '--wps-test-status', 'bad-name', 'extra') },
    @{ Name = 'status invalid name'; Args = @('--profile', $profile, '--wps-test-status', 'invalid-name') },
    @{ Name = 'readonly extra arguments'; Args = @('--profile', $profile, '--wps-readonly-test', 'extra') },
    @{ Name = 'readonly missing profile'; Args = @('--wps-readonly-test') }
)
foreach ($case in $malformed) {
    Assert-ExitCode $case.Name $case.Args 64
}

if ($Configuration -eq 'Release') {
    # The syntax is valid, but the probe route is Debug-only.
    Assert-ExitCode 'release rejects valid probe syntax' $validProbe 64
    Assert-ExitCode 'release rejects large probe' $largeProbe 64
}
else {
    # A random profile has no storage configuration, so this exits before any WPS work.
    Assert-ExitCode 'debug valid probe without configuration' $validProbe 65
    Assert-ExitCode 'debug large probe without configuration' $largeProbe 65
}
