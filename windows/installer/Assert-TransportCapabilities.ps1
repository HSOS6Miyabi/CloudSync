# Read-only capability gate for the exact shipping agent, before staging.
function Assert-ShippingTransportCapabilities([string]$OutputText) {
    if ($OutputText.Length -gt 65536) { throw 'Oversized transport-capabilities output' }
    $data = ConvertFrom-Json -InputObject $OutputText -AsHashtable -NoEnumerate -ErrorAction Stop
    if ($data -isnot [System.Collections.IDictionary]) { throw 'Transport capabilities must be a JSON object' }
    foreach ($key in @('webdav_http2','webdav_http3','webdav_tls_ca')) {
        if (-not $data.Contains($key) -or $data[$key] -isnot [bool] -or -not $data[$key]) {
            throw "Shipping agent lacks $key. Rebuild cloudsync from the repository root with --features cloudsync/webdav-http3 and the repository's .cargo/config.toml flags. Recheck the exact AgentPath."
        }
    }
}

function Assert-ShippingTransportAgent([string]$AgentPath) {
    $resolved = (Resolve-Path -LiteralPath $AgentPath -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw 'Shipping agent must be a file' }
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $resolved
    [void]$start.ArgumentList.Add('transport-capabilities')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $child = [System.Diagnostics.Process]::Start($start)
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(15000)) {
            $child.Kill()
            [void]$child.WaitForExit(5000)
            throw 'Shipping agent capability command timed out'
        }
        if ($child.ExitCode -ne 0 -or $stderr.GetAwaiter().GetResult().Length -ne 0) {
            throw 'Shipping agent capability command failed'
        }
        Assert-ShippingTransportCapabilities ($stdout.GetAwaiter().GetResult())
    } finally {
        $child.Dispose()
    }
    Write-Host 'Release agent transport capabilities: H2, H3, explicit CA'
}
