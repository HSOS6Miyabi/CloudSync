# Never run code from an artifact to verify that artifact. Use the checked-out
# helper built for this host, even when packaging a different CPU architecture.
function Get-ReleaseBlake3Tool {
    param([ValidateSet('x64','arm64')][string]$Architecture)
    $manifest = Join-Path $PSScriptRoot 'release-hash/Cargo.toml'
    $target = Join-Path $PSScriptRoot '../target/release-hash-host'
    $options = @('build','--quiet','--release','--locked','--manifest-path',$manifest,'--target-dir',$target,'--message-format=json')
    if ($Architecture) {
        $triple = if ($Architecture -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
        # The preflight verifier runs before app-local VC runtimes exist.
        $options += @('--target',$triple,'--config',"target.$triple.rustflags=['-C','target-feature=+crt-static']")
    }
    $records = & cargo @options
    if ($LASTEXITCODE -ne 0) { throw 'Release BLAKE3 tool build failed' }
    $exe = @($records | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object {
        $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'cloudsync-release-hash' -and $_.executable
    })
    if ($exe.Count -ne 1) { throw 'Expected exactly one release BLAKE3 utility' }
    return (Get-Item -LiteralPath $exe[0].executable -ErrorAction Stop).FullName
}

function Get-ReleaseBlake3 {
    param([Parameter(Mandatory)][string]$LiteralPath)
    $inputFile = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    if ($inputFile.PSIsContainer -or ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an ordinary release file'
    }
    $tool = Get-ReleaseBlake3Tool
    $digest = & $tool $inputFile.FullName
    if ($LASTEXITCODE -ne 0 -or $digest -isnot [string] -or $digest -cnotmatch '^[a-f0-9]{64}$') {
        throw 'Release BLAKE3 calculation failed'
    }
    return $digest
}
