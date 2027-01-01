[CmdletBinding()]
param(
    [ValidateSet('compile', 'test', 'clean', 'examples', 'live-smoke')]
    [string]$Task = 'test',
    [string]$CookieFile = $env:WPS365_COOKIE_FILE,
    [string]$SessionFile = '',
    [long]$GroupId = 0,
    [switch]$WithDownload,
    [switch]$WithHistory
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$build = Join-Path $root 'build'
$classes = Join-Path $build 'classes'
$testClasses = Join-Path $build 'test-classes'
$exampleClasses = Join-Path $build 'example-classes'
$blake3Jar = Join-Path $root 'lib\commons-codec-1.23.0.jar'
if (-not (Test-Path -LiteralPath $blake3Jar)) { throw "Missing pinned BLAKE3 dependency: $blake3Jar" }

function Invoke-Javac([string[]]$Files, [string]$Destination, [string]$Classpath = '') {
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $argsList = @('--release', '17', '-encoding', 'UTF-8')
    if ($Classpath) { $argsList += @('-cp', $Classpath) }
    $argsList += @('-d', $Destination)
    $argsList += $Files
    & javac @argsList
    if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }
}

function Build-Main {
    $files = @(Get-ChildItem -Recurse -File (Join-Path $root 'src\main\java') -Filter '*.java' | ForEach-Object FullName)
    if ($files.Count -eq 0) { throw 'No main Java sources found' }
    Invoke-Javac -Files $files -Destination $classes -Classpath $blake3Jar
    Copy-Item -Path (Join-Path $root 'src\main\resources\*') -Destination $classes -Recurse -Force
    Write-Host "Compiled $($files.Count) main sources (--release 17) -> build/classes"
}

function Build-Tests {
    $files = @(Get-ChildItem -Recurse -File (Join-Path $root 'src\test\java') -Filter '*.java' | ForEach-Object FullName)
    $cp = $classes + [System.IO.Path]::PathSeparator + $blake3Jar
    Invoke-Javac -Files $files -Destination $testClasses -Classpath $cp
    Write-Host "Compiled $($files.Count) test sources -> build/test-classes"
}

function Build-Examples {
    $files = @(Get-ChildItem -Recurse -File (Join-Path $root 'examples') -Filter '*.java' | ForEach-Object FullName)
    $cp = $classes + [System.IO.Path]::PathSeparator + $blake3Jar
    Invoke-Javac -Files $files -Destination $exampleClasses -Classpath $cp
    Write-Host "Compiled $($files.Count) examples -> build/example-classes"
}

switch ($Task) {
    'clean' {
        $resolved = [System.IO.Path]::GetFullPath($build)
        $expected = [System.IO.Path]::GetFullPath((Join-Path $root 'build'))
        if ($resolved -ne $expected) { throw "Refusing to clean unexpected path: $resolved" }
        if (Test-Path -LiteralPath $build) { Remove-Item -LiteralPath $build -Recurse -Force }
        Write-Host 'Cleaned build/'
    }
    'compile' {
        Build-Main
    }
    'examples' {
        Build-Main
        Build-Examples
    }
    'test' {
        if (Test-Path -LiteralPath $classes) { Remove-Item -LiteralPath $classes -Recurse -Force }
        if (Test-Path -LiteralPath $testClasses) { Remove-Item -LiteralPath $testClasses -Recurse -Force }
        Build-Main
        Build-Tests
        $cp = $classes + [System.IO.Path]::PathSeparator + $testClasses + [System.IO.Path]::PathSeparator + $blake3Jar
        & java '-Dfile.encoding=UTF-8' "-Dcloudsync.java.root=$root" -cp $cp com.cloudsync.wps.AllTests
        $code = $LASTEXITCODE
        if ($code -ne 0) { throw "Test suite failed with exit code $code" }
        Write-Host 'Test suite passed.'
    }
    'live-smoke' {
        Build-Main
        $cookie = $CookieFile
        if (-not $cookie -and $env:WPS365_COOKIE) {
            # The CLI reads WPS365_COOKIE itself; no cookie is echoed here.
            $cookie = ''
        }
        $campusSet = (($env:CAMPUS_USERNAME -and $env:CAMPUS_PASSWORD -and $env:TOTP_SECRET) -or
                      ($env:NWAFU_USERNAME -and $env:NWAFU_PASSWORD -and $env:NWAFU_TOTP_SECRET))
        $emailSet = ($env:WPS_EMAIL -and $env:WPS_PASSWORD)
        if (-not $cookie -and -not $env:WPS365_COOKIE -and -not $campusSet -and -not $emailSet) {
            throw 'Set WPS365_COOKIE_FILE/-CookieFile or WPS365_COOKIE, or WPS_EMAIL/WPS_PASSWORD, or CAMPUS_USERNAME/CAMPUS_PASSWORD/TOTP_SECRET. Do not commit secrets.'
        }
        $cliArgs = @()
        if ($cookie) { $cliArgs += @('--cookie-file', $cookie) }
        if ($SessionFile) { $cliArgs += @('--session-file', $SessionFile) }
        if ($GroupId -gt 0) { $cliArgs += @('--group-id', "$GroupId") }
        if ($WithDownload) { $cliArgs += '--with-download' }
        if ($WithHistory) { $cliArgs += '--with-history' }
        $cp = $classes + [System.IO.Path]::PathSeparator + $blake3Jar
        & java '-Dfile.encoding=UTF-8' -cp $cp com.cloudsync.wps.cli.Wps365LiveSmoke @cliArgs
        $code = $LASTEXITCODE
        if ($code -ne 0) { throw "Live smoke failed with exit code $code" }
    }
}
