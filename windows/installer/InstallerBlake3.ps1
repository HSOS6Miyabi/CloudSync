# Setup pins this adapter before any elevated script loads it.
# Always hash the held stream, without reopening the qualified path.
$script:installerHashTool=[IO.Path]::Combine($PSScriptRoot,'cloudsync-release-hash.exe')
if([IO.Path]::GetFileName($PSScriptRoot) -ceq 'installer' -and [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($PSScriptRoot)) -ceq 'windows'){
    # Only a source checkout may use the host compiler. Setup and uninstall
    # always require their adjacent pinned binary, without fallback.
    . ([IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot,'..\..\scripts\Get-ReleaseBlake3.ps1')))
    $script:installerHashTool=$null
}
function Get-InstallerBlake3 {
    [CmdletBinding(DefaultParameterSetName='Stream')]
    param(
        [Parameter(Mandatory=$true,ParameterSetName='File')][string]$Path,
        [Parameter(Mandatory=$true,ParameterSetName='Stream')][AllowEmptyCollection()][object]$InputObject
    )
    if($null -eq $script:installerHashTool){$script:installerHashTool=Get-ReleaseBlake3Tool}
    $child=New-Object Diagnostics.Process
    $owned=$null
    try {
        if($PSCmdlet.ParameterSetName -eq 'File'){$owned=[IO.File]::OpenRead($Path);$stream=$owned}
        elseif($InputObject -is [byte[]]){$owned=[IO.MemoryStream]::new($InputObject,$false);$stream=$owned}
        elseif($InputObject -is [IO.Stream]){$stream=$InputObject}
        else{throw 'Expected binary stream or byte array'}
        $child.StartInfo.FileName=$script:installerHashTool
        $child.StartInfo.Arguments='--framed-stdin'
        $child.StartInfo.UseShellExecute=$false
        $child.StartInfo.CreateNoWindow=$true
        $child.StartInfo.RedirectStandardInput=$true
        $child.StartInfo.RedirectStandardOutput=$true
        if(!$child.Start()){throw 'BLAKE3 verifier did not start'}
        # .NET Framework can write a BOM when creating StandardInput.
        # Frame the binary payload so a real leading BOM is never stripped.
        $pipe=$child.StandardInput.BaseStream
        try{
            $header=[byte[]](67,83,45,66,51,10)
            $pipe.Write($header,0,$header.Length)
            $stream.CopyTo($pipe)
        }finally{$pipe.Close()}
        $digest=$child.StandardOutput.ReadToEnd()
        $child.WaitForExit()
        if($child.ExitCode -ne 0 -or $digest -cnotmatch '\A[0-9a-f]{64}\r?\n?\z'){throw 'BLAKE3 verification failed'}
        return $digest.TrimEnd().ToUpperInvariant()
    }finally{
        $child.Dispose()
        if($null-ne$owned){$owned.Dispose()}
    }
}

# Legacy mode is selected by an existing v1 manifest/receipt only.
# Never retry a mismatched v2 hash using the legacy algorithm.
function Get-OwnedGenerationHash([string]$Path,[bool]$Legacy){
    if(!$Legacy){return Get-InstallerBlake3 -Path $Path}
    $stream=[IO.File]::OpenRead($Path)
    try{return Get-LegacyInstallerDigest $stream}finally{$stream.Dispose()}
}
function Get-LegacyInstallerDigest([IO.Stream]$Stream){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-','')}
    finally{$sha.Dispose()}
}
function Test-LegacyGeneration([string]$Path){
    if((Get-Item -LiteralPath $Path -Force).Length -gt 65536){throw 'Generation manifest oversized'}
    $header=[IO.File]::ReadAllLines($Path)[0]
    if($header -ceq 'CS-SHELL-GENERATION-1'){return $true}
    if($header -cne 'CS-SHELL-GENERATION-2-BLAKE3'){throw 'Unknown generation manifest schema'}
    return $false
}
