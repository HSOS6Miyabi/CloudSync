#requires -Version 7.4
# pwsh -NoProfile -File tests/workspace-retire-idle.ps1 -Cli target/release/cloudsync.exe
# Exit 77 means the production idle gate blocked the test. Retain the private
# synthetic fixture for inspection on all outcomes. Never stop another process.
param([Parameter(Mandatory)][string]$Cli, [switch]$VerifyRenameOnly, [switch]$VerifyUnstarted, [switch]$VerifyUnstartedRegistration)
. (Join-Path $PSScriptRoot '../windows/installer/InstallerBlake3.ps1')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-FixtureCli([string[]]$Arguments, [hashtable]$ExtraEnv = $null) {
    $start = [Diagnostics.ProcessStartInfo]::new($binary.FullName)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = $scope
    $start.RedirectStandardOutput = $start.RedirectStandardError = $start.RedirectStandardInput = $true
    $start.Environment.Clear()
    $start.Environment['CLOUDSYNC_USN_ACCESS'] = 'off'
    foreach ($key in 'SystemRoot','WINDIR','COMSPEC','SystemDrive','ProgramFiles','ProgramFiles(x86)','ProgramW6432','OS','PROCESSOR_ARCHITECTURE') {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { $start.Environment[$key] = $value }
    }
    foreach ($key in 'TEMP','TMP','HOME','USERPROFILE') { $start.Environment[$key] = $scope }
    foreach ($key in 'LOCALAPPDATA','APPDATA') { $start.Environment[$key] = $app }
    if ($null -ne $ExtraEnv) {
        foreach ($k in $ExtraEnv.Keys) { $start.Environment[$k] = [string]$ExtraEnv[$k] }
    }
    foreach ($arg in $Arguments) { $start.ArgumentList.Add($arg) }
    # Keep native streams and independent start/terminal evidence even when a
    # later assertion fails. The fixture never logs real account credentials.
    $stem = Join-Path $scope ('cli-' + [guid]::NewGuid().ToString('N'))
    $outPath = "$stem.stdout"
    $errPath = "$stem.stderr"
    $outFile = [IO.File]::Open($outPath,'CreateNew','Write','Read')
    try {
        $errFile = [IO.File]::Open($errPath,'CreateNew','Write','Read')
        try {
            $child = [Diagnostics.Process]::Start($start)
            try {
                $child.StandardInput.Close()
                $stdout = $child.StandardOutput.BaseStream.CopyToAsync($outFile)
                $stderr = $child.StandardError.BaseStream.CopyToAsync($errFile)
                $started = @{ pid=$child.Id; birthUtc=$child.StartTime.ToUniversalTime().ToString('o'); command=$Arguments[0]; stage=$stage }
                try {
                    [IO.File]::WriteAllText("$stem.start.json",($started | ConvertTo-Json -Compress))
                } finally {
                    # Never force or retry a child if writing its receipt fails.
                    $child.WaitForExit()
                    [void]$stdout.GetAwaiter().GetResult()
                    [void]$stderr.GetAwaiter().GetResult()
                }
                $outFile.Flush($true); $errFile.Flush($true)
                $outBytes=$outFile.Length; $errBytes=$errFile.Length
                $outFile.Dispose(); $errFile.Dispose()
                $code=$child.ExitCode
                $terminal=@{ pid=$child.Id; birthUtc=$started.birthUtc; exitCode=$code; observedUtc=[DateTime]::UtcNow.ToString('o'); stdoutBlake3=(Get-InstallerBlake3 -Path $outPath); stderrBlake3=(Get-InstallerBlake3 -Path $errPath); stdoutBytes=$outBytes; stderrBytes=$errBytes }
                [IO.File]::WriteAllText("$stem.terminal.json",($terminal | ConvertTo-Json -Compress))
                $utf8=[Text.UTF8Encoding]::new($false,$true)
                return @{ Code=$code; Out=[IO.File]::ReadAllText($outPath,$utf8); Err=[IO.File]::ReadAllText($errPath,$utf8) }
            } finally { $child.Dispose() }
        } finally { $errFile.Dispose() }
    } finally { $outFile.Dispose() }
}

function Assert-FixtureStatus([string]$Expected) {
    $result = Invoke-FixtureCli @('workspace-retirement-status','--profile',$id)
    if ($result.Code -ne 0) { throw 'status' }
    $json = $result.Out | ConvertFrom-Json
    if ($json.schema -ne 1 -or $json.profile -cne $id -or $json.status -cne $Expected) { throw 'status' }
}

function Assert-FixturePreserved {
    foreach ($path in $hashes.Keys) {
        if ((Get-InstallerBlake3 -Path $path) -ne $hashes[$path]) { throw 'changed' }
    }
}

$stage = 'setup'
try {
    $binary = Get-Item -LiteralPath $Cli
    if (!$IsWindows -or $binary.Name -ine 'cloudsync.exe' -or $binary.PSIsContainer -or
        ($binary.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'CLI' }
    $id = 'idle-' + [guid]::NewGuid().ToString('N')
    $base = [Environment]::GetFolderPath('LocalApplicationData')
    if ($base -notmatch '^[a-zA-Z]:\\' -or [IO.DriveInfo]::new($base).DriveType -ne 'Fixed') { throw 'base' }
    for ($dir = [IO.DirectoryInfo]::new($base); $null -ne $dir; $dir = $dir.Parent) {
        if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'redirected' }
    }
    $scope = Join-Path $base $id
    if (Test-Path -LiteralPath $scope) { throw 'collision' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($scope),$acl)
    Write-Output "Fixture $scope"
    $app = Join-Path $scope 'app'
    $root = Join-Path $scope 'root'
    $state = Join-Path $scope 'state'
    $peer = Join-Path $scope 'peer'
    foreach ($path in $app,$root,$peer) { $null = New-Item -ItemType Directory -Path $path }
    $config = Join-Path $scope 'storage.json'
    [IO.File]::WriteAllText($config,(@{backend='local';processor_family='cloudsync';options=@{root=$peer}} | ConvertTo-Json))
    $localFile = Join-Path $root 'proof.txt'
    $peerFile = Join-Path $peer 'files/proof.txt'
    $index = Join-Path $state 'direct.db'
    [IO.File]::WriteAllText($localFile,'Synthetic Direct retirement proof')
    $digest = (Get-InstallerBlake3 -Path $localFile)

    if ($VerifyUnstarted -or $VerifyUnstartedRegistration) {
        if ($VerifyRenameOnly) { throw 'select one fixture mode' }
        $hashes = @{ $localFile = $digest }
        $registry = Join-Path $app 'CloudSync/Workspaces'
        function Assert-PreflightUnchanged {
            Assert-FixturePreserved
            if (@(Get-ChildItem -LiteralPath $root -Force).Count -ne 1 -or
                (Test-Path -LiteralPath $state) -or
                (Test-Path -LiteralPath $registry) -or
                @(Get-ChildItem -LiteralPath $app -Force).Count -ne 0 -or
                @(Get-ChildItem -LiteralPath $peer -Force).Count -ne 0) { throw 'malformed startup changed the fixture' }
        }


        # The sterile child has no token. Validating connection options now
        # precedes desktop admission and registration. A rejected request must
        # not reserve the workspace or create either index or workspace locks.
        # The real pre-open registration/detach/retirement contract remains
        # independently covered by the Registry::register positive Rust case:
        # unstarted_native_and_wps_pairs_retire_with_empty_or_marker_only_index.
        $stage = 'unstarted-invalid-preflight'
        $native = @('client','--desktop-profile',$id,'--root',$root,'--state',$state,
            '--server','http://127.0.0.1:1','--cloud-files','--once')
        $startup = Invoke-FixtureCli $native
        if ($startup.Code -ne 1 -or !$startup.Err.Contains('CLOUDSYNC_TOKEN is required')) { throw 'startup' }
        Assert-PreflightUnchanged
        Assert-FixtureStatus 'unregistered'
        Assert-PreflightUnchanged
        Write-Output 'PASS rejected Native preflight is unregistered; local file unchanged; no registry, index or workspace metadata'
        if (!$VerifyUnstartedRegistration) { exit 0 }
        $record = Join-Path $app "CloudSync/Workspaces/$id.json"
        function Assert-UnstartedLayout {
            Assert-FixturePreserved
            if (@(Get-ChildItem -LiteralPath $root -Force).Count -ne 1 -or
                !(Test-Path -LiteralPath $state -PathType Container) -or
                @(Get-ChildItem -LiteralPath $state -Force).Count -ne 0) { throw 'unexpected metadata' }
        }
        function Assert-UnstartedActive([bool]$Cloud) {
            Assert-FixtureStatus 'active'
            $binding = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
            if ($binding.profile -cne $id -or $binding.mode -cne 'native' -or
                $binding.cloud -isnot [bool] -or $binding.cloud -ne $Cloud -or
                $binding.root -notin @($root,"\\?\$root") -or
                $binding.state -notin @($state,"\\?\$state")) { throw 'binding' }
            Assert-UnstartedLayout
        }

        # Exercise an unstarted registration (registry record + empty external
        # state written before Workspace::open can create .cloudsync-work/locks).
        $stage = 'unstarted-register'
        $tokenEnv = @{ CLOUDSYNC_TOKEN = 'synthetic-test-token' }
        $rootInfo = [IO.DirectoryInfo]::new($root)
        $savedAcl = [IO.FileSystemAclExtensions]::GetAccessControl($rootInfo)
        $denyRule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.WindowsIdentity]::GetCurrent().User,
            [Security.AccessControl.FileSystemRights]::CreateDirectories,
            [Security.AccessControl.InheritanceFlags]::None,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Deny)
        $blockedAcl = [IO.FileSystemAclExtensions]::GetAccessControl($rootInfo)
        $blockedAcl.AddAccessRule($denyRule)
        [IO.FileSystemAclExtensions]::SetAccessControl($rootInfo, $blockedAcl)
        try {
            $startup = Invoke-FixtureCli $native $tokenEnv
        } finally {
            [IO.FileSystemAclExtensions]::SetAccessControl($rootInfo, $savedAcl)
        }
        if ($startup.Code -eq 0) { throw 'startup unexpectedly succeeded' }
        Assert-UnstartedActive $true

        $stage = 'unstarted-detach'
        $detach = Invoke-FixtureCli @('detach','--desktop-profile',$id,'--root',$root)
        if ($detach.Code -ne 0 -or $detach.Out.Trim() -cne 'DETACH OK') { throw 'detach' }
        Assert-UnstartedActive $false
        $original = (Get-InstallerBlake3 -Path $record)

        $stage = 'unstarted-retire'
        $retire = Invoke-FixtureCli @('workspace-retire','--profile',$id,'--root',$root,'--state',$state)
        if ($retire.Code -ne 0) {
            if ($retire.Err -notmatch 'agent or drive helper is active' -or $retire.Err -notmatch '0x800700AA') { throw 'retire' }
            Assert-UnstartedActive $false
            if ((Get-InstallerBlake3 -Path $record) -ne $original) { throw 'registration' }
            Write-Output 'SKIP unstarted retirement busy; active detached registration and local file preserved'
            exit 77
        }
        $receipt = $retire.Out | ConvertFrom-Json
        if ($receipt.schema -ne 1 -or $receipt.profile -cne $id -or $receipt.status -cne 'retired' -or
            $true -ne $receipt.local_files_preserved -or $false -ne $receipt.remote_mutations) { throw 'receipt' }
        Assert-FixtureStatus 'retired'
        Assert-UnstartedLayout

        $stage = 'unstarted-reconnect'
        $retry = Invoke-FixtureCli $native $tokenEnv
        if ($retry.Code -eq 0 -or !$retry.Err.Contains('workspace is retired or cleanup pending')) { throw 'admission' }
        Assert-FixtureStatus 'retired'
        Assert-UnstartedLayout
        Write-Output 'PASS unstarted native workspace detached and retired; local file preserved without metadata; reconnect rejected'

        exit 0
    }

    $stage = 'register'
    $direct = @('direct','--desktop-profile',$id,'--root',$root,'--state',$state,'--storage',$config,'--once')
    # Direct uses ordinary files. Natural --once exit releases its desktop lease.
    if ((Invoke-FixtureCli ($direct + '--initialize')).Code -ne 0) { throw 'sync' }
    Assert-FixtureStatus 'active'
    $record = Join-Path $app "CloudSync/Workspaces/$id.json"
    $original = (Get-InstallerBlake3 -Path $record)
    if ((Get-Item -LiteralPath $index).Length -le 0) { throw 'index' }
    $hashes = @{ $localFile = $digest; $peerFile = $digest; $index = (Get-InstallerBlake3 -Path $index) }
    Assert-FixturePreserved

    if ($VerifyRenameOnly) {
        # Separate fixture mode. Renaming an idle synthetic tree is independent
        # of the machine-wide retirement gate and does not count as retirement.
        $stage = 'renamed-binding'
        $movedRoot = Join-Path $scope 'moved-root'
        $movedState = Join-Path $scope 'moved-index'
        [IO.Directory]::Move($root, $movedRoot)
        [IO.Directory]::Move($state, $movedState)
        $hashes = @{
            (Join-Path $movedRoot 'proof.txt') = $digest
            (Join-Path $movedState 'direct.db') = $hashes[$index]
            $peerFile = $digest
            $record = $original
        }
        # Same-profile retries must not adopt an empty directory, including
        # when the retained index itself has moved. No cleanup before checks.
        $alternateRoot = Join-Path $scope 'alternate-root'
        foreach ($candidate in $root,$alternateRoot) {
            $null = New-Item -ItemType Directory -Path $candidate
            $check = Invoke-FixtureCli @('workspace-check-reconnect','--profile',$id,
                '--root',$candidate,'--state',$movedState)
            if ($check.Code -eq 0 -or !$check.Err.Contains('workspace or index identity changed')) { throw 'reconnect preflight' }
            $retry = Invoke-FixtureCli @('direct','--desktop-profile',$id,'--root',$candidate,
                '--state',$movedState,'--storage',$config,'--once','--delete-remote')
            if ($retry.Code -eq 0 -or $retry.Err -notmatch 'DIRECT-STARTUP 1 index INDEX_UNVERIFIED' -or
                !$retry.Err.Contains('workspace or index identity changed')) { throw 'reconnect registration' }
            if (@(Get-ChildItem -LiteralPath $candidate -Force).Count -ne 0) { throw 'replacement changed' }
            Assert-FixtureStatus 'active'
            Assert-FixturePreserved
        }
        $check = Invoke-FixtureCli @('workspace-check-reconnect','--profile',$id,
            '--root',$movedRoot,'--state',$movedState)
        if ($check.Code -ne 0 -or $check.Out -cne 'workspace-reconnect-ok-v1') { throw 'moved pair refused' }
        Assert-FixturePreserved
        $childRoot = Join-Path $movedRoot 'subfolder'
        $freshRoot = Join-Path $scope 'unrelated'
        foreach ($dir in $childRoot,$freshRoot) { $null = New-Item -ItemType Directory -Path $dir }
        $newIndex = Join-Path $scope 'new-index'
        $insideIndex = Join-Path $movedState 'unexpected'
        $other = 'other-' + [guid]::NewGuid().ToString('N')
        foreach ($pair in @(@($childRoot,$newIndex),@($freshRoot,$insideIndex))) {
            $attempt = Invoke-FixtureCli @('direct','--desktop-profile',$other,'--root',$pair[0],
                '--state',$pair[1],'--storage',$config,'--once','--initialize')
            if ($attempt.Code -eq 0 -or $attempt.Err -notmatch 'DIRECT-STARTUP 1 index INDEX_UNVERIFIED' -or
                !$attempt.Err.Contains("overlaps desktop profile $id")) { throw 'wrong refusal' }
            if ((Test-Path -LiteralPath $pair[1]) -or
                (Test-Path -LiteralPath (Join-Path $app "CloudSync/Workspaces/$other.json"))) { throw 'created state' }
            Assert-FixtureStatus 'active'
            Assert-FixturePreserved
        }
        Write-Output 'PASS original pair identified after moves, replacement roots and overlapping descendants refused, files unchanged'
        exit 0
    }

    $stage = 'retire'
    $retire = Invoke-FixtureCli @('workspace-retire','--profile',$id,'--root',$root,'--state',$state)
    if ($retire.Code -ne 0) {
        if ($retire.Err -notmatch 'agent or drive helper is active' -or $retire.Err -notmatch '0x800700AA') { throw 'retire' }
        Assert-FixtureStatus 'active'
        Assert-FixturePreserved
        if ((Get-InstallerBlake3 -Path $record) -ne $original) { throw 'registration' }
        Write-Output 'SKIP workspace-retire-idle busy; active registration and data preserved'
        exit 77
    }
    $receipt = $retire.Out | ConvertFrom-Json
    if ($receipt.schema -ne 1 -or $receipt.profile -cne $id -or $receipt.status -cne 'retired' -or
        $true -ne $receipt.local_files_preserved -or $false -ne $receipt.remote_mutations) { throw 'receipt' }
    Assert-FixtureStatus 'retired'
    Assert-FixturePreserved

    $stage = 'reconnect'
    $retry = Invoke-FixtureCli $direct
    if ($retry.Code -eq 0 -or $retry.Err -notmatch 'workspace is retired or cleanup pending') { throw 'admission' }
    Assert-FixtureStatus 'retired'
    Assert-FixturePreserved
    Write-Output 'PASS workspace-retire-idle retired; local file, index and peer retained; reconnect rejected'
    exit 0
} catch {
    Write-Output "FAIL workspace-retire-idle stage=$stage"
    exit 1
}
