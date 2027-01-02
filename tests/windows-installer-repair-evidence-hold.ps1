#requires -Version 7.2
# Isolated verification of OUT-02: Windows machine installer interactive repair
# unknown registration evidence preservation (fail-closed HOLD, zero mutations).
# NEVER touches real %ProgramData%\CloudSync, real HKLM, real Program Files,
# or runs the installer/uninstaller.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$issPath = Join-Path $repoRoot 'windows\installer\CloudSyncMachine.iss'
$issText = [IO.File]::ReadAllText($issPath, [Text.Encoding]::UTF8)

$passed = 0
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "Assertion failed: $Message" }
    $script:passed++
}

function Assert-Reject([scriptblock]$Action, [string]$Message) {
    $failed = $false
    try {
        & $Action
    } catch {
        $failed = $true
    }
    if (-not $failed) { throw "Expected rejection: $Message" }
    $script:passed++
}

# Native physical identity reader (supports files, directories, and reparse points
# themselves without following targets).
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CsRepairTestFileId {
    [StructLayout(LayoutKind.Sequential)]
    public struct FILETIME { public uint Low; public uint High; }
    [StructLayout(LayoutKind.Sequential)]
    public struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    public static string GetIdentity(string path) {
        const uint FILE_READ_ATTRIBUTES = 0x0080;
        const uint SHARE_ALL = 7;
        const uint OPEN_EXISTING = 3;
        const uint FLAGS = 0x02000000 | 0x00200000; // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        IntPtr h = CreateFileW(path, FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FLAGS, IntPtr.Zero);
        if (h == new IntPtr(-1)) {
            throw new InvalidOperationException("CreateFileW failed (" + Marshal.GetLastWin32Error() + ") for " + path);
        }
        try {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(h, out info)) {
                throw new InvalidOperationException("GetFileInformationByHandle failed (" + Marshal.GetLastWin32Error() + ") for " + path);
            }
            return string.Format("{0:X8}:{1:X8}:{2:X8}:attr={3:X8}:links={4}:size={5}",
                info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow,
                info.FileAttributes, info.NumberOfLinks, (((ulong)info.FileSizeHigh) << 32) | info.FileSizeLow);
        } finally {
            CloseHandle(h);
        }
    }
}
'@ -ErrorAction Stop

function Get-FileEvidenceSnapshot([string]$Path, [bool]$ReadBytes = $true) {
    $id = [CsRepairTestFileId]::GetIdentity($Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $sec = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
    $acl = [IO.FileSystemAclExtensions]::GetAccessControl($item, $sec)
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $sddl = $acl.GetSecurityDescriptorSddlForm($sec)
    $bytesHex = $null
    if ($ReadBytes -and -not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $bytesHex = [BitConverter]::ToString([IO.File]::ReadAllBytes($Path))
    }
    return [ordered]@{
        id       = $id
        ownerSid = $ownerSid
        sddl     = $sddl
        bytesHex = $bytesHex
    }
}

function Assert-EvidenceUnchanged([hashtable]$Before, [hashtable]$After, [string]$Label) {
    foreach ($k in @('id', 'ownerSid', 'sddl', 'bytesHex')) {
        Assert-True ($Before[$k] -ceq $After[$k]) "$Label unchanged ($k): before='$($Before[$k])' after='$($After[$k])'"
    }
}

# Extract the EXACT PowerShell helper script emitted by WriteCleanPriorInstallHelperScript in CloudSyncMachine.iss.
function Extract-CleanPriorHelperScript([string]$IssSource) {
    $m = [regex]::Match(
        $IssSource,
        '(?s)function WriteCleanPriorInstallHelperScript\(ScriptPath: String\): Boolean;.*?S :=\s*(.*?)\s*Result := SaveStringToFile\(ScriptPath, S, False\);'
    )
    if (-not $m.Success) { throw 'Cannot locate WriteCleanPriorInstallHelperScript in CloudSyncMachine.iss' }
    $expr = $m.Groups[1].Value
    $sb = [Text.StringBuilder]::new()
    $i = 0
    $n = $expr.Length
    while ($i -lt $n) {
        $ch = $expr[$i]
        if ($ch -eq "'") {
            $i++
            while ($i -lt $n) {
                if ($expr[$i] -eq "'") {
                    if (($i + 1) -lt $n -and $expr[$i + 1] -eq "'") {
                        [void]$sb.Append("'")
                        $i += 2
                        continue
                    }
                    $i++
                    break
                }
                [void]$sb.Append($expr[$i])
                $i++
            }
            continue
        }
        if ($ch -eq '#') {
            $numStart = $i + 1
            $numEnd = $numStart
            while ($numEnd -lt $n -and [char]::IsDigit($expr[$numEnd])) { $numEnd++ }
            if ($numEnd -gt $numStart) {
                $code = [int]$expr.Substring($numStart, $numEnd - $numStart)
                [void]$sb.Append([char]$code)
                $i = $numEnd
                continue
            }
        }
        $i++
    }
    return $sb.ToString()
}

# Static source contract verifier for CloudSyncMachine.iss
function Assert-OuterInstallerContract([string]$IssSource) {
    # 1. Lossy witness backup/restore chain must be completely removed.
    foreach ($forbidden in @(
        'WriteRestoreWitnessHelperScript',
        'RestoreWitnessBackupInteractive',
        'cs-witness-backup.txt',
        'cs-restore-witness.ps1',
        'WitnessBackupPath',
        'WITNESS_RESTORED',
        'Remove-Item -LiteralPath $pd -Recurse',
        'DeleteSubKeyTree("Software\CloudSync"'
    )) {
        if ($IssSource.Contains($forbidden)) {
            throw "Forbidden legacy repair/witness token still present: $forbidden"
        }
    }

    # 2. Localized hold/failure custom messages (English + Chinese Simplified).
    foreach ($msgKey in @(
        'english.RepairEvidenceHold=',
        'chinesesimplified.RepairEvidenceHold=',
        'english.RepairCleanupFailed=',
        'chinesesimplified.RepairCleanupFailed='
    )) {
        if (-not $IssSource.Contains($msgKey)) {
            throw "Missing localized CustomMessage: $msgKey"
        }
    }

    # 3. Inspect PrepareInteractiveInstallEnvironment exact gate order and fail-closed checks.
    $prepMatch = [regex]::Match(
        $IssSource,
        '(?s)function PrepareInteractiveInstallEnvironment\(var AbortReason: String\): Boolean;\s*(.*?)\s*function PrepareToInstall\('
    )
    if (-not $prepMatch.Success) { throw 'Cannot locate PrepareInteractiveInstallEnvironment body' }
    $prepBody = $prepMatch.Groups[1].Value

    $orderedGates = @(
        "if ConfigureMachineAdmission('Probe') and ConfigureMachineShell(True, False) and VerifyShellGeneration(True) then",
        "if RegKeyExists(HKLM64, 'Software\CloudSync\MachineInstallV1') then",
        "else if RegKeyExists(HKLM64, 'Software\CloudSync') then",
        "else if not CheckProgramDataCloudSyncAbsence(OuterHoldReason) then",
        "if OuterHoldReason <> '' then",
        "Result := False;",
        "if not WriteCleanPriorInstallHelperScript(ResetScript) then",
        "ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Args,",
        "if not Started then",
        "ParseResetPriorOutput(Output.StdOut, HasResetOk, HasHold, HelperHoldReason);",
        "if (ExitCode <> 0) or Output.Error or HasHold or (not HasResetOk) then"
    )
    $pos = -1
    foreach ($g in $orderedGates) {
        $startAt = if ($pos -lt 0) { 0 } else { $pos + 1 }
        $next = $prepBody.IndexOf($g, $startAt, [StringComparison]::Ordinal)
        if ($next -lt 0) {
            throw "PrepareInteractiveInstallEnvironment missing or reordered gate: $g"
        }
        $pos = $next
    }
    if ($prepBody.Contains('-FixtureMode')) {
        throw 'Production PrepareInteractiveInstallEnvironment must never pass -FixtureMode'
    }

    # 4. Inspect PrepareToInstall: PrepareInteractiveInstallEnvironment failure MUST abort
    #    before Probe, AcquireAdmission, BeginUpgrade, and Complete.
    $ptiMatch = [regex]::Match(
        $IssSource,
        '(?s)function PrepareToInstall\(var NeedsRestart: Boolean\): String;\s*(.*?)\s*procedure CurStepChanged\('
    )
    if (-not $ptiMatch.Success) { throw 'Cannot locate PrepareToInstall body' }
    $ptiBody = $ptiMatch.Groups[1].Value
    $idxPrepCall = $ptiBody.IndexOf('if not PrepareInteractiveInstallEnvironment(OccupancyAbort) then', [StringComparison]::Ordinal)
    $idxPrepAbort = $ptiBody.IndexOf('Result := OccupancyAbort;', $idxPrepCall, [StringComparison]::Ordinal)
    $idxProbe = $ptiBody.IndexOf("if not ConfigureMachineAdmission('Probe') then", [StringComparison]::Ordinal)
    $idxAcquire = $ptiBody.IndexOf('if not AcquireAdmission() or not ConfigureMachineAdmission(', [StringComparison]::Ordinal)
    $idxBeginUpgrade = $ptiBody.IndexOf("ConfigureMachineAdmission('BeginUpgrade')", [StringComparison]::Ordinal)
    if ($idxPrepCall -lt 0 -or $idxPrepAbort -le $idxPrepCall -or $idxProbe -le $idxPrepAbort -or $idxAcquire -le $idxProbe -or $idxBeginUpgrade -le $idxAcquire) {
        throw 'PrepareToInstall abort gate before Probe/AcquireAdmission/BeginUpgrade is broken'
    }
}

function Assert-HelperScriptContract([string]$HelperSource) {
    # AST parse + hygiene check
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($HelperSource, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -gt 0) {
        throw "Extracted helper script has PowerShell syntax errors: $($errors[0].Message)"
    }
    $kw = @('if','else','elseif','foreach','for','while','do','until','switch','try','catch','finally','trap','return','throw','break','continue','exit','function','filter','param','begin','process','end')
    foreach ($cmd in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
        $cn = $cmd.GetCommandName()
        if ($null -ne $cn -and ($kw -contains $cn.ToLowerInvariant())) {
            throw "PowerShell keyword parsed as command in helper: $cn"
        }
    }
    foreach ($fd in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $pm = @{}
        $pa = @()
        if ($fd.Parameters) { $pa += $fd.Parameters }
        if ($fd.Body -and $fd.Body.ParamBlock -and $fd.Body.ParamBlock.Parameters) { $pa += $fd.Body.ParamBlock.Parameters }
        foreach ($p in $pa) { $pn = $p.Name.VariablePath.UserPath; $pm[$pn.ToLowerInvariant()] = $pn }
        foreach ($as in $fd.Body.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            if ($as.Left -is [Management.Automation.Language.VariableExpressionAst]) {
                $vn = $as.Left.VariablePath.UserPath
                $lk = $vn.ToLowerInvariant()
                if ($pm.ContainsKey($lk) -and $pm[$lk] -cne $vn) {
                    throw "Case-insensitive param/local collision in $($fd.Name): $vn"
                }
            }
        }
    }

    # Strict ordering: precheck authority & ProgramData absence MUST precede every mutating command.
    $idxPreAuth = $HelperSource.IndexOf('Assert-AuthorityAbsent "precheck"', [StringComparison]::Ordinal)
    $idxPrePd = $HelperSource.IndexOf('Assert-ProgramDataAbsent "precheck"', [StringComparison]::Ordinal)
    $idxStopProc = $HelperSource.IndexOf('Stop-Process', [StringComparison]::Ordinal)
    $idxDelKey = $HelperSource.IndexOf('DeleteSubKeyTree', [StringComparison]::Ordinal)
    $idxRemItem = $HelperSource.IndexOf('Remove-Item', [StringComparison]::Ordinal)
    $idxPostAuth = $HelperSource.IndexOf('Assert-AuthorityAbsent "concurrent"', [StringComparison]::Ordinal)
    $idxPostPd = $HelperSource.IndexOf('Assert-ProgramDataAbsent "concurrent"', [StringComparison]::Ordinal)
    $idxResetOk = $HelperSource.IndexOf('Write-Output "RESET_OK"', [StringComparison]::Ordinal)

    if ($idxPreAuth -lt 0 -or $idxPrePd -le $idxPreAuth) { throw 'Missing precheck authority/ProgramData calls' }
    if ($idxStopProc -le $idxPrePd -or $idxDelKey -le $idxPrePd -or $idxRemItem -le $idxPrePd) {
        throw 'A mutating operation appears before precheck authority/ProgramData absence verification'
    }
    if ($idxPostAuth -le $idxRemItem -or $idxPostPd -le $idxPostAuth -or $idxResetOk -le $idxPostPd) {
        throw 'Missing post-cleanup concurrent absence re-check before RESET_OK'
    }
    if (-not $HelperSource.Contains('catch [System.Management.Automation.ItemNotFoundException]')) {
        throw 'Helper must distinguish absent ProgramData strictly via ItemNotFoundException'
    }
}

# Run static contracts + negative mutation self-checks first
Assert-OuterInstallerContract $issText
$passed++
Assert-Reject { Assert-OuterInstallerContract ($issText + "`nWriteRestoreWitnessHelperScript") } 'detects restored witness script'
Assert-Reject { Assert-OuterInstallerContract ($issText.Replace("if (ExitCode <> 0) or Output.Error or HasHold or (not HasResetOk) then", "if False then")) } 'detects dropped helper exit/stdout gate'
Assert-Reject { Assert-OuterInstallerContract ($issText.Replace("else if not CheckProgramDataCloudSyncAbsence(OuterHoldReason) then", "")) } 'detects dropped outer ProgramData check'

$helperCode = Extract-CleanPriorHelperScript $issText
Assert-HelperScriptContract $helperCode
$passed++
Assert-Reject { Assert-HelperScriptContract ($helperCode.Replace('Assert-ProgramDataAbsent "concurrent"', '')) } 'detects dropped concurrent ProgramData re-check'
Assert-Reject { Assert-HelperScriptContract ('Stop-Process -Name foo' + "`n" + $helperCode) } 'detects mutation before precheck'

# Helper runner executing the EXACT extracted script with Windows PowerShell 5.1
# (the exact engine Inno Setup invokes via {sys}\WindowsPowerShell\v1.0\powershell.exe).
$ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
Assert-True (Test-Path -LiteralPath $ps51 -PathType Leaf) 'Windows PowerShell 5.1 exists'

$sandboxRoot = Join-Path ([IO.Path]::GetTempPath()) ('cs-repair-hold-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $sandboxRoot -Force
# A temporary folder may lack the auto-inherited flag. Windows then rewrites the ACL
# of every file below when a scenario restores the ACL of a folder. Own rules set it.
$sandboxAcl = [Security.AccessControl.DirectorySecurity]::new()
$sandboxAcl.SetAccessRuleProtection($true, $false)
foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')) {
    $sandboxAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
}
Set-Acl -LiteralPath $sandboxRoot -AclObject $sandboxAcl
$extractedScriptPath = Join-Path $sandboxRoot 'cs-reset-prior-extracted.ps1'
[IO.File]::WriteAllText($extractedScriptPath, $helperCode, [Text.UTF8Encoding]::new($false))

$regTestRunGuid = [guid]::NewGuid().ToString('N')
$regTestBase = "Software\CloudSyncRepairTest\$regTestRunGuid"
$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
$currentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$aclCleanups = [Collections.Generic.List[scriptblock]]::new()

function Invoke-ExtractedHelper([string[]]$ExtraArgs) {
    $psi = [Diagnostics.ProcessStartInfo]::new($ps51)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.ArgumentList.Add('-NoProfile')
    $psi.ArgumentList.Add('-NonInteractive')
    $psi.ArgumentList.Add('-ExecutionPolicy')
    $psi.ArgumentList.Add('Bypass')
    $psi.ArgumentList.Add('-File')
    $psi.ArgumentList.Add($extractedScriptPath)
    foreach ($a in $ExtraArgs) { $psi.ArgumentList.Add($a) }
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $stdout = $p.StandardOutput.ReadToEnd()
        $stderr = $p.StandardError.ReadToEnd()
        if (-not $p.WaitForExit(30000)) {
            $p.Kill($true)
            throw 'Extracted helper timed out'
        }
        $lines = @($stdout -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
        return [pscustomobject]@{
            ExitCode = $p.ExitCode
            Lines    = $lines
            StdOut   = $stdout
            StdErr   = $stderr
        }
    } finally {
        $p.Dispose()
    }
}

function New-ScenarioDirs([string]$Name) {
    $root = Join-Path $sandboxRoot $Name
    $pdParent = Join-Path $root 'ProgramData'
    $pd = Join-Path $pdParent 'CloudSync'
    $installDir = Join-Path $root 'ProgramFiles\CloudSync'
    $null = New-Item -ItemType Directory -Path $pdParent, $installDir -Force
    $legacyFile = Join-Path $installDir 'legacy-sentinel.txt'
    [IO.File]::WriteAllText($legacyFile, "legacy-$Name", [Text.UTF8Encoding]::new($false))
    return [pscustomobject]@{
        Root       = $root
        PdParent   = $pdParent
        Pd         = $pd
        InstallDir = $installDir
        LegacyFile = $legacyFile
        RegParent  = "$regTestBase\$Name"
    }
}

function Invoke-FixtureScenario($Scen, [string[]]$MoreArgs = @()) {
    $args = @(
        '-InstallDir', $Scen.InstallDir,
        '-FixtureMode',
        '-FixtureRoot', $Scen.Root,
        '-FixtureProgramDataRoot', $Scen.Pd,
        '-FixtureRegistryParentPath', $Scen.RegParent
    ) + $MoreArgs
    return Invoke-ExtractedHelper $args
}

function Assert-HoldResult($Res, [string]$ExpectedReasonPattern, [string]$Label) {
    Assert-True ($Res.ExitCode -eq 41) "$Label exit code is 41 (got $($Res.ExitCode); stdout='$($Res.StdOut.Trim())'; stderr='$($Res.StdErr.Trim())')"
    Assert-True (-not ($Res.Lines -ccontains 'RESET_OK')) "$Label must not emit RESET_OK"
    $holdLines = @($Res.Lines | Where-Object { $_.StartsWith('HOLD|', [StringComparison]::Ordinal) })
    Assert-True ($holdLines.Count -ge 1) "$Label emitted HOLD line (stdout='$($Res.StdOut.Trim())')"
    Assert-True ($holdLines[0] -cmatch $ExpectedReasonPattern) "$Label HOLD reason matches '$ExpectedReasonPattern' (got '$($holdLines[0])')"
}

try {
    # =========================================================================
    # Scenario 1: Unknown leaf under MachineRegistrationV1\<sid>\
    # =========================================================================
    $s1 = New-ScenarioDirs 's1-unknown-leaf'
    $s1OwnerDir = Join-Path $s1.Pd 'MachineRegistrationV1\S-1-5-21-1000-2000-3000-1001'
    $null = New-Item -ItemType Directory -Path $s1OwnerDir -Force
    $s1Leaf = Join-Path $s1OwnerDir 'unexpected-witness-record.bin'
    [IO.File]::WriteAllBytes($s1Leaf, [byte[]](0xDE,0xAD,0xBE,0xEF,0x00,0x42,0x0A,0xFF))
    $s1BeforeLeaf = Get-FileEvidenceSnapshot $s1Leaf
    $s1BeforeDir = Get-FileEvidenceSnapshot $s1OwnerDir $false
    $s1BeforeLegacy = Get-FileEvidenceSnapshot $s1.LegacyFile
    $r1 = Invoke-FixtureScenario $s1
    Assert-HoldResult $r1 '^HOLD\|precheck_programdata_exists$' 'S1 unknown leaf'
    Assert-EvidenceUnchanged $s1BeforeLeaf (Get-FileEvidenceSnapshot $s1Leaf) 'S1 unknown leaf file'
    Assert-EvidenceUnchanged $s1BeforeDir (Get-FileEvidenceSnapshot $s1OwnerDir $false) 'S1 owner dir'
    Assert-EvidenceUnchanged $s1BeforeLegacy (Get-FileEvidenceSnapshot $s1.LegacyFile) 'S1 legacy install file untouched'

    # =========================================================================
    # Scenario 2: Malformed marker payload (valid .pending filename, custom bytes)
    # =========================================================================
    $s2 = New-ScenarioDirs 's2-malformed-payload'
    $s2OwnerDir = Join-Path $s2.Pd 'MachineRegistrationV1\S-1-5-21-1000-2000-3000-1002'
    $null = New-Item -ItemType Directory -Path $s2OwnerDir -Force
    $s2Marker = Join-Path $s2OwnerDir (('a' * 64) + '.pending')
    [IO.File]::WriteAllBytes($s2Marker, [byte[]](0x43,0x53,0x00,0xFF,0x10,0x20,0x30,0x0A))
    $s2BeforeMarker = Get-FileEvidenceSnapshot $s2Marker
    $s2BeforeLegacy = Get-FileEvidenceSnapshot $s2.LegacyFile
    $r2 = Invoke-FixtureScenario $s2
    Assert-HoldResult $r2 '^HOLD\|precheck_programdata_exists$' 'S2 malformed marker payload'
    Assert-EvidenceUnchanged $s2BeforeMarker (Get-FileEvidenceSnapshot $s2Marker) 'S2 malformed marker file'
    Assert-EvidenceUnchanged $s2BeforeLegacy (Get-FileEvidenceSnapshot $s2.LegacyFile) 'S2 legacy install file untouched'

    # =========================================================================
    # Scenario 3: Unenumerable / ACL-denied directories (inner dir, $pd, $pdParent)
    # =========================================================================
    # 3a: Inner owner dir is ACL-denied (unenumerable)
    $s3a = New-ScenarioDirs 's3a-acl-denied-inner'
    $s3aOwnerDir = Join-Path $s3a.Pd 'MachineRegistrationV1\S-1-5-21-1000-2000-3000-1003'
    $null = New-Item -ItemType Directory -Path $s3aOwnerDir -Force
    $s3aMarker = Join-Path $s3aOwnerDir (('b' * 64) + '.pending')
    [IO.File]::WriteAllText($s3aMarker, 'protected-inner-evidence', [Text.UTF8Encoding]::new($false))
    $s3aBeforeMarker = Get-FileEvidenceSnapshot $s3aMarker
    $denyReadRule = [Security.AccessControl.FileSystemAccessRule]::new(
        $currentUserSid,
        [Security.AccessControl.FileSystemRights]::ReadAndExecute,
        [Security.AccessControl.InheritanceFlags]::None,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Deny
    )
    $s3aAcl = Get-Acl -LiteralPath $s3aOwnerDir
    $s3aAcl.AddAccessRule($denyReadRule)
    Set-Acl -LiteralPath $s3aOwnerDir -AclObject $s3aAcl
    $aclCleanups.Add({
        if (Test-Path -LiteralPath $s3aOwnerDir) {
            $a = Get-Acl -LiteralPath $s3aOwnerDir
            [void]$a.RemoveAccessRuleAll($denyReadRule)
            Set-Acl -LiteralPath $s3aOwnerDir -AclObject $a
        }
    }.GetNewClosure())
    $s3aBeforeLegacy = Get-FileEvidenceSnapshot $s3a.LegacyFile
    $r3a = Invoke-FixtureScenario $s3a
    Assert-HoldResult $r3a '^HOLD\|precheck_programdata_(exists|unreadable)$' 'S3a ACL-denied inner dir'
    # Restore ACL to inspect inner file integrity
    $aRestore = Get-Acl -LiteralPath $s3aOwnerDir
    [void]$aRestore.RemoveAccessRuleAll($denyReadRule)
    Set-Acl -LiteralPath $s3aOwnerDir -AclObject $aRestore
    Assert-EvidenceUnchanged $s3aBeforeMarker (Get-FileEvidenceSnapshot $s3aMarker) 'S3a inner marker intact after ACL restore'
    Assert-EvidenceUnchanged $s3aBeforeLegacy (Get-FileEvidenceSnapshot $s3a.LegacyFile) 'S3a legacy install file untouched'

    # 3b: $pd itself is ACL-denied
    $s3b = New-ScenarioDirs 's3b-acl-denied-pd'
    $null = New-Item -ItemType Directory -Path $s3b.Pd -Force
    $s3bFile = Join-Path $s3b.Pd 'secret-state.dat'
    [IO.File]::WriteAllText($s3bFile, 'pd-denied-evidence', [Text.UTF8Encoding]::new($false))
    $s3bBeforeFile = Get-FileEvidenceSnapshot $s3bFile
    $s3bAcl = Get-Acl -LiteralPath $s3b.Pd
    $s3bAcl.AddAccessRule($denyReadRule)
    Set-Acl -LiteralPath $s3b.Pd -AclObject $s3bAcl
    $aclCleanups.Add({
        if (Test-Path -LiteralPath $s3b.Pd) {
            $a = Get-Acl -LiteralPath $s3b.Pd
            [void]$a.RemoveAccessRuleAll($denyReadRule)
            Set-Acl -LiteralPath $s3b.Pd -AclObject $a
        }
    }.GetNewClosure())
    $s3bBeforeLegacy = Get-FileEvidenceSnapshot $s3b.LegacyFile
    $r3b = Invoke-FixtureScenario $s3b
    Assert-HoldResult $r3b '^HOLD\|precheck_programdata_(exists|unreadable)$' 'S3b ACL-denied ProgramData\CloudSync'
    $aRestore3b = Get-Acl -LiteralPath $s3b.Pd
    [void]$aRestore3b.RemoveAccessRuleAll($denyReadRule)
    Set-Acl -LiteralPath $s3b.Pd -AclObject $aRestore3b
    Assert-EvidenceUnchanged $s3bBeforeFile (Get-FileEvidenceSnapshot $s3bFile) 'S3b inner file intact after ACL restore'
    Assert-EvidenceUnchanged $s3bBeforeLegacy (Get-FileEvidenceSnapshot $s3b.LegacyFile) 'S3b legacy install file untouched'

    # 3c: Parent of $pd is ACL-denied (cannot verify absence by enumeration)
    $s3c = New-ScenarioDirs 's3c-acl-denied-parent'
    $s3cAcl = Get-Acl -LiteralPath $s3c.PdParent
    $s3cAcl.AddAccessRule($denyReadRule)
    Set-Acl -LiteralPath $s3c.PdParent -AclObject $s3cAcl
    $aclCleanups.Add({
        if (Test-Path -LiteralPath $s3c.PdParent) {
            $a = Get-Acl -LiteralPath $s3c.PdParent
            [void]$a.RemoveAccessRuleAll($denyReadRule)
            Set-Acl -LiteralPath $s3c.PdParent -AclObject $a
        }
    }.GetNewClosure())
    $s3cBeforeLegacy = Get-FileEvidenceSnapshot $s3c.LegacyFile
    $r3c = Invoke-FixtureScenario $s3c
    Assert-HoldResult $r3c '^HOLD\|precheck_programdata_parent_unenumerable$' 'S3c ACL-denied ProgramData parent'
    $aRestore3c = Get-Acl -LiteralPath $s3c.PdParent
    [void]$aRestore3c.RemoveAccessRuleAll($denyReadRule)
    Set-Acl -LiteralPath $s3c.PdParent -AclObject $aRestore3c
    Assert-EvidenceUnchanged $s3cBeforeLegacy (Get-FileEvidenceSnapshot $s3c.LegacyFile) 'S3c legacy install file untouched'

    # =========================================================================
    # Scenario 4: Non-canonical / fake SID directory
    # =========================================================================
    $s4 = New-ScenarioDirs 's4-noncanonical-sid'
    $s4FakeDir = Join-Path $s4.Pd 'MachineRegistrationV1\S-1-5-21-0001-FAKE-SID'
    $null = New-Item -ItemType Directory -Path $s4FakeDir -Force
    $s4File = Join-Path $s4FakeDir (('c' * 64) + '.pending')
    [IO.File]::WriteAllText($s4File, 'non-canonical-sid-evidence', [Text.UTF8Encoding]::new($false))
    $s4BeforeDir = Get-FileEvidenceSnapshot $s4FakeDir $false
    $s4BeforeFile = Get-FileEvidenceSnapshot $s4File
    $s4BeforeLegacy = Get-FileEvidenceSnapshot $s4.LegacyFile
    $r4 = Invoke-FixtureScenario $s4
    Assert-HoldResult $r4 '^HOLD\|precheck_programdata_exists$' 'S4 non-canonical SID dir'
    Assert-EvidenceUnchanged $s4BeforeDir (Get-FileEvidenceSnapshot $s4FakeDir $false) 'S4 fake SID dir'
    Assert-EvidenceUnchanged $s4BeforeFile (Get-FileEvidenceSnapshot $s4File) 'S4 fake SID file'
    Assert-EvidenceUnchanged $s4BeforeLegacy (Get-FileEvidenceSnapshot $s4.LegacyFile) 'S4 legacy install file untouched'

    # =========================================================================
    # Scenario 5: Substitute native ID / reparse points (junctions & non-dir)
    # =========================================================================
    # 5a: $pd itself is an NTFS junction pointing to an external directory
    $s5a = New-ScenarioDirs 's5a-reparse-pd'
    $s5aTarget = Join-Path $s5a.Root 'ExternalTarget'
    $null = New-Item -ItemType Directory -Path $s5aTarget -Force
    $s5aTargetFile = Join-Path $s5aTarget 'target-evidence.txt'
    [IO.File]::WriteAllText($s5aTargetFile, 'junction-target-bytes', [Text.UTF8Encoding]::new($false))
    $null = New-Item -ItemType Junction -Path $s5a.Pd -Target $s5aTarget
    $s5aBeforeJunc = Get-FileEvidenceSnapshot $s5a.Pd $false
    $s5aBeforeTargetFile = Get-FileEvidenceSnapshot $s5aTargetFile
    $s5aBeforeLegacy = Get-FileEvidenceSnapshot $s5a.LegacyFile
    $r5a = Invoke-FixtureScenario $s5a
    Assert-HoldResult $r5a '^HOLD\|precheck_programdata_reparse_point$' 'S5a junction at ProgramData\CloudSync'
    Assert-EvidenceUnchanged $s5aBeforeJunc (Get-FileEvidenceSnapshot $s5a.Pd $false) 'S5a junction native ID'
    Assert-EvidenceUnchanged $s5aBeforeTargetFile (Get-FileEvidenceSnapshot $s5aTargetFile) 'S5a junction target file'
    Assert-EvidenceUnchanged $s5aBeforeLegacy (Get-FileEvidenceSnapshot $s5a.LegacyFile) 'S5a legacy install file untouched'

    # 5b: Dangling junction at $pd (target removed after junction creation)
    $s5b = New-ScenarioDirs 's5b-dangling-junction'
    $s5bTarget = Join-Path $s5b.Root 'GoneTarget'
    $null = New-Item -ItemType Directory -Path $s5bTarget -Force
    $null = New-Item -ItemType Junction -Path $s5b.Pd -Target $s5bTarget
    Remove-Item -LiteralPath $s5bTarget -Force
    $s5bBeforeJunc = Get-FileEvidenceSnapshot $s5b.Pd $false
    $s5bBeforeLegacy = Get-FileEvidenceSnapshot $s5b.LegacyFile
    $r5b = Invoke-FixtureScenario $s5b
    Assert-HoldResult $r5b '^HOLD\|precheck_programdata_reparse_point$' 'S5b dangling junction at ProgramData\CloudSync'
    Assert-EvidenceUnchanged $s5bBeforeJunc (Get-FileEvidenceSnapshot $s5b.Pd $false) 'S5b dangling junction native ID'
    Assert-EvidenceUnchanged $s5bBeforeLegacy (Get-FileEvidenceSnapshot $s5b.LegacyFile) 'S5b legacy install file untouched'

    # 5c: Substitute native ID (junction) nested inside MachineRegistrationV1\<sid>
    $s5c = New-ScenarioDirs 's5c-nested-reparse'
    $s5cRegRoot = Join-Path $s5c.Pd 'MachineRegistrationV1'
    $s5cTarget = Join-Path $s5c.Root 'SubstitutedOwnerTarget'
    $null = New-Item -ItemType Directory -Path $s5cRegRoot, $s5cTarget -Force
    $s5cTargetMarker = Join-Path $s5cTarget (('d' * 64) + '.pending')
    [IO.File]::WriteAllText($s5cTargetMarker, 'substituted-owner-evidence', [Text.UTF8Encoding]::new($false))
    $s5cOwnerJunc = Join-Path $s5cRegRoot 'S-1-5-21-1000-2000-3000-1005'
    $null = New-Item -ItemType Junction -Path $s5cOwnerJunc -Target $s5cTarget
    $s5cBeforeJunc = Get-FileEvidenceSnapshot $s5cOwnerJunc $false
    $s5cBeforeTarget = Get-FileEvidenceSnapshot $s5cTargetMarker
    $s5cBeforeLegacy = Get-FileEvidenceSnapshot $s5c.LegacyFile
    $r5c = Invoke-FixtureScenario $s5c
    Assert-HoldResult $r5c '^HOLD\|precheck_programdata_exists$' 'S5c nested junction inside MachineRegistrationV1'
    Assert-EvidenceUnchanged $s5cBeforeJunc (Get-FileEvidenceSnapshot $s5cOwnerJunc $false) 'S5c nested junction native ID'
    Assert-EvidenceUnchanged $s5cBeforeTarget (Get-FileEvidenceSnapshot $s5cTargetMarker) 'S5c nested junction target file'
    Assert-EvidenceUnchanged $s5cBeforeLegacy (Get-FileEvidenceSnapshot $s5c.LegacyFile) 'S5c legacy install file untouched'

    # 5d: $pd is an ordinary regular file instead of directory
    $s5d = New-ScenarioDirs 's5d-file-at-pd'
    [IO.File]::WriteAllText($s5d.Pd, 'file-not-directory-evidence', [Text.UTF8Encoding]::new($false))
    $s5dBeforeFile = Get-FileEvidenceSnapshot $s5d.Pd
    $s5dBeforeLegacy = Get-FileEvidenceSnapshot $s5d.LegacyFile
    $r5d = Invoke-FixtureScenario $s5d
    Assert-HoldResult $r5d '^HOLD\|precheck_programdata_not_directory$' 'S5d regular file at ProgramData\CloudSync'
    Assert-EvidenceUnchanged $s5dBeforeFile (Get-FileEvidenceSnapshot $s5d.Pd) 'S5d file at ProgramData\CloudSync'
    Assert-EvidenceUnchanged $s5dBeforeLegacy (Get-FileEvidenceSnapshot $s5d.LegacyFile) 'S5d legacy install file untouched'

    # =========================================================================
    # Scenario 6: Racy newly-appearing CloudSync dir after pre-check
    # =========================================================================
    $s6 = New-ScenarioDirs 's6-racy-programdata-appear'
    $r6 = Invoke-FixtureScenario $s6 @('-FixtureRaceCreateProgramData', '1')
    Assert-HoldResult $r6 '^HOLD\|concurrent_programdata_exists$' 'S6 racy newly-appearing ProgramData\CloudSync'
    $s6Sentinel = Join-Path $s6.Pd 'race-sentinel.txt'
    Assert-True (Test-Path -LiteralPath $s6.Pd -PathType Container) 'S6 concurrently appeared ProgramData\CloudSync NOT deleted'
    Assert-True (Test-Path -LiteralPath $s6Sentinel -PathType Leaf) 'S6 race sentinel file NOT deleted'
    Assert-True (([IO.File]::ReadAllText($s6Sentinel)) -ceq 'concurrent-evidence') 'S6 race sentinel bytes preserved'

    # =========================================================================
    # Scenario 7: Helper failure / non-zero exit / unreadable registry / bad args
    # =========================================================================
    # 7a: Missing InstallDir -> HOLD exit 41
    $r7a = Invoke-ExtractedHelper @()
    Assert-HoldResult $r7a '^HOLD\|install_dir_missing$' 'S7a missing InstallDir'

    # 7b: Unexpected fixture args without -FixtureMode -> HOLD exit 41
    $r7b = Invoke-ExtractedHelper @('-InstallDir', $s6.InstallDir, '-FixtureRoot', $s6.Root)
    Assert-HoldResult $r7b '^HOLD\|unexpected_fixture_args$' 'S7b unexpected fixture args without FixtureMode'

    # 7c: FixtureRoot outside TEMP -> HOLD exit 41
    $r7c = Invoke-ExtractedHelper @('-InstallDir', 'C:\Program Files\CloudSync', '-FixtureMode', '-FixtureRoot', 'C:\Program Files', '-FixtureProgramDataRoot', 'C:\Program Files\pd', '-FixtureRegistryParentPath', "$regTestBase\bad")
    Assert-HoldResult $r7c '^HOLD\|fixture_root_outside_temp$' 'S7c fixture root outside TEMP rejected'

    # 7d: Registry key with Deny ReadKey ACL -> unreadable authority HOLD exit 41, zero mutations
    $s7d = New-ScenarioDirs 's7d-registry-unreadable'
    $s7dKey = $hkcu.CreateSubKey($s7d.RegParent, $true)
    $denyRegRead = [Security.AccessControl.RegistryAccessRule]::new(
        $currentUserSid,
        [Security.AccessControl.RegistryRights]::ReadKey,
        [Security.AccessControl.InheritanceFlags]::None,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Deny
    )
    $s7dKeyAcl = $s7dKey.GetAccessControl()
    $s7dKeyAcl.AddAccessRule($denyRegRead)
    $s7dKey.SetAccessControl($s7dKeyAcl)
    $s7dKey.Dispose()
    $aclCleanups.Add({
        $k = $hkcu.OpenSubKey($s7d.RegParent, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::ReadPermissions)
        if ($null -ne $k) {
            try {
                $ra = $k.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
                [void]$ra.RemoveAccessRuleAll($denyRegRead)
                $k.SetAccessControl($ra)
            } finally { $k.Dispose() }
        }
    }.GetNewClosure())
    $s7dBeforeLegacy = Get-FileEvidenceSnapshot $s7d.LegacyFile
    $r7d = Invoke-FixtureScenario $s7d
    Assert-HoldResult $r7d '^HOLD\|precheck_machine_authority_(unreadable|parent_unreadable)$' 'S7d unreadable registry authority'
    Assert-EvidenceUnchanged $s7dBeforeLegacy (Get-FileEvidenceSnapshot $s7d.LegacyFile) 'S7d legacy install file untouched'
    # Restore registry ACL immediately
    $kRestore = $hkcu.OpenSubKey($s7d.RegParent, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::ReadPermissions)
    try {
        $raRestore = $kRestore.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
        [void]$raRestore.RemoveAccessRuleAll($denyRegRead)
        $kRestore.SetAccessControl($raRestore)
    } finally { $kRestore.Dispose() }

    # =========================================================================
    # Scenario 8: Genuinely empty fresh path (absent ProgramData + absent authority)
    # =========================================================================
    $s8a = New-ScenarioDirs 's8a-fresh-with-legacy-base'
    Assert-True (-not (Test-Path -LiteralPath $s8a.Pd)) 'S8a ProgramData\CloudSync absent before run'
    Assert-True (Test-Path -LiteralPath $s8a.LegacyFile -PathType Leaf) 'S8a legacy ProgramFiles file present before run'
    $r8a = Invoke-FixtureScenario $s8a
    Assert-True ($r8a.ExitCode -eq 0) "S8a fresh path exit 0 (got $($r8a.ExitCode); out='$($r8a.StdOut.Trim())'; err='$($r8a.StdErr.Trim())')"
    Assert-True ($r8a.Lines.Count -eq 1 -and $r8a.Lines[0] -ceq 'RESET_OK') "S8a exact RESET_OK output (got '$($r8a.StdOut.Trim())')"
    Assert-True (-not (Test-Path -LiteralPath $s8a.InstallDir)) 'S8a legacy InstallDir cleaned'
    Assert-True (-not (Test-Path -LiteralPath $s8a.Pd)) 'S8a ProgramData\CloudSync remains absent'

    # 8b: Fresh path where InstallDir is already absent too
    $s8b = New-ScenarioDirs 's8b-fresh-no-base'
    Remove-Item -LiteralPath $s8b.InstallDir -Recurse -Force
    $r8b = Invoke-FixtureScenario $s8b
    Assert-True ($r8b.ExitCode -eq 0) "S8b completely fresh exit 0 (got $($r8b.ExitCode))"
    Assert-True ($r8b.Lines.Count -eq 1 -and $r8b.Lines[0] -ceq 'RESET_OK') 'S8b exact RESET_OK output'

    # =========================================================================
    # Scenario 9: Existing owned machine registration preserved in-place
    # =========================================================================
    # 9a: Full owned registration (MachineInstallV1 + admission.lock + pending owner marker)
    $s9a = New-ScenarioDirs 's9a-existing-owned'
    $s9aKey = $hkcu.CreateSubKey(($s9a.RegParent + '\MachineInstallV1'), $true)
    try {
        $s9aKey.SetValue('InstallDirectory', $s9a.InstallDir, [Microsoft.Win32.RegistryValueKind]::String)
        $s9aKey.SetValue('ShellGeneration', ('e' * 64), [Microsoft.Win32.RegistryValueKind]::String)
    } finally { $s9aKey.Dispose() }
    $s9aRegDir = Join-Path $s9a.Pd 'MachineRegistrationV1'
    $s9aOwnerDir = Join-Path $s9aRegDir 'S-1-5-21-1000-2000-3000-1009'
    $null = New-Item -ItemType Directory -Path $s9aOwnerDir -Force
    $s9aLock = Join-Path $s9aRegDir 'admission.lock'
    [IO.File]::WriteAllBytes($s9aLock, [byte[]]@())
    $s9aMarker = Join-Path $s9aOwnerDir (('f' * 64) + '.pending')
    [IO.File]::WriteAllText($s9aMarker, "CloudSync machine registration pending v1`n", [Text.UTF8Encoding]::new($false))
    $s9aBeforeLock = Get-FileEvidenceSnapshot $s9aLock
    $s9aBeforeMarker = Get-FileEvidenceSnapshot $s9aMarker
    $s9aBeforeLegacy = Get-FileEvidenceSnapshot $s9a.LegacyFile
    $r9a = Invoke-FixtureScenario $s9a
    Assert-HoldResult $r9a '^HOLD\|precheck_machine_authority_exists$' 'S9a existing owned machine registration'
    Assert-EvidenceUnchanged $s9aBeforeLock (Get-FileEvidenceSnapshot $s9aLock) 'S9a admission.lock untouched'
    Assert-EvidenceUnchanged $s9aBeforeMarker (Get-FileEvidenceSnapshot $s9aMarker) 'S9a owner marker untouched'
    Assert-EvidenceUnchanged $s9aBeforeLegacy (Get-FileEvidenceSnapshot $s9a.LegacyFile) 'S9a install dir untouched'
    $s9aCheckKey = $hkcu.OpenSubKey(($s9a.RegParent + '\MachineInstallV1'), $false)
    Assert-True ($null -ne $s9aCheckKey) 'S9a MachineInstallV1 registry key untouched'
    try {
        Assert-True ($s9aCheckKey.GetValue('ShellGeneration') -ceq ('e' * 64)) 'S9a ShellGeneration value intact'
        Assert-True ($s9aCheckKey.GetValue('InstallDirectory') -ceq $s9a.InstallDir) 'S9a InstallDirectory value intact'
    } finally { $s9aCheckKey.Dispose() }

    # 9b: Incomplete parent registry authority (Software\CloudSync without MachineInstallV1)
    $s9b = New-ScenarioDirs 's9b-incomplete-authority-parent'
    $s9bKey = $hkcu.CreateSubKey($s9b.RegParent, $true)
    try {
        $s9bKey.SetValue('UnknownResidue', 'keep-me', [Microsoft.Win32.RegistryValueKind]::String)
    } finally { $s9bKey.Dispose() }
    $s9bBeforeLegacy = Get-FileEvidenceSnapshot $s9b.LegacyFile
    $r9b = Invoke-FixtureScenario $s9b
    Assert-HoldResult $r9b '^HOLD\|precheck_machine_authority_parent_exists$' 'S9b incomplete parent authority'
    Assert-EvidenceUnchanged $s9bBeforeLegacy (Get-FileEvidenceSnapshot $s9b.LegacyFile) 'S9b install dir untouched'
    $s9bCheckKey = $hkcu.OpenSubKey($s9b.RegParent, $false)
    Assert-True ($null -ne $s9bCheckKey) 'S9b parent registry key untouched'
    try {
        Assert-True ($s9bCheckKey.GetValue('UnknownResidue') -ceq 'keep-me') 'S9b parent value intact'
    } finally { $s9bCheckKey.Dispose() }

    Write-Output "PASS: $passed assertions across all 9 isolated installer repair evidence-hold scenarios (extracted exact helper via Windows PowerShell 5.1 + static outer contract)"
    exit 0
} finally {
    foreach ($cleanup in $aclCleanups) {
        try { & $cleanup } catch {}
    }
    try { $hkcu.DeleteSubKeyTree($regTestBase, $false) } catch {}
    try {
        $parent = $hkcu.OpenSubKey('Software\CloudSyncRepairTest', $false)
        if ($null -ne $parent) {
            $empty = ($parent.SubKeyCount -eq 0 -and $parent.ValueCount -eq 0)
            $parent.Dispose()
            if ($empty) { $hkcu.DeleteSubKey('Software\CloudSyncRepairTest', $false) }
        }
    } catch {}
    $hkcu.Dispose()
    if (Test-Path -LiteralPath $sandboxRoot) {
        # Remove junctions safely before recursive removal
        Get-ChildItem -LiteralPath $sandboxRoot -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } |
            ForEach-Object { try { [IO.Directory]::Delete($_.FullName, $false) } catch {} }
        Remove-Item -LiteralPath $sandboxRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
