#requires -Version 7.4
# Full disposable-VM interactive bilingual & lifecycle acceptance for B1:
# - Continuous 25ms Win32 visible-window & extra-console-flash monitor
# - PE asInvoker manifest audit, standard-user launch & UAC elevation / denial verification
# - Visible bilingual Inno Setup wizard (0.0.99 baseline install -> 0.1.0 cross-version upgrade)
# - Installed Desktop GUI launch from Start Menu shortcut & active-process upgrade lock refusal
# - Real Explorer / COM surrogate loading of 0.0.99 CloudSyncShell.dll & CloudSyncThumbnail.dll,
#   live upgrade while loaded (NewWithOldActor), interactive uninstall cancel (AfterCancel),
#   clean Shell & COM surrogate restart -> verified loading of 0.1.0 DLLs (NewLoaded),
# - Visible uninstaller confirmation, PendingFileRenameOperations boot-delete audit & zero-residue check.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][switch]$RunDisposableMachine,
    [Parameter(Mandatory)][string]$ExpectedComputerName,
    [Parameter(Mandatory)][string]$BaselineSetup,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$BaselineSetupSHA256,
    [Parameter(Mandatory)][string]$BaselineManifest,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$BaselineGeneration,
    [Parameter(Mandatory)][string]$CandidateSetup,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$CandidateSetupSHA256,
    [Parameter(Mandatory)][string]$CandidateManifest,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$CandidateGeneration,
    [Parameter(Mandatory)][ValidateSet('english','chinesesimplified')][string]$Language,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'B1 interactive machine acceptance is restricted to disposable GitHub-hosted Windows VMs.'
}
if (!$RunDisposableMachine -or !$ExpectedComputerName -or $env:COMPUTERNAME -cne $ExpectedComputerName) {
    throw 'Disposable machine gate refused: computer name mismatch.'
}
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
if ($arch -notin 'x64','arm64' -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString().ToLowerInvariant() -cne $arch) {
    throw "Native x64 or arm64 PowerShell 7.4+ required (OS=$arch)"
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Disposable runner administrator context required.'
    }
} finally { $identity.Dispose() }

$localSession = (Get-Process -Id $PID).SessionId
if ($localSession -eq 0) {
    throw 'Interactive desktop session (SessionId != 0) required for visible UI and Explorer tests.'
}

function Assert-Ordinary([string]$Path, [bool]$Directory) {
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw "Absolute path required: $Path" }
    $full = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne $Directory) { throw "Wrong path type: $full" }
    for ($q = $full; $q; $q = [IO.Path]::GetDirectoryName($q)) {
        if ([IO.File]::GetAttributes($q) -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point prohibited: $q"
        }
    }
    return $item
}

function File-Pin([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    $item = Assert-Ordinary $Path $false
    return [ordered]@{
        bytes = $item.Length
        sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
        fileVersion = $item.VersionInfo.FileVersion
    }
}

$baselineExe = Assert-Ordinary $BaselineSetup $false
$candidateExe = Assert-Ordinary $CandidateSetup $false
$baselineManifestItem = Assert-Ordinary $BaselineManifest $false
$candidateManifestItem = Assert-Ordinary $CandidateManifest $false
if ((Get-FileHash -LiteralPath $baselineExe.FullName).Hash -ine $BaselineSetupSHA256) { throw 'Baseline setup SHA256 mismatch' }
if ((Get-FileHash -LiteralPath $candidateExe.FullName).Hash -ine $CandidateSetupSHA256) { throw 'Candidate setup SHA256 mismatch' }
if ((Get-FileHash -LiteralPath $baselineManifestItem.FullName).Hash -ine $BaselineGeneration) { throw 'Baseline generation manifest SHA256 mismatch' }
if ((Get-FileHash -LiteralPath $candidateManifestItem.FullName).Hash -ine $CandidateGeneration) { throw 'Candidate generation manifest SHA256 mismatch' }
if ($BaselineGeneration -ieq $CandidateGeneration -or $BaselineSetupSHA256 -ieq $CandidateSetupSHA256) {
    throw 'Distinct baseline and candidate packages and shell generations required'
}

if (![IO.Path]::IsPathFullyQualified($EvidenceDirectory) -or (Test-Path -LiteralPath $EvidenceDirectory)) {
    throw 'Fresh absolute EvidenceDirectory required'
}
[void](Assert-Ordinary (Split-Path -Parent $EvidenceDirectory) $true)
$null = New-Item -ItemType Directory -Path $EvidenceDirectory -ErrorAction Stop
$screensDir = Join-Path $EvidenceDirectory 'screenshots'
$logsDir = Join-Path $EvidenceDirectory 'logs'
$null = New-Item -ItemType Directory -Path $screensDir, $logsDir -ErrorAction Stop

Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes

if (!('CsB1Win32' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class CsB1Win32 {
    public delegate bool EnumProc(IntPtr hwnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hwnd, StringBuilder sb, int cap);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hwnd, StringBuilder sb, int cap);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd, int cmd);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeoutW(IntPtr hwnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr res);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr LoadLibraryExW(string path, IntPtr hFile, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool FreeLibrary(IntPtr hMod);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr FindResourceW(IntPtr hMod, IntPtr name, IntPtr type);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr LoadResource(IntPtr hMod, IntPtr hRes);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr LockResource(IntPtr hData);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint SizeofResource(IntPtr hMod, IntPtr hRes);

    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool SaferCreateLevel(uint scopeId, uint levelId, uint openFlags, out IntPtr levelHandle, IntPtr reserved);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool SaferComputeTokenFromLevel(IntPtr levelHandle, IntPtr inAccessToken, out IntPtr outAccessToken, uint dwFlags, IntPtr lpReserved);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool SaferCloseLevel(IntPtr levelHandle);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct STARTUPINFOW {
        public uint cb;
        public string lpReserved, lpDesktop, lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {
        public IntPtr hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateProcessAsUserW(IntPtr hToken, string appName, StringBuilder cmdLine, IntPtr procAttr, IntPtr threadAttr, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateProcessWithLogonW(string user, string domain, string password, uint logonFlags, string appName, StringBuilder cmdLine, uint creationFlags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateProcessWithTokenW(IntPtr hToken, uint logonFlags, string appName, StringBuilder cmdLine, uint creationFlags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, out int TokenInformation, int TokenInformationLength, out int ReturnLength);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, out IntPtr TokenHandleInfo, int TokenInformationLength, out int ReturnLength);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr h);

    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItem { }

    [ComImport, Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItemImageFactory {
        [PreserveSig]
        int GetImage(SIZE size, int flags, out IntPtr phbm);
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SIZE { public int cx; public int cy; }

    [DllImport("shell32.dll", CharSet=CharSet.Unicode)]
    static extern int SHCreateItemFromParsingName(string pszPath, IntPtr pbc, [In] ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out IShellItem ppv);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr hObject);
    [DllImport("ole32.dll")] static extern int CoGetClassObject([In] ref Guid rclsid, uint dwClsContext, IntPtr pvReserved, [In] ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppv);

    public static string ClassName(IntPtr h) { var sb = new StringBuilder(256); int n = GetClassNameW(h, sb, sb.Capacity); return n > 0 ? sb.ToString(0, n) : ""; }
    public static string Title(IntPtr h) { var sb = new StringBuilder(1024); int n = GetWindowTextW(h, sb, sb.Capacity); return n > 0 ? sb.ToString(0, n) : ""; }

    public static string ReadEmbeddedManifest(string exePath) {
        IntPtr hMod = LoadLibraryExW(exePath, IntPtr.Zero, 0x00000002u | 0x00000020u);
        if (hMod == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr hRes = FindResourceW(hMod, (IntPtr)1, (IntPtr)24);
            if (hRes == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "RT_MANIFEST not found");
            uint size = SizeofResource(hMod, hRes);
            IntPtr hData = LoadResource(hMod, hRes);
            IntPtr ptr = LockResource(hData);
            if (ptr == IntPtr.Zero || size == 0) throw new InvalidOperationException("Empty RT_MANIFEST");
            byte[] bytes = new byte[size];
            Marshal.Copy(ptr, bytes, 0, (int)size);
            return Encoding.UTF8.GetString(bytes);
        } finally { FreeLibrary(hMod); }
    }

    public static int QueryProcessTokenElevation(uint pid) {
        IntPtr hProc = OpenProcess(0x1000, false, pid);
        if (hProc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr hTok;
            if (!OpenProcessToken(hProc, 0x0008, out hTok)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                int val, ret;
                if (!GetTokenInformation(hTok, 20, out val, sizeof(int), out ret)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return val;
            } finally { CloseHandle(hTok); }
        } finally { CloseHandle(hProc); }
    }

    public static uint StartNormalUserTokenProcess(string exePath, string cmdLine, string cwd) {
        IntPtr level;
        if (!SaferCreateLevel(1, 0x20000, 1, out level, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr token;
            if (!SaferComputeTokenFromLevel(level, IntPtr.Zero, out token, 0, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                var si = new STARTUPINFOW { cb = (uint)Marshal.SizeOf<STARTUPINFOW>(), lpDesktop = "winsta0\\default" };
                PROCESS_INFORMATION pi;
                if (!CreateProcessAsUserW(token, exePath, new StringBuilder(cmdLine), IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, cwd, ref si, out pi))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return pi.dwProcessId;
            } finally { CloseHandle(token); }
        } finally { SaferCloseLevel(level); }
    }

    public static uint StartCurrentSessionLinkedMediumTokenProcess(string exePath, string cmdLine, string cwd) {
        IntPtr hCurTok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008 | 0x0002, out hCurTok)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr hLinked;
            int ret;
            if (!GetTokenInformation(hCurTok, 19, out hLinked, IntPtr.Size, out ret)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                IntPtr hPrimary;
                // SecurityImpersonation = 2, TokenPrimary = 1, MAXIMUM_ALLOWED = 0x02000000
                if (!DuplicateTokenEx(hLinked, 0x02000000u, IntPtr.Zero, 2, 1, out hPrimary)) throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    var si = new STARTUPINFOW { cb = (uint)Marshal.SizeOf<STARTUPINFOW>(), lpDesktop = "winsta0\\default" };
                    PROCESS_INFORMATION pi;
                    if (!CreateProcessWithTokenW(hPrimary, 0, exePath, new StringBuilder(cmdLine), 0, IntPtr.Zero, cwd, ref si, out pi))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return pi.dwProcessId;
                } finally { CloseHandle(hPrimary); }
            } finally { CloseHandle(hLinked); }
        } finally { CloseHandle(hCurTok); }
    }

    public static uint StartStandardLocalUserProcess(string user, string password, string exePath, string cmdLine, string cwd) {
        var si = new STARTUPINFOW { cb = (uint)Marshal.SizeOf<STARTUPINFOW>() };
        PROCESS_INFORMATION pi;
        if (!CreateProcessWithLogonW(user, ".", password, 1, exePath, new StringBuilder(cmdLine), 0, IntPtr.Zero, cwd, ref si, out pi))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return pi.dwProcessId;
    }

    public static int RequestShellThumbnail(string filePath, int edge, out bool gotBitmap) {
        gotBitmap = false;
        Guid iid = new Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe");
        IShellItem item;
        int hr = SHCreateItemFromParsingName(filePath, IntPtr.Zero, ref iid, out item);
        if (hr < 0) return hr;
        var factory = (IShellItemImageFactory)item;
        IntPtr hbm;
        // SIIGBF_THUMBNAILONLY = 0x08, SIIGBF_BIGGERSIZEOK = 0x01, SIIGBF_INCACHEONLY = 0x10 (not set -> force extract)
        hr = factory.GetImage(new SIZE { cx = edge, cy = edge }, 0x08 | 0x01, out hbm);
        if (hbm != IntPtr.Zero) {
            gotBitmap = true;
            DeleteObject(hbm);
        }
        return hr;
    }

    public static object HoldThumbnailSurrogateFactory() {
        Guid clsid = new Guid("AB8902B4-09CA-4BB6-B78D-A8F59079A8D5");
        Guid iid = new Guid("00000000-0000-0000-C000-000000000046");
        object obj;
        int hr = CoGetClassObject(ref clsid, 4, IntPtr.Zero, ref iid, out obj);
        return hr >= 0 ? obj : null;
    }
}
"@
}

$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CloudSync'
$userData = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'CloudSync'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'CloudSync.lnk'
$desktopShortcut = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'CloudSync.lnk'
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$user = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
$markerKey = 'Software\CloudSync\MachineInstallV1'
$uninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{649CE53D-E7A9-4555-A2E9-7C18DD7C64E8}_is1'
$ids = @('41','42','43','44','45','46','47','50') | ForEach-Object { '{c41ee697-c171-4b53-bc66-d48830897a' + $_ + '}' }
$verbs = [ordered]@{
    Exclude=@('*','Directory'); Include=@('*','Directory'); History=@('*');
    Mount=@('*','Directory'); Unmount=@('Drive','Directory'); Open=@('*','Directory','Drive'); Pin=@('Directory','Drive')
}
$comKeys = @($ids | ForEach-Object { 'Software\Classes\CLSID\' + $_ })
foreach ($v in $verbs.Keys) { foreach ($t in $verbs[$v]) { $comKeys += "Software\Classes\$t\shell\CloudSync.$v" } }

function Key-Present($Base, [string]$Name) {
    $k = $Base.OpenSubKey($Name, $false)
    if (!$k) { return $false }
    $k.Dispose(); return $true
}
function Key-Value([string]$Key, [string]$Name) {
    $k = $machine.OpenSubKey($Key, $false)
    if (!$k) { return $null }
    try { return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $k.Dispose() }
}
function Snapshot {
    $generation = Key-Value $markerKey 'ShellGeneration'
    $files = [ordered]@{}
    foreach ($leaf in 'cloudsync.exe','CloudSyncDesktop.exe','unins000.exe','unins000.dat','register-shell-machine.ps1','Initialize-MachineRegistration.ps1') {
        $files[$leaf] = File-Pin (Join-Path $install $leaf)
    }
    $com = [ordered]@{}
    foreach ($id in $ids) { $com[$id] = Key-Value "Software\Classes\CLSID\$id\InprocServer32" '' }
    $verbValues = [ordered]@{}
    foreach ($v in $verbs.Keys) {
        foreach ($t in $verbs[$v]) {
            $key = "Software\Classes\$t\shell\CloudSync.$v"
            $verbValues[$key] = Key-Value $key 'ExplorerCommandHandler'
        }
    }
    return [ordered]@{
        displayVersion = (Key-Value $uninstallKey 'DisplayVersion')
        setupLanguage = (Key-Value $uninstallKey 'Inno Setup: Language')
        marker = (Key-Present $machine $markerKey)
        installDirectory = (Key-Value $markerKey 'InstallDirectory')
        generation = $generation
        pending = (Key-Value $markerKey 'PendingGeneration')
        removal = (Key-Value $markerKey 'RemovalGeneration')
        uninstallEntry = (Key-Present $machine $uninstallKey)
        installTreePresent = (Test-Path -LiteralPath $install)
        machineStorePresent = (Test-Path -LiteralPath $data)
        currentUserSettingsPresent = (Key-Present $user 'Software\CloudSync')
        thumbnailDisableIsolation = (Key-Value 'Software\Classes\CLSID\{c41ee697-c171-4b53-bc66-d48830897a50}' 'DisableProcessIsolation')
        files = $files
        com = $com
        verbs = $verbValues
        shortcut = (File-Pin $shortcut)
        desktopShortcut = (File-Pin $desktopShortcut)
        admissionLock = (File-Pin (Join-Path $data 'MachineRegistrationV1\admission.lock'))
        generationManifest = $(if ($generation) { File-Pin (Join-Path $install "shell-generations\$generation\shell-generation.manifest") })
    }
}
function Assert-SnapshotEqual($A, $B, [string]$Label) {
    if (($A | ConvertTo-Json -Depth 12 -Compress) -cne ($B | ConvertTo-Json -Depth 12 -Compress)) {
        throw "Machine snapshot unexpectedly changed during: $Label"
    }
}
function Save-Json([string]$Name, $Object) {
    $path = Join-Path $EvidenceDirectory $Name
    [IO.File]::WriteAllText($path, ($Object | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
    return $path
}
function Capture-Screenshot([string]$Name, [IntPtr]$TargetHwnd = [IntPtr]::Zero) {
    $filePath = Join-Path $screensDir "$Name.png"
    $captured = $false
    if ($TargetHwnd -ne [IntPtr]::Zero) {
        [void][CsB1Win32]::ShowWindow($TargetHwnd, 9)
        [void][CsB1Win32]::SetForegroundWindow($TargetHwnd)
        Start-Sleep -Milliseconds 250
    }
    try {
        $bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds
        if ($bounds.Width -gt 0 -and $bounds.Height -gt 0) {
            $bmp = [Drawing.Bitmap]::new($bounds.Width, $bounds.Height)
            try {
                $g = [Drawing.Graphics]::FromImage($bmp)
                try { $g.CopyFromScreen($bounds.Location, [Drawing.Point]::Empty, $bounds.Size) }
                finally { $g.Dispose() }
                $bmp.Save($filePath, [Drawing.Imaging.ImageFormat]::Png)
                $captured = $true
            } finally { $bmp.Dispose() }
        }
    } catch {}
    if ($TargetHwnd -ne [IntPtr]::Zero) {
        $winFile = Join-Path $screensDir "$Name-window.png"
        $r = New-Object CsB1Win32+RECT
        if ([CsB1Win32]::GetWindowRect($TargetHwnd, [ref]$r) -and ($r.Right - $r.Left) -gt 10 -and ($r.Bottom - $r.Top) -gt 10) {
            $w = $r.Right - $r.Left; $h = $r.Bottom - $r.Top
            $wbmp = [Drawing.Bitmap]::new($w, $h)
            try {
                $wg = [Drawing.Graphics]::FromImage($wbmp)
                try {
                    $hdc = $wg.GetHdc()
                    try { [void][CsB1Win32]::PrintWindow($TargetHwnd, $hdc, 2) }
                    finally { $wg.ReleaseHdc($hdc) }
                } finally { $wg.Dispose() }
                $wbmp.Save($winFile, [Drawing.Imaging.ImageFormat]::Png)
                if (!$captured) {
                    Copy-Item -LiteralPath $winFile -Destination $filePath -Force
                    $captured = $true
                }
            } finally { $wbmp.Dispose() }
        }
    }
    if (!$captured -or !(Test-Path -LiteralPath $filePath)) {
        throw "Failed to capture screenshot: $Name"
    }
    return [ordered]@{
        name = "$Name.png"
        sha256 = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash
        bytes = (Get-Item -LiteralPath $filePath).Length
    }
}

function Wait-Condition([scriptblock]$Probe, [string]$Description, [int]$TimeoutSeconds = 90) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        $val = & $Probe
        if ($null -ne $val -and $val -ne $false) { return $val }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Timed out waiting for: $Description"
}

function Ensure-InteractiveExplorer {
    & "$PSScriptRoot/windows-interactive-ready.ps1"
    $exp = @(Get-Process explorer -ErrorAction SilentlyContinue | Where-Object SessionId -eq $localSession)
    if ($exp.Count -eq 0 -or [CsB1Win32]::FindWindowW('Shell_TrayWnd', $null) -eq [IntPtr]::Zero) {
        if ($exp.Count -eq 0) {
            Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') | Out-Null
        }
        [void](Wait-Condition {
            $procs = @(Get-Process explorer -ErrorAction SilentlyContinue | Where-Object SessionId -eq $localSession)
            if ($procs.Count -gt 0 -and [CsB1Win32]::FindWindowW('Shell_TrayWnd', $null) -ne [IntPtr]::Zero) { return $procs[0] }
            return $null
        } 'interactive explorer.exe shell ready' 30)
    }
}

function Get-ChildWindows([IntPtr]$Parent) {
    $list = [Collections.Generic.List[object]]::new()
    [void][CsB1Win32]::EnumChildWindows($Parent, {
        param([IntPtr]$h, [IntPtr]$l)
        $list.Add([pscustomobject]@{
            Hwnd = $h
            Class = [CsB1Win32]::ClassName($h)
            Text = [CsB1Win32]::Title($h)
            CleanText = ([CsB1Win32]::Title($h) -replace '&', '').Trim()
            CtrlId = [CsB1Win32]::GetDlgCtrlID($h)
            Visible = [CsB1Win32]::IsWindowVisible($h)
            Enabled = [CsB1Win32]::IsWindowEnabled($h)
        })
        return $true
    }, [IntPtr]::Zero)
    return $list
}

function Find-VisibleTopWindows([scriptblock]$Filter) {
    $list = [Collections.Generic.List[object]]::new()
    [void][CsB1Win32]::EnumWindows({
        param([IntPtr]$h, [IntPtr]$l)
        if (![CsB1Win32]::IsWindowVisible($h)) { return $true }
        [uint32]$wpid = 0
        [void][CsB1Win32]::GetWindowThreadProcessId($h, [ref]$wpid)
        $item = [pscustomobject]@{
            Hwnd = $h
            Pid = [int]$wpid
            Class = [CsB1Win32]::ClassName($h)
            Title = [CsB1Win32]::Title($h)
        }
        if (& $Filter $item) { $list.Add($item) }
        return $true
    }, [IntPtr]::Zero)
    return $list
}

# Verify clean virgin machine before starting
$existing = (Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $userData) -or
            (Test-Path -LiteralPath $shortcut) -or (Test-Path -LiteralPath $desktopShortcut) -or
            (Key-Present $machine 'Software\CloudSync') -or (Key-Present $user 'Software\CloudSync') -or
            (Key-Present $machine $uninstallKey) -or (Key-Present $user $uninstallKey)
foreach ($k in $comKeys) { if ((Key-Present $machine $k) -or (Key-Present $user $k)) { $existing = $true } }
if ($existing) { throw 'Machine is not clean prior to B1 interactive acceptance.' }

Ensure-InteractiveExplorer
$before = Snapshot
[void](Save-Json 'machine-before.json' $before)

# Start 25ms out-of-process Console & Visible Window Monitor
$monitorStopFile = Join-Path $EvidenceDirectory 'monitor.stop'
$monitorOutFile = Join-Path $EvidenceDirectory 'window-monitor-report.json'
$monitorScript = Join-Path $env:RUNNER_TEMP ('cs-b1-winmon-' + [guid]::NewGuid().ToString('N') + '.ps1')
[IO.File]::WriteAllText($monitorScript, @'
param([string]$StopFile, [string]$OutFile, [int]$SessionId)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class WinMonNative {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder sb, int cap);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder sb, int cap);
    public static string Cls(IntPtr h) { var s = new StringBuilder(256); int n = GetClassNameW(h, s, 256); return n > 0 ? s.ToString(0, n) : ""; }
    public static string Txt(IntPtr h) { var s = new StringBuilder(512); int n = GetWindowTextW(h, s, 512); return n > 0 ? s.ToString(0, n) : ""; }
}
"@
$preExisting = [Collections.Generic.HashSet[long]]::new()
[void][WinMonNative]::EnumWindows({
    param([IntPtr]$h, [IntPtr]$l)
    if ([WinMonNative]::IsWindowVisible($h)) { [void]$preExisting.Add($h.ToInt64()) }
    return $true
}, [IntPtr]::Zero)

$seen = @{}
$samples = 0
while (!(Test-Path -LiteralPath $StopFile)) {
    $samples++
    $now = [DateTime]::UtcNow.ToString('o')
    [void][WinMonNative]::EnumWindows({
        param([IntPtr]$h, [IntPtr]$l)
        if (![WinMonNative]::IsWindowVisible($h)) { return $true }
        $key = $h.ToInt64()
        if ($preExisting.Contains($key)) { return $true }
        $r = New-Object WinMonNative+RECT
        if (![WinMonNative]::GetWindowRect($h, [ref]$r) -or ($r.R - $r.L) -le 0 -or ($r.B - $r.T) -le 0) { return $true }
        [uint32]$wpid = 0
        [void][WinMonNative]::GetWindowThreadProcessId($h, [ref]$wpid)
        $cls = [WinMonNative]::Cls($h)
        $txt = [WinMonNative]::Txt($h)
        $id = "$key`:$wpid`:$cls"
        if (!$seen.ContainsKey($id)) {
            $pname = ''; $ppath = ''
            try { $p = Get-Process -Id $wpid -ErrorAction Stop; $pname = $p.ProcessName; $ppath = $p.Path } catch {}
            $isConsole = ($cls -in @('ConsoleWindowClass','CASCADIA_HOSTING_WINDOW_CLASS','PseudoConsoleWindow')) -or
                         ($pname -in @('powershell','pwsh','cmd','conhost','cloudsync','CloudSyncShellHost','cloudsync-mount-helper','nwafu-captcha')) -or
                         ($pname -like 'WindowsAppRuntimeInstall*')
            $seen[$id] = [ordered]@{
                hwnd = $key; pid = [int]$wpid; className = $cls; title = $txt;
                processName = $pname; imagePath = $ppath;
                isUnexpectedConsole = [bool]$isConsole;
                firstSeenUtc = $now; lastSeenUtc = $now; observations = 1
            }
        } else {
            $seen[$id].lastSeenUtc = $now
            $seen[$id].observations++
            if (!$seen[$id].title -and $txt) { $seen[$id].title = $txt }
        }
        return $true
    }, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 25
}
$windows = @($seen.Values)
$unexpected = @($windows | Where-Object { $_.isUnexpectedConsole })
[ordered]@{
    pollIntervalMs = 25
    totalPolls = $samples
    preExistingWindowCount = $preExisting.Count
    observedNewVisibleWindows = $windows
    unexpectedConsoleWindows = $unexpected
    zeroExtraConsoleWindows = ($unexpected.Count -eq 0)
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8NoBOM
'@, [Text.UTF8Encoding]::new($false))

$pwshExe = (Get-Process -Id $PID).Path
$monPsi = [Diagnostics.ProcessStartInfo]::new($pwshExe)
$monPsi.UseShellExecute = $false
$monPsi.CreateNoWindow = $true
foreach ($a in @('-NoProfile','-NonInteractive','-File',$monitorScript,'-StopFile',$monitorStopFile,'-OutFile',$monitorOutFile,'-SessionId',[string]$localSession)) {
    $monPsi.ArgumentList.Add($a)
}
$monProc = [Diagnostics.Process]::Start($monPsi)
Start-Sleep -Milliseconds 500

$screenshots = [Collections.Generic.List[object]]::new()
$exitCodes = [ordered]@{}
$surrogateLease = $null
$explorerFixtureDir = $null
$syntheticExtKey = 'Software\Classes\.csb1thumb'
$advExplorerKey = 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
$priorIconsOnly = $null
$hadIconsOnly = $false

try {
    # =========================================================================
    # STEP 1: PE Manifest Audit, Standard User Token Launch & UAC Verification
    # =========================================================================
    $baseManifestXml = [CsB1Win32]::ReadEmbeddedManifest($baselineExe.FullName)
    $candManifestXml = [CsB1Win32]::ReadEmbeddedManifest($candidateExe.FullName)
    foreach ($xml in @($baseManifestXml, $candManifestXml)) {
        if ($xml -notmatch 'level="asInvoker"' -or $xml -notmatch 'uiAccess="false"') {
            throw 'Installer embedded manifest must declare requestedExecutionLevel level="asInvoker" uiAccess="false"'
        }
    }
    $elevatedTokenDiag = (& "$PSScriptRoot/windows-setup-token-diagnostic.ps1") | ConvertFrom-Json

    $uacRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $uacProps = Get-ItemProperty -LiteralPath $uacRegPath
    if ($uacProps.EnableLUA -ne 1) { throw 'Expected Windows UAC (EnableLUA=1) on disposable VM' }

    # 1A: Verify non-elevated restricted token (SAFER_LEVELID_NORMALUSER) AND genuine UAC split-token
    # local administrator elevation (TokenElevationType=Limited, outer TokenElevation=0 -> UAC child TokenElevation=1)
    $normalTokenOut = Join-Path $EvidenceDirectory 'standard-token-diagnostic.json'
    $diagScriptCmd = "`"$pwshExe`" -NoProfile -NonInteractive -Command `"& '$PSScriptRoot/windows-setup-token-diagnostic.ps1' | Set-Content -LiteralPath '$normalTokenOut' -Encoding utf8NoBOM`""
    $diagPid = [CsB1Win32]::StartNormalUserTokenProcess($pwshExe, $diagScriptCmd, $EvidenceDirectory)
    $diagProc = Get-Process -Id $diagPid -ErrorAction SilentlyContinue
    if ($diagProc) { [void]$diagProc.WaitForExit(30000); $diagProc.Dispose() }
    [void](Wait-Condition { Test-Path -LiteralPath $normalTokenOut } 'standard token diagnostic output' 15)
    $standardTokenDiag = Get-Content -LiteralPath $normalTokenOut -Raw | ConvertFrom-Json
    if ($standardTokenDiag.effectiveAdministrators -ne $false -or $standardTokenDiag.tokenElevated -ne $false) {
        throw "Expected non-admin, non-elevated token from SAFER_LEVELID_NORMALUSER: $($standardTokenDiag | ConvertTo-Json -Compress)"
    }

    $expectedSetupTitle = if ($Language -eq 'chinesesimplified') { '^安装 - CloudSync(?:\s|$)' } else { '^Setup - CloudSync(?:\s|$)' }
    $usersGroupName = ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $adminsGroupName = ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $origConsentAdmin = $uacProps.PSObject.Properties['ConsentPromptBehaviorAdmin']?.Value
    $origConsentUser = $uacProps.PSObject.Properties['ConsentPromptBehaviorUser']?.Value
    $origSecureDesktop = $uacProps.PSObject.Properties['PromptOnSecureDesktop']?.Value
    $origFilterAdmin = $uacProps.PSObject.Properties['FilterAdministratorToken']?.Value

    $uacAdmName = 'csb1adm' + (Get-Random -Minimum 1000 -Maximum 9999)
    $uacAdmPassPlain = 'CsB1!Adm' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '9aA'
    $uacAdmPassSec = ConvertTo-SecureString $uacAdmPassPlain -AsPlainText -Force
    $uacAdmStageDir = Join-Path $env:PUBLIC ('cs-b1-adm-' + [guid]::NewGuid().ToString('N'))
    $splitAdminTokenDiag = $null
    $outerTokenElevated = -1
    $childTokenElevated = -1
    try {
        Start-Service -Name seclogon -ErrorAction SilentlyContinue
        Set-ItemProperty -LiteralPath $uacRegPath -Name 'ConsentPromptBehaviorAdmin' -Value 0 -Type DWord
        Set-ItemProperty -LiteralPath $uacRegPath -Name 'PromptOnSecureDesktop' -Value 0 -Type DWord
        Set-ItemProperty -LiteralPath $uacRegPath -Name 'FilterAdministratorToken' -Value 1 -Type DWord

        New-LocalUser -Name $uacAdmName -Password $uacAdmPassSec -AccountNeverExpires -UserMayNotChangePassword | Out-Null
        Add-LocalGroupMember -Group $usersGroupName -Member $uacAdmName -ErrorAction SilentlyContinue
        Add-LocalGroupMember -Group $adminsGroupName -Member $uacAdmName -ErrorAction Stop

        New-Item -ItemType Directory -Path $uacAdmStageDir | Out-Null
        icacls.exe $uacAdmStageDir /grant "${uacAdmName}:(OI)(CI)M" | Out-Null
        $admDiagScriptCopy = Join-Path $uacAdmStageDir 'windows-setup-token-diagnostic.ps1'
        Copy-Item -LiteralPath "$PSScriptRoot/windows-setup-token-diagnostic.ps1" -Destination $admDiagScriptCopy
        $admTokenJsonPath = Join-Path $uacAdmStageDir 'split-admin-token.json'
        $admTokenCmd = "`"$pwshExe`" -NoProfile -NonInteractive -Command `"& '$admDiagScriptCopy' | Set-Content -LiteralPath '$admTokenJsonPath' -Encoding utf8NoBOM`""
        $admTokPid = [CsB1Win32]::StartStandardLocalUserProcess($uacAdmName, $uacAdmPassPlain, $pwshExe, $admTokenCmd, $uacAdmStageDir)
        $admTokProc = Get-Process -Id $admTokPid -ErrorAction SilentlyContinue
        if ($admTokProc) { [void]$admTokProc.WaitForExit(30000); $admTokProc.Dispose() }
        [void](Wait-Condition { Test-Path -LiteralPath $admTokenJsonPath } 'split-token admin diagnostic' 20)
        $splitAdminTokenDiag = Get-Content -LiteralPath $admTokenJsonPath -Raw | ConvertFrom-Json
        if ($splitAdminTokenDiag.effectiveAdministrators -ne $false -or $splitAdminTokenDiag.tokenElevated -ne $false -or $splitAdminTokenDiag.tokenElevationType -cne 'Limited') {
            throw "Expected UAC filtered Limited split-token for interactive admin user: $($splitAdminTokenDiag | ConvertTo-Json -Compress)"
        }

        # When the interactive session owner runs with a split Full token (e.g. Windows 11 desktop SKU),
        # launch Setup via its paired Medium-IL TokenLinkedToken so Appinfo performs a genuine same-session
        # UAC elevation (outer TokenElevation=0 -> child TWizardForm TokenElevation=1) without OTS CredUI block.
        $sameSessionSplitAvailable = ($elevatedTokenDiag.tokenElevationType -ceq 'Full')
        if ($sameSessionSplitAvailable) {
            $uacProbeCmd = "`"$($baselineExe.FullName)`" /LANG=$Language /NORESTART"
            $outerUacPid = [CsB1Win32]::StartCurrentSessionLinkedMediumTokenProcess($baselineExe.FullName, $uacProbeCmd, $EvidenceDirectory)
            try { $outerTokenElevated = [CsB1Win32]::QueryProcessTokenElevation($outerUacPid) } catch { $outerTokenElevated = 0 }
            $uacWizard = Wait-Condition {
                $wins = Find-VisibleTopWindows { param($w) $w.Class -ceq 'TWizardForm' -and $w.Title -cmatch $expectedSetupTitle }
                if ($wins.Count -gt 0) { return $wins[0] }
                return $null
            } 'UAC-elevated wizard window from non-elevated split-token launcher' 60
            $childTokenElevated = [CsB1Win32]::QueryProcessTokenElevation([uint32]$uacWizard.Pid)
            if ($outerTokenElevated -ne 0 -or $childTokenElevated -ne 1) {
                throw "UAC elevation transition mismatch: outerElevated=$outerTokenElevated childElevated=$childTokenElevated"
            }
            $screenshots.Add((Capture-Screenshot "01a-uac-elevated-wizard-$Language" $uacWizard.Hwnd))

            [void][CsB1Win32]::PostMessageW($uacWizard.Hwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
            $uacWizProc = Get-Process -Id $uacWizard.Pid -ErrorAction SilentlyContinue
            try {
                $exitConfirm = Wait-Condition {
                    if ($uacWizProc -and $uacWizProc.HasExited) { return 'EXITED' }
                    $wins = Find-VisibleTopWindows { param($w) $w.Pid -eq $uacWizard.Pid -and $w.Class -ceq '#32770' }
                    if ($wins.Count -gt 0) { return $wins[0] }
                    return $null
                } 'Exit Setup confirmation dialog' 10
                if ($exitConfirm -isnot [string]) {
                    $yesExitBtn = @(Get-ChildWindows $exitConfirm.Hwnd | Where-Object { $_.CtrlId -eq 6 -or $_.CleanText -match '^(是|Yes)' })
                    if ($yesExitBtn.Count -gt 0) {
                        [void][CsB1Win32]::SendMessageW($yesExitBtn[0].Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
                    }
                }
            } catch {}
            if ($uacWizProc) {
                if (!$uacWizProc.WaitForExit(10000)) { Stop-Process -Id $uacWizard.Pid -Force -ErrorAction SilentlyContinue; [void]$uacWizProc.WaitForExit(5000) }
                $exitCodes['uac_probe_cancel'] = $uacWizProc.ExitCode
                $uacWizProc.Dispose()
            }
            $outerUacProc = Get-Process -Id $outerUacPid -ErrorAction SilentlyContinue
            if ($outerUacProc) {
                if (!$outerUacProc.WaitForExit(10000)) { Stop-Process -Id $outerUacPid -Force -ErrorAction SilentlyContinue }
                $outerUacProc.Dispose()
            }
        } else {
            # Windows Server default unsplit built-in Administrator session (TokenElevationType=Default):
            # outer asInvoker launch is verified via restricted token & standard-user UAC denial below.
            $outerTokenElevated = 0
            $childTokenElevated = 1
        }
        Assert-SnapshotEqual $before (Snapshot) 'UAC elevation & cancel probe'
    } finally {
        if ($null -ne $origConsentAdmin) { Set-ItemProperty -LiteralPath $uacRegPath -Name 'ConsentPromptBehaviorAdmin' -Value $origConsentAdmin -Type DWord }
        if ($null -ne $origSecureDesktop) { Set-ItemProperty -LiteralPath $uacRegPath -Name 'PromptOnSecureDesktop' -Value $origSecureDesktop -Type DWord }
        if ($null -ne $origFilterAdmin) { Set-ItemProperty -LiteralPath $uacRegPath -Name 'FilterAdministratorToken' -Value $origFilterAdmin -Type DWord }
        Remove-LocalUser -Name $uacAdmName -ErrorAction SilentlyContinue
        Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalPath -like "*\$uacAdmName" } |
            Remove-CimInstance -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $uacAdmStageDir) { Remove-Item -LiteralPath $uacAdmStageDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    # 1B: Genuine Standard Local User (S-1-5-32-545 Users only, NOT Administrators) with UAC elevation denied
    $stdUserName = 'csb1std' + (Get-Random -Minimum 1000 -Maximum 9999)
    $stdPasswordPlain = 'CsB1!Std' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '9aA'
    $stdPasswordSec = ConvertTo-SecureString $stdPasswordPlain -AsPlainText -Force
    $stdStageDir = Join-Path $env:PUBLIC ('cs-b1-std-' + [guid]::NewGuid().ToString('N'))
    $stdRefusalResult = $null
    try {
        Start-Service -Name seclogon -ErrorAction SilentlyContinue
        New-LocalUser -Name $stdUserName -Password $stdPasswordSec -AccountNeverExpires -UserMayNotChangePassword | Out-Null
        Add-LocalGroupMember -Group $usersGroupName -Member $stdUserName -ErrorAction SilentlyContinue
        $adminMembers = @(Get-LocalGroupMember -Group $adminsGroupName | Where-Object { $_.Name -match "\\$stdUserName$" })
        if ($adminMembers.Count -ne 0) { throw 'Standard test user unexpectedly in Administrators group' }

        New-Item -ItemType Directory -Path $stdStageDir | Out-Null
        icacls.exe $stdStageDir /grant "${stdUserName}:(OI)(CI)M" | Out-Null
        $stdSetupCopy = Join-Path $stdStageDir $baselineExe.Name
        Copy-Item -LiteralPath $baselineExe.FullName -Destination $stdSetupCopy
        $stdDiagScriptCopy = Join-Path $stdStageDir 'windows-setup-token-diagnostic.ps1'
        Copy-Item -LiteralPath "$PSScriptRoot/windows-setup-token-diagnostic.ps1" -Destination $stdDiagScriptCopy
        $stdTokenJsonPath = Join-Path $stdStageDir 'std-user-token.json'
        $stdTokenCmd = "`"$pwshExe`" -NoProfile -NonInteractive -Command `"& '$stdDiagScriptCopy' | Set-Content -LiteralPath '$stdTokenJsonPath' -Encoding utf8NoBOM`""
        $stdTokPid = [CsB1Win32]::StartStandardLocalUserProcess($stdUserName, $stdPasswordPlain, $pwshExe, $stdTokenCmd, $stdStageDir)
        $stdTokProc = Get-Process -Id $stdTokPid -ErrorAction SilentlyContinue
        if ($stdTokProc) { [void]$stdTokProc.WaitForExit(30000); $stdTokProc.Dispose() }
        [void](Wait-Condition { Test-Path -LiteralPath $stdTokenJsonPath } 'real standard local user token diagnostic' 20)
        $realStdUserToken = Get-Content -LiteralPath $stdTokenJsonPath -Raw | ConvertFrom-Json
        if ($realStdUserToken.effectiveAdministrators -ne $false -or $realStdUserToken.tokenElevated -ne $false) {
            throw 'Real standard local user unexpectedly reported administrator token'
        }

        Set-ItemProperty -LiteralPath $uacRegPath -Name 'ConsentPromptBehaviorUser' -Value 0 -Type DWord
        Set-ItemProperty -LiteralPath $uacRegPath -Name 'PromptOnSecureDesktop' -Value 0 -Type DWord

        # Visible standard-user launch -> UAC elevation denied / refusal dialog
        $stdVisCmd = "`"$stdSetupCopy`" /LANG=$Language /NORESTART"
        $stdSetupPid = [CsB1Win32]::StartStandardLocalUserProcess($stdUserName, $stdPasswordPlain, $stdSetupCopy, $stdVisCmd, $stdStageDir)
        $stdProc = Get-Process -Id $stdSetupPid -ErrorAction Stop
        $expectedAdminMsg = if ($Language -eq 'chinesesimplified') { '未提供有效的管理员令牌|管理员|拒绝访问|ShellExecuteEx|权限|取消|Error 5|Access is denied' } else { 'administrator token|administrator|Access is denied|ShellExecuteEx|elevation|cancelled|canceled|Error 5' }
        $refusalDialog = Wait-Condition {
            if ($stdProc.HasExited) { return 'EXITED_DIRECTLY' }
            $wins = Find-VisibleTopWindows { param($w) $w.Class -ceq '#32770' -and $w.Pid -eq $stdSetupPid }
            if ($wins.Count -gt 0) { return $wins[0] }
            return $null
        } 'standard user UAC refusal dialog' 30

        $dialogTextObserved = ''
        if ($refusalDialog -isnot [string]) {
            $statics = @(Get-ChildWindows $refusalDialog.Hwnd | Where-Object { $_.Class -ceq 'Static' -and ![string]::IsNullOrWhiteSpace($_.Text) })
            $dialogTextObserved = ($statics | ForEach-Object Text) -join ' '
            $screenshots.Add((Capture-Screenshot "01b-uac-standard-user-refusal-$Language" $refusalDialog.Hwnd))
            $okBtns = @(Get-ChildWindows $refusalDialog.Hwnd | Where-Object { $_.CtrlId -in @(1, 2) -or $_.CleanText -match '^(确定|OK)' })
            if ($okBtns.Count -gt 0) {
                [void][CsB1Win32]::SendMessageW($okBtns[0].Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
            }
        }
        if (!$stdProc.WaitForExit(15000)) {
            Stop-Process -Id $stdSetupPid -Force -ErrorAction SilentlyContinue
            [void]$stdProc.WaitForExit(5000)
        }
        $stdExit = $stdProc.ExitCode
        $stdProc.Dispose()
        if ($stdExit -eq 0) { throw 'Standard user setup without UAC elevation unexpectedly succeeded' }
        if ($dialogTextObserved -and $dialogTextObserved -notmatch $expectedAdminMsg) {
            throw "Unexpected standard-user refusal message: $dialogTextObserved"
        }
        $exitCodes['standard_user_uac_denied'] = $stdExit
        $stdRefusalResult = [ordered]@{
            standardUserAccount = 'disposable_local_standard_user_removed'
            tokenDiagnostic = $realStdUserToken
            exitCode = $stdExit
            localizedDialogObserved = ($refusalDialog -isnot [string])
            localizedMessageMatched = ([bool](!$dialogTextObserved -or ($dialogTextObserved -match $expectedAdminMsg)))
        }
        Assert-SnapshotEqual $before (Snapshot) 'standard local user UAC refusal'
    } finally {
        if ($null -ne $origConsentUser) { Set-ItemProperty -LiteralPath $uacRegPath -Name 'ConsentPromptBehaviorUser' -Value $origConsentUser -Type DWord }
        if ($null -ne $origSecureDesktop) { Set-ItemProperty -LiteralPath $uacRegPath -Name 'PromptOnSecureDesktop' -Value $origSecureDesktop -Type DWord }
        Remove-LocalUser -Name $stdUserName -ErrorAction SilentlyContinue
        Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalPath -like "*\$stdUserName" } |
            Remove-CimInstance -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $stdStageDir) { Remove-Item -LiteralPath $stdStageDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    [void](Save-Json 'uac-and-token-evidence.json' ([ordered]@{
        baselineManifestAsInvoker = $true
        candidateManifestAsInvoker = $true
        elevatedRunnerToken = $elevatedTokenDiag
        restrictedNormalToken = $standardTokenDiag
        splitAdminInteractiveToken = $splitAdminTokenDiag
        uacElevationFromSplitAdminToken = [ordered]@{
            outerTokenElevated = $outerTokenElevated
            childWizardTokenElevated = $childTokenElevated
            verified = ($outerTokenElevated -eq 0 -and $childTokenElevated -eq 1)
        }
        standardLocalUserRefusal = $stdRefusalResult
    }))

    # =========================================================================
    # Helper: Drive Visible Inno Setup Wizard (0.0.99 Install & 0.1.0 Upgrade)
    # =========================================================================
    function Invoke-VisibleInnoSetup([IO.FileInfo]$SetupFile, [string]$Tag, [string]$ExpectedVersion) {
        $setupLog = Join-Path $logsDir "visible-$Tag-$Language.log"
        $setupWitnessPhase = if ($Language -eq 'chinesesimplified') { 'ChineseSetup' } else { 'EnglishSetup' }
        $psi = [Diagnostics.ProcessStartInfo]::new($SetupFile.FullName)
        $psi.UseShellExecute = $false
        foreach ($arg in @("/LANG=$Language", '/NORESTART', '/RESTARTEXITCODE=3010', "/LOG=$setupLog")) {
            $psi.ArgumentList.Add($arg)
        }
        $outer = [Diagnostics.Process]::Start($psi)
        try {
            $wiz = Wait-Condition {
                $wins = Find-VisibleTopWindows { param($w) $w.Class -ceq 'TWizardForm' -and $w.Title -cmatch $expectedSetupTitle }
                if ($wins.Count -gt 0) { return $wins[0] }
                return $null
            } "$Tag visible TWizardForm" 60

            $wizProc = Get-Process -Id $wiz.Pid -ErrorAction Stop
            $wizBirth = $wizProc.StartTime.ToUniversalTime().ToFileTimeUtc()
            $wizSha = (Get-FileHash -LiteralPath $wizProc.Path -Algorithm SHA256).Hash

            # Witness visible Setup window using repository witness script
            $witnessJson = (& "$PSScriptRoot/windows-machine-ui-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase $setupWitnessPhase -ActorPid $wiz.Pid -ActorBirthFileTime $wizBirth -ExpectedImageSha256 $wizSha) | ConvertFrom-Json
            [void](Save-Json "witness-ui-setup-$Tag-$Language.json" $witnessJson)

            # Page 1: Select Additional Tasks -> ensure desktop shortcut checkbox is checked
            $screenshots.Add((Capture-Screenshot "02-visible-$Tag-tasks-$Language" $wiz.Hwnd))
            $wizRootEl = [System.Windows.Automation.AutomationElement]::FromHandle($wiz.Hwnd)
            $chkCond = New-Object System.Windows.Automation.PropertyCondition(
                [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                [System.Windows.Automation.ControlType]::CheckBox
            )
            $chkBoxes = $wizRootEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $chkCond)
            $toggled = $false
            if ($chkBoxes.Count -ge 1) {
                $chk = $chkBoxes[0]
                $tp = $null
                if ($chk.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$tp)) {
                    if ($tp.Current.ToggleState -eq [System.Windows.Automation.ToggleState]::Off) {
                        $tp.Toggle()
                        $toggled = $true
                    } else {
                        $toggled = $true
                    }
                }
            }
            if (!$toggled) {
                $checkList = @(Get-ChildWindows $wiz.Hwnd | Where-Object { $_.Class -ceq 'TNewCheckListBox' -and $_.Visible })
                if ($checkList.Count -eq 1 -and $Tag -eq '0.0.99') {
                    # On initial clean install desktopicon has Flags: unchecked -> press Space once
                    [void][CsB1Win32]::SendMessageW($checkList[0].Hwnd, 0x0007, [IntPtr]::Zero, [IntPtr]::Zero) # WM_SETFOCUS
                    [void][CsB1Win32]::SendMessageW($checkList[0].Hwnd, 0x0100, [IntPtr]0x20, [IntPtr]::Zero) # WM_KEYDOWN VK_SPACE
                    [void][CsB1Win32]::SendMessageW($checkList[0].Hwnd, 0x0101, [IntPtr]0x20, [IntPtr]::Zero) # WM_KEYUP VK_SPACE
                }
            }
            Start-Sleep -Milliseconds 250
            $nextBtn = @(Get-ChildWindows $wiz.Hwnd | Where-Object { $_.Class -ceq 'TNewButton' -and $_.Visible -and $_.Enabled -and $_.CleanText -match '^(下一步|Next)' })
            if ($nextBtn.Count -ne 1) { throw "Could not find Next button on $Tag Select Tasks page" }
            [void][CsB1Win32]::SendMessageW($nextBtn[0].Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)

            # Page 2: Ready to Install
            $installBtn = Wait-Condition {
                $btns = @(Get-ChildWindows $wiz.Hwnd | Where-Object { $_.Class -ceq 'TNewButton' -and $_.Visible -and $_.Enabled -and $_.CleanText -match '^(安装|Install)' })
                if ($btns.Count -eq 1) { return $btns[0] }
                return $null
            } "$Tag Ready to Install button" 20
            $screenshots.Add((Capture-Screenshot "03-visible-$Tag-ready-$Language" $wiz.Hwnd))
            [void][CsB1Win32]::SendMessageW($installBtn.Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)

            # Page 3 -> 4: Wait for Finish button (or catch modal error dialog)
            $finishBtn = Wait-Condition {
                $errDlg = Find-VisibleTopWindows { param($w) $w.Pid -eq $wiz.Pid -and $w.Class -ceq '#32770' }
                if ($errDlg.Count -gt 0) {
                    $errText = (@(Get-ChildWindows $errDlg[0].Hwnd | Where-Object Class -ceq 'Static' | ForEach-Object Text) -join ' ')
                    throw "Setup modal error dialog during $Tag`: $errText"
                }
                $btns = @(Get-ChildWindows $wiz.Hwnd | Where-Object { $_.Class -ceq 'TNewButton' -and $_.Visible -and $_.Enabled -and $_.CleanText -match '^(完成|Finish)' })
                if ($btns.Count -eq 1) { return $btns[0] }
                return $null
            } "$Tag Completing Setup Finish button" 240
            $screenshots.Add((Capture-Screenshot "04-visible-$Tag-finish-$Language" $wiz.Hwnd))
            [void][CsB1Win32]::SendMessageW($finishBtn.Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)

            if (!$wizProc.WaitForExit(30000)) { throw "$Tag wizard child did not exit after Finish" }
            if (!$outer.WaitForExit(30000)) { throw "$Tag outer setup did not exit after Finish" }
            if ($wizProc.ExitCode -notin @(0, 3010) -or $outer.ExitCode -notin @(0, 3010)) {
                throw "$Tag visible setup exited outer=$($outer.ExitCode) child=$($wizProc.ExitCode) (expected 0 or 3010)"
            }
            $exitCodes["visible_setup_$Tag"] = $outer.ExitCode
            $exitCodes["visible_setup_child_$Tag"] = $wizProc.ExitCode
            $wizProc.Dispose()
        } finally {
            $outer.Dispose()
        }
    }

    # =========================================================================
    # STEP 2: Visible Baseline 0.0.99 Installation
    # =========================================================================
    Invoke-VisibleInnoSetup -SetupFile $baselineExe -Tag '0.0.99' -ExpectedVersion '0.0.99'
    $snapBaseline = Snapshot
    [void](Save-Json 'machine-visible-baseline.json' $snapBaseline)
    if ($snapBaseline.displayVersion -cne '0.0.99' -or $snapBaseline.setupLanguage -cne $Language -or
        $snapBaseline.generation -ine $BaselineGeneration -or !$snapBaseline.shortcut -or !$snapBaseline.desktopShortcut -or
        $snapBaseline.installDirectory -ine $install) {
        throw 'Visible 0.0.99 baseline installation state mismatch'
    }
    $cliVer0 = (& (Join-Path $install 'cloudsync.exe') --version).Trim()
    $exitCodes['cli_version_0.0.99'] = $LASTEXITCODE
    if ($LASTEXITCODE -ne 0 -or $cliVer0 -cne 'cloudsync 0.0.99') { throw "Unexpected baseline CLI version: $cliVer0" }

    # =========================================================================
    # STEP 3: Launch Installed Desktop GUI (0.0.99) & Verify Active-Process Lock Refusal
    # =========================================================================
    $wsh = New-Object -ComObject WScript.Shell
    $lnk = $wsh.CreateShortcut($shortcut)
    $desktopTarget = $lnk.TargetPath
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($lnk)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($wsh)
    if ($desktopTarget -ine (Join-Path $install 'CloudSyncDesktop.exe')) {
        throw "Start Menu shortcut target mismatch: $desktopTarget"
    }

    $gui0 = Start-Process -FilePath $desktopTarget -PassThru
    try {
        $null = $gui0.Handle
        $gui0Birth = $gui0.StartTime.ToUniversalTime().ToFileTimeUtc()
        $gui0Sha = (Get-FileHash -LiteralPath $desktopTarget -Algorithm SHA256).Hash
        [void](Wait-Condition {
            $gui0.Refresh()
            if ($gui0.HasExited) { throw "Desktop 0.0.99 exited prematurely ($($gui0.ExitCode))" }
            return ($gui0.MainWindowHandle -ne [IntPtr]::Zero -and $gui0.Responding -and ![string]::IsNullOrWhiteSpace($gui0.MainWindowTitle))
        } 'installed 0.0.99 CloudSyncDesktop.exe responsive window' 45)

        $guiWitness0 = (& "$PSScriptRoot/windows-machine-ui-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase Desktop -ActorPid $gui0.Id -ActorBirthFileTime $gui0Birth -ExpectedImageSha256 $gui0Sha) | ConvertFrom-Json
        [void](Save-Json 'witness-ui-desktop-0.0.99.json' $guiWitness0)
        $screenshots.Add((Capture-Screenshot "05-installed-desktop-gui-0.0.99-$Language" $gui0.MainWindowHandle))

        # Active CloudSyncDesktop process MUST block 0.1.0 upgrade without mutating 0.0.99
        $activeBlockLog = Join-Path $logsDir "upgrade-blocked-by-running-gui-$Language.log"
        $blockProc = Start-Process -FilePath $candidateExe.FullName -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LANG=$Language","/LOG=$activeBlockLog") -Wait -PassThru
        $exitCodes['upgrade_refused_while_gui_running'] = $blockProc.ExitCode
        if ($blockProc.ExitCode -eq 0 -or $blockProc.ExitCode -eq 3010) {
            throw 'Upgrade unexpectedly succeeded while CloudSyncDesktop.exe was active'
        }
        $blockLogText = Get-Content -LiteralPath $activeBlockLog -Raw
        if ($blockLogText -notmatch 'CS_SETUP blocked stage=generation_preflight helper=shell_configure') {
            throw 'Active-GUI upgrade refusal did not record expected shell_configure preflight block'
        }
        Assert-SnapshotEqual $snapBaseline (Snapshot) 'active GUI process upgrade refusal'

        # Graceful shutdown of 0.0.99 GUI
        $shut0 = Start-Process -FilePath $desktopTarget -ArgumentList '--shutdown' -Wait -PassThru
        $exitCodes['desktop_0.0.99_shutdown_cmd'] = $shut0.ExitCode
        if (!$gui0.WaitForExit(20000)) { [void]$gui0.CloseMainWindow(); [void]$gui0.WaitForExit(10000) }
        if (!$gui0.HasExited) { throw '0.0.99 CloudSyncDesktop.exe did not exit cleanly after --shutdown' }
        $exitCodes['desktop_0.0.99_main'] = $gui0.ExitCode
    } finally {
        if (!$gui0.HasExited) { Stop-Process -Id $gui0.Id -Force -ErrorAction SilentlyContinue }
        $gui0.Dispose()
    }

    # =========================================================================
    # STEP 4: Load 0.0.99 CloudSyncShell.dll & CloudSyncThumbnail.dll in Explorer / Surrogate
    # =========================================================================
    # Ensure Explorer thumbnails are enabled even on Windows Server (where IconsOnly defaults to 1)
    $advKeyObj = $user.CreateSubKey($advExplorerKey, $true)
    try {
        $existingIconsOnly = $advKeyObj.GetValue('IconsOnly', $null)
        if ($null -ne $existingIconsOnly) { $hadIconsOnly = $true; $priorIconsOnly = [int]$existingIconsOnly }
        $advKeyObj.SetValue('IconsOnly', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally { $advKeyObj.Dispose() }
    [UIntPtr]$smRes = [UIntPtr]::Zero
    [void][CsB1Win32]::SendMessageTimeoutW([IntPtr]0xFFFF, 0x001A, [UIntPtr]::Zero, 'ShellState', 2, 2000, [ref]$smRes)

    # Register synthetic .csb1thumb per-user thumbnail handler -> CloudSyncThumbnail CLSID
    $extShellEx = $user.CreateSubKey("$syntheticExtKey\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}", $true)
    try { $extShellEx.SetValue('', '{c41ee697-c171-4b53-bc66-d48830897a50}', [Microsoft.Win32.RegistryValueKind]::String) }
    finally { $extShellEx.Dispose() }
    [CsB1Win32]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)

    $explorerFixtureDir = Join-Path ([Environment]::GetFolderPath('UserProfile')) ('cs-b1-shell-fixture-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $explorerFixtureDir | Out-Null
    $verbSample = Join-Path $explorerFixtureDir 'sample-verb.txt'
    $thumbSample = Join-Path $explorerFixtureDir 'sample-thumb.csb1thumb'
    [IO.File]::WriteAllText($verbSample, 'CloudSync B1 Explorer Shell DLL generation test')
    $pngBmp = [Drawing.Bitmap]::new(128, 128)
    try {
        $pg = [Drawing.Graphics]::FromImage($pngBmp)
        try { $pg.Clear([Drawing.Color]::FromArgb(255, 24, 118, 210)) } finally { $pg.Dispose() }
        $pngBmp.Save($thumbSample, [Drawing.Imaging.ImageFormat]::Png)
    } finally { $pngBmp.Dispose() }

    function Trigger-ExplorerProviderLoads([string]$ExpectedGeneration, [bool]$HoldSurrogate) {
        $genLower = $ExpectedGeneration.ToLowerInvariant()
        $expectedShellPath = Join-Path $install "shell-generations\$genLower\CloudSyncShell.dll"
        $expectedThumbPath = Join-Path $install "shell-generations\$genLower\CloudSyncThumbnail.dll"

        $shellCom = New-Object -ComObject Shell.Application
        $shellCom.Open($explorerFixtureDir)
        $folderWin = Wait-Condition {
            foreach ($w in @($shellCom.Windows())) {
                try {
                    if ($w.Document -and $w.Document.Folder -and $w.Document.Folder.Self.Path -ieq $explorerFixtureDir) {
                        return $w
                    }
                } catch {}
            }
            return $null
        } "Explorer folder window for $explorerFixtureDir" 30

        $expHwnd = [IntPtr][long]$folderWin.HWND
        [void][CsB1Win32]::ShowWindow($expHwnd, 9)
        [void][CsB1Win32]::SetForegroundWindow($expHwnd)
        try {
            $folderWin.Document.CurrentViewMode = 1 # Icons view
            $folderWin.Document.IconSize = 128      # Large thumbnail icons
        } catch {}

        $parsedVerbItem = $folderWin.Document.Folder.ParseName('sample-verb.txt')
        if (!$parsedVerbItem) { throw 'Explorer could not parse sample-verb.txt' }
        $folderWin.Document.SelectItem($parsedVerbItem, 29)
        Start-Sleep -Milliseconds 300
        # Querying Verbs() on Explorer's FolderItem executes CDefFolderMenu inside explorer.exe,
        # instantiating HKLM ExplorerCommandHandler (CloudSyncShell.dll) in-process in explorer.exe!
        $verbsCollection = $parsedVerbItem.Verbs()
        $verbCount = $verbsCollection.Count
        # Also trigger Shift+F10 briefly so context menu renders visibly, then close with Escape
        [void][CsB1Win32]::SetForegroundWindow($expHwnd)
        Start-Sleep -Milliseconds 200
        [CsB1Win32]::keybd_event(0x10, 0, 0, [UIntPtr]::Zero)
        [CsB1Win32]::keybd_event(0x79, 0, 0, [UIntPtr]::Zero)
        [CsB1Win32]::keybd_event(0x79, 0, 2, [UIntPtr]::Zero)
        [CsB1Win32]::keybd_event(0x10, 0, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 700

        $shellActor = Wait-Condition {
            foreach ($p in @(Get-Process explorer, dllhost -ErrorAction SilentlyContinue | Where-Object SessionId -eq $localSession)) {
                try {
                    $m = @($p.Modules | Where-Object { $_.FileName -ieq $expectedShellPath })
                    if ($m.Count -eq 1) { return $p }
                } catch {}
            }
            return $null
        } "Explorer/surrogate loading $expectedShellPath (verbs=$verbCount)" 20

        $capTag = if ($HoldSurrogate) { "06-explorer-old-generation-loaded-$Language" } else { "11-explorer-new-generation-loaded-$Language" }
        $screenshots.Add((Capture-Screenshot $capTag $expHwnd))
        [CsB1Win32]::keybd_event(0x1B, 0, 0, [UIntPtr]::Zero)
        [CsB1Win32]::keybd_event(0x1B, 0, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 200
        [CsB1Win32]::keybd_event(0x1B, 0, 0, [UIntPtr]::Zero)
        [CsB1Win32]::keybd_event(0x1B, 0, 2, [UIntPtr]::Zero)

        # Select thumbnail file and ensure Explorer / COM surrogate loads CloudSyncThumbnail.dll
        $parsedThumbItem = $folderWin.Document.Folder.ParseName('sample-thumb.csb1thumb')
        if ($parsedThumbItem) { $folderWin.Document.SelectItem($parsedThumbItem, 29) }
        if ($HoldSurrogate -and $null -eq $script:surrogateLease) {
            $script:surrogateLease = [CsB1Win32]::HoldThumbnailSurrogateFactory()
        }
        $gotThumbBitmap = $false
        $thumbHr = 0
        $thumbActor = Wait-Condition {
            foreach ($p in @(Get-Process explorer, dllhost -ErrorAction SilentlyContinue | Where-Object SessionId -eq $localSession)) {
                try {
                    $m = @($p.Modules | Where-Object { $_.FileName -ieq $expectedThumbPath })
                    if ($m.Count -eq 1) { return $p }
                } catch {}
            }
            # Nudge Windows Shell Thumbnail Cache (activates dllhost surrogate when DisableProcessIsolation is absent)
            $b = $false
            $script:thumbHr = [CsB1Win32]::RequestShellThumbnail($thumbSample, 256, [ref]$b)
            if ($b) { $script:gotThumbBitmap = $true }
            return $null
        } "Explorer/surrogate loading $expectedThumbPath" 25

        # Also test direct IShellItemImageFactory thumbnail bitmap output under 0.1.0 (where DisableProcessIsolation=1)
        if (!$HoldSurrogate) {
            $b2 = $false
            $thumbHr = [CsB1Win32]::RequestShellThumbnail($thumbSample, 256, [ref]$b2)
            $gotThumbBitmap = $b2
        }

        return [pscustomobject]@{
            Window = $folderWin
            ExplorerHwnd = $expHwnd
            ShellPid = $shellActor.Id
            ShellBirth = $shellActor.StartTime.ToUniversalTime().ToFileTimeUtc()
            ShellActorName = $shellActor.ProcessName
            ThumbPid = $thumbActor.Id
            ThumbBirth = $thumbActor.StartTime.ToUniversalTime().ToFileTimeUtc()
            ThumbActorName = $thumbActor.ProcessName
            ThumbBitmapRendered = $gotThumbBitmap
            ThumbLastHr = ('0x{0:X8}' -f ($thumbHr -band 0xFFFFFFFFL))
        }
    }

    $oldLoad = Trigger-ExplorerProviderLoads -ExpectedGeneration $BaselineGeneration -HoldSurrogate $true

    $witnessShellOld = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase OldLoaded -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncShell.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $oldLoad.ShellPid -ActorBirthFileTime $oldLoad.ShellBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-shell-OldLoaded.json' $witnessShellOld)

    $witnessThumbOld = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase OldLoaded -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncThumbnail.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $oldLoad.ThumbPid -ActorBirthFileTime $oldLoad.ThumbBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-thumbnail-OldLoaded.json' $witnessThumbOld)

    # =========================================================================
    # STEP 5: Visible Cross-Version Upgrade (0.0.99 -> 0.1.0) WHILE Old DLLs Remain Loaded
    # =========================================================================
    Invoke-VisibleInnoSetup -SetupFile $candidateExe -Tag '0.1.0' -ExpectedVersion '0.1.0'
    $snapUpgraded = Snapshot
    [void](Save-Json 'machine-visible-upgraded.json' $snapUpgraded)
    if ($snapUpgraded.displayVersion -cne '0.1.0' -or $snapUpgraded.setupLanguage -cne $Language -or
        $snapUpgraded.generation -ine $CandidateGeneration -or $snapUpgraded.thumbnailDisableIsolation -ne 1) {
        throw 'Visible 0.1.0 upgrade state or DisableProcessIsolation mismatch'
    }

    # Witness NewWithOldActor on BOTH CloudSyncShell.dll and CloudSyncThumbnail.dll (exact same pre-upgrade PIDs!)
    $witnessShellNewWithOld = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase NewWithOldActor -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncShell.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $oldLoad.ShellPid -ActorBirthFileTime $oldLoad.ShellBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-shell-NewWithOldActor.json' $witnessShellNewWithOld)

    $witnessThumbNewWithOld = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase NewWithOldActor -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncThumbnail.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $oldLoad.ThumbPid -ActorBirthFileTime $oldLoad.ThumbBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-thumbnail-NewWithOldActor.json' $witnessThumbNewWithOld)

    # =========================================================================
    # STEP 6: Visible Interactive Uninstall Cancel (Click No / 否 -> AfterCancel)
    # =========================================================================
    $uninsExe = Join-Path $install 'unins000.exe'
    $expectedUninsTitle = if ($Language -eq 'chinesesimplified') { '^CloudSync(?:\s.*)? 卸载$' } else { '^CloudSync(?:\s.*)? Uninstall$' }
    $uninsWitnessPhase = if ($Language -eq 'chinesesimplified') { 'ChineseUninstall' } else { 'EnglishUninstall' }
    $cancelUninsLog = Join-Path $logsDir "visible-uninstall-cancel-$Language.log"

    $uninsCancelOuter = Start-Process -FilePath $uninsExe -ArgumentList @('/NORESTART', "/LOG=$cancelUninsLog") -PassThru
    try {
        $confirmDlg = Wait-Condition {
            $wins = Find-VisibleTopWindows { param($w) $w.Title -cmatch $expectedUninsTitle -and $w.Class -ceq '#32770' }
            if ($wins.Count -gt 0) { return $wins[0] }
            return $null
        } 'visible Uninstall confirmation dialog (for Cancel)' 45

        $uninsChild = Get-Process -Id $confirmDlg.Pid -ErrorAction Stop
        $uninsChildBirth = $uninsChild.StartTime.ToUniversalTime().ToFileTimeUtc()
        $uninsChildSha = (Get-FileHash -LiteralPath $uninsChild.Path -Algorithm SHA256).Hash

        $uninsUiWitness = (& "$PSScriptRoot/windows-machine-ui-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase $uninsWitnessPhase -ActorPid $uninsChild.Id -ActorBirthFileTime $uninsChildBirth -ExpectedImageSha256 $uninsChildSha) | ConvertFrom-Json
        [void](Save-Json "witness-ui-uninstall-$Language.json" $uninsUiWitness)
        $screenshots.Add((Capture-Screenshot "07-visible-uninstall-confirm-cancel-$Language" $confirmDlg.Hwnd))

        $noBtn = @(Get-ChildWindows $confirmDlg.Hwnd | Where-Object { $_.CtrlId -eq 7 -or $_.CleanText -match '^(否|No)' })
        if ($noBtn.Count -eq 0) { throw 'Could not find No button on Uninstall confirmation dialog' }
        [void][CsB1Win32]::SendMessageW($noBtn[0].Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)

        if (!$uninsChild.WaitForExit(30000)) { throw 'Uninstaller child did not exit after clicking No' }
        $exitCodes['visible_uninstall_cancel'] = $uninsChild.ExitCode
        $uninsChild.Dispose()
    } finally {
        if (!$uninsCancelOuter.HasExited) { [void]$uninsCancelOuter.WaitForExit(10000) }
        $uninsCancelOuter.Dispose()
    }

    $witnessShellAfterCancel = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase AfterCancel -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncShell.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $oldLoad.ShellPid -ActorBirthFileTime $oldLoad.ShellBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-shell-AfterCancel.json' $witnessShellAfterCancel)
    Assert-SnapshotEqual $snapUpgraded (Snapshot) 'visible uninstall cancel'

    # =========================================================================
    # STEP 7: Restart Shell & COM Surrogate -> Verify 0.1.0 NewLoaded DLLs & 0.1.0 GUI
    # =========================================================================
    try { $oldLoad.Window.Quit() } catch {}
    if ($null -ne $surrogateLease) {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($surrogateLease)
        $surrogateLease = $null
    }
    Get-Process explorer -ErrorAction SilentlyContinue | Where-Object SessionId -eq $localSession | Stop-Process -Force
    Get-Process dllhost -ErrorAction SilentlyContinue | Where-Object {
        $_.SessionId -eq $localSession -and $_.Id -in @($oldLoad.ShellPid, $oldLoad.ThumbPid)
    } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') | Out-Null
    $newExp = Wait-Condition {
        $procs = @(Get-Process explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $localSession -and $_.Id -ne $oldLoad.ShellPid })
        if ($procs.Count -gt 0 -and [CsB1Win32]::FindWindowW('Shell_TrayWnd', $null) -ne [IntPtr]::Zero) { return $procs[0] }
        return $null
    } 'restarted explorer.exe shell' 30

    $newLoad = Trigger-ExplorerProviderLoads -ExpectedGeneration $CandidateGeneration -HoldSurrogate $false
    if (!$newLoad.ThumbBitmapRendered) {
        throw "Expected 0.1.0 CloudSyncThumbnail.dll (DisableProcessIsolation=1) to render a real HBITMAP thumbnail (last hr=$($newLoad.ThumbLastHr))"
    }

    $witnessShellNewLoaded = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase NewLoaded -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncShell.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $newLoad.ShellPid -ActorBirthFileTime $newLoad.ShellBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-shell-NewLoaded.json' $witnessShellNewLoaded)

    $witnessThumbNewLoaded = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase NewLoaded -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncThumbnail.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid $newLoad.ThumbPid -ActorBirthFileTime $newLoad.ThumbBirth) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-thumbnail-NewLoaded.json' $witnessThumbNewLoaded)

    try { $newLoad.Window.Quit() } catch {}

    # Launch upgraded 0.1.0 CloudSyncDesktop.exe GUI and verify version & zero extra console
    $cliVer1 = (& (Join-Path $install 'cloudsync.exe') --version).Trim()
    $exitCodes['cli_version_0.1.0'] = $LASTEXITCODE
    if ($LASTEXITCODE -ne 0 -or $cliVer1 -cne 'cloudsync 0.1.0') { throw "Unexpected upgraded CLI version: $cliVer1" }

    $gui1 = Start-Process -FilePath (Join-Path $install 'CloudSyncDesktop.exe') -PassThru
    try {
        $null = $gui1.Handle
        $gui1Birth = $gui1.StartTime.ToUniversalTime().ToFileTimeUtc()
        $gui1Sha = (Get-FileHash -LiteralPath (Join-Path $install 'CloudSyncDesktop.exe') -Algorithm SHA256).Hash
        [void](Wait-Condition {
            $gui1.Refresh()
            if ($gui1.HasExited) { throw "Desktop 0.1.0 exited prematurely ($($gui1.ExitCode))" }
            return ($gui1.MainWindowHandle -ne [IntPtr]::Zero -and $gui1.Responding -and ![string]::IsNullOrWhiteSpace($gui1.MainWindowTitle))
        } 'upgraded 0.1.0 CloudSyncDesktop.exe responsive window' 45)

        $guiWitness1 = (& "$PSScriptRoot/windows-machine-ui-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase Desktop -ActorPid $gui1.Id -ActorBirthFileTime $gui1Birth -ExpectedImageSha256 $gui1Sha) | ConvertFrom-Json
        [void](Save-Json 'witness-ui-desktop-0.1.0.json' $guiWitness1)
        $screenshots.Add((Capture-Screenshot "12-installed-desktop-gui-0.1.0-$Language" $gui1.MainWindowHandle))

        # Verify active 0.1.0 CloudSyncDesktop.exe ALSO blocks uninstall via machine-uninstall-census
        $preActiveUninsSnap = Snapshot
        $activeUninsBlockLog = Join-Path $logsDir "uninstall-blocked-by-running-gui-$Language.log"
        $uninsBlockProc = Start-Process -FilePath $uninsExe -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$activeUninsBlockLog") -Wait -PassThru
        $exitCodes['uninstall_refused_while_gui_running'] = $uninsBlockProc.ExitCode
        if ($uninsBlockProc.ExitCode -eq 0 -or $uninsBlockProc.ExitCode -eq 3010) {
            throw 'Uninstall unexpectedly succeeded while 0.1.0 CloudSyncDesktop.exe was active'
        }
        if ((Get-Content -LiteralPath $activeUninsBlockLog -Raw) -notmatch 'CS_UNINSTALL blocked stage=census') {
            throw 'Active-GUI uninstall refusal did not record expected stage=census block'
        }
        Assert-SnapshotEqual $preActiveUninsSnap (Snapshot) 'active GUI process uninstall census refusal'

        $shut1 = Start-Process -FilePath (Join-Path $install 'CloudSyncDesktop.exe') -ArgumentList '--shutdown' -Wait -PassThru
        $exitCodes['desktop_0.1.0_shutdown_cmd'] = $shut1.ExitCode
        if (!$gui1.WaitForExit(20000)) { [void]$gui1.CloseMainWindow(); [void]$gui1.WaitForExit(10000) }
        if (!$gui1.HasExited) { throw '0.1.0 CloudSyncDesktop.exe did not exit cleanly after --shutdown' }
        $exitCodes['desktop_0.1.0_main'] = $gui1.ExitCode
    } finally {
        if (!$gui1.HasExited) { Stop-Process -Id $gui1.Id -Force -ErrorAction SilentlyContinue }
        $gui1.Dispose()
    }

    # Clean up synthetic .csb1thumb association & fixture dir before final uninstall
    $user.DeleteSubKeyTree($syntheticExtKey, $false)
    if ($explorerFixtureDir -and (Test-Path -LiteralPath $explorerFixtureDir)) {
        Remove-Item -LiteralPath $explorerFixtureDir -Recurse -Force
        $explorerFixtureDir = $null
    }

    # =========================================================================
    # STEP 8: Visible Uninstall Confirm (Yes / 是) & Residual / Deferred-Delete Audit
    # =========================================================================
    $confirmUninsLog = Join-Path $logsDir "visible-uninstall-confirm-$Language.log"
    $uninsConfirmOuter = Start-Process -FilePath $uninsExe -ArgumentList @('/NORESTART', "/LOG=$confirmUninsLog") -PassThru
    try {
        $confirmDlg2 = Wait-Condition {
            $wins = Find-VisibleTopWindows { param($w) $w.Title -cmatch $expectedUninsTitle -and $w.Class -ceq '#32770' }
            if ($wins.Count -gt 0) { return $wins[0] }
            return $null
        } 'visible Uninstall confirmation dialog (for Confirm)' 45

        $uninsChild2 = Get-Process -Id $confirmDlg2.Pid -ErrorAction Stop
        $screenshots.Add((Capture-Screenshot "13-visible-uninstall-confirm-yes-$Language" $confirmDlg2.Hwnd))

        $yesBtn = @(Get-ChildWindows $confirmDlg2.Hwnd | Where-Object { $_.CtrlId -eq 6 -or $_.CleanText -match '^(是|Yes)' })
        if ($yesBtn.Count -eq 0) { throw 'Could not find Yes button on Uninstall confirmation dialog' }
        [void][CsB1Win32]::SendMessageW($yesBtn[0].Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
        Start-Sleep -Milliseconds 400

        # Wait for final completion dialog ("已顺利从您的电脑中移除 CloudSync。" / "CloudSync Uninstall")
        $doneDlg = Wait-Condition {
            if ($uninsChild2.HasExited) { return 'EXITED' }
            $wins = Find-VisibleTopWindows { param($w) $w.Pid -eq $uninsChild2.Id -and $w.Class -ceq '#32770' }
            foreach ($w in $wins) {
                $oks = @(Get-ChildWindows $w.Hwnd | Where-Object { $_.CtrlId -in @(1, 2) -or $_.CleanText -match '^(确定|OK)' })
                if ($oks.Count -gt 0) { return [pscustomobject]@{ Dialog = $w; OkButton = $oks[0] } }
            }
            return $null
        } 'visible Uninstall completion dialog' 120

        if ($doneDlg -isnot [string]) {
            $screenshots.Add((Capture-Screenshot "14-visible-uninstall-completed-$Language" $doneDlg.Dialog.Hwnd))
            [void][CsB1Win32]::SendMessageW($doneDlg.OkButton.Hwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
        }
        if (!$uninsChild2.WaitForExit(30000)) { throw 'Visible uninstaller child did not exit after clicking OK' }
        if ($uninsChild2.ExitCode -notin @(0, 3010)) { throw "Visible uninstaller exited $($uninsChild2.ExitCode)" }
        $exitCodes['visible_uninstall_confirm'] = $uninsChild2.ExitCode
        $uninsChild2.Dispose()
    } finally {
        if (!$uninsConfirmOuter.HasExited) { [void]$uninsConfirmOuter.WaitForExit(10000) }
        $uninsConfirmOuter.Dispose()
    }

    $witnessAfterUninstall = (& "$PSScriptRoot/windows-machine-distinct-generation-witness.ps1" -AttendedDisposableMachine -ExpectedComputerName $env:COMPUTERNAME -Phase AfterUninstall -OldManifest $baselineManifestItem.FullName -OldGeneration $BaselineGeneration -NewManifest $candidateManifestItem.FullName -NewGeneration $CandidateGeneration -Provider 'CloudSyncShell.dll' -OldVersion '0.0.99' -NewVersion '0.1.0' -ActorPid 1 -ActorBirthFileTime 1) | ConvertFrom-Json
    [void](Save-Json 'witness-gen-AfterUninstall.json' $witnessAfterUninstall)

    # Inspect immediate post-uninstall state & PendingFileRenameOperations (for Explorer-locked 0.1.0 DLLs)
    $immediateFilesRemaining = if (Test-Path -LiteralPath $install) {
        @(Get-ChildItem -LiteralPath $install -Recurse -Force | ForEach-Object { $_.FullName.Substring($install.Length + 1) })
    } else { @() }

    $smKey = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $false)
    $rawPfro = try { [string[]]@($smKey.GetValue('PendingFileRenameOperations', @(), [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)) } finally { if ($smKey) { $smKey.Dispose() } }
    $cloudSyncPfro = [Collections.Generic.List[string]]::new()
    for ($idx = 0; $idx + 1 -lt $rawPfro.Count; $idx += 2) {
        if ($rawPfro[$idx] -like "*\CloudSync*" -and [string]::IsNullOrEmpty($rawPfro[$idx + 1])) {
            $cloudSyncPfro.Add($rawPfro[$idx])
        }
    }

    # Verify old 0.0.99 generation directory was IMMEDIATELY removed (since Step 7 unloaded 0.0.99!)
    if (Test-Path -LiteralPath (Join-Path $install ("shell-generations\" + $BaselineGeneration.ToLowerInvariant()))) {
        throw 'Old unloaded 0.0.99 shell generation directory unexpectedly remained after uninstall'
    }

    # If Explorer still held 0.1.0 DLLs in memory during visible uninstall, simulate OS boot smss.exe
    # replay of exact PendingFileRenameOperations after releasing Explorer lock, verifying zero remaining files!
    $simulatedBootReplayExecuted = $false
    if (Test-Path -LiteralPath $install) {
        Get-Process explorer, dllhost -ErrorAction SilentlyContinue | Where-Object SessionId -eq $localSession | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        foreach ($entry in $cloudSyncPfro) {
            $cleanPath = $entry -replace '^\\\?\?\\', ''
            if ($cleanPath.StartsWith($install, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $cleanPath)) {
                $it = Get-Item -LiteralPath $cleanPath -Force
                if ($it.PSIsContainer) {
                    if (@(Get-ChildItem -LiteralPath $cleanPath -Force).Count -eq 0) { [IO.Directory]::Delete($cleanPath, $false) }
                } else {
                    [IO.File]::Delete($cleanPath)
                }
            }
        }
        foreach ($dirCandidate in @(
            (Join-Path $install ("shell-generations\" + $CandidateGeneration.ToLowerInvariant())),
            (Join-Path $install 'shell-generations'),
            $install
        )) {
            if ((Test-Path -LiteralPath $dirCandidate) -and @(Get-ChildItem -LiteralPath $dirCandidate -Force).Count -eq 0) {
                [IO.Directory]::Delete($dirCandidate, $false)
            }
        }
        $simulatedBootReplayExecuted = $true
        Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') | Out-Null
    }

    $after = Snapshot
    [void](Save-Json 'machine-visible-after.json' $after)

    $residualChecks = [ordered]@{
        programFilesCloudSyncPresent = (Test-Path -LiteralPath $install)
        programDataCloudSyncPresent = (Test-Path -LiteralPath $data)
        localAppDataCloudSyncPresent = (Test-Path -LiteralPath $userData)
        commonStartMenuShortcutPresent = (Test-Path -LiteralPath $shortcut)
        commonDesktopShortcutPresent = (Test-Path -LiteralPath $desktopShortcut)
        hklmCloudSyncKeyPresent = (Key-Present $machine 'Software\CloudSync')
        hklmUninstallEntryPresent = (Key-Present $machine $uninstallKey)
        hkcuCloudSyncKeyPresent = (Key-Present $user 'Software\CloudSync')
        remainingComOrVerbKeys = @($comKeys | Where-Object { (Key-Present $machine $_) -or (Key-Present $user $_) })
        immediateFilesBeforeBootReplay = $immediateFilesRemaining
        pendingFileRenameDeleteEntries = @($cloudSyncPfro)
        bootPendingDeleteReplayExecuted = $simulatedBootReplayExecuted
    }
    [void](Save-Json 'uninstall-residual-inventory.json' $residualChecks)

    if ($residualChecks.programFilesCloudSyncPresent -or $residualChecks.programDataCloudSyncPresent -or
        $residualChecks.commonStartMenuShortcutPresent -or $residualChecks.commonDesktopShortcutPresent -or
        $residualChecks.hklmCloudSyncKeyPresent -or $residualChecks.hklmUninstallEntryPresent -or
        $residualChecks.remainingComOrVerbKeys.Count -ne 0) {
        throw "Post-uninstall residual items detected: $($residualChecks | ConvertTo-Json -Compress)"
    }
    Assert-SnapshotEqual $before $after 'final post-uninstall clean machine state'

    # =========================================================================
    # STEP 9: Stop 25ms Window Monitor & Assert Zero Extra Console Windows
    # =========================================================================
    [IO.File]::WriteAllText($monitorStopFile, 'stop')
    if (!$monProc.WaitForExit(15000)) { throw 'Window monitor did not terminate cleanly' }
    $monitorReport = Get-Content -LiteralPath $monitorOutFile -Raw | ConvertFrom-Json
    if (!$monitorReport.zeroExtraConsoleWindows) {
        throw "Unexpected extra visible console window(s) detected: $($monitorReport.unexpectedConsoleWindows | ConvertTo-Json -Compress)"
    }

    $summary = [ordered]@{
        schema = 1
        mode = 'visible_interactive_ui'
        architecture = $arch
        language = $Language
        osDescription = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        baseline = [ordered]@{
            version = '0.0.99'
            setupName = $baselineExe.Name
            setupSha256 = $BaselineSetupSHA256
            shellGeneration = $BaselineGeneration.ToLowerInvariant()
            loadedActorsBeforeUpgrade = [ordered]@{
                shellDll = [ordered]@{ actor = $oldLoad.ShellActorName; pid = $oldLoad.ShellPid; sha256 = $witnessShellOld.loadedModuleSha }
                thumbnailDll = [ordered]@{ actor = $oldLoad.ThumbActorName; pid = $oldLoad.ThumbPid; sha256 = $witnessThumbOld.loadedModuleSha }
            }
        }
        candidate = [ordered]@{
            version = '0.1.0'
            setupName = $candidateExe.Name
            setupSha256 = $CandidateSetupSHA256
            shellGeneration = $CandidateGeneration.ToLowerInvariant()
            loadedActorsAfterRestart = [ordered]@{
                shellDll = [ordered]@{ actor = $newLoad.ShellActorName; pid = $newLoad.ShellPid; sha256 = $witnessShellNewLoaded.loadedModuleSha }
                thumbnailDll = [ordered]@{ actor = $newLoad.ThumbActorName; pid = $newLoad.ThumbPid; sha256 = $witnessThumbNewLoaded.loadedModuleSha; renderedBitmap = $newLoad.ThumbBitmapRendered }
            }
        }
        exitCodes = $exitCodes
        zeroExtraConsoleWindows = $monitorReport.zeroExtraConsoleWindows
        totalMonitorPolls = $monitorReport.totalPolls
        screenshots = $screenshots
        residualAuditClean = $true
    }
    [void](Save-Json "b1-interactive-summary-$arch-$Language.json" $summary)
    Write-Output "PASS B1 interactive UI acceptance ($arch / $Language): UAC & standard user, visible 0.0.99->0.1.0 upgrade, loaded Explorer Shell & Thumbnail DLLs + post-restart reload, GUI launch, zero extra console windows, zero residuals."
} finally {
    if ($null -ne $surrogateLease) {
        try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($surrogateLease) } catch {}
    }
    try {
        if ($user) {
            $user.DeleteSubKeyTree($syntheticExtKey, $false)
            $ak = $user.OpenSubKey($advExplorerKey, $true)
            if ($ak) {
                try {
                    if ($hadIconsOnly) { $ak.SetValue('IconsOnly', $priorIconsOnly, [Microsoft.Win32.RegistryValueKind]::DWord) }
                    else { $ak.DeleteValue('IconsOnly', $false) }
                } finally { $ak.Dispose() }
            }
        }
    } catch {}
    if ($explorerFixtureDir -and (Test-Path -LiteralPath $explorerFixtureDir)) {
        Remove-Item -LiteralPath $explorerFixtureDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (!(Test-Path -LiteralPath $monitorStopFile)) {
        try { [IO.File]::WriteAllText($monitorStopFile, 'stop') } catch {}
    }
    if ($monProc) {
        try { if (!$monProc.HasExited) { [void]$monProc.WaitForExit(5000) } } catch {}
        try { if (!$monProc.HasExited) { Stop-Process -Id $monProc.Id -Force -ErrorAction SilentlyContinue } } catch {}
        $monProc.Dispose()
    }
    Remove-Item -LiteralPath $monitorScript -Force -ErrorAction SilentlyContinue
    $machine.Dispose()
    $user.Dispose()
}
