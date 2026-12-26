#requires -Version 7.0
# Read-only; never requests elevation or reports identity, group SIDs or credentials.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows){throw 'Windows only'}
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class SetupTokenDiagnostic {
    [DllImport("advapi32.dll", SetLastError=true)]
    private static extern bool GetTokenInformation(IntPtr token, int tokenInfoClass,
        out int result, int resultLength, out int returnLength);
    public static int Query(int infoClass) {
        using(WindowsIdentity identity = WindowsIdentity.GetCurrent()) {
            int result, returned;
            if(!GetTokenInformation(identity.AccessToken.DangerousGetHandle(), infoClass,
                out result, sizeof(int), out returned)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if(returned != sizeof(int)) throw new InvalidOperationException("Unexpected token information length");
            return result;
        }
    }
}
"@
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    $admin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $elevation=[SetupTokenDiagnostic]::Query(20) # TokenElevation
    $type=[SetupTokenDiagnostic]::Query(18) # TokenElevationType
    if($elevation -notin 0,1 -or $type -notin 1,2,3){throw 'Unexpected token fields'}
    $typeName=@{1='Default';2='Full';3='Limited'}[$type]
    [ordered]@{ schema=1; effectiveAdministrators=$admin; tokenElevated=($elevation -eq 1); tokenElevationType=$typeName } | ConvertTo-Json -Compress
} finally {$identity.Dispose()}
