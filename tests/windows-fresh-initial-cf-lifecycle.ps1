# Dot-source only. The guarded normal machine harness invokes this function
# after an actual installed package and clear machine census. It uses a real
# installed CloudSync server/client, synthetic local bytes, and no user roots.
function Invoke-OwnedMachineCloudFilesGate(
    [string]$InstallDirectory,[string]$EvidenceDirectory,[scriptblock]$OnProtectedUninstall,[switch]$FreshBasic
){
    if(!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Disposable machine only'}
    $expected=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
    if($InstallDirectory -ine $expected){throw 'Only actual fixed machine install'}
    if(!$FreshBasic -and !$OnProtectedUninstall){throw 'Missing real uninstaller refusal callback'}
    $agent=(Assert-Ordinary (Join-Path $InstallDirectory 'cloudsync.exe') $false).FullName
    $agentHash=(Get-FileHash -LiteralPath $agent).Hash
    $base=[Environment]::GetFolderPath('UserProfile')
    [void](Assert-Ordinary $base $true)
    if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($base)).DriveFormat -cne 'NTFS'){throw 'Real CF fixture requires NTFS'}
    $fixture=Join-Path $base ('CloudSyncMachineCF-'+[guid]::NewGuid().ToString('N'))
    if(Test-Path -LiteralPath $fixture){throw 'Fixture collision'}
    [void](New-Item -ItemType Directory -Path $fixture)
    [void](Assert-Ordinary $fixture $true)
    $remote=Join-Path $fixture 'peer';$peerState=Join-Path $fixture 'peer-index';$local=Join-Path $fixture 'local';$index=Join-Path $fixture 'index';$app=Join-Path $fixture 'app'
    foreach($path in $remote,$peerState,$local,$index,$app){[void](New-Item -ItemType Directory -Path $path)}
    $remoteFile=Join-Path $remote 'online.bin';$localFile=Join-Path $local 'keep.bin';$leaf=Join-Path $local 'online.bin'
    [IO.File]::WriteAllBytes($remoteFile,[Security.Cryptography.RandomNumberGenerator]::GetBytes(131385))
    [IO.File]::WriteAllBytes($localFile,[Security.Cryptography.RandomNumberGenerator]::GetBytes(16385))
    # Shared-workspace is intentionally read-only. The ordinary, already
    # resident local file matches its remote counterpart by size+hash. Native
    # reconcile marks that file in sync without attempting an upload. Keep
    # the distinct online.bin as a genuinely cold remote-only placeholder.
    $remoteResident=$null;$remoteResidentPin=$null;$remoteResidentOriginal=$null;$residentOriginal=$null
    if($FreshBasic){
        $remoteResident=Join-Path $remote 'keep.bin'
        [IO.File]::Copy($localFile,$remoteResident,$false)
        $remoteResidentPin=File-Pin $remoteResident
        Assert-SnapshotEqual (File-Pin $localFile) $remoteResidentPin 'matching fixture bytes before client'
    }
    $remotePin=File-Pin $remoteFile;$localPin=File-Pin $localFile
    $token=[guid]::NewGuid().ToString('N')
    # Native read-only metadata with OPEN_REPARSE_POINT, never hydrate a leaf
    # just to verify it. Native launch has an isolated console; no global Ctrl+C.
    if(!('CsInstalledCfFixtureNative' -as [type])){
        Add-Type @"
using System;
using System.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
public static class CsInstalledCfFixtureNative {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
 struct STARTUPINFO { public uint cb; public string lpReserved,lpDesktop,lpTitle; public uint dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,dwFlags; public ushort wShowWindow,cbReserved2; public IntPtr lpReserved2,hStdInput,hStdOutput,hStdError; }
 [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION {public IntPtr hProcess,hThread;public uint dwProcessId,dwThreadId;}
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool CreateProcessW(string app,StringBuilder command,IntPtr processAttrs,IntPtr threadAttrs,bool inherit,uint flags,IntPtr env,string cwd,ref STARTUPINFO si,out PROCESS_INFORMATION pi);
 [DllImport("kernel32",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder filename,ref uint length);
 public class ProcessImageObservation { public int Win32Error; public string Image; }
 public static ProcessImageObservation ProcessImage(IntPtr process){
   var name=new StringBuilder(32768);uint count=(uint)name.Capacity;
   if(!QueryFullProcessImageNameW(process,0,name,ref count))return new ProcessImageObservation{Win32Error=Marshal.GetLastWin32Error()};
   return new ProcessImageObservation{Image=name.ToString()};
 }
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attrs,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out]byte[] b,uint size);
 [DllImport("cldapi.dll")] static extern uint CfGetPlaceholderStateFromAttributeTag(uint attributes,uint tag);
 [DllImport("cldapi.dll",CharSet=CharSet.Unicode)] static extern int CfGetSyncRootInfoByPath(string path,int cls,[Out]byte[] b,uint size,out uint returned);
 [DllImport("cldapi.dll")] static extern int CfGetPlaceholderInfo(SafeFileHandle h,int cls,[Out]byte[] b,uint size,out uint returned);
 [DllImport("cldapi.dll")] static extern int CfGetSyncRootInfoByHandle(SafeFileHandle h,int cls,[Out]byte[] b,uint size,out uint returned);
 // Match the installed CLI's cs_expose_placeholders() in this disposable
 // observer process only. The return is the previous mode; negative fails.
 [DllImport("ntdll.dll",ExactSpelling=true)] static extern sbyte RtlSetProcessPlaceholderCompatibilityMode(sbyte mode);
 public static int EnableExpose(){int previous=RtlSetProcessPlaceholderCompatibilityMode(2);if(previous<0)throw new InvalidOperationException("Placeholder exposure mode failed");return previous;}
 // The prefix follows CF_SYNC_ROOT_STANDARD_INFO from the x64 Windows SDK.
 [StructLayout(LayoutKind.Sequential)] struct RootPrefix { public long RootId; public uint Hydration,Population,InSync,Hardlink,ProviderStatus; [MarshalAs(UnmanagedType.ByValArray,SizeConst=512)] public byte[] ProviderName; [MarshalAs(UnmanagedType.ByValArray,SizeConst=512)] public byte[] ProviderVersion; public uint IdentityLength; public byte IdentityFirst; }
 public class RootObservation { public int Hr=int.MinValue;public uint Returned;public long RootFileId;public bool NativeContext,NativeProviderName,MatchesPhysicalRoot; }
 public class Observation {
   public int OpenWin32Error,AttributeWin32Error,IdWin32Error,StandardWin32Error;
   public uint Attr,Tag,CfState=0xffffffff;public string PhysicalId;
   public long LogicalBytes=-1,PhysicalLow64;
   public RootObservation ByPath=new RootObservation(),ByHandle=new RootObservation();
   public int PlaceholderHr=int.MinValue;public uint PlaceholderReturned;
   public long OnDiskBytes=-1,ValidatedBytes=-1,ModifiedBytes=-1,PlaceholderFileId,PlaceholderRootFileId;
   public uint PinState,InSyncState,PlaceholderIdentityLength;
   public bool PlaceholderIdMatchesPhysical,PlaceholderRootMatchesExpected,PlaceholderNativeIdentity;
 }
 static RootObservation DecodeRoot(int hr,uint used,byte[] b,long expectedRoot){
   var o=new RootObservation{Hr=hr,Returned=used};
   int identityOffset=Marshal.OffsetOf<RootPrefix>("IdentityFirst").ToInt32();
   int lengthOffset=Marshal.OffsetOf<RootPrefix>("IdentityLength").ToInt32();
   int providerNameOffset=Marshal.OffsetOf<RootPrefix>("ProviderName").ToInt32();
   if(hr!=0||used<identityOffset||used>b.Length)return o;
   o.RootFileId=BitConverter.ToInt64(b,0);
   o.MatchesPhysicalRoot=expectedRoot!=0&&o.RootFileId==expectedRoot;
   o.NativeProviderName=Encoding.Unicode.GetString(b,providerNameOffset,512).TrimEnd('\0')=="CloudSync";
   var expected=Encoding.ASCII.GetBytes("CloudSync.Native\0");
   uint n=BitConverter.ToUInt32(b,lengthOffset);
   if(n==expected.Length&&used-identityOffset>=n){
     bool match=true;for(int i=0;i<expected.Length;i++)if(b[identityOffset+i]!=expected[i])match=false;
     o.NativeContext=match;
   }
   return o;
 }
 public static Observation Observe(string path,long parentRootId){
   var o=new Observation();
   using(var h=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
     if(h.IsInvalid){o.OpenWin32Error=Marshal.GetLastWin32Error();return o;}
     byte[] attr=new byte[8],id=new byte[24],standard=new byte[24];
     if(GetFileInformationByHandleEx(h,9,attr,8)){o.Attr=BitConverter.ToUInt32(attr,0);o.Tag=BitConverter.ToUInt32(attr,4);o.CfState=CfGetPlaceholderStateFromAttributeTag(o.Attr,o.Tag);}else o.AttributeWin32Error=Marshal.GetLastWin32Error();
     if(GetFileInformationByHandleEx(h,18,id,24)){o.PhysicalId=Convert.ToHexString(id);o.PhysicalLow64=BitConverter.ToInt64(id,8);}else o.IdWin32Error=Marshal.GetLastWin32Error();
     if(GetFileInformationByHandleEx(h,1,standard,24)){o.LogicalBytes=BitConverter.ToInt64(standard,8);}else o.StandardWin32Error=Marshal.GetLastWin32Error();
     // Resolve only metadata for this exact held fixture item; never open file data.
     long expectedRoot=parentRootId==0?o.PhysicalLow64:parentRootId;
     byte[] b=new byte[8192];uint used;
     int q=CfGetSyncRootInfoByHandle(h,1,b,(uint)b.Length,out used);o.ByHandle=DecodeRoot(q,used,b,expectedRoot);
     b=new byte[8192];q=CfGetSyncRootInfoByPath(path,1,b,(uint)b.Length,out used);o.ByPath=DecodeRoot(q,used,b,expectedRoot);
     if(parentRootId!=0){
       b=new byte[8192];q=CfGetPlaceholderInfo(h,1,b,(uint)b.Length,out used);o.PlaceholderHr=q;o.PlaceholderReturned=used;
       if(q==0&&used>=60&&used<=b.Length){
         o.OnDiskBytes=BitConverter.ToInt64(b,0);o.ValidatedBytes=BitConverter.ToInt64(b,8);o.ModifiedBytes=BitConverter.ToInt64(b,16);
         o.PinState=BitConverter.ToUInt32(b,32);o.InSyncState=BitConverter.ToUInt32(b,36);
         o.PlaceholderFileId=BitConverter.ToInt64(b,40);o.PlaceholderRootFileId=BitConverter.ToInt64(b,48);
         o.PlaceholderIdMatchesPhysical=o.PhysicalLow64!=0&&o.PlaceholderFileId==o.PhysicalLow64;
         o.PlaceholderRootMatchesExpected=o.PlaceholderRootFileId==parentRootId;
         uint n=BitConverter.ToUInt32(b,56);o.PlaceholderIdentityLength=n;
         if(n>0&&n<=4096&&used-60>=n)try{
           using(var doc=System.Text.Json.JsonDocument.Parse(new ReadOnlyMemory<byte>(b,60,(int)n))){
             var item=doc.RootElement;
             o.PlaceholderNativeIdentity=item.GetProperty("provider").GetString()=="CloudSync.Native"&&
               item.GetProperty("path").GetString()==Path.GetFileName(path)&&
               item.GetProperty("entry").GetProperty("size").GetInt64()==o.LogicalBytes;
           }
         }catch(System.Exception){}
       }
     }
     return o;
   }
 }
 public class Meta {public uint Attributes,Tag,CfState;public long OnDiskBytes=-1;public string PhysicalId;public int RootQueryStatus;public bool RootRegistered;public bool RootDefinitelyAbsent;}
 static void Need(bool ok) {if(!ok) throw new Win32Exception(Marshal.GetLastWin32Error());}
 public static Process StartPrivateConsole(string app,string command,string env,string cwd){
   var si=new STARTUPINFO{cb=(uint)Marshal.SizeOf<STARTUPINFO>(),dwFlags=1,wShowWindow=0};
   IntPtr e=Marshal.StringToHGlobalUni(env);
   PROCESS_INFORMATION pi;
   try{Need(CreateProcessW(app,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,false,0x410,e,cwd,ref si,out pi));}
   finally{Marshal.FreeHGlobal(e);}
   try{var p=Process.GetProcessById((int)pi.dwProcessId);var h=p.Handle;return p;}
   finally{CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}
 }
 public static string ReadFullyResidentHash(string path,string expectedPhysical,long expectedLength,long expectedRoot){
   // Check the exact CF physical item and actual resident data before a
   // read. Hold the opened data file without share-delete/write; no remote
   // cold-file read, no product policy changes, no synthetic data result.
   var before=Observe(path,expectedRoot);
   if(before.PhysicalId!=expectedPhysical||before.OpenWin32Error!=0||before.AttributeWin32Error!=0||before.IdWin32Error!=0||before.StandardWin32Error!=0||
      before.PlaceholderHr!=0||!before.PlaceholderIdMatchesPhysical||!before.PlaceholderRootMatchesExpected||!before.PlaceholderNativeIdentity||
      !before.ByHandle.MatchesPhysicalRoot||!before.ByHandle.NativeContext||!before.ByPath.MatchesPhysicalRoot||!before.ByPath.NativeContext||
      before.LogicalBytes!=expectedLength||before.OnDiskBytes!=expectedLength||before.ValidatedBytes!=expectedLength||before.ModifiedBytes!=0||before.InSyncState!=1)
     throw new InvalidOperationException("Fully resident exact CF standard identity not proved");
   using(var h=CreateFileW(path,0x80000080u,1,IntPtr.Zero,3,0,IntPtr.Zero)){
     Need(!h.IsInvalid);
     byte[] id=new byte[24];Need(GetFileInformationByHandleEx(h,18,id,24));
     if(Convert.ToHexString(id)!=expectedPhysical)throw new InvalidOperationException("Resident data handle changed");
     using(var stream=new FileStream(h,FileAccess.Read)){
       if(stream.Length!=expectedLength)throw new InvalidOperationException("Resident data length changed");
       using(var sha=System.Security.Cryptography.SHA256.Create()){
         string digest=Convert.ToHexString(sha.ComputeHash(stream));
         if(stream.Position!=expectedLength)throw new InvalidOperationException("Resident read length differs");
         return digest;
       }
     }
   }
 }
 public static Meta Read(string path,bool leaf){return ReadCore(path,leaf,!leaf);}
  public static Meta ReadOrdinaryDirectory(string path){
    var m=ReadCore(path,false,false);
    if((m.Attributes&0x10u)==0||(m.Attributes&0x441400u)!=0||m.Tag!=0||m.CfState!=0||String.IsNullOrEmpty(m.PhysicalId))throw new InvalidOperationException("Ordinary peer-index directory metadata rejected");
    return m;
  }
  static Meta ReadCore(string path,bool leaf,bool queryRoot){
   using(var h=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
      Need(!h.IsInvalid);
      byte[] a=new byte[8],id=new byte[24];Need(GetFileInformationByHandleEx(h,9,a,8));Need(GetFileInformationByHandleEx(h,18,id,24));
      var m=new Meta{Attributes=BitConverter.ToUInt32(a,0),Tag=BitConverter.ToUInt32(a,4),PhysicalId=Convert.ToHexString(id)};
      m.CfState=CfGetPlaceholderStateFromAttributeTag(m.Attributes,m.Tag);
      if(queryRoot){
        byte[] root=new byte[8192];uint used;int hr=CfGetSyncRootInfoByPath(path,1,root,(uint)root.Length,out used);
        m.RootQueryStatus=hr;m.RootRegistered=hr==0;m.RootDefinitelyAbsent=(uint)hr==0x80070178u||(uint)hr==0x80070186u;
        if(!m.RootRegistered&&!m.RootDefinitelyAbsent)throw new InvalidOperationException("CF root status unknown phase=actual-sync-root-query HRESULT=0x"+unchecked((uint)hr).ToString("X8"));
      }
      if(leaf && m.CfState!=0xffffffff && (m.CfState&1)!=0){
        byte[] b=new byte[8192];uint n;int hr=CfGetPlaceholderInfo(h,1,b,(uint)b.Length,out n);
        if(hr!=0||n<60)throw new InvalidOperationException("CF metadata qualification failed");
        m.OnDiskBytes=BitConverter.ToInt64(b,0);
      }
      return m;
   }
 }
}
"@
    }
    function Read-OwnResidentPin {
        if(!$FreshBasic){return File-Pin $localFile}
        $rootNow=[CsInstalledCfFixtureNative]::Read($local,$false)
        if(!$rootNow.RootRegistered -or $rootNow.PhysicalId-cne$rootBefore.PhysicalId){throw 'Qualified resident parent root changed'}
        $hash=[CsInstalledCfFixtureNative]::ReadFullyResidentHash($localFile,$residentOriginal.PhysicalId,$localPin.bytes,$rootIdObserved)
        $after=[CsInstalledCfFixtureNative]::Observe($localFile,$rootIdObserved)
        Assert-OwnedCfObservedItem $after $residentOriginal.PhysicalId $localPin.bytes $localPin.bytes 'resident after same-handle read'
        return [ordered]@{bytes=$localPin.bytes;sha256=$hash}
    }
    function Make-OwnPreservedFile([string]$Path){
        $m=[CsInstalledCfFixtureNative]::Read($Path,$true)
        if([string]::IsNullOrEmpty($m.PhysicalId) -or $m.Tag-ne0 -or $m.CfState-ne0 -or ($m.Attributes-band0x441400)-ne0){throw 'Preserved file not independently ordinary'}
        $pin=File-Pin $Path
        if(!$pin){throw 'Preserved file missing'}
        return [pscustomobject]@{Path=$Path;PhysicalId=$m.PhysicalId;Pin=$pin}
    }
    function Write-OwnJson([string]$name,$value){
        $p=Join-Path $EvidenceDirectory $name
        $f=[IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 12));$f.Write($b)}finally{$f.Dispose()}
        return $p
    }
    function Observe-OwnCfPhase([string]$Phase){
        if(!$FreshBasic){return}
        # Evidence only. This is not a replacement for any strict Read or
        # gate below. Persist partial HR/Win32 fields before assertions.
        $rootMeta=[CsInstalledCfFixtureNative]::Observe($local,0)
        $coldMeta=[CsInstalledCfFixtureNative]::Observe($leaf,$rootMeta.PhysicalLow64)
        $residentMetaObservation=[CsInstalledCfFixtureNative]::Observe($localFile,$rootMeta.PhysicalLow64)
        $observation=[ordered]@{
            phase=$Phase;installedAgentSha256=$agentHash;root=$rootMeta;coldItem=$coldMeta;matchedResident=$residentMetaObservation
            coldExpectedSize=$remotePin.bytes;residentExpectedSize=$localPin.bytes
            observation='CF attribute/tag/file ID/standard metadata only; no file contents read'
        }
        [void](Write-OwnJson "$Phase-cf-metadata.json" $observation)
        return $observation
    }
    function Assert-OwnedCfObservedRoot($Observation,[string]$ExpectedPhysical,[string]$Stage){
        if($Observation.OpenWin32Error -or $Observation.AttributeWin32Error -or $Observation.IdWin32Error -or $Observation.StandardWin32Error -or
           ($Observation.Attr-band 16)-eq0 -or $Observation.PhysicalId-cne$ExpectedPhysical -or !$Observation.PhysicalLow64 -or
           $Observation.ByPath.Hr-ne0 -or $Observation.ByHandle.Hr-ne0 -or
           !$Observation.ByPath.NativeContext -or !$Observation.ByHandle.NativeContext -or !$Observation.ByPath.NativeProviderName -or !$Observation.ByHandle.NativeProviderName -or
           !$Observation.ByPath.MatchesPhysicalRoot -or !$Observation.ByHandle.MatchesPhysicalRoot){throw "Exact same actual CF root not proved: $Stage"}
    }
    function Assert-OwnedCfObservedItem($Observation,[string]$ExpectedPhysical,[long]$ExpectedSize,[long]$ExpectedResident,[string]$Stage){
        # Tag suppression is process-dependent. Require affirmative CF
        # standard identity, exact root association, actual size/residency
        # and same physical item, never tag0/no-state as absence.
        if($Observation.OpenWin32Error -or $Observation.AttributeWin32Error -or $Observation.IdWin32Error -or $Observation.StandardWin32Error -or
           $Observation.PhysicalId-cne$ExpectedPhysical -or ($Observation.Attr-band 16)-ne0 -or
           $Observation.ByPath.Hr-ne0 -or $Observation.ByHandle.Hr-ne0 -or !$Observation.ByPath.NativeContext -or !$Observation.ByHandle.NativeContext -or
           !$Observation.ByPath.NativeProviderName -or !$Observation.ByHandle.NativeProviderName -or !$Observation.ByPath.MatchesPhysicalRoot -or !$Observation.ByHandle.MatchesPhysicalRoot -or
           $Observation.PlaceholderHr-ne0 -or !$Observation.PlaceholderIdMatchesPhysical -or !$Observation.PlaceholderRootMatchesExpected -or !$Observation.PlaceholderNativeIdentity -or
           $Observation.LogicalBytes-ne$ExpectedSize -or $Observation.OnDiskBytes-ne$ExpectedResident -or $Observation.ValidatedBytes-ne$ExpectedResident -or
           $Observation.ModifiedBytes-ne0 -or $Observation.InSyncState-ne1){throw "Exact actual CF item size/residency/identity not proved: $Stage"}
    }
    function Assert-StrictObservedAbsence($Observation,[bool]$Directory,[string]$ExpectedPhysical,[string]$Stage){
        $known=@([uint32]2147942776,[uint32]2147942790) # HRESULT 0x80070178 / 0x80070186 only
        $unsigned={param([int]$hr) [BitConverter]::ToUInt32([BitConverter]::GetBytes($hr),0)}
        if($Observation.OpenWin32Error -or $Observation.AttributeWin32Error -or $Observation.IdWin32Error -or $Observation.StandardWin32Error -or
           $Observation.PhysicalId-cne$ExpectedPhysical -or [bool]($Observation.Attr-band16)-ne$Directory -or
           $Observation.Tag-ne0 -or $Observation.CfState-ne0 -or ($Observation.Attr-band0x441400)-ne0 -or
           (&$unsigned $Observation.ByPath.Hr)-notin$known -or (&$unsigned $Observation.ByHandle.Hr)-notin$known){throw "Strict CF absence not proved: $Stage"}
        if(!$Directory -and (&$unsigned $Observation.PlaceholderHr)-notin$known){throw "Ordinary file CF standard absence not proved: $Stage"}
    }
    function FixtureEnvironment {
        $m=[ordered]@{}
        foreach($key in 'SystemRoot','WINDIR','COMSPEC','SystemDrive','ProgramFiles','ProgramFiles(x86)','ProgramW6432','CommonProgramFiles','ProgramData','ALLUSERSPROFILE','OS','PROCESSOR_ARCHITECTURE'){
            $v=[Environment]::GetEnvironmentVariable($key);if($v){$m[$key]=$v}
        }
        foreach($key in 'TEMP','TMP','HOME','USERPROFILE'){$m[$key]=$fixture}
        foreach($key in 'APPDATA','LOCALAPPDATA'){$m[$key]=$app}
        $m['CLOUDSYNC_USN_ACCESS']='off';$m['CLOUDSYNC_TOKEN']=$token
        return $m
    }
    function Run-FixtureCli([string[]]$Arguments,[string]$Tag){
        $stdout=Join-Path $EvidenceDirectory "$Tag.stdout";$stderr=Join-Path $EvidenceDirectory "$Tag.stderr"
        if((Test-Path -LiteralPath $stdout) -or (Test-Path -LiteralPath $stderr)){throw 'Fixture log collision'}
        $envs=@{};$map=FixtureEnvironment;foreach($key in $map.Keys){$envs[$key]=$map[$key]}
        if($FreshBasic){
            # The old Start-Process combination dropped the supplied synthetic
            # token on hosted Windows. Bind an explicit process environment and
            # argument list without touching parent or machine environment.
            $psi=[Diagnostics.ProcessStartInfo]::new($agent)
            $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
            $psi.WorkingDirectory=$fixture
            $psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
            $psi.Environment.Clear()
            foreach($key in $envs.Keys){$psi.Environment[[string]$key]=[string]$envs[$key]}
            if($psi.Environment['CLOUDSYNC_TOKEN']-cne$token -or $token.Length-ne32){throw 'Synthetic child token not bound'}
            foreach($arg in $Arguments){$psi.ArgumentList.Add($arg)}
            $outStream=[IO.File]::Open($stdout,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            $errStream=[IO.File]::Open($stderr,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            $p=[Diagnostics.Process]::new();$p.StartInfo=$psi
            try{
                if(!$p.Start()){throw 'Installed fixture client launch failed'}
                $null=$p.Handle;$pidValue=$p.Id;$birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
                [void](Write-OwnJson "$Tag-start.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;agent=$agent;agentSha256=$agentHash;stdout=$stdout;stderr=$stderr;explicitEnvironment=$true;syntheticTokenBound=$true}))
                $ot=$p.StandardOutput.BaseStream.CopyToAsync($outStream);$et=$p.StandardError.BaseStream.CopyToAsync($errStream)
                if(!$p.WaitForExit(180000)){
                    [void](Write-OwnJson "$Tag-timeout-HOLD.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;noForce=$true;naturalExit=$null}))
                    throw "Fixture process timed out $Tag; no force"
                }
                if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($ot,$et),5000)){throw 'Fixture capture deadline; preserve'}
                $code=$p.ExitCode;$outStream.Flush();$errStream.Flush()
            }finally{$outStream.Dispose();$errStream.Dispose();$p.Dispose()}
            [void](Write-OwnJson "$Tag-terminal.json" ([ordered]@{pid=$pidValue;birth=[string]$birth;exit=$code;natural=$true;stdout=File-Pin $stdout;stderr=File-Pin $stderr}))
            return [pscustomobject]@{Code=$code;Out=[IO.File]::ReadAllText($stdout);Err=[IO.File]::ReadAllText($stderr)}
        }
        $quoted=($Arguments|ForEach-Object {Quote-Own $_}) -join ' '
        $p=Start-Process -FilePath $agent -ArgumentList $quoted -WorkingDirectory $fixture -UseNewEnvironment -Environment $envs -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        try{
            $null=$p.Handle;$birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
            [void](Write-OwnJson "$Tag-start.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;agent=$agent;agentSha256=$agentHash;stdout=$stdout;stderr=$stderr}))
            if(!$p.WaitForExit(180000)){
                [void](Write-OwnJson "$Tag-timeout-HOLD.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;stdout=$stdout;stderr=$stderr;noForce=$true;naturalExit=$null}))
                throw "Fixture process timed out $Tag; no force"
            }
            [void](Write-OwnJson "$Tag-terminal.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;exit=$p.ExitCode;natural=$true;stdout=File-Pin $stdout;stderr=File-Pin $stderr}))
            return [pscustomobject]@{Code=$p.ExitCode;Out=[IO.File]::ReadAllText($stdout);Err=[IO.File]::ReadAllText($stderr)}
        }finally{$p.Dispose()}
    }
    function Quote-Own([string]$s){if($s.Contains('"') -or $s.Contains([char]0) -or $s.EndsWith('\')){throw 'Unsafe fixture argument'};return '"'+$s+'"'}
    function Read-OwnPeerState([string]$Phase){
        try {
            [void](Assert-Ordinary $peerState $true)
            return [CsInstalledCfFixtureNative]::ReadOrdinaryDirectory($peerState)
        } catch {
            throw "Ordinary peer-index metadata failed at $Phase`: $($_.Exception.Message)"
        }
    }
    function Finish-OwnServerCapture($Capture,$Proc){
        if(!$Capture -or $Capture.Finalized -or !$Proc.HasExited){return}
        if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($Capture.OutTask,$Capture.ErrTask),5000)){throw 'Server pipe capture did not naturally drain; preserve evidence'}
        $Capture.OutStream.Flush();$Capture.ErrStream.Flush()
        $Capture.OutStream.Dispose();$Capture.ErrStream.Dispose()
        $Capture.Finalized=$true
        [void](Write-OwnJson "$($Capture.Phase)-server-terminal.json" ([ordered]@{pid=$Proc.Id;birth=[string]$Capture.Birth;exit=$Proc.ExitCode;natural=$true;noForce=$true;stdout=(File-Pin $Capture.Stdout);stderr=(File-Pin $Capture.Stderr)}))
    }
    function Start-CapturedOwnServer([string[]]$Arguments,[string]$Phase,[int]$Port){
        # Like the actual installed one-shot client, use a complete explicit
        # child environment and argument vector. Unlike CreateProcessW with a
        # private console, capture diagnostics even for an immediate exit.
        $envs=FixtureEnvironment;$psi=[Diagnostics.ProcessStartInfo]::new($agent)
        $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.WorkingDirectory=$fixture
        $psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.Environment.Clear()
        foreach($key in $envs.Keys){$psi.Environment[[string]$key]=[string]$envs[$key]}
        if($psi.Environment['CLOUDSYNC_TOKEN']-cne$token -or $token.Length-ne32){throw 'Synthetic child token not bound'}
        foreach($arg in $Arguments){$psi.ArgumentList.Add($arg)}
        $stdout=Join-Path $EvidenceDirectory "$Phase-server.stdout";$stderr=Join-Path $EvidenceDirectory "$Phase-server.stderr"
        $outStream=[IO.File]::Open($stdout,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        $errStream=[IO.File]::Open($stderr,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        $proc=[Diagnostics.Process]::new();$proc.StartInfo=$psi
        try{if(!$proc.Start()){throw 'Owned captured server start failed'}}
        catch{$outStream.Dispose();$errStream.Dispose();$proc.Dispose();[void](Write-OwnJson "$Phase-server-start-failed.json" ([ordered]@{agentSha256=$agentHash;listen="127.0.0.1:$Port";exceptionType=$_.Exception.GetType().FullName;noForce=$true;noRetry=$true}));throw}
        $outTask=$proc.StandardOutput.BaseStream.CopyToAsync($outStream);$errTask=$proc.StandardError.BaseStream.CopyToAsync($errStream)
        $cap=[pscustomobject]@{Phase=$Phase;Birth=$null;Stdout=$stdout;Stderr=$stderr;OutStream=$outStream;ErrStream=$errStream;OutTask=$outTask;ErrTask=$errTask;Finalized=$false}
        try{$null=$proc.Handle;$birth=$proc.StartTime.ToUniversalTime().ToFileTimeUtc();$cap.Birth=$birth}
        catch{
            [void](Write-OwnJson "$Phase-server-birth-HOLD.json" ([ordered]@{pid=$proc.Id;agentSha256=$agentHash;listen="127.0.0.1:$Port";exceptionType=$_.Exception.GetType().FullName;noForce=$true;noRetry=$true}))
            if($proc.HasExited){Finish-OwnServerCapture $cap $proc;$proc.Dispose()}
            throw
        }
        [void](Write-OwnJson "$Phase-server-start.json" ([ordered]@{pid=$proc.Id;birth=[string]$birth;agent=$agent;agentSha256=$agentHash;listen="127.0.0.1:$Port";explicitEnvironment=$true;syntheticTokenBound=$true;stdout=$stdout;stderr=$stderr}))
        # Query the exact retained process handle, not an immediately
        # enumerated MainModule/Process.Path field which may be unavailable.
        $deadline=[DateTime]::UtcNow.AddSeconds(3);$image=$null
        do{
            if($proc.HasExited){Finish-OwnServerCapture $cap $proc;$proc.Dispose();throw "Owned server $Phase naturally exited before image qualification"}
            $image=[CsInstalledCfFixtureNative]::ProcessImage($proc.Handle)
            if(!$image.Win32Error -and $image.Image){
                if($image.Image-ine$agent){
                    [void](Write-OwnJson "$Phase-server-image-HOLD.json" ([ordered]@{pid=$proc.Id;birth=[string]$birth;win32=$image.Win32Error;matchesPinnedAgent=$false;naturalExit=$null;noForce=$true}))
                    throw 'Owned process image mismatch; no control or retry'
                }
                return [pscustomobject]@{Process=$proc;Birth=$birth;Capture=$cap}
            }
            Start-Sleep -Milliseconds 60
        }while([DateTime]::UtcNow-lt$deadline)
        if($proc.HasExited){Finish-OwnServerCapture $cap $proc;$proc.Dispose();throw "Owned server $Phase naturally exited before qualification"}
        [void](Write-OwnJson "$Phase-server-image-HOLD.json" ([ordered]@{pid=$proc.Id;birth=[string]$birth;win32=$image.Win32Error;matchesPinnedAgent=$false;naturalExit=$null;noForce=$true}))
        throw 'Owned process image unavailable after deadline; preserve'
    }
    function Start-OwnServer([int]$Port,[string]$Phase){
        if((Get-FileHash -LiteralPath $agent).Hash -cne $agentHash){throw 'Installed agent changed'}
        $serverArgs=@($agent,'server','--root',$remote,'--state',$peerState,'--listen',"127.0.0.1:$Port",'--interval','1')
        $stateId=$null
        if($FreshBasic){$serverArgs+=@('--shared-workspace');$m=Read-OwnPeerState 'before-server-start';$stateId=$m.PhysicalId}
        $capture=$null
        if($FreshBasic){
            $launched=Start-CapturedOwnServer @($serverArgs|Select-Object -Skip 1) $Phase $Port
            $p=$launched.Process;$birth=$launched.Birth;$capture=$launched.Capture
        }else{
            $envs=FixtureEnvironment
            $block=([string]::Join([char]0,@($envs.Keys|Sort-Object|ForEach-Object {"$_=$($envs[$_])"})))+[char]0+[char]0
            $p=[CsInstalledCfFixtureNative]::StartPrivateConsole($agent,(($serverArgs|ForEach-Object {Quote-Own $_}) -join ' '),$block,$fixture)
            if($p.HasExited -or $p.Path -ine $agent){throw 'Installed server identity unavailable'}
            $birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
        }
        try{
            $proofData=[ordered]@{schema=1;state='OWN_FIXTURE_SERVER_PRIVATE_CONSOLE';pid=$p.Id;birth=[string]$birth;agent=$agent;agentSha256=$agentHash;computer=$env:COMPUTERNAME;fixture=$fixture;listen="127.0.0.1:$Port"}
            if($FreshBasic){$proofData.state='OWN_FIXTURE_SERVER_COOPERATIVE_STOP';$proofData.stateDirectory=$peerState;$proofData.stateId=$stateId}
            $proof=Write-OwnJson "$Phase-server-receipt.json" $proofData
            return [pscustomobject]@{Process=$p;Birth=$birth;Receipt=$proof;ReceiptSHA=(Get-FileHash -LiteralPath $proof).Hash;StopAttempted=$false;StateId=$stateId;Capture=$capture}
        }catch{
            Write-Warning "Own server receipt HOLD; preserve exact PID $($p.Id) birth $birth fixture $fixture, no retry/force"
            $p.Dispose();throw
        }
    }
    function Wait-OwnServer($s,[int]$Port){
        $until=[DateTime]::UtcNow.AddSeconds(30)
        do{
            if($s.Process.HasExited){if($FreshBasic){Finish-OwnServerCapture $s.Capture $s.Process};throw 'Fixture server exited before readiness'}
            if($FreshBasic){
                $image=[CsInstalledCfFixtureNative]::ProcessImage($s.Process.Handle)
                if($image.Win32Error -or $image.Image-ine$agent -or $s.Process.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$s.Birth){throw 'Owned listener process identity changed; no request'}
            }
            $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
            if($listeners.Count -gt 0){
                if($listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $s.Process.Id -or $listeners[0].LocalAddress -cne '127.0.0.1'){throw 'Unexpected loopback listener; no request'}
                $snapshotReady=$false
                try{[void](Invoke-RestMethod "http://127.0.0.1:$Port/v1/snapshot" -Headers @{Authorization="Bearer $token"} -TimeoutSec 2 -MaximumRedirection 0);$snapshotReady=$true}
                catch{if($s.Process.HasExited){if($FreshBasic){Finish-OwnServerCapture $s.Capture $s.Process};throw 'Fixture server exited while establishing readiness'}}
                if($snapshotReady){
                    if($FreshBasic){
                        $readyMeta=Read-OwnPeerState 'server-readiness'
                        $readyImage=[CsInstalledCfFixtureNative]::ProcessImage($s.Process.Handle)
                        if($readyMeta.PhysicalId-cne$s.StateId -or $s.Process.HasExited -or $readyImage.Win32Error -or $readyImage.Image-ine$agent){throw 'Ready server state or image identity differs'}
                        [void](Write-OwnJson "$($s.Capture.Phase)-server-ready.json" ([ordered]@{pid=$s.Process.Id;birth=[string]$s.Birth;listener="127.0.0.1:$Port";stateId=$s.StateId;authenticatedSnapshot=$true;noRedirect=$true}))
                    }
                    return
                }
            }
            Start-Sleep -Milliseconds 250
        }while([DateTime]::UtcNow -lt $until)
        throw 'Own server readiness timeout'
    }
    function Stop-OwnServer($s){
        if($s.StopAttempted){throw 'No server shutdown replay'}
        $s.StopAttempted=$true
        if($FreshBasic){
            $proc=$s.Process
            if($proc.HasExited){Finish-OwnServerCapture $s.Capture $proc;throw 'Owned cooperative server unexpectedly already exited'}
            $image=[CsInstalledCfFixtureNative]::ProcessImage($proc.Handle)
            if($proc.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$s.Birth -or $image.Win32Error -or $image.Image-ine$agent -or (Get-FileHash -LiteralPath $agent).Hash-cne$agentHash -or (Get-FileHash -LiteralPath $s.Receipt).Hash-cne$s.ReceiptSHA){throw 'Owned cooperative server identity differs'}
            $proofData=Get-Content -LiteralPath $s.Receipt -Raw|ConvertFrom-Json
            if($proofData.state-cne'OWN_FIXTURE_SERVER_COOPERATIVE_STOP' -or $proofData.pid-ne$proc.Id -or [long]$proofData.birth-ne$s.Birth -or $proofData.stateDirectory-cne$peerState -or $proofData.stateId-cne$s.StateId -or $proofData.fixture-cne$fixture -or $proofData.agentSha256-cne$agentHash){throw 'Owned cooperative receipt differs'}
            $meta=Read-OwnPeerState 'before-cooperative-stop'
            if($meta.PhysicalId-cne$s.StateId){throw 'Owned cooperative state identity differs'}
            $marker=Join-Path $peerState 'cloud-media.stop.request'
            if(Test-Path -LiteralPath $marker){throw 'Existing marker must be preserved'}
            $markerTemp=Join-Path $peerState ('cloud-media.stop-publish-'+[guid]::NewGuid().ToString('N')+'.tmp')
            if(Test-Path -LiteralPath $markerTemp){throw 'Stop staging collision'}
            $f=[IO.File]::Open($markerTemp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$f.WriteByte(49);$f.Flush($true)}finally{$f.Dispose()}
            [IO.File]::Move($markerTemp,$marker,$false)
            [void](Write-OwnJson ("stop-"+$proc.Id+'-published.json') ([ordered]@{server=$proc.Id;birth=[string]$s.Birth;stateId=$s.StateId;markerPreviouslyAbsent=$true;markerAtomicClosedPublication=$true;noForce=$true}))
            if(!$proc.WaitForExit(30000)){
                [void](Write-OwnJson ("stop-"+$proc.Id+'.json') ([ordered]@{server=$proc.Id;state='OWN_COOPERATIVE_STOP_HOLD';naturalExit=$null;noForce=$true}))
                throw 'Owned cooperative stop deadline; preserve'
            }
            Finish-OwnServerCapture $s.Capture $proc
            $after=Read-OwnPeerState 'after-cooperative-stop'
            $consumed=!(Test-Path -LiteralPath $marker)
            [void](Write-OwnJson ("stop-"+$proc.Id+'.json') ([ordered]@{server=$proc.Id;state='OWN_COOPERATIVE_STOP_TERMINAL';naturalExit=$proc.ExitCode;markerConsumed=$consumed;stateIdUnchanged=($after.PhysicalId-ceq$s.StateId);noForce=$true}))
            if($proc.ExitCode-ne0 -or !$consumed -or $after.PhysicalId-cne$s.StateId){throw 'Natural cooperative server stop unproved'}
            return
        }
        $psi=[Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'));$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
        $psi.RedirectStandardOutput=$psi.RedirectStandardError=$true
        foreach($v in '-NoProfile','-File',"$PSScriptRoot/windows-machine-fixture-console-control.ps1",'-ServerPid',[string]$s.Process.Id,'-ServerBirth',[string]$s.Birth,'-FixtureReceipt',$s.Receipt,'-ReceiptSHA',$s.ReceiptSHA){$psi.ArgumentList.Add($v)}
        $controller=[Diagnostics.Process]::Start($psi)
        try{$stdout=$controller.StandardOutput.ReadToEndAsync();$stderr=$controller.StandardError.ReadToEndAsync();if(!$controller.WaitForExit(45000)){throw 'Controller did not exit; preserve'}
            $o=$stdout.GetAwaiter().GetResult();$e=$stderr.GetAwaiter().GetResult()
            [void](Write-OwnJson ("stop-"+$s.Process.Id+'.json') ([ordered]@{controller=$controller.Id;exit=$controller.ExitCode;server=$s.Process.Id;stdout=$o;stderr=$e}))
            if($controller.ExitCode -ne 0 -or $o.Trim() -cne 'OWN_FIXTURE_SERVER_NATURAL_EXIT_0' -or !$s.Process.HasExited -or $s.Process.ExitCode -ne 0){throw 'Own server natural shutdown unproved'}
        }finally{$controller.Dispose()}
    }
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start();try{$port=$listener.LocalEndpoint.Port}finally{$listener.Stop()}
    $url="http://127.0.0.1:$port";$server=$null
    try {
        if($FreshBasic){
            # Read-only context of the exact launching token and own synthetic
            # regular file. No account names, SIDs, ACL, or token bytes logged.
            $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
            try{
                $owner=(Get-Acl -LiteralPath $localFile).GetOwner([Security.Principal.SecurityIdentifier])
                [void](Write-OwnJson 'machine-witness-owner-context.json' ([ordered]@{
                    currentDefaultOwnerMatchesUser=$identity.Owner.Equals($identity.User)
                    currentDefaultOwnerIsAdministrators=$identity.Owner.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid)
                    ordinaryFixtureOwnerMatchesUser=$owner.Equals($identity.User)
                    ordinaryFixtureOwnerMatchesDefault=$owner.Equals($identity.Owner)
                    elevatedAdministrator=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                    scope='read-only own fixture token and regular file; not witness owner proof'
                }))
            }finally{$identity.Dispose()}
        }
        if($FreshBasic){
            $remoteResidentOriginal=[CsInstalledCfFixtureNative]::Read($remoteResident,$true)
            $residentOriginal=[CsInstalledCfFixtureNative]::Read($localFile,$true)
            foreach($m in $remoteResidentOriginal,$residentOriginal){
                if([string]::IsNullOrEmpty($m.PhysicalId) -or $m.CfState-ne0 -or ($m.Attributes-band 0x441400)-ne0){throw 'Resident initial ordinary files not proved'}
            }
        }
        $server=Start-OwnServer $port 'initial';Wait-OwnServer $server $port
        $beforeClientObservation=Observe-OwnCfPhase 'before-client'
        $made=Run-FixtureCli @('client','--root',$local,'--state',$index,'--server',$url,'--cloud-files','--once') 'real-installed-cloud-client'
        $hiddenObservation=Observe-OwnCfPhase 'after-client-before-expose'
        if($FreshBasic){
            $previousMode=[CsInstalledCfFixtureNative]::EnableExpose()
            [void](Write-OwnJson 'observer-exposure-mode.json' ([ordered]@{previousProcessMode=$previousMode;requestedMode=2;result='nonnegative native return; same process mode as installed CLI'}))
        }
        $afterClientObservation=Observe-OwnCfPhase 'after-client'
        if($FreshBasic){
            $afterClientCensus=Run-FixtureCli @('machine-uninstall-census') 'after-client-observed-census'
            # Record independent actual census even if it reports HOLD/error.
            [void](Write-OwnJson 'after-client-observed-census-summary.json' ([ordered]@{exit=$afterClientCensus.Code;stdout=$afterClientCensus.Out;stderr=$afterClientCensus.Err}))
        }
        if($made.Code -ne 0){throw 'Installed client did not create fixture'}
        $rootBefore=[CsInstalledCfFixtureNative]::Read($local,$false);$leafBefore=[CsInstalledCfFixtureNative]::Read($leaf,$true)
        if($FreshBasic){
            $rootIdObserved=$afterClientObservation.root.PhysicalLow64
            Assert-OwnedCfObservedRoot $hiddenObservation.root $beforeClientObservation.root.PhysicalId 'before observer expose'
            Assert-OwnedCfObservedRoot $afterClientObservation.root $beforeClientObservation.root.PhysicalId 'after observer expose'
            if(!$rootBefore.RootRegistered -or $rootBefore.PhysicalId-cne$afterClientObservation.root.PhysicalId -or
               !$leafBefore.PhysicalId -or $leafBefore.PhysicalId-cne$afterClientObservation.coldItem.PhysicalId){throw 'Held path metadata differs from actual positive CF standard'}
            Assert-OwnedCfObservedItem $hiddenObservation.coldItem $leafBefore.PhysicalId $remotePin.bytes 0 'cold before exposure'
            Assert-OwnedCfObservedItem $afterClientObservation.coldItem $leafBefore.PhysicalId $remotePin.bytes 0 'cold after exposure'
            Assert-OwnedCfObservedItem $hiddenObservation.matchedResident $residentOriginal.PhysicalId $localPin.bytes $localPin.bytes 'resident before exposure'
            Assert-OwnedCfObservedItem $afterClientObservation.matchedResident $residentOriginal.PhysicalId $localPin.bytes $localPin.bytes 'resident after exposure'
        }elseif(!$rootBefore.RootRegistered -or $leafBefore.CfState -eq 0xffffffff -or ($leafBefore.CfState -band 1) -eq 0 -or $leafBefore.OnDiskBytes -ne 0){throw 'Actual registered root and zero-resident leaf not proved'}
        # Keep a separate pre-existing resident local file and the exact
        # remote source identity. The online-only leaf itself is deliberately
        # cold here; do not read it while the one-shot provider is offline.
        if($FreshBasic){
            $residentMeta=$afterClientObservation.matchedResident
            Assert-OwnedCfObservedItem $residentMeta $residentOriginal.PhysicalId $localPin.bytes $localPin.bytes 'matched resident before data read'
            $remoteResidentNow=[CsInstalledCfFixtureNative]::Read($remoteResident,$true)
            if($remoteResidentNow.PhysicalId-cne$remoteResidentOriginal.PhysicalId -or $remoteResidentNow.CfState-ne0 -or ($remoteResidentNow.Attributes-band 0x441400)-ne0){throw 'Resident backend item changed'}
            Assert-SnapshotEqual $remoteResidentPin (File-Pin $remoteResident) 'read-only matched backend bytes'
        }
        $residentBefore=Read-OwnResidentPin
        Assert-SnapshotEqual $localPin $residentBefore 'resident file before detach'
        $remoteBefore=[CsInstalledCfFixtureNative]::Read($remoteFile,$true)
        if([string]::IsNullOrEmpty($remoteBefore.PhysicalId) -or $remoteBefore.CfState -ne 0 -or ($remoteBefore.Attributes-band 0x441400)-ne0){throw 'Ordinary backend source not proved'}
        $sentinel=Join-Path $index 'fixture-keep.bin';[IO.File]::WriteAllBytes($sentinel,[byte[]](1,4,7));$indexPin=File-Pin $sentinel
        Stop-OwnServer $server;$server.Process.Dispose();$server=$null
        $census=Run-FixtureCli @('machine-uninstall-census') 'registered-root-no-server-census'
        Assert-CensusState $census.Out $census.Code 1 'hold' 1 1 $true
        $j=$census.Out.Trim()|ConvertFrom-Json
        function Assert-OwnOriginalBytes([string]$Phase){
            Assert-SnapshotEqual $remotePin (File-Pin $remoteFile) "$Phase peer bytes"
            Assert-SnapshotEqual $localPin (Read-OwnResidentPin) "$Phase local bytes"
            Assert-SnapshotEqual $indexPin (File-Pin $sentinel) "$Phase index bytes"
        }
        [void](Write-OwnJson 'registered-root-proof.json' ([ordered]@{fixture=$fixture;root=$rootBefore;leaf=$leafBefore;remote=$remotePin;local=$localPin;index=$indexPin;census=$j}))
        if(!$FreshBasic){
        & $OnProtectedUninstall
        $rootAfter=[CsInstalledCfFixtureNative]::Read($local,$false);$leafAfter=[CsInstalledCfFixtureNative]::Read($leaf,$true)
        if(($rootAfter|ConvertTo-Json -Compress) -cne ($rootBefore|ConvertTo-Json -Compress) -or ($leafAfter|ConvertTo-Json -Compress) -cne ($leafBefore|ConvertTo-Json -Compress)){throw 'Uninstall refusal changed registered root or leaf'}
        Assert-OwnOriginalBytes 'uninstall refusal'
        $held=Run-FixtureCli @('machine-uninstall-census') 'post-uninstall-refusal-hold-census'
        Assert-CensusState $held.Out $held.Code 1 'hold' 1 1 $true
        $offline=Run-FixtureCli @('detach','--root',$local) 'offline-detach-refusal'
        if($offline.Code -ne 1){throw 'Offline detach did not return expected refusal exit'}
        $rootOffline=[CsInstalledCfFixtureNative]::Read($local,$false);$leafOffline=[CsInstalledCfFixtureNative]::Read($leaf,$true)
        if(($rootOffline|ConvertTo-Json -Compress) -cne ($rootBefore|ConvertTo-Json -Compress) -or ($leafOffline|ConvertTo-Json -Compress) -cne ($leafBefore|ConvertTo-Json -Compress)){throw 'Offline detach changed registered root or leaf'}
        Assert-OwnOriginalBytes 'offline detach refusal'
        $held=Run-FixtureCli @('machine-uninstall-census') 'post-offline-detach-hold-census'
        Assert-CensusState $held.Out $held.Code 1 'hold' 1 1 $true
        }else{Assert-OwnOriginalBytes 'initial fixture before reconnect'}
        # Reconnect on the same endpoint; a real bind failure is diagnostic evidence, not a port-remapping retry.
        $server=Start-OwnServer $port 'reconnect';Wait-OwnServer $server $port
        $beforeDetachObservation=Observe-OwnCfPhase 'before-detach'
        if($FreshBasic){
            Assert-OwnedCfObservedRoot $beforeDetachObservation.root $rootBefore.PhysicalId 'before detach'
            Assert-OwnedCfObservedItem $beforeDetachObservation.coldItem $leafBefore.PhysicalId $remotePin.bytes 0 'cold before detach'
            Assert-OwnedCfObservedItem $beforeDetachObservation.matchedResident $residentOriginal.PhysicalId $localPin.bytes $localPin.bytes 'resident before detach'
        }
        $detach=Run-FixtureCli @('detach','--root',$local,'--server',$url) 'own-real-online-detach'
        $afterDetachObservation=Observe-OwnCfPhase 'after-detach'
        if($detach.Code -ne 0 -or $detach.Out.Trim() -cne 'DETACH OK'){throw 'Own online detach not proved'}
        if($FreshBasic){

            Assert-StrictObservedAbsence $afterDetachObservation.root $true $rootBefore.PhysicalId 'detached root'
            Assert-StrictObservedAbsence $afterDetachObservation.coldItem $false $leafBefore.PhysicalId 'restored cold leaf'
            Assert-StrictObservedAbsence $afterDetachObservation.matchedResident $false $residentOriginal.PhysicalId 'restored resident'
        }
        $rootDone=[CsInstalledCfFixtureNative]::Read($local,$false);$leafDone=[CsInstalledCfFixtureNative]::Read($leaf,$true)
        if(!$rootDone.RootDefinitelyAbsent -or $rootDone.PhysicalId -cne $rootBefore.PhysicalId -or $leafDone.PhysicalId -cne $leafBefore.PhysicalId -or $rootDone.CfState -ne 0 -or $leafDone.CfState -ne 0 -or ($rootDone.Attributes -band 0x441400) -ne 0 -or ($leafDone.Attributes -band 0x441400) -ne 0){throw 'Root/leaf still special or unknown'}
        if((File-Pin $leaf).sha256 -cne $remotePin.sha256 -or (File-Pin $leaf).bytes -ne $remotePin.bytes -or (File-Pin $remoteFile).sha256 -cne $remotePin.sha256 -or (File-Pin $localFile).sha256 -cne $localPin.sha256 -or (File-Pin $sentinel).sha256 -cne $indexPin.sha256){throw 'Actual detached/restored or sentinel bytes differ'}
        $residentAfter=File-Pin $localFile
        Assert-SnapshotEqual $residentBefore $residentAfter 'resident file after detach'
        $remoteAfter=[CsInstalledCfFixtureNative]::Read($remoteFile,$true)
        if($remoteAfter.PhysicalId-cne$remoteBefore.PhysicalId -or $remoteAfter.CfState-ne0 -or ($remoteAfter.Attributes-band 0x441400)-ne0){throw 'Backend source identity or state changed'}
        if($FreshBasic){
            $residentFinal=[CsInstalledCfFixtureNative]::Read($localFile,$true)
            $remoteResidentFinal=[CsInstalledCfFixtureNative]::Read($remoteResident,$true)
            if($residentFinal.PhysicalId-cne$residentOriginal.PhysicalId -or $residentFinal.CfState-ne0 -or ($residentFinal.Attributes-band 0x441400)-ne0){throw 'Resident local item not restored as same ordinary file'}
            if($remoteResidentFinal.PhysicalId-cne$remoteResidentOriginal.PhysicalId -or $remoteResidentFinal.CfState-ne0 -or ($remoteResidentFinal.Attributes-band 0x441400)-ne0){throw 'Resident backend physical item changed at detach'}
            Assert-SnapshotEqual $remoteResidentPin (File-Pin $remoteResident) 'resident backend independent readback'
            [void](Write-OwnJson 'matched-resident-readonly-lifecycle.json' ([ordered]@{
                residentOriginal=$residentOriginal;residentBeforeDetach=$residentMeta;residentAfterDetach=$residentFinal
                localBefore=$localPin;localAfter=$residentAfter
                peerOriginal=$remoteResidentOriginal;peerFinal=$remoteResidentFinal;peerBytes=(File-Pin $remoteResident)
                proof='same pre-existing resident file marked by ordinary CF client, restored ordinary after detach; read-only backend object unchanged; no upload asserted'
            }))
        }
        $remoteReadBack=File-Pin $remoteFile
        Assert-SnapshotEqual $remotePin $remoteReadBack 'independent backend same-object readback after detach'
        [void](Write-OwnJson 'retained-resident-and-hydrated-proof.json' ([ordered]@{
            residentBefore=$residentBefore;residentAfter=$residentAfter
            coldLeafBefore=$leafBefore;hydratedLocalAfter=(File-Pin $leaf)
            remotePhysicalIdBefore=$remoteBefore.PhysicalId;remotePhysicalIdAfter=$remoteAfter.PhysicalId;remoteReadBack=$remoteReadBack
            proof='resident local bytes unchanged; cold leaf restored by normal detach; independent ordinary backend same file ID and bytes'
        }))
        Stop-OwnServer $server;$server.Process.Dispose();$server=$null
        $clear=Run-FixtureCli @('machine-uninstall-census') 'after-detach-census'
        Assert-Census $clear.Out $clear.Code
        [void](Write-OwnJson 'detached-root-leaf-proof.json' ([ordered]@{fixture=$fixture;root=$rootDone;leaf=$leafDone;localBytes=File-Pin $leaf;remote=File-Pin $remoteFile;sentinel=File-Pin $sentinel;formal='ACTUAL_INSTALLED_CF_LIFECYCLE_PASS_BEFORE_FINAL_UNINSTALL'}))
        if($FreshBasic){Write-Host 'PASS initial actual installed CF root/leaf and bytes-restored detach; desktop UI not exercised'}else{Write-Host "PASS actual installed CF root/leaf, witness-only refusal, bytes-restored detach; retained $fixture"}
        return [pscustomobject]@{Fixture=$fixture;Root=$local;Leaf=$leaf;RootPhysicalId=$rootDone.PhysicalId;LeafPhysicalId=$leafDone.PhysicalId;PreservedFiles=@(
          (Make-OwnPreservedFile $leaf),
          (Make-OwnPreservedFile $remoteFile),
          (Make-OwnPreservedFile $localFile),
          (Make-OwnPreservedFile $sentinel)
          if($FreshBasic){Make-OwnPreservedFile $remoteResident}
        )}
    } finally {
        # No forced process stop, no unregistration or deletion on failure.
        if($server){
            try{if($server.Process.HasExited -and $FreshBasic){Finish-OwnServerCapture $server.Capture $server.Process}elseif(!$server.Process.HasExited -and !$server.StopAttempted){Stop-OwnServer $server}}
            catch{Write-Warning 'Owned server shutdown HOLD; retain fixture and process'}
            finally{$server.Process.Dispose()}
        }
    }
}
