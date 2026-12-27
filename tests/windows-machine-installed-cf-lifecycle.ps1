# Dot-source only. The guarded normal machine harness invokes this function
# after an actual installed package and clear machine census. It uses a real
# installed CloudSync server/client, synthetic local bytes, and no user roots.
function Invoke-OwnedMachineCloudFilesGate(
    [string]$InstallDirectory,[string]$EvidenceDirectory,[scriptblock]$OnProtectedUninstall,[string]$ControllerExe,[string]$ControllerSHA256
){
    if(!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Disposable machine only'}
    $expected=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CloudSync'
    if($InstallDirectory -ine $expected){throw 'Only actual fixed machine install'}
    if(!$OnProtectedUninstall){throw 'Missing real uninstaller refusal callback'}
    $agent=(Assert-Ordinary (Join-Path $InstallDirectory 'cloudsync.exe') $false).FullName
    $agentHash=(Get-FileHash -LiteralPath $agent).Hash
    if($ControllerSHA256 -cnotmatch '^[0-9A-Fa-f]{64}$'){throw 'Pinned own console controller required'}
    $controller=(Assert-Ordinary $ControllerExe $false).FullName
    if($controller -ine (Join-Path $env:RUNNER_TEMP 'machine-cf-owned-console\Release\CloudSyncMachineOwnedConsole.exe') -or (Get-FileHash -LiteralPath $controller).Hash -ine $ControllerSHA256){throw 'Exact native fixture controller differs'}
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
public static class CsInstalledCfFixtureNative {
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attrs,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out]byte[] b,uint size);
 [DllImport("cldapi.dll")] static extern uint CfGetPlaceholderStateFromAttributeTag(uint attributes,uint tag);
 [DllImport("cldapi.dll",CharSet=CharSet.Unicode)] static extern int CfGetSyncRootInfoByPath(string path,int cls,[Out]byte[] b,uint size,out uint returned);
 [DllImport("cldapi.dll")] static extern int CfGetPlaceholderInfo(SafeFileHandle h,int cls,[Out]byte[] b,uint size,out uint returned);
 [DllImport("cldapi.dll")] static extern int CfGetSyncRootInfoByHandle(SafeFileHandle h,int cls,[Out]byte[] b,uint size,out uint returned);
 [DllImport("ntdll.dll",ExactSpelling=true)] static extern sbyte RtlSetProcessPlaceholderCompatibilityMode(sbyte mode);
 public static int EnableExpose(){int old=RtlSetProcessPlaceholderCompatibilityMode(2);if(old<0)throw new InvalidOperationException("Observer expose mode failed");return old;}
 public static void RestoreExpose(int old){if(RtlSetProcessPlaceholderCompatibilityMode((sbyte)old)!=2)throw new InvalidOperationException("Observer previous mode not exactly restored");}
 // From the Windows SDK CF_SYNC_ROOT_STANDARD_INFO layout (x64/ARM64).
 [StructLayout(LayoutKind.Sequential)] struct RootPrefix { public long RootId; public uint Hydration,Population,InSync,Hardlink,ProviderStatus; [MarshalAs(UnmanagedType.ByValArray,SizeConst=512)] public byte[] ProviderName; [MarshalAs(UnmanagedType.ByValArray,SizeConst=512)] public byte[] ProviderVersion; public uint IdentityLength; public byte IdentityFirst; }
 public class Meta {
   public uint Attributes,Tag,CfState;public long OnDiskBytes=-1,PhysicalLow64,LogicalBytes=-1;
   public string PhysicalId;public int RootQueryStatus,RootHandleStatus,PlaceholderStatus=int.MinValue;
   public bool RootRegistered,RootDefinitelyAbsent,PlaceholderQualified,PlaceholderDefinitelyAbsent;
 }
 static void Need(bool ok) {if(!ok) throw new Win32Exception(Marshal.GetLastWin32Error());}
 // SDK winerror.h: ERROR_NOT_A_CLOUD_FILE and
 // ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT; 0x80070176 is NOT absence.
 static bool KnownAbsent(int hr){return (uint)hr==0x80070178u||(uint)hr==0x80070186u;}
 static bool OwnRoot(int hr,uint used,byte[] b,long root){
   if(hr!=0||root==0||used>b.Length)return false;
   int offset=Marshal.OffsetOf<RootPrefix>("IdentityFirst").ToInt32();
   int lengthOffset=Marshal.OffsetOf<RootPrefix>("IdentityLength").ToInt32();
   int nameOffset=Marshal.OffsetOf<RootPrefix>("ProviderName").ToInt32();
   if(used<offset||BitConverter.ToInt64(b,0)!=root||Encoding.Unicode.GetString(b,nameOffset,512).TrimEnd('\0')!="CloudSync")return false;
   // This ordinary Native fixture does not request joint-property schema.
   byte[] expected=Encoding.ASCII.GetBytes("CloudSync.Native\0");
   uint n=BitConverter.ToUInt32(b,lengthOffset);
   if(n!=expected.Length||used-offset<n)return false;
   for(int i=0;i<expected.Length;i++)if(b[offset+i]!=expected[i])return false;
   return true;
 }
 public static Meta Read(string path,bool leaf,long expectedRootId){
   using(var h=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
      Need(!h.IsInvalid);
      byte[] a=new byte[8],id=new byte[24],std=new byte[24];
      Need(GetFileInformationByHandleEx(h,9,a,8));Need(GetFileInformationByHandleEx(h,18,id,24));Need(GetFileInformationByHandleEx(h,1,std,24));
      var m=new Meta{Attributes=BitConverter.ToUInt32(a,0),Tag=BitConverter.ToUInt32(a,4),PhysicalId=Convert.ToHexString(id),PhysicalLow64=BitConverter.ToInt64(id,8),LogicalBytes=BitConverter.ToInt64(std,8)};
      m.CfState=CfGetPlaceholderStateFromAttributeTag(m.Attributes,m.Tag);
      long root=leaf?expectedRootId:m.PhysicalLow64;
      if(root==0||m.PhysicalLow64==0)throw new InvalidOperationException("Independent physical root or leaf missing");
      byte[] b=new byte[8192];uint used;
      m.RootQueryStatus=CfGetSyncRootInfoByPath(path,1,b,(uint)b.Length,out used);
      bool pathOwn=OwnRoot(m.RootQueryStatus,used,b,root);
      b=new byte[8192];m.RootHandleStatus=CfGetSyncRootInfoByHandle(h,1,b,(uint)b.Length,out used);
      bool handleOwn=OwnRoot(m.RootHandleStatus,used,b,root);
      m.RootRegistered=pathOwn&&handleOwn;
      m.RootDefinitelyAbsent=KnownAbsent(m.RootQueryStatus)&&KnownAbsent(m.RootHandleStatus);
      if(!m.RootRegistered&&!m.RootDefinitelyAbsent)throw new InvalidOperationException("Exact CF root identity or known absence unproved");
      if(leaf){
        // Read standard metadata regardless of the projected tag/state. Never
        // open payload data as a metadata probe.
        b=new byte[8192];m.PlaceholderStatus=CfGetPlaceholderInfo(h,1,b,(uint)b.Length,out used);
        m.PlaceholderDefinitelyAbsent=KnownAbsent(m.PlaceholderStatus);
        if(m.PlaceholderStatus==0&&used>=60&&used<=b.Length){
          m.OnDiskBytes=BitConverter.ToInt64(b,0);
          long fileId=BitConverter.ToInt64(b,40),rootId=BitConverter.ToInt64(b,48);
          uint n=BitConverter.ToUInt32(b,56);
          if(fileId==m.PhysicalLow64&&rootId==root&&n>0&&n<=4096&&used-60>=n)
            try{using(var doc=System.Text.Json.JsonDocument.Parse(new ReadOnlyMemory<byte>(b,60,(int)n))){
              var item=doc.RootElement;
              m.PlaceholderQualified=item.GetProperty("provider").GetString()=="CloudSync.Native"&&
                 item.GetProperty("path").GetString()==Path.GetFileName(path)&&
                 item.GetProperty("entry").GetProperty("size").GetInt64()==m.LogicalBytes&&
                 item.GetProperty("entry").GetProperty("kind").GetString()=="file";
            }}catch(System.Exception){}
        }
        if(m.RootRegistered&&!m.PlaceholderQualified)throw new InvalidOperationException("Exact Native placeholder standard identity not qualified");
        if(m.RootDefinitelyAbsent&&!m.PlaceholderDefinitelyAbsent)throw new InvalidOperationException("Exact ordinary leaf standard absence not qualified");
      }
      byte[] after=new byte[24];Need(GetFileInformationByHandleEx(h,18,after,24));
      if(Convert.ToHexString(after)!=m.PhysicalId)throw new InvalidOperationException("Physical identity changed during CF observation");
      return m;
   }
 }
}
"@
    }
    function Write-OwnJson([string]$name,$value){
        $p=Join-Path $EvidenceDirectory $name
        $f=[IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        try{$b=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 12));$f.Write($b)}finally{$f.Dispose()}
        return $p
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
        if((Get-FileHash -LiteralPath $agent).Hash -cne $agentHash){throw 'Installed agent changed'}
        # The old Start-Process -UseNewEnvironment -Environment launch reached
        # the installed CLI without its synthetic token on both architectures.
        # Use one explicit environment block; never inherit a real account or
        # add fixture credentials to the argument list or diagnostic receipt.
        $psi=[Diagnostics.ProcessStartInfo]::new($agent)
        $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.WorkingDirectory=$fixture
        $psi.RedirectStandardOutput=$psi.RedirectStandardError=$true
        $psi.Environment.Clear();$map=FixtureEnvironment
        foreach($key in $map.Keys){$psi.Environment[[string]$key]=[string]$map[$key]}
        if($token.Length-ne32-or$psi.Environment['CLOUDSYNC_TOKEN']-cne$token-or$psi.Environment.Count-ne$map.Count-or$psi.Environment['LOCALAPPDATA']-cne$app){throw 'Explicit synthetic fixture environment did not qualify'}
        foreach($arg in $Arguments){$psi.ArgumentList.Add($arg)}
        $outFile=$null;$errFile=$null;$p=$null;$drained=$false
        try{
            $outFile=[IO.File]::Open($stdout,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            $errFile=[IO.File]::Open($stderr,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            $p=[Diagnostics.Process]::Start($psi);if(!$p){throw 'Fixture process not created'}
            $null=$p.Handle;$birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
            $outTask=$p.StandardOutput.BaseStream.CopyToAsync($outFile);$errTask=$p.StandardError.BaseStream.CopyToAsync($errFile)
            [void](Write-OwnJson "$Tag-start.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;agent=$agent;agentSha256=$agentHash;stdout=$stdout;stderr=$stderr;syntheticEnvironmentQualified=$true}))
            if(!$p.WaitForExit(180000)){
                [void](Write-OwnJson "$Tag-timeout-HOLD.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;stdout=$stdout;stderr=$stderr;noForce=$true;naturalExit=$null}))
                throw "Fixture process timed out $Tag; no force"
            }
            if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outTask,$errTask),5000)){
                [void](Write-OwnJson "$Tag-stream-HOLD.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;natural=$true;exit=$p.ExitCode;streamsDrained=$false;noForce=$true}))
                throw 'Fixture terminal streams not drained; preserve evidence'
            }
            $outFile.Flush($true);$errFile.Flush($true);$outFile.Dispose();$errFile.Dispose();$drained=$true
            [void](Write-OwnJson "$Tag-terminal.json" ([ordered]@{pid=$p.Id;birth=[string]$birth;exit=$p.ExitCode;natural=$true;stdout=File-Pin $stdout;stderr=File-Pin $stderr}))
            return [pscustomobject]@{Code=$p.ExitCode;Out=[IO.File]::ReadAllText($stdout);Err=[IO.File]::ReadAllText($stderr)}
        }finally{
            # Do not deliberately close a live child's capture pipes or force
            # a terminal. On timeout the held process/streams are unresolved.
            if(!$p -or $drained){if($outFile){$outFile.Dispose()};if($errFile){$errFile.Dispose()};if($p){$p.Dispose()}}
        }
    }
    function Start-OwnServer([int]$Port,[string]$Phase){
        if($Phase -cnotin @('initial','reconnect') -or (Get-FileHash -LiteralPath $agent).Hash -cne $agentHash -or (Get-FileHash -LiteralPath $controller).Hash -ine $ControllerSHA256){throw 'Exact server/controller fixture identity differs'}
        $psi=[Diagnostics.ProcessStartInfo]::new($controller);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.WorkingDirectory=$fixture
        $psi.Environment.Clear();$envs=FixtureEnvironment;foreach($key in $envs.Keys){$psi.Environment[[string]$key]=[string]$envs[$key]}
        $psi.Environment['GITHUB_ACTIONS']='true';$psi.Environment['RUNNER_ENVIRONMENT']='github-hosted'
        if($psi.Environment['CLOUDSYNC_TOKEN']-cne$token-or$psi.Environment['LOCALAPPDATA']-cne$app){throw 'Exact synthetic controller environment missing'}
        foreach($arg in $fixture,$Phase,[string]$Port){$psi.ArgumentList.Add($arg)}
        $owner=[Diagnostics.Process]::Start($psi);if(!$owner){throw 'Owned server controller not created'}
        $null=$owner.Handle;$ownerBirth=$owner.StartTime.ToUniversalTime().ToFileTimeUtc()
        $started=Join-Path $fixture "$Phase.started.json";$clock=[Diagnostics.Stopwatch]::StartNew()
        while(!(Test-Path -LiteralPath $started) -and $clock.Elapsed.TotalSeconds-lt30){
            if($owner.HasExited){[void](Write-OwnJson "$Phase-controller-terminal.json" @{pid=$owner.Id;birth=[string]$ownerBirth;natural=$true;exit=$owner.ExitCode});throw 'Owned controller exited before exact child receipt'}
            Start-Sleep -Milliseconds 200
        }
        if(!(Test-Path -LiteralPath $started)){throw 'Owned server started receipt absent; preserve exact controller, no force'}
        $receipt=Get-Content -LiteralPath (Assert-Ordinary $started $false).FullName -Raw|ConvertFrom-Json -AsHashtable
        if($receipt.Count-ne3-or!$receipt.privateConsole-or$receipt.pid-le0-or$receipt.birth-cnotmatch '^[0-9]+$'){throw 'Owned server receipt differs'}
        $p=[Diagnostics.Process]::GetProcessById([int]$receipt.pid);$null=$p.Handle;$birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc()
        if($p.HasExited-or$birth-ne[long]$receipt.birth-or$p.MainModule.FileName-ine$agent-or$owner.HasExited-or$owner.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$ownerBirth){throw 'Installed normal server/controller identity differs; no force'}
        [void](Write-OwnJson "$Phase-server-receipt.json" ([ordered]@{schema=1;state='OWN_FIXTURE_SERVER_PRIVATE_CONSOLE';pid=$p.Id;birth=[string]$birth;agent=$agent;agentSha256=$agentHash;controller=$owner.Id;controllerBirth=[string]$ownerBirth;controllerSHA256=$ControllerSHA256;fixture=$fixture;listen="127.0.0.1:$Port"}))
        return [pscustomobject]@{Process=$p;Birth=$birth;Controller=$owner;ControllerBirth=$ownerBirth;Phase=$Phase;StopAttempted=$false}
    }
    function Wait-OwnServer($s,[int]$Port){
        $until=[DateTime]::UtcNow.AddSeconds(30)
        do{
            if($s.Process.HasExited-or$s.Controller.HasExited-or$s.Process.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$s.Birth-or$s.Controller.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$s.ControllerBirth){throw 'Fixture server/controller identity changed before readiness'}
            $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
            if($listeners.Count -gt 0){
                if($listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $s.Process.Id -or $listeners[0].LocalAddress -cne '127.0.0.1'){throw 'Unexpected loopback listener; no request'}
                try{[void](Invoke-RestMethod "http://127.0.0.1:$Port/v1/snapshot" -Headers @{Authorization="Bearer $token"} -TimeoutSec 2 -MaximumRedirection 0);return}catch{Start-Sleep -Milliseconds 250}
            }
            Start-Sleep -Milliseconds 250
        }while([DateTime]::UtcNow -lt $until)
        throw 'Own server readiness timeout'
    }
    function Stop-OwnServer($s){
        if($s.StopAttempted){throw 'No server shutdown replay'}
        $s.StopAttempted=$true
        if($s.Process.HasExited-or$s.Controller.HasExited-or$s.Process.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$s.Birth-or$s.Process.MainModule.FileName-ine$agent-or$s.Controller.StartTime.ToUniversalTime().ToFileTimeUtc()-ne$s.ControllerBirth-or$s.Controller.MainModule.FileName-ine$controller){throw 'Owned server/controller changed before stop'}
        $marker=Join-Path $fixture "$($s.Phase).stop.request";$temp=$marker+'.tmp'
        if((Test-Path -LiteralPath $marker)-or(Test-Path -LiteralPath $temp)){throw 'Existing own stop marker; no replay'}
        $f=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$bytes=[Text.Encoding]::ASCII.GetBytes('stop');$f.Write($bytes);$f.Flush($true)}finally{$f.Dispose()}
        [IO.File]::Move($temp,$marker,$false)
        if(!$s.Controller.WaitForExit(35000)){throw 'Owned controller deadline HOLD; preserve no force'}
        [void](Write-OwnJson "$($s.Phase)-controller-terminal.json" @{pid=$s.Controller.Id;birth=[string]$s.ControllerBirth;natural=$true;exit=$s.Controller.ExitCode})
        $end=Get-Content -LiteralPath (Assert-Ordinary (Join-Path $fixture "$($s.Phase).terminal.json") $false).FullName -Raw|ConvertFrom-Json -AsHashtable
        if($end.Count-ne5-or!$end.natural-or!$end.requestedOwnStop-or$end.exit-ne0-or$end.pid-ne$s.Process.Id-or$end.birth-cne[string]$s.Birth-or$s.Controller.ExitCode-ne0-or!$s.Process.HasExited-or$s.Process.ExitCode-ne0){throw 'Actual own cooperative server/controller terminal not proved'}
        [void](Write-OwnJson ("stop-"+$s.Process.Id+'.json') ([ordered]@{controller=$s.Controller.Id;controllerBirth=[string]$s.ControllerBirth;exit=$s.Controller.ExitCode;server=$s.Process.Id;serverBirth=[string]$s.Birth;natural=$true;requestedOwnStop=$true;serverExit=$s.Process.ExitCode;noForce=$true}))
        $s.Controller.Dispose()
    }
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start();try{$port=$listener.LocalEndpoint.Port}finally{$listener.Stop()}
    $url="http://127.0.0.1:$port";$server=$null;$previousMode=$null
    try {
        $server=Start-OwnServer $port 'initial';Wait-OwnServer $server $port
        $made=Run-FixtureCli @('client','--root',$local,'--state',$index,'--server',$url,'--cloud-files','--once') 'real-installed-cloud-client'
        if($made.Code -ne 0){throw 'Installed client did not create fixture'}
        # Match production cs_expose_placeholders in this observer process
        # only; mode-aware positive CF metadata supersedes hidden tag bits.
        $previousMode=[CsInstalledCfFixtureNative]::EnableExpose()
        [void](Write-OwnJson 'observer-exposure-mode.json' @{previous=$previousMode;requested=2;actualNonnegativeReturn=$true})
        $rootBefore=[CsInstalledCfFixtureNative]::Read($local,$false,0);$leafBefore=[CsInstalledCfFixtureNative]::Read($leaf,$true,$rootBefore.PhysicalLow64)
        if(!$rootBefore.RootRegistered -or !$leafBefore.RootRegistered -or !$leafBefore.PlaceholderQualified -or $leafBefore.OnDiskBytes -ne 0 -or $leafBefore.LogicalBytes-ne$remotePin.bytes){throw 'Actual exact registered root/leaf standard identity and zero-resident bytes not proved'}
        $sentinel=Join-Path $index 'fixture-keep.bin';[IO.File]::WriteAllBytes($sentinel,[byte[]](1,4,7));$indexPin=File-Pin $sentinel
        Stop-OwnServer $server;$server.Process.Dispose();$server=$null
        $census=Run-FixtureCli @('machine-uninstall-census') 'registered-root-no-server-census'
        Assert-CensusState $census.Out $census.Code 1 'hold' 1 1 $true
        $j=$census.Out.Trim()|ConvertFrom-Json
        function Assert-OwnOriginalBytes([string]$Phase){
            Assert-SnapshotEqual $remotePin (File-Pin $remoteFile) "$Phase peer bytes"
            Assert-SnapshotEqual $localPin (File-Pin $localFile) "$Phase local bytes"
            Assert-SnapshotEqual $indexPin (File-Pin $sentinel) "$Phase index bytes"
        }
        [void](Write-OwnJson 'registered-root-proof.json' ([ordered]@{fixture=$fixture;root=$rootBefore;leaf=$leafBefore;remote=$remotePin;local=$localPin;index=$indexPin;census=$j}))
        & $OnProtectedUninstall
        $rootAfter=[CsInstalledCfFixtureNative]::Read($local,$false,0);$leafAfter=[CsInstalledCfFixtureNative]::Read($leaf,$true,$rootBefore.PhysicalLow64)
        if(($rootAfter|ConvertTo-Json -Compress) -cne ($rootBefore|ConvertTo-Json -Compress) -or ($leafAfter|ConvertTo-Json -Compress) -cne ($leafBefore|ConvertTo-Json -Compress)){throw 'Uninstall refusal changed registered root or leaf'}
        Assert-OwnOriginalBytes 'uninstall refusal'
        $held=Run-FixtureCli @('machine-uninstall-census') 'post-uninstall-refusal-hold-census'
        Assert-CensusState $held.Out $held.Code 1 'hold' 1 1 $true
        $offline=Run-FixtureCli @('detach','--root',$local) 'offline-detach-refusal'
        if($offline.Code -ne 1){throw 'Offline detach did not return expected refusal exit'}
        $rootOffline=[CsInstalledCfFixtureNative]::Read($local,$false,0);$leafOffline=[CsInstalledCfFixtureNative]::Read($leaf,$true,$rootBefore.PhysicalLow64)
        if(($rootOffline|ConvertTo-Json -Compress) -cne ($rootBefore|ConvertTo-Json -Compress) -or ($leafOffline|ConvertTo-Json -Compress) -cne ($leafBefore|ConvertTo-Json -Compress)){throw 'Offline detach changed registered root or leaf'}
        Assert-OwnOriginalBytes 'offline detach refusal'
        $held=Run-FixtureCli @('machine-uninstall-census') 'post-offline-detach-hold-census'
        Assert-CensusState $held.Out $held.Code 1 'hold' 1 1 $true
        $server=Start-OwnServer $port 'reconnect';Wait-OwnServer $server $port
        $detach=Run-FixtureCli @('detach','--root',$local,'--server',$url) 'own-real-online-detach'
        if($detach.Code -ne 0 -or $detach.Out.Trim() -cne 'DETACH OK'){throw 'Own online detach not proved'}
        $rootDone=[CsInstalledCfFixtureNative]::Read($local,$false,0);$leafDone=[CsInstalledCfFixtureNative]::Read($leaf,$true,$rootBefore.PhysicalLow64)
        if(!$rootDone.RootDefinitelyAbsent -or !$leafDone.RootDefinitelyAbsent -or !$leafDone.PlaceholderDefinitelyAbsent -or $rootDone.PhysicalId -cne $rootBefore.PhysicalId -or $leafDone.PhysicalId -cne $leafBefore.PhysicalId -or $rootDone.CfState -ne 0 -or $leafDone.CfState -ne 0 -or ($rootDone.Attributes -band 0x441400) -ne 0 -or ($leafDone.Attributes -band 0x441400) -ne 0){throw 'Root/leaf still special or unknown'}
        if((File-Pin $leaf).sha256 -cne $remotePin.sha256 -or (File-Pin $leaf).bytes -ne $remotePin.bytes -or (File-Pin $remoteFile).sha256 -cne $remotePin.sha256 -or (File-Pin $localFile).sha256 -cne $localPin.sha256 -or (File-Pin $sentinel).sha256 -cne $indexPin.sha256){throw 'Actual detached/restored or sentinel bytes differ'}
        Stop-OwnServer $server;$server.Process.Dispose();$server=$null
        $clear=Run-FixtureCli @('machine-uninstall-census') 'after-detach-census'
        Assert-Census $clear.Out $clear.Code
        [void](Write-OwnJson 'detached-root-leaf-proof.json' ([ordered]@{fixture=$fixture;root=$rootDone;leaf=$leafDone;localBytes=File-Pin $leaf;remote=File-Pin $remoteFile;sentinel=File-Pin $sentinel;formal='ACTUAL_INSTALLED_CF_LIFECYCLE_PASS_BEFORE_FINAL_UNINSTALL'}))
        Write-Host "PASS actual installed CF root/leaf, witness-only refusal, bytes-restored detach; retained $fixture"
        return [pscustomobject]@{Fixture=$fixture;Root=$local;Leaf=$leaf;RootPhysicalId=$rootDone.PhysicalId;LeafPhysicalId=$leafDone.PhysicalId;PreservedFiles=@(
          [pscustomobject]@{Path=$leaf;Pin=(File-Pin $leaf)},
          [pscustomobject]@{Path=$remoteFile;Pin=(File-Pin $remoteFile)},
          [pscustomobject]@{Path=$localFile;Pin=(File-Pin $localFile)},
          [pscustomobject]@{Path=$sentinel;Pin=(File-Pin $sentinel)}
        )}
    } finally {
      try{
        # No forced process stop, no unregistration or deletion on failure.
        if($server){
            try{if(!$server.Process.HasExited -and !$server.StopAttempted){Stop-OwnServer $server}}
            catch{Write-Warning 'Owned server shutdown HOLD; retain fixture and process'}
            finally{$server.Process.Dispose()}
        }
        # Bounded copies of only exact fixture-owned records; live files are
        # diagnostic snapshots, never proof of natural termination.
        foreach($phase in 'initial','reconnect'){foreach($leaf in 'stdout','stderr','started.json','terminal.json','controller-failure.json'){
            $src=Join-Path $fixture "$phase.$leaf";$dst=Join-Path $EvidenceDirectory "normal-$phase.$leaf"
            if(!(Test-Path -LiteralPath $src -PathType Leaf)-or(Test-Path -LiteralPath $dst)){continue}
            try{$item=Assert-Ordinary $src $false;if($item.Length-gt16MB){continue};$inputStream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite);try{$output=[IO.File]::Open($dst,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$inputStream.CopyTo($output);$output.Flush($true)}finally{$output.Dispose()}}finally{$inputStream.Dispose()}}catch{Write-Warning 'Own server evidence snapshot unavailable; original retained'}
        }}
      }finally{
        if($null-ne$previousMode){
            [CsInstalledCfFixtureNative]::RestoreExpose($previousMode)
            [void](Write-OwnJson 'observer-exposure-restored.json' @{previous=$previousMode;restored=$true})
        }
      }
    }
}
