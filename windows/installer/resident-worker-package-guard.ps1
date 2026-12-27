# Source-only future normal machine package gate. A receipt is not native
# launch or runtime owner authority. No fixture/diagnostic worker accepted.
function Assert-ResidentWorkerOrdinary([string]$Path,[bool]$Directory){
    if(![IO.Path]::IsPathFullyQualified($Path)){throw 'Worker path must be absolute'}
    $i=Get-Item -LiteralPath $Path -Force
    if($i.PSIsContainer-ne$Directory-or($i.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Worker non-ordinary path'}
    $ancestor=if($Directory){$i.Parent}else{$i.Directory}
    while($ancestor){
        $p=Get-Item -LiteralPath $ancestor.FullName -Force
        if(!$p.PSIsContainer-or($p.Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'Worker non-ordinary ancestor'}
        $ancestor=$p.Parent
    }
    $i
}
function Assert-ResidentWorkerPin($Pin,[string]$ExpectedPath,[bool]$AllowEmpty=$false){
    if($Pin.path-cne$ExpectedPath-or$Pin.sha-notmatch'^[A-F0-9]{64}$'-or[long]$Pin.bytes-lt0-or(!$AllowEmpty-and[long]$Pin.bytes-eq0)){throw 'Worker pin shape/path'}
    $i=Assert-ResidentWorkerOrdinary $ExpectedPath $false
    if($i.Length-ne[long]$Pin.bytes-or(Get-FileHash -LiteralPath $ExpectedPath -Algorithm SHA256).Hash-cne$Pin.sha){throw 'Worker input pin mismatch'}
}
# Read and authenticate the very bytes subsequently parsed, with no intermediate
# path reopen. Holding a read-only sharing lease also excludes concurrent writers
# for the duration of this bounded observation; it does not grant runtime authority.
function Get-ResidentWorkerPinnedJson($Pin,[string]$ExpectedPath,[long]$MaxBytes=1048576){
    if($Pin.path-cne$ExpectedPath-or$Pin.sha-notmatch'^[A-F0-9]{64}$'-or[long]$Pin.bytes-le0-or[long]$Pin.bytes-gt$MaxBytes){throw 'Worker JSON pin shape/path or size'}
    $i=Assert-ResidentWorkerOrdinary $ExpectedPath $false
    if($i.Length-ne[long]$Pin.bytes){throw 'Worker JSON size mismatch'}
    $held=[IO.File]::Open($ExpectedPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($held.Length-ne[long]$Pin.bytes-or$held.Length-gt$MaxBytes){throw 'Worker held JSON size changed'}
        $mem=[IO.MemoryStream]::new();try{$held.CopyTo($mem);$raw=$mem.ToArray()}finally{$mem.Dispose()}
        if($raw.Length-ne[long]$Pin.bytes-or$held.Length-ne[long]$Pin.bytes){throw 'Worker held JSON read changed'}
        $h=[Security.Cryptography.SHA256]::Create()
        try{$digest=([BitConverter]::ToString($h.ComputeHash($raw))).Replace('-','')}finally{$h.Dispose()}
        if($digest-cne$Pin.sha){throw 'Worker held JSON pin mismatch'}
        # Get-Content previously accepted the optional UTF-8 BOM; preserve
        # this writer compatibility, after authenticating the entire raw file.
        $offset=if($raw.Length-ge3-and$raw[0]-eq0xef-and$raw[1]-eq0xbb-and$raw[2]-eq0xbf){3}else{0}
        [Text.UTF8Encoding]::new($false,$true).GetString($raw,$offset,$raw.Length-$offset)|ConvertFrom-Json -ErrorAction Stop
    }finally{$held.Dispose()}
}
function Assert-ResidentWorkerMachine([string]$Path,[string]$Architecture){
    $f=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $r=[IO.BinaryReader]::new($f)
        if($r.ReadUInt16()-ne0x5a4d){throw 'Worker not MZ'}
        $f.Position=60;$offset=$r.ReadUInt32()
        if($offset+6-gt$f.Length){throw 'Worker invalid PE'}
        $f.Position=$offset
        if($r.ReadUInt32()-ne0x4550){throw 'Worker invalid PE signature'}
        $machine=$r.ReadUInt16();$want=if($Architecture-ceq'x64'){0x8664}elseif($Architecture-ceq'arm64'){0xaa64}else{throw 'Worker architecture unsupported'}
        if($machine-ne$want){throw 'Worker architecture mismatch; no emulation substitution'}
    }finally{$f.Dispose()}
}
function Get-QualifiedResidentWorker([string]$ReceiptPath,[string]$ReceiptSHA,[string]$SourceRoot,[string]$Architecture,[string]$Agent,[string]$Gui){
    if($ReceiptSHA-notmatch'^[A-F0-9]{64}$'){throw 'Explicit independent Worker receipt SHA required'}
    $f=Assert-ResidentWorkerOrdinary $ReceiptPath $false
    if($f.Length-gt65536-or(Get-FileHash -LiteralPath $ReceiptPath -Algorithm SHA256).Hash-cne$ReceiptSHA){throw 'Worker receipt pin mismatch'}
    # Parse only the same held receipt bytes that passed the independent SHA.
    $held=[IO.File]::Open($ReceiptPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($held.Length-le0-or$held.Length-gt65536){throw 'Worker receipt size'}
        $mem=[IO.MemoryStream]::new();try{$held.CopyTo($mem);$raw=$mem.ToArray()}finally{$mem.Dispose()}
        if($raw.Length-ne$held.Length){throw 'Worker receipt read changed'}
        $h=[Security.Cryptography.SHA256]::Create()
        try{$digest=([BitConverter]::ToString($h.ComputeHash($raw))).Replace('-','')}finally{$h.Dispose()}
        if($digest-cne$ReceiptSHA){throw 'held Worker receipt changed'}
        $r=[Text.UTF8Encoding]::new($false,$true).GetString($raw)|ConvertFrom-Json
    }finally{$held.Dispose()}
    if($r.state-cne'ACTUAL_NORMAL_RESIDENT_WORKER_AND_PAIR_BINDING'-or$r.schema-ne1-or$r.sourceRoot-cne$SourceRoot-or$r.architecture-cne$Architecture-or
       $r.target-cne'CloudSyncResidentWorker'-or$r.configuration-cne'Release'-or$r.fixture-ne$false-or$r.diagnostic-ne$false-or
       $r.terminal.exit-ne0-or$r.terminal.natural-ne$true-or$r.terminal.gone-ne$true-or$r.terminal.forced-ne$false-or$r.terminal.deadline-ne$false-or
       $r.sourceCommit-notmatch'^[a-f0-9]{40}$'-or$r.sourceTree-notmatch'^[a-f0-9]{40}$'){throw 'Worker normal same-source receipt required'}
    [void](Assert-ResidentWorkerOrdinary $SourceRoot $true)
    [void](Assert-ResidentWorkerOrdinary $r.buildRoot $true)
    if($r.buildRoot.StartsWith($SourceRoot.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)-or$r.buildRoot-ceq$SourceRoot){throw 'Worker build must be separately owned'}
    $expectedWorker=Join-Path $r.buildRoot 'Release\CloudSyncResidentWorker.exe'
    Assert-ResidentWorkerPin $r.worker $expectedWorker
    # Actual owner build evidence, independent from the copied binary/name.
    Assert-ResidentWorkerPin $r.cmake $r.cmake.path
    # Actual normal immutable pair manifests already carry these exact
    # head/tree, artifact and protected-copy fields. A receipt cannot merely
    # assert that arbitrary existing agent/GUI files came from this source.
    $pair=Get-ResidentWorkerPinnedJson $r.normalPairManifest $r.normalPairManifest.path
    if($pair.head-cne$r.sourceCommit-or$pair.tree-cne$r.sourceTree-or$pair.actualPairCopy-ne$true-or$pair.protectedACL2-ne$true-or$pair.sameAlignedRelease-ne$true-or$pair.testOnly-ne$false-or$pair.rows.Count-ne9){throw 'Worker normal pair source/copy mismatch'}
    $pairRoot=$pair.pair
    if($Gui-cne$pairRoot-or(Split-Path -Parent $Agent)-cne$pairRoot){throw 'Worker package requires one exact normal pair root'}
    $names=@('CloudSyncDesktop.exe','Microsoft.WindowsAppRuntime.Bootstrap.dll','CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll','cloudsync.exe','nwafu-captcha.exe')
    if(Compare-Object ($pair.rows.name|Sort-Object) ($names|Sort-Object) -CaseSensitive){throw 'Worker pair member set'}
    foreach($item in $pair.rows){
        if($item.machine-cne$(if($Architecture-ceq'x64'){'8664'}else{'AA64'})){throw 'Worker normal pair architecture'}
        Assert-ResidentWorkerPin @{path=$item.destination;sha=$item.sha;bytes=$item.bytes} (Join-Path $pairRoot $item.name)
    }
    foreach($binding in @(@{name='cloudsync.exe';expected=$r.agent},@{name='CloudSyncDesktop.exe';expected=$r.desktop})){
        $rows=@($pair.rows|Where-Object name -CEQ $binding.name)
        if($rows.Count-ne1-or$rows[0].destination-cne$binding.expected.path-or$rows[0].sha-cne$binding.expected.sha-or$rows[0].bytes-ne$binding.expected.bytes){throw 'Worker normal pair artifact mismatch'}
    }
    $cfg=Get-ResidentWorkerPinnedJson $r.configureReceipt $r.configureReceipt.path
    if($cfg.state-cne'ACTUAL_NORMAL_WORKER_CONFIGURE'-or$cfg.sourceRoot-cne$SourceRoot-or$cfg.buildRoot-cne$r.buildRoot-or
       $cfg.architecture-cne$Architecture-or$cfg.sourceCommit-cne$r.sourceCommit-or$cfg.sourceTree-cne$r.sourceTree-or
       $cfg.noDownload-ne$true-or$cfg.terminal.exit-ne0-or$cfg.terminal.natural-ne$true-or$cfg.terminal.gone-ne$true-or$cfg.terminal.forced-ne$false){throw 'Worker configure evidence mismatch'}
    [void](Assert-ResidentWorkerOrdinary $cfg.cppwinrtInclude $true)
    Assert-ResidentWorkerPin $cfg.sdkPdfHeader (Join-Path $cfg.cppwinrtInclude 'winrt\Windows.Data.Pdf.h')
    $start=Get-ResidentWorkerPinnedJson $r.buildStart $r.buildStart.path
    $done=Get-ResidentWorkerPinnedJson $r.buildTerminal $r.buildTerminal.path
    if($start.exe.path-cne$r.cmake.path-or$start.exe.sha-cne$r.cmake.sha-or$start.exe.bytes-ne$r.cmake.bytes-or
       $start.pid-ne$done.pid-or$start.birthUtc-cne$done.birthUtc-or$done.exit-ne0-or$done.natural-ne$true-or$done.gone-ne$true-or
       $done.forced-ne$false-or$done.deadline-ne$false-or$done.artifact.path-cne$r.worker.path-or
       $done.artifact.sha-cne$r.worker.sha-or$done.artifact.bytes-ne$r.worker.bytes){throw 'Worker actual build terminal not bound'}
    $want=@('--build',$r.buildRoot,'--config','Release','--target','CloudSyncResidentWorker')
    if((@($start.argv)-join"`n")-cne($want-join"`n")){throw 'Worker build target argv mismatch'}
    foreach($pin in @($done.stdout,$done.stderr)){Assert-ResidentWorkerPin $pin $pin.path $true}
    Assert-ResidentWorkerMachine $expectedWorker $Architecture
    Assert-ResidentWorkerPin $r.agent $Agent
    Assert-ResidentWorkerPin $r.desktop (Join-Path $Gui 'CloudSyncDesktop.exe')
    # Actual release owner supplies a separately verified exact same-source
    # normal pair and build receipt. A dirty or moved tree is not a match.
    Assert-ResidentWorkerPin $r.git $r.git.path
    if((Split-Path $r.git.path -Leaf)-ine'git.exe'){throw 'Worker Git tool mismatch'}
    $head=@(& $r.git.path -C $SourceRoot rev-parse HEAD 'HEAD^{tree}')
    if($LASTEXITCODE-ne0-or$head.Count-ne2-or$head[0]-cne$r.sourceCommit-or$head[1]-cne$r.sourceTree){throw 'Worker source HEAD/tree differs'}
    $status=@(& $r.git.path -C $SourceRoot status --porcelain=v1 --untracked-files=normal)
    if($LASTEXITCODE-ne0-or$status.Count-ne0){throw 'Worker packaging requires exact clean committed source'}
    $paths=@('native/resident-worker/CMakeLists.txt','native/resident_renderer_supervisor.cpp','native/resident-renderer-candidate-pdf-mp4-r5.cpp','native/resident_job_accounting_fence.h')
    if($r.sourceRows.Count-ne4){throw 'Worker source closure count'}
    foreach($rel in $paths){
        $rows=@($r.sourceRows|Where-Object relative -CEQ $rel)
        if($rows.Count-ne1){throw 'Worker source path closure'}
        Assert-ResidentWorkerPin $rows[0] (Join-Path $SourceRoot ($rel.Replace('/','\')))
    }
    $imports=Get-QualifiedResidentWorkerImportReceipt $r $Architecture
    [pscustomobject]@{path=$expectedWorker;sha=$r.worker.sha;bytes=[long]$r.worker.bytes;receiptPath=$ReceiptPath;receiptSHA=$ReceiptSHA;sourceCommit=$r.sourceCommit;sourceTree=$r.sourceTree;architecture=$Architecture;imports=$imports;pairRows=@($pair.rows);normalStage=$r.normalStage;normalPairSHA=$r.normalPairManifest.sha;physical24=$r.worker.physical24}
}
function Copy-QualifiedResidentWorker($Worker,[string]$Stage){
    [void](Assert-ResidentWorkerOrdinary $Stage $true)
    $destination=Join-Path $Stage 'CloudSyncResidentWorker.exe'
    if(Test-Path -LiteralPath $destination){throw 'Worker destination occupied'}
    $in=[IO.File]::Open($Worker.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($in.Length-ne$Worker.bytes){throw 'Worker source size changed'}
        $h=[Security.Cryptography.SHA256]::Create()
        try{$digest=([BitConverter]::ToString($h.ComputeHash($in))).Replace('-','')}finally{$h.Dispose()}
        if($digest-cne$Worker.sha){throw 'Worker held input changed'}
        $in.Position=0
        $out=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$in.CopyTo($out);$out.Flush($true)}finally{$out.Dispose()}
    }finally{$in.Dispose()}
    Assert-ResidentWorkerPin @{path=$destination;sha=$Worker.sha;bytes=$Worker.bytes} $destination
}
# This helper is deliberately pure and tests that unsigned ordinary packages
# remain permitted when Worker is absent. An explicit Worker request never
# falls back to an unsigned or reused stage.
function Assert-ResidentWorkerPackagingIntent([bool]$Include,[bool]$RequireSigning,[bool]$TestSigning,[bool]$AgentIdentityTest,[bool]$Isolated,[bool]$StageExists,[bool]$OutputExists){
    if(!$Include){return}
    if(!$RequireSigning-or$TestSigning-or$AgentIdentityTest-or$Isolated-or$StageExists-or$OutputExists){throw 'Worker opt-in requires signed production and fresh stage/output'}
}
function Assert-ResidentWorkerImportPlan($Proof,[string]$Architecture,[string]$WorkerSHA){
    if($Proof.state-cne'ACTUAL_NORMAL_WORKER_IMPORT_CLOSURE_VERIFIED'-or$Proof.workerSHA-cne$WorkerSHA-or$Proof.architecture-cne$Architecture-or
       $Proof.delayImportsEnumerated-ne$true-or$Proof.transitiveCoverageVerified-ne$true-or$Proof.unclassifiedCount-ne0-or
       @($Proof.imports).Count-lt1-or@($Proof.imports).Count-gt256){throw 'Worker exact import closure required'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    # Exact system API-set imported by the normal x64 worker; its loader target
    # still requires independent systemTargetPresenceVerified proof, as do all
    # other system imports. Do not generalize the api-ms-win-shcore namespace.
    $known=@('api-ms-win-shcore-stream-winrt-l1-1-0.dll','kernel32.dll','kernelbase.dll','ntdll.dll','ole32.dll','oleaut32.dll','combase.dll','shcore.dll','windowscodecs.dll','gdi32.dll','gdi32full.dll','user32.dll','mfplat.dll','mfreadwrite.dll','mfuuid.dll','bcrypt.dll','advapi32.dll','rpcrt4.dll','shell32.dll','shlwapi.dll','ucrtbase.dll','msvcrt.dll','sechost.dll','crypt32.dll','version.dll','propsys.dll','runtimeobject.dll','winmm.dll')
    foreach($r in $Proof.imports){
        if($r.name-cnotmatch'^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.dll$'-or!$seen.Add($r.name)){throw 'Worker import name or duplicate'}
        if($r.kind-ceq'system'){
            if($r.systemTargetPresenceVerified-ne$true-or($r.name-notin$known-and$r.name-notmatch'^(api|ext)-ms-win-(core|crt|security|rt)-[a-z0-9-]+-l[0-9]+-[0-9]+-[0-9]+\.dll$')){throw 'Unknown Worker system import'}
        }elseif($r.kind-ceq'crt'){
            if($r.name-notmatch'^(concrt140|msvcp140(?:_[12]|_atomic_wait|_codecvt_ids)?|vccorlib140|vcruntime140(?:_1)?|vcruntime140_threads)\.dll$'-or$r.sha-notmatch'^[A-F0-9]{64}$'-or[long]$r.bytes-le0){throw 'Unknown Worker app-local dependency'}
        }else{throw 'Worker import classification unsupported'}
    }
}
# The actual signed runtime provisions only the verified Worker executable
# into its per-session isolated directory. A package-stage CRT dependency is
# therefore not sufficient proof that this executable loads there. Retain
# the general import classifier for diagnostics, but qualify only system
# loader targets for this signed single-file deployment.
function Assert-IsolatedResidentWorkerImportPlan($Proof,[string]$Architecture,[string]$WorkerSHA){
    Assert-ResidentWorkerImportPlan $Proof $Architecture $WorkerSHA
    if(@($Proof.imports|Where-Object {$_.kind-cne'system'}).Count-ne0){throw 'Isolated Worker requires no app-local runtime dependencies'}
}
function Get-QualifiedResidentWorkerImportReceipt($WorkerReceipt,[string]$Architecture){
    # Receipt is an independently verified actual artifact/import inspection,
    # not a synthetic declaration by the packaging script. No external tool or
    # network is invoked by this reader. Missing or unqualified means HOLD.
    if(!$WorkerReceipt.importClosure){throw 'Worker import closure absent'}
    $pin=$WorkerReceipt.importClosure;Assert-ResidentWorkerPin $pin $pin.path
    $f=[IO.File]::Open($pin.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($f.Length-le0-or$f.Length-gt65536-or$f.Length-ne$pin.bytes){throw 'Worker import closure cap'}
        $m=[IO.MemoryStream]::new();try{$f.CopyTo($m);$raw=$m.ToArray()}finally{$m.Dispose()}
        $h=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($h.ComputeHash($raw))).Replace('-','')}finally{$h.Dispose()}
        if($actual-cne$pin.sha){throw 'Worker import proof raw changed'}
        $proof=[Text.UTF8Encoding]::new($false,$true).GetString($raw)|ConvertFrom-Json
    }finally{$f.Dispose()}
    if($proof.sourceCommit-cne$WorkerReceipt.sourceCommit-or$proof.sourceTree-cne$WorkerReceipt.sourceTree-or$proof.inspectExit-ne0-or$proof.inspectNatural-ne$true-or$proof.inspectGone-ne$true){throw 'Worker import inspection lineage'}
    foreach($x in @($proof.tool,$proof.rawInspection)){Assert-ResidentWorkerPin $x $x.path}
    Assert-IsolatedResidentWorkerImportPlan $proof $Architecture $WorkerReceipt.worker.sha
    return $proof
}
function Assert-ResidentWorkerStageImportCoverage($Worker,[string]$Stage){
    Assert-ResidentWorkerImportPlan $Worker.imports $Worker.architecture $Worker.sha
    foreach($r in $Worker.imports.imports){
        if($r.kind-ceq'crt'){
            $path=Join-Path (Join-Path $Stage 'crt') $r.name
            Assert-ResidentWorkerPin @{path=$path;sha=$r.sha;bytes=$r.bytes} $path
            Assert-ResidentWorkerMachine $path $Worker.architecture
        }
    }
}
function Assert-ResidentWorkerPrivateDirectory([string]$Path,[switch]$AllowInherited){
    [void](Assert-ResidentWorkerOrdinary $Path $true)
    $acl=Get-Acl -LiteralPath $Path
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($sid-eq'S-1-5-18'-or$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne$sid-or
       (!$AllowInherited-and!$acl.AreAccessRulesProtected)-or$rules.Count-ne2){throw 'Worker private output ACL required'}
    $ids=@($rules|ForEach-Object{$_.IdentityReference.Value}|Sort-Object -Unique)
    if($ids.Count-ne2-or$sid-notin$ids-or'S-1-5-18'-notin$ids){throw 'Worker private output principals'}
    foreach($r in $rules){if($r.AccessControlType-ne'Allow'-or[int]$r.FileSystemRights-ne2032127){throw 'Worker private output rights'}}
}
# This optional signed route accepts only a separately qualified normal stage.
# A stage receipt is not an authorization to activate the Worker.
function Initialize-WorkerStageV6 {
    if('CloudSyncWorkerStageV6' -as [type]){return}
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class CloudSyncWorkerStageV6 {
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFile(string p,uint a,uint s,IntPtr sa,uint d,uint flags,IntPtr t);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateDirectory(string p,IntPtr sa);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int c,byte[] b,uint n);
 static void Check(bool b) {if(!b) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());}
 public static SafeFileHandle Open(string p,bool dir) {
   var h=CreateFile(p,0x80000000,dir?3u:1u,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
   if(h.IsInvalid){int e=Marshal.GetLastWin32Error();h.Dispose();throw new System.ComponentModel.Win32Exception(e);}
   try {Identity(h,dir);return h;} catch {h.Dispose();throw;}
 }
 public static string Identity(SafeFileHandle h,bool dir) {
   byte[] a=new byte[8], id=new byte[24], standard=new byte[24];
   Check(GetFileInformationByHandleEx(h,9,a,8));uint v=BitConverter.ToUInt32(a,0);
   if((v&0x400)!=0 || ((v&0x10)!=0)!=dir) throw new IOException("not ordinary");
   Check(GetFileInformationByHandleEx(h,1,standard,24));
   if(!dir && (BitConverter.ToUInt32(standard,16)!=1 || standard[20]!=0)) throw new IOException("linked or pending-delete file");
   Check(GetFileInformationByHandleEx(h,18,id,24));return BitConverter.ToString(id).Replace("-","");
 }
 public static void Make(string p) {Check(CreateDirectory(p,IntPtr.Zero));}
}
"@
}
function Assert-WorkerStageName([string]$Name){
    if($Name-cnotmatch'^[A-Za-z0-9_.@+ -]+(?:/[A-Za-z0-9_.@+ -]+)*$'){throw 'Invalid stage relative path'}
    foreach($part in $Name.Split('/')){if($part-in@('.','..')-or$part.EndsWith('.')-or$part.EndsWith(' ')-or$part-match'^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)'){throw 'Unsafe stage member'}}
}
function Add-WorkerDirectory($Lease,[string]$Path,[string]$Expected,[bool]$Fresh,[bool]$Private){
    if(![IO.Path]::IsPathFullyQualified($Path)-or[IO.Path]::GetFullPath($Path)-cne$Path){throw 'Noncanonical directory'}
    if($Lease.ContainsKey($Path)){if($Fresh-or($Expected-and$Lease[$Path].id-cne$Expected)){throw 'Directory identity mismatch'};if($Private){Assert-ResidentWorkerPrivateDirectory $Path -AllowInherited};return}
    $parent=[IO.Path]::GetDirectoryName($Path)
    if($parent-and$parent-cne$Path){Add-WorkerDirectory $Lease $parent '' $false $false}
    if($Fresh){[CloudSyncWorkerStageV6]::Make($Path)}
    $h=[CloudSyncWorkerStageV6]::Open($Path,$true)
    try{
        $id=[CloudSyncWorkerStageV6]::Identity($h,$true)
        if($Expected-and$id-cne$Expected){throw 'Directory ID mismatch'}
        if($Private){Assert-ResidentWorkerPrivateDirectory $Path -AllowInherited}
        $Lease.Add($Path,@{handle=$h;id=$id})
    }catch{$h.Dispose();throw}
}
function Get-WorkerFile([string]$Path,[string]$Expected,[string]$SHA,[long]$Bytes){
    $h=[CloudSyncWorkerStageV6]::Open($Path,$false)
    try{
        $id=[CloudSyncWorkerStageV6]::Identity($h,$false)
        if($Expected-and$id-cne$Expected){throw 'File ID mismatch'}
        $f=[IO.FileStream]::new($h,[IO.FileAccess]::Read)
        try{
            if($Bytes-ge0-and$f.Length-ne$Bytes){throw 'File byte count mismatch'}
            $sha256=[Security.Cryptography.SHA256]::Create()
            try{$actual=([BitConverter]::ToString($sha256.ComputeHash($f))).Replace('-','')}finally{$sha256.Dispose()}
            if($SHA-and$SHA-cne$actual){throw 'File raw mismatch'}
            $f.Position=0
            return @{stream=$f;id=$id;sha=$actual;bytes=$f.Length}
        }catch{$f.Dispose();throw}
    }catch{$h.Dispose();throw}
}
function Get-WorkerStageTree([string]$Root,$Dirs){
    $files=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $fold=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pending=[Collections.Generic.Queue[string]]::new();$pending.Enqueue($Root)
    while($pending.Count){
        $dir=$pending.Dequeue()
        if(!$Dirs.ContainsKey($dir)){throw 'Unqualified directory in stage'}
        foreach($item in Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop){
            if($item.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'Stage reparse entry'}
            $name=$item.FullName.Substring($Root.Length+1).Replace('\','/')
            Assert-WorkerStageName $name
            if(!$fold.Add($name)){throw 'Stage case-fold collision'}
            if($item.PSIsContainer){$pending.Enqueue($item.FullName)}elseif(!$files.Add($name)){throw 'Duplicate stage file'}
        }
    }
    return ,$files
}
function Assert-WorkerStageInventory([string]$Root,$Dirs,$Rows){
    $actual=Get-WorkerStageTree $Root $Dirs
    if($actual.Count-ne$Rows.Count){throw 'Stage member count mismatch'}
    foreach($name in $Rows.Keys){if(!$actual.Contains($name)){throw 'Stage unexpected/missing member'}}
}
function Close-WorkerStage($Context){
    if(!$Context){return}
    foreach($f in $Context.files){$f.stream.Dispose()}
    foreach($key in @('dst','src')){foreach($d in $Context[$key].Values){$d.handle.Dispose()}}
}
function Copy-WorkerVerifiedNormalStage($Worker,[string]$Build,[string]$Out,[string]$Stage){
    Initialize-WorkerStageV6
    $pin=$Worker.normalStage
    if(!$pin-or$pin.sha-cnotmatch'^[A-F0-9]{64}$'-or$pin.physical24-cnotmatch'^[A-F0-9]{48}$'-or$pin.bytes-le0-or$pin.bytes-gt4194304){throw 'Independent normal stage receipt required'}
    $src=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $dst=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $inputs=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $frozen=[Collections.Generic.List[object]]::new()
    $ctx=@{src=$src;dst=$dst;files=$frozen;rows=$rows;stage=$Stage;out=$Out}
    try{
        Add-WorkerDirectory $src ([IO.Path]::GetDirectoryName($pin.path)) '' $false $false
        $h=Get-WorkerFile $pin.path $pin.physical24 $pin.sha ([long]$pin.bytes);$frozen.Add($h)
        $m=[IO.MemoryStream]::new();try{$h.stream.CopyTo($m);$r=[Text.UTF8Encoding]::new($false,$true).GetString($m.ToArray())|ConvertFrom-Json}finally{$m.Dispose()}
        # Only an independently verified *actual* exact same-tree ordinary normal
        # stage, with physical IDs, complete member and directory inventory.
        if($r.state-cne'ACTUAL_NORMAL_PACKAGE_STAGE_QUALIFIED'-or$r.head-cne$Worker.sourceCommit-or$r.tree-cne$Worker.sourceTree-or
           $r.pairSHA-cne$Worker.normalPairSHA-or$r.actualStageCopy-ne$true-or$r.sourceRaw758-ne$true-or$r.destinationRaw758-ne$true-or
           $r.rowsCount-ne758-or@($r.rows).Count-ne758-or$r.includeWorker-ne$false-or$r.includeSparseMSIX-ne$false-or$r.actualInstall-ne$false){throw 'Normal stage proof mismatch'}
        $srcRoot=[string]$r.stage
        if($srcRoot-ceq$Stage-or$srcRoot.StartsWith($Build.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)-or$r.stagePhysical24-cnotmatch'^[A-F0-9]{48}$'){throw 'Separate physical normal stage required'}
        Add-WorkerDirectory $src $srcRoot $r.stagePhysical24 $false $true
        foreach($dir in $r.nestedDirectories){
            Assert-WorkerStageName $dir.relative
            if($dir.physical24-cnotmatch'^[A-F0-9]{48}$'){throw 'Missing normal stage directory identity'}
            Add-WorkerDirectory $src (Join-Path $srcRoot ($dir.relative.Replace('/','\'))) $dir.physical24 $false $true
        }
        foreach($row in $r.rows){
            $name=[string]$row.relative;Assert-WorkerStageName $name
            if($name-ieq'CloudSyncResidentWorker.exe'-or$name-match'(?i)\.(msix|appx|msixbundle|appxbundle)$'){throw 'Unexpected optional member'}
            $path=Join-Path $srcRoot ($name.Replace('/','\'))
            if($row.destination-cne$path-or$row.destinationPhysical24-cnotmatch'^[A-F0-9]{48}$'-or$row.sha-cnotmatch'^[A-F0-9]{64}$'-or!$src.ContainsKey([IO.Path]::GetDirectoryName($path))){throw 'Normal stage member pin shape'}
            $f=Get-WorkerFile $path $row.destinationPhysical24 $row.sha ([long]$row.bytes);$frozen.Add($f);$inputs.Add($name,$f)
        }
        Assert-WorkerStageInventory $srcRoot $src $inputs
        foreach($p in $Worker.pairRows){
            if(!$inputs.ContainsKey($p.name)-or$inputs[$p.name].sha-cne$p.sha-or$inputs[$p.name].bytes-ne$p.bytes-or$p.destinationPhysical24-cnotmatch'^[A-F0-9]{48}$'){throw 'Pair9 physical proof mismatch'}
            Add-WorkerDirectory $src ([IO.Path]::GetDirectoryName($p.destination)) '' $false $true
            $f=Get-WorkerFile $p.destination $p.destinationPhysical24 $p.sha ([long]$p.bytes);$frozen.Add($f)
        }
        if($Worker.physical24-cnotmatch'^[A-F0-9]{48}$'){throw 'Worker physical identity required'}
        Add-WorkerDirectory $src ([IO.Path]::GetDirectoryName($Worker.path)) '' $false $false
        $f=Get-WorkerFile $Worker.path $Worker.physical24 $Worker.sha $Worker.bytes;$frozen.Add($f);$inputs.Add('CloudSyncResidentWorker.exe',$f)
        Assert-ResidentWorkerPrivateDirectory $Build
        Assert-ResidentWorkerPrivateDirectory ([IO.Path]::GetDirectoryName($Out))
        Add-WorkerDirectory $dst $Build '' $false $true
        Add-WorkerDirectory $dst ([IO.Path]::GetDirectoryName($Out)) '' $false $true
        Add-WorkerDirectory $dst $Out '' $true $true
        Add-WorkerDirectory $dst $Stage '' $true $true
        foreach($name in $inputs.Keys){
            $parts=$name.Split('/');$dir=$Stage
            for($i=0;$i-lt$parts.Count-1;$i++){$dir=Join-Path $dir $parts[$i];if(!$dst.ContainsKey($dir)){Add-WorkerDirectory $dst $dir '' $true $true}}
            $dest=Join-Path $Stage ($name.Replace('/','\'));$in=$inputs[$name];$in.stream.Position=0
            $o=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$in.stream.CopyTo($o);$o.Flush($true)}finally{$o.Dispose()}
            $check=Get-WorkerFile $dest '' $in.sha $in.bytes
            try{if($check.id-ceq$in.id){throw 'Not independent stage file'};$rows.Add($name,@{id=$check.id;sha=$check.sha;bytes=$check.bytes})}finally{$check.stream.Dispose()}
        }
        Assert-WorkerStageInventory $Stage $dst $rows
        return $ctx
    }catch{Close-WorkerStage $ctx;throw}
}
function Lock-WorkerFinalStage($Context,[string[]]$SignedNames,$Cert,$Generation){
    Assert-WorkerStageInventory $Context.stage $Context.dst $Context.rows
    $locked=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($name in $Context.rows.Keys){
        $path=Join-Path $Context.stage ($name.Replace('/','\'));$old=$Context.rows[$name]
        if($name-cin$SignedNames){
            $f=Get-WorkerFile $path $old.id '' -1;$Context.files.Add($f)
            $sig=Get-AuthenticodeSignature -LiteralPath $path
            if($sig.Status-ne'Valid'-or$sig.SignerCertificate.Thumbprint-cne$Cert.Thumbprint-or!$sig.TimeStamperCertificate){throw 'Invalid final signed member'}
        }else{
            $f=Get-WorkerFile $path $old.id $old.sha $old.bytes;$Context.files.Add($f)
        }
        $locked.Add($name,$f)
    }
    Assert-WorkerStageInventory $Context.stage $Context.dst $Context.rows
    $expected=@('CloudSyncShell.dll','CloudSyncShellHost.exe','CloudSyncThumbnail.dll')+@($Context.rows.Keys|Where-Object {$_ -cmatch '^crt/[^/]+\.dll$'})
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $Generation.rows){
        $name=[string]$row.relative
        if(!$seen.Add($name)-or$name-cnotin$expected-or!$locked.ContainsKey($name)-or$locked[$name].sha-cne$row.sha.ToUpperInvariant()-or$locked[$name].bytes-ne$row.length){throw 'Generation no longer matches held signed inputs'}
    }
    if($seen.Count-ne$expected.Count){throw 'Incomplete locked shell generation'}
}

function Lock-WorkerStageBeforeSigning($Context,[string[]]$SignedNames){
    Assert-WorkerStageInventory $Context.stage $Context.dst $Context.rows
    foreach($name in $Context.rows.Keys){
        if($name-cin$SignedNames){continue}
        $old=$Context.rows[$name];$path=Join-Path $Context.stage ($name.Replace('/','\'))
        $f=Get-WorkerFile $path $old.id $old.sha $old.bytes;$Context.files.Add($f)
    }
}
function Confirm-WorkerSigningInput($Context,[string]$Name){
    if(!$Context.rows.ContainsKey($Name)){throw 'Unqualified signing input'}
    $old=$Context.rows[$Name];$path=Join-Path $Context.stage $Name
    $f=Get-WorkerFile $path $old.id $old.sha $old.bytes
    $f.stream.Dispose()
}