// End-to-end smoke/benchmark for the binary desktop IPC contract.
//
//  * starts `cloudsync.exe ipc-server` through windows/desktop_ipc.h
//  * decodes binary mount_status / storage_usage / shell_lookup responses
//  * checks semantic parity against the unchanged CLI JSON output
//  * restarts the server after a simulated crash
//  * compares warm IPC latency with per-call process spawn latency
//  * verifies the server process exits on shutdown
//
// Usage: CloudSyncIpcTest.exe [path\to\cloudsync.exe]
#include "desktop_ipc.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

namespace fs=std::filesystem;

static int failures=0;
static void check(bool condition,const char* what){
    if(condition){std::cout<<"  ok   "<<what<<"\n";}
    else{++failures;std::cout<<"  FAIL "<<what<<"\n";}
}
static std::string utf8(std::wstring const& value){
    if(value.empty())return {};
    int n=WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
    std::string out(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n,nullptr,nullptr);
    return out;
}
static std::wstring wide(std::string const& value){
    if(value.empty())return {};
    int n=MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0);
    std::wstring out(static_cast<size_t>(n),L'\0');
    MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n);
    return out;
}
static std::string quote(std::wstring const& value){
    std::wstring out=L"\"";size_t slashes=0;
    for(wchar_t c:value){
        if(c==L'\\'){++slashes;continue;}
        if(c==L'"'){out.append(slashes*2+1,L'\\');out.push_back(c);}
        else{out.append(slashes,L'\\');out.push_back(c);}slashes=0;
    }
    out.append(slashes*2,L'\\');out.push_back(L'"');return utf8(out);
}
static std::string json_escape(std::wstring const& value){
    auto bytes=utf8(value);std::string out;
    for(unsigned char c:bytes){
        if(c=='"'||c=='\\'){out.push_back('\\');out.push_back(static_cast<char>(c));}
        else if(c=='\n')out+="\\n";else if(c=='\r')out+="\\r";else if(c=='\t')out+="\\t";
        else out.push_back(static_cast<char>(c));
    }
    return out;
}
static std::wstring canonical_path(fs::path const& path){
    HANDLE h=CreateFileW(path.c_str(),0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("cannot open path for canonicalization");
    wchar_t buffer[32768]{};DWORD n=GetFinalPathNameByHandleW(h,buffer,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);CloseHandle(h);
    if(!n||n>=32768)throw std::runtime_error("GetFinalPathNameByHandleW failed");
    return std::wstring(buffer,n);
}
static std::wstring file_key(fs::path const& path){
    HANDLE h=CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("cannot open path for file id");
    BY_HANDLE_FILE_INFORMATION info{};BOOL ok=GetFileInformationByHandle(h,&info);CloseHandle(h);
    if(!ok)throw std::runtime_error("GetFileInformationByHandle failed");
    uint64_t index=(static_cast<uint64_t>(info.nFileIndexHigh)<<32)|info.nFileIndexLow;
    wchar_t buffer[64]{};swprintf(buffer,64,L"%x:%llx",info.dwVolumeSerialNumber,static_cast<unsigned long long>(index));
    return buffer;
}
// Equivalent of the desktop's run_agent spawn path, used only as the CLI
// baseline/parity oracle here.
static std::string run_cli(std::wstring const& exe,std::wstring const& arguments){
    std::wstring cmd=wide(quote(exe))+L" "+arguments;
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE reader=nullptr,writer=nullptr;
    if(!CreatePipe(&reader,&writer,&sa,0))throw std::runtime_error("CreatePipe failed");
    SetHandleInformation(reader,HANDLE_FLAG_INHERIT,0);
    STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;
    PROCESS_INFORMATION pi{};
    BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,nullptr,fs::path(exe).parent_path().c_str(),&si,&pi);
    CloseHandle(writer);
    if(!ok){CloseHandle(reader);throw std::runtime_error("cannot start cloudsync.exe for CLI baseline");}
    CloseHandle(pi.hThread);std::string out;char buffer[8192];DWORD n=0;
    while(ReadFile(reader,buffer,sizeof(buffer),&n,nullptr)&&n)out.append(buffer,n);
    CloseHandle(reader);WaitForSingleObject(pi.hProcess,INFINITE);DWORD code=1;GetExitCodeProcess(pi.hProcess,&code);CloseHandle(pi.hProcess);
    if(code)throw std::runtime_error("CLI baseline failed: "+out);
    return out;
}
static bool contains(std::string const& haystack,std::string const& needle){return haystack.find(needle)!=std::string::npos;}
static double percentile(std::vector<double> values,double fraction){
    if(values.empty())return 0;
    std::sort(values.begin(),values.end());
    size_t index=static_cast<size_t>(std::ceil(fraction*static_cast<double>(values.size())))-1;
    return values[std::min(index,values.size()-1)];
}
static double millis(std::chrono::steady_clock::time_point start,std::chrono::steady_clock::time_point end){
    return std::chrono::duration<double,std::milli>(end-start).count();
}

int wmain(int argc,wchar_t** argv){
    std::error_code ec;
    auto temp=fs::temp_directory_path(ec)/(L"cloudsync-ipc-smoke-"+std::to_wstring(GetCurrentProcessId()));
    fs::remove_all(temp,ec);fs::create_directories(temp,ec);
    auto mounts=temp/L"mounts",local=temp/L"localappdata",wsRoot=temp/L"ws root",wsState=temp/L"ws state";
    fs::create_directories(mounts,ec);fs::create_directories(local,ec);fs::create_directories(wsRoot,ec);fs::create_directories(wsState,ec);
    try{
        auto exe=argc>1?fs::path(argv[1]):(fs::path(L"windows/build/Release/cloudsync.exe"));
        exe=fs::absolute(exe,ec);
        if(!fs::is_regular_file(exe,ec))throw std::runtime_error("cloudsync.exe not found (pass its path as argv[1])");
        SetEnvironmentVariableW(L"CLOUDSYNC_IPC_SERVER",exe.c_str());
        SetEnvironmentVariableW(L"LOCALAPPDATA",local.c_str());
        SetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",mounts.c_str());
        SetEnvironmentVariableW(L"CLOUDSYNC_IPC_TRACE",(temp/L"ipc-trace.log").c_str());
        SetEnvironmentVariableW(L"CLOUDSYNC_DESKTOP_PROFILE",L"other");
        check(!desktop_ipc::bind_startup_profile(L"bad/profile"),"reject invalid IPC profile");
        check(desktop_ipc::bind_startup_profile(L"smoke"),"bind selected IPC profile");
        auto env=desktop_ipc::detail::sanitized_environment(desktop_ipc::detail::g_workspace_profile);
        unsigned profiles=0;
        for(auto p=env.data();*p;p+=wcslen(p)+1){
            if(_wcsnicmp(p,L"CLOUDSYNC_DESKTOP_PROFILE=",26)==0){
                ++profiles;
                check(std::wstring(p)==L"CLOUDSYNC_DESKTOP_PROFILE=smoke","IPC profile overrides ambient profile");
            }
        }
        check(profiles==1,"IPC environment has exactly one profile");
        SetEnvironmentVariableW(L"CLOUDSYNC_DESKTOP_PROFILE",L"smoke");

        // ---- fixtures ------------------------------------------------
        const std::wstring remote=L"local:C:\\CloudSyncSmoke";
        std::wstring record=L"{"
            L"\"mountpoint\":\"Z:\",\"remote\":\""+wide(json_escape(remote))+L"\",\"backend\":\"local\",\"state\":\"mounted\",\"pid\":2147483632,"
            L"\"network_mode\":true,\"drive_type\":null,\"volname\":\"CloudSyncSmoke\",\"read_only\":false,\"profile\":\"default\","
            L"\"cache_mode\":\"auto\",\"cache_dir\":\"C:\\\\cache dir\",\"cache_max_size\":\"10Gi\",\"cache_max_age\":\"1h\","
            L"\"read_ahead\":\"16Mi\",\"read_chunk_size\":\"4Mi\",\"dir_cache_time\":\"1m\",\"attr_timeout\":\"1s\","
            L"\"started_at\":1700000000,\"error\":\"stale smoke record\",\"control_port\":48123,\"control_token\":\"control-token-value\","
            L"\"daemon_pid\":4242,\"root\":\"C:\\\\root\",\"driver\":\"winfsp\"}";
        {std::ofstream f(mounts/L"0123456789abcdef.json",std::ios::binary);f<<utf8(record);}

        auto wsFile=wsRoot/L"文档 1.txt";{std::ofstream f(wsFile,std::ios::binary);f<<std::string(4096,'x');}
        auto rootCanon=canonical_path(wsRoot),stateCanon=canonical_path(wsState);
        auto registry=local/L"CloudSync"/L"Workspaces";fs::create_directories(registry,ec);
        auto jesc=[](std::wstring const& value){return wide(json_escape(value));};
        std::wstring registryJson=L"{\"profile\":\"smoke\",\"root\":\""+jesc(rootCanon)+L"\",\"state\":\""+jesc(stateCanon)+
            L"\",\"mode\":\"native\",\"cloud\":false,\"root_id\":\""+file_key(wsRoot)+L"\",\"state_id\":\""+file_key(wsState)+L"\"}";
        {std::ofstream f(registry/L"smoke.json",std::ios::binary);f<<utf8(registryJson);}

        // ---- binary mount_status -------------------------------------
        std::cout<<"binary IPC\n";
        MountSnapshot snap;
        bool started=desktop_ipc::mount_status(snap);
        check(started,"mount_status binary call succeeds");
        check(snap.available&&snap.updatedAt>0,"mount_status response decoded");
        check(snap.mounts.empty()&&snap.stale.size()==1,"stale mount list matches fixture");
        const MountInfo* z=nullptr;
        for(auto const& m:snap.stale)if(m.mountpoint==L"Z:")z=&m;
        check(z!=nullptr,"stale Z: record present");
        if(z){
            check(z->state==L"stale"&&z->backend==L"local","record state/backend");
            check(z->remote==remote,"record remote");
            check(z->profile==L"default"&&z->cacheMode==L"auto"&&z->cacheDir==L"C:\\cache dir","record profile/cache fields");
            check(z->cacheMaxSize==L"10Gi"&&z->cacheMaxAge==L"1h"&&z->readAhead==L"16Mi"&&z->readChunkSize==L"4Mi"&&z->dirCacheTime==L"1m"&&z->attrTimeout==L"1s","record option fields");
            check(z->readOnly==false&&z->networkMode==true&&!z->hasDriveType,"record bool/drive_type fields");
            check(z->hasError&&z->error==L"stale smoke record","record optional error");
            check(z->hasControlPort&&z->controlPort==48123&&z->hasControlToken&&z->controlToken==L"control-token-value","record control fields");
            check(z->hasDaemonPid&&z->daemonPid==4242&&z->hasRoot&&z->root==L"C:\\root"&&z->hasDriver&&z->driver==L"winfsp","record daemon/root/driver fields");
        }
        auto afterMount=desktop_ipc::stats();
        check(afterMount.mount_status==1&&afterMount.binary_ok==1&&afterMount.server_starts==1,"mount_status used binary IPC on first call");

        // ---- binary storage_usage -----------------------------------
        CapacityInfo capacity;
        bool capOk=desktop_ipc::storage_usage_root(wsRoot.wstring(),capacity);
        check(capOk&&capacity.valid,"storage_usage binary call succeeds");
        check(capacity.state==L"ok"&&capacity.backend==L"local"&&capacity.source==L"local-volume","storage_usage state/backend/source");
        check(capacity.hasTotal&&capacity.hasUsed&&capacity.hasFree&&capacity.hasPercent&&capacity.total>0&&capacity.free>0,"storage_usage quota fields");
        check(capacity.hasWorkspace&&capacity.workspace==4096,"storage_usage workspace_bytes");
        check(capacity.collectedAt>0,"storage_usage collected_at");

        // ---- binary shell_lookup ------------------------------------
        ShellSelection selection;
        bool selOk=desktop_ipc::shell_lookup(wsFile.wstring(),selection);
        check(selOk&&selection.valid,"shell_lookup binary call succeeds");
        check(selection.profile==L"smoke"&&selection.mode==L"native"&&selection.cloud==false&&selection.excluded==false,"shell_lookup workspace fields");
        check(selection.relative==L"文档 1.txt"&&selection.repositoryPath==L"workspace/文档 1.txt","shell_lookup UTF-8 relative/repository path");
        check(!selection.rootId.empty()&&!selection.stateId.empty()&&selection.root==rootCanon,"shell_lookup identity fields");
        auto afterAll=desktop_ipc::stats();
        check(afterAll.shell_lookup==1&&afterAll.storage_usage==1&&afterAll.binary_ok==3&&afterAll.server_starts==1,"all hot read paths used the persistent binary client (one server)");
        check(afterAll.mount_status==1,"single persistent server reused across ops");

        // ---- OP_STORAGE_USAGE_V2 (Channel B concurrent) --------------
        std::cout<<"OP_STORAGE_USAGE_V2 + OP_PROCESSOR_POLICY + OP_CLI_JSON_RPC + multi-pipe\n";
        std::string usageV2Json;std::wstring usageV2Err;
        bool v2LocalOk=desktop_ipc::storage_usage_json(wsRoot.wstring(),L"",L"",usageV2Json,usageV2Err);
        check(v2LocalOk&&usageV2Err.empty(),"OP_STORAGE_USAGE_V2 local root roundtrip succeeds");
        check(contains(usageV2Json,"\"state\":\"ok\"")&&contains(usageV2Json,"\"backend\":\"local\"")&&contains(usageV2Json,"\"workspace_bytes\":4096"),"OP_STORAGE_USAGE_V2 local JSON matches expected UsageReport");

        auto storageRemoteDir=temp/L"local-storage-target";
        fs::create_directories(storageRemoteDir,ec);
        auto storageCfgPath=temp/L"local-storage.json";
        {
            std::ofstream f(storageCfgPath,std::ios::binary);
            f<<"{\"backend\":\"local\",\"options\":{\"root\":\""<<json_escape(storageRemoteDir.wstring())<<"\"}}";
        }
        std::string usageV2StorageJson;std::wstring usageV2StorageErr;
        bool v2StorageOk=desktop_ipc::storage_usage_json(wsRoot.wstring(),storageCfgPath.wstring(),wsState.wstring(),usageV2StorageJson,usageV2StorageErr);
        check(v2StorageOk&&usageV2StorageErr.empty(),"OP_STORAGE_USAGE_V2 storage+state roundtrip succeeds");
        check(contains(usageV2StorageJson,"\"state\":\"ok\"")&&contains(usageV2StorageJson,"\"backend\":\"local\"")&&contains(usageV2StorageJson,"\"workspace_bytes\":4096"),"OP_STORAGE_USAGE_V2 storage JSON matches UsageReport");

        // ---- OP_PROCESSOR_POLICY on <root>\.cloudsync-work\index -----
        auto policyRoot=temp/L"policy-ws";
        auto policyState=policyRoot/L".cloudsync-work"/L"index";
        fs::create_directories(policyRoot/L"Docs",ec);
        {std::ofstream f(policyRoot/L"Docs"/L"item.txt",std::ios::binary);f<<"policy fixture";}
        const std::string pRootEsc=json_escape(policyRoot.wstring());
        const std::string pStateEsc=json_escape(policyState.wstring());

        std::string polResp;std::wstring polErr;
        bool polGetOk=desktop_ipc::processor_policy_json(
            "{\"action\":\"get\",\"root\":\""+pRootEsc+"\",\"state\":\""+pStateEsc+"\",\"target\":\"Docs\"}",
            polResp,polErr);
        check(polGetOk&&polErr.empty(),"OP_PROCESSOR_POLICY get succeeds on internal index workspace");
        check(contains(polResp,"\"policy_revision\":0")&&contains(polResp,"\"compression\":\"off\""),"OP_PROCESSOR_POLICY get initial snapshot matches");

        // Policy writes require an explicit editable WPS configuration.
        auto policyStorage=temp/L"policy-storage.json";
        {std::ofstream f(policyStorage,std::ios::binary);f<<R"({"backend":"wps","processor_family":"cloudsync","options":{},"credentials":{}})";}
        const std::string policyFields=pStateEsc+"\",\"storage\":\""+json_escape(policyStorage.wstring());
        bool polDefOk=desktop_ipc::processor_policy_json(
            "{\"action\":\"set-default\",\"root\":\""+pRootEsc+"\",\"state\":\""+policyFields+
            "\",\"expected_revision\":0,\"expected_split_revision\":0,\"compression\":\"gzip\",\"content_crypt\":\"off\",\"pack\":\"off\",\"self_preview\":\"off\",\"split_mode\":\"off\"}",
            polResp,polErr);
        check(polDefOk&&polErr.empty(),"OP_PROCESSOR_POLICY set-default succeeds");
        check(contains(polResp,"\"policy_revision\":1")&&contains(polResp,"\"compression\":\"gzip\"")&&contains(polResp,"\"pack\":false"),"OP_PROCESSOR_POLICY set-default updated snapshot");

        bool polRuleOk=desktop_ipc::processor_policy_json(
            "{\"action\":\"set-rule\",\"root\":\""+pRootEsc+"\",\"state\":\""+policyFields+
            "\",\"expected_revision\":1,\"expected_split_revision\":0,\"kind\":\"directory\",\"path\":\"Docs\",\"compression\":\"zstd\",\"compression_level\":22,\"content_crypt\":\"inherit\",\"self_preview\":\"inherit\",\"split_mode\":\"inherit\",\"target\":\"Docs\"}",
            polResp,polErr);
        if(!polRuleOk)std::cerr<<"Fixture set-rule: "<<utf8(polErr)<<"\n";
        check(polRuleOk&&polErr.empty(),"OP_PROCESSOR_POLICY set-rule succeeds");
        check(contains(polResp,"\"policy_revision\":2")&&contains(polResp,"\"split_revision\":0")&&contains(polResp,"\"compression\":\"zstd\"")&&contains(polResp,"\"split_mode\":\"off\""),"OP_PROCESSOR_POLICY set-rule updated snapshot");

        // Stale CAS error must fail cleanly WITHOUT restarting the server.
        DWORD pidBeforeErr=desktop_ipc::server_pid();
        std::string staleResp;std::wstring staleErr;
        bool staleFailed=!desktop_ipc::processor_policy_json(
            "{\"action\":\"remove-rule\",\"root\":\""+pRootEsc+"\",\"state\":\""+policyFields+
            "\",\"expected_revision\":0,\"expected_split_revision\":0,\"kind\":\"directory\",\"path\":\"Docs\"}",
            staleResp,staleErr);
        check(staleFailed&&!staleErr.empty()&&desktop_ipc::server_pid()==pidBeforeErr,"OP_PROCESSOR_POLICY stale CAS returns error without restarting server");

        bool polRemOk=desktop_ipc::processor_policy_json(
            "{\"action\":\"remove-rule\",\"root\":\""+pRootEsc+"\",\"state\":\""+policyFields+
            "\",\"expected_revision\":2,\"expected_split_revision\":0,\"kind\":\"directory\",\"path\":\"Docs\",\"target\":\"Docs\"}",
            polResp,polErr);
        check(polRemOk&&polErr.empty(),"OP_PROCESSOR_POLICY remove-rule succeeds");
        check(contains(polResp,"\"policy_revision\":3")&&contains(polResp,"\"rules\":[]")&&contains(polResp,"\"compression\":\"gzip\""),"OP_PROCESSOR_POLICY remove-rule cleared rule cleanly");

        // ---- OP_CLI_JSON_RPC allowlist -------------------------------
        std::string rpcResp;std::wstring rpcErr;
        bool pingOk=desktop_ipc::cli_json_rpc("{\"op\":\"ping\"}",rpcResp,rpcErr);
        check(pingOk&&contains(rpcResp,"\"ok\":true")&&contains(rpcResp,"\"protocol_version\":1"),"OP_CLI_JSON_RPC ping succeeds");
        bool testStorageOk=desktop_ipc::cli_json_rpc(
            "{\"op\":\"storage-test\",\"params\":{\"storage\":\""+json_escape(storageCfgPath.wstring())+"\",\"write\":true}}",
            rpcResp,rpcErr);
        check(testStorageOk&&contains(rpcResp,"\"ok\":true")&&contains(rpcResp,"\"backend\":\"local\""),"OP_CLI_JSON_RPC storage-test succeeds");
        std::string badRpcResp;std::wstring badRpcErr;
        bool badRpcRejected=!desktop_ipc::cli_json_rpc("{\"op\":\"disallowed-shell-op\"}",badRpcResp,badRpcErr);
        check(badRpcRejected&&!badRpcErr.empty()&&desktop_ipc::server_pid()==pidBeforeErr,"OP_CLI_JSON_RPC rejects non-allowlisted op without killing server");

        // ---- Multi-pipe concurrency (Channel A + Channel B parallel) -
        auto heavyDir=temp/L"heavy-walk";
        fs::create_directories(heavyDir,ec);
        for(int i=0;i<300;++i){
            std::ofstream f(heavyDir/(L"f_"+std::to_wstring(i)+L".bin"),std::ios::binary);
            f<<"0123456789abcdef";
        }
        std::atomic<bool> workerFailed{false};
        std::atomic<int> workerDone{0};
        auto slowWorker=[&](int rounds){
            for(int i=0;i<rounds;++i){
                std::string j;std::wstring e;
                if(!desktop_ipc::storage_usage_json(heavyDir.wstring(),L"",L"",j,e)||!contains(j,"\"state\":\"ok\"")){
                    workerFailed.store(true);return;
                }
                if(!desktop_ipc::processor_policy_json(
                    "{\"action\":\"get\",\"root\":\""+pRootEsc+"\",\"state\":\""+pStateEsc+"\",\"target\":\"Docs\"}",j,e)||
                   !contains(j,"\"policy_revision\":3")){
                    workerFailed.store(true);return;
                }
                workerDone.fetch_add(1);
            }
        };
        std::thread t1(slowWorker,6);
        std::thread t2(slowWorker,6);
        bool fastOk=true;
        for(int i=0;i<30;++i){
            MountSnapshot s;
            if(!desktop_ipc::mount_status(s)||!s.available){fastOk=false;break;}
        }
        t1.join();t2.join();
        auto afterMulti=desktop_ipc::stats();
        check(fastOk&&!workerFailed.load()&&workerDone.load()==12,"multi-pipe concurrent Channel A + Channel B burst succeeds");
        check(afterMulti.server_starts==1&&afterMulti.concurrent_channels_opened>=1&&afterMulti.storage_usage_v2>=14&&afterMulti.processor_policy>=16&&afterMulti.cli_json_rpc>=2,"single persistent multi-pipe server served all ops concurrently");

        // ---- semantic parity with CLI JSON (separate spawn path) ----
        std::cout<<"CLI parity (JSON contract unchanged)\n";
        auto cliMount=run_cli(exe,L"mount-status --json");
        check(contains(cliMount,"\"mountpoint\":\"Z:\""),"CLI JSON has the same mountpoint");
        check(contains(cliMount,"\"remote\":\""+json_escape(remote)+"\""),"CLI JSON has the same remote");
        check(contains(cliMount,"\"state\":\"stale\"")&&contains(cliMount,"\"control_token\":\"control-token-value\"")&&contains(cliMount,"\"driver\":\"winfsp\""),"CLI JSON has the same stale record fields");
        auto cliCap=run_cli(exe,L"storage-usage --root "+wide(quote(wsRoot.wstring()))+L" --json");
        check(contains(cliCap,"\"state\":\"ok\"")&&contains(cliCap,"\"backend\":\"local\"")&&contains(cliCap,"\"source\":\"local-volume\""),"CLI JSON has the same capacity state/backend/source");
        check(contains(cliCap,"\"workspace_bytes\":4096"),"CLI JSON has the same workspace_bytes");
        auto cliSel=run_cli(exe,L"shell-lookup --path "+wide(quote(wsFile.wstring())));
        check(contains(cliSel,"\"profile\":\"smoke\"")&&contains(cliSel,"\"mode\":\"native\""),"CLI JSON has the same workspace profile/mode");
        check(contains(cliSel,"\"relative\":\"文档 1.txt\"")&&contains(cliSel,"\"repository_path\":\"workspace/文档 1.txt\""),"CLI JSON has the same UTF-8 selection paths");

        // ---- warm latency benchmark ---------------------------------
        std::cout<<"latency benchmark\n";
        constexpr int ipcRuns=300,spawnRuns=25;
        for(int i=0;i<20;++i)desktop_ipc::mount_status(snap);
        std::vector<double> ipcTimes;
        for(int i=0;i<ipcRuns;++i){auto start=std::chrono::steady_clock::now();MountSnapshot s;bool ok=desktop_ipc::mount_status(s);auto end=std::chrono::steady_clock::now();if(!ok)throw std::runtime_error("warm IPC call failed");ipcTimes.push_back(millis(start,end));}
        std::vector<double> spawnTimes;
        for(int i=0;i<spawnRuns;++i){auto start=std::chrono::steady_clock::now();auto out=run_cli(exe,L"mount-status --json");auto end=std::chrono::steady_clock::now();if(out.empty())throw std::runtime_error("CLI spawn returned no output");spawnTimes.push_back(millis(start,end));}
        auto ipcP50=percentile(ipcTimes,0.50),ipcP95=percentile(ipcTimes,0.95),spawnP50=percentile(spawnTimes,0.50),spawnP95=percentile(spawnTimes,0.95);
        double ipcMean=0,spawnMean=0;for(double v:ipcTimes)ipcMean+=v;for(double v:spawnTimes)spawnMean+=v;ipcMean/=ipcTimes.size();spawnMean/=spawnTimes.size();
        std::cout<<"  mount_status warm IPC n="<<ipcRuns<<": p50="<<ipcP50<<"ms p95="<<ipcP95<<"ms mean="<<ipcMean<<"ms\n";
        std::cout<<"  mount_status spawn   n="<<spawnRuns<<": p50="<<spawnP50<<"ms p95="<<spawnP95<<"ms mean="<<spawnMean<<"ms\n";
        double speedup=spawnP50/ipcP50;
        std::cout<<"  p50 speedup="<<speedup<<"x\n";
        check(ipcP50<spawnP50,"warm IPC p50 is faster than process spawn p50");
        check(ipcP95<spawnP50,"warm IPC p95 is faster than spawn p50");
        check(ipcP50<5.0,"warm IPC p50 is sub-5ms");

        // ---- recovery after a simulated server crash ----------------
        std::cout<<"recovery and lifecycle\n";
        DWORD firstPid=desktop_ipc::server_pid();
        check(firstPid!=0,"IPC server process is alive");
        HANDLE victim=OpenProcess(PROCESS_TERMINATE|SYNCHRONIZE,FALSE,firstPid);
        check(victim!=nullptr,"can open IPC server for crash simulation");
        if(victim){TerminateProcess(victim,1);WaitForSingleObject(victim,3000);CloseHandle(victim);}
        MountSnapshot recovered;
        bool recoveredOk=desktop_ipc::mount_status(recovered);
        auto afterRecovery=desktop_ipc::stats();
        check(recoveredOk&&recovered.available,"mount_status recovers after server is killed");
        check(afterRecovery.server_starts>=2&&afterRecovery.reconnects>=1,"client restarted the server after the crash");
        DWORD secondPid=desktop_ipc::server_pid();
        check(secondPid!=0&&secondPid!=firstPid,"new IPC server process started");

        // ---- fallback: server binary unavailable ---------------------
        // The GUI fallback is the unchanged spawn+JSON path.  Kill the server
        // and point the client at a missing executable; the typed IPC call
        // must report failure (so main.cpp falls back), and the CLI JSON
        // oracle must still produce the expected output.
        HANDLE gone=OpenProcess(PROCESS_TERMINATE|SYNCHRONIZE,FALSE,secondPid);
        if(gone){TerminateProcess(gone,1);WaitForSingleObject(gone,3000);CloseHandle(gone);}
        auto missingServer=temp/L"missing-cloudsync.exe";
        SetEnvironmentVariableW(L"CLOUDSYNC_IPC_SERVER",missingServer.c_str());
        MountSnapshot unavailable;
        bool ipcFailed=!desktop_ipc::mount_status(unavailable);
        check(ipcFailed,"IPC call fails over when the server cannot start (caller falls back to spawn)");
        desktop_ipc::record_fallback();
        auto afterFallback=desktop_ipc::stats();
        check(afterFallback.fallbacks==1,"fallback counter recorded for the CLI fallback path");
        auto fallbackJson=run_cli(exe,L"mount-status --json");
        check(contains(fallbackJson,"\"mountpoint\":\"Z:\"")&&contains(fallbackJson,"\"driver\":\"winfsp\""),"spawned CLI fallback still returns the full JSON contract");
        SetEnvironmentVariableW(L"CLOUDSYNC_IPC_SERVER",exe.c_str());
        MountSnapshot restarted;
        bool restartedOk=desktop_ipc::mount_status(restarted);
        check(restartedOk&&restarted.available&&desktop_ipc::server_pid()!=0,"IPC restarts and recovers after a fallback");
        DWORD finalPid=desktop_ipc::server_pid();

        HANDLE remaining=OpenProcess(SYNCHRONIZE,FALSE,finalPid);
        desktop_ipc::shutdown();
        bool exited=remaining&&WaitForSingleObject(remaining,5000)==WAIT_OBJECT_0;
        if(remaining)CloseHandle(remaining);
        check(exited,"ipc-server exits cleanly when the desktop shuts down");
        check(desktop_ipc::server_pid()==0,"no IPC server handle remains after shutdown");

        auto tracePath=temp/L"ipc-trace.log";
        check(fs::is_regular_file(tracePath,ec),"IPC trace log written");
        fs::remove_all(temp,ec);
        if(failures){std::cout<<"FAIL: "<<failures<<" IPC checks failed\n";return 1;}
        std::cout<<"PASS: binary desktop IPC (mount_status, storage_usage, shell_lookup), CLI parity, recovery, fallback, shutdown, latency\n";
        return 0;
    }catch(std::exception const& e){
        desktop_ipc::shutdown();
        std::cout<<"FAIL: "<<e.what()<<"\n";
        std::cout<<"temp fixture kept at "<<utf8(temp.wstring())<<"\n";
        return 1;
    }
}
