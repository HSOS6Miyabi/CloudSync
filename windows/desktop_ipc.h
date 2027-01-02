// Persistent multi-pipe desktop <-> cloudsync.exe IPC over a per-launch
// Windows named pipe.  Supports concurrent fast (Channel A) and worker
// (Channel B pooled) named-pipe instances to a single resident `ipc-server`
// process so slow network/disk RPCs never head-of-line block fast UI queries.
//
// The CLI JSON contract remains available as a compatibility path. Read-only
// callers may choose run_agent plus their existing JSON parser on an IPC miss.
// A transport failure is not proof that a mutating request never executed:
// callers must use the operation-specific receipt/revision contract to decide
// whether retry or fallback is safe, rather than blindly replaying a write.
#pragma once
#ifndef CLOUDSYNC_DESKTOP_IPC_H
#define CLOUDSYNC_DESKTOP_IPC_H

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cwchar>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <vector>

// Data types shared with the existing GUI code.  The JSON fallback parsers in
// main.cpp fill the same structs; the binary decoder below fills them without
// any JSON dependency.
struct MountInfo{
    std::wstring mountpoint,remote,backend,state,cacheMode,cacheDir,cacheMaxSize,readAhead,dirCacheTime,volname,error;
    std::wstring profile,cacheMaxAge,readChunkSize,attrTimeout,controlToken,root,driver;
    uint64_t pid=0,startedAt=0,daemonPid=0;bool networkMode=false,readOnly=false;int driveType=0;uint32_t controlPort=0;
    bool hasError=false,hasDriveType=false,hasControlPort=false,hasControlToken=false,hasDaemonPid=false,hasRoot=false,hasDriver=false;
};
struct MountSnapshot{
    bool available=false;std::vector<MountInfo> mounts,stale;std::wstring error;uint64_t updatedAt=0;
};
struct CapacityInfo{
    std::wstring state=L"unknown",backend,source,detail,error;
    bool valid=false,hasTotal=false,hasUsed=false,hasFree=false,hasPercent=false,hasWorkspace=false;
    uint64_t total=0,used=0,free=0,workspace=0,collectedAt=0;double percent=0;
};
struct ShellSelection{
    bool valid=false;
    std::wstring profile,root,state,mode,rootId,stateId,relative,repositoryPath,error,processorFamily;
    bool cloud=false,excluded=false;
};

namespace desktop_ipc {
constexpr uint8_t PROTOCOL_VERSION=1;
constexpr size_t HEADER_LEN=12;
constexpr size_t MAX_REQUEST_PAYLOAD=64*1024;
constexpr size_t MAX_RESPONSE_PAYLOAD=4*1024*1024;
constexpr size_t MAX_STRING_BYTES=64*1024-1;
constexpr size_t MAX_PATH_BYTES=32*1024;
constexpr uint32_t MAX_MOUNTS=256;
constexpr size_t MAX_POOLED_AUX_CHANNELS=4;

constexpr uint8_t OP_MOUNT_STATUS=1;
constexpr uint8_t OP_SHELL_LOOKUP=2;
constexpr uint8_t OP_STORAGE_USAGE=3;
constexpr uint8_t OP_QUIT=4;
constexpr uint8_t OP_STORAGE_USAGE_V2=5;
constexpr uint8_t OP_PROCESSOR_POLICY=6;
constexpr uint8_t OP_WPS_INSPECT=7;
constexpr uint8_t OP_CLI_JSON_RPC=8;
constexpr uint8_t OP_PROCESSOR_KEY_BACKUP=9;

constexpr uint8_t STATUS_OK=0,STATUS_ERROR=1,STATUS_UNKNOWN_OP=2,STATUS_BAD_REQUEST=3;

enum class StorageUsageKind : uint8_t {
    Auto=0,
    LocalRoot=1,
    StorageConfig=2,
    ServerApi=3,
    ResticRepo=4,
};

struct Stats{
    uint64_t binary_ok=0,mount_status=0,shell_lookup=0,storage_usage=0;
    uint64_t storage_usage_v2=0,processor_policy=0,wps_inspect=0,cli_json_rpc=0;
    uint64_t server_starts=0,reconnects=0,fallbacks=0,transport_errors=0,server_errors=0;
    uint64_t concurrent_channels_opened=0;
};

namespace detail {
// Strict lock ordering: always acquire g_fast_mutex BEFORE g_mutex when both
// are needed.  Never acquire g_fast_mutex while holding g_mutex.
//
// Channel A (fast persistent channel): g_pipe + g_event + g_fast_gen, owned
// by g_fast_mutex.
// Channel B (concurrent pooled worker channels): idle pool g_aux_pool and
// active counter g_inflight_aux, protected by g_mutex; I/O executes with NO
// mutex held so slow network/disk RPCs never stall Channel A or sibling calls.
struct AuxChannel{
    HANDLE pipe=INVALID_HANDLE_VALUE;
    HANDLE event=nullptr;
    uint64_t server_gen=0;
    void close() noexcept{
        if(pipe!=INVALID_HANDLE_VALUE){CloseHandle(pipe);pipe=INVALID_HANDLE_VALUE;}
        if(event){CloseHandle(event);event=nullptr;}
        server_gen=0;
    }
};

inline std::mutex g_fast_mutex;
inline std::mutex g_mutex;
inline std::wstring g_workspace_profile=L"default"; // guarded by g_mutex
inline HANDLE g_job=nullptr;
inline HANDLE g_pipe=INVALID_HANDLE_VALUE;
inline HANDLE g_event=nullptr;
inline uint64_t g_fast_gen=0;
inline HANDLE g_process=nullptr;
inline uint64_t g_server_gen=0;
inline std::wstring g_pipe_name;
inline Stats g_stats;
inline std::vector<AuxChannel> g_aux_pool;
inline unsigned g_inflight_aux=0;
inline bool g_retirement_quiesced=false;
inline std::atomic<bool> g_retirement_waiting{false};
inline unsigned g_external_commands=0;

// Dedicated retirement I/O owns its buffer, OVERLAPPED and event until
// completion is observed. A timeout never frees a live overlapped request.
struct retirement_io{
    OVERLAPPED ov{};uint8_t bytes[HEADER_LEN]{};HANDLE event=nullptr;
    ~retirement_io(){if(event)CloseHandle(event);}
};
inline retirement_io* g_retirement_io=nullptr;

inline void close_aux_pool_locked(){
    for(auto& ch:g_aux_pool)ch.close();
    g_aux_pool.clear();
}
inline bool reap_retirement_io_locked() {
    if (!g_retirement_io) return true;
    if (WaitForSingleObject(g_retirement_io->event, 0) != WAIT_OBJECT_0) return false;

    // The signalled event proves the kernel has finished using this OVERLAPPED
    // and its buffer. The result need not be successful to release ownership.
    DWORD ignored = 0;
    (void)GetOverlappedResult(g_pipe, &g_retirement_io->ov, &ignored, FALSE);
    delete g_retirement_io;
    g_retirement_io = nullptr;
    return true;
}

inline bool retirement_exact_io_locked(bool writing, uint8_t* bytes, size_t length, DWORD timeout_ms) {
    if (g_retirement_io || g_pipe == INVALID_HANDLE_VALUE || length != HEADER_LEN) return false;

    // The entire header shares one deadline, including short transfers. A
    // partial write or read is not a protocol ACK and cannot retire the child.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    size_t offset = 0;
    while (offset < length) {
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return false;

        auto io = new (std::nothrow) retirement_io;
        if (!io) return false;
        io->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!io->event) {
            delete io;
            return false;
        }
        io->ov.hEvent = io->event;
        g_retirement_io = io;

        auto size = static_cast<DWORD>(length - offset);
        if (writing) memcpy(io->bytes, bytes + offset, size);
        DWORD transferred = 0;
        BOOL done = writing ? WriteFile(g_pipe, io->bytes, size, &transferred, &io->ov)
                            : ReadFile(g_pipe, io->bytes, size, &transferred, &io->ov);
        if (!done && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(io->event, static_cast<DWORD>(remaining)) != WAIT_OBJECT_0) {
                (void)CancelIoEx(g_pipe, &io->ov);
                if (WaitForSingleObject(io->event, 100) == WAIT_OBJECT_0) {
                    DWORD ignored = 0;
                    (void)GetOverlappedResult(g_pipe, &io->ov, &ignored, FALSE);
                    delete io;
                    g_retirement_io = nullptr;
                }
                // Otherwise retain the request/event/buffer and the same pipe
                // handle; no reconnect or process termination follows.
                return false;
            }
            done = GetOverlappedResult(g_pipe, &io->ov, &transferred, FALSE);
        }
        if (done && transferred && transferred <= size && !writing) memcpy(bytes + offset, io->bytes, transferred);
        delete io;
        g_retirement_io = nullptr;
        if (!done || !transferred || transferred > size) return false;
        offset += transferred;
    }
    return true;
}
inline void close_retirement_transport_locked(){
    // Caller has proved no retained request, no in-flight aux calls, and no live process.
    close_aux_pool_locked();
    if(g_pipe!=INVALID_HANDLE_VALUE){CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;}
    if(g_process){CloseHandle(g_process);g_process=nullptr;}
    if(g_event){CloseHandle(g_event);g_event=nullptr;}
    g_fast_gen=0;
    g_pipe_name.clear(); // g_job remains owned by the desktop.
}
inline void update_retirement_waiting_locked(){
    bool waiting=false;
    if(g_retirement_quiesced){
        if(!reap_retirement_io_locked())waiting=true;
        else waiting=g_process&&WaitForSingleObject(g_process,0)!=WAIT_OBJECT_0;
    }
    g_retirement_waiting.store(waiting,std::memory_order_release);
}

inline bool utf8_to_wide(const std::string& value,std::wstring& out){
    out.clear();
    if(value.empty())return true;
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),nullptr,0);
    if(n<=0)return false;
    out.resize(static_cast<size_t>(n));
    int written=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),out.data(),n);
    if(written!=n){out.clear();return false;}
    return true;
}
inline std::string wide_to_utf8(const std::wstring& value){
    if(value.empty())return {};
    int n=WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
    if(n<=0)return {};
    std::string out(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n,nullptr,nullptr);
    return out;
}
inline std::string json_escape_utf8(std::string const& raw){
    std::string out;out.reserve(raw.size()+8);
    for(unsigned char c:raw){
        switch(c){
            case '"': out+="\\\""; break;
            case '\\': out+="\\\\"; break;
            case '\b': out+="\\b"; break;
            case '\f': out+="\\f"; break;
            case '\n': out+="\\n"; break;
            case '\r': out+="\\r"; break;
            case '\t': out+="\\t"; break;
            default:
                if(c<0x20){
                    static constexpr char hex[]="0123456789abcdef";
                    out+="\\u00";out.push_back(hex[c>>4]);out.push_back(hex[c&15]);
                }else{
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}
inline void wipe_bytes(std::vector<uint8_t>& buf) noexcept{
    if(!buf.empty())SecureZeroMemory(buf.data(),buf.size());
    buf.clear();
}
inline void wipe_string(std::string& s) noexcept{
    if(!s.empty())SecureZeroMemory(s.data(),s.size());
    s.clear();
}
inline void wipe_wstring(std::wstring& s) noexcept{
    if(!s.empty())SecureZeroMemory(s.data(),s.size()*sizeof(wchar_t));
    s.clear();
}
inline void trace(std::wstring const& stage){
    try{
        wchar_t path[32768]{};DWORD n=GetEnvironmentVariableW(L"CLOUDSYNC_IPC_TRACE",path,32768);
        if(!n||n>=32768)return;
        HANDLE file=CreateFileW(path,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(file==INVALID_HANDLE_VALUE)return;
        auto line=wide_to_utf8(stage);line.push_back('\n');DWORD written=0;WriteFile(file,line.data(),static_cast<DWORD>(line.size()),&written,nullptr);CloseHandle(file);
    }catch(...){}
}
inline uint64_t now_ms(){return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());}
inline std::wstring make_pipe_name(){
    unsigned char bytes[16]{};
    NTSTATUS status=BCryptGenRandom(nullptr,bytes,static_cast<ULONG>(sizeof(bytes)),BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if(status<0){
        LARGE_INTEGER counter{};QueryPerformanceCounter(&counter);
        uint64_t state=GetTickCount64()^(static_cast<uint64_t>(GetCurrentProcessId())*0x9e3779b97f4a7c15ull)^static_cast<uint64_t>(counter.QuadPart);
        for(auto& byte:bytes){state^=state>>12;state^=state<<25;state^=state>>27;byte=static_cast<unsigned char>(state>>(8*((&byte-bytes)%8)));}
    }
    static constexpr wchar_t hex[]=L"0123456789abcdef";
    std::wstring name=L"\\\\.\\pipe\\cloudsync-ipc-";
    for(unsigned char byte:bytes){name.push_back(hex[byte>>4]);name.push_back(hex[byte&15]);}
    return name;
}
inline std::wstring server_executable(){
    wchar_t override_path[32768]{};DWORD n=GetEnvironmentVariableW(L"CLOUDSYNC_IPC_SERVER",override_path,32768);
    if(n>0&&n<32768)return std::wstring(override_path,n);
    wchar_t module[32768]{};n=GetModuleFileNameW(nullptr,module,32768);
    if(!n||n>=32768)return L"cloudsync.exe";
    std::wstring path(module,n);auto slash=path.find_last_of(L"\\/");
    if(slash==std::wstring::npos)return L"cloudsync.exe";
    return path.substr(0,slash+1)+L"cloudsync.exe";
}
// The IPC server never inherits ambient credentials.  Drop token/password
// variables inherited from the desktop shell so they cannot be read by the
// resident helper or accidentally forwarded.
inline std::vector<wchar_t> sanitized_environment(std::wstring const& profile){
    std::vector<std::wstring> entries;
    LPWCH block=GetEnvironmentStringsW();
    // Even if the parent environment cannot be read, pass the selected
    // profile explicitly instead of inheriting credentials or using default.
    for(const wchar_t* p=block;p&&*p;p+=wcslen(p)+1){
        std::wstring entry(p);auto eq=entry.find(L'=');
        if(eq!=std::wstring::npos){
            auto name=entry.substr(0,eq);
            if(_wcsicmp(name.c_str(),L"CLOUDSYNC_DESKTOP_PROFILE")==0||
               _wcsicmp(name.c_str(),L"CLOUDSYNC_TOKEN")==0||_wcsicmp(name.c_str(),L"RESTIC_PASSWORD")==0||
               _wcsicmp(name.c_str(),L"CLOUDSYNC_WPS_STORAGE")==0||_wcsicmp(name.c_str(),L"CLOUDSYNC_WPS_THUMBNAIL_POLICY")==0||
               _wcsicmp(name.c_str(),L"CLOUDSYNC_MANAGED_MASTER")==0||
               _wcsicmp(name.c_str(),L"AWS_SECRET_ACCESS_KEY")==0||_wcsicmp(name.c_str(),L"AWS_SESSION_TOKEN")==0||
               _wcsnicmp(name.c_str(),L"CLOUDSYNC_UI_STORAGE_",wcslen(L"CLOUDSYNC_UI_STORAGE_"))==0||
               _wcsnicmp(name.c_str(),L"CLOUDSYNC_ONEDRIVE_",wcslen(L"CLOUDSYNC_ONEDRIVE_"))==0||
               _wcsnicmp(name.c_str(),L"CLOUDSYNC_DRIVE_",wcslen(L"CLOUDSYNC_DRIVE_"))==0){
                SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));continue;
            }
        }
        entries.push_back(std::move(entry));
    }
    if(block)FreeEnvironmentStringsW(block);
    // Only the selected profile ID crosses this boundary. Managed credentials
    // stay in that profile's DPAPI store, including on IPC reconnection.
    entries.push_back(L"CLOUDSYNC_DESKTOP_PROFILE="+profile);
    std::sort(entries.begin(),entries.end(),[](std::wstring const& a,std::wstring const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    std::vector<wchar_t> out;
    for(auto& entry:entries){out.insert(out.end(),entry.begin(),entry.end());out.push_back(0);if(!entry.empty())SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));}
    if(out.empty())out.push_back(0);out.push_back(0);
    return out;
}
inline bool browse_cancelled(std::atomic<bool> const* cancel) noexcept{
    return cancel&&cancel->load(std::memory_order_acquire);
}
inline DWORD wait_io(HANDLE event,DWORD timeout_ms,std::atomic<bool> const* cancel){
    if(!cancel)return WaitForSingleObject(event,timeout_ms);
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(timeout_ms);
    for(;;){
        if(browse_cancelled(cancel))return WAIT_TIMEOUT;
        const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
        if(remaining<=0)return WAIT_TIMEOUT;
        const DWORD wait=WaitForSingleObject(event,static_cast<DWORD>(std::min<int64_t>(remaining,50)));
        if(wait!=WAIT_TIMEOUT)return wait;
    }
}
inline bool write_all_handle(HANDLE pipe,HANDLE event,const uint8_t* data,size_t len,DWORD timeout_ms,std::atomic<bool> const* cancel=nullptr){
    size_t offset=0;
    while(offset<len){
        if(browse_cancelled(cancel))return false;
        OVERLAPPED ov{};ov.hEvent=event;ResetEvent(event);
        DWORD chunk=static_cast<DWORD>(std::min<size_t>(len-offset,1u<<20));DWORD written=0;
        BOOL ok=WriteFile(pipe,data+offset,chunk,&written,&ov);
        if(!ok){
            DWORD err=GetLastError();
            if(err!=ERROR_IO_PENDING)return false;
            DWORD wait=wait_io(event,timeout_ms,cancel);
            if(wait!=WAIT_OBJECT_0){CancelIoEx(pipe,&ov);DWORD ignored=0;(void)GetOverlappedResult(pipe,&ov,&ignored,TRUE);return false;}
            if(!GetOverlappedResult(pipe,&ov,&written,FALSE))return false;
        }
        if(!written)return false;
        offset+=written;
    }
    return true;
}
inline bool read_exact_handle(HANDLE pipe,HANDLE event,uint8_t* data,size_t len,DWORD timeout_ms,std::atomic<bool> const* cancel=nullptr){
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(timeout_ms);
    size_t offset=0;
    while(offset<len){
        if(browse_cancelled(cancel))return false;
        OVERLAPPED ov{};ov.hEvent=event;ResetEvent(event);
        DWORD chunk=static_cast<DWORD>(std::min<size_t>(len-offset,1u<<20));DWORD got=0;
        BOOL ok=ReadFile(pipe,data+offset,chunk,&got,&ov);
        if(!ok){
            DWORD err=GetLastError();
            if(err!=ERROR_IO_PENDING)return false;
            auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
            if(remaining<=0){CancelIoEx(pipe,&ov);DWORD ignored=0;(void)GetOverlappedResult(pipe,&ov,&ignored,TRUE);return false;}
            DWORD wait=wait_io(event,static_cast<DWORD>(remaining),cancel);
            if(wait!=WAIT_OBJECT_0){CancelIoEx(pipe,&ov);DWORD ignored=0;(void)GetOverlappedResult(pipe,&ov,&ignored,TRUE);return false;}
            if(!GetOverlappedResult(pipe,&ov,&got,FALSE))return false;
        }
        if(!got)return false;
        offset+=got;
    }
    return true;
}
inline bool ensure_server_started_locked(std::wstring& pipeNameOut,uint64_t& genOut,std::wstring& error){
    if(g_retirement_quiesced){error=L"Workspace retirement has paused desktop IPC";return false;}
    if(g_process&&WaitForSingleObject(g_process,0)==WAIT_OBJECT_0){
        ++g_stats.reconnects;
        CloseHandle(g_process);g_process=nullptr;
        close_aux_pool_locked();
        g_pipe_name.clear();
    }
    if(!g_process){
        if(g_pipe_name.empty())g_pipe_name=make_pipe_name();
        auto exe=server_executable();
        if(GetFileAttributesW(exe.c_str())==INVALID_FILE_ATTRIBUTES){
            g_pipe_name.clear();
            error=L"cloudsync.exe is not available for desktop IPC";
            return false;
        }
        std::wstring cmd=L"\""+exe+L"\" ipc-server --pipe \""+g_pipe_name+L"\"";
        auto env=sanitized_environment(g_workspace_profile);
        STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_FORCEOFFFEEDBACK;PROCESS_INFORMATION pi{};
        BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.empty()?nullptr:env.data(),nullptr,&si,&pi);
        if(!env.empty())SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));
        if(!ok){
            g_pipe_name.clear();
            error=L"cannot start the desktop IPC server";
            return false;
        }
        CloseHandle(pi.hThread);g_process=pi.hProcess;g_stats.server_starts++;++g_server_gen;
        if(g_job)AssignProcessToJobObject(g_job,g_process);
    }
    pipeNameOut=g_pipe_name;
    genOut=g_server_gen;
    return true;
}
inline bool server_dead_for_gen(uint64_t gen){
    std::lock_guard<std::mutex> guard(g_mutex);
    if(g_retirement_quiesced||g_server_gen!=gen||!g_process)return true;
    return WaitForSingleObject(g_process,0)==WAIT_OBJECT_0;
}
inline HANDLE connect_pipe_handle(std::wstring const& pipeName,uint64_t gen,std::wstring& error,std::atomic<bool> const* cancel=nullptr){
    auto started=std::chrono::steady_clock::now();
    for(;;){
        if(browse_cancelled(cancel)){error=L"IPC observation cancelled";return INVALID_HANDLE_VALUE;}
        HANDLE pipe=CreateFileW(pipeName.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,nullptr);
        if(pipe!=INVALID_HANDLE_VALUE)return pipe;
        DWORD err=GetLastError();
        if(server_dead_for_gen(gen)){error=L"desktop IPC server exited before connecting";return INVALID_HANDLE_VALUE;}
        if(std::chrono::steady_clock::now()-started>std::chrono::milliseconds(3500)){error=L"desktop IPC server did not become ready";return INVALID_HANDLE_VALUE;}
        if(err==ERROR_PIPE_BUSY){(void)WaitNamedPipeW(pipeName.c_str(),50);}
        else{Sleep(10);}
    }
}
// Caller MUST hold both g_fast_mutex and g_mutex (in that order).
inline void reset_server_if_gen_locked(uint64_t failedGen){
    if(g_pipe!=INVALID_HANDLE_VALUE){CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;g_fast_gen=0;}
    if(failedGen!=0&&g_server_gen!=failedGen)return;
    close_aux_pool_locked();
    if(g_process){
        if(WaitForSingleObject(g_process,100)==WAIT_TIMEOUT){TerminateProcess(g_process,1);WaitForSingleObject(g_process,500);}
        CloseHandle(g_process);g_process=nullptr;
    }
    g_stats.reconnects++;
    g_pipe_name.clear();
}
enum class Rpc{Ok,ServerError,BadRequest,Transport};
inline Rpc rpc_on_handle(HANDLE pipe,HANDLE event,uint8_t op,const std::vector<uint8_t>& payload,std::vector<uint8_t>& response,std::wstring& error,DWORD timeout_ms,std::atomic<bool> const* cancel=nullptr){
    if(payload.size()>MAX_REQUEST_PAYLOAD){error=L"IPC request payload is too large";return Rpc::BadRequest;}
    std::vector<uint8_t> frame;frame.reserve(HEADER_LEN+payload.size());
    frame.insert(frame.end(),{'C','S','I','P',PROTOCOL_VERSION,op,0,0});
    uint32_t length=static_cast<uint32_t>(payload.size());
    for(int i=0;i<4;++i)frame.push_back(static_cast<uint8_t>(length>>(8*i)));
    frame.insert(frame.end(),payload.begin(),payload.end());
    const bool wrote=write_all_handle(pipe,event,frame.data(),frame.size(),2500,cancel);
    wipe_bytes(frame);
    if(!wrote){error=L"IPC request write failed";return Rpc::Transport;}
    uint8_t header[HEADER_LEN]{};
    if(!read_exact_handle(pipe,event,header,HEADER_LEN,timeout_ms,cancel)){error=L"IPC response timed out or disconnected";return Rpc::Transport;}
    if(memcmp(header,"CSRP",4)!=0||header[4]!=PROTOCOL_VERSION||header[7]!=0){error=L"IPC response header is invalid";return Rpc::Transport;}
    uint8_t status=header[5];if(header[6]!=op){error=L"IPC response operation mismatch";return Rpc::Transport;}
    uint32_t response_length=0;for(int i=0;i<4;++i)response_length|=static_cast<uint32_t>(header[8+i])<<(8*i);
    if(response_length>MAX_RESPONSE_PAYLOAD||(op==OP_PROCESSOR_KEY_BACKUP&&response_length>16384)){error=L"IPC response is too large";return Rpc::Transport;}
    response.resize(response_length);
    if(response_length&&!read_exact_handle(pipe,event,response.data(),response_length,timeout_ms,cancel)){error=L"IPC response payload was truncated";return Rpc::Transport;}
    if(status!=STATUS_OK){
        if(op==OP_PROCESSOR_KEY_BACKUP)return Rpc::ServerError;
        std::wstring message;
        if(!utf8_to_wide(std::string(reinterpret_cast<const char*>(response.data()),response.size()),message)||message.empty())message=L"CloudSync command failed";
        error=message;
        if(status==STATUS_ERROR)return Rpc::ServerError;
        if(status==STATUS_BAD_REQUEST)return Rpc::BadRequest;
        return Rpc::Transport;
    }
    return Rpc::Ok;
}
// Channel A: persistent fast lane (OP_MOUNT_STATUS, OP_SHELL_LOOKUP, OP_STORAGE_USAGE).
// Never blocked by slow operations running on Channel B.
inline bool call_fast(uint8_t op,const std::vector<uint8_t>& payload,std::vector<uint8_t>& response,std::wstring& error,DWORD timeout_ms){
    std::lock_guard<std::mutex> fastGuard(g_fast_mutex);
    for(int attempt=0;attempt<2;++attempt){
        response.clear();
        std::wstring pipeName;uint64_t gen=0;
        {
            std::lock_guard<std::mutex> guard(g_mutex);
            if(!ensure_server_started_locked(pipeName,gen,error))return false;
        }
        if(g_pipe!=INVALID_HANDLE_VALUE&&g_fast_gen!=gen){
            CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;g_fast_gen=0;
        }
        if(!g_event){
            g_event=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            if(!g_event){error=L"cannot create IPC event";return false;}
        }
        if(g_pipe==INVALID_HANDLE_VALUE){
            g_pipe=connect_pipe_handle(pipeName,gen,error);
            if(g_pipe==INVALID_HANDLE_VALUE){
                std::lock_guard<std::mutex> guard(g_mutex);
                reset_server_if_gen_locked(gen);
                if(attempt==1)g_stats.transport_errors++;
                continue;
            }
            g_fast_gen=gen;
        }
        Rpc result=rpc_on_handle(g_pipe,g_event,op,payload,response,error,timeout_ms);
        if(result==Rpc::Ok)return true;
        if(result==Rpc::ServerError||result==Rpc::BadRequest){
            std::lock_guard<std::mutex> guard(g_mutex);
            g_stats.server_errors++;
            return false;
        }
        {
            std::lock_guard<std::mutex> guard(g_mutex);
            reset_server_if_gen_locked(gen);
            if(attempt==1)g_stats.transport_errors++;
        }
    }
    return false;
}
// Channel B: concurrent pooled worker channels (OP_STORAGE_USAGE_V2,
// OP_PROCESSOR_POLICY, OP_WPS_INSPECT, OP_CLI_JSON_RPC).
// Executes pipe I/O completely outside both g_fast_mutex and g_mutex so slow
// network/disk queries never stall fast UI calls or sibling concurrent calls.
inline bool call_concurrent(uint8_t op,const std::vector<uint8_t>& payload,std::vector<uint8_t>& response,std::wstring& error,DWORD timeout_ms,std::atomic<bool> const* cancel=nullptr){
    // A typed read-only browse owns this one physical request. Cancel/timeout
    // retires only its aux handle, never restarts the resident process or retries.
    for(int attempt=0;attempt<(cancel?1:2);++attempt){
        if(browse_cancelled(cancel)){error=L"IPC observation cancelled";return false;}
        response.clear();
        std::wstring pipeName;uint64_t gen=0;
        AuxChannel ch{};
        {
            std::lock_guard<std::mutex> guard(g_mutex);
            if(!ensure_server_started_locked(pipeName,gen,error))return false;
            while(!g_aux_pool.empty()){
                AuxChannel candidate=g_aux_pool.back();
                g_aux_pool.pop_back();
                if(candidate.server_gen==gen&&candidate.pipe!=INVALID_HANDLE_VALUE&&candidate.event!=nullptr){
                    ch=candidate;break;
                }
                candidate.close();
            }
            ++g_inflight_aux;
        }
        struct InflightGuard{
            bool active=true;
            void release_now(){
                if(active){
                    std::lock_guard<std::mutex> guard(g_mutex);
                    if(g_inflight_aux>0)--g_inflight_aux;
                    active=false;
                }
            }
            ~InflightGuard(){release_now();}
        } inflight;

        if(ch.pipe==INVALID_HANDLE_VALUE){
            ch.event=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            if(!ch.event){
                error=L"cannot create IPC event";
                return false;
            }
            ch.pipe=connect_pipe_handle(pipeName,gen,error,cancel);
            if(ch.pipe==INVALID_HANDLE_VALUE){
                ch.close();
                inflight.release_now();
                if(cancel)return false;
                std::lock_guard<std::mutex> fastGuard(g_fast_mutex);
                std::lock_guard<std::mutex> guard(g_mutex);
                reset_server_if_gen_locked(gen);
                if(attempt==1)g_stats.transport_errors++;
                continue;
            }
            ch.server_gen=gen;
            std::lock_guard<std::mutex> guard(g_mutex);
            g_stats.concurrent_channels_opened++;
        }

        if(op==OP_PROCESSOR_KEY_BACKUP){
            ULONG pid=0;
            std::wstring expected(32768,0),image(32768,0);
            DWORD n=GetModuleFileNameW(nullptr,expected.data(),32768),length=32768;
            expected.resize(n<32768?n:0);
            auto slash=expected.find_last_of(L"\\/");
            expected.resize(slash==std::wstring::npos?0:slash+1);
            expected+=L"cloudsync.exe";
            std::lock_guard<std::mutex> guard(g_mutex);
            if(!g_process||gen!=g_server_gen||slash==std::wstring::npos||
               !GetNamedPipeServerProcessId(ch.pipe,&pid)||!pid||pid!=GetProcessId(g_process)||
               WaitForSingleObject(g_process,0)!=WAIT_TIMEOUT||
               !QueryFullProcessImageNameW(g_process,0,image.data(),&length)||_wcsicmp(image.c_str(),expected.c_str())){
                ch.close();return false;
            }
        }
        Rpc result=rpc_on_handle(ch.pipe,ch.event,op,payload,response,error,timeout_ms,cancel);
        if(browse_cancelled(cancel)){error=L"IPC observation cancelled";ch.close();return false;}
        if(op==OP_PROCESSOR_KEY_BACKUP&&result!=Rpc::Ok){
            wipe_bytes(response);ch.close();return false;
        }
        if(result==Rpc::Ok||result==Rpc::ServerError||result==Rpc::BadRequest){
            {
                std::lock_guard<std::mutex> guard(g_mutex);
                if(result!=Rpc::Ok)g_stats.server_errors++;
                if(!g_retirement_quiesced&&ch.server_gen==g_server_gen&&g_aux_pool.size()<MAX_POOLED_AUX_CHANNELS){
                    g_aux_pool.push_back(ch);
                    ch=AuxChannel{};
                }
            }
            ch.close();
            return result==Rpc::Ok;
        }

        ch.close();
        inflight.release_now();
        if(cancel)return false;
        {
            std::lock_guard<std::mutex> fastGuard(g_fast_mutex);
            std::lock_guard<std::mutex> guard(g_mutex);
            reset_server_if_gen_locked(gen);
            if(attempt==1)g_stats.transport_errors++;
        }
    }
    return false;
}

inline void append_u32(std::vector<uint8_t>& out,uint32_t v){
    for(int i=0;i<4;++i)out.push_back(static_cast<uint8_t>(v>>(8*i)));
}
inline bool append_str_utf8(std::vector<uint8_t>& out,std::string const& utf8,size_t maxLen){
    if(utf8.size()>maxLen||utf8.find('\0')!=std::string::npos)return false;
    append_u32(out,static_cast<uint32_t>(utf8.size()));
    out.insert(out.end(),utf8.begin(),utf8.end());
    return true;
}
inline bool path_payload(std::wstring const& path,std::vector<uint8_t>& payload){
    auto utf8=wide_to_utf8(path);
    if(utf8.empty()||utf8.size()>MAX_PATH_BYTES||utf8.find('\0')!=std::string::npos)return false;
    payload.clear();
    append_u32(payload,static_cast<uint32_t>(utf8.size()));
    payload.insert(payload.end(),utf8.begin(),utf8.end());
    return true;
}

class Reader{
public:
    explicit Reader(std::vector<uint8_t> const& data):data_(data){}
    bool u8(uint8_t& out){if(remaining()<1)return false;out=data_[pos_++];return true;}
    bool boolean(bool& out){uint8_t value=0;if(!u8(value)||value>1)return false;out=value!=0;return true;}
    bool u32(uint32_t& out){if(remaining()<4)return false;out=0;for(int i=0;i<4;++i)out|=static_cast<uint32_t>(data_[pos_++])<<(8*i);return true;}
    bool u64(uint64_t& out){if(remaining()<8)return false;out=0;for(int i=0;i<8;++i)out|=static_cast<uint64_t>(data_[pos_++])<<(8*i);return true;}
    bool f64(double& out){uint64_t bits=0;if(!u64(bits))return false;memcpy(&out,&bits,8);return std::isfinite(out);}
    bool str(std::wstring& out){
        uint32_t length=0;if(!u32(length)||length>MAX_STRING_BYTES||length>remaining())return false;
        std::string bytes(reinterpret_cast<const char*>(data_.data()+pos_),length);pos_+=length;
        return utf8_to_wide(bytes,out);
    }
    bool opt_u32(bool& present,uint32_t& out){uint8_t tag=0;if(!u8(tag)||tag>1)return false;present=tag!=0;return !present||u32(out);}
    bool opt_u64(bool& present,uint64_t& out){uint8_t tag=0;if(!u8(tag)||tag>1)return false;present=tag!=0;return !present||u64(out);}
    bool opt_f64(bool& present,double& out){uint8_t tag=0;if(!u8(tag)||tag>1)return false;present=tag!=0;return !present||f64(out);}
    bool opt_str(bool& present,std::wstring& out){uint8_t tag=0;if(!u8(tag)||tag>1)return false;present=tag!=0;return !present||str(out);}
    bool count(uint32_t limit,uint32_t& out){return u32(out)&&out<=limit;}
    bool finish()const{return pos_==data_.size();}
    size_t remaining()const{return data_.size()-pos_;}
private:
    std::vector<uint8_t> const& data_;size_t pos_=0;
};
inline bool read_mount_record(Reader& reader,MountInfo& m){
    std::wstring error,controlToken,root,driver;
    uint64_t startedAt=0;uint32_t pid=0,daemonPid=0,controlPort=0;bool networkMode=false,readOnly=false,hasDriveType=false;uint32_t driveType=0;
    if(!reader.str(m.mountpoint)||!reader.str(m.remote)||!reader.str(m.backend)||!reader.str(m.state))return false;
    if(!reader.u32(pid)||!reader.boolean(networkMode)||!reader.opt_u32(hasDriveType,driveType)||!reader.str(m.volname)||!reader.boolean(readOnly))return false;
    if(!reader.str(m.profile)||!reader.str(m.cacheMode)||!reader.str(m.cacheDir)||!reader.str(m.cacheMaxSize)||!reader.str(m.cacheMaxAge))return false;
    if(!reader.str(m.readAhead)||!reader.str(m.readChunkSize)||!reader.str(m.dirCacheTime)||!reader.str(m.attrTimeout)||!reader.u64(startedAt))return false;
    bool hasError=false,hasPort=false,hasToken=false,hasDaemon=false,hasRoot=false,hasDriver=false;
    if(!reader.opt_str(hasError,error)||!reader.opt_u32(hasPort,controlPort)||!reader.opt_str(hasToken,controlToken)||!reader.opt_u32(hasDaemon,daemonPid))return false;
    if(!reader.opt_str(hasRoot,root)||!reader.opt_str(hasDriver,driver))return false;
    if(controlPort>0xffffu)return false;
    m.pid=pid;m.networkMode=networkMode;m.driveType=static_cast<int>(driveType);m.hasDriveType=hasDriveType;
    m.readOnly=readOnly;m.error=hasError?error:L"";m.hasError=hasError;
    m.controlPort=static_cast<uint32_t>(controlPort);m.hasControlPort=hasPort;m.controlToken=controlToken;m.hasControlToken=hasToken;
    m.daemonPid=daemonPid;m.hasDaemonPid=hasDaemon;m.root=root;m.hasRoot=hasRoot;m.driver=driver;m.hasDriver=hasDriver;
    m.startedAt=startedAt;
    return true;
}
inline bool decode_mount_status(std::vector<uint8_t> const& payload,MountSnapshot& out){
    Reader reader(payload);uint64_t updated=0;uint32_t mountCount=0,staleCount=0;
    if(!reader.u64(updated)||!reader.count(MAX_MOUNTS,mountCount))return false;
    std::vector<MountInfo> mounts;mounts.reserve(mountCount);
    for(uint32_t i=0;i<mountCount;++i){MountInfo m;if(!read_mount_record(reader,m))return false;if(!m.mountpoint.empty())mounts.push_back(std::move(m));}
    if(!reader.count(MAX_MOUNTS,staleCount))return false;
    std::vector<MountInfo> stale;stale.reserve(staleCount);
    for(uint32_t i=0;i<staleCount;++i){MountInfo m;if(!read_mount_record(reader,m))return false;if(!m.mountpoint.empty())stale.push_back(std::move(m));}
    if(!reader.finish())return false;
    out.updatedAt=updated;out.mounts=std::move(mounts);out.stale=std::move(stale);out.available=true;out.error.clear();
    return true;
}
inline bool decode_capacity(std::vector<uint8_t> const& payload,CapacityInfo& out){
    Reader reader(payload);uint32_t version=0;
    if(!reader.u32(version)||version!=1)return false;
    CapacityInfo info={};
    if(!reader.str(info.state)||!reader.str(info.backend)||!reader.str(info.source))return false;
    if(!reader.opt_u64(info.hasTotal,info.total)||!reader.opt_u64(info.hasUsed,info.used)||!reader.opt_u64(info.hasFree,info.free)||!reader.opt_f64(info.hasPercent,info.percent))return false;
    bool hasError=false;
    if(!reader.opt_u64(info.hasWorkspace,info.workspace)||!reader.str(info.detail)||!reader.opt_str(hasError,info.error))return false;
    if(hasError){/* kept */}else info.error.clear();
    if(!reader.u64(info.collectedAt)||!reader.finish())return false;
    info.valid=true;out=std::move(info);return true;
}
inline bool decode_shell_selection(std::vector<uint8_t> const& payload,ShellSelection& out){
    Reader reader(payload);ShellSelection selection;
    if(!reader.str(selection.profile)||!reader.str(selection.root)||!reader.str(selection.state)||!reader.str(selection.mode))return false;
    if(!reader.boolean(selection.cloud)||!reader.str(selection.rootId)||!reader.str(selection.stateId))return false;
    if(!reader.str(selection.relative)||!reader.boolean(selection.excluded)||!reader.str(selection.repositoryPath))return false;
    if(!reader.str(selection.processorFamily)||(selection.processorFamily!=L"cloudsync"&&selection.processorFamily!=L"restic"))return false;
    if((selection.mode==L"restic")!=(selection.processorFamily==L"restic"))return false;
    if(!reader.finish())return false;
    selection.valid=true;out=std::move(selection);return true;
}
} // namespace detail

inline void set_job(HANDLE job){
    std::lock_guard<std::mutex> guard(detail::g_mutex);
    detail::g_job=job;
    if(job&&detail::g_process)AssignProcessToJobObject(job,detail::g_process);
}
inline Stats stats(){
    std::lock_guard<std::mutex> guard(detail::g_mutex);
    return detail::g_stats;
}
inline DWORD server_pid(){
    std::lock_guard<std::mutex> guard(detail::g_mutex);
    return detail::g_process?GetProcessId(detail::g_process):0;
}
inline void record_fallback(){
    std::lock_guard<std::mutex> guard(detail::g_mutex);
    detail::g_stats.fallbacks++;
}
inline bool mount_status(MountSnapshot& out){
    out=MountSnapshot{};
    auto started=detail::now_ms();std::vector<uint8_t> response;std::wstring error;
    bool ok=detail::call_fast(OP_MOUNT_STATUS,{},response,error,3000);
    if(ok)ok=detail::decode_mount_status(response,out);
    {
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        if(ok){detail::g_stats.binary_ok++;detail::g_stats.mount_status++;}
        else if(!error.empty())out.error=error;
    }
    detail::trace(std::wstring(L"ipc mount_status ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
inline bool storage_usage_root(std::wstring const& root,CapacityInfo& out){
    out=CapacityInfo{};
    auto started=detail::now_ms();std::vector<uint8_t> payload;std::wstring error;
    if(!detail::path_payload(root,payload))return false;
    std::vector<uint8_t> response;
    bool ok=detail::call_fast(OP_STORAGE_USAGE,payload,response,error,12000);
    if(ok)ok=detail::decode_capacity(response,out);
    {
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        if(ok){detail::g_stats.binary_ok++;detail::g_stats.storage_usage++;}
        else if(!error.empty())out.error=error;
    }
    detail::trace(std::wstring(L"ipc storage_usage ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
inline bool shell_lookup(std::wstring const& path,ShellSelection& out){
    out=ShellSelection{};
    auto started=detail::now_ms();std::vector<uint8_t> payload;std::wstring error;
    if(!detail::path_payload(path,payload))return false;
    std::vector<uint8_t> response;
    bool ok=detail::call_fast(OP_SHELL_LOOKUP,payload,response,error,4000);
    if(ok)ok=detail::decode_shell_selection(response,out);
    {
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        if(ok){detail::g_stats.binary_ok++;detail::g_stats.shell_lookup++;}
        else if(!error.empty())out.error=error;
    }
    detail::trace(std::wstring(L"ipc shell_lookup ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
// OP_STORAGE_USAGE_V2 (compact 3-string form): local root + optional storage
// config + optional state dir -> UTF-8 UsageReport JSON over concurrent Channel B.
inline bool storage_usage_json(
    std::wstring const& root,
    std::wstring const& storage,
    std::wstring const& state,
    std::string& outJson,
    std::wstring& errorOut,
    DWORD timeoutMs=20000){
    outJson.clear();errorOut.clear();
    auto started=detail::now_ms();
    std::vector<uint8_t> payload;
    if(!detail::append_str_utf8(payload,detail::wide_to_utf8(root),MAX_PATH_BYTES)||
       !detail::append_str_utf8(payload,detail::wide_to_utf8(storage),MAX_PATH_BYTES)||
       !detail::append_str_utf8(payload,detail::wide_to_utf8(state),MAX_PATH_BYTES)||
       payload.size()>MAX_REQUEST_PAYLOAD){
        errorOut=L"invalid storage_usage_v2 request parameters";
        return false;
    }
    std::vector<uint8_t> response;
    bool ok=detail::call_concurrent(OP_STORAGE_USAGE_V2,payload,response,errorOut,timeoutMs);
    if(ok){
        outJson.assign(reinterpret_cast<const char*>(response.data()),response.size());
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        detail::g_stats.binary_ok++;
        detail::g_stats.storage_usage_v2++;
    }
    detail::trace(std::wstring(L"ipc storage_usage_v2 ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
// OP_STORAGE_USAGE_V2 (extended form): supports LocalRoot, StorageConfig,
// ServerApi (with transient bearer token wiped immediately), and ResticRepo.
inline bool storage_usage_v2_json(
    StorageUsageKind kind,
    std::wstring const& root,
    std::wstring const& storage,
    std::wstring const& state,
    std::wstring const& serverUrl,
    std::wstring const& resticRepo,
    std::wstring transientSecret,
    std::string& outJson,
    std::wstring& errorOut,
    DWORD timeoutMs=20000,
    uint8_t nativeSecurityMask=0xff){
    struct WStringWipe{
        std::wstring& s;
        ~WStringWipe(){detail::wipe_wstring(s);}
    } secretWipe{transientSecret};
    outJson.clear();errorOut.clear();
    auto started=detail::now_ms();
    std::vector<uint8_t> payload;
    struct BytesWipe{
        std::vector<uint8_t>& b;
        ~BytesWipe(){detail::wipe_bytes(b);}
    } payloadWipe{payload};
    std::string secretUtf8=detail::wide_to_utf8(transientSecret);
    struct StrWipe{
        std::string& s;
        ~StrWipe(){detail::wipe_string(s);}
    } secretUtf8Wipe{secretUtf8};
    detail::wipe_wstring(transientSecret);

    if(!detail::append_str_utf8(payload,detail::wide_to_utf8(root),MAX_PATH_BYTES)||
       !detail::append_str_utf8(payload,detail::wide_to_utf8(storage),MAX_PATH_BYTES)||
       !detail::append_str_utf8(payload,detail::wide_to_utf8(state),MAX_PATH_BYTES)){
        errorOut=L"invalid storage_usage_v2 path parameters";
        return false;
    }
    payload.push_back(static_cast<uint8_t>(kind));
    if(!detail::append_str_utf8(payload,detail::wide_to_utf8(serverUrl),MAX_PATH_BYTES)||
       !detail::append_str_utf8(payload,detail::wide_to_utf8(resticRepo),MAX_PATH_BYTES)||
       !detail::append_str_utf8(payload,secretUtf8,MAX_STRING_BYTES)||
       payload.size()>MAX_REQUEST_PAYLOAD){
        errorOut=L"invalid storage_usage_v2 extended parameters";
        return false;
    }
    detail::wipe_string(secretUtf8);
    if(nativeSecurityMask!=0xff){
        if(nativeSecurityMask>0x0f||
            (kind!=StorageUsageKind::ServerApi&&!(kind==StorageUsageKind::Auto&&!serverUrl.empty()))||
            payload.size()>=MAX_REQUEST_PAYLOAD){
            errorOut=L"invalid storage_usage_v2 Native connection security";
            return false;
        }
        payload.push_back(nativeSecurityMask);
    }

    std::vector<uint8_t> response;
    bool ok=detail::call_concurrent(OP_STORAGE_USAGE_V2,payload,response,errorOut,timeoutMs);
    detail::wipe_bytes(payload);
    if(ok){
        outJson.assign(reinterpret_cast<const char*>(response.data()),response.size());
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        detail::g_stats.binary_ok++;
        detail::g_stats.storage_usage_v2++;
    }
    detail::trace(std::wstring(L"ipc storage_usage_v2_ext ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
// OP_PROCESSOR_POLICY: ordinary workspace processor-policy JSON RPC over Channel B.
inline bool processor_policy_json(
    std::string const& requestJsonUtf8,
    std::string& responseJsonUtf8,
    std::wstring& errorOut,
    DWORD timeoutMs=20000,std::atomic<bool> const* cancel=nullptr){
    responseJsonUtf8.clear();errorOut.clear();
    if(requestJsonUtf8.empty()||requestJsonUtf8.size()>MAX_REQUEST_PAYLOAD){
        errorOut=L"invalid processor_policy request size";
        return false;
    }
    auto started=detail::now_ms();
    std::vector<uint8_t> payload(requestJsonUtf8.begin(),requestJsonUtf8.end());
    std::vector<uint8_t> response;
    bool ok=detail::call_concurrent(OP_PROCESSOR_POLICY,payload,response,errorOut,timeoutMs,cancel);
    if(ok){
        responseJsonUtf8.assign(reinterpret_cast<const char*>(response.data()),response.size());
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        detail::g_stats.binary_ok++;
        detail::g_stats.processor_policy++;
    }
    detail::trace(std::wstring(L"ipc processor_policy ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
// OP_WPS_INSPECT: WPS folder/space inspect JSON RPC over Channel B.
inline bool wps_inspect_json(
    std::string const& requestJsonUtf8,
    std::string& responseJsonUtf8,
    std::wstring& errorOut,
    DWORD timeoutMs=30000){
    responseJsonUtf8.clear();errorOut.clear();
    if(requestJsonUtf8.empty()||requestJsonUtf8.size()>MAX_REQUEST_PAYLOAD){
        errorOut=L"invalid wps_inspect request size";
        return false;
    }
    auto started=detail::now_ms();
    std::vector<uint8_t> payload(requestJsonUtf8.begin(),requestJsonUtf8.end());
    std::vector<uint8_t> response;
    bool ok=detail::call_concurrent(OP_WPS_INSPECT,payload,response,errorOut,timeoutMs);
    if(ok){
        responseJsonUtf8.assign(reinterpret_cast<const char*>(response.data()),response.size());
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        detail::g_stats.binary_ok++;
        detail::g_stats.wps_inspect++;
    }
    detail::trace(std::wstring(L"ipc wps_inspect ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
inline bool wps_inspect(
    std::wstring const& storagePath,
    std::wstring const& stateDir,
    std::string& responseJsonUtf8,
    std::wstring& errorOut,
    int64_t parentGroup=-1,
    int64_t parentId=-1,
    std::wstring const& parentPath={},
    uint32_t maxDepth=8,
    uint32_t maxNodes=2000,
    DWORD timeoutMs=30000){
    std::string req="{\"storage\":\""+detail::json_escape_utf8(detail::wide_to_utf8(storagePath))+"\"";
    if(!stateDir.empty())req+=",\"state\":\""+detail::json_escape_utf8(detail::wide_to_utf8(stateDir))+"\"";
    req+=",\"max_depth\":"+std::to_string(maxDepth)+",\"max_nodes\":"+std::to_string(maxNodes);
    if(parentGroup>=0)req+=",\"parent_group\":"+std::to_string(parentGroup);
    if(parentId>=0)req+=",\"parent_id\":"+std::to_string(parentId);
    if(!parentPath.empty())req+=",\"parent_path\":\""+detail::json_escape_utf8(detail::wide_to_utf8(parentPath))+"\"";
    req.push_back('}');
    return wps_inspect_json(req,responseJsonUtf8,errorOut,timeoutMs);
}
// OP_CLI_JSON_RPC: allowlisted structured RPC dispatch over Channel B.
inline bool cli_json_rpc(
    std::string const& requestJsonUtf8,
    std::string& responseJsonUtf8,
    std::wstring& errorOut,
    DWORD timeoutMs=30000){
    responseJsonUtf8.clear();errorOut.clear();
    if(requestJsonUtf8.empty()||requestJsonUtf8.size()>MAX_REQUEST_PAYLOAD){
        errorOut=L"invalid cli_json_rpc request size";
        return false;
    }
    auto started=detail::now_ms();
    std::vector<uint8_t> payload(requestJsonUtf8.begin(),requestJsonUtf8.end());
    std::vector<uint8_t> response;
    bool ok=detail::call_concurrent(OP_CLI_JSON_RPC,payload,response,errorOut,timeoutMs);
    if(ok){
        responseJsonUtf8.assign(reinterpret_cast<const char*>(response.data()),response.size());
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        detail::g_stats.binary_ok++;
        detail::g_stats.cli_json_rpc++;
    }
    detail::trace(std::wstring(L"ipc cli_json_rpc ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
inline bool cli_json_rpc_secret(
    std::string requestJsonUtf8,
    std::string& responseJsonUtf8,
    std::wstring& errorOut,
    DWORD timeoutMs=30000){
    struct StrWipe{
        std::string& s;
        ~StrWipe(){detail::wipe_string(s);}
    } reqWipe{requestJsonUtf8};
    responseJsonUtf8.clear();errorOut.clear();
    if(requestJsonUtf8.empty()||requestJsonUtf8.size()>MAX_REQUEST_PAYLOAD){
        errorOut=L"invalid cli_json_rpc request size";
        return false;
    }
    auto started=detail::now_ms();
    std::vector<uint8_t> payload(requestJsonUtf8.begin(),requestJsonUtf8.end());
    struct BytesWipe{
        std::vector<uint8_t>& b;
        ~BytesWipe(){detail::wipe_bytes(b);}
    } payloadWipe{payload};
    detail::wipe_string(requestJsonUtf8);
    std::vector<uint8_t> response;
    bool ok=detail::call_concurrent(OP_CLI_JSON_RPC,payload,response,errorOut,timeoutMs);
    detail::wipe_bytes(payload);
    if(ok){
        responseJsonUtf8.assign(reinterpret_cast<const char*>(response.data()),response.size());
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        detail::g_stats.binary_ok++;
        detail::g_stats.cli_json_rpc++;
    }
    detail::trace(std::wstring(L"ipc cli_json_rpc_secret ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}

// A JSON fallback must share the same admission boundary as typed IPC.
// The retirement command uses its own bounded process wrapper, never this gate.
class external_command_gate{
    bool acquired_=false;
public:
    external_command_gate(){std::lock_guard<std::mutex> guard(detail::g_mutex);if(!detail::g_retirement_quiesced){++detail::g_external_commands;acquired_=true;}}
    ~external_command_gate(){if(acquired_){std::lock_guard<std::mutex> guard(detail::g_mutex);--detail::g_external_commands;}}
    external_command_gate(external_command_gate const&)=delete;external_command_gate& operator=(external_command_gate const&)=delete;
    explicit operator bool()const noexcept{return acquired_;}
};
enum class retirement_quiesce_result{ready,busy,uncertain};
inline retirement_quiesce_result quiesce_for_retirement(){
    using namespace detail;
    std::lock_guard<std::mutex> fastGuard(g_fast_mutex);
    std::lock_guard<std::mutex> guard(g_mutex);
    if(g_retirement_quiesced){update_retirement_waiting_locked();return retirement_quiesce_result::uncertain;}
    if(g_external_commands||g_inflight_aux)return retirement_quiesce_result::busy;
    g_retirement_quiesced=true;
    g_retirement_waiting.store(true,std::memory_order_release);
    struct WaitingSync{~WaitingSync(){update_retirement_waiting_locked();}} sync;
    close_aux_pool_locked();
    if(!g_process){
        if(g_pipe!=INVALID_HANDLE_VALUE||g_retirement_io)return retirement_quiesce_result::uncertain;
        return retirement_quiesce_result::ready;
    }
    auto initial=WaitForSingleObject(g_process,0);
    if(initial==WAIT_OBJECT_0){DWORD exit=1;if(!GetExitCodeProcess(g_process,&exit)||exit||g_retirement_io)return retirement_quiesce_result::uncertain;close_retirement_transport_locked();return retirement_quiesce_result::ready;}
    if(initial!=WAIT_TIMEOUT||g_retirement_io)return retirement_quiesce_result::uncertain;
    if(g_pipe==INVALID_HANDLE_VALUE&&!g_pipe_name.empty()){
        g_pipe=CreateFileW(g_pipe_name.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,nullptr);
        if(g_pipe!=INVALID_HANDLE_VALUE)g_fast_gen=g_server_gen;
    }
    if(g_pipe==INVALID_HANDLE_VALUE)return retirement_quiesce_result::uncertain;
    ULONG server=0;if(!GetNamedPipeServerProcessId(g_pipe,&server)||server!=GetProcessId(g_process))return retirement_quiesce_result::uncertain;
    uint8_t request[HEADER_LEN]={'C','S','I','P',PROTOCOL_VERSION,OP_QUIT,0,0,0,0,0,0},reply[HEADER_LEN]{};
    if(!retirement_exact_io_locked(true,request,HEADER_LEN,1000)||!retirement_exact_io_locked(false,reply,HEADER_LEN,2000))return retirement_quiesce_result::uncertain;
    const uint8_t expected[HEADER_LEN]={'C','S','R','P',PROTOCOL_VERSION,STATUS_OK,OP_QUIT,0,0,0,0,0};
    if(memcmp(reply,expected,HEADER_LEN)!=0)return retirement_quiesce_result::uncertain;
    CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;g_fast_gen=0;
    if(WaitForSingleObject(g_process,5000)!=WAIT_OBJECT_0)return retirement_quiesce_result::uncertain;
    DWORD exit=1;if(!GetExitCodeProcess(g_process,&exit)||exit)return retirement_quiesce_result::uncertain;
    close_retirement_transport_locked();trace(L"ipc retirement quiesced naturally");return retirement_quiesce_result::ready;
}
inline bool resume_after_active_readback(bool* failedPriorProcess=nullptr){
    using namespace detail;
    std::lock_guard<std::mutex> fastGuard(g_fast_mutex);
    std::lock_guard<std::mutex> guard(g_mutex);
    struct WaitingSync{~WaitingSync(){update_retirement_waiting_locked();}} sync;
    if(failedPriorProcess)*failedPriorProcess=false;if(!g_retirement_quiesced)return true;
    if(!reap_retirement_io_locked())return false;
    if(g_process){
        if(WaitForSingleObject(g_process,0)!=WAIT_OBJECT_0)return false;
        DWORD exit=0;if(!GetExitCodeProcess(g_process,&exit))return false;
        if(failedPriorProcess)*failedPriorProcess=exit!=0; // active readback, not a clean quiesce claim
    }
    close_retirement_transport_locked();g_retirement_quiesced=false;return true;
}
inline bool retirement_waiting(){
    using namespace detail;
    if(!g_retirement_waiting.load(std::memory_order_acquire))return false;
    std::unique_lock<std::mutex> guard(g_mutex,std::try_to_lock);
    if(!guard.owns_lock())return true;
    update_retirement_waiting_locked();
    return g_retirement_waiting.load(std::memory_order_acquire);
}
inline void shutdown(){
    using namespace detail;
    std::lock_guard<std::mutex> fastGuard(g_fast_mutex);
    std::lock_guard<std::mutex> guard(g_mutex);
    if(g_retirement_quiesced){
        // Retirement callers hold the close fence while a live process or
        // outstanding I/O exists; never fall into the ordinary force path.
        struct WaitingSync{~WaitingSync(){update_retirement_waiting_locked();}} sync;
        if(!reap_retirement_io_locked()||(g_process&&WaitForSingleObject(g_process,0)!=WAIT_OBJECT_0))return;
        close_retirement_transport_locked();g_job=nullptr;return;
    }
    close_aux_pool_locked();
    if(g_process&&g_pipe==INVALID_HANDLE_VALUE&&!g_pipe_name.empty()){
        g_pipe=CreateFileW(g_pipe_name.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,nullptr);
    }
    if(g_pipe!=INVALID_HANDLE_VALUE){
        if(!g_event)g_event=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(g_event){
            std::vector<uint8_t> frame;
            frame.insert(frame.end(),{'C','S','I','P',PROTOCOL_VERSION,OP_QUIT,0,0,0,0,0,0});
            if(write_all_handle(g_pipe,g_event,frame.data(),frame.size(),500)){
                uint8_t header[HEADER_LEN]{};
                (void)read_exact_handle(g_pipe,g_event,header,HEADER_LEN,500);
            }
        }
        CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;g_fast_gen=0;
    }
    if(g_process){
        if(WaitForSingleObject(g_process,900)==WAIT_TIMEOUT){TerminateProcess(g_process,1);WaitForSingleObject(g_process,500);}
        CloseHandle(g_process);g_process=nullptr;
    }
    if(g_event){CloseHandle(g_event);g_event=nullptr;}
    if(!g_pipe_name.empty())trace(L"ipc shutdown");
    g_pipe_name.clear();g_job=nullptr;
}
// Startup only, before launching UI workers. Shell path lookup may already
// have started a helper under the default profile before selecting the owner.
inline bool bind_startup_profile(std::wstring const& profile){
    if(profile.empty()||profile.size()>64||profile.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")!=std::wstring::npos)return false;
    {
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        if(profile==detail::g_workspace_profile)return true;
        if(detail::g_retirement_quiesced||detail::g_inflight_aux||detail::g_job)return false;
    }
    if(server_pid())shutdown();
    std::lock_guard<std::mutex> guard(detail::g_mutex);
    if(detail::g_process||detail::g_retirement_quiesced)return false;
    detail::g_workspace_profile=profile;
    return true;
}
} // namespace desktop_ipc

#endif // CLOUDSYNC_DESKTOP_IPC_H
