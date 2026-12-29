// Persistent read-only desktop <-> cloudsync.exe IPC over a per-launch Windows
// named pipe.  Binary protocol only: no JSON is parsed on this path.  See
// docs/desktop-ipc.md for the versioned wire contract.
//
// The CLI JSON contract is unchanged and remains the fallback: callers first
// try the typed `desktop_ipc::...` functions below and, on any transport or
// decode failure, fall back to `run_agent` (which spawns cloudsync.exe) plus
// the existing JSON parser.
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
    std::wstring profile,root,state,mode,rootId,stateId,relative,repositoryPath,error;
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
constexpr uint8_t OP_MOUNT_STATUS=1,OP_SHELL_LOOKUP=2,OP_STORAGE_USAGE=3,OP_QUIT=4;
constexpr uint8_t STATUS_OK=0,STATUS_ERROR=1,STATUS_UNKNOWN_OP=2,STATUS_BAD_REQUEST=3;

struct Stats{
    uint64_t binary_ok=0,mount_status=0,shell_lookup=0,storage_usage=0;
    uint64_t server_starts=0,reconnects=0,fallbacks=0,transport_errors=0,server_errors=0;
};

namespace detail {
inline std::mutex g_mutex;
inline HANDLE g_job=nullptr;
inline HANDLE g_pipe=INVALID_HANDLE_VALUE;
inline HANDLE g_process=nullptr;
inline HANDLE g_event=nullptr;
inline std::wstring g_pipe_name;
inline Stats g_stats;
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
inline bool reap_retirement_io_locked(){
    if(!g_retirement_io)return true;
    if(WaitForSingleObject(g_retirement_io->event,0)!=WAIT_OBJECT_0)return false;
    DWORD ignored=0;(void)GetOverlappedResult(g_pipe,&g_retirement_io->ov,&ignored,FALSE);
    delete g_retirement_io;g_retirement_io=nullptr;return true;
}
inline bool retirement_exact_io_locked(bool writing,uint8_t* bytes,size_t length,DWORD timeout_ms){
    if(g_retirement_io||g_pipe==INVALID_HANDLE_VALUE||length!=HEADER_LEN)return false;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(timeout_ms);size_t offset=0;
    while(offset<length){
        auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();if(remaining<=0)return false;
        auto io=new(std::nothrow) retirement_io;if(!io)return false;
        io->event=CreateEventW(nullptr,TRUE,FALSE,nullptr);if(!io->event){delete io;return false;}io->ov.hEvent=io->event;g_retirement_io=io;
        auto size=static_cast<DWORD>(length-offset);if(writing)memcpy(io->bytes,bytes+offset,size);
        DWORD transferred=0;BOOL done=writing?WriteFile(g_pipe,io->bytes,size,&transferred,&io->ov):ReadFile(g_pipe,io->bytes,size,&transferred,&io->ov);
        if(!done&&GetLastError()==ERROR_IO_PENDING){
            if(WaitForSingleObject(io->event,static_cast<DWORD>(remaining))!=WAIT_OBJECT_0){
                (void)CancelIoEx(g_pipe,&io->ov);
                if(WaitForSingleObject(io->event,100)==WAIT_OBJECT_0){DWORD ignored=0;(void)GetOverlappedResult(g_pipe,&io->ov,&ignored,FALSE);delete io;g_retirement_io=nullptr;}
                // Otherwise retain the request/event/buffer and the same pipe
                // handle; no reconnect or process termination follows.
                return false;
            }
            done=GetOverlappedResult(g_pipe,&io->ov,&transferred,FALSE);
        }
        if(done&&transferred&&transferred<=size&&!writing)memcpy(bytes+offset,io->bytes,transferred);
        delete io;g_retirement_io=nullptr;
        if(!done||!transferred||transferred>size)return false;offset+=transferred;
    }
    return true;
}
inline void close_retirement_transport_locked(){
    // Caller has proved no retained request and no live process.
    if(g_pipe!=INVALID_HANDLE_VALUE){CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;}
    if(g_process){CloseHandle(g_process);g_process=nullptr;}
    if(g_event){CloseHandle(g_event);g_event=nullptr;}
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
// The IPC server never needs credentials.  Drop token/password variables
// inherited from the desktop shell so they cannot be read by the read-only
// helper or accidentally forwarded.
inline std::vector<wchar_t> sanitized_environment(){
    std::vector<std::wstring> entries;
    LPWCH block=GetEnvironmentStringsW();
    // Never return an empty vector: CreateProcess would inherit the entire
    // parent environment. An explicit double-NUL block fails closed instead.
    if(!block)return {L'\0',L'\0'};
    for(const wchar_t* p=block;*p;p+=wcslen(p)+1){
        std::wstring entry(p);auto eq=entry.find(L'=');
        if(eq!=std::wstring::npos){
            auto name=entry.substr(0,eq);
            if(_wcsicmp(name.c_str(),L"CLOUDSYNC_TOKEN")==0||_wcsicmp(name.c_str(),L"RESTIC_PASSWORD")==0||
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
    FreeEnvironmentStringsW(block);
    std::sort(entries.begin(),entries.end(),[](std::wstring const& a,std::wstring const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    std::vector<wchar_t> out;
    for(auto& entry:entries){out.insert(out.end(),entry.begin(),entry.end());out.push_back(0);if(!entry.empty())SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));}
    if(out.empty())out.push_back(0);out.push_back(0);
    return out;
}
inline bool write_all_locked(const uint8_t* data,size_t len,DWORD timeout_ms){
    size_t offset=0;
    while(offset<len){
        OVERLAPPED ov{};ov.hEvent=g_event;ResetEvent(g_event);
        DWORD chunk=static_cast<DWORD>(std::min<size_t>(len-offset,1u<<20));DWORD written=0;
        BOOL ok=WriteFile(g_pipe,data+offset,chunk,&written,&ov);
        if(!ok){
            DWORD error=GetLastError();
            if(error!=ERROR_IO_PENDING)return false;
            DWORD wait=WaitForSingleObject(g_event,timeout_ms);
            if(wait!=WAIT_OBJECT_0){CancelIoEx(g_pipe,&ov);DWORD ignored=0;(void)GetOverlappedResult(g_pipe,&ov,&ignored,TRUE);return false;}
            if(!GetOverlappedResult(g_pipe,&ov,&written,FALSE))return false;
        }
        if(!written)return false;
        offset+=written;
    }
    return true;
}
inline bool read_exact_locked(uint8_t* data,size_t len,DWORD timeout_ms){
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(timeout_ms);
    size_t offset=0;
    while(offset<len){
        OVERLAPPED ov{};ov.hEvent=g_event;ResetEvent(g_event);
        DWORD chunk=static_cast<DWORD>(std::min<size_t>(len-offset,1u<<20));DWORD got=0;
        BOOL ok=ReadFile(g_pipe,data+offset,chunk,&got,&ov);
        if(!ok){
            DWORD error=GetLastError();
            if(error!=ERROR_IO_PENDING)return false;
            auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
            if(remaining<=0){CancelIoEx(g_pipe,&ov);DWORD ignored=0;(void)GetOverlappedResult(g_pipe,&ov,&ignored,TRUE);return false;}
            DWORD wait=WaitForSingleObject(g_event,static_cast<DWORD>(remaining));
            if(wait!=WAIT_OBJECT_0){CancelIoEx(g_pipe,&ov);DWORD ignored=0;(void)GetOverlappedResult(g_pipe,&ov,&ignored,TRUE);return false;}
            if(!GetOverlappedResult(g_pipe,&ov,&got,FALSE))return false;
        }
        if(!got)return false;
        offset+=got;
    }
    return true;
}
inline bool ensure_connected_locked(std::wstring& error){
    if(g_pipe!=INVALID_HANDLE_VALUE)return true;
    if(!g_event){g_event=CreateEventW(nullptr,TRUE,FALSE,nullptr);if(!g_event){error=L"cannot create IPC event";return false;}}
    if(g_pipe_name.empty())g_pipe_name=make_pipe_name();
    auto started=std::chrono::steady_clock::now();
    if(!g_process){
        auto exe=server_executable();
        if(GetFileAttributesW(exe.c_str())==INVALID_FILE_ATTRIBUTES){error=L"cloudsync.exe is not available for desktop IPC";return false;}
        std::wstring cmd=L"\""+exe+L"\" ipc-server --pipe \""+g_pipe_name+L"\"";
        auto env=sanitized_environment();
        STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
        BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.empty()?nullptr:env.data(),nullptr,&si,&pi);
        if(!ok){error=L"cannot start the desktop IPC server";return false;}
        CloseHandle(pi.hThread);g_process=pi.hProcess;g_stats.server_starts++;
        if(g_job)AssignProcessToJobObject(g_job,g_process);
    }
    for(;;){
        HANDLE pipe=CreateFileW(g_pipe_name.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,nullptr);
        if(pipe!=INVALID_HANDLE_VALUE){g_pipe=pipe;return true;}
        if(g_process&&WaitForSingleObject(g_process,0)==WAIT_OBJECT_0){error=L"desktop IPC server exited before connecting";return false;}
        if(std::chrono::steady_clock::now()-started>std::chrono::milliseconds(3500)){error=L"desktop IPC server did not become ready";return false;}
        Sleep(10);
    }
}
inline void reset_locked(){
    if(g_pipe!=INVALID_HANDLE_VALUE){CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;g_stats.reconnects++;}
    if(g_process){
        if(WaitForSingleObject(g_process,100)==WAIT_TIMEOUT){TerminateProcess(g_process,1);WaitForSingleObject(g_process,500);}
        CloseHandle(g_process);g_process=nullptr;
    }
    g_pipe_name.clear();
}
enum class Rpc{Ok,ServerError,Transport};
inline Rpc rpc_once_locked(uint8_t op,const std::vector<uint8_t>& payload,std::vector<uint8_t>& response,std::wstring& error,DWORD timeout_ms){
    if(!ensure_connected_locked(error))return Rpc::Transport;
    std::vector<uint8_t> frame;frame.reserve(HEADER_LEN+payload.size());
    frame.insert(frame.end(),{'C','S','I','P',PROTOCOL_VERSION,op,0,0});
    uint32_t length=static_cast<uint32_t>(payload.size());
    for(int i=0;i<4;++i)frame.push_back(static_cast<uint8_t>(length>>(8*i)));
    frame.insert(frame.end(),payload.begin(),payload.end());
    if(!write_all_locked(frame.data(),frame.size(),2500)){error=L"IPC request write failed";return Rpc::Transport;}
    uint8_t header[HEADER_LEN]{};
    if(!read_exact_locked(header,HEADER_LEN,timeout_ms)){error=L"IPC response timed out or disconnected";return Rpc::Transport;}
    if(memcmp(header,"CSRP",4)!=0||header[4]!=PROTOCOL_VERSION||header[7]!=0){error=L"IPC response header is invalid";return Rpc::Transport;}
    uint8_t status=header[5];if(header[6]!=op){error=L"IPC response operation mismatch";return Rpc::Transport;}
    uint32_t response_length=0;for(int i=0;i<4;++i)response_length|=static_cast<uint32_t>(header[8+i])<<(8*i);
    if(response_length>MAX_RESPONSE_PAYLOAD){error=L"IPC response is too large";return Rpc::Transport;}
    response.resize(response_length);
    if(response_length&&!read_exact_locked(response.data(),response_length,timeout_ms)){error=L"IPC response payload was truncated";return Rpc::Transport;}
    if(status!=STATUS_OK){
        std::wstring message;
        if(!utf8_to_wide(std::string(reinterpret_cast<const char*>(response.data()),response.size()),message)||message.empty())message=L"CloudSync command failed";
        error=message;
        return status==STATUS_ERROR?Rpc::ServerError:Rpc::Transport;
    }
    return Rpc::Ok;
}
inline bool call(uint8_t op,const std::vector<uint8_t>& payload,std::vector<uint8_t>& response,std::wstring& error,DWORD timeout_ms){
    std::lock_guard<std::mutex> guard(g_mutex);if(g_retirement_quiesced){error=L"Workspace retirement has paused desktop IPC";return false;}
    for(int attempt=0;attempt<2;++attempt){
        response.clear();
        Rpc result=rpc_once_locked(op,payload,response,error,timeout_ms);
        if(result==Rpc::Ok)return true;
        if(result==Rpc::ServerError){g_stats.server_errors++;return false;}
        reset_locked();
        if(attempt==1)g_stats.transport_errors++;
    }
    return false;
}
inline bool path_payload(std::wstring const& path,std::vector<uint8_t>& payload){
    auto utf8=wide_to_utf8(path);
    if(utf8.empty()||utf8.size()>MAX_PATH_BYTES||utf8.find('\0')!=std::string::npos)return false;
    payload.clear();uint32_t length=static_cast<uint32_t>(utf8.size());
    for(int i=0;i<4;++i)payload.push_back(static_cast<uint8_t>(length>>(8*i)));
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
    bool ok=detail::call(OP_MOUNT_STATUS,{},response,error,3000);
    if(ok)ok=detail::decode_mount_status(response,out);
    {
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        if(ok){detail::g_stats.binary_ok++;detail::g_stats.mount_status++;}
        else if(!error.empty())out.error=error;
    }
    detail::trace(std::wstring(L"ipc mount_status ")+(ok?L"hit":L"miss")+L" " +std::to_wstring(detail::now_ms()-started)+L"ms");
    return ok;
}
inline bool storage_usage_root(std::wstring const& root,CapacityInfo& out){
    out=CapacityInfo{};
    auto started=detail::now_ms();std::vector<uint8_t> payload;std::wstring error;
    if(!detail::path_payload(root,payload))return false;
    std::vector<uint8_t> response;
    bool ok=detail::call(OP_STORAGE_USAGE,payload,response,error,12000);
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
    bool ok=detail::call(OP_SHELL_LOOKUP,payload,response,error,4000);
    if(ok)ok=detail::decode_shell_selection(response,out);
    {
        std::lock_guard<std::mutex> guard(detail::g_mutex);
        if(ok){detail::g_stats.binary_ok++;detail::g_stats.shell_lookup++;}
        else if(!error.empty())out.error=error;
    }
    detail::trace(std::wstring(L"ipc shell_lookup ")+(ok?L"hit":L"miss")+L" "+std::to_wstring(detail::now_ms()-started)+L"ms");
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
    using namespace detail;std::lock_guard<std::mutex> guard(g_mutex);
    if(g_retirement_quiesced){update_retirement_waiting_locked();return retirement_quiesce_result::uncertain;}
    if(g_external_commands)return retirement_quiesce_result::busy;
    g_retirement_quiesced=true;
    g_retirement_waiting.store(true,std::memory_order_release);
    struct WaitingSync{~WaitingSync(){update_retirement_waiting_locked();}} sync;
    if(!g_process){
        if(g_pipe!=INVALID_HANDLE_VALUE||g_retirement_io)return retirement_quiesce_result::uncertain;
        return retirement_quiesce_result::ready;
    }
    auto initial=WaitForSingleObject(g_process,0);
    if(initial==WAIT_OBJECT_0){DWORD exit=1;if(!GetExitCodeProcess(g_process,&exit)||exit||g_retirement_io)return retirement_quiesce_result::uncertain;close_retirement_transport_locked();return retirement_quiesce_result::ready;}
    if(initial!=WAIT_TIMEOUT||g_pipe==INVALID_HANDLE_VALUE||g_retirement_io)return retirement_quiesce_result::uncertain;
    ULONG server=0;if(!GetNamedPipeServerProcessId(g_pipe,&server)||server!=GetProcessId(g_process))return retirement_quiesce_result::uncertain;
    uint8_t request[HEADER_LEN]={'C','S','I','P',PROTOCOL_VERSION,OP_QUIT,0,0,0,0,0,0},reply[HEADER_LEN]{};
    if(!retirement_exact_io_locked(true,request,HEADER_LEN,1000)||!retirement_exact_io_locked(false,reply,HEADER_LEN,2000))return retirement_quiesce_result::uncertain;
    const uint8_t expected[HEADER_LEN]={'C','S','R','P',PROTOCOL_VERSION,STATUS_OK,OP_QUIT,0,0,0,0,0};
    if(memcmp(reply,expected,HEADER_LEN)!=0)return retirement_quiesce_result::uncertain;
    CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;
    if(WaitForSingleObject(g_process,5000)!=WAIT_OBJECT_0)return retirement_quiesce_result::uncertain;
    DWORD exit=1;if(!GetExitCodeProcess(g_process,&exit)||exit)return retirement_quiesce_result::uncertain;
    close_retirement_transport_locked();trace(L"ipc retirement quiesced naturally");return retirement_quiesce_result::ready;
}
inline bool resume_after_active_readback(bool* failedPriorProcess=nullptr){
    using namespace detail;std::lock_guard<std::mutex> guard(g_mutex);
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
    std::lock_guard<std::mutex> guard(g_mutex);
    if(g_retirement_quiesced){
        // Retirement callers hold the close fence while a live process or
        // outstanding I/O exists; never fall into the ordinary force path.
        struct WaitingSync{~WaitingSync(){update_retirement_waiting_locked();}} sync;
        if(!reap_retirement_io_locked()||(g_process&&WaitForSingleObject(g_process,0)!=WAIT_OBJECT_0))return;
        close_retirement_transport_locked();g_job=nullptr;return;
    }
    if(g_pipe!=INVALID_HANDLE_VALUE&&g_event){
        std::vector<uint8_t> frame;
        frame.insert(frame.end(),{'C','S','I','P',PROTOCOL_VERSION,OP_QUIT,0,0,0,0,0,0});
        if(write_all_locked(frame.data(),frame.size(),500)){
            uint8_t header[HEADER_LEN]{};
            (void)read_exact_locked(header,HEADER_LEN,500);
        }
        CloseHandle(g_pipe);g_pipe=INVALID_HANDLE_VALUE;
    }
    if(g_process){
        if(WaitForSingleObject(g_process,900)==WAIT_TIMEOUT){TerminateProcess(g_process,1);WaitForSingleObject(g_process,500);}
        CloseHandle(g_process);g_process=nullptr;
    }
    if(g_event){CloseHandle(g_event);g_event=nullptr;}
    if(!g_pipe_name.empty())trace(L"ipc shutdown");
    g_pipe_name.clear();g_job=nullptr;
}
} // namespace desktop_ipc

#endif // CLOUDSYNC_DESKTOP_IPC_H
