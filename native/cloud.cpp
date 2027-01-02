#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <cfapi.h>
#include "joint_registration.h"
#include <shlobj.h>
#include <tlhelp32.h>
#include <winioctl.h>
#pragma comment(lib,"shell32.lib")
#include <cstddef>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>
#include <string>
#include <string_view>
#include <cstdio>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include "hydration_admission.h"
#include "shell_hydration_folder_meter.h"
#include "workspace_retirement_idle.h"
#include "search_scope_readiness.h"
extern "C" int32_t cs_shell_register_with_outcome(const wchar_t*,const uint8_t*,uint32_t,int32_t,int32_t*,int32_t*);
extern "C" int32_t cs_shell_registered(const wchar_t*);
extern "C" int32_t cs_shell_unregister(const wchar_t*);
extern "C" void cs_shell_progress_reset_root(const wchar_t*) noexcept;
extern "C" int32_t cs_shell_transfer_progress(const wchar_t*,uint64_t,uint64_t,int);
extern "C" int32_t cs_shell_read_transfer_progress(const wchar_t*,uint64_t*,uint64_t*,int32_t*);
extern "C" void* cs_begin_directory_transfer(const wchar_t*,int64_t*,uint64_t,uint64_t,uint64_t);
extern "C" void cs_end_directory_read(void*,int64_t);
extern "C" int32_t cs_shell_verify_and_repair_sync_root(const wchar_t*,int32_t,int32_t,int32_t*);
extern "C" void cs_shell_notify_sync_root_tree(const wchar_t*);
extern "C" int32_t cs_root_owned(const wchar_t*);
extern "C" void cs_shell_record_notification(int32_t is_dir_refresh);
extern "C" int32_t cs_shell_hydration_index_cleanup(const wchar_t*);

namespace {
struct Handle {
    HANDLE value=INVALID_HANDLE_VALUE;
    Handle()=default;
    explicit Handle(HANDLE h) noexcept : value(h){}
    ~Handle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    Handle(Handle&& other) noexcept : value(other.value){other.value=INVALID_HANDLE_VALUE;}
    Handle& operator=(Handle&& other) noexcept {
        if(this!=&other){
            if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);
            value=other.value;
            other.value=INVALID_HANDLE_VALUE;
        }
        return *this;
    }
    operator HANDLE()const{return value;}
    explicit operator bool()const{return value!=INVALID_HANDLE_VALUE;}
};
Handle open(const wchar_t* p,DWORD access,DWORD share){
    return Handle(CreateFileW(p,access,share,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
}
constexpr DWORD sharing=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
// For changing the label or state of a file, not for reading it. On Windows 11
// build 26300 any open with read access downloads an online-only file completely,
// even if nothing is read. Other versions of Windows are not measured.
constexpr DWORD relabel=GENERIC_WRITE|FILE_READ_ATTRIBUTES;
struct UsnVolume{
    HANDLE value=INVALID_HANDLE_VALUE;
    DWORD control=FSCTL_READ_USN_JOURNAL;
    bool legacy=false;
    ~UsnVolume(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
HRESULT read_usn(UsnVolume& volume,uint64_t journal,int64_t start,void* buffer,DWORD capacity,DWORD* used){
    READ_USN_JOURNAL_DATA_V1 input{};
    input.StartUsn=start;input.ReasonMask=0xffffffff;input.UsnJournalID=journal;
    input.MinMajorVersion=2;input.MaxMajorVersion=2;
    if(DeviceIoControl(volume.value,volume.control,&input,volume.legacy?sizeof(READ_USN_JOURNAL_DATA_V0):sizeof(input),buffer,capacity,used,nullptr))return S_OK;
    auto error=GetLastError();
    if(volume.control==FSCTL_READ_UNPRIVILEGED_USN_JOURNAL&&!volume.legacy&&error==ERROR_INVALID_PARAMETER){
        // Older implementations accept the V0 request. The parser validates
        // every returned record before a journal checkpoint can be saved.
        if(DeviceIoControl(volume.value,volume.control,&input,sizeof(READ_USN_JOURNAL_DATA_V0),buffer,capacity,used,nullptr)){
            volume.legacy=true;return S_OK;
        }
        error=GetLastError();
    }
    return HRESULT_FROM_WIN32(error);
}
HRESULT query_usn(UsnVolume& volume,USN_JOURNAL_DATA_V0& data){
    DWORD used=0;
    if(!DeviceIoControl(volume.value,FSCTL_QUERY_USN_JOURNAL,nullptr,0,&data,sizeof(data),&used,nullptr))
        return HRESULT_FROM_WIN32(GetLastError());
    return used>=sizeof(data)?S_OK:E_FAIL;
}
bool no_sync_root(HRESULT hr){
    return hr==HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)||hr==HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION)||hr==HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE);
}
using ReadRange=int(*)(void*,const uint8_t*,uint32_t,int64_t,uint8_t*,uint32_t,const void*);
using SubmitFetch=void(*)(void(*)(void*,int32_t),void*);
// Advisory only. This callback enqueues into a bounded in-process mailbox.
using CacheProgress=uint64_t(*)(const uint8_t*,uint32_t,uint32_t,uint64_t,uint64_t,uint64_t);
enum CachePhase:uint32_t{FetchStart,FetchProgress,FetchComplete,FetchError,ReleaseStart,ReleaseComplete,ReleaseError};
struct DeferredFetch;
struct Context{
    CF_CONNECTION_KEY key{};
    CacheProgress progress=nullptr;
    ReadRange read=nullptr;
    SubmitFetch submit=nullptr;
    void* user=nullptr;
    std::mutex mutex;
    std::condition_variable drained;
    size_t active=0;
    std::mutex folder_meter_mutex;
    cs_hydration_folder::Meter folder_meter;
    DeferredFetch* fetches=nullptr; // intrusive list under mutex; no allocation on cancel
    // The provider's ordinary loop publishes its acknowledged pause policy.
    // New hydrate requests never wait on the loop, filesystem or read session.
    HydrationAdmission hydration_admission;
    SearchScopeTicket search_ticket;
    std::mutex search_maintenance_mutex;
    ULONGLONG next_search_retry=0;
    int32_t last_search_advice=-1;
    bool search_repair_allowed=true;
    std::wstring root_path;
    int32_t scope_capability=0;
    std::atomic<int32_t> last_status{0};
    std::mutex health_mutex;
    ULONGLONG next_health_check=0;
    bool shell_registered=false;
    int32_t last_health_outcome=-1;
};
struct CallbackActivity{
    Context& context;
    explicit CallbackActivity(Context& c):context(c){std::lock_guard<std::mutex> lock(c.mutex);++c.active;}
    ~CallbackActivity(){std::lock_guard<std::mutex> lock(context.mutex);if(--context.active==0)context.drained.notify_all();}
};
bool placeholder(HANDLE h){
    FILE_ATTRIBUTE_TAG_INFO info{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&info,sizeof info))return false;
    auto state=CfGetPlaceholderStateFromAttributeTag(info.FileAttributes,info.ReparseTag);
    return state!=CF_PLACEHOLDER_STATE_INVALID && (state&CF_PLACEHOLDER_STATE_PLACEHOLDER)!=0;
}
HRESULT info(HANDLE h,std::vector<uint8_t>& buf,CF_PLACEHOLDER_BASIC_INFO*& data){
    buf.resize(8192);DWORD used=0;
    auto hr=CfGetPlaceholderInfo(h,CF_PLACEHOLDER_INFO_BASIC,buf.data(),static_cast<DWORD>(buf.size()),&used);
    if(FAILED(hr))return hr;
    data=reinterpret_cast<CF_PLACEHOLDER_BASIC_INFO*>(buf.data());
    if(data->FileIdentityLength>4096||offsetof(CF_PLACEHOLDER_BASIC_INFO,FileIdentity)+data->FileIdentityLength>used)return E_INVALIDARG;
    return S_OK;
}
HRESULT standard_info(HANDLE h,std::vector<uint8_t>& buf,CF_PLACEHOLDER_STANDARD_INFO*& data){
    buf.resize(8192);DWORD used=0;
    auto hr=CfGetPlaceholderInfo(h,CF_PLACEHOLDER_INFO_STANDARD,buf.data(),static_cast<DWORD>(buf.size()),&used);
    if(FAILED(hr))return hr;
    if(used<offsetof(CF_PLACEHOLDER_STANDARD_INFO,FileIdentity))return E_INVALIDARG;
    data=reinterpret_cast<CF_PLACEHOLDER_STANDARD_INFO*>(buf.data());
    if(data->FileIdentityLength>4096||data->FileIdentityLength>used-offsetof(CF_PLACEHOLDER_STANDARD_INFO,FileIdentity))return E_INVALIDARG;
    return S_OK;
}
HRESULT transfer(const CF_CALLBACK_INFO* ci,int64_t off,int64_t n,const void* data,NTSTATUS status){
    CF_OPERATION_INFO op{};
    op.StructSize=sizeof(op);op.Type=CF_OPERATION_TYPE_TRANSFER_DATA;
    op.ConnectionKey=ci->ConnectionKey;op.TransferKey=ci->TransferKey;
    op.CorrelationVector=ci->CorrelationVector;op.RequestKey=ci->RequestKey;
    CF_OPERATION_PARAMETERS p{};
    p.ParamSize=static_cast<ULONG>(offsetof(CF_OPERATION_PARAMETERS,TransferData)+sizeof(p.TransferData));
    p.TransferData.Flags=CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
    p.TransferData.CompletionStatus=status;p.TransferData.Buffer=data;
    p.TransferData.Offset.QuadPart=off;p.TransferData.Length.QuadPart=n;
    return CfExecute(&op,&p);
}
// Notify after closing provider handles, otherwise an already-visible view
// may try to re-read a placeholder while it is still exclusively open.
std::wstring shell_notification_path(const wchar_t* path){
    std::wstring shellPath(path);
    if(shellPath.rfind(L"\\\\?\\UNC\\",0)==0)shellPath=L"\\\\"+shellPath.substr(8);
    else if(shellPath.rfind(L"\\\\?\\",0)==0)shellPath=shellPath.substr(4);
    return shellPath;
}
constexpr bool shell_pathw_supported(size_t length){return length>0&&length<MAX_PATH;}
constexpr std::wstring_view shell_notification_parent(std::wstring_view path){
    const auto slash=path.find_last_of(L"\\/");
    return slash!=std::wstring_view::npos&&slash>2?path.substr(0,slash):std::wstring_view{};
}
constexpr bool known_missing_shell_path(DWORD error){
    return error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND;
}
static_assert(shell_pathw_supported(MAX_PATH-1)&&!shell_pathw_supported(MAX_PATH)&&!shell_pathw_supported(MAX_PATH+1));
static_assert(!shell_pathw_supported(0));
static_assert([]{
    wchar_t path[MAX_PATH+1]{};
    path[0]=L'C';path[1]=L':';path[2]=L'\\';path[3]=L'd';path[4]=L'\\';
    for(size_t i=5;i<MAX_PATH;++i)path[i]=L'x';
    const std::wstring_view target(path,MAX_PATH);
    return !shell_pathw_supported(target.size())&&shell_pathw_supported(shell_notification_parent(target).size());
}());
static_assert(shell_notification_parent(L"C:\\dir\\item")==L"C:\\dir");
static_assert(shell_notification_parent(L"C:\\item").empty());
static_assert(shell_notification_parent(L"C:/dir/item")==L"C:/dir");
static_assert(known_missing_shell_path(ERROR_FILE_NOT_FOUND)&&known_missing_shell_path(ERROR_PATH_NOT_FOUND));
static_assert(!known_missing_shell_path(ERROR_ACCESS_DENIED)&&!known_missing_shell_path(ERROR_SUCCESS));
static_assert([]{
    wchar_t path[MAX_PATH+3]{};
    path[0]=L'C';path[1]=L':';path[2]=L'\\';
    for(size_t i=3;i<MAX_PATH;++i)path[i]=L'x';
    path[MAX_PATH]=L'\\';path[MAX_PATH+1]=L'y';
    const std::wstring_view target(path,MAX_PATH+2);
    const auto parent=shell_notification_parent(target);
    return parent.size()==MAX_PATH&&!shell_pathw_supported(parent.size())&&!shell_pathw_supported(target.size());
}());
static_assert(shell_notification_parent(L"item").empty()&&shell_notification_parent(L"").empty());
static_assert(shell_notification_parent(L"\\\\server\\share\\item")==L"\\\\server\\share");
static_assert(!known_missing_shell_path(ERROR_SHARING_VIOLATION)&&!known_missing_shell_path(ERROR_INVALID_NAME)&&!known_missing_shell_path(ERROR_FILENAME_EXCED_RANGE));
bool notify_shell_parent(const std::wstring& shellPath,bool updateDir){
    // Explorer can be displaying the parent in its parent's view, as well as
    // the changed item itself. Invalidate only a supported targeted parent;
    // avoid whole-directory re-enumeration on in-place item attribute updates.
    const auto parentView=shell_notification_parent(shellPath);
    if(parentView.empty())return true;
    if(!shell_pathw_supported(parentView.size()))return false;
    const std::wstring parent(parentView);
    SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,parent.c_str(),nullptr);
    cs_shell_record_notification(0);
    if(updateDir){
        SHChangeNotify(SHCNE_UPDATEDIR,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,parent.c_str(),nullptr);
        cs_shell_record_notification(1);
    }
    return true;
}
bool notify_shell(const wchar_t* path,bool removed=false,bool created=false){
    if(!path||!*path)return false;
    const auto shellPath=shell_notification_path(path);
    const bool itemSupported=shell_pathw_supported(shellPath.size());
    if(itemSupported){
        if(removed){
            SHChangeNotify(SHCNE_DELETE,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,shellPath.c_str(),nullptr);
            cs_shell_record_notification(0);
        }else{
            SHChangeNotify(SHCNE_ATTRIBUTES,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,shellPath.c_str(),nullptr);
            cs_shell_record_notification(0);
            SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,shellPath.c_str(),nullptr);
            cs_shell_record_notification(0);
        }
    }
    // A short parent still gets its advisory refresh for an unsupported item.
    const bool parentSupported=notify_shell_parent(shellPath,removed||created||!itemSupported);
    return itemSupported&&parentSupported;
}
struct ShellRefresh{
    const wchar_t* path;
    bool changed=false;
    bool removed=false;
    explicit ShellRefresh(const wchar_t* p):path(p){}
    ~ShellRefresh() noexcept{if(changed)try{notify_shell(path,removed);}catch(...){}}
};
void notify_created(const wchar_t* dir,const wchar_t* name){
    try{
        std::wstring path(dir);
        if(!path.empty()&&path.back()!=L'\\'&&path.back()!=L'/')path+=L'\\';
        path+=name;
        const auto display=shell_notification_path(path.c_str());
        if(shell_pathw_supported(display.size())){
            SHChangeNotify(SHCNE_CREATE,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
            cs_shell_record_notification(0);
        }
        notify_shell(path.c_str(),false,true);
    }catch(...){}
}
HRESULT acknowledge_dehydrate(const CF_CALLBACK_INFO* ci,NTSTATUS status){
    CF_OPERATION_INFO op{};
    op.StructSize=sizeof(op);op.Type=CF_OPERATION_TYPE_ACK_DEHYDRATE;
    op.ConnectionKey=ci->ConnectionKey;op.TransferKey=ci->TransferKey;
    op.CorrelationVector=ci->CorrelationVector;op.RequestKey=ci->RequestKey;
    CF_OPERATION_PARAMETERS p{};
    p.ParamSize=static_cast<ULONG>(offsetof(CF_OPERATION_PARAMETERS,AckDehydrate)+sizeof(p.AckDehydrate));
    p.AckDehydrate.Flags=CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE;
    p.AckDehydrate.CompletionStatus=status;
    p.AckDehydrate.FileIdentity=ci->FileIdentity;
    p.AckDehydrate.FileIdentityLength=ci->FileIdentityLength;
    return CfExecute(&op,&p);
}
static constexpr char local_exclusion_marker[]="CloudSync.Excluded";
static constexpr char resident_synced_prefix_v1[]="CloudSync.Resident.v1:";
static constexpr char resident_synced_prefix_v2[]="CloudSync.Resident.v2:";
static constexpr uint32_t resident_synced_len=static_cast<uint32_t>(sizeof(resident_synced_prefix_v2)-1+64);
static_assert(sizeof(resident_synced_prefix_v1)==sizeof(resident_synced_prefix_v2));
static bool is_local_exclusion_id(const void* id,uint32_t len) noexcept{
    return id&&len==sizeof(local_exclusion_marker)-1&&memcmp(id,local_exclusion_marker,len)==0;
}
static bool path_is_under_work_dir(const wchar_t* path) noexcept{
    if(!path||!*path)return false;
    const wchar_t* p=path;
    while(*p){
        while(*p==L'\\'||*p==L'/')++p;
        if(!*p)break;
        const wchar_t* start=p;
        while(*p&&*p!=L'\\'&&*p!=L'/')++p;
        const size_t len=static_cast<size_t>(p-start);
        if(len==15&&_wcsnicmp(start,L".cloudsync-work",15)==0)return true;
    }
    return false;
}
static bool is_local_excluded_handle(HANDLE h) noexcept{
    if(!h||h==INVALID_HANDLE_VALUE)return false;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return false;
    if(tag.FileAttributes&(FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))return false;
    const auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(state==CF_PLACEHOLDER_STATE_INVALID||!(state&CF_PLACEHOLDER_STATE_PLACEHOLDER))return false;
    if(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK|CF_PLACEHOLDER_STATE_SYNC_ROOT))return false;
    std::vector<uint8_t> buf;
    CF_PLACEHOLDER_STANDARD_INFO* info=nullptr;
    if(FAILED(standard_info(h,buf,info))||!info)return false;
    return is_local_exclusion_id(info->FileIdentity,info->FileIdentityLength)&&info->PinState==CF_PIN_STATE_EXCLUDED;
}
static bool has_resident_prefix_and_hex(const void* id,uint32_t len,const char* prefix) noexcept{
    if(!id||len!=resident_synced_len)return false;
    const auto* bytes=static_cast<const uint8_t*>(id);
    constexpr uint32_t prefix_len=static_cast<uint32_t>(sizeof(resident_synced_prefix_v2)-1);
    if(memcmp(bytes,prefix,prefix_len)!=0)return false;
    for(uint32_t k=prefix_len;k<resident_synced_len;++k){
        const uint8_t c=bytes[k];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
    }
    return true;
}
static bool is_resident_synced_v1_id(const void* id,uint32_t len) noexcept{
    return has_resident_prefix_and_hex(id,len,resident_synced_prefix_v1);
}
static bool is_resident_synced_v2_id(const void* id,uint32_t len) noexcept{
    return has_resident_prefix_and_hex(id,len,resident_synced_prefix_v2);
}
static bool is_resident_synced_id(const void* id,uint32_t len) noexcept{
    return is_resident_synced_v2_id(id,len)||is_resident_synced_v1_id(id,len);
}
// The platform (or a CfDehydratePlaceholder call) blocks until the provider
// acknowledges the dehydration. Do not open the file here: the caller may hold
// an exclusive handle while it dehydrates. Never allow dehydration of
// resident-only (transformed/non-range) or local-exclusion placeholders.
void CALLBACK notify_dehydrate(const CF_CALLBACK_INFO* ci,const CF_CALLBACK_PARAMETERS*) noexcept{
    if(!ci)return;
    auto* ctx=static_cast<Context*>(ci->CallbackContext);
    if(is_resident_synced_id(ci->FileIdentity,ci->FileIdentityLength)||
       is_local_exclusion_id(ci->FileIdentity,ci->FileIdentityLength)){
        (void)acknowledge_dehydrate(ci,static_cast<NTSTATUS>(0xC000CF20L)); // STATUS_CLOUD_FILE_DEHYDRATION_DISALLOWED
        if(ctx&&ctx->progress)ctx->progress(static_cast<const uint8_t*>(ci->FileIdentity),ci->FileIdentityLength,ReleaseError,0,0,0);
        return;
    }
    if(ctx&&ctx->progress)ctx->progress(static_cast<const uint8_t*>(ci->FileIdentity),ci->FileIdentityLength,ReleaseStart,0,0,0);
    const auto hr=acknowledge_dehydrate(ci,static_cast<NTSTATUS>(0)); // STATUS_SUCCESS
    if(FAILED(hr)&&ctx&&ctx->progress)ctx->progress(static_cast<const uint8_t*>(ci->FileIdentity),ci->FileIdentityLength,ReleaseError,0,0,0);
}
// Informational only: dehydration is already complete, no response is expected.
void CALLBACK notify_dehydrate_completion(const CF_CALLBACK_INFO* ci,const CF_CALLBACK_PARAMETERS*) noexcept{
    auto* ctx=ci?static_cast<Context*>(ci->CallbackContext):nullptr;
    if(ctx&&ctx->progress)ctx->progress(static_cast<const uint8_t*>(ci->FileIdentity),ci->FileIdentityLength,ReleaseComplete,0,0,0);
}
// Pin/evict on an overlapped handle. A Windows pool wait observes the
// completion event, so no worker blocks inside CfHydratePlaceholder.
using CacheDone = void(*)(void*,int32_t);
struct CacheRequest {
    Handle file{INVALID_HANDLE_VALUE};
    OVERLAPPED operation{};
    PTP_WAIT wait=nullptr;
    CacheDone complete=nullptr;
    void* user=nullptr;
    bool release=false;
    std::wstring path;
    ~CacheRequest(){
        if(wait)CloseThreadpoolWait(wait);
        if(operation.hEvent)CloseHandle(operation.hEvent);
    }
    HRESULT finish(HRESULT status) noexcept {
        if(release && SUCCEEDED(status)){
            // Do not clear a later explicit pin.
            try{
                std::vector<uint8_t> buf;
                CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;
                status=standard_info(file,buf,i);
                if(SUCCEEDED(status)&&i->PinState==CF_PIN_STATE_UNPINNED)
                    status=CfSetPinState(file,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
            }catch(...){status=E_OUTOFMEMORY;}
        }
        file=Handle(INVALID_HANDLE_VALUE);
        try{notify_shell(path.c_str(),false);}catch(...){}
        return status;
    }
};
void CALLBACK cache_ready(PTP_CALLBACK_INSTANCE,void* ctx,PTP_WAIT,TP_WAIT_RESULT) noexcept{
    std::unique_ptr<CacheRequest> job(static_cast<CacheRequest*>(ctx));
    DWORD received=0;
    const HRESULT result=GetOverlappedResult(job->file,&job->operation,&received,FALSE)?
        S_OK:HRESULT_FROM_WIN32(GetLastError());
    const auto done=job->complete;
    auto* user=job->user;
    const auto status=job->finish(result);
    job.reset();
    done(user,status);
}
// Only required bytes count. An aligned prefix, an already cached prefix or
// a seek into a ZIP central directory is not work performed by this fetch.
struct FetchRange {
    int64_t first,last;
    constexpr int64_t completed(int64_t cursor) const noexcept {
        return std::clamp(cursor,first,last)-first;
    }
    constexpr int64_t aligned_end(int64_t size) const noexcept {
        return last+std::min<int64_t>(size-last,(4096-last%4096)%4096);
    }
    constexpr bool cancelled_by(int64_t start,int64_t length,int64_t delivered) const noexcept {
        return start>=0&&start<=std::max(delivered,first)&&start<last&&
            (length==-1||length>=last-start);
    }
};
constexpr uint32_t fetch_chunk(int64_t remaining,bool first) noexcept {
    return static_cast<uint32_t>(std::min<int64_t>(remaining,first?256*1024:4*1024*1024));
}
static_assert(FetchRange{8193,16385}.completed(8192)==0);
static_assert(FetchRange{8193,16385}.completed(12288)==4095);
static_assert(FetchRange{8193,16385}.completed(20480)==8192);
static_assert(FetchRange{8193,16385}.aligned_end(16500)==16500);
static_assert(FetchRange{0,INT64_MAX-1}.aligned_end(INT64_MAX)==INT64_MAX);
static_assert(!FetchRange{8192,16384}.cancelled_by(12288,4096,8192));
static_assert(FetchRange{8192,16384}.cancelled_by(12288,4096,12288));
static_assert(fetch_chunk(160*1024,true)==160*1024);
static_assert(fetch_chunk(8*1024*1024,true)==256*1024);
static_assert(fetch_chunk(8*1024*1024,false)==4*1024*1024);

using Progress2=HRESULT(WINAPI*)(CF_CONNECTION_KEY,CF_TRANSFER_KEY,CF_REQUEST_KEY,
    LARGE_INTEGER,LARGE_INTEGER,DWORD);
Progress2 progress_api() noexcept {
    static const auto api=[]{
        auto address=GetProcAddress(GetModuleHandleW(L"cldapi.dll"),"CfReportProviderProgress2");
        Progress2 fn=nullptr;
        static_assert(sizeof(fn)==sizeof(address));
        std::memcpy(&fn,&address,sizeof(fn));
        return fn;
    }();
    return api;
}
// One advisory scope per live transfer key. Each epoch belongs to exactly one
// still-live FETCH_DATA callback and uses that callback's actual range/session.
// Siblings can refresh its last sample, never mix simultaneous denominators or
// sum overlapping ranges. Retired owners cannot leave long request chains
// pinned to stale progress. Participant lifetime is independent of the job;
// cancellation/destruction only retires the token, never waits on the API lock.
struct HydrationParticipant { std::atomic<bool> retired{false}; uint64_t trace_id=0; };
struct HydrationReportScope {
    int64_t total;
    DWORD session;
    std::shared_ptr<HydrationParticipant> owner;
    const uint64_t trace_scope_id;
    std::mutex mutex;
    int64_t reported=0,acknowledged=0;
    // Seed the first watchdog deadline at scope creation, before any API success.
    ULONGLONG last_success_tick=GetTickCount64(),last_attempt_tick=0;
    uint64_t epoch=1;
    bool attempted=false,legacy=false;
    HydrationReportScope(int64_t required,DWORD session_id,std::shared_ptr<HydrationParticipant> participant)
        :total(required),session(session_id),owner(std::move(participant)),trace_scope_id(owner->trace_id){}
    // Publication mutex is held by the caller. Watchdog/attempt timestamps
    // survive handoff, so rapid zero-progress retirement cannot postpone it.
    bool handover(const std::shared_ptr<HydrationParticipant>& participant,int64_t required,DWORD session_id) noexcept{
        if(!owner->retired||participant->retired)return false;
        owner=participant;
        total=required; session=session_id;
        // First positive progress in the new epoch may bypass the old attempt throttle.
        reported=0; acknowledged=0; attempted=false; legacy=false;
        ++epoch;
        return true;
    }
};
// A Shell progress update is scoped to the actual directory placeholder
// admitted under this connection. Only attribute handles; no data or recall.
std::wstring folder_meter_path(std::wstring path){
    if(path.rfind(L"\\\\?\\UNC\\",0)==0)path=L"\\\\"+path.substr(8);
    else if(path.rfind(L"\\\\?\\",0)==0)path.erase(0,4);
    for(auto& ch:path)if(ch==L'/')ch=L'\\';
    while(path.size()>3&&path.back()==L'\\')path.pop_back();return path;
}
bool folder_meter_under(std::wstring const& path,std::wstring const& root){
    if(root.empty()||path.size()<=root.size())return false;
    return CompareStringOrdinal(path.data(),static_cast<int>(root.size()),root.data(),static_cast<int>(root.size()),TRUE)==CSTR_EQUAL&&
        (root.back()==L'\\'||path[root.size()]==L'\\');
}
bool folder_meter_physical(std::wstring const& path,uint64_t& volume,uint64_t& id,bool directory,std::wstring* canonical=nullptr){
    Handle h(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,sharing,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
    BY_HANDLE_FILE_INFORMATION f{};if(!h||!GetFileInformationByHandle(h,&f)||directory!=bool(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return false;
    volume=f.dwVolumeSerialNumber;id=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
    if(canonical){std::wstring name(32768,L'\0');auto n=GetFinalPathNameByHandleW(h,name.data(),static_cast<DWORD>(name.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);if(!n||n>=name.size())return false;name.resize(n);*canonical=folder_meter_path(std::move(name));}
    return volume&&id;
}
// Correlate only the native hydration caller; retain the public Rust ABI.
thread_local uint64_t folder_guard_trace_id=0;
struct FolderGuardTrace {
    uint64_t previous;
    explicit FolderGuardTrace(uint64_t id) noexcept:previous(folder_guard_trace_id){folder_guard_trace_id=id;}
    ~FolderGuardTrace(){folder_guard_trace_id=previous;}
};
void folder_guard_trace(unsigned stage,HRESULT hr) noexcept {
    if(folder_guard_trace_id)std::fprintf(stderr,"cf-fetch id=%llu event=folder-guard stage=%u hr=%08lx\n",
        folder_guard_trace_id,stage,static_cast<unsigned long>(hr));
}
void publish_folder_meter(std::vector<cs_hydration_folder::Update> const& updates,uint64_t trace_id){
    for(auto const& u:updates){uint64_t volume=0,id=0;if(!folder_meter_physical(u.parent.path,volume,id,true)||volume!=u.parent.volume||id!=u.parent.id){if(trace_id)std::fprintf(stderr,"cf-fetch id=%llu event=folder-current-rejected\n",trace_id);continue;}
        // Never paint 100% while a native request is still active. Final
        // clearing is advisory only and does not claim successful delivery.
        if(u.active&&(!u.total||u.done>=u.total))continue;
        const auto started=trace_id?GetTickCount64():0;
        const auto hr=cs_shell_transfer_progress(u.parent.path.c_str(),u.done,u.total,u.active?1:0);
        if(trace_id)std::fprintf(stderr,"cf-fetch id=%llu event=folder-write-ms elapsed=%llu\n",trace_id,GetTickCount64()-started);
        if(trace_id){uint64_t done=0,total=0;int32_t active=0;auto read=cs_shell_read_transfer_progress(u.parent.path.c_str(),&done,&total,&active);
            std::fprintf(stderr,"cf-fetch id=%llu event=folder-progress a=%llu b=%llu hr=%08lx read=%08lx got=%llu/%llu active=%d\n",trace_id,u.done,u.total,static_cast<unsigned long>(hr),static_cast<unsigned long>(read),done,total,active);}

    }
}
struct FolderReadLease{
    void* token=nullptr;int64_t stamp=0;
    FolderReadLease(void* t,int64_t s):token(t),stamp(s){}
    FolderReadLease(FolderReadLease const&)=delete;
    FolderReadLease(FolderReadLease&& other) noexcept:token(other.token),stamp(other.stamp){other.token=nullptr;}
    ~FolderReadLease(){if(token)cs_end_directory_read(token,stamp);}
};
// CF_CALLBACK_INFO and its pointers expire when the platform callback
// returns. Own exactly the fields needed by CfExecute and pin Context until
// the last range has either completed or been rejected.
struct DeferredFetch {
    CallbackActivity lease;
    CF_CALLBACK_INFO info{};
    CORRELATION_VECTOR correlation{};
    std::vector<uint8_t> identity;
    const FetchRange range;
    const int64_t off,end;
    std::atomic<int64_t> delivered;
    std::atomic<bool> cancelled{false};
    std::shared_ptr<HydrationParticipant> native_participant=std::make_shared<HydrationParticipant>();
    std::shared_ptr<HydrationReportScope> native_scope;
    bool initial_native_leader=false; // Construction-time trace marker, not current ownership.
    DeferredFetch* next=nullptr;
    DWORD session=MAXDWORD;
    uint64_t activity=0,trace_id=0;
    std::wstring folder_path;uint64_t folder_file_id=0,folder_root_id=0;
    std::vector<FolderReadLease> folder_leases;bool folder_meter_started=false;
    ULONGLONG last_folder_tick=0;
    // Provider-read samples and successfully published hydration progress are
    // different witnesses. CfExecute acknowledges bytes to the filter, while
    // network progress can be ahead of the verified/accepted range.
    int64_t observed=0,tray_reported=0,read_end=0;
    ULONGLONG last_tray_tick=GetTickCount64();
    DeferredFetch(Context& ctx,const CF_CALLBACK_INFO& ci,FetchRange required,int64_t from,int64_t to)
        :lease(ctx),range(required),off(from),end(to),delivered(from){
        if(ci.ProcessInfo&&ci.ProcessInfo->StructSize>=offsetof(CF_PROCESS_INFO,SessionId)+sizeof(DWORD))
            session=ci.ProcessInfo->SessionId;
        info.ConnectionKey=ci.ConnectionKey;
        info.TransferKey=ci.TransferKey;
        info.RequestKey=ci.RequestKey;
        info.FileSize=ci.FileSize;
        folder_file_id=uint64_t(ci.FileId.QuadPart);folder_root_id=uint64_t(ci.SyncRootFileId.QuadPart);
        // A full path is requested at connection time. VolumeDosName can
        // be absent (e.g. a volume without a drive letter); do not discard
        // an already absolute path merely because that optional alias is empty.
        auto bounded=[](PCWSTR value)->std::wstring{
            if(!value)return {};
            const auto n=wcsnlen_s(value,32767);
            return n&&n<32767?std::wstring(value,n):std::wstring{};
        };
        auto path=bounded(ci.NormalizedPath),dos=bounded(ci.VolumeDosName),guid=bounded(ci.VolumeGuidName);
        if(path.size()>=3&&path[1]==L':'&&path[2]==L'\\'){
            folder_path=std::move(path);
        }else if(path.rfind(L"\\\\",0)==0){
            folder_path=std::move(path);
        }else if(path.rfind(L"\\Device\\",0)==0){
            // Documented normalized NT device names are accessed through
            // GLOBALROOT; physical volume/file/root proof below is mandatory.
            folder_path=L"\\\\?\\GLOBALROOT"+path;
        }else if(!path.empty()&&path.front()==L'\\'){
            std::wstring volume;
            if(dos.size()==2&&dos[1]==L':')volume=std::move(dos);
            else if(guid.rfind(L"\\\\?\\Volume{",0)==0)volume=std::move(guid);
            if(!volume.empty()){
                if(volume.back()==L'\\')volume.pop_back();
                if(volume.size()+path.size()<32767)folder_path=volume+path;
            }
        }
        // Preserve extended volume/device prefixes until the held handle
        // produces the canonical DOS name. Do not use an unqualified path.
        info.CallbackContext=&ctx;
        if(ci.CorrelationVector){correlation=*ci.CorrelationVector;info.CorrelationVector=&correlation;}
        if(ci.FileIdentityLength){
            const auto* data=static_cast<const uint8_t*>(ci.FileIdentity);
            identity.assign(data,data+ci.FileIdentityLength);
        }
        info.FileIdentity=identity.data();
        info.FileIdentityLength=ci.FileIdentityLength;
        static const bool tracing=[]{
            wchar_t flag[2]{};
            return GetEnvironmentVariableW(L"CLOUDSYNC_CFAPI_FETCH_TRACE",flag,2)==1&&flag[0]==L'1';
        }();
        if(tracing){
            static std::atomic<uint64_t> sequence{0};
            trace_id=++sequence;
        }
        native_participant->trace_id=trace_id;
        // Context is one connected CF root, so TransferKey sharing here
        // cannot cross a connection/workspace. The intrusive list protects
        // only membership; the advisory scope has its own publication lock.
        // A sibling retains the shared_ptr even if its predecessor is freed.
        std::lock_guard<std::mutex> lock(ctx.mutex);
        for(auto* sibling=ctx.fetches;sibling;sibling=sibling->next){
            if(sibling->info.TransferKey.QuadPart==info.TransferKey.QuadPart){
                native_scope=sibling->native_scope;
                break;
            }
        }
        if(!native_scope){
            native_scope=std::make_shared<HydrationReportScope>(range.last-range.first,session,native_participant);
            initial_native_leader=true;
        }
        next=ctx.fetches;
        ctx.fetches=this;
    }
    void begin_folder_meter() noexcept{
        try{
            auto& ctx=lease.context;auto root=folder_meter_path(ctx.root_path);
            const unsigned missing=(!folder_file_id?1u:0u)|(!folder_root_id?2u:0u)|
                (folder_path.empty()?4u:0u)|(info.FileSize.QuadPart<=0?8u:0u);
            if(missing){trace("folder-admission",1,missing,E_INVALIDARG);return;}
            uint64_t volume=0,file=0,rootVolume=0,rootId=0;
            std::wstring actualPath,actualRoot;
            if(!folder_meter_physical(folder_path,volume,file,false,&actualPath)||file!=folder_file_id){trace("folder-admission",2,0,E_ACCESSDENIED);return;}
            if(!folder_meter_physical(root,rootVolume,rootId,true,&actualRoot)||rootVolume!=volume||rootId!=folder_root_id){trace("folder-admission",3,0,E_ACCESSDENIED);return;}
            if(!folder_meter_under(actualPath,actualRoot)){trace("folder-admission",4,0,E_ACCESSDENIED);return;}
            folder_path=std::move(actualPath);root=std::move(actualRoot);
            std::vector<cs_hydration_folder::Parent> parents;
            auto parent=folder_path;
            while(true){auto split=parent.find_last_of(L'\\');if(split==std::wstring::npos)break;parent.resize(split);
                if(!folder_meter_under(parent,root))break;
                uint64_t pv=0,pid=0;if(!folder_meter_physical(parent,pv,pid,true)||pv!=volume){trace("folder-parent",1,0,E_ACCESSDENIED);break;}
                int64_t stamp=0;void* token=nullptr;
                {FolderGuardTrace traceScope(trace_id);token=cs_begin_directory_transfer(parent.c_str(),&stamp,pv,pid,folder_root_id);}
                if(token){FolderReadLease guard(token,stamp);folder_leases.push_back(std::move(guard));parents.push_back({parent,pv,pid});trace("folder-parent",2,1,S_OK);}else trace("folder-parent",2,0,E_ACCESSDENIED);
            }
            if(parents.empty()){trace("folder-admission",5,0,S_FALSE);return;}
            trace("folder-admission",0,static_cast<int64_t>(parents.size()),S_OK);
            std::lock_guard lock(ctx.folder_meter_mutex);
            folder_meter_started=true; // even partial allocation must be retired by destructor
            auto updates=ctx.folder_meter.begin(reinterpret_cast<uintptr_t>(this),{folder_file_id,uint64_t(info.FileSize.QuadPart),identity},{uint64_t(range.first),uint64_t(range.last)},std::move(parents));
            publish_folder_meter(updates,trace_id);
        }catch(...){/* No advisory failure may interrupt hydration. */}
    }
    void accept_folder_meter(int64_t accepted_start,int64_t accepted_end) noexcept{
        if(!folder_meter_started)return;
        try{auto& ctx=lease.context;std::lock_guard lock(ctx.folder_meter_mutex);
            auto updates=ctx.folder_meter.accepted(reinterpret_cast<uintptr_t>(this),{uint64_t(accepted_start),uint64_t(accepted_end)});
            const auto now=GetTickCount64();if(!last_folder_tick||now-last_folder_tick>=250){last_folder_tick=now;publish_folder_meter(updates,trace_id);}
        }catch(...){}
    }
    void finish_folder_meter() noexcept{
        if(!folder_meter_started)return;
        try{auto& ctx=lease.context;std::lock_guard lock(ctx.folder_meter_mutex);publish_folder_meter(ctx.folder_meter.finish(reinterpret_cast<uintptr_t>(this)),trace_id);}catch(...){}
        folder_meter_started=false;
    }
    ~DeferredFetch(){
        finish_folder_meter();
        retire_native(3);
        auto& ctx=lease.context;
        {
            std::lock_guard<std::mutex> lock(ctx.mutex);
            auto** slot=&ctx.fetches;
            while(*slot!=this)slot=&(*slot)->next;
            *slot=next;
        }
        const auto done=range.completed(delivered.load());
        const auto total=range.last-range.first;
        trace(cancelled?"cancel":done==total?"complete":"error",done,total,S_OK);
        if(activity)ctx.progress(nullptr,0,done==total?FetchComplete:FetchError,activity,done,total);
    }
    void trace(const char* event,int64_t a,int64_t b,HRESULT hr) const noexcept {
        if(trace_id)std::fprintf(stderr,"cf-fetch id=%llu tick=%llu event=%s a=%lld b=%lld hr=%08lx\n",
            trace_id,GetTickCount64(),event,a,b,static_cast<unsigned long>(hr));
    }
    // First logical retirement wins. Trace ordering may interleave with an
    // already-elected successor; scope/participant ids correlate it precisely.
    void retire_native(int64_t reason) noexcept{
        if(!native_participant->retired.exchange(true))
            trace("participant-retired",static_cast<int64_t>(native_scope->trace_scope_id),reason,S_OK);
    }
    // Serialized within this job: Rust borrows the request only for read().
    // Never use a file offset as a progress numerator. The filter itself owns
    // cross-request range accounting and completion after TRANSFER_DATA.
    void report(int64_t cursor,bool acknowledged=false) noexcept {
        if(cancelled)return;
        observed=std::max(observed,range.completed(cursor));
        const auto done=observed,total=range.last-range.first;
        const auto accepted=range.completed(delivered.load());
        const auto now=GetTickCount64();
        // Neither a network callback reaching the end of a read nor the
        // advisory API authorizes a 100% completion. CfExecute owns that.
        if(activity&&done<total&&done>tray_reported&&
           (acknowledged||tray_reported==0||now-last_tray_tick>=100)&&!cancelled){
            lease.context.progress(nullptr,0,FetchProgress,activity,done,total);
            tray_reported=done;
            last_tray_tick=now;
        }
        // An accepted terminal range relinquishes its advisory epoch before a
        // sibling can publish a stale heartbeat. CfExecute owns all completion.
        if(accepted==total){retire_native(1);return;}
        // A sibling sends the live leader's watchdog, or takes a new epoch
        // after that leader retires. CfExecute accounts for actual accepted
        // ranges independently, including overlapping and out-of-order I/O.
        try{
            auto& scope=*native_scope;
            // Do not hold Context::mutex across a possibly reentrant Windows API.
            // A concurrent publisher already services the group's watchdog.
            std::unique_lock<std::mutex> publication(scope.mutex,std::try_to_lock);
            if(!publication.owns_lock()||cancelled||native_participant->retired)return;
            const auto former_owner=scope.owner->trace_id;
            if(scope.handover(native_participant,total,session))
                trace("leader-handover",static_cast<int64_t>(former_owner),total,S_OK);
            const bool native_leader=scope.owner==native_participant;
            if(scope.owner->retired||cancelled)return;
            const auto native_now=GetTickCount64();
            const bool heartbeat=native_now-scope.last_success_tick>=9500;
            // The received-prefix advisory is not accepted CF transfer bytes.
            // Never publish the last observed byte before CF completion.
            const auto value=native_leader&&done<total?std::max(scope.reported,done):scope.reported;
            const bool provider_advance=native_leader&&value>scope.reported;
            const bool ack_advance=native_leader&&acknowledged&&accepted<total&&accepted>scope.acknowledged;
            if(!ack_advance&&!provider_advance&&!heartbeat)return;
            if(!ack_advance&&scope.last_attempt_tick&&native_now-scope.last_attempt_tick<100&&
               (!provider_advance||scope.attempted))return;
            LARGE_INTEGER denominator{},numerator{};
            denominator.QuadPart=scope.total;
            numerator.QuadPart=value;
            const auto api=progress_api();
            HRESULT hr=E_NOTIMPL;
            bool called=false;
            if(scope.owner->retired||cancelled)return;
            if(api&&scope.session!=MAXDWORD&&!scope.legacy){
                // CfReportProviderProgress itself invokes Progress2 with a zero
                // RequestKey. A nonzero key selects an operation other than
                // hydration. Keep this zero key local to the advisory API:
                // CfExecute and CANCEL_FETCH_DATA still use the original
                // callback RequestKey and actual requested byte range.
                const CF_REQUEST_KEY hydration_key{};
                called=true;
                hr=api(info.ConnectionKey,info.TransferKey,hydration_key,denominator,numerator,scope.session);
                trace(native_leader?"progress2":"progress2-shared-heartbeat",value,scope.total,hr);
                // Only compatibility failures select the legacy API for this
                // epoch. A different error remains a retryable advisory
                // failure; never substitute transport progress for data ACKs.
                if(hr==E_INVALIDARG||hr==E_NOTIMPL||hr==HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED))scope.legacy=true;
            }
            if(!cancelled&&!scope.owner->retired&&(!api||scope.session==MAXDWORD||scope.legacy)){
                called=true;
                hr=CfReportProviderProgress(info.ConnectionKey,info.TransferKey,denominator,numerator);
                trace(native_leader?"progress":"progress-shared-heartbeat",value,scope.total,hr);
            }
            if(!called)return;
            scope.attempted=true;
            scope.last_attempt_tick=native_now;
            if(SUCCEEDED(hr)){
                scope.last_success_tick=native_now;
                scope.reported=value;
                if(native_leader)scope.acknowledged=accepted;
            }else{
                static std::atomic_flag warned=ATOMIC_FLAG_INIT;
                if(!warned.test_and_set())std::fprintf(stderr,"CloudSync: hydration progress unavailable (0x%08lx).\n",static_cast<unsigned long>(hr));
            }
        }catch(...){/* advisory state must never interrupt data delivery */}
    }
};
void CALLBACK cancel_fetch(const CF_CALLBACK_INFO* ci,const CF_CALLBACK_PARAMETERS* p) noexcept{
    auto& ctx=*static_cast<Context*>(ci->CallbackContext);
    CallbackActivity activity(ctx);
    const auto& part=p->Cancel.FetchData;
    std::lock_guard<std::mutex> lock(ctx.mutex);
    for(auto* job=ctx.fetches;job;job=job->next){
        // A cancellation may cover just part of a merged request. Leave
        // partial overlaps to the filter; never discard an unrelated suffix.
        if(job->info.TransferKey.QuadPart==ci->TransferKey.QuadPart&&
           job->info.RequestKey.QuadPart==ci->RequestKey.QuadPart&&
           job->range.cancelled_by(part.FileOffset.QuadPart,part.Length.QuadPart,job->delivered.load())){
            job->cancelled=true;
            job->retire_native(2);
        }
    }
}
void run_fetch(void* request,int32_t cancelled) noexcept {
    std::unique_ptr<DeferredFetch> job(static_cast<DeferredFetch*>(request));
    if(job->cancelled)return;
    if(cancelled){
        transfer(&job->info,job->off,job->end-job->off,nullptr,static_cast<NTSTATUS>(0xC000CF16L));
        return;
    }
    auto* ctx=&job->lease.context;
    auto* ci=&job->info;
    auto off=job->off;
    const auto end=job->end;
    job->begin_folder_meter();
    if(ctx->progress)job->activity=ctx->progress(static_cast<const uint8_t*>(ci->FileIdentity),
        ci->FileIdentityLength,FetchStart,0,0,job->range.last-job->range.first);
    try{
        std::vector<uint8_t> data;
        while(off<end&&!job->cancelled){
            const auto n=fetch_chunk(end-off,off==job->off);
            job->read_end=off+n;
            data.resize(n);
            job->trace("read",off,n,S_OK);
            if(ctx->read(ctx->user,static_cast<const uint8_t*>(ci->FileIdentity),ci->FileIdentityLength,off,data.data(),n,job.get())!=0){
                if(!job->cancelled)transfer(ci,off,end-off,nullptr,static_cast<NTSTATUS>(0xC0000001));
                return;
            }
            if(job->cancelled)return;
            const auto hr=transfer(ci,off,n,data.data(),0);
            job->trace("transfer",off,n,hr);
            if(FAILED(hr))return;
            const auto accepted_start=off;off+=n;
            job->delivered=off;
            job->accept_folder_meter(accepted_start,off);
            job->trace("accepted",job->range.completed(off),job->range.last-job->range.first,hr);
            job->report(off,true);
        }
    }catch(...){if(off<end&&!job->cancelled)transfer(ci,off,end-off,nullptr,static_cast<NTSTATUS>(0xC0000001));}
}
void CALLBACK fetch(const CF_CALLBACK_INFO* ci,const CF_CALLBACK_PARAMETERS* p) noexcept{
    auto* ctx=static_cast<Context*>(ci->CallbackContext);
    const int64_t start=p->FetchData.RequiredFileOffset.QuadPart;
    int64_t length=p->FetchData.RequiredLength.QuadPart;
    const int64_t size=ci->FileSize.QuadPart;
    if(start<0||start>=size||!ctx||!ctx->read)return;
    if(length==-1)length=size-start;
    if(length<=0||length>size-start)return;
    CallbackActivity activity(*ctx);
    int64_t off=start&~int64_t(4095);
    const FetchRange range{start,start+length};
    const int64_t end=range.aligned_end(size);
    // Reject only new requests after the policy is applied. An already accepted
    // request may complete; this is not cancellation of in-flight I/O.
    if(off<end&&ctx->hydration_admission.reject_new()){
        // STATUS_CLOUD_FILE_REQUEST_ABORTED (official Windows SDK ntstatus.h).
        const auto hr=transfer(ci,off,end-off,nullptr,static_cast<NTSTATUS>(0xC000CF16L));
        if(FAILED(hr))std::fprintf(stderr,"CloudSync: paused hydration rejection could not be reported (0x%08lx).\n",static_cast<unsigned long>(hr));
        return;
    }
    if(off>=end)return;
    if(ctx->submit&&ci->FileIdentityLength<=4096&&(!ci->FileIdentityLength||ci->FileIdentity)){
        try {
            auto* job=new DeferredFetch(*ctx,*ci,range,off,end);
            job->trace("request",start,length,S_OK);
            job->trace("request-session",job->session,static_cast<int64_t>(p->FetchData.Flags),S_OK);
            job->trace("scope-member",static_cast<int64_t>(job->native_scope->trace_scope_id),job->initial_native_leader?1:0,S_OK);
            if(!job->initial_native_leader)job->trace("shared-transfer",job->range.first,job->range.last,S_OK);
            // Submission consumes the lease even on queue rejection.
            ctx->submit(run_fetch,job);
            return;
        }catch(...){}
    }
    transfer(ci,off,end-off,nullptr,static_cast<NTSTATUS>(0xC000CF16L));
}
CF_FS_METADATA metadata(int64_t size){
    CF_FS_METADATA m{};m.BasicInfo.FileAttributes=FILE_ATTRIBUTE_NORMAL;m.FileSize.QuadPart=size;return m;
}
}
extern "C" {
// Legacy ABI: completed is an absolute file cursor within the borrowed read;
// total_hint is ignored because the original required FETCH_DATA range owns the denominator.
void cs_report_hydration_progress(const void* request,uint64_t completed,uint64_t /*total_hint*/){
    if(!request)return;
    auto* job=static_cast<DeferredFetch*>(const_cast<void*>(request));
    if(completed<=static_cast<uint64_t>(job->read_end))job->report(static_cast<int64_t>(completed));
}
int32_t cs_usn_open(const wchar_t* root,void** handle,uint64_t* volume,uint64_t* root_id){
    *handle=nullptr;
    wchar_t setting[32]{};
    GetEnvironmentVariableW(L"CLOUDSYNC_USN_ACCESS",setting,32);
    if(wcscmp(setting,L"off")==0)return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
    const bool limited=wcscmp(setting,L"limited")==0;
    Handle directory=open(root,FILE_READ_ATTRIBUTES,sharing);
    BY_HANDLE_FILE_INFORMATION info{};
    if(!directory||!GetFileInformationByHandle(directory,&info))return HRESULT_FROM_WIN32(GetLastError());
    wchar_t mount[32768]{},guid[1024]{},fs[32]{};
    if(!GetVolumePathNameW(root,mount,32768))return HRESULT_FROM_WIN32(GetLastError());
    if(!GetVolumeInformationW(mount,nullptr,0,nullptr,nullptr,nullptr,fs,32))return HRESULT_FROM_WIN32(GetLastError());
    if(_wcsicmp(fs,L"NTFS")!=0)return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
    if(!GetVolumeNameForVolumeMountPointW(mount,guid,1024))return HRESULT_FROM_WIN32(GetLastError());
    size_t n=wcslen(guid);
    if(n<2||guid[n-1]!=L'\\')return E_INVALIDARG;
    guid[n-1]=0;
    HRESULT last=HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    for(int mode=limited?1:0;mode<2;++mode){
        auto candidate=std::unique_ptr<UsnVolume>(new(std::nothrow) UsnVolume);
        if(!candidate)return E_OUTOFMEMORY;
        candidate->control=mode?FSCTL_READ_UNPRIVILEGED_USN_JOURNAL:FSCTL_READ_USN_JOURNAL;
        candidate->value=CreateFileW(guid,mode?FILE_TRAVERSE:GENERIC_READ,sharing,nullptr,OPEN_EXISTING,0,nullptr);
        if(candidate->value==INVALID_HANDLE_VALUE){last=HRESULT_FROM_WIN32(GetLastError());continue;}
        USN_JOURNAL_DATA_V0 data{};
        last=query_usn(*candidate,data);if(FAILED(last))continue;
        // Check both query and read access before accepting a checkpoint.
        uint64_t buffer[4096]{};DWORD used=0;
        last=read_usn(*candidate,data.UsnJournalID,data.NextUsn,buffer,sizeof(buffer),&used);
        if(FAILED(last))continue;
        if(used<sizeof(USN)){last=E_FAIL;continue;}
        *volume=info.dwVolumeSerialNumber;
        *root_id=(uint64_t(info.nFileIndexHigh)<<32)|info.nFileIndexLow;
        *handle=candidate.release();return S_OK;
    }
    return last;
}
int32_t cs_usn_query(void* h,uint64_t* journal,int64_t* first,int64_t* next){
    if(!h)return E_INVALIDARG;
    USN_JOURNAL_DATA_V0 data{};
    auto hr=query_usn(*static_cast<UsnVolume*>(h),data);if(FAILED(hr))return hr;
    *journal=data.UsnJournalID;*first=std::max(data.FirstUsn,data.LowestValidUsn);*next=data.NextUsn;return S_OK;
}
int32_t cs_usn_read(void* h,uint64_t journal,int64_t start,uint8_t* buf,uint32_t cap,uint32_t* used){
    if(!h)return E_INVALIDARG;
    DWORD n=0;auto hr=read_usn(*static_cast<UsnVolume*>(h),journal,start,buf,cap,&n);
    if(FAILED(hr))return hr;
    *used=n;return S_OK;
}
void cs_usn_close(void* h){delete static_cast<UsnVolume*>(h);}
int32_t cs_expose_placeholders(){
    using SetMode=CHAR(NTAPI*)(CHAR);
    auto ntdll=GetModuleHandleW(L"ntdll.dll");
    if(!ntdll)return HRESULT_FROM_WIN32(GetLastError());
    auto set=reinterpret_cast<SetMode>(GetProcAddress(ntdll,"RtlSetProcessPlaceholderCompatibilityMode"));
    if(!set)return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    constexpr CHAR expose=2;
    if(set(expose)<0)return E_FAIL;
    return S_OK;
}
// Read the desktop configuration in the native Windows registry view.
int32_t cs_desktop_root(wchar_t* out,uint32_t cap){
    if(!out||cap<2||cap>32768)return E_INVALIDARG;
    constexpr wchar_t key[]=LR"(Software\CloudSync\Desktop)";
    auto read=[&](const wchar_t* name,wchar_t* b,DWORD n)->LONG{
        DWORD bytes=n*sizeof(wchar_t);
        auto r=RegGetValueW(HKEY_CURRENT_USER,key,name,RRF_RT_REG_SZ|RRF_ZEROONFAILURE,nullptr,b,&bytes);
        if(r==ERROR_SUCCESS&&(bytes<sizeof(wchar_t)||bytes%sizeof(wchar_t)||b[bytes/sizeof(wchar_t)-1]!=L'\0'))return ERROR_INVALID_DATA;
        return r;
    };
    out[0]=L'\0';
    auto r=read(L"RegisteredRoot",out,cap);
    if(r!=ERROR_SUCCESS&&r!=ERROR_FILE_NOT_FOUND&&r!=ERROR_PATH_NOT_FOUND)return HRESULT_FROM_WIN32(r);
    if(r==ERROR_SUCCESS&&out[0])return S_OK;
    wchar_t mode[16]{};
    r=read(L"Cloud",mode,16);
    if(r==ERROR_FILE_NOT_FOUND||r==ERROR_PATH_NOT_FOUND)return S_FALSE;
    if(r!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(r);
    if(wcscmp(mode,L"0")==0||!mode[0])return S_FALSE;
    if(wcscmp(mode,L"1")!=0)return E_INVALIDARG;
    r=read(L"Root",out,cap);
    if(r!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(r);
    return out[0]?S_OK:S_FALSE;
}
int32_t cs_check_agent_idle(){
    wchar_t self[32768]{};
    auto n=GetModuleFileNameW(nullptr,self,32768);
    if(!n||n>=32768)return E_FAIL;
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    if(!snapshot)return HRESULT_FROM_WIN32(GetLastError());
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(!Process32FirstW(snapshot,&entry))return HRESULT_FROM_WIN32(GetLastError());
    do{
        if(entry.th32ProcessID==GetCurrentProcessId()||_wcsicmp(entry.szExeFile,L"cloudsync.exe")!=0)continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID));
        if(!process){
            auto e=GetLastError();
            if(e==ERROR_INVALID_PARAMETER)continue;
            return HRESULT_FROM_WIN32(e);
        }
        wchar_t path[32768]{};DWORD size=32768;
        if(!QueryFullProcessImageNameW(process,0,path,&size)){
            auto e=GetLastError();
            if(e==ERROR_INVALID_PARAMETER)continue;
            return HRESULT_FROM_WIN32(e);
        }
        if(CompareStringOrdinal(path,-1,self,-1,TRUE)==CSTR_EQUAL)return HRESULT_FROM_WIN32(ERROR_BUSY);
    }while(Process32NextW(snapshot,&entry));
    auto e=GetLastError();
    return e==ERROR_NO_MORE_FILES?S_OK:HRESULT_FROM_WIN32(e);
}
int32_t cs_workspace_query_process(uint32_t pid){return workspace_retirement::is_query_process(pid);}
int32_t cs_check_workspace_retire_idle(){return workspace_retirement::check_idle();}
int32_t cs_machine_uninstall_idle(){
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    if(!snapshot)return HRESULT_FROM_WIN32(GetLastError());
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(!Process32FirstW(snapshot,&entry))return HRESULT_FROM_WIN32(GetLastError());
    do{
        if(entry.th32ProcessID==GetCurrentProcessId())continue;
        if(_wcsicmp(entry.szExeFile,L"cloudsync.exe")==0||
           _wcsicmp(entry.szExeFile,L"CloudSyncDesktop.exe")==0||
           _wcsicmp(entry.szExeFile,L"CloudSyncShellHost.exe")==0||
           _wcsicmp(entry.szExeFile,L"CloudSyncResidentWorker.exe")==0||
           _wcsicmp(entry.szExeFile,L"cloudsync-mount-helper.exe")==0)
            return S_FALSE;
    }while(Process32NextW(snapshot,&entry));
    auto e=GetLastError();return e==ERROR_NO_MORE_FILES?S_OK:HRESULT_FROM_WIN32(e);
}
int32_t cs_file_id(const wchar_t* path,uint64_t* volume,uint64_t* id){
    auto h=open(path,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION i{};if(!GetFileInformationByHandle(h,&i))return HRESULT_FROM_WIN32(GetLastError());
    *volume=i.dwVolumeSerialNumber;*id=(uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow;return S_OK;
}
int32_t cs_is_cloud(const wchar_t* path){
    auto h=open(path,FILE_READ_ATTRIBUTES,sharing);return h&&placeholder(h)?1:0;
}
// The scanner already requests both facts. Observe the same ordinary
// attribute handle once rather than opening a second independent pathname.
int32_t cs_file_id_and_cloud(const wchar_t* path,uint64_t* volume,uint64_t* id,int32_t* cloud){
    auto h=open(path,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION i{};if(!GetFileInformationByHandle(h,&i))return HRESULT_FROM_WIN32(GetLastError());
    *volume=i.dwVolumeSerialNumber;*id=(uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow;
    *cloud=placeholder(h)?1:0;return S_OK;
}
int32_t cs_query(const wchar_t* path,uint8_t* bytes,uint32_t cap,uint32_t* len,int32_t* state,uint64_t* size,uint64_t* on_disk,int32_t* pinned){
    auto h=open(path,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    *len=0;*state=0;*size=0;*on_disk=0;*pinned=0;if(!placeholder(h))return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;auto hr=standard_info(h,buf,i);if(FAILED(hr))return hr;
    BY_HANDLE_FILE_INFORMATION f{};if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    if(i->FileIdentityLength>cap||i->OnDiskDataSize.QuadPart<0||i->ModifiedDataSize.QuadPart<0)return E_INVALIDARG;
    *len=i->FileIdentityLength;
    *state=i->InSyncState==CF_IN_SYNC_STATE_IN_SYNC?1:(i->ModifiedDataSize.QuadPart==0?2:0);
    *size=(uint64_t(f.nFileSizeHigh)<<32)|f.nFileSizeLow;
    *on_disk=static_cast<uint64_t>(i->OnDiskDataSize.QuadPart);
    *pinned=static_cast<int32_t>(i->PinState);
    memcpy(bytes,i->FileIdentity,*len);return S_OK;
}
int32_t cs_local_data_available(const wchar_t* path){
    auto h=open(path,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    if(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)return S_FALSE;
    constexpr DWORD recall=FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if(!(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return (tag.FileAttributes&recall)?S_FALSE:S_OK;
    const auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(state==CF_PLACEHOLDER_STATE_INVALID||!(state&CF_PLACEHOLDER_STATE_PLACEHOLDER))return S_FALSE;
    if(!(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK))&&!(tag.FileAttributes&recall))return S_OK;
    // Progressive hydration can keep PARTIAL/RECALL attributes even after
    // every byte is resident. Never trust those attrs alone; require the
    // Cloud Filter metadata to attest a complete, synchronized resident file.
    LARGE_INTEGER length{};
    if(!GetFileSizeEx(h,&length)||length.QuadPart<=0)return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* info=nullptr;
    if(FAILED(standard_info(h,buf,info))||!info)return S_FALSE;
    if(info->OnDiskDataSize.QuadPart!=length.QuadPart)return S_FALSE;
    if(info->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC &&
       (info->ValidatedDataSize.QuadPart<0||info->ModifiedDataSize.QuadPart<0||
        info->ValidatedDataSize.QuadPart>length.QuadPart||
        info->ModifiedDataSize.QuadPart!=length.QuadPart-info->ValidatedDataSize.QuadPart))return S_FALSE;
    if(state&CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK){
        // Immediately after a read, tag state can lag the fully validated
        // resident bytes. Only then re-open a metadata handle and verify
        // same file, length and a fresh non-partially-on-disk state.
        if(info->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC||
           info->ValidatedDataSize.QuadPart!=length.QuadPart||info->ModifiedDataSize.QuadPart!=0)return S_FALSE;
        BY_HANDLE_FILE_INFORMATION a{},b{};
        if(!GetFileInformationByHandle(h,&a))return S_FALSE;
        auto refreshed=open(path,FILE_READ_ATTRIBUTES,sharing);FILE_ATTRIBUTE_TAG_INFO fresh{};LARGE_INTEGER new_length{};
        if(!refreshed||!GetFileInformationByHandle(refreshed,&b)||
           a.dwVolumeSerialNumber!=b.dwVolumeSerialNumber||a.nFileIndexHigh!=b.nFileIndexHigh||a.nFileIndexLow!=b.nFileIndexLow||
           !GetFileSizeEx(refreshed,&new_length)||new_length.QuadPart!=length.QuadPart||
           !GetFileInformationByHandleEx(refreshed,FileAttributeTagInfo,&fresh,sizeof(fresh)))return S_FALSE;
        const auto now=CfGetPlaceholderStateFromAttributeTag(fresh.FileAttributes,fresh.ReparseTag);
        if(now==CF_PLACEHOLDER_STATE_INVALID||!(now&CF_PLACEHOLDER_STATE_PLACEHOLDER)||(now&CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK))return S_FALSE;
    }
    return S_OK;
}
int32_t cs_cache_async(const wchar_t* path,const uint8_t* identity,uint32_t len,int32_t mode,
                       CacheDone complete,void* user) noexcept {
    // 0 = pin, 1 = release, 2 = hydrate without changing pin, 3 = hydrate if still pinned.
    if(mode<0||mode>3)return E_INVALIDARG;
    const bool release=mode==1;
    if(!path||!complete||!user||len>4096||(!identity&&len))return E_INVALIDARG;
    try {
        auto job=std::make_unique<CacheRequest>();
        job->path=path;job->user=user;job->complete=complete;job->release=release;
        job->file=Handle(CreateFileW(path,release?relabel:FILE_READ_ATTRIBUTES,
            release?0:sharing,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OVERLAPPED,nullptr));
        if(!job->file)return HRESULT_FROM_WIN32(GetLastError());
        if(!placeholder(job->file))return S_FALSE;
        std::vector<uint8_t> buf;
        CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;
        auto hr=standard_info(job->file,buf,i);
        if(FAILED(hr))return hr;
        if(i->FileIdentityLength!=len||(len&&memcmp(i->FileIdentity,identity,len)))return HRESULT_FROM_WIN32(ERROR_RETRY);
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(job->file,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
        auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
        if(state==CF_PLACEHOLDER_STATE_INVALID||(state&CF_PLACEHOLDER_STATE_SYNC_ROOT)||
            (tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||i->PinState==CF_PIN_STATE_EXCLUDED)return S_FALSE;
        if(release){
            if(is_resident_synced_id(i->FileIdentity,i->FileIdentityLength)||
               is_local_exclusion_id(i->FileIdentity,i->FileIdentityLength))return S_FALSE;
            if(i->PinState!=CF_PIN_STATE_UNPINNED||i->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC||
                i->ModifiedDataSize.QuadPart!=0||i->OnDiskDataSize.QuadPart==0)return S_FALSE;
        }else{
            if(mode==3&&i->PinState!=CF_PIN_STATE_PINNED)return S_FALSE;
            if(mode==0&&i->PinState!=CF_PIN_STATE_PINNED){
                hr=CfSetPinState(job->file,CF_PIN_STATE_PINNED,CF_SET_PIN_FLAG_NONE,nullptr);
                if(FAILED(hr))return hr;
            }
            if(!(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK)))return job->finish(S_OK);
        }
        job->operation.hEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!job->operation.hEvent)return HRESULT_FROM_WIN32(GetLastError());
        job->wait=CreateThreadpoolWait(cache_ready,job.get(),nullptr);
        if(!job->wait)return HRESULT_FROM_WIN32(GetLastError());
        LARGE_INTEGER start{},length{};length.QuadPart=-1;
        hr=release?CfDehydratePlaceholder(job->file,start,length,CF_DEHYDRATE_FLAG_NONE,&job->operation):
                   CfHydratePlaceholder(job->file,start,length,CF_HYDRATE_FLAG_NONE,&job->operation);
        if(hr!=HRESULT_FROM_WIN32(ERROR_IO_PENDING))return job->finish(hr);
        // The event is manual-reset. Completion between issue and arm is safe.
        auto* pending=job.release();
        SetThreadpoolWait(pending->wait,pending->operation.hEvent,nullptr);
        return 2; // completion owns 'user'
    }catch(...){return E_OUTOFMEMORY;}
}
static HRESULT mark_local_excluded(HANDLE held,bool directory,ShellRefresh& refresh){
    auto hr=CfConvertToPlaceholder(held,local_exclusion_marker,sizeof(local_exclusion_marker)-1,
        directory?CF_CONVERT_FLAG_NONE:CF_CONVERT_FLAG_ALWAYS_FULL,nullptr,nullptr);
    if(FAILED(hr))return hr;
    refresh.changed=true;
    return CfSetPinState(held,CF_PIN_STATE_EXCLUDED,CF_SET_PIN_FLAG_NONE,nullptr);
}

// A volatile STS_EXCLUDED alone still projects NEEDSUPLOAD for an ordinary
// file in a sync root. Give it the same *local-only* physical marker as a
// manually excluded item. Do not touch a remote placeholder, link target,
// additional hard link, alternate root or an item replaced since the scan.
int32_t cs_mark_local_outside(const wchar_t* root,const wchar_t* path,uint64_t volume,uint64_t file){
    if(!root||!path||!file)return E_INVALIDARG;
    try{
        ShellRefresh refresh(path);
        auto rootHandle=open(root,FILE_READ_ATTRIBUTES,sharing);
        if(!rootHandle)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION parent{};
        if(!GetFileInformationByHandle(rootHandle,&parent))return HRESULT_FROM_WIN32(GetLastError());
        const auto rootId=(uint64_t(parent.nFileIndexHigh)<<32)|parent.nFileIndexLow;
        if(!(parent.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||parent.dwVolumeSerialNumber!=volume||rootId==file)return S_FALSE;
        Handle h(CreateFileW(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr));
        if(!h)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION item{};
        if(!GetFileInformationByHandle(h,&item))return HRESULT_FROM_WIN32(GetLastError());
        if(item.dwVolumeSerialNumber!=volume||((uint64_t(item.nFileIndexHigh)<<32)|item.nFileIndexLow)!=file||
            item.nNumberOfLinks!=1||(item.dwFileAttributes&(FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_ENCRYPTED)))return S_FALSE;
        std::vector<uint8_t> data(8192);DWORD used=0;
        auto hr=CfGetSyncRootInfoByHandle(h,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
        if(FAILED(hr))return hr;
        if(used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)||used>data.size())return S_FALSE;
        auto info=reinterpret_cast<const CF_SYNC_ROOT_STANDARD_INFO*>(data.data());
        cs_registration::Identity joint{};
        if(uint64_t(info->SyncRootFileId.QuadPart)!=rootId||
            info->SyncRootIdentityLength>used-offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)||
            (!cs_registration::is_legacy(info->SyncRootIdentity,info->SyncRootIdentityLength)&&
            !cs_registration::decode(info->SyncRootIdentity,info->SyncRootIdentityLength,parent,joint)))return S_FALSE;
        if(!(item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))
            return mark_local_excluded(h,(item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0,refresh);
        if(!placeholder(h))return S_FALSE;
        // Pinning may have failed after conversion on an earlier notification.
        std::vector<uint8_t> buffer;CF_PLACEHOLDER_STANDARD_INFO* prior=nullptr;
        hr=standard_info(h,buffer,prior);if(FAILED(hr))return hr;
        if(is_resident_synced_id(prior->FileIdentity,prior->FileIdentityLength)){
            hr=CfUpdatePlaceholder(h,nullptr,local_exclusion_marker,sizeof(local_exclusion_marker)-1,
                nullptr,0,CF_UPDATE_FLAG_ALWAYS_FULL,nullptr,nullptr);
            if(FAILED(hr))return hr;
            refresh.changed=true;
            hr=CfSetPinState(h,CF_PIN_STATE_EXCLUDED,CF_SET_PIN_FLAG_NONE,nullptr);
            return hr;
        }
                if(!is_local_exclusion_id(prior->FileIdentity,prior->FileIdentityLength))return S_FALSE;
        if(prior->PinState==CF_PIN_STATE_EXCLUDED)return S_OK;
        hr=CfSetPinState(h,CF_PIN_STATE_EXCLUDED,CF_SET_PIN_FLAG_NONE,nullptr);
        if(SUCCEEDED(hr))refresh.changed=true;
        return hr;
    }catch(...){return E_OUTOFMEMORY;}
}
int32_t cs_is_local_excluded_handle(void* raw_handle){
    if(!raw_handle||raw_handle==INVALID_HANDLE_VALUE)return S_FALSE;
    try{
        return is_local_excluded_handle(static_cast<HANDLE>(raw_handle))?S_OK:S_FALSE;
    }catch(...){return S_FALSE;}
}
// Mark reserved `.cloudsync-work` metadata directories and persistent files as
// local-only `CloudSync.Excluded` placeholders while allowing concurrent opens
// (active `instance.lock`, SQLite DB/WAL). Never mutates symlinks, junctions,
// remote/resident placeholders, or files outside `.cloudsync-work`.
int32_t cs_mark_work_item_excluded(const wchar_t* root,const wchar_t* path){
    if(!root||!path||!path_is_under_work_dir(path))return E_INVALIDARG;
    try{
        ShellRefresh refresh(path);
        auto rootHandle=open(root,FILE_READ_ATTRIBUTES,sharing);
        if(!rootHandle)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION parent{};
        if(!GetFileInformationByHandle(rootHandle,&parent))return HRESULT_FROM_WIN32(GetLastError());
        const auto rootId=(uint64_t(parent.nFileIndexHigh)<<32)|parent.nFileIndexLow;
        if(!(parent.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return S_FALSE;
        Handle h(CreateFileW(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr));
        if(!h)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION item{};
        if(!GetFileInformationByHandle(h,&item))return HRESULT_FROM_WIN32(GetLastError());
        const auto itemId=(uint64_t(item.nFileIndexHigh)<<32)|item.nFileIndexLow;
        const bool isDir=(item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
        if(item.dwVolumeSerialNumber!=parent.dwVolumeSerialNumber||itemId==rootId||
           (!isDir&&item.nNumberOfLinks!=1)||
           (item.dwFileAttributes&(FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|
           FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_ENCRYPTED)))return S_FALSE;
        std::vector<uint8_t> data(8192);DWORD used=0;
        auto hr=CfGetSyncRootInfoByHandle(h,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
        if(FAILED(hr))return hr;
        if(used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)||used>data.size())return S_FALSE;
        auto info=reinterpret_cast<const CF_SYNC_ROOT_STANDARD_INFO*>(data.data());
        cs_registration::Identity joint{};
        if(uint64_t(info->SyncRootFileId.QuadPart)!=rootId||
           info->SyncRootIdentityLength>used-offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)||
           (!cs_registration::is_legacy(info->SyncRootIdentity,info->SyncRootIdentityLength)&&
            !cs_registration::decode(info->SyncRootIdentity,info->SyncRootIdentityLength,parent,joint)))return S_FALSE;
        if(!(item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))
            return mark_local_excluded(h,isDir,refresh);
        if(!placeholder(h))return S_FALSE;
        std::vector<uint8_t> buffer;CF_PLACEHOLDER_STANDARD_INFO* prior=nullptr;
        hr=standard_info(h,buffer,prior);if(FAILED(hr))return hr;
        if(!is_local_exclusion_id(prior->FileIdentity,prior->FileIdentityLength))return S_FALSE;
        if(prior->PinState==CF_PIN_STATE_EXCLUDED)return S_OK;
        hr=CfSetPinState(h,CF_PIN_STATE_EXCLUDED,CF_SET_PIN_FLAG_NONE,nullptr);
        if(SUCCEEDED(hr))refresh.changed=true;
        return hr;
    }catch(...){return E_OUTOFMEMORY;}
}
// Operate on the identity observed by the agent. Never remove locally modified data.
int32_t cs_cache_policy(const wchar_t* path,const uint8_t* expected,uint32_t len,int action){
    if(action!=0&&action!=1)return E_INVALIDARG;
    ShellRefresh refresh(path);
    const bool exclude=action==1;
    constexpr auto& marker=local_exclusion_marker;
    const auto matches=[&](CF_PLACEHOLDER_STANDARD_INFO* i){
        return len==i->FileIdentityLength&&(!len||memcmp(expected,i->FileIdentity,len)==0);
    };
    bool cloud=false;
    bool directory=false;
    bool marked=false;
    {
        auto h=open(path,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
        directory=(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
        cloud=placeholder(h);
        if(!cloud){
            if(!exclude)return S_OK;
            if(len||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return HRESULT_FROM_WIN32(ERROR_RETRY);
        }else{
            std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;
            auto hr=standard_info(h,buf,i);if(FAILED(hr))return hr;
            if(!matches(i))return HRESULT_FROM_WIN32(ERROR_RETRY);
            marked=i->PinState==CF_PIN_STATE_EXCLUDED||
                (i->FileIdentityLength==sizeof(marker)-1&&memcmp(i->FileIdentity,marker,sizeof(marker)-1)==0);
            if(exclude&&i->PinState==CF_PIN_STATE_EXCLUDED)return S_OK;
            if(!exclude&&!marked&&directory)return S_OK;
            const auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
            const bool partial=(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK))!=0;
            // Ask the Rust owner to await hydration without holding this
            // handle. Retry exclusion only after rechecking the same identity.
            if(!directory&&partial&&(exclude||(!marked&&i->PinState==CF_PIN_STATE_PINNED)))
                return exclude?4:3;
            if(!exclude&&!marked)return S_OK;
        }
    }
    // Explorer may hold the directory open for enumeration. A directory pin
    // changes only metadata. Keep the exclusive data handle for file actions.
    auto h=directory?open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_WRITE):
        open(path,GENERIC_READ|GENERIC_WRITE,0);
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    if(((tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory||placeholder(h)!=cloud)
        return HRESULT_FROM_WIN32(ERROR_RETRY);
    if(!cloud){
        if(!exclude||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return HRESULT_FROM_WIN32(ERROR_RETRY);
        return mark_local_excluded(h,directory,refresh);
    }
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;
    auto hr=standard_info(h,buf,i);if(FAILED(hr))return hr;
    if(!matches(i))return HRESULT_FROM_WIN32(ERROR_RETRY);
    auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(state&CF_PLACEHOLDER_STATE_SYNC_ROOT)return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    if(exclude||marked){
        if(!directory&&(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK)))
            return HRESULT_FROM_WIN32(ERROR_FILE_OFFLINE);
        if(exclude){
            hr=CfSetPinState(h,CF_PIN_STATE_EXCLUDED,CF_SET_PIN_FLAG_NONE,nullptr);
            if(SUCCEEDED(hr))refresh.changed=true;
            return hr;
        }
        hr=CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
        if(FAILED(hr))return hr;
        refresh.changed=true;
        return CfRevertPlaceholder(h,CF_REVERT_FLAG_NONE,nullptr);
    }
    return S_FALSE;
}
// WPS rules may exclude an existing remote placeholder without downloading it.
// Preserve its validated identity and hydrated ranges. Unlike a marker created
// for an ordinary local file, inclusion need not revert the placeholder.
int32_t cs_exclusion_pin(const wchar_t* path,const uint8_t* expected,uint32_t len,int32_t exclude){
    ShellRefresh refresh(path);
    auto h=open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_WRITE);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    if(!placeholder(h))return HRESULT_FROM_WIN32(ERROR_RETRY);
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;
    auto hr=standard_info(h,buf,i);if(FAILED(hr))return hr;
    if(!len||i->FileIdentityLength!=len||memcmp(i->FileIdentity,expected,len)!=0)return HRESULT_FROM_WIN32(ERROR_RETRY);
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    if(CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag)&CF_PLACEHOLDER_STATE_SYNC_ROOT)
        return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    const auto pin=exclude?CF_PIN_STATE_EXCLUDED:CF_PIN_STATE_UNSPECIFIED;
    if(exclude?i->PinState==pin:i->PinState!=CF_PIN_STATE_EXCLUDED)return S_OK;
    hr=CfSetPinState(h,pin,CF_SET_PIN_FLAG_NONE,nullptr);
    if(SUCCEEDED(hr))refresh.changed=true;
    return hr;
}
int32_t cs_notify_sync_result(const wchar_t* path){
    if(!path||!*path)return E_INVALIDARG;
    try{
        if(GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES){
            return notify_shell(path)?S_OK:HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
        }
        const auto error=GetLastError();
        if(!known_missing_shell_path(error))return error?HRESULT_FROM_WIN32(error):E_FAIL;
        // The filesystem already reported the delete/rename; invalidate its
        // supported parent view, not a guessed item or global view.
        const auto display=shell_notification_path(path);
        return notify_shell_parent(display,true)?S_OK:HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
    }catch(...){return E_FAIL;}
}
// Called only from normal worker lifecycle ticks, never from a CF callback.
int32_t cs_provider_search_maintenance(void* ptr,int32_t* advice) noexcept {
    if(!ptr||!advice)return E_INVALIDARG;
    try{
        auto* c=static_cast<Context*>(ptr);
        std::unique_lock<std::mutex> lock(c->search_maintenance_mutex,std::try_to_lock);
        if(!lock.owns_lock())return S_FALSE;
        const auto now=GetTickCount64();
        if(now<c->next_search_retry)return S_FALSE;
        const auto state=cs_shell_search_scope_maintain(&c->search_ticket,c->search_repair_allowed);
        // Once inclusion or a deliberate/ambiguous boundary was observed,
        // never automatically recreate a missing scope in this connection.
        if(search_readiness_blocks_repair(state))c->search_repair_allowed=false;
        c->next_search_retry=GetTickCount64()+search_readiness_retry_ms(state);
        // Schedule from completion, not entry: querying the OS can take
        // time. Suppress duplicate advisories without suppressing the retry.
        const auto value=static_cast<int32_t>(state);
        if(c->last_search_advice==value)return S_FALSE;
        c->last_search_advice=value;*advice=value;return S_OK;
    }catch(...){return S_FALSE;}
}
int32_t cs_provider_status(void* ptr,int32_t status){
    if(!ptr)return E_INVALIDARG;
    auto* c=static_cast<Context*>(ptr);
    // Item-level sync failures are reported per-item via PKEY_LastSyncError/Warning
    // and parent IssueTree propagation. Never set CF_PROVIDER_STATUS_ERROR (0xC0000002),
    // which causes Windows Explorer to hide all status column icons across the sync root.
    const int32_t normalized=status==1?1:0;
    c->last_status.store(normalized,std::memory_order_relaxed);
    auto value=normalized==1?CF_PROVIDER_STATUS_SYNC_INCREMENTAL:CF_PROVIDER_STATUS_IDLE;
    auto hr=CfUpdateSyncProviderStatus(c->key,value);
    if(FAILED(hr)){
        std::unique_lock<std::mutex> lock(c->health_mutex,std::try_to_lock);
        if(lock.owns_lock())c->next_health_check=0;
    }
    return hr;
}
// Read the platform-reported CF_SYNC_ROOT_PROVIDER_INFO::ProviderStatus for diagnostics/health.
// Returns S_OK when populated, S_FALSE if not under a sync root, or a failing HRESULT.
int32_t cs_query_provider_status(const wchar_t* root,uint32_t* status_out){
    if(!root||!*root||!status_out)return E_INVALIDARG;
    *status_out=0;
    try{
        std::vector<uint8_t> buf(4096);DWORD used=0;
        const auto hr=CfGetSyncRootInfoByPath(root,CF_SYNC_ROOT_INFO_PROVIDER,buf.data(),static_cast<DWORD>(buf.size()),&used);
        if(no_sync_root(hr))return S_FALSE;
        if(FAILED(hr))return hr;
        if(used<sizeof(CF_SYNC_ROOT_PROVIDER_INFO))return E_INVALIDARG;
        *status_out=reinterpret_cast<const CF_SYNC_ROOT_PROVIDER_INFO*>(buf.data())->ProviderStatus;
        return S_OK;
    }catch(...){return E_FAIL;}
}
// Shared cross-driver Explorer status icon & SyncRoot health check + auto-repair.
// Outcomes: 0=healthy, 1=auto_repaired, 2=needs_elevated_repair, 3=provider_disconnected, 4=repair_failed.
int32_t cs_provider_explorer_health(void* ptr,int32_t force,int32_t* outcome_out,int32_t* detail_hr_out) noexcept {
    if(!ptr||!outcome_out||!detail_hr_out)return E_INVALIDARG;
    *outcome_out=0;*detail_hr_out=0;
    try{
        auto* c=static_cast<Context*>(ptr);
        std::unique_lock<std::mutex> lock(c->health_mutex,std::try_to_lock);
        if(!lock.owns_lock())return S_FALSE;
        const auto now=GetTickCount64();
        if(!force&&c->shell_registered&&now<c->next_health_check)return S_FALSE;
        const auto status_val=c->last_status.load(std::memory_order_relaxed)==1
            ?CF_PROVIDER_STATUS_SYNC_INCREMENTAL:CF_PROVIDER_STATUS_IDLE;
        const auto status_hr=CfUpdateSyncProviderStatus(c->key,status_val);
        int32_t outcome=0;
        int32_t detail=0;
        if(status_hr==HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_PROVIDER_TERMINATED)||
           status_hr==HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)||
           status_hr==HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)){
            outcome=3;
            detail=status_hr;
        }else{
            int32_t repaired=0;
            const auto repair_hr=cs_shell_verify_and_repair_sync_root(
                c->root_path.c_str(),c->scope_capability,0,&repaired);
            if(repair_hr==S_OK){
                c->shell_registered=true;
                if(repaired!=0){
                    (void)CfUpdateSyncProviderStatus(c->key,status_val);
                    outcome=1;
                    detail=repaired;
                }else{
                    outcome=0;
                    detail=0;
                }
            }else if(repair_hr==S_FALSE){
                // S_FALSE means cs_root_owned(root) != S_OK — never report healthy.
                c->shell_registered=false;
                outcome=3;
                detail=S_FALSE;
            }else{
                c->shell_registered=false;
                outcome=(repair_hr==E_ACCESSDENIED||repair_hr==HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))?2:4;
                detail=repair_hr;
            }
            if(outcome<=1){
                uint32_t prov_status=0;
                if(cs_query_provider_status(c->root_path.c_str(),&prov_status)==S_OK&&
                   (prov_status==CF_PROVIDER_STATUS_DISCONNECTED||
                    prov_status==CF_PROVIDER_STATUS_TERMINATED||
                    prov_status==CF_PROVIDER_STATUS_ERROR)){
                    (void)CfUpdateSyncProviderStatus(c->key,CF_PROVIDER_STATUS_CLEAR_FLAGS);
                    (void)CfUpdateSyncProviderStatus(c->key,status_val);
                    if(cs_query_provider_status(c->root_path.c_str(),&prov_status)==S_OK&&
                       (prov_status==CF_PROVIDER_STATUS_DISCONNECTED||
                        prov_status==CF_PROVIDER_STATUS_TERMINATED||
                        prov_status==CF_PROVIDER_STATUS_ERROR)){
                        outcome=3;
                        detail=static_cast<int32_t>(prov_status);
                    }
                }
            }
        }
        c->next_health_check=GetTickCount64()+((outcome==0||outcome==1)?60000ULL:15000ULL);
        const bool notify=force!=0||outcome==1||outcome!=c->last_health_outcome;
        c->last_health_outcome=outcome;
        if(!notify)return S_FALSE;
        *outcome_out=outcome;
        *detail_hr_out=detail;
        return S_OK;
    }catch(...){return S_FALSE;}
}
int32_t cs_reidentify(const wchar_t* path,const uint8_t* old,uint32_t oldlen,const uint8_t* identity,uint32_t len,uint64_t size){
    ShellRefresh refresh(path);
    auto h=open(path,relabel,0);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    if(!placeholder(h))return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* i=nullptr;auto hr=standard_info(h,buf,i);if(FAILED(hr))return hr;
    BY_HANDLE_FILE_INFORMATION f{};if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    uint64_t currentSize=(uint64_t(f.nFileSizeHigh)<<32)|f.nFileSizeLow;
    if(currentSize!=size||i->ModifiedDataSize.QuadPart!=0||i->FileIdentityLength!=oldlen||memcmp(i->FileIdentity,old,oldlen)!=0)
        return HRESULT_FROM_WIN32(ERROR_RETRY);
    // A namespace-only change preserves every hydrated range and the pin state.
    auto flags=CF_UPDATE_FLAG_MARK_IN_SYNC;
    if(i->InSyncState==CF_IN_SYNC_STATE_IN_SYNC)
        flags=static_cast<CF_UPDATE_FLAGS>(flags|CF_UPDATE_FLAG_VERIFY_IN_SYNC);
    hr=CfUpdatePlaceholder(h,nullptr,identity,len,nullptr,0,flags,nullptr,nullptr);
    if(SUCCEEDED(hr))refresh.changed=true;
    return hr;
}
int32_t cs_hide_local_directory(const wchar_t* path){
    auto h=open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    FILE_BASIC_INFO info{};
    if(!GetFileInformationByHandleEx(h,FileBasicInfo,&info,sizeof(info)))return HRESULT_FROM_WIN32(GetLastError());
    if(!(info.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
       ((info.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&!is_local_excluded_handle(h)))return E_INVALIDARG;
    if(info.FileAttributes&FILE_ATTRIBUTE_HIDDEN)return S_OK;
    info.FileAttributes|=FILE_ATTRIBUTE_HIDDEN;
    return SetFileInformationByHandle(h,FileBasicInfo,&info,sizeof(info))?S_OK:HRESULT_FROM_WIN32(GetLastError());
}
int32_t cs_cloud_volume(const wchar_t* root){
    auto directory=open(root,FILE_READ_ATTRIBUTES,sharing);
    if(!directory)return HRESULT_FROM_WIN32(GetLastError());
    wchar_t filesystem[32]{};
    if(!GetVolumeInformationByHandleW(directory,nullptr,0,nullptr,nullptr,nullptr,filesystem,32))
        return HRESULT_FROM_WIN32(GetLastError());
    return _wcsicmp(filesystem,L"NTFS")==0?S_OK:S_FALSE;
}
int32_t cs_connect(const wchar_t* root,ReadRange read,SubmitFetch submit,CacheProgress progress,void* user,int32_t reject_initial,int32_t wps_scope_capability,void (*checkpoint)(uint32_t),void** out) try {
    if(!out||!checkpoint||!root||!read||!submit)return E_INVALIDARG;
    *out=nullptr;
    checkpoint(1); // native root ownership
    if((reject_initial!=0&&reject_initial!=1)||(wps_scope_capability<0||wps_scope_capability>2))return E_INVALIDARG;
    auto context=std::make_unique<Context>();context->read=read;context->submit=submit;context->progress=progress;context->user=user;
    context->root_path=root;context->scope_capability=wps_scope_capability;
    context->hydration_admission.set_pause_reject(reject_initial!=0);
    CF_SYNC_REGISTRATION reg{};reg.StructSize=sizeof(reg);
    reg.ProviderName=L"CloudSync";reg.ProviderVersion=L"0.1";
    reg.ProviderId={0x47fd9afa,0x242a,0x4437,{0x91,0xf3,0x9a,0x5b,0x89,0x56,0x82,0x1c}};
    const char rootIdentity[]="CloudSync.Native";
    reg.SyncRootIdentity=rootIdentity;reg.SyncRootIdentityLength=sizeof(rootIdentity);
    CF_SYNC_POLICIES pol{};pol.StructSize=sizeof(pol);
    pol.Hydration.Primary=CF_HYDRATION_POLICY_PROGRESSIVE;
    // Let the platform reclaim clean, unpinned full files when Windows needs
    // space; pinned files are never auto-dehydrated.
    pol.Hydration.Modifier=CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED;
    pol.Population.Primary=CF_POPULATION_POLICY_ALWAYS_FULL;
    pol.InSync=CF_INSYNC_POLICY_TRACK_FILE_ALL;
    auto own=cs_root_owned(root);
    if(FAILED(own))return own;
    // Refuse a foreign or enclosing root before attempting registration.
    if(own!=S_OK){
        std::vector<uint8_t> data(8192);DWORD used=0;
        auto q=CfGetSyncRootInfoByPath(root,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
        if(SUCCEEDED(q))return E_ACCESSDENIED;
        if(!no_sync_root(q))return q;
    }
    // Only the current fresh-root admission may add a custom definition.
    // An old CF-only root must not be migrated during ordinary reconnection.
    const int32_t new_scope_registration=own!=S_OK?wps_scope_capability:0;
    cs_registration::Identity joint{};
    if(new_scope_registration==2){
        auto h=open(root,FILE_READ_ATTRIBUTES,sharing);
        BY_HANDLE_FILE_INFORMATION f{};
        if(!h||!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
        joint.volume=f.dwVolumeSerialNumber;joint.high=f.nFileIndexHigh;joint.low=f.nFileIndexLow;
        auto generated=CoCreateGuid(&joint.generation);
        if(FAILED(generated))return generated;
        reg.SyncRootIdentity=&joint;reg.SyncRootIdentityLength=sizeof joint;
    }
    int32_t shell_fallback_safe=0,shell_retry_safe=0;
    checkpoint(2); // Shell lookup or fresh registration
    auto shell=cs_shell_register_with_outcome(root,static_cast<const uint8_t*>(reg.SyncRootIdentity),reg.SyncRootIdentityLength,new_scope_registration,&shell_fallback_safe,&shell_retry_safe);
    own=cs_root_owned(root);
    if(FAILED(own))return own;
    HRESULT hr=S_OK;
    if(own!=S_OK){
        if(SUCCEEDED(shell))return E_ACCESSDENIED;
        // Do not create a new Cloud Filter root after a possibly mutating
        // WinRT attempt or conflicting registration. Existing exact Cloud
        // Filter ownership above is a separate reconnection authority.
        if(shell_fallback_safe!=1){
            bool cf_absent=false;
            if(new_scope_registration==0||new_scope_registration==1){
                std::vector<uint8_t> data(8192);DWORD used=0;
                auto q=CfGetSyncRootInfoByPath(root,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
                cf_absent=no_sync_root(q);
            }
            if(!cf_absent)return shell;
        }
        hr=CfRegisterSyncRoot(root,&reg,&pol,CF_REGISTER_FLAG_NONE);
        if(FAILED(hr))return hr;
        // The initial driver registration can attach Cloud Filter to a volume.
        // Retry Shell integration without unregistering any existing files.
        if(shell_retry_safe==1)shell=cs_shell_register_with_outcome(root,static_cast<const uint8_t*>(reg.SyncRootIdentity),reg.SyncRootIdentityLength,new_scope_registration,&shell_fallback_safe,&shell_retry_safe);
    }
    // A fresh explicitly requested V2 schema is not qualified merely by CF
    // ownership after a possibly mutating WinRT attempt. Preserve the root
    // and return the actual failure rather than connect a partial schema.
    if(!cs_registration::fresh_scope_terminal_allowed(new_scope_registration,shell))return FAILED(shell)?shell:E_ACCESSDENIED;
    if(FAILED(shell))std::fprintf(stderr,"CloudSync: Explorer registration unavailable (0x%08lx); using Cloud Filter registration.\n",static_cast<unsigned long>(shell));
    static const CF_CALLBACK_REGISTRATION callbacks[]={
        {CF_CALLBACK_TYPE_FETCH_DATA,fetch},
        {CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,cancel_fetch},
        {CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,notify_dehydrate},
        {CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,notify_dehydrate_completion},
        CF_CALLBACK_REGISTRATION_END};
    context->shell_registered=(shell==S_OK);
    if(shell==S_OK)(void)cs_shell_search_scope_capture(root,&context->search_ticket);
    checkpoint(3); // last operation before callbacks can run
    // CFAPI only guarantees the full placeholder path when requested.
    hr=CfConnectSyncRoot(root,callbacks,context.get(),
        CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO|CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,&context->key);
    if(FAILED(hr))return hr;
    (void)CfUpdateSyncProviderStatus(context->key,CF_PROVIDER_STATUS_IDLE);
    if(shell==S_OK)cs_shell_notify_sync_root_tree(root);
    *out=context.release();return S_OK;
}catch(const std::bad_alloc&){return E_OUTOFMEMORY;}
catch(...){return E_FAIL;}
int32_t cs_set_pause_hydration_reject(void* ptr,int32_t reject){
    if(!ptr||(reject!=0&&reject!=1))return E_INVALIDARG;
    static_cast<Context*>(ptr)->hydration_admission.set_pause_reject(reject!=0);
    return S_OK;
}
int32_t cs_begin_disconnect(void* ptr){
    if(ptr)static_cast<Context*>(ptr)->hydration_admission.begin_close();
    return S_OK;
}
int32_t cs_disconnect(void* ptr,int32_t terminal){
    if(terminal!=0&&terminal!=1)return E_INVALIDARG;
    if(!ptr)return S_OK;
    auto* c=static_cast<Context*>(ptr);
    c->hydration_admission.begin_close();
    auto hr=CfDisconnectSyncRoot(c->key);
    if(FAILED(hr)){
        // Existing explicit detach failure may resume; terminal failure holds
        // the context alive but rejects new fetches until process exit.
        c->hydration_admission.failed_close(terminal!=0);
        return hr;
    }
    {
        std::unique_lock<std::mutex> lock(c->mutex);
        c->drained.wait(lock,[&]{return c->active==0;});
    }
    cs_shell_progress_reset_root(c->root_path.c_str());
    delete c;
    return S_OK;
}
// Fresh registration admission only. Separate the held-handle metadata
// result from the raw CF query so INVALID_FUNCTION from an earlier Win32
// operation can never qualify an ordinary directory for registration.
int32_t cs_fresh_root_query(HANDLE held,int32_t* query){
    if(!held||held==INVALID_HANDLE_VALUE||!query)return E_INVALIDARG;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(held,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    constexpr DWORD special=FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if(!(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&special)||tag.ReparseTag||CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag)!=CF_PLACEHOLDER_STATE_NO_STATES)return S_FALSE;
    std::vector<uint8_t> data(8192);DWORD used=0;
    *query=CfGetSyncRootInfoByHandle(held,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
    return S_OK;
}
// Return S_OK only for an explicit CF absence result. An unavailable CF query
// (including ERROR_INVALID_FUNCTION) does not prove absence: the registry
// and volume attachment state can change independently of this query.
int32_t cs_sync_root_definitely_absent(const wchar_t* root){
    auto h=open(root,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION f{};if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    if(!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return S_FALSE;
    std::vector<uint8_t> data(8192);DWORD used=0;
    auto status=CfGetSyncRootInfoByPath(root,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
    if(status==HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)||status==HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE))return S_OK;
    return FAILED(status)?status:S_FALSE;
}
int32_t cs_root_owned(const wchar_t* root) try {
    auto h=open(root,FILE_READ_ATTRIBUTES,sharing);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION f{};if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    if(!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return E_INVALIDARG;
    std::vector<uint8_t> data(8192);DWORD used=0;
    auto hr=CfGetSyncRootInfoByPath(root,CF_SYNC_ROOT_INFO_STANDARD,data.data(),static_cast<DWORD>(data.size()),&used);
    if(no_sync_root(hr)&&!(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return S_FALSE;
    if(FAILED(hr))return hr;
    if(used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity))return E_INVALIDARG;
    auto* i=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO*>(data.data());
    cs_registration::Identity joint{};
    uint64_t fileId=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
    if(static_cast<uint64_t>(i->SyncRootFileId.QuadPart)!=fileId)return S_FALSE;
    if(used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)||i->SyncRootIdentityLength>used-offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity))return E_INVALIDARG;
    if(!cs_registration::is_legacy(i->SyncRootIdentity,i->SyncRootIdentityLength)&&
       !cs_registration::decode(i->SyncRootIdentity,i->SyncRootIdentityLength,f,joint))return S_FALSE;
    return S_OK;
}catch(const std::bad_alloc&){return E_OUTOFMEMORY;}
catch(...){return E_FAIL;}
static HRESULT revert_eligibility(HANDLE h,int allow_hydration){
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(state==CF_PLACEHOLDER_STATE_INVALID)return E_INVALIDARG;
    if(!(state&CF_PLACEHOLDER_STATE_PLACEHOLDER))return S_FALSE;
    if(state&CF_PLACEHOLDER_STATE_SYNC_ROOT)return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    if(!allow_hydration&&(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK)))
        return HRESULT_FROM_WIN32(ERROR_FILE_OFFLINE);
    return S_OK;
}
// Test residency before requesting access that could be denied for an
// offline file. Probe the actual exclusive open without converting data.
// cs_revert repeats the check because the probe does not reserve the file.
int32_t cs_check_local_revert(const wchar_t* path){
    bool work_excluded=false;
    {
        auto h=open(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);if(!h)return HRESULT_FROM_WIN32(GetLastError());
        auto eligible=revert_eligibility(h,0);
        if(eligible!=S_OK)return eligible;
        work_excluded=path_is_under_work_dir(path)&&is_local_excluded_handle(h);
    }
    if(work_excluded){
        Handle h(CreateFileW(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr));
        if(!h)return HRESULT_FROM_WIN32(GetLastError());
        return revert_eligibility(h,0);
    }
    auto h=open(path,GENERIC_READ|GENERIC_WRITE,0);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    return revert_eligibility(h,0);
}
// The conflict copy is already preserved remotely. Convert only the exact
// locally changed, fully resident item before ordinary history takes over.
static int32_t revert_conflict_handle(HANDLE h,uint64_t volume,uint64_t file,uint64_t root_file,
                           const uint8_t* identity,uint32_t length,uint64_t size,int expected_pin){
    if(!h||h==INVALID_HANDLE_VALUE||!identity||!length)return E_INVALIDARG;
    BY_HANDLE_FILE_INFORMATION f{};
    if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    if(f.dwVolumeSerialNumber!=volume||f.nNumberOfLinks!=1||
       ((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow)!=file||
       ((uint64_t(f.nFileSizeHigh)<<32)|f.nFileSizeLow)!=size)return S_FALSE;
    auto eligible=revert_eligibility(h,0);
    if(eligible!=S_OK)return eligible;
    std::vector<uint8_t> data;CF_PLACEHOLDER_STANDARD_INFO* info=nullptr;
    auto hr=standard_info(h,data,info);
    if(FAILED(hr))return hr;
    if(uint64_t(info->SyncRootFileId.QuadPart)!=root_file||info->InSyncState==CF_IN_SYNC_STATE_IN_SYNC||
       info->PinState==CF_PIN_STATE_EXCLUDED||(expected_pin==1&&info->PinState!=CF_PIN_STATE_PINNED)||(expected_pin==0&&info->PinState==CF_PIN_STATE_PINNED)||info->FileIdentityLength!=length||
       memcmp(info->FileIdentity,identity,length)!=0)return S_FALSE;
    return CfRevertPlaceholder(h,CF_REVERT_FLAG_NONE,nullptr);
}
static int32_t revert_conflict_exact(const wchar_t* path,uint64_t volume,uint64_t file,uint64_t root_file,const uint8_t* identity,uint32_t length,uint64_t size,int expected_pin){
    ShellRefresh refresh(path);Handle h(CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|(expected_pin>=0?FILE_FLAG_OPEN_NO_RECALL:0),nullptr));
    if(!h)return HRESULT_FROM_WIN32(GetLastError());const auto hr=revert_conflict_handle(h,volume,file,root_file,identity,length,size,expected_pin);refresh.changed=hr==S_OK;return hr;
}
int32_t cs_revert_conflict(const wchar_t* path,uint64_t volume,uint64_t file,uint64_t root_file,const uint8_t* identity,uint32_t length,uint64_t size){return revert_conflict_exact(path,volume,file,root_file,identity,length,size,-1);}
int32_t cs_revert_pinned_conflict_held(const wchar_t* path,HANDLE held,uint64_t volume,uint64_t file,uint64_t root_file,const uint8_t* identity,uint32_t length,uint64_t size){
    ShellRefresh refresh(path);const auto hr=revert_conflict_handle(held,volume,file,root_file,identity,length,size,1);refresh.changed=hr==S_OK;return hr;
}
int32_t cs_revert_unpinned_conflict_exact(const wchar_t* path,uint64_t volume,uint64_t file,uint64_t root_file,const uint8_t* identity,uint32_t length,uint64_t size){return revert_conflict_exact(path,volume,file,root_file,identity,length,size,0);}
int32_t cs_pin_conflict_exact(const wchar_t* path,uint64_t volume,uint64_t file,uint64_t root_file,const uint8_t* identity,uint32_t length,uint64_t size){
    if(!identity||!length)return E_INVALIDARG;
    ShellRefresh refresh(path);Handle h(CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr));if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION f{};if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    if(f.dwVolumeSerialNumber!=volume||f.nNumberOfLinks!=1||((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow)!=file||((uint64_t(f.nFileSizeHigh)<<32)|f.nFileSizeLow)!=size)return S_FALSE;
    FILE_ATTRIBUTE_TAG_INFO tag{};if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    const auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(state==CF_PLACEHOLDER_STATE_INVALID||!(state&CF_PLACEHOLDER_STATE_PLACEHOLDER)||(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK|CF_PLACEHOLDER_STATE_SYNC_ROOT)))return S_FALSE;
    std::vector<uint8_t> data;CF_PLACEHOLDER_STANDARD_INFO* info=nullptr;auto hr=standard_info(h,data,info);if(FAILED(hr))return hr;
    if(uint64_t(info->SyncRootFileId.QuadPart)!=root_file||info->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC||info->ModifiedDataSize.QuadPart!=0||info->PinState==CF_PIN_STATE_EXCLUDED||info->FileIdentityLength!=length||memcmp(info->FileIdentity,identity,length)!=0)return S_FALSE;
    if(info->PinState==CF_PIN_STATE_PINNED)return S_OK;
    hr=CfSetPinState(h,CF_PIN_STATE_PINNED,CF_SET_PIN_FLAG_NONE,nullptr);refresh.changed=SUCCEEDED(hr);return hr;
}
// Exact retained prior resident. The caller has a durable old-generation
// intent and actual provider scope. No generic path revert or hydration
// fallback; any sharing or unsafe state failure retains the old object.
int32_t cs_revert_retained_exact(const wchar_t* path,uint64_t volume,const uint8_t* full_id,uint64_t root_file,
                               const uint8_t* identity,uint32_t length,uint64_t size){
    if(!path||!*path||!full_id||!identity||!length||!root_file)return E_INVALIDARG;
    ShellRefresh refresh(path);
    Handle h(CreateFileW(path,GENERIC_READ|GENERIC_WRITE,
        FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr));
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION f{};FILE_ID_INFO full{};
    if(!GetFileInformationByHandle(h,&f)||!GetFileInformationByHandleEx(h,FileIdInfo,&full,sizeof(full)))
        return HRESULT_FROM_WIN32(GetLastError());
    if(full.VolumeSerialNumber!=volume||memcmp(full.FileId.Identifier,full_id,16)!=0||
       f.nNumberOfLinks!=1||((uint64_t(f.nFileSizeHigh)<<32)|f.nFileSizeLow)!=size)return S_FALSE;
    if(revert_eligibility(h,0)!=S_OK)return S_FALSE;
    std::vector<uint8_t> data;CF_PLACEHOLDER_STANDARD_INFO* info=nullptr;
    auto hr=standard_info(h,data,info);if(FAILED(hr))return hr;
    if(uint64_t(info->SyncRootFileId.QuadPart)!=root_file||info->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC||
       info->ModifiedDataSize.QuadPart!=0||uint64_t(info->OnDiskDataSize.QuadPart)!=size||
       info->PinState==CF_PIN_STATE_EXCLUDED||info->FileIdentityLength!=length||memcmp(info->FileIdentity,identity,length)!=0)
        return S_FALSE;
    hr=CfRevertPlaceholder(h,CF_REVERT_FLAG_NONE,nullptr);refresh.changed=SUCCEEDED(hr);return hr;
}
int32_t cs_revert(const wchar_t* path,int allow_hydration){
    ShellRefresh refresh(path);
    auto h=open(path,GENERIC_READ|GENERIC_WRITE,0);
    if(!h){
        const DWORD openErr=GetLastError();
        if(!path_is_under_work_dir(path))return HRESULT_FROM_WIN32(openErr);
        Handle probe(CreateFileW(path,FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr));
        if(!probe||!is_local_excluded_handle(probe))return HRESULT_FROM_WIN32(openErr);
        Handle shared(CreateFileW(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr));
        if(!shared)return HRESULT_FROM_WIN32(GetLastError());
        if(!is_local_excluded_handle(shared))return HRESULT_FROM_WIN32(ERROR_RETRY);
        auto eligible=revert_eligibility(shared,0);
        if(eligible!=S_OK)return eligible;
        auto hr=CfRevertPlaceholder(shared,CF_REVERT_FLAG_NONE,nullptr);
        if(SUCCEEDED(hr))refresh.changed=true;
        return hr;
    }
    auto eligible=revert_eligibility(h,allow_hydration);
    if(eligible!=S_OK)return eligible;
    auto hr=CfRevertPlaceholder(h,CF_REVERT_FLAG_NONE,nullptr);
    if(SUCCEEDED(hr))refresh.changed=true;
    return hr;
}
int32_t cs_unregister(const wchar_t* root){
    auto own=cs_root_owned(root);if(FAILED(own))return own;if(own!=S_OK)return E_ACCESSDENIED;
    auto shell=cs_shell_unregister(root);
    if(shell==S_OK){
        own=cs_root_owned(root);if(FAILED(own))return own;
        const auto hr=own==S_OK?CfUnregisterSyncRoot(root):S_OK;
        if(SUCCEEDED(hr))(void)cs_shell_hydration_index_cleanup(root);
        return hr;
    }
    if(FAILED(shell))return shell;
    const auto hr=CfUnregisterSyncRoot(root);
    if(SUCCEEDED(hr))(void)cs_shell_hydration_index_cleanup(root);
    return hr;
}
int32_t cs_create_version(const wchar_t* dir,const wchar_t* name,int64_t size,uint64_t modified,const uint8_t* id,uint32_t len){
    CF_PLACEHOLDER_CREATE_INFO p{};p.RelativeFileName=name;p.FsMetadata=metadata(size);
    if(modified){
        const auto ft=116444736000000000ULL+modified/100;
        p.FsMetadata.BasicInfo.LastWriteTime.QuadPart=ft;
        p.FsMetadata.BasicInfo.CreationTime.QuadPart=ft;
        p.FsMetadata.BasicInfo.ChangeTime.QuadPart=ft;
        p.FsMetadata.BasicInfo.LastAccessTime.QuadPart=ft;
    }
    p.FileIdentity=id;p.FileIdentityLength=len;p.Flags=CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
    DWORD processed=0;auto hr=CfCreatePlaceholders(dir,&p,1,CF_CREATE_FLAG_NONE,&processed);
    if(FAILED(hr))return hr;if(processed!=1)return E_FAIL;
    if(SUCCEEDED(p.Result))notify_created(dir,name);
    return p.Result;
}
int32_t cs_create(const wchar_t* dir,const wchar_t* name,int64_t size,const uint8_t* id,uint32_t len){
    CF_PLACEHOLDER_CREATE_INFO p{};p.RelativeFileName=name;p.FsMetadata=metadata(size);
    p.FileIdentity=id;p.FileIdentityLength=len;p.Flags=CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
    DWORD processed=0;auto hr=CfCreatePlaceholders(dir,&p,1,CF_CREATE_FLAG_NONE,&processed);
    if(FAILED(hr))return hr;if(processed!=1)return E_FAIL;
    if(SUCCEEDED(p.Result))notify_created(dir,name);
    return p.Result;
}
int32_t cs_replace(const wchar_t* path,const uint8_t* old,uint32_t oldlen,const uint8_t* id,uint32_t len,int64_t size,int remove){
    ShellRefresh refresh(path);
    auto h=open(path,relabel|DELETE,0);if(!h)return HRESULT_FROM_WIN32(GetLastError());
    if(!placeholder(h))return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* i=nullptr;auto hr=info(h,buf,i);if(FAILED(hr))return hr;
    if(i->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC)return S_FALSE;
    if(i->FileIdentityLength!=oldlen||memcmp(i->FileIdentity,old,oldlen)!=0)return HRESULT_FROM_WIN32(ERROR_RETRY);
    if(remove){
        FILE_DISPOSITION_INFO d{TRUE};
        if(!SetFileInformationByHandle(h,FileDispositionInfo,&d,sizeof d))return HRESULT_FROM_WIN32(GetLastError());
        refresh.changed=true;refresh.removed=true;return S_OK;
    }
    const bool pinned=i->PinState==CF_PIN_STATE_PINNED;
    if(pinned){hr=CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);if(FAILED(hr))return hr;refresh.changed=true;}
    auto m=metadata(size);
    hr=CfUpdatePlaceholder(h,&m,id,len,nullptr,0,static_cast<CF_UPDATE_FLAGS>(CF_UPDATE_FLAG_VERIFY_IN_SYNC|CF_UPDATE_FLAG_MARK_IN_SYNC|CF_UPDATE_FLAG_DEHYDRATE),nullptr,nullptr);
    if(SUCCEEDED(hr))refresh.changed=true;
    if(pinned){
        auto pin=CfSetPinState(h,CF_PIN_STATE_PINNED,CF_SET_PIN_FLAG_NONE,nullptr);
        if(SUCCEEDED(hr)&&FAILED(pin))hr=pin;
        if(SUCCEEDED(hr))return 3; // owner hydrates the verified replacement asynchronously
    }
    return hr;
}
static bool sync_directory_id(const CF_PLACEHOLDER_BASIC_INFO* state){
    static constexpr char current[]="CloudSync.Directory.v1";
    static constexpr char legacy[]="CloudSync.WPS.Directory.v1";
    return (state->FileIdentityLength==sizeof(current)-1&&!memcmp(state->FileIdentity,current,sizeof(current)-1))||
           (state->FileIdentityLength==sizeof(legacy)-1&&!memcmp(state->FileIdentity,legacy,sizeof(legacy)-1));
}
// In-sync directory rows suppress volatile progress. Share the exact held
// directory across overlapping hydration callbacks and ordinary plans. The
// registry lock never covers CF calls, Shell notifications or filesystem I/O.
extern "C++" {
struct DirectoryReadState {
    uint64_t volume,id,root=0;
    std::mutex mutex;
    Handle held;
    int64_t stamp=0;
    size_t users=0;
    DirectoryReadState(uint64_t v,uint64_t i):volume(v),id(i){}
};
using DirectoryReadRef=std::shared_ptr<DirectoryReadState>;
static DirectoryReadRef directory_read_state(uint64_t volume,uint64_t id) noexcept {
    try{
        static std::mutex registry;
        static std::vector<std::weak_ptr<DirectoryReadState>> entries;
        std::lock_guard guard(registry);
        for(auto it=entries.begin();it!=entries.end();){
            auto state=it->lock();
            if(!state){it=entries.erase(it);continue;}
            if(state->volume==volume&&state->id==id)return state;
            ++it;
        }
        auto state=std::make_shared<DirectoryReadState>(volume,id);
        entries.emplace_back(state);
        return state;
    }catch(...){return {};}
}
// The FFI token is opaque. Both callers return it only to cs_end_directory_read.
static void* begin_directory_read(const wchar_t* path,int64_t* stamp,uint64_t volume,
                                  uint64_t file_id,uint64_t root_id) noexcept {
    try{
        if(!path||!stamp){folder_guard_trace(1,E_INVALIDARG);return nullptr;}
        auto h=open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,sharing);
        BY_HANDLE_FILE_INFORMATION f{};
        if(!h){folder_guard_trace(2,HRESULT_FROM_WIN32(GetLastError()));return nullptr;}
        if(!GetFileInformationByHandle(h,&f)){folder_guard_trace(3,HRESULT_FROM_WIN32(GetLastError()));return nullptr;}
        if(!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
           !(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||!placeholder(h)){folder_guard_trace(4,S_FALSE);return nullptr;}
        const uint64_t id=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
        if(root_id&&(f.dwVolumeSerialNumber!=volume||id!=file_id||id==root_id)){folder_guard_trace(5,E_ACCESSDENIED);return nullptr;}
        auto entry=directory_read_state(f.dwVolumeSerialNumber,id);
        if(!entry){folder_guard_trace(6,E_OUTOFMEMORY);return nullptr;}
        auto token=std::make_unique<DirectoryReadRef>(entry);
        std::lock_guard guard(entry->mutex);
        FILE_BASIC_INFO basic{};
        std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
        if(!GetFileInformationByHandleEx(h,FileBasicInfo,&basic,sizeof(basic))){folder_guard_trace(7,HRESULT_FROM_WIN32(GetLastError()));return nullptr;}
        const auto read=info(h,buf,state);
        if(FAILED(read)){folder_guard_trace(8,read);return nullptr;}
        if(!sync_directory_id(state)){folder_guard_trace(9,S_FALSE);return nullptr;}
        if(state->PinState==CF_PIN_STATE_EXCLUDED){folder_guard_trace(10,S_FALSE);return nullptr;}
        if(root_id&&uint64_t(state->SyncRootFileId.QuadPart)!=root_id){folder_guard_trace(11,E_ACCESSDENIED);return nullptr;}
        if(entry->users){
            if(entry->root!=uint64_t(state->SyncRootFileId.QuadPart)||
               state->InSyncState!=CF_IN_SYNC_STATE_NOT_IN_SYNC){folder_guard_trace(12,S_FALSE);return nullptr;}
        }else{
            if(state->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC){folder_guard_trace(13,S_FALSE);return nullptr;}
            const auto changed=CfSetInSyncState(h,CF_IN_SYNC_STATE_NOT_IN_SYNC,CF_SET_IN_SYNC_FLAG_NONE,nullptr);
            if(FAILED(changed)){folder_guard_trace(14,changed);return nullptr;}
            entry->stamp=basic.LastWriteTime.QuadPart;
            entry->root=uint64_t(state->SyncRootFileId.QuadPart);
            entry->held=std::move(h);
        }
        ++entry->users;
        *stamp=entry->stamp;
        folder_guard_trace(0,S_OK);return token.release();
    }catch(...){folder_guard_trace(15,E_FAIL);return nullptr;}
}
} // C++ helpers
void* cs_begin_directory_read(const wchar_t* path,int64_t* stamp){
    return begin_directory_read(path,stamp,0,0,0);
}
void* cs_begin_directory_transfer(const wchar_t* path,int64_t* stamp,uint64_t volume,
                                  uint64_t file_id,uint64_t root_id){
    if(!volume||!file_id||!root_id)return nullptr;
    return begin_directory_read(path,stamp,volume,file_id,root_id);
}
void cs_end_directory_read(void* raw,int64_t stamp){
    if(!raw)return;
    std::unique_ptr<DirectoryReadRef> token(static_cast<DirectoryReadRef*>(raw));
    try{
        auto& entry=**token;
        std::lock_guard guard(entry.mutex);
        if(--entry.users)return;
        Handle h=std::move(entry.held);
        FILE_BASIC_INFO basic{};
        std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
        if(entry.stamp==stamp&&GetFileInformationByHandleEx(h,FileBasicInfo,&basic,sizeof(basic))&&
           basic.LastWriteTime.QuadPart==stamp&&SUCCEEDED(info(h,buf,state))&&sync_directory_id(state)&&
           uint64_t(state->SyncRootFileId.QuadPart)==entry.root&&state->PinState!=CF_PIN_STATE_EXCLUDED&&
           state->InSyncState==CF_IN_SYNC_STATE_NOT_IN_SYNC)
            CfSetInSyncState(h,CF_IN_SYNC_STATE_IN_SYNC,CF_SET_IN_SYNC_FLAG_NONE,nullptr);
    }catch(...){/* Leave uncertain state for the next verified pass. */}
}
int32_t cs_mark_synced_directory(const wchar_t* path,uint64_t volume,uint64_t file_id,int* verified){
    if(!verified)return E_POINTER;
    *verified=0;
    ShellRefresh refresh(path);
    auto h=open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,sharing);
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION f{};
    if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    if(!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||f.dwVolumeSerialNumber!=volume||
       ((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow)!=file_id)return E_INVALIDARG;
    auto activity=directory_read_state(volume,file_id);
    if(!activity)return E_OUTOFMEMORY;
    std::lock_guard guard(activity->mutex);
    if(activity->users)return S_FALSE;
    static constexpr char marker[]="CloudSync.Directory.v1";
    HRESULT hr;
    if(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT){
        if(!placeholder(h))return S_FALSE;
        std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
        hr=info(h,buf,state);if(FAILED(hr))return hr;
        if(!sync_directory_id(state)||state->PinState==CF_PIN_STATE_EXCLUDED)return S_FALSE;
        // Distinguish an owned, already-current directory from a foreign
        // reparse point or an opt-out. Only the former can retire stale UI.
        if(state->InSyncState==CF_IN_SYNC_STATE_IN_SYNC){*verified=1;return S_FALSE;}
        hr=CfSetInSyncState(h,CF_IN_SYNC_STATE_IN_SYNC,CF_SET_IN_SYNC_FLAG_NONE,nullptr);
    }else{
        // Fully enumerated by the provider, never enable on-demand population.
        hr=CfConvertToPlaceholder(h,marker,sizeof(marker)-1,CF_CONVERT_FLAG_MARK_IN_SYNC,nullptr,nullptr);
    }
    refresh.changed=hr==S_OK;
    if(refresh.changed)*verified=1;
    return hr;
}
// Only the admitted ordinary replacement may become a placeholder. Never
// update an intervening CF identity or clear an existing exclusion/pin.
int32_t cs_mark_conflict_fresh_exact(const wchar_t* path,const uint8_t* id,uint32_t len,uint64_t size,uint64_t modified,uint64_t volume,uint64_t file_id){
    if(!id||!len)return E_INVALIDARG;
    ShellRefresh refresh(path);Handle h(CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr));if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION i{};if(!GetFileInformationByHandle(h,&i))return HRESULT_FROM_WIN32(GetLastError());
    const uint64_t currentSize=(uint64_t(i.nFileSizeHigh)<<32)|i.nFileSizeLow;
    const uint64_t ft=(uint64_t(i.ftLastWriteTime.dwHighDateTime)<<32)|i.ftLastWriteTime.dwLowDateTime;
    const uint64_t ns=ft>=116444736000000000ULL?(ft-116444736000000000ULL)*100:0;
    constexpr DWORD forbidden=FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if(i.nNumberOfLinks!=1||(i.dwFileAttributes&forbidden)||currentSize!=size||ns!=modified||i.dwVolumeSerialNumber!=volume||((uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow)!=file_id)return S_FALSE;
    const auto hr=CfConvertToPlaceholder(h,id,len,CF_CONVERT_FLAG_MARK_IN_SYNC,nullptr,nullptr);refresh.changed=SUCCEEDED(hr);return hr;
}
int32_t cs_mark(const wchar_t* path,const uint8_t* id,uint32_t len,uint64_t size,uint64_t modified,uint64_t volume,uint64_t file_id){
    ShellRefresh refresh(path);
    struct ReadonlyRestore {
        const wchar_t* path=nullptr; DWORD saved_attrs=0; bool active=false;
        ~ReadonlyRestore(){ if(active&&path) SetFileAttributesW(path,saved_attrs); }
    } ro_restore;
    // Shell icon extraction, preview and scanners can hold read handles.
    // Continue to deny writers and replacement through verification + mark.
    auto h=open(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ);
    if(!h){
        auto error=GetLastError();
        if(error==ERROR_ACCESS_DENIED){
            const DWORD attrs=GetFileAttributesW(path);
            if(attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_READONLY)&&!(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))){
                if(SetFileAttributesW(path,attrs&~FILE_ATTRIBUTE_READONLY)){
                    ro_restore.path=path;ro_restore.saved_attrs=attrs;ro_restore.active=true;
                    h=open(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ);
                    if(!h)error=GetLastError();
                }
            }
        }
        if(!h){
            if(error!=ERROR_SHARING_VIOLATION)return HRESULT_FROM_WIN32(error);
            // An Explorer preview or scanner may hold a read-only share. CFAPI
            // permits WRITE_DAC instead of WRITE_DATA for Convert/Update. This
            // request does not change any ACL, relax sharing or permit a writer.
            h=open(path,GENERIC_READ|WRITE_DAC,FILE_SHARE_READ);
            if(!h)return HRESULT_FROM_WIN32(GetLastError());
        }
    }
    BY_HANDLE_FILE_INFORMATION i{};if(!GetFileInformationByHandle(h,&i))return HRESULT_FROM_WIN32(GetLastError());
    uint64_t currentSize=(uint64_t(i.nFileSizeHigh)<<32)|i.nFileSizeLow;
    uint64_t ft=(uint64_t(i.ftLastWriteTime.dwHighDateTime)<<32)|i.ftLastWriteTime.dwLowDateTime;
    uint64_t ns=ft>=116444736000000000ULL?(ft-116444736000000000ULL)*100:0;
    if(currentSize!=size||ns!=modified||i.dwVolumeSerialNumber!=volume||((uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow)!=file_id)return HRESULT_FROM_WIN32(ERROR_RETRY);
    const bool was_cloud=placeholder(h);
    HRESULT hr=S_OK;
    if(was_cloud){
        std::vector<uint8_t> prev_buf;CF_PLACEHOLDER_BASIC_INFO* prev=nullptr;
        hr=info(h,prev_buf,prev);if(FAILED(hr))return hr;
        if(is_resident_synced_id(prev->FileIdentity,prev->FileIdentityLength)){
            // Transitioning from resident-only back to an on-demand placeholder:
            // revert first to clear sticky ALWAYS_FULL and PIN_PINNED state.
            hr=CfRevertPlaceholder(h,CF_REVERT_FLAG_NONE,nullptr);
            if(FAILED(hr))return hr;
            hr=CfConvertToPlaceholder(h,id,len,CF_CONVERT_FLAG_MARK_IN_SYNC,nullptr,nullptr);
        }else{
            hr=CfUpdatePlaceholder(h,nullptr,id,len,nullptr,0,CF_UPDATE_FLAG_MARK_IN_SYNC,nullptr,nullptr);
        }
    }else{
        hr=CfConvertToPlaceholder(h,id,len,CF_CONVERT_FLAG_MARK_IN_SYNC,nullptr,nullptr);
    }
    if(FAILED(hr))return hr;
    refresh.changed=true;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
    hr=info(h,buf,state);if(FAILED(hr))return hr;
    if(state->PinState==CF_PIN_STATE_EXCLUDED)return CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
    return S_OK;
}
int32_t cs_mark_resident(const wchar_t* path,const uint8_t* id,uint32_t len,uint64_t size,uint64_t modified,uint64_t volume,uint64_t file_id){
    if(!path||!*path||!is_resident_synced_v2_id(id,len))return E_INVALIDARG;
    ShellRefresh refresh(path);
    struct ReadonlyRestore {
        const wchar_t* path=nullptr; DWORD saved_attrs=0; bool active=false;
        ~ReadonlyRestore(){ if(active&&path) SetFileAttributesW(path,saved_attrs); }
    } ro_restore;
    auto h=open(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ);
    if(!h){
        auto error=GetLastError();
        if(error==ERROR_ACCESS_DENIED){
            const DWORD attrs=GetFileAttributesW(path);
            if(attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_READONLY)&&!(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))){
                if(SetFileAttributesW(path,attrs&~FILE_ATTRIBUTE_READONLY)){
                    ro_restore.path=path;ro_restore.saved_attrs=attrs;ro_restore.active=true;
                    h=open(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ);
                    if(!h)error=GetLastError();
                }
            }
        }
        if(!h){
            if(error!=ERROR_SHARING_VIOLATION)return HRESULT_FROM_WIN32(error);
            h=open(path,GENERIC_READ|WRITE_DAC,FILE_SHARE_READ);
            if(!h)return HRESULT_FROM_WIN32(GetLastError());
        }
    }
    BY_HANDLE_FILE_INFORMATION i{};if(!GetFileInformationByHandle(h,&i))return HRESULT_FROM_WIN32(GetLastError());
    constexpr DWORD forbidden=FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if(i.dwFileAttributes&forbidden)return HRESULT_FROM_WIN32(ERROR_FILE_OFFLINE);
    uint64_t currentSize=(uint64_t(i.nFileSizeHigh)<<32)|i.nFileSizeLow;
    uint64_t ft=(uint64_t(i.ftLastWriteTime.dwHighDateTime)<<32)|i.ftLastWriteTime.dwLowDateTime;
    uint64_t ns=ft>=116444736000000000ULL?(ft-116444736000000000ULL)*100:0;
    if(currentSize!=size||ns!=modified||i.dwVolumeSerialNumber!=volume||((uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow)!=file_id)
        return HRESULT_FROM_WIN32(ERROR_RETRY);
    if(placeholder(h)){
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
        const auto pstate=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
        if(pstate==CF_PLACEHOLDER_STATE_INVALID||(pstate&CF_PLACEHOLDER_STATE_SYNC_ROOT))return S_FALSE;
        if(pstate&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK))
            return HRESULT_FROM_WIN32(ERROR_FILE_OFFLINE);
        std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* stdinfo=nullptr;
        auto hr=standard_info(h,buf,stdinfo);if(FAILED(hr))return hr;
        const bool was_v1=is_resident_synced_v1_id(stdinfo->FileIdentity,stdinfo->FileIdentityLength);
        const auto prev_pin=stdinfo->PinState;
        if(stdinfo->FileIdentityLength==len&&memcmp(stdinfo->FileIdentity,id,len)==0&&
           stdinfo->InSyncState==CF_IN_SYNC_STATE_IN_SYNC&&
           prev_pin!=CF_PIN_STATE_EXCLUDED&&prev_pin!=CF_PIN_STATE_UNPINNED){
            return S_OK;
        }
        hr=CfUpdatePlaceholder(h,nullptr,id,len,nullptr,0,
            static_cast<CF_UPDATE_FLAGS>(CF_UPDATE_FLAG_MARK_IN_SYNC|CF_UPDATE_FLAG_ALWAYS_FULL),nullptr,nullptr);
        if(FAILED(hr))return hr;
        refresh.changed=true;
        // Never force CF_PIN_STATE_PINNED. Relax v1 auto-pinned placeholders
        // once to UNSPECIFIED, and clear EXCLUDED/UNPINNED. Explicit user pins
        // on v2 placeholders are preserved.
        if((was_v1&&prev_pin==CF_PIN_STATE_PINNED)||prev_pin==CF_PIN_STATE_EXCLUDED||prev_pin==CF_PIN_STATE_UNPINNED){
            return CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
        }
        std::vector<uint8_t> post_buf;CF_PLACEHOLDER_BASIC_INFO* post=nullptr;
        if(SUCCEEDED(info(h,post_buf,post))&&!was_v1&&prev_pin==CF_PIN_STATE_UNSPECIFIED&&post->PinState==CF_PIN_STATE_PINNED){
            return CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
        }
        return S_OK;
    }else{
        if(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)return S_FALSE;
        auto hr=CfConvertToPlaceholder(h,id,len,
            static_cast<CF_CONVERT_FLAGS>(CF_CONVERT_FLAG_MARK_IN_SYNC|CF_CONVERT_FLAG_ALWAYS_FULL),nullptr,nullptr);
        if(FAILED(hr))return hr;
        refresh.changed=true;
        std::vector<uint8_t> post_buf;CF_PLACEHOLDER_BASIC_INFO* post=nullptr;
        if(SUCCEEDED(info(h,post_buf,post))&&(post->PinState==CF_PIN_STATE_EXCLUDED||post->PinState==CF_PIN_STATE_UNPINNED)){
            return CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
        }
        return S_OK;
    }
}
int32_t cs_repin_resident(const wchar_t* path,const uint8_t* expected,uint32_t len){
    if(!path||!*path||!is_resident_synced_id(expected,len))return E_INVALIDARG;
    ShellRefresh refresh(path);
    auto h=open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_WRITE);
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    if(!placeholder(h))return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
    auto hr=info(h,buf,state);if(FAILED(hr))return hr;
    if(state->FileIdentityLength!=len||memcmp(state->FileIdentity,expected,len)!=0)return HRESULT_FROM_WIN32(ERROR_RETRY);
    if(state->PinState!=CF_PIN_STATE_UNPINNED)return S_OK;
    // Reset unpinned intent to UNSPECIFIED (hollow green check), never PIN_PINNED.
    hr=CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
    if(SUCCEEDED(hr))refresh.changed=true;
    return hr;
}
int32_t cs_migrate_resident_v1(const wchar_t* path,const uint8_t* old_v1,uint32_t old_len,const uint8_t* new_v2,uint32_t new_len){
    if(!path||!*path||!is_resident_synced_v1_id(old_v1,old_len)||!is_resident_synced_v2_id(new_v2,new_len))return E_INVALIDARG;
    constexpr uint32_t prefix_len=static_cast<uint32_t>(sizeof(resident_synced_prefix_v2)-1);
    if(memcmp(old_v1+prefix_len,new_v2+prefix_len,64)!=0)return E_INVALIDARG;
    ShellRefresh refresh(path);
    struct ReadonlyRestore {
        const wchar_t* path=nullptr; DWORD saved_attrs=0; bool active=false;
        ~ReadonlyRestore(){ if(active&&path) SetFileAttributesW(path,saved_attrs); }
    } ro_restore;
    auto h=open(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ);
    if(!h){
        auto error=GetLastError();
        if(error==ERROR_ACCESS_DENIED){
            const DWORD attrs=GetFileAttributesW(path);
            if(attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_READONLY)&&!(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))){
                if(SetFileAttributesW(path,attrs&~FILE_ATTRIBUTE_READONLY)){
                    ro_restore.path=path;ro_restore.saved_attrs=attrs;ro_restore.active=true;
                    h=open(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ);
                    if(!h)error=GetLastError();
                }
            }
        }
        if(!h){
            if(error!=ERROR_SHARING_VIOLATION)return HRESULT_FROM_WIN32(error);
            h=open(path,GENERIC_READ|WRITE_DAC,FILE_SHARE_READ);
            if(!h)return HRESULT_FROM_WIN32(GetLastError());
        }
    }
    if(!placeholder(h))return S_FALSE;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    const auto pstate=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(pstate==CF_PLACEHOLDER_STATE_INVALID||(pstate&CF_PLACEHOLDER_STATE_SYNC_ROOT)||
       (pstate&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK)))return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* stdinfo=nullptr;
    auto hr=standard_info(h,buf,stdinfo);if(FAILED(hr))return hr;
    if(stdinfo->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC||stdinfo->ModifiedDataSize.QuadPart!=0||
       stdinfo->PinState==CF_PIN_STATE_EXCLUDED||stdinfo->FileIdentityLength!=old_len||
       memcmp(stdinfo->FileIdentity,old_v1,old_len)!=0)return S_FALSE;
    hr=CfUpdatePlaceholder(h,nullptr,new_v2,new_len,nullptr,0,
        static_cast<CF_UPDATE_FLAGS>(CF_UPDATE_FLAG_VERIFY_IN_SYNC|CF_UPDATE_FLAG_MARK_IN_SYNC|CF_UPDATE_FLAG_ALWAYS_FULL),nullptr,nullptr);
    if(FAILED(hr))return hr;
    refresh.changed=true;
    if(stdinfo->PinState==CF_PIN_STATE_PINNED||stdinfo->PinState==CF_PIN_STATE_UNPINNED){
        return CfSetPinState(h,CF_PIN_STATE_UNSPECIFIED,CF_SET_PIN_FLAG_NONE,nullptr);
    }
    return S_OK;
}
int32_t cs_set_pin_state_exact(const wchar_t* path,const uint8_t* expected,uint32_t len,int32_t pin){
    if(!path||!*path||(pin!=CF_PIN_STATE_UNSPECIFIED&&pin!=CF_PIN_STATE_PINNED&&pin!=CF_PIN_STATE_UNPINNED)||(!expected&&len))return E_INVALIDARG;
    ShellRefresh refresh(path);
    auto h=open(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_WRITE);
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    if(!placeholder(h))return S_FALSE;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return HRESULT_FROM_WIN32(GetLastError());
    const auto pstate=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(pstate==CF_PLACEHOLDER_STATE_INVALID||(pstate&CF_PLACEHOLDER_STATE_SYNC_ROOT))return S_FALSE;
    const bool is_dir=(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
    if(!len&&!is_dir)return E_INVALIDARG;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
    auto hr=info(h,buf,state);if(FAILED(hr))return hr;
    if(state->PinState==CF_PIN_STATE_EXCLUDED)return S_FALSE;
    if(len&&(state->FileIdentityLength!=len||memcmp(state->FileIdentity,expected,len)!=0))return HRESULT_FROM_WIN32(ERROR_RETRY);
    if(state->PinState==pin)return S_OK;
    hr=CfSetPinState(h,static_cast<CF_PIN_STATE>(pin),CF_SET_PIN_FLAG_NONE,nullptr);
    if(SUCCEEDED(hr))refresh.changed=true;
    return hr;
}
int32_t cs_revert_resident_exact(const wchar_t* path,uint64_t volume,uint64_t file_id,uint64_t size,uint64_t modified){
    if(!path||!*path||!file_id)return E_INVALIDARG;
    ShellRefresh refresh(path);
    Handle h(CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr));
    if(!h)return HRESULT_FROM_WIN32(GetLastError());
    BY_HANDLE_FILE_INFORMATION f{};
    if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
    const uint64_t currentSize=(uint64_t(f.nFileSizeHigh)<<32)|f.nFileSizeLow;
    const uint64_t ft=(uint64_t(f.ftLastWriteTime.dwHighDateTime)<<32)|f.ftLastWriteTime.dwLowDateTime;
    const uint64_t ns=ft>=116444736000000000ULL?(ft-116444736000000000ULL)*100:0;
    if(f.nNumberOfLinks!=1||f.dwVolumeSerialNumber!=volume||
       ((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow)!=file_id||
       currentSize!=size||ns!=modified)return S_FALSE;
    if(revert_eligibility(h,0)!=S_OK)return S_FALSE;
    std::vector<uint8_t> buf;CF_PLACEHOLDER_STANDARD_INFO* stdinfo=nullptr;
    auto hr=standard_info(h,buf,stdinfo);if(FAILED(hr))return hr;
    if(stdinfo->PinState==CF_PIN_STATE_EXCLUDED||!is_resident_synced_id(stdinfo->FileIdentity,stdinfo->FileIdentityLength))
        return S_FALSE;
    FILE_BASIC_INFO saved{};
    const bool have_basic=GetFileInformationByHandleEx(h,FileBasicInfo,&saved,sizeof(saved))!=FALSE;
    hr=CfRevertPlaceholder(h,CF_REVERT_FLAG_NONE,nullptr);
    if(FAILED(hr))return hr;
    if(have_basic){
        FILE_BASIC_INFO after{};
        if(GetFileInformationByHandleEx(h,FileBasicInfo,&after,sizeof(after))&&
           after.LastWriteTime.QuadPart!=saved.LastWriteTime.QuadPart){
            FILE_BASIC_INFO restore{};
            restore.LastWriteTime=saved.LastWriteTime;
            (void)SetFileInformationByHandle(h,FileBasicInfo,&restore,sizeof(restore));
        }
    }
    refresh.changed=true;
    return S_OK;
}
int32_t cs_probe_cf_pending(const wchar_t* path,int32_t is_sync_root,uint32_t* mask_out){
    if(!path||!*path||!mask_out)return E_INVALIDARG;
    *mask_out=0;
    try{
        auto h=open(path,FILE_READ_ATTRIBUTES,sharing);
        if(!h)return HRESULT_FROM_WIN32(GetLastError());
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))
            return HRESULT_FROM_WIN32(GetLastError());
        if((tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0&&!placeholder(h))
            return S_OK; // symlink or foreign reparse point
        if(!placeholder(h)){
            if(!is_sync_root)*mask_out|=2u;
            return S_OK;
        }
        std::vector<uint8_t> buf;CF_PLACEHOLDER_BASIC_INFO* state=nullptr;
        const auto hr=info(h,buf,state);
        if(FAILED(hr))return hr;
        if(state->PinState!=CF_PIN_STATE_EXCLUDED&&state->InSyncState!=CF_IN_SYNC_STATE_IN_SYNC)
            *mask_out|=1u;
        return S_OK;
    }catch(...){return E_FAIL;}
}
}
#include "cloud_joint_v3_production.inc"
