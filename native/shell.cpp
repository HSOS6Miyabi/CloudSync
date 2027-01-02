#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winsvc.h>
#include <combaseapi.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <shellapi.h>
#include "../windows/modern_dialog.h"
#include <propkey.h>
#include <propvarutil.h>
#include <propsys.h>
#include <searchapi.h>
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"propsys.lib")
#pragma comment(lib,"ole32.lib")
#include <sddl.h>
#include <aclapi.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Provider.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>
#include <string>
#include <vector>
#include <filesystem>
#include <cstdint>
#include <cwchar>
#include <cstdio>
#include <thread>
#include <mutex>
#include <atomic>
#include <string_view>
#include <map>
#include <set>
#include <cstring>
#include "shell_progress_notify.h"

extern "C" int32_t cs_root_owned(const wchar_t*);
extern "C" int32_t cs_sync_root_definitely_absent(const wchar_t*);
extern "C" int32_t cs_query_provider_status(const wchar_t*,uint32_t*);
namespace {
std::atomic<uint64_t> g_shell_item_notifications{0};
std::atomic<uint64_t> g_shell_dir_refreshes{0};
}
extern "C" void cs_shell_record_notification(int32_t is_dir_refresh){
    if(is_dir_refresh)g_shell_dir_refreshes.fetch_add(1,std::memory_order_relaxed);
    else g_shell_item_notifications.fetch_add(1,std::memory_order_relaxed);
}
extern "C" int32_t cs_shell_notification_stats(uint64_t* item_updates,uint64_t* dir_refreshes,int32_t reset){
    if(!item_updates||!dir_refreshes)return E_INVALIDARG;
    if(reset){
        *item_updates=g_shell_item_notifications.exchange(0,std::memory_order_relaxed);
        *dir_refreshes=g_shell_dir_refreshes.exchange(0,std::memory_order_relaxed);
    }else{
        *item_updates=g_shell_item_notifications.load(std::memory_order_relaxed);
        *dir_refreshes=g_shell_dir_refreshes.load(std::memory_order_relaxed);
    }
    return S_OK;
}
namespace {
using namespace winrt;
using namespace Windows::Storage;
using namespace Windows::Storage::Provider;
using namespace Windows::Security::Cryptography;

// Called only from catch handlers at the C ABI. Do not format or originate
// exceptions here. Formatting a localized filesystem error can itself fail,
// and unknown exceptions must not escape a noexcept error translator.
winrt::hresult shell_exception_code() noexcept {
    try { throw; }
    catch(winrt::hresult_error const& error){return error.code();}
    catch(std::bad_alloc const&){return E_OUTOFMEMORY;}
    catch(std::invalid_argument const&){return E_INVALIDARG;}
    catch(std::out_of_range const&){return E_BOUNDS;}
    catch(std::system_error const& error){
        const auto code=error.code();
        if(code.category()==std::system_category()&&code.value()>0)return HRESULT_FROM_WIN32(code.value());
        if(code==std::errc::permission_denied)return E_ACCESSDENIED;
        return E_FAIL;
    }
    catch(...){return E_FAIL;}
}
constexpr winrt::guid kProviderId{0x47fd9afa,0x242a,0x4437,{0x91,0xf3,0x9a,0x5b,0x89,0x56,0x82,0x1c}};
struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    Handle() = default;
    explicit Handle(HANDLE handle) noexcept : h(handle) {}
    ~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    Handle(Handle&& other) noexcept : h(other.h){other.h=INVALID_HANDLE_VALUE;}
    Handle& operator=(Handle&& other) noexcept {
        if(this!=&other){
            if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);
            h=other.h;
            other.h=INVALID_HANDLE_VALUE;
        }
        return *this;
    }
};
void process_apartment(){
    // Shell activation factories and asynchronous notifications share the
    // process lifetime. One MTA reference remains active until termination.
    static const CO_MTA_USAGE_COOKIE cookie=[](){
        CO_MTA_USAGE_COOKIE value{};
        check_hresult(CoIncrementMTAUsage(&value));
        return value;
    }();
    (void)cookie;
}
std::mutex apartment_mutex;
struct Apartment {
    std::unique_lock<std::mutex> lock{apartment_mutex};
    Apartment(){process_apartment();winrt::init_apartment(winrt::apartment_type::multi_threaded);}
    ~Apartment(){winrt::uninit_apartment();}
    Apartment(const Apartment&)=delete;
    Apartment& operator=(const Apartment&)=delete;
};
// Windows volatile Shell property store (CVolatilePropertyStore) follows Microsoft's
// CloudMirror contract: SetValue requires VT_VECTOR|VT_UI8 of two values in
// (current, maximum) order (each <= UINT32_MAX), normalizes storage to
// VT_VECTOR|VT_UI4 [current, maximum], projects item percentage [percent, 100],
// and transitions PKEY_StorageProviderState to STORAGEPROVIDERSTATE_TRANSFERRING (6).
// Passing VT_VECTOR|VT_UI4 directly is silently ignored on Windows 11, and
// passing [maximum, current] fails with E_INVALIDARG (0x80070057) when current < maximum.
constexpr PROPERTYKEY transfer_progress_key={{0xE77E90DF,0x6271,0x4F5B,{0x83,0x4F,0x2D,0xD1,0xF2,0x45,0xDD,0xA4}},4};
struct TransferPropertyProgress { uint32_t maximum,current; };
constexpr bool valid_progress_request(uint64_t completed,uint64_t total,bool active){
    return completed<=total&&(!active||total!=0);
}
constexpr TransferPropertyProgress transfer_property_progress(uint64_t completed,uint64_t total,bool active){
    if(!active)return {0,0};
    if(total<=UINT32_MAX)return {static_cast<uint32_t>(total),static_cast<uint32_t>(completed)};
    constexpr uint32_t precision=1000000;
    if(completed==total)return {precision,precision};
    const auto scaled=static_cast<uint32_t>((static_cast<long double>(completed)/static_cast<long double>(total))*precision);
    return {precision,scaled<precision?scaled:precision-1};
}
constexpr bool valid_transfer_property_progress(uint64_t maximum,uint64_t current){
    return maximum!=0&&maximum<=UINT32_MAX&&current<=maximum;
}
static_assert(valid_progress_request(0,0,false)&&!valid_progress_request(0,0,true)&&!valid_progress_request(2,1,true));
static_assert(transfer_property_progress(524288,1048576,true).maximum==1048576&&transfer_property_progress(524288,1048576,true).current==524288);
static_assert(transfer_property_progress(0,1048576,true).current==0&&transfer_property_progress(1048576,1048576,true).current==1048576);
static_assert(transfer_property_progress(UINT32_MAX,UINT32_MAX,true).maximum==UINT32_MAX&&transfer_property_progress(UINT32_MAX,UINT32_MAX,true).current==UINT32_MAX);
static_assert(transfer_property_progress(0,UINT64_MAX,false).maximum==0&&transfer_property_progress(0,UINT64_MAX,false).current==0);
static_assert(transfer_property_progress(2147483648ULL,4294967296ULL,true).maximum==1000000&&transfer_property_progress(2147483648ULL,4294967296ULL,true).current==500000);
static_assert(transfer_property_progress(0,UINT64_MAX,true).current==0&&transfer_property_progress(UINT64_MAX,UINT64_MAX,true).current==1000000);
static_assert(transfer_property_progress(UINT64_MAX-1,UINT64_MAX,true).current<1000000);
static_assert(valid_transfer_property_progress(1048576,524288)&&!valid_transfer_property_progress(524288,1048576));
static_assert(!valid_transfer_property_progress(0,0)&&!valid_transfer_property_progress(UINT64_MAX,1));
struct PropertyApartment{
    HRESULT status=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    PropertyApartment(){if(FAILED(status)&&status!=RPC_E_CHANGED_MODE)throw_hresult(status);}
    ~PropertyApartment(){if(SUCCEEDED(status))CoUninitialize();}
};
struct PropertyValue{
    PROPVARIANT value{};
    ~PropertyValue(){PropVariantClear(&value);}
};
// Windows derives these bits itself and may add or drop them at any time.
constexpr auto queued=static_cast<UINT32>(STS_NEEDSUPLOAD|STS_NEEDSDOWNLOAD|STS_INCOMPLETE|STS_FETCHING_METADATA);
constexpr UINT32 progress_flags(UINT32 prior,bool active){
    const UINT32 transfer=static_cast<UINT32>(STS_TRANSFERRING);
    if(!active||(prior&STS_EXCLUDED))return prior&~transfer;
    // A newly created local file may already project NEEDSUPLOAD and
    // INCOMPLETE. Replaying that queued state hides the live transfer in
    // Explorer. Keep independent warning, error and pause bits intact.
    return (prior&~queued)|transfer;
}
// The volatile store can return the Shell's pending/incomplete projection.
// Copying those bits back when publishing an issue leaves a queued transfer
// ahead of the actual failure. A diagnostic ends this transfer, without
// changing the Cloud Files in-sync state or any unrelated flags.
constexpr UINT32 issue_flags(UINT32 prior,UINT32 severity){
    return (prior&~(queued|static_cast<UINT32>(STS_TRANSFERRING)))|severity;
}
constexpr UINT32 feedback_flags(UINT32 prior,int state){
    switch(state){
        case 0:return progress_flags(prior,false); // no ownership proof for older diagnostics
        case 1:case 11:return issue_flags(prior,STS_EXCLUDED);
        case 2:return issue_flags(prior,STS_HASERROR);
        case 3:case 4:case 7:return issue_flags(prior,STS_HASWARNING);
        case 5:return prior&~static_cast<UINT32>(STS_EXCLUDED); // verified reinclusion only
        case 6:return progress_flags(prior&~static_cast<UINT32>(STS_HASWARNING|STS_HASERROR),false); // conflict/warning cleared
        case 8:return progress_flags(prior&~static_cast<UINT32>(STS_HASERROR),false);
        case 9:return progress_flags(prior&~static_cast<UINT32>(STS_HASWARNING),false);
        // Only a verified current CFAPI file may end stale queued states.
        // Preserve independent errors, warnings, exclusions and pause flags.
        case 10:return (prior&STS_EXCLUDED)?prior:issue_flags(prior,0);
        // The provider verified this directory's own inclusion, CF identity
        // and in-sync state. A descendant's exclusion can be projected here.
        case 12:return issue_flags(prior&~static_cast<UINT32>(STS_EXCLUDED),0);
        // Decrypt failure (missing or wrong key): red error status + red crossed-out lock badge.
        case 13:return issue_flags(prior,STS_HASERROR);
        default:return prior;
    }
}
static_assert(feedback_flags(STS_TRANSFERRING,13)==static_cast<UINT32>(STS_HASERROR));
static_assert(progress_flags(STS_NEEDSUPLOAD|STS_INCOMPLETE,true)==STS_TRANSFERRING);
static_assert(progress_flags(STS_NEEDSDOWNLOAD|STS_FETCHING_METADATA|STS_HASWARNING,true)
              ==static_cast<UINT32>(STS_TRANSFERRING|STS_HASWARNING));
static_assert(progress_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED,true)
              ==static_cast<UINT32>(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_TRANSFERRING|STS_NEEDSUPLOAD|STS_INCOMPLETE|STS_HASWARNING,10)==STS_HASWARNING);
static_assert(feedback_flags(STS_NEEDSDOWNLOAD|STS_FETCHING_METADATA|STS_HASERROR,10)==STS_HASERROR);
static_assert(feedback_flags(STS_TRANSFERRING|STS_EXCLUDED|STS_HASWARNING|STS_PAUSED,12)==static_cast<UINT32>(STS_HASWARNING|STS_PAUSED));
static_assert(feedback_flags(STS_NEEDSUPLOAD|STS_INCOMPLETE|STS_HASERROR,12)==STS_HASERROR);
static_assert(feedback_flags(STS_TRANSFERRING,2)==static_cast<UINT32>(STS_HASERROR));
static_assert(feedback_flags(STS_TRANSFERRING,3)==static_cast<UINT32>(STS_HASWARNING));
static_assert(feedback_flags(STS_TRANSFERRING,4)==static_cast<UINT32>(STS_HASWARNING));
static_assert(feedback_flags(STS_TRANSFERRING|STS_HASERROR,1)==static_cast<UINT32>(STS_EXCLUDED|STS_HASERROR));
static_assert(progress_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_TRANSFERRING,false)
              ==static_cast<UINT32>(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_TRANSFERRING,0)
              ==static_cast<UINT32>(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_HASERROR|STS_EXCLUDED,4)==static_cast<UINT32>(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED,5)==static_cast<UINT32>(STS_HASERROR|STS_HASWARNING));
static_assert(feedback_flags(STS_HASWARNING|STS_HASERROR|STS_TRANSFERRING,6)==0);
static_assert(feedback_flags(STS_HASWARNING|STS_EXCLUDED,6)==static_cast<UINT32>(STS_EXCLUDED));
static_assert(feedback_flags(STS_TRANSFERRING,7)==static_cast<UINT32>(STS_HASWARNING));
static_assert(feedback_flags(STS_NEEDSUPLOAD|STS_INCOMPLETE|STS_TRANSFERRING,2)==static_cast<UINT32>(STS_HASERROR));
static_assert(feedback_flags(STS_NEEDSDOWNLOAD|STS_INCOMPLETE|STS_PAUSED,7)==static_cast<UINT32>(STS_HASWARNING|STS_PAUSED));
static_assert(feedback_flags(STS_HASERROR|STS_HASWARNING|STS_TRANSFERRING,8)==static_cast<UINT32>(STS_HASWARNING));
static_assert(feedback_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED,9)==static_cast<UINT32>(STS_HASERROR|STS_EXCLUDED));
UINT32 existing_sync_flags(IPropertyStore* store){
    PropertyValue prior;
    check_hresult(store->GetValue(PKEY_SyncTransferStatus,&prior.value));
    if(prior.value.vt==VT_EMPTY||prior.value.vt==VT_NULL)return 0;
    if(prior.value.vt!=VT_UI4)throw_hresult(E_UNEXPECTED);
    return prior.value.ulVal;
}
std::wstring shell_path(const wchar_t* root){
    std::wstring p(root);
    for(auto& ch:p){if(ch==L'/')ch=L'\\';}
    if(p.rfind(L"\\\\?\\UNC\\",0)==0)return L"\\\\"+p.substr(8);
    if(p.rfind(L"\\\\?\\",0)==0)return p.substr(4);
    return p;
}
winrt::com_ptr<IPropertyStore> volatile_properties(const wchar_t* path,winrt::com_ptr<IShellItem2>* resolved=nullptr){
    winrt::com_ptr<IShellItem2> item;
    check_hresult(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),item.put_void()));
    winrt::com_ptr<IPropertyStore> store;
    check_hresult(item->GetPropertyStore(static_cast<GETPROPERTYSTOREFLAGS>(GPS_READWRITE|GPS_VOLATILEPROPERTIESONLY),__uuidof(IPropertyStore),store.put_void()));
    if(resolved)*resolved=std::move(item);
    return store;
}
enum class UpdateNotification { ItemIdList, ShortPath, Unavailable };
constexpr UpdateNotification update_notification(bool hasPidl,size_t pathLength){
    return hasPidl?UpdateNotification::ItemIdList:
        pathLength<MAX_PATH?UpdateNotification::ShortPath:UpdateNotification::Unavailable;
}
static_assert(update_notification(true,MAX_PATH+100)==UpdateNotification::ItemIdList);
static_assert(update_notification(true,0)==UpdateNotification::ItemIdList);
static_assert(update_notification(false,MAX_PATH-1)==UpdateNotification::ShortPath);
static_assert(update_notification(false,MAX_PATH)==UpdateNotification::Unavailable);
static_assert(update_notification(false,MAX_PATH+100)==UpdateNotification::Unavailable);
// Invalidate the containing view only when the stored status bits change.
// Byte-only progress updates must retain their existing item-only notification.
constexpr bool parent_refresh_for_status(UINT32 before,UINT32 after){return before!=after;}
constexpr bool parent_update_eligible(bool changed,bool cloned,bool removed,bool nonempty,bool immediate){
    return changed&&cloned&&removed&&nonempty&&immediate;
}
static_assert(!parent_refresh_for_status(STS_TRANSFERRING,STS_TRANSFERRING));
static_assert(parent_refresh_for_status(0,STS_TRANSFERRING));
static_assert(parent_refresh_for_status(STS_TRANSFERRING,0));
static_assert(parent_refresh_for_status(0,STS_EXCLUDED));
static_assert(!parent_refresh_for_status(STS_HASERROR,STS_HASERROR));
static_assert(parent_update_eligible(true,true,true,true,true));
static_assert(!parent_update_eligible(false,true,true,true,true));
static_assert(!parent_update_eligible(true,false,true,true,true));
static_assert(!parent_update_eligible(true,true,false,true,true));
static_assert(!parent_update_eligible(true,true,true,false,true));
static_assert(!parent_update_eligible(true,true,true,true,false));
struct UpdatePidl {
    PIDLIST_ABSOLUTE value=nullptr;
    ~UpdatePidl(){CoTaskMemFree(value);}
};
// The property store and its already resolved Shell item are both alive.
// Obtain the desktop-relative PIDL from that item, not by parsing/opening a
// second pathname. SHChangeNotify is advisory, not an Explorer display ACK.
HRESULT notify_property_update(IShellItem2* item,const wchar_t* path,bool changedStatus,
                               UINT flush=SHCNF_FLUSHNOWAIT){
    UpdatePidl pidl;
    const auto hr=item?SHGetIDListFromObject(item,&pidl.value):E_NOINTERFACE;
    const bool available=SUCCEEDED(hr)&&pidl.value;
    if(update_notification(available,0)==UpdateNotification::ItemIdList){
        SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_IDLIST|flush,pidl.value,nullptr);
        cs_shell_record_notification(0);
        // A property status transition can also change the visible containing
        // directory row. Clone the already resolved item PIDL; never parse a
        // second path, infer a parent of an unresolved item, or refresh desktop.
        // Parent invalidation is best-effort advisory, not a display ACK.
        if(changedStatus){
            struct ParentPidl { PIDLIST_ABSOLUTE value=nullptr;~ParentPidl(){if(value)ILFree(value);} } parent;
            parent.value=ILCloneFull(pidl.value);
            const bool removed=parent.value&&ILRemoveLastID(parent.value);
            const bool nonempty=removed&&!ILIsEmpty(parent.value);
            const bool immediate=nonempty&&ILIsParent(parent.value,pidl.value,TRUE);
            if(parent_update_eligible(changedStatus,parent.value!=nullptr,removed,nonempty,immediate)){
                SHChangeNotify(SHCNE_UPDATEDIR,SHCNF_IDLIST|SHCNF_FLUSHNOWAIT,parent.value,nullptr);
                cs_shell_record_notification(1);
            }
        }
        return S_OK;
    }
    auto display=shell_path(path);
    if(update_notification(false,display.size())==UpdateNotification::ShortPath){
        SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|flush,display.c_str(),nullptr);
        cs_shell_record_notification(0);
        return S_OK;
    }
    // PATHW requires a MAX_PATH-bounded string. The property commit already
    // succeeded; report unavailable advisory notification, not false success.
    return HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
}
// Joint custom-vector commit and current readback are independent of the
// advisory Explorer notification. Never convert a failed refresh into a
// failed SetAsync/ACK, and never broaden a long path to a desktop refresh.
constexpr bool joint_notification_reportable(HRESULT status,bool alreadyReported){
    return FAILED(status)&&!alreadyReported;
}
static_assert(!joint_notification_reportable(S_OK,false));
static_assert(!joint_notification_reportable(S_FALSE,false));
static_assert(joint_notification_reportable(HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE),false));
static_assert(!joint_notification_reportable(HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE),true));
static_assert(joint_notification_reportable(E_FAIL,false));
std::atomic<bool> joint_notification_failure_reported{false};
void notify_joint_property_update(const wchar_t* path) noexcept {
    HRESULT status=E_FAIL;
    try{
        winrt::com_ptr<IShellItem2> shellItem;
        const auto parsed=SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),shellItem.put_void());
        // No PIDL resolution means the existing bounded PATHW fallback;
        // never issue a global or parent invalidation for this vector.
        status=notify_property_update(SUCCEEDED(parsed)?shellItem.get():nullptr,path,false);
    }catch(...){
        // Only this advisory step is isolated; normal ownership/identity
        // verification still happens after it in the calling publisher.
        status=E_FAIL;
    }
    if(FAILED(status)&&joint_notification_reportable(status,joint_notification_failure_reported.exchange(true,std::memory_order_relaxed))){
        std::fprintf(stderr,"CloudSync Explorer joint item notification unavailable (0x%08lx); property commit/readback remain independent.\n",
                     static_cast<unsigned long>(status));
    }
}
BY_HANDLE_FILE_INFORMATION folder_id(const wchar_t* root){
    Handle f{CreateFileW(root,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if(f.h==INVALID_HANDLE_VALUE)throw_last_error();
    BY_HANDLE_FILE_INFORMATION info{};
    if(!GetFileInformationByHandle(f.h,&info))throw_last_error();
    return info;
}
std::wstring root_id(const wchar_t* root){
    Handle token{nullptr};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))throw_last_error();
    DWORD size=0;GetTokenInformation(token.h,TokenUser,nullptr,0,&size);
    if(!size)throw_last_error();
    std::vector<uint8_t> data(size);
    if(!GetTokenInformation(token.h,TokenUser,data.data(),size,&size))throw_last_error();
    LPWSTR sid=nullptr;
    if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&sid))throw_last_error();
    std::wstring id=L"CloudSync!";id+=sid;LocalFree(sid);
    auto f=folder_id(root);
    wchar_t suffix[64]{};
    swprintf_s(suffix,L"!%08lx-%08lx%08lx",f.dwVolumeSerialNumber,f.nFileIndexHigh,f.nFileIndexLow);
    return id+suffix;
}
bool registry_root(const std::wstring& id,const wchar_t* root){
    auto key=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\"+id+L"\\UserSyncRoots";
    auto sid=id.substr(id.find(L'!')+1,id.rfind(L'!')-id.find(L'!')-1);
    DWORD bytes=0;
    auto status=RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),sid.c_str(),RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,nullptr,&bytes);
    if(status==ERROR_FILE_NOT_FOUND||status==ERROR_PATH_NOT_FOUND)return false;
    if(status!=ERROR_SUCCESS)throw_hresult(HRESULT_FROM_WIN32(status));
    if(bytes>65536||bytes<sizeof(wchar_t)||bytes%sizeof(wchar_t))throw_hresult(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
    std::vector<wchar_t> value(bytes/sizeof(wchar_t)+1);
    status=RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),sid.c_str(),RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,value.data(),&bytes);
    if(status!=ERROR_SUCCESS)throw_hresult(HRESULT_FROM_WIN32(status));
    auto a=folder_id(value.data()),b=folder_id(root);
    if(a.dwVolumeSerialNumber!=b.dwVolumeSerialNumber||a.nFileIndexHigh!=b.nFileIndexHigh||a.nFileIndexLow!=b.nFileIndexLow)
        throw_hresult(E_ACCESSDENIED);
    return true;
}
std::wstring normalize_sync_root_lexical(std::wstring p){
    for(auto& ch:p){if(ch==L'/')ch=L'\\';}
    if(p.size()>=8&&CompareStringOrdinal(p.c_str(),8,L"\\\\?\\UNC\\",8,TRUE)==CSTR_EQUAL){
        p=L"\\\\"+p.substr(8);
    }else if(p.size()>=4&&CompareStringOrdinal(p.c_str(),4,L"\\\\?\\",4,TRUE)==CSTR_EQUAL){
        p.erase(0,4);
    }
    while(p.size()>1&&p.back()==L'\\'&&!(p.size()==3&&p[1]==L':')){
        p.pop_back();
    }
    return p;
}
bool sync_root_paths_overlap_lexical(std::wstring const& raw_a,std::wstring const& raw_b){
    const auto a=normalize_sync_root_lexical(raw_a);
    const auto b=normalize_sync_root_lexical(raw_b);
    if(a.empty()||b.empty()||a.size()>32767||b.size()>32767)return false;
    if(a.size()==b.size()){
        return CompareStringOrdinal(a.c_str(),static_cast<int>(a.size()),b.c_str(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
    }
    const auto& short_p=a.size()<b.size()?a:b;
    const auto& long_p=a.size()<b.size()?b:a;
    if(CompareStringOrdinal(long_p.c_str(),static_cast<int>(short_p.size()),short_p.c_str(),static_cast<int>(short_p.size()),TRUE)!=CSTR_EQUAL){
        return false;
    }
    return short_p.back()==L'\\'||long_p[short_p.size()]==L'\\';
}
bool try_sync_root_final_info(const wchar_t* path,std::wstring& final_out,BY_HANDLE_FILE_INFORMATION& info_out){
    final_out.clear();
    info_out={};
    if(!path||!*path)return false;
    Handle h{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if(h.h==INVALID_HANDLE_VALUE)return false;
    if(!GetFileInformationByHandle(h.h,&info_out))return false;
    DWORD needed=GetFinalPathNameByHandleW(h.h,nullptr,0,FILE_NAME_NORMALIZED);
    if(!needed||needed>32768)return false;
    std::vector<wchar_t> buf(needed+1);
    DWORD written=GetFinalPathNameByHandleW(h.h,buf.data(),needed+1,FILE_NAME_NORMALIZED);
    if(!written||written>needed)return false;
    final_out.assign(buf.data(),written);
    return true;
}
bool sync_root_paths_overlap(const wchar_t* existing_raw,const wchar_t* candidate_raw){
    if(!existing_raw||!*existing_raw||!candidate_raw||!*candidate_raw)return false;
    if(sync_root_paths_overlap_lexical(existing_raw,candidate_raw))return true;
    std::wstring existing_final,candidate_final;
    BY_HANDLE_FILE_INFORMATION existing_info{},candidate_info{};
    if(try_sync_root_final_info(existing_raw,existing_final,existing_info)&&
       try_sync_root_final_info(candidate_raw,candidate_final,candidate_info)){
        if(existing_info.dwVolumeSerialNumber==candidate_info.dwVolumeSerialNumber&&
           existing_info.nFileIndexHigh==candidate_info.nFileIndexHigh&&
           existing_info.nFileIndexLow==candidate_info.nFileIndexLow){
            return true;
        }
        if(sync_root_paths_overlap_lexical(existing_final,candidate_final))return true;
    }
    return false;
}
bool registry_tree_writable_and_deletable(HKEY parent,const wchar_t* subkey,int depth){
    if(depth>4||!subkey||!*subkey)return false;
    HKEY key=nullptr;
    const auto rc=RegOpenKeyExW(parent,subkey,0,KEY_READ|KEY_WRITE|DELETE|KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&key);
    if(rc!=ERROR_SUCCESS)return false;
    struct CloseKey{HKEY h;~CloseKey(){if(h)RegCloseKey(h);}} close{key};
    for(DWORD i=0;;++i){
        wchar_t child[512]{};
        DWORD child_len=512;
        const auto er=RegEnumKeyExW(key,i,child,&child_len,nullptr,nullptr,nullptr,nullptr);
        if(er==ERROR_NO_MORE_ITEMS)return true;
        if(er!=ERROR_SUCCESS||i>=64)return false;
        if(!registry_tree_writable_and_deletable(key,child,depth+1))return false;
    }
}
enum class PreflightOutcome { Ok, ParentAccessDenied, ExistingKeyLocked, OverlapOwnStale, OverlapForeign, Error };
// Windows 11 windows.storage.dll!CSyncRootManagerStatics::Register arms a
// wil::ScopeExit calling RemoveStorageProviderInfo(id) with THROW_IF_FAILED.
// If SetUserSyncRoot(id, path) throws 0x80070005 (overlap or denied ACL) and
// the rollback RemoveStorageProviderInfo also returns 0x80070005, C++ unwind
// hits std::terminate() -> 0xC0000409 (FAST_FAIL_FATAL_APP_EXIT), which no
// try/catch here can intercept. Preflight those failure modes before Register.
PreflightOutcome sync_root_register_preflight(const std::wstring& id,const wchar_t* root,HRESULT& hr_out,std::wstring* overlap_id_out=nullptr,std::wstring* overlap_path_out=nullptr){
    hr_out=S_OK;
    if(overlap_id_out)overlap_id_out->clear();
    if(overlap_path_out)overlap_path_out->clear();
    const auto first_bang=id.find(L'!');
    const auto last_bang=id.rfind(L'!');
    if(first_bang==std::wstring::npos||last_bang==std::wstring::npos||last_bang<=first_bang+1||!root||!*root){
        hr_out=E_INVALIDARG;
        return PreflightOutcome::Error;
    }
    const auto sid=id.substr(first_bang+1,last_bang-first_bang-1);
    const wchar_t base_key[]=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager";
    HKEY parent=nullptr;
    auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,base_key,0,KEY_READ|KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&parent);
    if(rc!=ERROR_SUCCESS){
        hr_out=HRESULT_FROM_WIN32(rc);
        std::fprintf(stderr,"CloudSync Explorer preflight: SyncRootManager key unavailable (0x%08lx); skipping WinRT Register\n",
            static_cast<unsigned long>(hr_out));
        return rc==ERROR_ACCESS_DENIED?PreflightOutcome::ParentAccessDenied:PreflightOutcome::Error;
    }
    struct CloseKey{HKEY h;~CloseKey(){if(h)RegCloseKey(h);}} close_parent{parent};
    HKEY existing_key=nullptr;
    rc=RegOpenKeyExW(parent,id.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&existing_key);
    if(rc==ERROR_SUCCESS){
        RegCloseKey(existing_key);
        if(!registry_tree_writable_and_deletable(parent,id.c_str(),0)){
            hr_out=E_ACCESSDENIED;
            std::fprintf(stderr,"CloudSync Explorer preflight: existing SyncRootManager key lacks current-user write/delete permission (likely created elevated); skipping WinRT Register\n");
            return PreflightOutcome::ExistingKeyLocked;
        }
    }else if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND){
        HKEY create_probe=nullptr;
        const auto crc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,base_key,0,KEY_CREATE_SUB_KEY|KEY_WOW64_64KEY,&create_probe);
        if(crc==ERROR_SUCCESS){
            RegCloseKey(create_probe);
        }else{
            hr_out=HRESULT_FROM_WIN32(crc);
            std::fprintf(stderr,"CloudSync Explorer preflight: SyncRootManager lacks CreateSubKey permission (0x%08lx); skipping WinRT Register\n",
                static_cast<unsigned long>(hr_out));
            return crc==ERROR_ACCESS_DENIED?PreflightOutcome::ParentAccessDenied:PreflightOutcome::Error;
        }
    }else{
        hr_out=HRESULT_FROM_WIN32(rc);
        std::fprintf(stderr,"CloudSync Explorer preflight: existing SyncRootManager key probe failed (0x%08lx); skipping WinRT Register\n",
            static_cast<unsigned long>(hr_out));
        return rc==ERROR_ACCESS_DENIED?PreflightOutcome::ExistingKeyLocked:PreflightOutcome::Error;
    }
    const std::wstring own_prefix=L"CloudSync!"+sid+L"!";
    for(DWORD i=0;i<8192;++i){
        wchar_t other_id[512]{};
        DWORD name_len=512;
        const auto er=RegEnumKeyExW(parent,i,other_id,&name_len,nullptr,nullptr,nullptr,nullptr);
        if(er==ERROR_NO_MORE_ITEMS)break;
        if(er!=ERROR_SUCCESS)break;
        if(name_len==id.size()&&CompareStringOrdinal(other_id,static_cast<int>(name_len),id.c_str(),static_cast<int>(id.size()),TRUE)==CSTR_EQUAL){
            continue;
        }
        const std::wstring other(other_id,name_len);
        const std::wstring subkeys[]={
            other+L"\\UserSyncRoots",
            other+L"\\PendingRedirectionUserSyncRoots"
        };
        for(const auto& sub:subkeys){
            DWORD bytes=0;
            auto status=RegGetValueW(parent,sub.c_str(),sid.c_str(),RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,nullptr,&bytes);
            if(status!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes>65536||bytes%sizeof(wchar_t))continue;
            std::vector<wchar_t> val(bytes/sizeof(wchar_t)+1);
            status=RegGetValueW(parent,sub.c_str(),sid.c_str(),RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,val.data(),&bytes);
            if(status!=ERROR_SUCCESS)continue;
            if(sync_root_paths_overlap(val.data(),root)){
                const bool is_own_stale=other.size()>=own_prefix.size()&&
                    CompareStringOrdinal(other.c_str(),static_cast<int>(own_prefix.size()),own_prefix.c_str(),static_cast<int>(own_prefix.size()),TRUE)==CSTR_EQUAL;
                hr_out=E_ACCESSDENIED;
                if(is_own_stale){
                    if(overlap_id_out)*overlap_id_out=other;
                    if(overlap_path_out)*overlap_path_out=val.data();
                }
                std::fprintf(stderr,"CloudSync Explorer preflight: path overlaps existing SyncRootManager entry (%s); skipping WinRT Register\n",
                    is_own_stale?"stale-cloudsync":"foreign");
                return is_own_stale?PreflightOutcome::OverlapOwnStale:PreflightOutcome::OverlapForeign;
            }
        }
    }
    return PreflightOutcome::Ok;
}
bool is_process_elevated(){
    Handle token{};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))return false;
    TOKEN_ELEVATION elevation{};
    DWORD returned=0;
    if(!GetTokenInformation(token.h,TokenElevation,&elevation,sizeof(elevation),&returned))return false;
    return elevation.TokenIsElevated!=0;
}
bool is_interactive_session(){
    HWINSTA station=GetProcessWindowStation();
    if(!station)return false;
    USEROBJECTFLAGS flags{};
    DWORD needed=0;
    if(!GetUserObjectInformationW(station,UOI_FLAGS,&flags,sizeof(flags),&needed))return false;
    return (flags.dwFlags&WSF_VISIBLE)!=0;
}
std::wstring quote_win32_arg(std::wstring const& arg){
    if(!arg.empty()&&arg.find_first_of(L" \t\n\v\"")==std::wstring::npos)return arg;
    std::wstring out=L"\"";
    size_t backslashes=0;
    for(wchar_t ch:arg){
        if(ch==L'\\'){++backslashes;}
        else if(ch==L'"'){out.append(backslashes*2+1,L'\\');out.push_back(L'"');backslashes=0;}
        else{out.append(backslashes,L'\\');out.push_back(ch);backslashes=0;}
    }
    out.append(backslashes*2,L'\\');
    out.push_back(L'"');
    return out;
}
HRESULT grant_sid_full_registry_tree(HKEY key,PSID sid,int depth){
    if(depth>4)return E_ACCESSDENIED;
    PACL old_dacl=nullptr;
    PSECURITY_DESCRIPTOR sd=nullptr;
    auto sec_rc=GetSecurityInfo(key,SE_REGISTRY_KEY,DACL_SECURITY_INFORMATION,nullptr,nullptr,&old_dacl,nullptr,&sd);
    struct FreeSd{PSECURITY_DESCRIPTOR p;~FreeSd(){if(p)LocalFree(p);}} free_sd{sd};
    if(sec_rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(sec_rc);
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions=KEY_ALL_ACCESS;
    ea.grfAccessMode=GRANT_ACCESS;
    ea.grfInheritance=CONTAINER_INHERIT_ACE|OBJECT_INHERIT_ACE;
    ea.Trustee.TrusteeForm=TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType=TRUSTEE_IS_USER;
    ea.Trustee.ptstrName=reinterpret_cast<LPWSTR>(sid);
    PACL new_dacl=nullptr;
    auto acl_rc=SetEntriesInAclW(1,&ea,old_dacl,&new_dacl);
    if(acl_rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(acl_rc);
    struct FreeAcl{PACL p;~FreeAcl(){if(p)LocalFree(p);}} free_acl{new_dacl};
    sec_rc=SetSecurityInfo(key,SE_REGISTRY_KEY,DACL_SECURITY_INFORMATION,nullptr,nullptr,new_dacl,nullptr);
    if(sec_rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(sec_rc);
    for(DWORD i=0;;++i){
        wchar_t child_name[512]{};
        DWORD child_len=512;
        const auto er=RegEnumKeyExW(key,i,child_name,&child_len,nullptr,nullptr,nullptr,nullptr);
        if(er==ERROR_NO_MORE_ITEMS)break;
        if(er!=ERROR_SUCCESS||i>=64)return er==ERROR_SUCCESS?E_ACCESSDENIED:HRESULT_FROM_WIN32(er);
        HKEY child=nullptr;
        const auto oc=RegOpenKeyExW(key,child_name,0,
            KEY_READ|KEY_WRITE|READ_CONTROL|WRITE_DAC|KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&child);
        if(oc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(oc);
        struct CloseChild{HKEY h;~CloseChild(){if(h)RegCloseKey(h);}} close_child{child};
        const auto hr=grant_sid_full_registry_tree(child,sid,depth+1);
        if(FAILED(hr))return hr;
    }
    return S_OK;
}
extern "C" int32_t cs_shell_repair_sync_root_acl(const wchar_t* root,const wchar_t* sid_text){
    try{
        if(!root||!*root||!sid_text||!*sid_text)return E_INVALIDARG;
        if(!is_process_elevated())return E_ACCESSDENIED;
        PSID sid=nullptr;
        if(!ConvertStringSidToSidW(sid_text,&sid)||!sid)return E_INVALIDARG;
        struct FreeSid{PSID p;~FreeSid(){if(p)LocalFree(p);}} free_sid{sid};
        if(!IsValidSid(sid))return E_INVALIDARG;
        const WELL_KNOWN_SID_TYPE denied_types[]={
            WinLocalSystemSid,WinLocalServiceSid,WinNetworkServiceSid,
            WinBuiltinAdministratorsSid,WinWorldSid,WinAuthenticatedUserSid,WinBuiltinUsersSid
        };
        for(auto wk:denied_types){
            if(IsWellKnownSid(sid,wk))return E_INVALIDARG;
        }
        Handle h{CreateFileW(root,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(h.h==INVALID_HANDLE_VALUE)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h.h,&info))return HRESULT_FROM_WIN32(GetLastError());
        if(!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return E_INVALIDARG;
        if(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT){
            FILE_ATTRIBUTE_TAG_INFO tag{};
            if(!GetFileInformationByHandleEx(h.h,FileAttributeTagInfo,&tag,sizeof(tag)))
                return HRESULT_FROM_WIN32(GetLastError());
            const bool is_cf_tag=(tag.ReparseTag&0xFFFF0FFFUL)==0x9000001AUL;
            if(!is_cf_tag&&!(IsReparseTagMicrosoft(tag.ReparseTag)&&cs_root_owned(root)==S_OK)){
                return E_ACCESSDENIED;
            }
        }
        wchar_t suffix[64]{};
        swprintf_s(suffix,L"!%08lx-%08lx%08lx",info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow);
        const std::wstring base_key=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager";
        const std::wstring target_key=base_key+L"\\CloudSync!"+sid_text+suffix;
        HRESULT primary_hr=S_OK;
        {
            HKEY key=nullptr;
            const auto rc=RegCreateKeyExW(HKEY_LOCAL_MACHINE,target_key.c_str(),0,nullptr,REG_OPTION_NON_VOLATILE,
                KEY_READ|KEY_WRITE|READ_CONTROL|WRITE_DAC|KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,nullptr,&key,nullptr);
            if(rc!=ERROR_SUCCESS)primary_hr=HRESULT_FROM_WIN32(rc);
            else{
                struct CloseKey{HKEY h;~CloseKey(){if(h)RegCloseKey(h);}} close_key{key};
                primary_hr=grant_sid_full_registry_tree(key,sid,0);
            }
        }
        if(FAILED(primary_hr))return primary_hr;
        // Also repair ACLs on any stale overlapping CloudSync!<sid>!* key belonging
        // to this same user whose path is missing or shares this folder's volume+file ID.
        // Never touch other users' keys or foreign providers.
        const std::wstring own_prefix=std::wstring(L"CloudSync!")+sid_text+L"!";
        const std::wstring target_name=own_prefix+std::wstring(suffix+1);
        HKEY parent=nullptr;
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,base_key.c_str(),0,KEY_READ|KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&parent)==ERROR_SUCCESS){
            struct CloseParent{HKEY h;~CloseParent(){if(h)RegCloseKey(h);}} close_parent{parent};
            for(DWORD i=0;i<8192;++i){
                wchar_t other_id[512]{};
                DWORD name_len=512;
                const auto er=RegEnumKeyExW(parent,i,other_id,&name_len,nullptr,nullptr,nullptr,nullptr);
                if(er!=ERROR_SUCCESS)break;
                const std::wstring other(other_id,name_len);
                if(other.size()<own_prefix.size()||
                   CompareStringOrdinal(other.c_str(),static_cast<int>(own_prefix.size()),own_prefix.c_str(),static_cast<int>(own_prefix.size()),TRUE)!=CSTR_EQUAL)continue;
                if(other.size()==target_name.size()&&
                   CompareStringOrdinal(other.c_str(),static_cast<int>(other.size()),target_name.c_str(),static_cast<int>(target_name.size()),TRUE)==CSTR_EQUAL)continue;
                const std::wstring subkeys[]={other+L"\\UserSyncRoots",other+L"\\PendingRedirectionUserSyncRoots"};
                bool matches_overlap=false;
                for(const auto& sub:subkeys){
                    DWORD bytes=0;
                    auto status=RegGetValueW(parent,sub.c_str(),sid_text,RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,nullptr,&bytes);
                    if(status!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes>65536||bytes%sizeof(wchar_t))continue;
                    std::vector<wchar_t> val(bytes/sizeof(wchar_t)+1);
                    status=RegGetValueW(parent,sub.c_str(),sid_text,RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,val.data(),&bytes);
                    if(status!=ERROR_SUCCESS||!sync_root_paths_overlap(val.data(),root))continue;
                    const bool path_missing=GetFileAttributesW(val.data())==INVALID_FILE_ATTRIBUTES;
                    bool same_fid=false;
                    if(!path_missing){
                        Handle ho{CreateFileW(val.data(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
                        if(ho.h!=INVALID_HANDLE_VALUE){
                            BY_HANDLE_FILE_INFORMATION other_info{};
                            if(GetFileInformationByHandle(ho.h,&other_info)){
                                same_fid=other_info.dwVolumeSerialNumber==info.dwVolumeSerialNumber&&
                                    other_info.nFileIndexHigh==info.nFileIndexHigh&&other_info.nFileIndexLow==info.nFileIndexLow;
                            }
                        }
                    }
                    if(path_missing||same_fid){matches_overlap=true;break;}
                }
                if(!matches_overlap)continue;
                HKEY stale_key=nullptr;
                if(RegOpenKeyExW(parent,other.c_str(),0,KEY_READ|KEY_WRITE|READ_CONTROL|WRITE_DAC|KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&stale_key)==ERROR_SUCCESS){
                    struct CloseStale{HKEY h;~CloseStale(){if(h)RegCloseKey(h);}} close_stale{stale_key};
                    (void)grant_sid_full_registry_tree(stale_key,sid,0);
                }
            }
        }
        return S_OK;
    }catch(...){return shell_exception_code();}
}
bool env_flag_present(const wchar_t* name){
    return GetEnvironmentVariableW(name,nullptr,0)>0;
}
bool try_auto_elevated_sync_root_acl_repair(const std::wstring& id,const wchar_t* root){
    if(is_process_elevated()||!is_interactive_session())return false;
    if(env_flag_present(L"CLOUDSYNC_NO_AUTO_ELEVATE")||
       env_flag_present(L"CLOUDSYNC_CFAPI_TEST")||
       env_flag_present(L"CI")||
       env_flag_present(L"GITHUB_ACTIONS")){
        return false;
    }
    wchar_t module[32768]{};
    const auto n=GetModuleFileNameW(nullptr,module,32768);
    if(!n||n>=32768)return false;
    const std::wstring exe(module,n);
    const auto base=std::filesystem::path(exe).filename().wstring();
    if(base.size()!=13||CompareStringOrdinal(base.c_str(),13,L"cloudsync.exe",13,TRUE)!=CSTR_EQUAL){
        return false;
    }
    const auto first_bang=id.find(L'!');
    const auto last_bang=id.rfind(L'!');
    if(first_bang==std::wstring::npos||last_bang==std::wstring::npos||last_bang<=first_bang+1)return false;
    const auto sid=id.substr(first_bang+1,last_bang-first_bang-1);
    {
        static std::mutex repair_mutex;
        static std::set<std::wstring> attempted;
        std::lock_guard<std::mutex> lock(repair_mutex);
        if(!attempted.insert(id).second)return false;
    }
    // Explain the narrowly scoped repair first. Declining here, closing the
    // dialog, or an unavailable TaskDialog never reaches ShellExecuteExW.
    wchar_t language[32]{};
    const auto language_len=GetEnvironmentVariableW(L"CLOUDSYNC_UI_LANGUAGE",language,32);
    const bool zh=language_len>0&&language_len<32?
        CompareStringOrdinal(language,-1,L"zh-CN",-1,TRUE)==CSTR_EQUAL:
        PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
    if(!modern_dialog::confirm_elevation(nullptr,L"CloudSync",
            zh?L"需要修复当前工作区的注册权限":L"Repair this workspace's registration permissions?",
            zh?L"Windows 未能通过当前工作区的同步根注册权限检查。CloudSync 可以请求一次管理员权限，仅用于修复当前工作区的注册权限，然后重新检查。你也可以暂不修复，此时不会请求提升权限。":
               L"Windows could not complete the registration permission check for this workspace. CloudSync can request administrator permission once to repair this workspace's registration permissions and then check again. You can cancel without requesting elevation.",
            zh?L"修复并继续\n将打开 Windows 用户账户控制的确认窗口":L"Repair and continue\nOpen Windows User Account Control for confirmation",
            zh?L"暂不修复\n保持当前设置，不请求提升权限":L"Not now\nKeep current settings without requesting elevation")){
        std::fprintf(stderr,"CloudSync Explorer preflight: ACL repair prompt not accepted; no UAC requested\n");
        return false;
    }
    const auto params=L"repair-sync-root-acl --root "+quote_win32_arg(shell_path(root))+L" --sid "+quote_win32_arg(sid);
    SHELLEXECUTEINFOW sei{};
    sei.cbSize=sizeof(sei);
    sei.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;
    sei.lpVerb=L"runas";
    sei.lpFile=exe.c_str();
    sei.lpParameters=params.c_str();
    sei.nShow=SW_HIDE;
    std::fprintf(stderr,"CloudSync Explorer preflight: requesting one-time UAC elevation to repair SyncRootManager key ACL\n");
    const BOOL launched=ShellExecuteExW(&sei);
    if(!launched||!sei.hProcess){
        const DWORD error=launched?ERROR_INVALID_HANDLE:GetLastError();
        if(error==ERROR_CANCELLED){
            std::fprintf(stderr,"CloudSync Explorer preflight: UAC elevation canceled by user\n");
            modern_dialog::alert(nullptr,L"CloudSync",
                zh?L"未获得管理员权限":L"Administrator permission was not granted",
                zh?L"你取消了 Windows 用户账户控制确认。CloudSync 未执行本次注册权限修复。如需继续，请重新打开 CloudSync 并重试。":
                   L"You canceled the Windows User Account Control confirmation. CloudSync did not perform this registration permission repair. Reopen CloudSync and try again when ready.",
                modern_dialog::icon::warning);
        }else{
            std::fprintf(stderr,"CloudSync Explorer preflight: could not confirm elevated ACL repair launch (%lu)\n",error);
            modern_dialog::alert(nullptr,L"CloudSync",
                zh?L"无法确认注册权限修复已启动":L"Could not confirm the registration permission repair started",
                zh?L"Windows 未能确认修复程序已成功启动。请重新打开 CloudSync 后重试；如果问题仍然存在，请联系管理员。":
                   L"Windows could not confirm that the repair started. Reopen CloudSync and try again. If the problem persists, contact your administrator.",
                modern_dialog::icon::warning);
        }
        return false;
    }
    Handle proc{sei.hProcess};
    const auto wait=WaitForSingleObject(proc.h,60000);
    if(wait!=WAIT_OBJECT_0){
        std::fprintf(stderr,"CloudSync Explorer preflight: elevated ACL repair timed out or failed (wait=%lu)\n",wait);
        return false;
    }
    DWORD exit_code=1;
    if(!GetExitCodeProcess(proc.h,&exit_code)||exit_code!=0){
        std::fprintf(stderr,"CloudSync Explorer preflight: elevated ACL repair exited with code %lu\n",exit_code);
        return false;
    }
    std::fprintf(stderr,"CloudSync Explorer preflight: elevated SyncRootManager ACL repair succeeded\n");
    return true;
}
void shell_error(const char* operation,hresult_error const& e){
    std::fprintf(stderr,"CloudSync Explorer %s: 0x%08lx\n",operation,static_cast<unsigned long>(e.code().value));
}
std::wstring icon(){
    wchar_t module[32768]{};
    auto n=GetModuleFileNameW(nullptr,module,32768);
    if(n&&n<32768){
        std::filesystem::path location(module);
        auto directory=location.parent_path();
        auto desktop=directory/L"CloudSyncDesktop.exe";
        const DWORD desktopAttrs=GetFileAttributesW(desktop.c_str());
        if(desktopAttrs!=INVALID_FILE_ATTRIBUTES&&(desktopAttrs&FILE_ATTRIBUTE_DIRECTORY)==0){
            // The Explorer sync-root icon is a shared installed resource, not
            // a desktop.ini or a per-root file. Only select the new ID when
            // the actual sibling module has it and the Shell can decode it.
            // Older installations keep their existing application icon fallback.
            const HMODULE resources=LoadLibraryExW(desktop.c_str(),nullptr,
                LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);
            bool hasRootIcon=false;
            if(resources){
                const auto group=FindResourceW(resources,MAKEINTRESOURCEW(248),MAKEINTRESOURCEW(14));
                hasRootIcon=group&&SizeofResource(resources,group)>6;
                FreeLibrary(resources);
            }
            if(hasRootIcon){
                HICON largeIcon=nullptr,smallIcon=nullptr;
                const UINT extracted=ExtractIconExW(desktop.c_str(),-248,&largeIcon,&smallIcon,1);
                const bool valid=extracted!=0&&extracted!=UINT(-1)&&largeIcon&&smallIcon;
                if(largeIcon)DestroyIcon(largeIcon);
                if(smallIcon)DestroyIcon(smallIcon);
                if(valid)return desktop.wstring()+L",-248";
            }
            return desktop.wstring()+L",0";
        }
        // Always give registered sync roots the branded folder icon, including
        // development agents running from target/ without the desktop shell
        // binary beside them. The .ico is a tracked application asset.
        for(auto candidate: {directory/L"cloudsync.ico",directory/L"CloudSync.ico",directory/L"windows"/L"assets"/L"cloudsync.ico"}){
            if(GetFileAttributesW(candidate.c_str())!=INVALID_FILE_ATTRIBUTES)return candidate.wstring()+L",0";
        }
        // target/<profile>/cloudsync.exe -> repository windows/assets.
        auto parent=directory.parent_path();
        if(!parent.empty()){
            auto repo= parent.parent_path()/L"windows"/L"assets"/L"cloudsync.ico";
            if(GetFileAttributesW(repo.c_str())!=INVALID_FILE_ATTRIBUTES)return repo.wstring()+L",0";
        }
    }
    return L"%SystemRoot%\\System32\\shell32.dll,3";
}
}
#include "shell_processor_glyph_map.inc"
#include "shell_selection_scope.inc"
namespace {
// Installer contract: exact protected machine owner and only three
// allow principals. Users may browse parent, create own SID child, and
// share the fixed admission lock; no delete/WRITE_DAC/WRITE_OWNER rights.
void qualify_machine_acl(HANDLE file,DWORD userAllowed,DWORD userRequired,SE_OBJECT_TYPE type=SE_FILE_OBJECT,DWORD ownerRequired=FILE_ALL_ACCESS){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    auto result=GetSecurityInfo(file,type,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        &owner,nullptr,&dacl,nullptr,&sd);
    struct Free{PSECURITY_DESCRIPTOR sd;~Free(){if(sd)LocalFree(sd);}} cleanup{sd};
    if(result||!owner||!dacl||!sd||!IsValidSid(owner)||
       (!IsWellKnownSid(owner,WinLocalSystemSid)&&!IsWellKnownSid(owner,WinBuiltinAdministratorsSid)))
        throw_hresult(E_ACCESSDENIED);
    SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision=0;
    if(!GetSecurityDescriptorControl(sd,&control,&revision)||!(control&SE_DACL_PROTECTED)||dacl->AceCount!=3)
        throw_hresult(E_ACCESSDENIED);
    bool system=false,admin=false,users=false;
    for(DWORD i=0;i<dacl->AceCount;++i){
        void* raw=nullptr;if(!GetAce(dacl,i,&raw)||!raw)throw_hresult(E_ACCESSDENIED);
        auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceSize<sizeof(ACCESS_ALLOWED_ACE)||(ace->Header.AceFlags&INHERIT_ONLY_ACE))
            throw_hresult(E_ACCESSDENIED);
        auto sid=reinterpret_cast<PSID>(&ace->SidStart);
        if(!IsValidSid(sid)||offsetof(ACCESS_ALLOWED_ACE,SidStart)+GetLengthSid(sid)>ace->Header.AceSize)
            throw_hresult(E_ACCESSDENIED);
        if(IsWellKnownSid(sid,WinLocalSystemSid)){
            if(system||(ace->Mask&ownerRequired)!=ownerRequired)throw_hresult(E_ACCESSDENIED);system=true;
        }else if(IsWellKnownSid(sid,WinBuiltinAdministratorsSid)){
            if(admin||(ace->Mask&ownerRequired)!=ownerRequired)throw_hresult(E_ACCESSDENIED);admin=true;
        }else if(IsWellKnownSid(sid,WinBuiltinUsersSid)){
            if(users||ace->Header.AceFlags!=0||(ace->Mask&~userAllowed)||(ace->Mask&userRequired)!=userRequired)
                throw_hresult(E_ACCESSDENIED);
            users=true;
        }else throw_hresult(E_ACCESSDENIED);
    }
    if(!system||!admin||!users)throw_hresult(E_ACCESSDENIED);
}
void qualify_machine_directory(const std::filesystem::path& path,bool allowChild){
    Handle h{CreateFileW(path.c_str(),FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL,
      FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if(h.h==INVALID_HANDLE_VALUE)throw_last_error();
    BY_HANDLE_FILE_INFORMATION info{};
    if(!GetFileInformationByHandle(h.h,&info)||!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
       (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))throw_hresult(E_ACCESSDENIED);
    DWORD required=FILE_LIST_DIRECTORY|FILE_TRAVERSE|FILE_READ_ATTRIBUTES|READ_CONTROL;
    DWORD allowed=FILE_GENERIC_READ|FILE_TRAVERSE|(allowChild?FILE_ADD_SUBDIRECTORY:0);
    qualify_machine_acl(h.h,allowed,required|(allowChild?FILE_ADD_SUBDIRECTORY:0));
}
std::wstring machine_process_sid(){
    Handle token{};if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))throw_last_error();
    DWORD size=0;GetTokenInformation(token.h,TokenUser,nullptr,0,&size);if(!size||size>65536)throw_last_error();
    std::vector<uint8_t> data(size);
    if(!GetTokenInformation(token.h,TokenUser,data.data(),size,&size))throw_last_error();
    LPWSTR text=nullptr;if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&text))throw_last_error();
    std::wstring sid(text);LocalFree(text);return sid;
}
}
extern "C" int32_t cs_machine_owner_dir_qualified(const wchar_t* path,const wchar_t* sidText){
    try{
        if(!path||!*path||!sidText||!*sidText)return E_INVALIDARG;
        PSID sid=nullptr;if(!ConvertStringSidToSidW(sidText,&sid))throw_last_error();
        struct SidFree{PSID sid;~SidFree(){if(sid)LocalFree(sid);}} sidFree{sid};
        if(!IsValidSid(sid)||IsWellKnownSid(sid,WinLocalSystemSid)||IsWellKnownSid(sid,WinBuiltinAdministratorsSid))return E_ACCESSDENIED;
        Handle h{CreateFileW(path,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr)};
        if(h.h==INVALID_HANDLE_VALUE)throw_last_error();
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h.h,&info)||!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
            (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return E_ACCESSDENIED;
        PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
        auto rc=GetSecurityInfo(h.h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd);
        struct FreeSd{PSECURITY_DESCRIPTOR sd;~FreeSd(){if(sd)LocalFree(sd);}} freeSd{sd};
        SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision=0;
        if(rc||!owner||!dacl||!sd||!EqualSid(owner,sid)||!GetSecurityDescriptorControl(sd,&control,&revision)||
            !(control&SE_DACL_PROTECTED)||dacl->AceCount!=3)return E_ACCESSDENIED;
        bool own=false,system=false,admin=false;
        for(DWORD i=0;i<dacl->AceCount;++i){
            void* raw=nullptr;if(!GetAce(dacl,i,&raw)||!raw)return E_ACCESSDENIED;
            auto* a=static_cast<ACCESS_ALLOWED_ACE*>(raw);
            if(a->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||a->Header.AceSize<sizeof(ACCESS_ALLOWED_ACE)||a->Header.AceFlags!=(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE)||
                (a->Mask&FILE_ALL_ACCESS)!=FILE_ALL_ACCESS)return E_ACCESSDENIED;
            auto principal=reinterpret_cast<PSID>(&a->SidStart);
            if(!IsValidSid(principal)||offsetof(ACCESS_ALLOWED_ACE,SidStart)+GetLengthSid(principal)>a->Header.AceSize)return E_ACCESSDENIED;
            if(EqualSid(principal,sid)){if(own)return E_ACCESSDENIED;own=true;}
            else if(IsWellKnownSid(principal,WinLocalSystemSid)){if(system)return E_ACCESSDENIED;system=true;}
            else if(IsWellKnownSid(principal,WinBuiltinAdministratorsSid)){if(admin)return E_ACCESSDENIED;admin=true;}
            else return E_ACCESSDENIED;
        }
        return own&&system&&admin?S_OK:E_ACCESSDENIED;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_machine_shell_registration_count(uint32_t* count){
    if(!count)return E_INVALIDARG;*count=0;
    HKEY key=nullptr;
    auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager",
        0,KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&key);
    if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return S_OK;
    if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
    struct CloseKey{HKEY h;~CloseKey(){RegCloseKey(h);}} close{key};
    const wchar_t prefix[]=L"CloudSync!";
    for(DWORD i=0;;++i){
        wchar_t name[512]{};DWORD n=512;
        rc=RegEnumKeyExW(key,i,name,&n,nullptr,nullptr,nullptr,nullptr);
        if(rc==ERROR_NO_MORE_ITEMS)return S_OK;
        if(rc!=ERROR_SUCCESS||i>=8192)return E_ACCESSDENIED;
        // Names only. Never open another user's UserSyncRoots or profile.
        if(n>=10&&CompareStringOrdinal(name,10,prefix,10,TRUE)==CSTR_EQUAL)++*count;
    }
}
extern "C" int32_t cs_machine_witness_context(wchar_t* baseOut,uint32_t baseCap,wchar_t* sidOut,uint32_t sidCap){
    try{
        if(!baseOut||!sidOut||baseCap<2||baseCap>32768||sidCap<2||sidCap>512)return E_INVALIDARG;
        baseOut[0]=0;sidOut[0]=0;
        // The fixed machine binary cannot fall back to portable when a
        // partial installation omitted or damaged its required marker.
        PWSTR programFiles=nullptr;check_hresult(SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DEFAULT,nullptr,&programFiles));
        struct FreeProgramFiles{PWSTR p;~FreeProgramFiles(){if(p)CoTaskMemFree(p);}} freeProgramFiles{programFiles};
        if(!programFiles||!*programFiles)return E_FAIL;
        auto fixed=std::filesystem::path(programFiles)/L"CloudSync";
        wchar_t module[32768]{};auto n=GetModuleFileNameW(nullptr,module,32768);
        if(!n||n>=32768)return E_FAIL;
        auto exe=std::filesystem::path(std::wstring(module,n));
        // A mapped image can outlive its installation directory. Missing
        // ProgramFiles\CloudSync is not by itself proof of portable mode.
        const auto lexical=[](const std::filesystem::path& p){
            auto s=p.lexically_normal().native();
            if(s.rfind(L"\\\\?\\",0)==0&&s.size()>6&&s[5]==L':')s.erase(0,4);
            for(auto& c:s)if(c==L'/')c=L'\\';
            return s;
        };
        const auto fixedName=lexical(fixed);
        const auto namesFixed=[&](const std::filesystem::path& p){
            auto s=lexical(p);
            return s.size()>=fixedName.size()&&fixedName.size()<=32767&&
                CompareStringOrdinal(s.c_str(),static_cast<int>(fixedName.size()),fixedName.c_str(),static_cast<int>(fixedName.size()),TRUE)==CSTR_EQUAL&&
                (s.size()==fixedName.size()||s[fixedName.size()]==L'\\');
        };
        const bool lexicalMachine=namesFixed(exe.parent_path());
        auto attributes=GetFileAttributesW(fixed.c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES){
            auto e=GetLastError();
            if(e!=ERROR_FILE_NOT_FOUND&&e!=ERROR_PATH_NOT_FOUND)return HRESULT_FROM_WIN32(e);
            if(lexicalMachine)return E_ACCESSDENIED;
            std::error_code parentError;
            auto physicalParent=std::filesystem::canonical(exe.parent_path(),parentError);
            if(parentError||namesFixed(physicalParent))return E_ACCESSDENIED;
            // Only a positively existing, independent portable parent with
            // the fixed directory still missing qualifies. No fallback from
            // a disappeared image parent or an indeterminate path.
            if(GetFileAttributesW(fixed.c_str())!=INVALID_FILE_ATTRIBUTES)return E_ACCESSDENIED;
            e=GetLastError();if(e!=ERROR_FILE_NOT_FOUND&&e!=ERROR_PATH_NOT_FOUND)return HRESULT_FROM_WIN32(e);
            return S_FALSE;
        }
        if(!(attributes&FILE_ATTRIBUTE_DIRECTORY)||(attributes&FILE_ATTRIBUTE_REPARSE_POINT))return E_ACCESSDENIED;
        std::error_code ec;
        auto atFixed=std::filesystem::equivalent(exe.parent_path(),fixed,ec);
        if(ec)return E_ACCESSDENIED;
        if(!atFixed){
            auto physicalParent=std::filesystem::canonical(exe.parent_path(),ec);
            if(ec||lexicalMachine||namesFixed(physicalParent))return E_ACCESSDENIED;
            return S_FALSE;
        }
        const wchar_t key[]=L"Software\\CloudSync\\MachineInstallV1";
        struct RegKey{HKEY h{};~RegKey(){if(h)RegCloseKey(h);}} marker;
        auto openStatus=RegOpenKeyExW(HKEY_LOCAL_MACHINE,key,0,KEY_READ|KEY_WOW64_64KEY,&marker.h);
        if(openStatus!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(openStatus);
        qualify_machine_acl(marker.h,KEY_READ,KEY_READ,SE_REGISTRY_KEY,KEY_ALL_ACCESS);
        DWORD bytes=0;
        auto rc=RegGetValueW(HKEY_LOCAL_MACHINE,key,L"InstallDirectory",RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,nullptr,&bytes);
        if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return E_ACCESSDENIED;
        if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
        if(bytes<sizeof(wchar_t)||bytes>65536||bytes%sizeof(wchar_t))return E_INVALIDARG;
        std::vector<wchar_t> value(bytes/sizeof(wchar_t));
        rc=RegGetValueW(HKEY_LOCAL_MACHINE,key,L"InstallDirectory",RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,value.data(),&bytes);
        if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
        if(bytes<sizeof(wchar_t)||bytes%sizeof(wchar_t)||bytes/sizeof(wchar_t)>value.size()||value[bytes/sizeof(wchar_t)-1])return E_INVALIDARG;
        std::wstring installed(value.data(),bytes/sizeof(wchar_t)-1);
        if(installed.empty()||installed.find(L'\0')!=std::wstring::npos)return E_INVALIDARG;
        if(!std::filesystem::equivalent(fixed,std::filesystem::path(installed),ec)||ec)return E_ACCESSDENIED;
        PWSTR folder=nullptr;check_hresult(SHGetKnownFolderPath(FOLDERID_ProgramData,KF_FLAG_DEFAULT,nullptr,&folder));
        struct FreeFolder{PWSTR p;~FreeFolder(){if(p)CoTaskMemFree(p);}} freeFolder{folder};
        if(!folder||!*folder)return E_FAIL;
        auto parent=std::filesystem::path(folder)/L"CloudSync";
        auto base=parent/L"MachineRegistrationV1";
        qualify_machine_directory(parent,false);qualify_machine_directory(base,true);
        auto lock=base/L"admission.lock";
        Handle h{CreateFileW(lock.c_str(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(h.h==INVALID_HANDLE_VALUE)throw_last_error();
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h.h,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||
            info.nNumberOfLinks!=1||info.nFileSizeHigh||info.nFileSizeLow)throw_hresult(E_ACCESSDENIED);
        qualify_machine_acl(h.h,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_GENERIC_READ|FILE_GENERIC_WRITE);
        auto b=base.wstring();auto sid=machine_process_sid();
        if(b.empty()||sid.empty()||b.size()>=baseCap||sid.size()>=sidCap)return E_INVALIDARG;
        memcpy(baseOut,b.c_str(),(b.size()+1)*sizeof(wchar_t));memcpy(sidOut,sid.c_str(),(sid.size()+1)*sizeof(wchar_t));
        return S_OK;
    }catch(...){return shell_exception_code();}
}
static bool valid_machine_generation(const wchar_t* text){
    if(!text)return false;
    for(size_t i=0;i<64;++i){
        wchar_t c=text[i];
        if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;
    }
    return text[64]==0;
}
// Narrow read-only maintenance census context for an explicitly persisted
// CLOSED_INTENT uninstall of the exact same generation while the uninstaller
// holds admission.lock exclusively. Never relaxes normal app/shell admission.
extern "C" int32_t cs_machine_removal_census_context(const wchar_t* expectedGeneration,wchar_t* baseOut,uint32_t baseCap){
    try{
        if(!valid_machine_generation(expectedGeneration)||!baseOut||baseCap<2||baseCap>32768)return E_INVALIDARG;
        baseOut[0]=0;
        PWSTR programFiles=nullptr;check_hresult(SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DEFAULT,nullptr,&programFiles));
        struct FreeProgramFiles{PWSTR p;~FreeProgramFiles(){if(p)CoTaskMemFree(p);}} freeProgramFiles{programFiles};
        if(!programFiles||!*programFiles)return E_FAIL;
        auto fixed=std::filesystem::path(programFiles)/L"CloudSync";
        wchar_t module[32768]{};auto n=GetModuleFileNameW(nullptr,module,32768);
        if(!n||n>=32768)return E_FAIL;
        auto exe=std::filesystem::path(std::wstring(module,n));
        auto attributes=GetFileAttributesW(fixed.c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES||!(attributes&FILE_ATTRIBUTE_DIRECTORY)||(attributes&FILE_ATTRIBUTE_REPARSE_POINT))return E_ACCESSDENIED;
        std::error_code ec;
        if(!std::filesystem::equivalent(exe.parent_path(),fixed,ec)||ec)return E_ACCESSDENIED;
        const wchar_t parentKeyPath[]=L"Software\\CloudSync";
        const wchar_t markerKeyPath[]=L"Software\\CloudSync\\MachineInstallV1";
        struct RegKey{HKEY h{};~RegKey(){if(h)RegCloseKey(h);}} parentKey,marker;
        auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,parentKeyPath,0,KEY_READ|KEY_WOW64_64KEY,&parentKey.h);
        if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
        qualify_machine_acl(parentKey.h,KEY_READ,KEY_READ,SE_REGISTRY_KEY,KEY_ALL_ACCESS);
        DWORD parentSubKeys=0,parentValues=0;
        rc=RegQueryInfoKeyW(parentKey.h,nullptr,nullptr,nullptr,&parentSubKeys,nullptr,nullptr,&parentValues,nullptr,nullptr,nullptr,nullptr);
        if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
        if(parentSubKeys!=1||parentValues!=0)return E_ACCESSDENIED;
        rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,markerKeyPath,0,KEY_READ|KEY_WOW64_64KEY,&marker.h);
        if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
        qualify_machine_acl(marker.h,KEY_READ,KEY_READ,SE_REGISTRY_KEY,KEY_ALL_ACCESS);
        DWORD subKeys=0,values=0;
        rc=RegQueryInfoKeyW(marker.h,nullptr,nullptr,nullptr,&subKeys,nullptr,nullptr,&values,nullptr,nullptr,nullptr,nullptr);
        if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
        // Exact CLOSED_INTENT: only ShellGeneration and RemovalGeneration, zero subkeys,
        // no InstallDirectory, no PendingGeneration, no unknown values.
        if(subKeys!=0||values!=2)return E_ACCESSDENIED;
        bool sawShell=false,sawRemoval=false;
        const std::wstring expected(expectedGeneration,64);
        for(DWORD i=0;i<values;++i){
            wchar_t name[128]{};DWORD nameLen=128;DWORD type=0;
            wchar_t data[128]{};DWORD dataBytes=sizeof(data);
            rc=RegEnumValueW(marker.h,i,name,&nameLen,nullptr,&type,reinterpret_cast<LPBYTE>(data),&dataBytes);
            if(rc!=ERROR_SUCCESS||type!=REG_SZ||dataBytes<sizeof(wchar_t)||dataBytes%sizeof(wchar_t))return E_ACCESSDENIED;
            DWORD chars=dataBytes/sizeof(wchar_t);
            if(chars!=65||data[64]!=0)return E_ACCESSDENIED;
            std::wstring valName(name,nameLen);
            std::wstring valData(data,64);
            if(valData!=expected)return E_ACCESSDENIED;
            if(valName==L"ShellGeneration"){if(sawShell)return E_ACCESSDENIED;sawShell=true;}
            else if(valName==L"RemovalGeneration"){if(sawRemoval)return E_ACCESSDENIED;sawRemoval=true;}
            else return E_ACCESSDENIED;
        }
        if(!sawShell||!sawRemoval)return E_ACCESSDENIED;
        auto genDir=fixed/L"shell-generations"/expected;
        auto genAttr=GetFileAttributesW(genDir.c_str());
        if(genAttr==INVALID_FILE_ATTRIBUTES||!(genAttr&FILE_ATTRIBUTE_DIRECTORY)||(genAttr&FILE_ATTRIBUTE_REPARSE_POINT))return E_ACCESSDENIED;
        auto manifestPath=genDir/L"shell-generation.manifest";
        Handle manifestHandle{CreateFileW(manifestPath.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(manifestHandle.h==INVALID_HANDLE_VALUE)return E_ACCESSDENIED;
        BY_HANDLE_FILE_INFORMATION manifestInfo{};
        if(!GetFileInformationByHandle(manifestHandle.h,&manifestInfo)||(manifestInfo.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||
            manifestInfo.nFileSizeHigh||manifestInfo.nFileSizeLow==0||manifestInfo.nFileSizeLow>65536)return E_ACCESSDENIED;
        PWSTR folder=nullptr;check_hresult(SHGetKnownFolderPath(FOLDERID_ProgramData,KF_FLAG_DEFAULT,nullptr,&folder));
        struct FreeFolder{PWSTR p;~FreeFolder(){if(p)CoTaskMemFree(p);}} freeFolder{folder};
        if(!folder||!*folder)return E_FAIL;
        auto parent=std::filesystem::path(folder)/L"CloudSync";
        auto base=parent/L"MachineRegistrationV1";
        qualify_machine_directory(parent,false);qualify_machine_directory(base,true);
        auto lock=base/L"admission.lock";
        Handle h{CreateFileW(lock.c_str(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(h.h==INVALID_HANDLE_VALUE)throw_last_error();
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h.h,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||
            info.nNumberOfLinks!=1||info.nFileSizeHigh||info.nFileSizeLow)throw_hresult(E_ACCESSDENIED);
        qualify_machine_acl(h.h,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_GENERIC_READ|FILE_GENERIC_WRITE);
        // Require the uninstaller to hold the exclusive admission byte lock.
        OVERLAPPED ov{};
        if(LockFileEx(h.h,LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&ov)){
            UnlockFileEx(h.h,0,1,0,&ov);
            return E_ACCESSDENIED;
        }
        auto lockErr=GetLastError();
        if(lockErr!=ERROR_LOCK_VIOLATION)return HRESULT_FROM_WIN32(lockErr);
        BY_HANDLE_FILE_INFORMATION infoAfter{};
        if(!GetFileInformationByHandle(h.h,&infoAfter)||infoAfter.dwVolumeSerialNumber!=info.dwVolumeSerialNumber||
            infoAfter.nFileIndexHigh!=info.nFileIndexHigh||infoAfter.nFileIndexLow!=info.nFileIndexLow)return E_ACCESSDENIED;
        auto b=base.wstring();
        if(b.empty()||b.size()>=baseCap)return E_INVALIDARG;
        memcpy(baseOut,b.c_str(),(b.size()+1)*sizeof(wchar_t));
        return S_OK;
    }catch(...){return shell_exception_code();}
}
namespace {
struct SearchPrerequisite {
    const char* state="unknown";
    const char* startup="unknown";
};
SearchPrerequisite read_search_prerequisite() noexcept {
    SearchPrerequisite result;
    // Advisory only. No service start, configuration, index scope, or
    // non-CloudSync data operation. Query only the documented indexer.
    struct Handle {
        SC_HANDLE value=nullptr;
        ~Handle(){if(value)CloseServiceHandle(value);}
    };
    try{
        Handle manager{OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT)};
        if(!manager.value)return result;
        Handle service{OpenServiceW(manager.value,L"WSearch",SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG)};
        if(!service.value){
            if(GetLastError()==ERROR_SERVICE_DOES_NOT_EXIST)result={"missing","missing"};
            return result;
        }
        SERVICE_STATUS status{};
        if(QueryServiceStatus(service.value,&status)){
            switch(status.dwCurrentState){
                case SERVICE_RUNNING:result.state="running";break;
                case SERVICE_STOPPED:result.state="stopped";break;
                case SERVICE_PAUSED:result.state="paused";break;
                default:result.state="transitioning";break;
            }
        }
        DWORD needed=0;
        if(!QueryServiceConfigW(service.value,nullptr,0,&needed)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&needed>=sizeof(QUERY_SERVICE_CONFIGW)&&needed<=64*1024){
            std::vector<uint8_t> buffer(needed);
            auto cfg=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
            if(QueryServiceConfigW(service.value,cfg,needed,&needed)){
                if(cfg->dwStartType==SERVICE_DISABLED)result.startup="disabled";
                else if(cfg->dwStartType==SERVICE_AUTO_START)result.startup="automatic";
                else if(cfg->dwStartType==SERVICE_DEMAND_START)result.startup="manual";
                else result.startup="other";
            }
        }
    }catch(...){}
    return result;
}
constexpr int progress_commit_failure_class(HRESULT value){
    return SUCCEEDED(value)?0:(value==HRESULT_FROM_WIN32(ERROR_SERVICE_DISABLED)?1:2);
}
static_assert(progress_commit_failure_class(S_OK)==0);
static_assert(progress_commit_failure_class(HRESULT_FROM_WIN32(ERROR_SERVICE_DISABLED))==1);
static_assert(progress_commit_failure_class(E_ACCESSDENIED)==2);
// A new local file can retain the pending arrows in the Status column
// even though Explorer has our live byte vector. In that case also use
// the optional, provider-owned custom slot for an upload meter. Never
// interpret a visual hint as a receipt or as permission to change data.
constexpr int upload_meter_id=9002;
constexpr int upload_step(TransferPropertyProgress wire){
    return wire.maximum?static_cast<int>(static_cast<uint64_t>(wire.current)*10/wire.maximum):-1;
}
static_assert(upload_step({100,49})==4&&upload_step({100,100})==10);
static_assert(upload_step(transfer_property_progress(1ull<<32,1ull<<33,true))==5);
// The initial 0/size tuple often leaves pending arrows in a cached view.
// Wake the item at the first real bytes, the first whole percent, 5%, then
// each tenth, and every 300 ms of continued progress within a band.
// Never wait for Explorer or invalidate an entire view for a byte change.
constexpr int paint_band(TransferPropertyProgress wire){
    if(!wire.maximum||!wire.current)return -1;
    const auto pct=static_cast<uint64_t>(wire.current)*100/wire.maximum;
    return pct<1?0:pct<5?1:pct<10?5:static_cast<int>(pct/10)*10;
}
static_assert(paint_band({10000,0})==-1&&paint_band({10000,1})==0);
static_assert(paint_band({100,1})==1&&paint_band({100,8})==5&&paint_band({100,15})==10);
// An unflushed stream of ordinary samples can stay coalesced until F5.
struct PaintPulse {
    int band=-1;
    uint32_t current=0,maximum=0;
    ULONGLONG sent=0;
    constexpr bool advance(TransferPropertyProgress wire,ULONGLONG now){
        const auto next=paint_band(wire);
        if(next<0){*this={};return false;}
        if(next==band&&maximum==wire.maximum&&current<=wire.current&&
           (current==wire.current||now-sent<300))return false;
        *this={next,wire.current,wire.maximum,now};
        return true;
    }
};
static_assert([]{
    PaintPulse pulse;
    return !pulse.advance({1000,0},100) && pulse.advance({1000,1},110) &&
        pulse.advance({1000,10},120) && !pulse.advance({1000,11},200) &&
        pulse.advance({1000,15},420) && !pulse.advance({1000,15},900) &&
        pulse.advance({1000,52},901) && !pulse.advance({0,0},902) &&
        pulse.advance({1000,52},903);
}());
bool paint_milestone(const wchar_t* path,TransferPropertyProgress wire){
    static std::mutex fence;
    static std::map<std::wstring,PaintPulse,std::less<>> previous;
    const auto now=GetTickCount64();
    std::lock_guard guard(fence);
    auto found=previous.find(path);
    if(paint_band(wire)<0){
        if(found!=previous.end())previous.erase(found);
        return false;
    }
    if(found==previous.end()){
        if(previous.size()>=512)previous.clear();
        found=previous.try_emplace(path).first;
    }
    return found->second.advance(wire,now);
}
void upload_meter(IShellItem2* item,const wchar_t* path,int phase,UINT32 flags,
                  TransferPropertyProgress wire,bool reconcile=false) noexcept;
std::atomic<bool> g_progress_commit_service_disabled_reported{false};
std::atomic<bool> g_progress_commit_other_reported{false};
void report_progress_commit_failure(HRESULT value) noexcept {
    const int kind=progress_commit_failure_class(value);
    if(kind==0)return;
    auto& already=kind==1?g_progress_commit_service_disabled_reported:g_progress_commit_other_reported;
    if(already.exchange(true,std::memory_order_relaxed))return;
    if(kind==1){
        const auto search=read_search_prerequisite();
        std::fprintf(stderr,"CloudSync: Explorer transfer progress Commit failed (0x%08lx, Windows service disabled). Windows Search state=%s, startup=%s. Explorer progress depends on the Search indexer; actual disabled dependency is not inferred. File synchronization continues independently.\n",
            static_cast<unsigned long>(value),search.state,search.startup);
    }else{
        std::fprintf(stderr,"CloudSync: Explorer transfer progress Commit failed (0x%08lx); display feedback only. File synchronization continues independently.\n",
            static_cast<unsigned long>(value));
    }
}
}
namespace {
std::mutex progress_notify_mutex;
cs_shell_progress_notify::Tracker progress_notify;
std::mutex& progress_notify_fence(std::wstring_view path){
    static std::mutex stripes[64];return stripes[std::hash<std::wstring_view>{}(path)%64];
}
std::optional<cs_shell_progress_notify::Identity> progress_notify_identity(const wchar_t* path) noexcept {
    // Metadata only, no data access or recall; full sharing does not interfere
    // with readers/writers. Identity is only a notification-generation hint.
    HANDLE file=CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL,nullptr);
    if(file==INVALID_HANDLE_VALUE)return {};
    FILE_ID_INFO data{};const bool ok=GetFileInformationByHandleEx(file,FileIdInfo,&data,sizeof(data));CloseHandle(file);
    if(!ok)return {};
    cs_shell_progress_notify::Identity id;id.volume=data.VolumeSerialNumber;std::memcpy(id.id.data(),data.FileId.Identifier,id.id.size());return id;
}
bool progress_notify_committed(std::wstring const& key,std::optional<cs_shell_progress_notify::Identity> identity,
        bool active,uint64_t completed,uint64_t total,UINT32 before,UINT32 after){
    std::lock_guard guard(progress_notify_mutex);
    return progress_notify.committed(key,{identity,active,completed,total,before,after},queued|static_cast<UINT32>(STS_TRANSFERRING));
}
}
extern "C" void cs_shell_progress_reset_root(const wchar_t* root) noexcept {
    if(!root||!*root)return;
    try{std::lock_guard guard(progress_notify_mutex);progress_notify.clear_root(shell_path(root));}catch(...){}
}
extern "C" int32_t cs_shell_transfer_progress(const wchar_t* path,uint64_t completed,uint64_t total,int active){
    try{
        if(!path||!*path||!valid_progress_request(completed,total,active!=0))return E_INVALIDARG;
        auto notificationKey=shell_path(path);
        std::lock_guard notificationFence(progress_notify_fence(notificationKey));
        auto notificationIdentity=progress_notify_identity(path);
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        PropertyValue progress,status;
        const UINT32 before=existing_sync_flags(store.get());
        const auto wire=transfer_property_progress(completed,total,active!=0 && !(before&STS_EXCLUDED));
        UINT64 values[]{wire.current,wire.maximum};
        check_hresult(InitPropVariantFromUInt64Vector(values,2,&progress.value));
        const UINT32 after=progress_flags(before,active!=0);
        check_hresult(InitPropVariantFromUInt32(after,&status.value));
        auto committed=store->SetValue(transfer_progress_key,progress.value);
        if(SUCCEEDED(committed))committed=store->SetValue(PKEY_SyncTransferStatus,status.value);
        if(SUCCEEDED(committed))committed=store->Commit();
        // Custom and volatile stores are independent. One may be unavailable
        // while the other can still render a provider-owned upload indicator.
        upload_meter(item.get(),path,active,after,wire);
        if(FAILED(committed)){
            report_progress_commit_failure(committed);
            (void)notify_property_update(item.get(),path,false,active?0:SHCNF_FLUSHNOWAIT);
            return committed;
        }
        // Match CloudMirror's path invalidation for byte updates. Keep
        // the existing long-name PIDL route and initial parent refresh.
        // Windows may keep a derived (e.g. 0x201) status despite successful
        // volatile Commit. The provider phase and observed/proposed severity
        // pair, not that repeated mismatch, govern parent invalidation.
        // No cached flags participate in GetValue/SetValue above.
        const bool transition=progress_notify_committed(notificationKey,notificationIdentity,
            active!=0&&!(after&STS_EXCLUDED),completed,total,before,after);
        const bool milestone=paint_milestone(path,wire);
        if(active&&!transition&&!milestone){
            auto display=shell_path(path);
            if(update_notification(false,display.size())==UpdateNotification::ShortPath){
                // Let Explorer coalesce ordinary byte samples. Forcing the
                // shell notification queue to flush here wakes every handler.
                SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW,display.c_str(),nullptr);
                cs_shell_record_notification(0);
                return S_OK;
            }
        }
        // Coalesce long-path byte samples just like the short-path branch.
        return notify_property_update(item.get(),path,transition,
                                      active&&!transition&&!milestone?0:SHCNF_FLUSHNOWAIT);
    }catch(...){return shell_exception_code();}
}
// Standard Explorer state flags. Only call following verified provider
// events; display failures must not change synchronization decisions.
namespace {
// SyncTransferStatus drives progress but does not select Explorer's primary
// error icon. LastSyncError/Warning live in the item's extrinsic store and
// expect failing HRESULTs. Keep them separate from the Cloud Files in-sync bit.
const UINT32 issue_error=static_cast<UINT32>(HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_UNSUCCESSFUL));
const UINT32 issue_decrypt_error=static_cast<UINT32>(HRESULT_FROM_WIN32(ERROR_DECRYPTION_FAILED));
const UINT32 issue_warning=static_cast<UINT32>(HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_IN_SYNC));
const UINT32 issue_retry=static_cast<UINT32>(HRESULT_FROM_WIN32(ERROR_RETRY));
constexpr bool is_our_error(UINT32 code) noexcept {
    return code==issue_error||code==issue_decrypt_error;
}

// WinRT StorageFile excludes link formats. Work only with the Shell item
// for the link itself. No target binding, execution or thumbnail lookup.
bool shell_link_name(const wchar_t* path) noexcept{
    const auto ext=std::wcsrchr(path,L'.');
    return ext&&(!_wcsicmp(ext,L".lnk")||!_wcsicmp(ext,L".url")||!_wcsicmp(ext,L".wsh"));
}
bool owned_cloudsync_link_item(IShellItem2* item,std::wstring& fqidOut);
bool owned_diagnostic_item(IShellItem2* item){
    PropertyValue id;
    if(item->GetProperty(PKEY_StorageProviderFullyQualifiedId,&id.value)==S_OK&&
       id.value.vt==VT_LPWSTR&&id.value.pwszVal&&_wcsnicmp(id.value.pwszVal,L"CloudSync!",10)==0){
        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(id.value.pwszVal);
        if(!info||!info.Path())return false;
        const auto root=info.Path().Path();
        return same_lifecycle_registration(info,root.c_str())&&cs_root_owned(root.c_str())==S_OK;
    }
    // Brand-new non-placeholder files (e.g. failed first upload) often have no
    // PKEY_StorageProviderFullyQualifiedId yet; confirm ownership via parent folder.
    std::wstring ownerFqid;
    return owned_cloudsync_link_item(item,ownerFqid);
}

constexpr PROPERTYKEY provider_error_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},109};

bool update_primary_issue(IShellItem2* item,int state,UINT32 flags) noexcept {
    if(state==0||state==1||state==5)return false;
    try{
        if(!owned_diagnostic_item(item))return false;
        winrt::com_ptr<IPropertyStore> store;
        check_hresult(item->GetPropertyStore(static_cast<GETPROPERTYSTOREFLAGS>(
            GPS_READWRITE|GPS_EXTRINSICPROPERTIESONLY),__uuidof(IPropertyStore),store.put_void()));
        bool changed=false;
        auto update=[&](const PROPERTYKEY& key,UINT32 value,bool error){
            PropertyValue previous,next;
            check_hresult(store->GetValue(key,&previous.value));
            // Only remove values published by this provider. A different
            // diagnostic may have arrived since the failing sync action.
            if(previous.value.vt==VT_UI4){
                const auto old=previous.value.ulVal;
                if(old==value)return;
                if(error){
                    if(!is_our_error(old))return;
                }else{
                    if(old!=issue_retry&&old!=issue_warning)return;
                    if(old==issue_warning&&value==issue_retry)return;
                }
            }else if(previous.value.vt!=VT_EMPTY||value==0)return;
            if(value)check_hresult(InitPropVariantFromUInt32(value,&next.value));
            check_hresult(store->SetValue(key,next.value));
            changed=true;
        };
        if(state==6||state==8||state==10||state==12){
            update(PKEY_LastSyncError,0,true);
            update(provider_error_key,0,true);
        }
        if(state==6||state==9||state==10||state==12)update(PKEY_LastSyncWarning,0,false);
        if(!(flags&STS_EXCLUDED)){
            if(state==2){
                update(PKEY_LastSyncError,issue_error,true);
                update(provider_error_key,issue_error,true);
            }else if(state==13){
                update(PKEY_LastSyncError,issue_decrypt_error,true);
                update(provider_error_key,issue_decrypt_error,true);
            }
            if(state==3||state==4||state==7)
                update(PKEY_LastSyncWarning,state==7?issue_retry:issue_warning,false);
        }
        if(changed)check_hresult(store->Commit());
        store=nullptr;
        if(!(flags&(STS_HASERROR|STS_HASWARNING)))return false;
        item->Update(nullptr);
        PropertyValue projected;
        if(item->GetProperty(PKEY_StorageProviderState,&projected.value)!=S_OK||projected.value.vt!=VT_UI4)return false;
        const auto expected=(flags&STS_HASERROR)?STORAGEPROVIDERSTATE_ERROR:STORAGEPROVIDERSTATE_WARNING;
        return projected.value.ulVal==expected;
    }catch(...){return false;}
}

// StorageProviderItemProperties::SetAsync replaces the complete custom
// vector. Only diagnostics, exclusions and a standalone meter are ours.
// A joint scope/processor vector is republished by its own verified writer.
// Keep the standard transfer result even if custom state cannot be read.
bool owned_cloudsync_link_item(IShellItem2* item,std::wstring& fqidOut){
    fqidOut.clear();
    PropertyValue id;
    if(item->GetProperty(PKEY_StorageProviderFullyQualifiedId,&id.value)==S_OK&&
       id.value.vt==VT_LPWSTR&&id.value.pwszVal&&_wcsnicmp(id.value.pwszVal,L"CloudSync!",10)==0){
        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(id.value.pwszVal);
        if(info&&info.Path()&&cs_root_owned(info.Path().Path().c_str())==S_OK){
            fqidOut=id.value.pwszVal;
            return true;
        }
        return false;
    }
    // On classic Explorer / .lnk items, GetProperty(PKEY_StorageProviderFullyQualifiedId)
    // can fail when no extrinsic states exist yet. Fall back to checking the owning sync root
    // via the directory itself (for folders) or parent folders without resolving shortcut targets.
    LPWSTR rawPath=nullptr;
    if(FAILED(item->GetDisplayName(SIGDN_FILESYSPATH,&rawPath))||!rawPath||!*rawPath)return false;
    std::wstring path(rawPath);
    CoTaskMemFree(rawPath);
    const DWORD itemAttrs=GetFileAttributesW(path.c_str());
    auto probe=(itemAttrs!=INVALID_FILE_ATTRIBUTES&&(itemAttrs&FILE_ATTRIBUTE_DIRECTORY)!=0)
        ? std::filesystem::path(path)
        : std::filesystem::path(path).parent_path();
    while(!probe.empty()&&probe!=probe.root_path()){
        try{
            auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(probe.c_str())).get();
            auto info=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
            if(info&&!info.Id().empty()&&info.Path()){
                std::wstring rootId(info.Id());
                if(_wcsnicmp(rootId.c_str(),L"CloudSync!",10)==0&&
                   cs_root_owned(info.Path().Path().c_str())==S_OK){
                    fqidOut=std::move(rootId);
                    return true;
                }
            }
        }catch(...){}
        auto next=probe.parent_path();
        if(next==probe)break;
        probe=std::move(next);
    }
    return false;
}

struct CloudSyncBadgeEntry {
    int id=0;
    std::wstring label;
    std::wstring icon;
};
struct CloudSyncBadges {
    bool has_badges=false;
    bool diagnostic=false;
    bool exclusion=false;
    bool outside=false;
    bool upload=false;
    uint32_t processor_mask=0;
    std::vector<CloudSyncBadgeEntry> non_processor;
    std::vector<CloudSyncBadgeEntry> processor;
};
constexpr struct ProcessorBadgeSpec { uint32_t bit; int id; int icon; const wchar_t* zh; const wchar_t* en; } kProcessorBadges[] = {
    {1u, 9011, 241, L"已启用内容加密", L"Content encryption enabled"},
    {2u, 9012, 242, L"已启用压缩", L"Compression enabled"},
    {4u, 9013, 243, L"已启用打包", L"Packing enabled"},
    {8u, 9014, 244, L"已启用自托管预览", L"Self-hosted preview enabled"},
    {16u, 9015, 245, L"已启用大文件分块", L"Large-file splitting enabled"},
    {32u, 9016, 246, L"缺少密钥或密钥错误，无法解密", L"Cannot decrypt: missing or wrong key"},
};
std::wstring processor_badge_icon_resource(int icon_id){
    auto exists=[](std::filesystem::path const& p){
        const DWORD attrs=GetFileAttributesW(p.c_str());
        return attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_DIRECTORY)==0;
    };
    wchar_t module[32768]{};
    const auto n=GetModuleFileNameW(nullptr,module,32768);
    if(n&&n<32768){
        auto desktop=std::filesystem::path(module).parent_path()/L"CloudSyncDesktop.exe";
        if(exists(desktop))return desktop.wstring()+L",-"+std::to_wstring(icon_id);
    }
    wchar_t overridePath[32768]{};
    const auto ov=GetEnvironmentVariableW(L"CLOUDSYNC_DESKTOP_ICON_EXE",overridePath,32768);
    if(ov&&ov<32768){
        std::filesystem::path p(overridePath);
        if(p.is_absolute()&&exists(p))return p.wstring()+L",-"+std::to_wstring(icon_id);
    }
    wchar_t progFiles[32768]{};
    const auto pf=GetEnvironmentVariableW(L"ProgramFiles",progFiles,32768);
    if(pf&&pf<32768){
        auto installed=std::filesystem::path(progFiles)/L"CloudSync"/L"CloudSyncDesktop.exe";
        if(exists(installed))return installed.wstring()+L",-"+std::to_wstring(icon_id);
    }
    wchar_t localApp[32768]{};
    const auto la=GetEnvironmentVariableW(L"LOCALAPPDATA",localApp,32768);
    if(la&&la<32768){
        auto userInstalled=std::filesystem::path(localApp)/L"Programs"/L"CloudSync"/L"CloudSyncDesktop.exe";
        if(exists(userInstalled))return userInstalled.wstring()+L",-"+std::to_wstring(icon_id);
    }
    return L"CloudSyncDesktop.exe,-"+std::to_wstring(icon_id);
}
void append_processor_badge_entries(uint32_t mask,std::vector<CloudSyncBadgeEntry>& out){
    const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
    for(const auto& spec:kProcessorBadges){
        if(mask&spec.bit){
            out.push_back({spec.id,zh?spec.zh:spec.en,processor_badge_icon_resource(spec.icon)});
        }
    }
}
bool read_cloudsync_badges(IShellItem2* item,CloudSyncBadges& out){
    out={};
    constexpr PROPERTYKEY states={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},120};
    PropertyValue blob;
    const HRESULT readHr=item->GetProperty(states,&blob.value);
    if(readHr!=S_OK){
        if(readHr==S_FALSE||readHr==HRESULT_FROM_WIN32(ERROR_NOT_FOUND)||readHr==TYPE_E_ELEMENTNOTFOUND||readHr==E_NOTIMPL){
            winrt::com_ptr<IPropertyStore> extStore;
            if(SUCCEEDED(item->GetPropertyStore(GPS_EXTRINSICPROPERTIESONLY,__uuidof(IPropertyStore),extStore.put_void()))){
                PropVariantClear(&blob.value);
                const HRESULT extHr=extStore->GetValue(states,&blob.value);
                if(extHr==S_FALSE||extHr==HRESULT_FROM_WIN32(ERROR_NOT_FOUND)||extHr==TYPE_E_ELEMENTNOTFOUND||extHr==E_NOTIMPL||
                   (extHr==S_OK&&(blob.value.vt==VT_EMPTY||blob.value.vt==VT_NULL))){
                    return true;
                }
                if(extHr!=S_OK)return false;
            }else{
                return true;
            }
        }else{
            return false;
        }
    }
    if(blob.value.vt==VT_EMPTY||blob.value.vt==VT_NULL)return true;
    const BYTE* bytes=nullptr;ULONG size=0;
    if(blob.value.vt==(VT_VECTOR|VT_UI1)){
        bytes=blob.value.caub.pElems;size=blob.value.caub.cElems;
    }else if(blob.value.vt==VT_BLOB){
        bytes=blob.value.blob.pBlobData;size=blob.value.blob.cbSize;
    }
    if(!bytes||!size||size>1024*1024)return false;
    winrt::com_ptr<IPropertyStore> bag;
    check_hresult(PSCreateMemoryPropertyStore(__uuidof(IPropertyStore),bag.put_void()));
    auto persist=bag.try_as<IPersistSerializedPropStorage>();
    if(!persist||persist->SetPropertyStorage(reinterpret_cast<PCUSERIALIZEDPROPSTORAGE>(bytes),size)!=S_OK)return false;
    PropertyValue ids,labels,icons;
    auto read=[&](DWORD pid,PropertyValue& destination){
        auto key=states;key.pid=pid;
        return bag->GetValue(key,&destination.value)==S_OK;
    };
    if(!read(121,ids)||!read(122,labels)||!read(123,icons))return false;
    auto count=[](const PROPVARIANT& value)->int{
        if(value.vt==VT_EMPTY)return 0;
        if(value.vt==VT_LPWSTR&&value.pwszVal&&*value.pwszVal)return 1;
        if(value.vt!=(VT_VECTOR|VT_LPWSTR)||!value.calpwstr.pElems||
            value.calpwstr.cElems==0||value.calpwstr.cElems>64)return -1;
        for(ULONG i=0;i<value.calpwstr.cElems;++i)
            if(!value.calpwstr.pElems[i]||!*value.calpwstr.pElems[i])return -1;
        return static_cast<int>(value.calpwstr.cElems);
    };
    const int n=count(ids.value);
    if(n<0||count(labels.value)!=n||count(icons.value)!=n)return false;
    auto elem=[](const PROPVARIANT& v,int i)->const wchar_t*{
        return v.vt==VT_LPWSTR?v.pwszVal:v.calpwstr.pElems[i];
    };
    uint32_t seen_proc=0;
    for(int i=0;i<n;++i){
        const wchar_t* id=elem(ids.value,i);
        const wchar_t* label=elem(labels.value,i);
        const wchar_t* icon=elem(icons.value,i);
        if(!wcscmp(id,L"2")&&!out.diagnostic){
            out.diagnostic=true;
            out.non_processor.push_back({2,label,icon});
        }else if(!wcscmp(id,L"9002")&&!out.upload){
            const std::wstring_view iconView=icon;
            const auto pos=iconView.find_last_of(L"\\/");
            const auto name=pos==std::wstring_view::npos?iconView:iconView.substr(pos+1);
            constexpr std::wstring_view prefix=L"CloudSyncDesktop.exe,-";
            if(!name.starts_with(prefix)||name.size()!=prefix.size()+3)return false;
            auto code=name.substr(prefix.size());
            if(!((code.substr(0,2)==L"25"&&code[2]>=L'0'&&code[2]<=L'9')||code==L"260"))return false;
            out.upload=true;
            out.non_processor.push_back({9002,label,icon});
        }else if(!wcscmp(id,L"9001")&&!out.exclusion){
            out.exclusion=true;
            out.outside=!wcscmp(label,L"未在同步范围内");
            out.non_processor.push_back({9001,label,icon});
        }else{
            bool matched=false;
            for(const auto& spec:kProcessorBadges){
                auto expected_id=std::to_wstring(spec.id);
                if(!wcscmp(id,expected_id.c_str())&&!(seen_proc&spec.bit)){
                    seen_proc|=spec.bit;
                    out.processor_mask|=spec.bit;
                    out.processor.push_back({spec.id,label,icon});
                    matched=true;
                    break;
                }
            }
            if(!matched){
                // Preserve unknown/selection-scope numeric custom-state entries verbatim
                // (e.g. scope ID 1) so updating processor badges never drops them.
                wchar_t* end=nullptr;
                const long parsed=wcstol(id,&end,10);
                if(end&&*end==L'\0'&&parsed>0&&parsed<100000){
                    out.non_processor.push_back({static_cast<int>(parsed),label,icon});
                }
                continue;
            }
        }
    }
    out.has_badges=n!=0;
    return true;
}
bool may_replace_legacy_badges(IShellItem2* item,bool& has_badges,bool* outside=nullptr,bool* upload=nullptr){
    if(upload)*upload=false;
    if(outside)*outside=false;
    has_badges=false;
    CloudSyncBadges badges;
    if(!read_cloudsync_badges(item,badges))return false;
    has_badges=badges.has_badges;
    if(outside)*outside=badges.outside;
    if(upload)*upload=badges.upload;
    return true;
}
// Remember only successful writes. A transient lookup/store failure must
// not suppress another sample at the same percentage or the terminal clear.
// The per-path badge fence serializes a write with its acknowledgement.
bool meter_change(const wchar_t* path,int step,bool ack=false){
    static std::mutex fence;
    static std::map<std::wstring,int,std::less<>> levels;
    std::lock_guard lock(fence);
    const auto found=levels.find(path);
    if(!ack)return found==levels.end()?step>=0&&step<100:found->second!=step;
    if(step<0){if(found!=levels.end())levels.erase(found);}
    else if(found!=levels.end())found->second=step;
    else{
        if(levels.size()>=512)levels.clear();
        levels.emplace(path,step);
    }
    return true;
}

std::wstring upload_resource(int step){
    wchar_t module[32768]{};
    const auto n=GetModuleFileNameW(nullptr,module,32768);
    if(!n||n>=32768)return {};
    auto desktop=std::filesystem::path(module).parent_path()/L"CloudSyncDesktop.exe";
    const auto attrs=GetFileAttributesW(desktop.c_str());
    // A standalone CLI need not have the companion desktop icon resources.
    if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_DIRECTORY))return {};
    return desktop.wstring()+L",-"+std::to_wstring(250+step);
}

// Serialize competing badge changes only for paths in the same stripe.
// A late meter update must not erase a diagnostic or a processor vector.
std::mutex& badge_fence(const wchar_t* path){
    static std::mutex fences[64];
    return fences[std::hash<std::wstring_view>{}(path)%64];
}
void upload_meter(IShellItem2* item,const wchar_t* path,int phase,UINT32 flags,
                  TransferPropertyProgress wire,bool reconcile) noexcept {
    try{
        if(phase==1||shell_link_name(path))return;
        const UINT32 blocked=STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_PAUSED;
        const int band=phase==2&&!(flags&blocked)?paint_band(wire):-1;
        const int step=band<0?-1:upload_step(wire);
        if(!meter_change(path,band)&&!reconcile)return;
        const auto attrs=GetFileAttributesW(path);
        if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_DIRECTORY))return;
        std::lock_guard guard(badge_fence(path));
        CloudSyncBadges existingBadges;
        if(!read_cloudsync_badges(item,existingBadges))return;
        const bool otherBlocking=existingBadges.diagnostic||existingBadges.exclusion;
        if(otherBlocking||(step<0&&!existingBadges.upload)){
            meter_change(path,-1,true);
            return;
        }
        if(!owned_diagnostic_item(item))return;
        std::vector<StorageProviderItemProperty> properties;
        if(step>=0){
            auto resource=upload_resource(step);
            if(resource.empty())return;
            StorageProviderItemProperty prop;
            prop.Id(upload_meter_id);
            prop.IconResource(resource);
            const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
            const auto percent=static_cast<uint64_t>(wire.current)*100/wire.maximum;
            const std::wstring label=step==10?
                (zh?L"上传完成，正在核对":L"Uploaded, verifying"):
                (zh?L"正在上传 ":L"Uploading ")+(percent?std::to_wstring(percent):std::wstring(L"<1"))+L"%";
            prop.Value(label);
            properties.push_back(prop);
        }
        for(const auto& proc:existingBadges.processor){
            StorageProviderItemProperty prop;
            prop.Id(proc.id);
            prop.Value(proc.label);
            prop.IconResource(proc.icon);
            properties.push_back(prop);
        }
        auto file=StorageFile::GetFileFromPathAsync(shell_path(path)).get();
        auto view=winrt::single_threaded_vector<StorageProviderItemProperty>(std::move(properties)).GetView();
        StorageProviderItemProperties::SetAsync(file,view).get();
        meter_change(path,band,true);
    }catch(...){
        // A display failure must never suppress native progress or affect
        // upload authorization, the verified result, or the next sync.
    }
}
std::wstring sync_badge_icon_resource(int state){
    wchar_t module[32768]{};
    auto n=GetModuleFileNameW(nullptr,module,32768);
    if(n&&n<32768){
        auto desktop=std::filesystem::path(module).parent_path()/L"CloudSyncDesktop.exe";
        if(GetFileAttributesW(desktop.c_str())!=INVALID_FILE_ATTRIBUTES){
            return desktop.wstring()+(state==1?L",-231":state==2?L",-232":state==7?L",-234":L",-233");
        }
    }
    if(state==1)return L"CloudSyncDesktop.exe,-231";
    return state==2?L"imageres.dll,-98":L"imageres.dll,-84";
}
// The sync result does not depend on this badge, so a failure is only reported, once
// for each step: one reason usually covers every excluded item.
template<int step> void excluded_badge_failed(const char* what,HRESULT code){
    static std::atomic_flag reported=ATOMIC_FLAG_INIT;
    if(!reported.test_and_set())std::fprintf(stderr,"CloudSync: Explorer did not accept the excluded state (%s, 0x%08lx)\n",what,static_cast<unsigned long>(code));
}
// Write PKEY_StorageProviderCustomStates (pid 120) directly to the item's
// extrinsic store for link items (.lnk/.url/.wsh) without calling WinRT
// StorageFile::GetFileFromPathAsync, which rejects or resolves shortcuts.
void write_link_custom_states(IShellItem2* item,
    const std::vector<std::pair<std::wstring,std::pair<std::wstring,std::wstring>>>& entries){
    std::wstring ownerFqid;
    if(!owned_cloudsync_link_item(item,ownerFqid))return;
    winrt::com_ptr<IPropertyStore> store;
    check_hresult(item->GetPropertyStore(static_cast<GETPROPERTYSTOREFLAGS>(
        GPS_READWRITE|GPS_EXTRINSICPROPERTIESONLY),__uuidof(IPropertyStore),store.put_void()));
    constexpr PROPERTYKEY custom_states_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},120};
    if(entries.empty()){
        PROPVARIANT empty{};
        check_hresult(store->SetValue(custom_states_key,empty));
        check_hresult(store->Commit());
        (void)item->Update(nullptr);
        return;
    }
    PropertyValue fqid;
    const wchar_t* fqidStr=nullptr;
    if(item->GetProperty(PKEY_StorageProviderFullyQualifiedId,&fqid.value)==S_OK&&
       fqid.value.vt==VT_LPWSTR&&fqid.value.pwszVal&&*fqid.value.pwszVal){
        fqidStr=fqid.value.pwszVal;
    }else if(!ownerFqid.empty()){
        fqidStr=ownerFqid.c_str();
    }
    if(!fqidStr||!*fqidStr)return;
    winrt::com_ptr<IPropertyStore> mem;
    check_hresult(PSCreateMemoryPropertyStore(__uuidof(IPropertyStore),mem.put_void()));
    PropertyValue fq_val,ids_val,vals_val,icons_val,blob_val;
    check_hresult(InitPropVariantFromString(fqidStr,&fq_val.value));
    std::vector<PCWSTR> ids,vals,icons;
    ids.reserve(entries.size());vals.reserve(entries.size());icons.reserve(entries.size());
    for(const auto& e:entries){
        ids.push_back(e.first.c_str());
        vals.push_back(e.second.first.c_str());
        icons.push_back(e.second.second.c_str());
    }
    check_hresult(InitPropVariantFromStringVector(ids.data(),static_cast<ULONG>(ids.size()),&ids_val.value));
    check_hresult(InitPropVariantFromStringVector(vals.data(),static_cast<ULONG>(vals.size()),&vals_val.value));
    check_hresult(InitPropVariantFromStringVector(icons.data(),static_cast<ULONG>(icons.size()),&icons_val.value));
    constexpr PROPERTYKEY custom_fqid_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},119};
    constexpr PROPERTYKEY custom_ids_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},121};
    constexpr PROPERTYKEY custom_vals_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},122};
    constexpr PROPERTYKEY custom_icons_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},123};
    check_hresult(mem->SetValue(custom_fqid_key,fq_val.value));
    check_hresult(mem->SetValue(custom_ids_key,ids_val.value));
    check_hresult(mem->SetValue(custom_vals_key,vals_val.value));
    check_hresult(mem->SetValue(custom_icons_key,icons_val.value));
    auto persist=mem.try_as<IPersistSerializedPropStorage>();
    if(!persist)return;
    SERIALIZEDPROPSTORAGE* raw=nullptr;
    DWORD bytes=0;
    check_hresult(persist->GetPropertyStorage(&raw,&bytes));
    struct FreeBlob{SERIALIZEDPROPSTORAGE* p;~FreeBlob(){if(p)CoTaskMemFree(p);}} freeBlob{raw};
    if(!raw||!bytes)return;
    check_hresult(InitPropVariantFromBuffer(raw,bytes,&blob_val.value));
    check_hresult(store->SetValue(custom_states_key,blob_val.value));
    check_hresult(store->Commit());
    (void)item->Update(nullptr);
}
}
// Moving a file can drop STS_EXCLUDED while the property vector follows it.
// Probe only our own scope label. No sync state write for an unrelated file.
extern "C" int32_t cs_shell_outside_badge(const wchar_t* path){
    try{
        if(!path||!*path)return E_INVALIDARG;
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        bool has=false,outside=false;
        return may_replace_legacy_badges(item.get(),has,&outside)&&outside?S_OK:S_FALSE;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_processor_badges(const wchar_t* path,uint32_t mask){
    try{
        if(!path||!*path)return E_INVALIDARG;
        mask&=63u;
        const DWORD attrs=GetFileAttributesW(path);
        if(attrs==INVALID_FILE_ATTRIBUTES)return HRESULT_FROM_WIN32(GetLastError());
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        const UINT32 flags=existing_sync_flags(store.get());
        const bool is_link=shell_link_name(path)&&!(attrs&FILE_ATTRIBUTE_DIRECTORY);
        std::lock_guard guard(badge_fence(path));
        if(!is_link&&!owned_diagnostic_item(item.get()))return S_FALSE;
        std::wstring ownerFqid;
        if(is_link&&!owned_cloudsync_link_item(item.get(),ownerFqid))return S_FALSE;
        CloudSyncBadges existing;
        if(!read_cloudsync_badges(item.get(),existing))return S_FALSE;
        // Snapshot CF in-sync state, pin state, and file identity before
        // checking exclusion or updating custom states: WinRT
        // StorageProviderItemProperties::SetAsync can flip an already-synced
        // item to NOT_IN_SYNC / STS_NEEDSSYNC (0x1), causing Explorer to show
        // blue sync arrows instead of ✓.
        bool was_in_sync=false;
        bool cf_excluded=false;
        BY_HANDLE_FILE_INFORMATION before_info{};
        const bool is_dir=(attrs&FILE_ATTRIBUTE_DIRECTORY)!=0;
        {
            Handle snap{CreateFileW(path,FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr)};
            if(snap.h!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(snap.h,&before_info)){
                BYTE cfBuf[512]{};
                DWORD returned=0;
                const HRESULT phr=CfGetPlaceholderInfo(snap.h,CF_PLACEHOLDER_INFO_BASIC,cfBuf,sizeof(cfBuf),&returned);
                if(SUCCEEDED(phr)||phr==HRESULT_FROM_WIN32(ERROR_MORE_DATA)){
                    const auto* basic=reinterpret_cast<const CF_PLACEHOLDER_BASIC_INFO*>(cfBuf);
                    was_in_sync=basic->InSyncState==CF_IN_SYNC_STATE_IN_SYNC;
                    cf_excluded=basic->PinState==CF_PIN_STATE_EXCLUDED;
                }
            }
        }
        const uint32_t desired=((flags&STS_EXCLUDED)||existing.exclusion||cf_excluded)?0u:mask;
        if(existing.processor_mask==desired)return S_OK;
        std::vector<CloudSyncBadgeEntry> merged=existing.non_processor;
        append_processor_badge_entries(desired,merged);
        if(is_link){
            std::vector<std::pair<std::wstring,std::pair<std::wstring,std::wstring>>> entries;
            entries.reserve(merged.size());
            for(const auto& e:merged){
                entries.emplace_back(std::to_wstring(e.id),std::make_pair(e.label,e.icon));
            }
            write_link_custom_states(item.get(),entries);
        }else{
            bool wroteWinrt=false;
            try{
                const auto displayPath=shell_path(path);
                winrt::Windows::Storage::IStorageItem storageItem{nullptr};
                if(is_dir){
                    storageItem=winrt::Windows::Storage::StorageFolder::GetFolderFromPathAsync(displayPath).get();
                }else{
                    storageItem=winrt::Windows::Storage::StorageFile::GetFileFromPathAsync(displayPath).get();
                }
                if(storageItem){
                    std::vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty> props;
                    props.reserve(merged.size());
                    for(const auto& e:merged){
                        winrt::Windows::Storage::Provider::StorageProviderItemProperty prop;
                        prop.Id(e.id);
                        prop.Value(e.label);
                        prop.IconResource(e.icon);
                        props.push_back(prop);
                    }
                    auto view=winrt::single_threaded_vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty>(std::move(props)).GetView();
                    winrt::Windows::Storage::Provider::StorageProviderItemProperties::SetAsync(storageItem,view).get();
                    wroteWinrt=true;
                }
            }catch(hresult_error const& e){
                std::fprintf(stderr,"CloudSync processor badge WinRT SetAsync failed (0x%08lx); trying extrinsic store\n",
                             static_cast<unsigned long>(e.code().value));
            }catch(...){}
            if(!wroteWinrt){
                // Fallback for ordinary/non-placeholder items inside an owned sync root.
                std::vector<std::pair<std::wstring,std::pair<std::wstring,std::wstring>>> entries;
                entries.reserve(merged.size());
                for(const auto& e:merged){
                    entries.emplace_back(std::to_wstring(e.id),std::make_pair(e.label,e.icon));
                }
                write_link_custom_states(item.get(),entries);
            }
        }
        if(was_in_sync){
            Handle restore{CreateFileW(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr)};
            BY_HANDLE_FILE_INFORMATION after_info{};
            if(restore.h!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(restore.h,&after_info)&&
               after_info.dwVolumeSerialNumber==before_info.dwVolumeSerialNumber&&
               after_info.nFileIndexHigh==before_info.nFileIndexHigh&&
               after_info.nFileIndexLow==before_info.nFileIndexLow&&
               after_info.ftLastWriteTime.dwHighDateTime==before_info.ftLastWriteTime.dwHighDateTime&&
               after_info.ftLastWriteTime.dwLowDateTime==before_info.ftLastWriteTime.dwLowDateTime&&
               (is_dir||(after_info.nFileSizeHigh==before_info.nFileSizeHigh&&after_info.nFileSizeLow==before_info.nFileSizeLow))){
                (void)CfSetInSyncState(restore.h,CF_IN_SYNC_STATE_IN_SYNC,CF_SET_IN_SYNC_FLAG_NONE,nullptr);
            }
        }
        constexpr UINT32 kClearGuard=0x1u|STS_TRANSFERRING|STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_PAUSED;
        if((flags&kClearGuard)==0){
            try{
                auto postStore=volatile_properties(path);
                PropertyValue zero;
                if(SUCCEEDED(InitPropVariantFromUInt32(0u,&zero.value))&&
                   SUCCEEDED(postStore->SetValue(PKEY_SyncTransferStatus,zero.value))){
                    (void)postStore->Commit();
                }
            }catch(...){}
        }
        return notify_property_update(item.get(),path,true);
    }catch(...){return shell_exception_code();}
}
namespace {
// Private status 14/15 is a separate display fact. Never touch CF transfer
// flags, byte progress, primary warning/error properties or a Joint V3 vector.
// The Joint V3 owner publishes its own complete authenticated vector.
HRESULT update_legacy_upload_busy(IShellItem2* item,const wchar_t* path,bool busy,UINT32 flags){
    const DWORD attrs=GetFileAttributesW(path);
    if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_DIRECTORY))return S_FALSE;
    const bool is_link=shell_link_name(path);
    std::wstring ownerFqid;
    if(is_link?!owned_cloudsync_link_item(item,ownerFqid):!owned_diagnostic_item(item))return S_FALSE;
    std::lock_guard guard(badge_fence(path));
    CloudSyncBadges existing;
    if(!read_cloudsync_badges(item,existing))return S_FALSE;
    const std::wstring icon=processor_badge_icon_resource(239);
    // Old CLI/Desktop pairings may not yet include the additive resource.
    // Existing legacy status functionality must continue in that case.
    if(busy){
        const auto comma=icon.rfind(L',');
        if(comma==std::wstring::npos)return S_FALSE;
        const auto modulePath=icon.substr(0,comma);
        const HMODULE resourceModule=LoadLibraryExW(modulePath.c_str(),nullptr,
            LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if(!resourceModule)return S_FALSE;
        const bool hasResource=FindResourceW(resourceModule,MAKEINTRESOURCEW(239),MAKEINTRESOURCEW(14))!=nullptr;
        FreeLibrary(resourceModule);
        if(!hasResource)return S_FALSE;
    }
    const auto isBusy=[&](const CloudSyncBadgeEntry& e){
        return e.id==2&&_wcsicmp(e.icon.c_str(),icon.c_str())==0&&
            (e.label==L"Waiting for file lock to be released"||
             e.label==L"\u7B49\u5F85\u6587\u4EF6\u9501\u91CA\u653E");
    };
    std::vector<CloudSyncBadgeEntry> desired;
    bool already=false;
    for(const auto& row:existing.non_processor){
        // Joint V3 logical scope and processor IDs belong exclusively to its
        // verified writer; do not author or clear any part of that vector.
        if(row.id==1||(row.id>=3&&row.id<=7))return S_FALSE;
        if(row.id==2){
            if(!isBusy(row))return S_FALSE;
            already=true;
            if(!busy)continue;
        }
        desired.push_back(row);
    }
    for(const auto& row:existing.processor)desired.push_back(row);
    if(busy&&(flags&(STS_EXCLUDED|STS_HASERROR|STS_HASWARNING)))return S_FALSE;
    if(already==busy)return S_OK;
    if(busy){
        const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
        desired.push_back({2,zh?L"\u7B49\u5F85\u6587\u4EF6\u9501\u91CA\u653E":L"Waiting for file lock to be released",icon});
    }
    // A busy file may deny the WinRT StorageFile metadata open as well.
    // Use the existing ownership-checked extrinsic property writer as a
    // fallback; it does not read or lock the file's data stream.
    bool wroteWinRT=false;
    if(!is_link){
        try{
            auto storage=winrt::Windows::Storage::StorageFile::GetFileFromPathAsync(shell_path(path)).get();
            if(storage){
                std::vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty> props;
                for(const auto& e:desired){
                    winrt::Windows::Storage::Provider::StorageProviderItemProperty prop;
                    prop.Id(e.id);prop.Value(e.label);prop.IconResource(e.icon);props.push_back(prop);
                }
                auto view=winrt::single_threaded_vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty>(std::move(props)).GetView();
                winrt::Windows::Storage::Provider::StorageProviderItemProperties::SetAsync(storage,view).get();
                wroteWinRT=true;
            }
        }catch(winrt::hresult_error const&){}
    }
    if(!wroteWinRT){
        std::vector<std::pair<std::wstring,std::pair<std::wstring,std::wstring>>> entries;
        for(const auto& e:desired)entries.emplace_back(std::to_wstring(e.id),std::make_pair(e.label,e.icon));
        write_link_custom_states(item,entries);
    }
    item->Update(nullptr);
    CloudSyncBadges observed;
    if(!read_cloudsync_badges(item,observed))return S_FALSE;
    return std::any_of(observed.non_processor.begin(),observed.non_processor.end(),isBusy)==busy?S_OK:S_FALSE;
}
}
extern "C" int32_t cs_shell_sync_status(const wchar_t* path,int state){
    try{
        if(!path||!*path)return E_INVALIDARG;
        if(state<0||state>15)return E_INVALIDARG;
        auto notificationKey=shell_path(path);
        std::lock_guard notificationFence(progress_notify_fence(notificationKey));
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        const UINT32 before=existing_sync_flags(store.get());
        if(state==14||state==15){
            const HRESULT result=update_legacy_upload_busy(item.get(),path,state==14,before);
            if(result!=S_OK)return result;
            return notify_property_update(item.get(),path,false);
        }
        const UINT32 after=feedback_flags(before,state);
        if(state==12&&before==after){
            // A stale byte vector can outlive STS_TRANSFERRING. Do not
            // rewrite properties on already clean directories.
            PropertyValue progress;
            if(SUCCEEDED(store->GetValue(transfer_progress_key,&progress.value))&&
               (progress.value.vt==VT_EMPTY||progress.value.vt==VT_NULL))
                return notify_property_update(item.get(),path,false);
        }
        if((state>=1&&state<=4)||state>=6){
            PropertyValue cleared;
            UINT64 zero[]{0,0};
            // A store may reject the optional byte tuple. Still end the
            // transfer and publish the authoritative severity flags.
            if(SUCCEEDED(InitPropVariantFromUInt64Vector(zero,2,&cleared.value)))
                (void)store->SetValue(transfer_progress_key,cleared.value);
        }
        PropertyValue status;
        check_hresult(InitPropVariantFromUInt32(after,&status.value));
        check_hresult(store->SetValue(PKEY_SyncTransferStatus,status.value));
        check_hresult(store->Commit());
        // An authoritative terminal status closes the byte-progress phase.
        // Preserve the existing status notification below; only the phase
        // bookkeeper is synchronized here, after successful Commit.
        if(!(after&STS_TRANSFERRING)){
            (void)progress_notify_committed(notificationKey,progress_notify_identity(path),false,0,0,before,after);
        }
        if(state==10||state==0||state==12)
            upload_meter(item.get(),path,0,after,{},state==10||state==12);
        if(state==10||state==12)
            (void)update_primary_issue(item.get(),state,after);
        if(state==6||state==8||state==10||state==12){
            // Strip stale decrypt-error lock badge (id 9016) once resolved, preserving 9011..9015.
            const DWORD attrs=GetFileAttributesW(path);
            if(attrs!=INVALID_FILE_ATTRIBUTES){
                try{
                    std::lock_guard guard(badge_fence(path));
                    CloudSyncBadges existingBadges;
                    if(read_cloudsync_badges(item.get(),existingBadges)&&(existingBadges.processor_mask&32u)!=0){
                        std::vector<CloudSyncBadgeEntry> merged=existingBadges.non_processor;
                        for(const auto& proc:existingBadges.processor){
                            if(proc.id!=9016)merged.push_back(proc);
                        }
                        const bool is_dir=(attrs&FILE_ATTRIBUTE_DIRECTORY)!=0;
                        bool was_in_sync=false;
                        BY_HANDLE_FILE_INFORMATION before_info{};
                        {
                            Handle snap{CreateFileW(path,FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr)};
                            if(snap.h!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(snap.h,&before_info)){
                                BYTE cfBuf[512]{};
                                DWORD returned=0;
                                const HRESULT phr=CfGetPlaceholderInfo(snap.h,CF_PLACEHOLDER_INFO_BASIC,cfBuf,sizeof(cfBuf),&returned);
                                if(SUCCEEDED(phr)||phr==HRESULT_FROM_WIN32(ERROR_MORE_DATA)){
                                    const auto* basic=reinterpret_cast<const CF_PLACEHOLDER_BASIC_INFO*>(cfBuf);
                                    was_in_sync=basic->InSyncState==CF_IN_SYNC_STATE_IN_SYNC;
                                }
                            }
                        }
                        const bool is_link=shell_link_name(path)&&!is_dir;
                        bool wroteWinrt=false;
                        if(!is_link){
                            try{
                                const auto displayPath=shell_path(path);
                                winrt::Windows::Storage::IStorageItem storageItem{nullptr};
                                if(is_dir)
                                    storageItem=winrt::Windows::Storage::StorageFolder::GetFolderFromPathAsync(displayPath).get();
                                else
                                    storageItem=winrt::Windows::Storage::StorageFile::GetFileFromPathAsync(displayPath).get();
                                if(storageItem){
                                    std::vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty> props;
                                    props.reserve(merged.size());
                                    for(const auto& e:merged){
                                        winrt::Windows::Storage::Provider::StorageProviderItemProperty prop;
                                        prop.Id(e.id);prop.Value(e.label);prop.IconResource(e.icon);
                                        props.push_back(prop);
                                    }
                                    auto view=winrt::single_threaded_vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty>(std::move(props)).GetView();
                                    winrt::Windows::Storage::Provider::StorageProviderItemProperties::SetAsync(storageItem,view).get();
                                    wroteWinrt=true;
                                }
                            }catch(...){}
                        }
                        if(!wroteWinrt){
                            std::vector<std::pair<std::wstring,std::pair<std::wstring,std::wstring>>> entries;
                            entries.reserve(merged.size());
                            for(const auto& e:merged)entries.emplace_back(std::to_wstring(e.id),std::make_pair(e.label,e.icon));
                            write_link_custom_states(item.get(),entries);
                        }
                        if(was_in_sync){
                            Handle restore{CreateFileW(path,FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES,
                                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr)};
                            BY_HANDLE_FILE_INFORMATION after_info{};
                            if(restore.h!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(restore.h,&after_info)&&
                               after_info.dwVolumeSerialNumber==before_info.dwVolumeSerialNumber&&
                               after_info.nFileIndexHigh==before_info.nFileIndexHigh&&
                               after_info.nFileIndexLow==before_info.nFileIndexLow&&
                               after_info.ftLastWriteTime.dwHighDateTime==before_info.ftLastWriteTime.dwHighDateTime&&
                               after_info.ftLastWriteTime.dwLowDateTime==before_info.ftLastWriteTime.dwLowDateTime&&
                               (is_dir||(after_info.nFileSizeHigh==before_info.nFileSizeHigh&&after_info.nFileSizeLow==before_info.nFileSizeLow))){
                                (void)CfSetInSyncState(restore.h,CF_IN_SYNC_STATE_IN_SYNC,CF_SET_IN_SYNC_FLAG_NONE,nullptr);
                            }
                        }
                    }
                }catch(...){}
            }
        }
        if(state>=1&&state!=10&&state!=12){
            const DWORD attrs=GetFileAttributesW(path);
            const bool is_link=shell_link_name(path)&&attrs!=INVALID_FILE_ATTRIBUTES&&!(attrs&FILE_ATTRIBUTE_DIRECTORY);
            const bool decrypt_err=state==13;
            const bool primary=update_primary_issue(item.get(),state,after);
            const bool show_issue=!decrypt_err&&!primary&&!(after&STS_EXCLUDED)&&(after&(STS_HASERROR|STS_HASWARNING));
            // A primary warning can leave Explorer's previous green check
            // cached. Republish the empty legacy vector in that case. A
            // second warning icon would duplicate the updated primary.
            const bool refresh_warning=!decrypt_err&&primary&&!(after&STS_HASERROR)&&(after&STS_HASWARNING);
            const bool publish=decrypt_err||(after&STS_EXCLUDED)||show_issue||refresh_warning;
            // Never erase an unrelated badge vector.
            try{
                std::lock_guard guard(badge_fence(path));
                CloudSyncBadges existingBadges;
                if(attrs!=INVALID_FILE_ATTRIBUTES&&read_cloudsync_badges(item.get(),existingBadges)){
                    const bool excludedNow=state==1||(after&STS_EXCLUDED)!=0;
                    const bool hasNonProc=existingBadges.diagnostic||existingBadges.exclusion||existingBadges.upload;
                    const bool keepProc=!excludedNow&&!existingBadges.processor.empty();
                    const bool clearExcludedProc=excludedNow&&!existingBadges.processor.empty();
                    if(publish||hasNonProc||clearExcludedProc){
                        const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
                        const std::wstring decryptLabel=zh?L"缺少密钥或密钥错误，无法解密":L"Cannot decrypt: missing or wrong key";
                        const std::wstring decryptIcon=processor_badge_icon_resource(246);
                        std::vector<CloudSyncBadgeEntry> desiredEntries;
                        if(excludedNow){
                            desiredEntries.push_back({9001,state==11?L"未在同步范围内":L"已排除",sync_badge_icon_resource(1)});
                        }
                        if(show_issue){
                            // A retry cannot demote an outstanding blocking error.
                            const bool severe=(after&STS_HASERROR)!=0;
                            desiredEntries.push_back({2,severe?L"同步错误":state==7?L"同步暂时中断":state==4?L"待核对":L"同步冲突",sync_badge_icon_resource(severe?2:state)});
                        }
                        if(keepProc){
                            for(const auto& proc:existingBadges.processor){
                                if(decrypt_err&&proc.id==9016)continue;
                                desiredEntries.push_back(proc);
                            }
                        }
                        if(decrypt_err&&!excludedNow){
                            desiredEntries.push_back({9016,decryptLabel,decryptIcon});
                        }
                        bool wroteWinrt=false;
                        if(!is_link){
                            try{
                                const auto displayPath=shell_path(path);
                                winrt::Windows::Storage::IStorageItem storageItem{nullptr};
                                if((attrs&FILE_ATTRIBUTE_DIRECTORY)!=0){
                                    storageItem=winrt::Windows::Storage::StorageFolder::GetFolderFromPathAsync(displayPath).get();
                                }else{
                                    storageItem=winrt::Windows::Storage::StorageFile::GetFileFromPathAsync(displayPath).get();
                                }
                                if(storageItem){
                                    std::vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty> props;
                                    props.reserve(desiredEntries.size());
                                    for(const auto& e:desiredEntries){
                                        winrt::Windows::Storage::Provider::StorageProviderItemProperty prop;
                                        prop.Id(e.id);
                                        prop.Value(e.label);
                                        prop.IconResource(e.icon);
                                        props.push_back(prop);
                                    }
                                    auto view=winrt::single_threaded_vector<winrt::Windows::Storage::Provider::StorageProviderItemProperty>(std::move(props)).GetView();
                                    winrt::Windows::Storage::Provider::StorageProviderItemProperties::SetAsync(storageItem,view).get();
                                    wroteWinrt=true;
                                }
                            }catch(winrt::hresult_error const& e){
                                if(decrypt_err)std::fprintf(stderr,"CloudSync decrypt badge WinRT SetAsync failed (0x%08lx); trying extrinsic store\n",static_cast<unsigned long>(e.code().value));
                                else if(excludedNow)excluded_badge_failed<1>("SetAsync",e.code().value);
                            }
                        }
                        if(!wroteWinrt){
                            std::vector<std::pair<std::wstring,std::pair<std::wstring,std::wstring>>> entries;
                            entries.reserve(desiredEntries.size());
                            for(const auto& e:desiredEntries){
                                entries.emplace_back(std::to_wstring(e.id),std::make_pair(e.label,e.icon));
                            }
                            write_link_custom_states(item.get(),entries);
                        }
                    }
                }else if(after&STS_EXCLUDED)excluded_badge_failed<2>("existing states",E_ACCESSDENIED);
            }catch(winrt::hresult_error const& e){
                if(is_link||decrypt_err)std::fprintf(stderr,"CloudSync: custom state write failed (0x%08lx).\n",static_cast<unsigned long>(e.code().value));
                else if(after&STS_EXCLUDED)excluded_badge_failed<3>("property store",e.code().value);
            }catch(...){}
        }
        return notify_property_update(item.get(),path,parent_refresh_for_status(before,after)||(state>=1&&state!=10&&state!=12));
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_probe_pending(const wchar_t* path,uint32_t* mask_out){
    if(!path||!*path||!mask_out)return E_INVALIDARG;
    *mask_out=0;
    try{
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        const UINT32 flags=existing_sync_flags(store.get());
        if((flags&STS_EXCLUDED)==0&&(flags&(0x1u|STS_TRANSFERRING))!=0){
            *mask_out|=4u;
        }
        if(item){
            constexpr PROPERTYKEY provider_state_key={{0xE77E90DF,0x6271,0x4F5B,{0x83,0x4F,0x2D,0xD1,0xF2,0x45,0xDD,0xA4}},3};
            PropertyValue st;
            if(SUCCEEDED(item->GetProperty(provider_state_key,&st.value))&&st.value.vt==VT_UI4){
                const UINT32 v=st.value.ulVal;
                if(v==4u||v==5u||v==6u||v==10u)*mask_out|=8u;
            }
        }
        return S_OK;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_read_sync_flags(const wchar_t* path,uint32_t* value){
    try{
        if(!path||!*path||!value)return E_INVALIDARG;
        *value=0;
        PropertyApartment apartment;
        auto store=volatile_properties(path);
        PropertyValue status;
        check_hresult(store->GetValue(PKEY_SyncTransferStatus,&status.value));
        if(status.value.vt!=VT_UI4)return S_FALSE;
        *value=status.value.ulVal;
        return S_OK;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_read_transfer_progress(const wchar_t* path,uint64_t* completed,uint64_t* total,int* active){
    try{
        if(!path||!*path||!completed||!total||!active)return E_INVALIDARG;
        *completed=0;*total=0;*active=0;
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        PropertyValue progress,status;
        check_hresult(store->GetValue(PKEY_SyncTransferStatus,&status.value));
        bool transferring=(status.value.vt==VT_UI4&&(status.value.ulVal&STS_TRANSFERRING)!=0);
        if(!transferring&&item){
            constexpr PROPERTYKEY provider_state_key={{0xE77E90DF,0x6271,0x4F5B,{0x83,0x4F,0x2D,0xD1,0xF2,0x45,0xDD,0xA4}},3};
            PropertyValue st;
            if(SUCCEEDED(item->GetProperty(provider_state_key,&st.value))&&st.value.vt==VT_UI4&&st.value.ulVal==6)transferring=true;
        }
        if(!transferring)return S_FALSE;
        check_hresult(store->GetValue(transfer_progress_key,&progress.value));
        if((progress.value.vt==VT_EMPTY||progress.value.vt==VT_NULL)&&item){
            // During kernel CFAPI placeholder hydration, CfReportProviderProgress
            // projects live progress through IShellItem2::GetProperty rather than
            // the raw volatile property bag.
            PropVariantClear(&progress.value);
            if(FAILED(item->GetProperty(transfer_progress_key,&progress.value)))return S_FALSE;
        }
        if(progress.value.vt==VT_EMPTY||progress.value.vt==VT_NULL)return S_FALSE;
        uint64_t current=0,maximum=0;
        if(progress.value.vt==(VT_VECTOR|VT_UI4)&&progress.value.caul.cElems==2&&progress.value.caul.pElems){
            current=progress.value.caul.pElems[0];maximum=progress.value.caul.pElems[1];
        }else if(progress.value.vt==(VT_VECTOR|VT_UI8)&&progress.value.cauh.cElems==2&&progress.value.cauh.pElems){
            current=progress.value.cauh.pElems[0].QuadPart;maximum=progress.value.cauh.pElems[1].QuadPart;
        }else{return E_INVALIDARG;}
        if(!valid_transfer_property_progress(maximum,current))return E_INVALIDARG;
        *completed=current;*total=maximum;*active=1;
        return S_OK;
    }catch(...){return shell_exception_code();}
}
#include "shell_search_scope.inc"
namespace {
bool sync_root_icon_resource_valid(std::wstring const& iconRes){
    if(iconRes.empty())return false;
    std::wstring path=iconRes;
    const auto comma=path.rfind(L',');
    if(comma!=std::wstring::npos)path.resize(comma);
    while(!path.empty()&&(path.front()==L' '||path.front()==L'"'))path.erase(path.begin());
    while(!path.empty()&&(path.back()==L' '||path.back()==L'"'))path.pop_back();
    if(path.empty())return false;
    if(path.find(L'%')!=std::wstring::npos){
        std::vector<wchar_t> expanded(32768);
        const DWORD n=ExpandEnvironmentStringsW(path.c_str(),expanded.data(),static_cast<DWORD>(expanded.size()));
        if(!n||n>expanded.size())return false;
        path.assign(expanded.data(),n-1);
    }
    const DWORD attrs=GetFileAttributesW(path.c_str());
    return attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_DIRECTORY)==0;
}
}
extern "C" void cs_shell_notify_sync_root_tree(const wchar_t* root){
    if(!root||!*root)return;
    try{
        const auto display=shell_path(root);
        if(update_notification(false,display.size())==UpdateNotification::ShortPath){
            SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
            cs_shell_record_notification(0);
            SHChangeNotify(SHCNE_UPDATEDIR,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
            cs_shell_record_notification(1);
        }
        // Bounded O(1) immediate first-level subdirectory repaint so already-open
        // Explorer windows (e.g. root\MoeTeam) recover icons without manual F5.
        const std::wstring pattern=display+(display.back()==L'\\' ? L"*" : L"\\*");
        WIN32_FIND_DATAW fd{};
        HANDLE find=FindFirstFileExW(pattern.c_str(),FindExInfoBasic,&fd,FindExSearchLimitToDirectories,nullptr,0);
        if(find==INVALID_HANDLE_VALUE)return;
        struct CloseFind{HANDLE h;~CloseFind(){FindClose(h);}} close_find{find};
        int count=0;
        do{
            if(!(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))continue;
            if(fd.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)continue;
            if(!wcscmp(fd.cFileName,L".")||!wcscmp(fd.cFileName,L"..")||!_wcsicmp(fd.cFileName,L".cloudsync-work"))continue;
            const std::wstring child=display+(display.back()==L'\\' ? L"" : L"\\")+fd.cFileName;
            if(update_notification(false,child.size())==UpdateNotification::ShortPath){
                SHChangeNotify(SHCNE_UPDATEDIR,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,child.c_str(),nullptr);
                cs_shell_record_notification(1);
            }
            if(++count>=64)break;
        }while(FindNextFileW(find,&fd));
    }catch(...){}
}
static bool fqid_matches_sync_root(std::wstring const& fqid,std::wstring const& id){
    if(fqid.empty()||id.empty())return false;
    if(fqid.size()<id.size())return false;
    if(CompareStringOrdinal(fqid.c_str(),static_cast<int>(id.size()),id.c_str(),static_cast<int>(id.size()),TRUE)!=CSTR_EQUAL)return false;
    return fqid.size()==id.size()||fqid[id.size()]==L'!';
}
static void query_shell_item_icon_projection(const wchar_t* path,std::wstring& fqid_out,bool& has_state_out,uint32_t& state_out,bool& has_ph_out,uint32_t& ph_out){
    fqid_out.clear();has_state_out=false;state_out=0;has_ph_out=false;ph_out=0;
    if(!path||!*path)return;
    try{
        winrt::com_ptr<IShellItem2> item;
        if(FAILED(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),item.put_void()))||!item)return;
        PropertyValue fq;
        if(SUCCEEDED(item->GetProperty(PKEY_StorageProviderFullyQualifiedId,&fq.value))&&fq.value.vt==VT_LPWSTR&&fq.value.pwszVal){
            fqid_out=fq.value.pwszVal;
        }
        constexpr PROPERTYKEY provider_state_key={{0xE77E90DF,0x6271,0x4F5B,{0x83,0x4F,0x2D,0xD1,0xF2,0x45,0xDD,0xA4}},3};
        PropertyValue st;
        if(SUCCEEDED(item->GetProperty(provider_state_key,&st.value))&&st.value.vt==VT_UI4){
            has_state_out=true;state_out=st.value.ulVal;
        }
        constexpr PROPERTYKEY placeholder_status_key={{0xB2F9B9D6,0xFEC4,0x4DD5,{0x94,0xD7,0x89,0x57,0x48,0x8C,0x80,0x7B}},2};
        PropertyValue ph;
        if(SUCCEEDED(item->GetProperty(placeholder_status_key,&ph.value))&&ph.value.vt==VT_UI4){
            has_ph_out=true;ph_out=ph.value.ulVal;
        }
    }catch(...){}
}
static int32_t shell_register_with_outcome_impl(const wchar_t* root,const uint8_t* identity,uint32_t len,int32_t new_scope_registration,int32_t* fallback_safe,int32_t* retry_safe,bool allow_elevated_repair,bool force_reregister=false){
    if(!fallback_safe||!retry_safe)return E_INVALIDARG;
    *fallback_safe=0;
    *retry_safe=0;
    const auto normalized_directory_path=[](const wchar_t* dir,std::wstring& out)->bool{
        if(!dir||!*dir)return false;
        Handle h{CreateFileW(dir,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr)};
        if(h.h==INVALID_HANDLE_VALUE)return false;
        DWORD needed=GetFinalPathNameByHandleW(h.h,nullptr,0,FILE_NAME_NORMALIZED);
        if(!needed||needed>32768)return false;
        std::vector<wchar_t> buf(needed+1);
        DWORD written=GetFinalPathNameByHandleW(h.h,buf.data(),needed+1,FILE_NAME_NORMALIZED);
        if(!written||written>needed)return false;
        out.assign(buf.data(),written);
        while(out.size()>1&&out.back()==L'\\'&&out[out.size()-2]!=L':')out.pop_back();
        return !out.empty();
    };
    const auto is_appdata_descendant=[&](const wchar_t* candidate)->bool{
        std::wstring normRoot;
        if(!normalized_directory_path(candidate,normRoot))return false;
        const auto under=[&](const std::wstring& base)->bool{
            if(base.empty()||normRoot.size()<base.size()||base.size()>32767)return false;
            return CompareStringOrdinal(normRoot.c_str(),static_cast<int>(base.size()),
                base.c_str(),static_cast<int>(base.size()),TRUE)==CSTR_EQUAL&&
                (normRoot.size()==base.size()||normRoot[base.size()]==L'\\');
        };
        const KNOWNFOLDERID known[]={FOLDERID_LocalAppData,FOLDERID_RoamingAppData,FOLDERID_LocalAppDataLow};
        for(const auto& fid:known){
            PWSTR kf=nullptr;
            if(SUCCEEDED(SHGetKnownFolderPath(fid,KF_FLAG_DONT_VERIFY,nullptr,&kf))&&kf){
                struct FreeKf{PWSTR p;~FreeKf(){if(p)CoTaskMemFree(p);}} freeKf{kf};
                std::wstring normBase;
                if(normalized_directory_path(kf,normBase)&&under(normBase))return true;
            }
        }
        PWSTR profile=nullptr;
        if(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile,KF_FLAG_DONT_VERIFY,nullptr,&profile))&&profile){
            struct FreeProfile{PWSTR p;~FreeProfile(){if(p)CoTaskMemFree(p);}} freeProfile{profile};
            auto appData=(std::filesystem::path(profile)/L"AppData").wstring();
            std::wstring normAppData;
            if(normalized_directory_path(appData.c_str(),normAppData)&&under(normAppData))return true;
        }
        return false;
    };
    const char* operation="initialize";
    try{
        Apartment apartment;
        auto id=root_id(root);
        search_scope_reconcile_pending(root);
        operation="read existing registration";
        const bool existing=registry_root(id,root);
        ScopeIcons scope_icons;
        const bool qualified_icons=new_scope_registration==1&&installed_scope_icons(scope_icons);
        const bool qualified_joint=new_scope_registration==2&&joint_schema_icons(scope_icons);
        bool allow_repair_existing=false;
        if(existing){
            const char* stage="lookup";
            try{
                auto current=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                if(same_lifecycle_registration(current,root,&stage)){
                    auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
                    stage="lookup by folder";
                    auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
                    if(same_lifecycle_registration(by_folder,root,&stage)){
                        if(new_scope_registration!=2&&force_reregister&&cs_root_owned(root)==S_OK){
                            std::fprintf(stderr,"CloudSync Explorer forced WinRT SyncRootManager refresh\n");
                            allow_repair_existing=true;
                        }else if(new_scope_registration!=2&&!sync_root_icon_resource_valid(std::wstring(current.IconResource()))&&cs_root_owned(root)==S_OK){
                            std::fprintf(stderr,"CloudSync Explorer existing WinRT registration icon resource missing; repairing\n");
                            allow_repair_existing=true;
                        }else{
                            search_scope_enroll_ordinary(root,current);return S_OK;
                        }
                    }
                }
                std::fprintf(stderr,"CloudSync Explorer existing WinRT registration mismatch (%s)\n",stage);
                if(new_scope_registration!=2&&cs_root_owned(root)==S_OK){
                    allow_repair_existing=true;
                }else{
                    return E_ACCESSDENIED;
                }
            }catch(...){
                const auto hr=shell_exception_code();
                std::fprintf(stderr,"CloudSync Explorer existing WinRT registration error (%s): 0x%08lx\n",
                             stage,static_cast<unsigned long>(hr.value));
                if(new_scope_registration!=2&&cs_root_owned(root)==S_OK){
                    allow_repair_existing=true;
                }else{
                    return hr;
                }
            }
        }
        if(is_appdata_descendant(root)){
            // Windows 11 StorageProviderSyncRootManager writes SyncRootManager
            // under AppData yet omits AppData roots from GetSyncRootInformationForId
            // and GetSyncRootInformationForFolder (0x80070490). Refuse before
            // Register so we never leave an un-queryable ghost registration.
            std::fprintf(stderr,"CloudSync Explorer sync root under AppData is unsupported by Windows StorageProviderSyncRootManager\n");
            *fallback_safe=cs_registration::fresh_scope_fallback_allowed(new_scope_registration)?1:0;
            return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        }
        HRESULT preflight_hr=S_OK;
        std::wstring overlap_id,overlap_path;
        auto preflight=sync_root_register_preflight(id,root,preflight_hr,&overlap_id,&overlap_path);
        if(allow_elevated_repair&&
           (preflight==PreflightOutcome::ExistingKeyLocked||preflight==PreflightOutcome::ParentAccessDenied)&&
           try_auto_elevated_sync_root_acl_repair(id,root)){
            preflight=sync_root_register_preflight(id,root,preflight_hr,&overlap_id,&overlap_path);
        }
        if(preflight==PreflightOutcome::OverlapOwnStale&&new_scope_registration!=2){
            // Clean up a stale CloudSync!<sid>!* registration whose target path
            // is missing or shares this exact folder's identity. Never touch foreign keys.
            const auto first_bang=id.find(L'!');
            const auto last_bang=id.rfind(L'!');
            const std::wstring own_prefix=(first_bang!=std::wstring::npos&&last_bang!=std::wstring::npos&&last_bang>first_bang+1)
                ? (L"CloudSync!"+id.substr(first_bang+1,last_bang-first_bang-1)+L"!")
                : std::wstring{};
            const bool id_matches_own=!own_prefix.empty()&&overlap_id.size()>=own_prefix.size()&&
                CompareStringOrdinal(overlap_id.c_str(),static_cast<int>(own_prefix.size()),own_prefix.c_str(),static_cast<int>(own_prefix.size()),TRUE)==CSTR_EQUAL;
            auto same_folder_identity=[](std::wstring const& a,const wchar_t* b)->bool{
                Handle ha{CreateFileW(a.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                    nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
                Handle hb{CreateFileW(b,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                    nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
                if(ha.h==INVALID_HANDLE_VALUE||hb.h==INVALID_HANDLE_VALUE)return false;
                BY_HANDLE_FILE_INFORMATION ia{},ib{};
                return GetFileInformationByHandle(ha.h,&ia)&&GetFileInformationByHandle(hb.h,&ib)&&
                    ia.dwVolumeSerialNumber==ib.dwVolumeSerialNumber&&
                    ia.nFileIndexHigh==ib.nFileIndexHigh&&ia.nFileIndexLow==ib.nFileIndexLow;
            };
            const bool path_missing=!overlap_path.empty()&&GetFileAttributesW(overlap_path.c_str())==INVALID_FILE_ATTRIBUTES;
            if(id_matches_own&&(path_missing||same_folder_identity(overlap_path,root))){
                std::fprintf(stderr,"CloudSync Explorer removing stale own SyncRootManager registration before Register\n");
                try{StorageProviderSyncRootManager::Unregister(overlap_id);}
                catch(hresult_error const& e){
                    std::fprintf(stderr,"CloudSync Explorer stale own Unregister returned 0x%08lx\n",
                                 static_cast<unsigned long>(e.code().value));
                }catch(...){}
                preflight=sync_root_register_preflight(id,root,preflight_hr,&overlap_id,&overlap_path);
                if(allow_elevated_repair&&preflight==PreflightOutcome::OverlapOwnStale&&try_auto_elevated_sync_root_acl_repair(overlap_id,root)){
                    preflight=sync_root_register_preflight(id,root,preflight_hr,&overlap_id,&overlap_path);
                }
            }
        }
        if(preflight!=PreflightOutcome::Ok){
            *retry_safe=0;
            *fallback_safe=(preflight!=PreflightOutcome::OverlapForeign&&
                cs_registration::fresh_scope_fallback_allowed(new_scope_registration))?1:0;
            return FAILED(preflight_hr)?preflight_hr:E_ACCESSDENIED;
        }
        // Fresh explicit V2 must not create a V2 context with no matching
        // property definitions. Existing roots have already taken their
        // unchanged lifecycle path, and no fallback admission is issued here.
        if(!allow_repair_existing&&!cs_registration::fresh_scope_schema_allowed(new_scope_registration,existing,qualified_joint)){
            std::fprintf(stderr,"CloudSync Explorer fresh joint schema resource qualification unavailable; registration not attempted\n");
            return HRESULT_FROM_WIN32(ERROR_NOT_READY);
        }
        // Only an established absent mapping and a failure before Register may
        // justify the caller's second attempt after the Cloud Filter attaches.
        // An explicit V2 context cannot be established by a CF-only fallback
        // after a pre-Register WinRT failure. Legacy capability 0/1 retains
        // the historical retry/fallback behavior.
        *fallback_safe=cs_registration::fresh_scope_fallback_allowed(new_scope_registration)?1:0;
        *retry_safe=*fallback_safe;
        operation="open storage folder";
        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        operation="configure registration";
        StorageProviderSyncRootInfo info;
        info.Id(id);
        info.Path(folder);
        info.ProviderId(kProviderId);
        info.DisplayNameResource(L"CloudSync");
        info.IconResource(icon());
        info.Version(L"0.1.0");
        info.AllowPinning(true);
        info.HydrationPolicy(StorageProviderHydrationPolicy::Progressive);
        info.HydrationPolicyModifier(StorageProviderHydrationPolicyModifier::None);
        info.PopulationPolicy(StorageProviderPopulationPolicy::AlwaysFull);
        info.InSyncPolicy(StorageProviderInSyncPolicy::FileLastWriteTime);
        info.HardlinkPolicy(StorageProviderHardlinkPolicy::None);
        info.ShowSiblingsAsGroup(false);
        info.Context(CryptographicBuffer::CreateFromByteArray(array_view<const uint8_t>(identity,identity+len)));
        if((!existing||allow_repair_existing)&&qualified_icons){
            StorageProviderItemPropertyDefinition scope;
            scope.Id(scope_property_id);scope.DisplayNameResource(scope_property_name);
            info.StorageProviderItemPropertyDefinitions().Append(scope);
        }else if(!existing&&qualified_joint){
            for(auto const& def:joint_property_definitions){
                StorageProviderItemPropertyDefinition prop;
                prop.Id(def.id);prop.DisplayNameResource(def.name);
                info.StorageProviderItemPropertyDefinitions().Append(prop);
            }
        }
        operation="register sync root";
        // A failure from Register itself does not establish absence. Do not
        // retry or remove a mapping after an ambiguous or mismatching readback.
        // The established strict unregistration path remains the sole removal
        // authority; preserve evidence if current ownership cannot be proved.
        *fallback_safe=0;
        *retry_safe=0;
        StorageProviderSyncRootManager::Register(info);
        operation="verify registry";
        if(!registry_root(id,root))throw_hresult(E_FAIL);
        operation="verify WinRT registration by ID";
        auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
        const char* stage="lookup by ID";
        if(!same_lifecycle_registration(by_id,root,&stage)){
            std::fprintf(stderr,"CloudSync Explorer new WinRT registration mismatch (%s)\n",stage);
            return E_ACCESSDENIED;
        }
        operation="verify WinRT registration by folder";
        auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
        stage="lookup by folder";
        if(!same_lifecycle_registration(by_folder,root,&stage)){
            std::fprintf(stderr,"CloudSync Explorer new WinRT folder registration mismatch (%s)\n",stage);
            return E_ACCESSDENIED;
        }
        if(new_scope_registration==2){
            winrt::com_array<uint8_t> id_context,folder_context;
            CryptographicBuffer::CopyToByteArray(by_id.Context(),id_context);
            CryptographicBuffer::CopyToByteArray(by_folder.Context(),folder_context);
            if(!identity||len!=sizeof(cs_registration::Identity)||
               id_context.size()!=len||folder_context.size()!=len||
               memcmp(id_context.data(),identity,len)||memcmp(folder_context.data(),identity,len)||
               !joint_schema_definition(by_id)||!joint_schema_definition(by_folder)){
                std::fprintf(stderr,"CloudSync Explorer fresh joint registration schema readback mismatch; preserve evidence\n");
                return E_ACCESSDENIED;
            }
        }
        search_scope_enroll_ordinary(root,by_id);
        return S_OK;
    }catch(hresult_error const& e){shell_error(operation,e);return e.code();}
    catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_register_with_outcome(const wchar_t* root,const uint8_t* identity,uint32_t len,int32_t new_scope_registration,int32_t* fallback_safe,int32_t* retry_safe){
    auto result=shell_register_with_outcome_impl(root,identity,len,new_scope_registration,fallback_safe,retry_safe,true);
    if(result==S_OK)cs_shell_progress_reset_root(root);
    return result;
}
static int32_t verify_and_repair_sync_root_impl(const wchar_t* root,int32_t scope_capability,int32_t allow_elevated_repair,bool force_reregister,int32_t* repaired_out){
    if(!root||!*root||!repaired_out)return E_INVALIDARG;
    *repaired_out=0;
    try{
        if(cs_root_owned(root)!=S_OK)return S_FALSE;
        bool healthy=false;
        bool need_force=force_reregister;
        if(!force_reregister){
            Apartment apartment;
            const auto id=root_id(root);
            try{
                if(registry_root(id,root)){
                    auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                    if(same_lifecycle_registration(by_id,root)){
                        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
                        auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
                        if(same_lifecycle_registration(by_folder,root)&&
                           (scope_capability==2||sync_root_icon_resource_valid(std::wstring(by_id.IconResource())))){
                            if(scope_capability==2){
                                healthy=true;
                            }else{
                                std::wstring fqid;bool has_st=false,has_ph=false;uint32_t st=0,ph=0;
                                query_shell_item_icon_projection(root,fqid,has_st,st,has_ph,ph);
                                if(fqid_matches_sync_root(fqid,id)){
                                    healthy=true;
                                }else{
                                    need_force=true;
                                }
                            }
                        }
                    }
                }
            }catch(...){healthy=false;}
        }
        if(healthy)return S_OK;
        // Never mutate V2/V3 joint schema registrations automatically.
        if(scope_capability==2)return E_ACCESSDENIED;
        static const uint8_t legacy_id[]="CloudSync.Native";
        int32_t fallback_safe=0,retry_safe=0;
        const auto hr=shell_register_with_outcome_impl(
            root,legacy_id,static_cast<uint32_t>(sizeof(legacy_id)),
            scope_capability==1?1:0,&fallback_safe,&retry_safe,allow_elevated_repair!=0,need_force);
        if(SUCCEEDED(hr)){
            cs_shell_notify_sync_root_tree(root);
            SHChangeNotify(SHCNE_ASSOCCHANGED,SHCNF_IDLIST,nullptr,nullptr);
            cs_shell_record_notification(1);
            *repaired_out=1|8;
            return S_OK;
        }
        return hr;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_verify_and_repair_sync_root(const wchar_t* root,int32_t scope_capability,int32_t allow_elevated_repair,int32_t* repaired_out){
    return verify_and_repair_sync_root_impl(root,scope_capability,allow_elevated_repair,false,repaired_out);
}
extern "C" int32_t cs_shell_force_repair_sync_root(const wchar_t* root,int32_t scope_capability,int32_t allow_elevated_repair,int32_t* repaired_out){
    return verify_and_repair_sync_root_impl(root,scope_capability,allow_elevated_repair,true,repaired_out);
}
extern "C" int32_t cs_shell_register(const wchar_t* root,const uint8_t* identity,uint32_t len,int32_t new_scope_registration){
    int32_t fallback_safe=0,retry_safe=0;
    return cs_shell_register_with_outcome(root,identity,len,new_scope_registration,&fallback_safe,&retry_safe);
}
extern "C" int32_t cs_shell_registered(const wchar_t* root){
    try{return registry_root(root_id(root),root)?S_OK:S_FALSE;}
    catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_unregister(const wchar_t* root){
    try{
        auto id=root_id(root);
        if(!registry_root(id,root))return S_FALSE;
        int32_t result=E_FAIL;
        std::thread worker([&]{
            const char* operation="initialize unregister apartment";
            const char* stage="apartment";
            try{
                Apartment apartment;
                for(int attempt=0;attempt<3;++attempt){
                    operation="verify sync root before removal";
                    stage="registry mapping";
                    if(!registry_root(id,root)){result=S_OK;return;}
                    stage="WinRT lookup by ID";
                    auto current=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                    stage="registration qualification";
                    if(!same_lifecycle_registration(current,root,&stage)){
                        std::fprintf(stderr,"CloudSync Explorer unregister qualification refused (%s)\n",stage);
                        result=E_ACCESSDENIED;return;
                    }
                    stage="Cloud Filter owner";
                    if(cs_root_owned(root)!=S_OK){
                        std::fprintf(stderr,"CloudSync Explorer unregister qualification refused (%s)\n",stage);
                        result=E_ACCESSDENIED;return;
                    }
                    search_scope_prepare_ordinary_detach(root,current);
                    operation="unregister sync root";
                    stage="WinRT unregister";
                    try{StorageProviderSyncRootManager::Unregister(id);}
                    catch(hresult_error const& e){shell_error(operation,e);}
                    operation="verify unregistered root";
                    stage="registry mapping";
                    if(!registry_root(id,root)){result=S_OK;return;}
                    Sleep(250*(attempt+1));
                }
            }catch(hresult_error const& e){
                shell_error(operation,e);
                // Fixed qualification-stage labels only; no paths, IDs or registration content.
                std::fprintf(stderr,"CloudSync Explorer unregister failed at stage (%s)\n",stage);
                result=e.code();
            }
            catch(...){result=shell_exception_code();}
        });
        worker.join();
        if(result==S_OK)cs_shell_progress_reset_root(root);
        return result;
    }catch(...){return shell_exception_code();}
}
namespace {
std::string utf8_from_wide(std::wstring_view w){
    if(w.empty())return {};
    const int needed=WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);
    if(needed<=0)return {};
    std::string out(static_cast<size_t>(needed),'\0');
    WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),out.data(),needed,nullptr,nullptr);
    return out;
}
std::string json_string(std::wstring_view w){
    const auto s=utf8_from_wide(w);
    std::string out="\"";
    for(unsigned char c:s){
        switch(c){
            case '\"':out+="\\\"";break;
            case '\\':out+="\\\\";break;
            case '\b':out+="\\b";break;
            case '\f':out+="\\f";break;
            case '\n':out+="\\n";break;
            case '\r':out+="\\r";break;
            case '\t':out+="\\t";break;
            default:
                if(c<0x20){char buf[8]{};std::snprintf(buf,sizeof buf,"\\u%04x",c);out+=buf;}
                else out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('\"');
    return out;
}
int32_t write_json_buffer(std::string const& payload,uint8_t* out,uint32_t cap,uint32_t* written){
    if(!written)return E_INVALIDARG;
    *written=static_cast<uint32_t>(payload.size());
    if(!out||cap<payload.size())return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    if(!payload.empty())std::memcpy(out,payload.data(),payload.size());
    return S_OK;
}
std::string format_int_list(std::vector<int32_t> const& ids){
    std::string s="[";
    for(size_t i=0;i<ids.size();++i){if(i)s+=",";s+=std::to_string(ids[i]);}
    s+="]";
    return s;
}
std::vector<std::wstring> propvariant_string_vector(PROPVARIANT const& pv){
    std::vector<std::wstring> out;
    if(pv.vt==(VT_VECTOR|VT_LPWSTR)&&pv.calpwstr.pElems){
        for(ULONG i=0;i<pv.calpwstr.cElems;++i){
            out.emplace_back(pv.calpwstr.pElems[i]?pv.calpwstr.pElems[i]:L"");
        }
    }else if(pv.vt==VT_LPWSTR&&pv.pwszVal){
        out.emplace_back(pv.pwszVal);
    }
    return out;
}
}
extern "C" int32_t cs_shell_query_sync_root(const wchar_t* root,uint8_t* out,uint32_t cap,uint32_t* written){
    try{
        if(!root||!*root||!written)return E_INVALIDARG;
        Apartment apartment;
        const auto id=root_id(root);
        bool reg_present=false;
        int32_t reg_hr=S_OK;
        try{reg_present=registry_root(id,root);}
        catch(...){reg_hr=shell_exception_code();}
        const int32_t cf_owned_hr=cs_root_owned(root);
        const int32_t cf_absent_hr=cs_sync_root_definitely_absent(root);

        bool by_id_found=false;int32_t by_id_hr=S_OK;
        std::wstring by_id_id,by_id_path,by_id_display,by_id_icon,by_id_ver;
        std::vector<int32_t> by_id_props;
        try{
            auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
            if(info){
                by_id_found=true;
                by_id_id=info.Id().c_str();
                if(info.Path())by_id_path=info.Path().Path().c_str();
                by_id_display=info.DisplayNameResource().c_str();
                by_id_icon=info.IconResource().c_str();
                by_id_ver=info.Version().c_str();
                for(auto const& d:info.StorageProviderItemPropertyDefinitions())by_id_props.push_back(d.Id());
            }else{by_id_hr=HRESULT_FROM_WIN32(ERROR_NOT_FOUND);}
        }catch(...){by_id_hr=shell_exception_code();}

        bool by_folder_found=false;int32_t by_folder_hr=S_OK;
        std::wstring by_folder_id,by_folder_path,by_folder_icon;
        std::vector<int32_t> by_folder_props;
        try{
            auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
            auto info=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
            if(info){
                by_folder_found=true;
                by_folder_id=info.Id().c_str();
                if(info.Path())by_folder_path=info.Path().Path().c_str();
                by_folder_icon=info.IconResource().c_str();
                for(auto const& d:info.StorageProviderItemPropertyDefinitions())by_folder_props.push_back(d.Id());
            }else{by_folder_hr=HRESULT_FROM_WIN32(ERROR_NOT_FOUND);}
        }catch(...){by_folder_hr=shell_exception_code();}

        uint32_t cf_prov_status=0;
        const int32_t cf_prov_hr=cs_query_provider_status(root,&cf_prov_status);
        const bool icon_valid=sync_root_icon_resource_valid(by_id_icon);
        std::wstring root_fqid;bool root_has_st=false,root_has_ph=false;uint32_t root_st=0,root_ph=0;
        query_shell_item_icon_projection(root,root_fqid,root_has_st,root_st,root_has_ph,root_ph);

        std::wstring sample_rel,sample_fqid;
        bool sample_has_ph_flag=false,sample_is_ph=false,sample_has_st=false;
        uint32_t sample_st=0;
        auto probe_child_dir=[&](std::wstring const& dir_path,std::wstring const& rel_prefix,std::wstring& first_subdir_path,std::wstring& first_subdir_rel)->bool{
            const std::wstring pattern=dir_path+(dir_path.back()==L'\\'?L"*":L"\\*");
            WIN32_FIND_DATAW fd{};
            HANDLE find=FindFirstFileExW(pattern.c_str(),FindExInfoBasic,&fd,FindExSearchNameMatch,nullptr,0);
            if(find==INVALID_HANDLE_VALUE)return false;
            struct CloseFind{HANDLE h;~CloseFind(){FindClose(h);}} close_find{find};
            int seen=0;
            do{
                if(!wcscmp(fd.cFileName,L".")||!wcscmp(fd.cFileName,L"..")||!_wcsicmp(fd.cFileName,L".cloudsync-work"))continue;
                if(fd.dwFileAttributes&FILE_ATTRIBUTE_HIDDEN)continue;
                const std::wstring child_path=dir_path+(dir_path.back()==L'\\'?L"":L"\\")+fd.cFileName;
                const std::wstring child_rel=rel_prefix.empty()?std::wstring(fd.cFileName):(rel_prefix+L"/"+fd.cFileName);
                if((fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&first_subdir_path.empty()){
                    first_subdir_path=child_path;
                    first_subdir_rel=child_rel;
                }
                const auto ph_state=CfGetPlaceholderStateFromAttributeTag(fd.dwFileAttributes,fd.dwReserved0);
                sample_rel=child_rel;
                sample_has_ph_flag=true;
                sample_is_ph=(ph_state!=CF_PLACEHOLDER_STATE_INVALID&&(ph_state&CF_PLACEHOLDER_STATE_PLACEHOLDER)!=0);
                bool ch_has_ph=false;uint32_t ch_ph=0;
                query_shell_item_icon_projection(child_path.c_str(),sample_fqid,sample_has_st,sample_st,ch_has_ph,ch_ph);
                if(sample_is_ph||!sample_fqid.empty())return true;
                if(++seen>=8)break;
            }while(FindNextFileW(find,&fd));
            return false;
        };
        try{
            const std::wstring disp=shell_path(root);
            std::wstring sub_path,sub_rel;
            if(!probe_child_dir(disp,L"",sub_path,sub_rel)&&!sub_path.empty()){
                std::wstring ignored_p,ignored_r;
                (void)probe_child_dir(sub_path,sub_rel,ignored_p,ignored_r);
            }
        }catch(...){}

        std::string json="{";
        json+="\"expected_id\":"+json_string(id)+",";
        json+="\"registry_present\":"+std::string(reg_present?"true":"false")+",";
        json+="\"registry_hr\":"+std::to_string(static_cast<uint32_t>(reg_hr))+",";
        json+="\"cf_owned\":"+std::string(cf_owned_hr==S_OK?"true":"false")+",";
        json+="\"cf_owned_hr\":"+std::to_string(static_cast<uint32_t>(cf_owned_hr))+",";
        json+="\"cf_definitely_absent\":"+std::string(cf_absent_hr==S_OK?"true":"false")+",";
        json+="\"cf_provider_status\":"+(cf_prov_hr==S_OK?std::to_string(cf_prov_status):std::string("null"))+",";
        json+="\"cf_provider_status_hr\":"+std::to_string(static_cast<uint32_t>(cf_prov_hr))+",";
        json+="\"by_id_found\":"+std::string(by_id_found?"true":"false")+",";
        json+="\"by_id_hr\":"+std::to_string(static_cast<uint32_t>(by_id_hr))+",";
        json+="\"by_id_id\":"+json_string(by_id_id)+",";
        json+="\"by_id_path\":"+json_string(by_id_path)+",";
        json+="\"by_id_display_name\":"+json_string(by_id_display)+",";
        json+="\"by_id_icon_resource\":"+json_string(by_id_icon)+",";
        json+="\"icon_resource_valid\":"+std::string(icon_valid?"true":"false")+",";
        json+="\"by_id_version\":"+json_string(by_id_ver)+",";
        json+="\"by_id_property_ids\":"+format_int_list(by_id_props)+",";
        json+="\"by_folder_found\":"+std::string(by_folder_found?"true":"false")+",";
        json+="\"by_folder_hr\":"+std::to_string(static_cast<uint32_t>(by_folder_hr))+",";
        json+="\"by_folder_id\":"+json_string(by_folder_id)+",";
        json+="\"by_folder_path\":"+json_string(by_folder_path)+",";
        json+="\"by_folder_icon_resource\":"+json_string(by_folder_icon)+",";
        json+="\"by_folder_property_ids\":"+format_int_list(by_folder_props)+",";
        json+="\"shell_fqid\":"+json_string(root_fqid)+",";
        json+="\"shell_provider_state\":"+(root_has_st?std::to_string(root_st):std::string("null"))+",";
        json+="\"shell_placeholder_status\":"+(root_has_ph?std::to_string(root_ph):std::string("null"))+",";
        json+="\"sample_child_rel\":"+json_string(sample_rel)+",";
        json+="\"sample_child_is_placeholder\":"+(sample_has_ph_flag?std::string(sample_is_ph?"true":"false"):std::string("null"))+",";
        json+="\"sample_child_fqid\":"+json_string(sample_fqid)+",";
        json+="\"sample_child_provider_state\":"+(sample_has_st?std::to_string(sample_st):std::string("null"));
        json+="}";
        return write_json_buffer(json,out,cap,written);
    }catch(...){return shell_exception_code();}
}
#include "joint_readback_shape.h"

// Separate strict production ACK observer. The public property diagnostic
// reader below remains best effort and backward compatible. S_FALSE means
// malformed/unqualified (not absent); a failed/not-ready property read is an
// error and may use only the already-successful same-process one-shot recovery.
extern "C" int32_t cs_shell_read_joint_custom_states(const wchar_t* root,const wchar_t* path,uint8_t* out,uint32_t cap,uint32_t* written){
    using namespace cs_joint_readback;
    try{
        if(!root||!*root||!path||!*path||!written||!out||!cap)return E_INVALIDARG;
        *written=0;
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        check_hresult(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),item.put_void()));
        constexpr PROPERTYKEY states_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},120};
        constexpr PROPERTYKEY fqid_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},119};
        constexpr PROPERTYKEY ids_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},121};
        constexpr PROPERTYKEY vals_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},122};
        constexpr PROPERTYKEY icons_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},123};
        PropertyValue blob;
        const auto hr=item->GetProperty(states_key,&blob.value);
        const BYTE* bytes=nullptr;ULONG length=0;
        const bool supported=blob.value.vt==(VT_VECTOR|VT_UI1)||blob.value.vt==VT_BLOB;
        if(hr==S_OK&&blob.value.vt==(VT_VECTOR|VT_UI1)){
            bytes=blob.value.caub.pElems;length=blob.value.caub.cElems;
        }else if(hr==S_OK&&blob.value.vt==VT_BLOB){
            bytes=blob.value.blob.pBlobData;length=blob.value.blob.cbSize;
        }
        const auto shape=classify_blob(hr,blob.value.vt==VT_EMPTY||blob.value.vt==VT_NULL,supported,bytes!=nullptr,length);
        if(shape==BlobState::Unavailable)return FAILED(hr)?hr:HRESULT_FROM_WIN32(ERROR_NOT_READY);
        if(shape!=BlobState::Readable)return S_FALSE;
        winrt::com_ptr<IPropertyStore> store;
        check_hresult(PSCreateMemoryPropertyStore(__uuidof(IPropertyStore),store.put_void()));
        auto persist=store.try_as<IPersistSerializedPropStorage>();
        if(!persist||persist->SetPropertyStorage(reinterpret_cast<PCUSERIALIZEDPROPSTORAGE>(bytes),length)!=S_OK)return S_FALSE;
        PropertyValue fqid,ids,vals,icons;
        if(store->GetValue(fqid_key,&fqid.value)!=S_OK||store->GetValue(ids_key,&ids.value)!=S_OK||
           store->GetValue(vals_key,&vals.value)!=S_OK||store->GetValue(icons_key,&icons.value)!=S_OK)return S_FALSE;
        auto nonempty=[](const wchar_t* p,size_t cap,std::wstring& result){
            if(!p)return false;
            const auto n=wcsnlen_s(p,cap+1);
            if(!n||n>cap)return false;
            result.assign(p,n);return true;
        };
        std::wstring provider_fqid;
        // The actual registered FQID includes the current SID and physical
        // root ID, not a generic CloudSync prefix. The publisher independently
        // verifies the registration generation around every observation.
        if(fqid.value.vt!=VT_LPWSTR||!nonempty(fqid.value.pwszVal,4096,provider_fqid)||
           !same_provider(provider_fqid,root_id(root)))return S_FALSE;
        // Actual clear is a serialized property bag, exact inner and outer
        // FQID, and all three property variants VT_EMPTY. Missing or malformed
        // blobs are never successful empty readbacks.
        ScopeIcons qualified_icons;
        if(!joint_schema_icons(qualified_icons))return S_FALSE;
        if(ids.value.vt==VT_EMPTY||vals.value.vt==VT_EMPTY||icons.value.vt==VT_EMPTY){
            PropertyValue outer_fqid;
            std::wstring outer;
            const bool outer_exact=item->GetProperty(fqid_key,&outer_fqid.value)==S_OK&&
                outer_fqid.value.vt==VT_LPWSTR&&nonempty(outer_fqid.value.pwszVal,4096,outer)&&
                same_provider(outer,root_id(root));
            if(blob.value.vt!=(VT_VECTOR|VT_UI1)||
               !projected_empty(outer_exact,ids.value.vt==VT_EMPTY,vals.value.vt==VT_EMPTY,icons.value.vt==VT_EMPTY))
                return S_FALSE;
            return write_json_buffer("[]",out,cap,written);
        }
        auto vector=[&](PROPVARIANT const& v,size_t cap,std::vector<std::wstring>& result){
            if(v.vt==VT_LPWSTR){std::wstring value;if(!nonempty(v.pwszVal,cap,value))return false;result.push_back(std::move(value));return true;}
            if(v.vt!=(VT_VECTOR|VT_LPWSTR)||!v.calpwstr.pElems||v.calpwstr.cElems==0||v.calpwstr.cElems>6)return false;
            for(ULONG i=0;i<v.calpwstr.cElems;++i){std::wstring value;if(!nonempty(v.calpwstr.pElems[i],cap,value))return false;result.push_back(std::move(value));}
            return true;
        };
        std::vector<std::wstring> raw_ids,values,references;
        if(!vector(ids.value,1,raw_ids)||!vector(vals.value,1024,values)||!vector(icons.value,8192,references)||
           !vector_counts(raw_ids.size(),values.size(),references.size()))return S_FALSE;
        // Qualify exactly the same current resource module as publication.
        // Retired/foreign module references with identical numeric suffixes
        // are malformed evidence, not a transient readback recovery grant.
        for(auto const& reference:references)
            if(!same_icon_module(reference,qualified_icons.module))return S_FALSE;
        std::string json="[";int prior=0;
        for(size_t i=0;i<raw_ids.size();++i){
            const auto id=canonical_display_id(raw_ids[i],prior);if(!id)return S_FALSE;prior=id;
            if(i)json+=",";
            json+="{\"id\":"+std::to_string(id)+",\"id_raw\":"+json_string(raw_ids[i])+
                ",\"value\":"+json_string(values[i])+",\"icon_reference\":"+json_string(references[i])+"}";
        }
        json+="]";
        if(json.size()>cap)return S_FALSE; // malformed/oversized, not a transient read
        return write_json_buffer(json,out,cap,written);
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_read_item_properties(const wchar_t* path,uint8_t* out,uint32_t cap,uint32_t* written){
    try{
        if(!path||!*path||!written)return E_INVALIDARG;
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        check_hresult(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),item.put_void()));

        constexpr PROPERTYKEY placeholder_status_key={{0xB2F9B9D6,0xFEC4,0x4DD5,{0x94,0xD7,0x89,0x57,0x48,0x8C,0x80,0x7B}},2};
        constexpr PROPERTYKEY provider_state_key={{0xE77E90DF,0x6271,0x4F5B,{0x83,0x4F,0x2D,0xD1,0xF2,0x45,0xDD,0xA4}},3};
        constexpr PROPERTYKEY custom_states_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},120};
        constexpr PROPERTYKEY custom_fqid_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},119};
        constexpr PROPERTYKEY custom_ids_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},121};
        constexpr PROPERTYKEY custom_vals_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},122};
        constexpr PROPERTYKEY custom_icons_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},123};

        auto opt_u32=[&](PROPERTYKEY const& k)->std::string{
            PropertyValue pv;
            if(SUCCEEDED(item->GetProperty(k,&pv.value))&&pv.value.vt==VT_UI4)return std::to_string(pv.value.ulVal);
            return "null";
        };
        const auto placeholder_status=opt_u32(placeholder_status_key);
        const auto provider_state=opt_u32(provider_state_key);

        uint32_t sync_flags=0;const bool has_sync_flags=cs_shell_read_sync_flags(path,&sync_flags)==S_OK;
        uint64_t prog_done=0,prog_total=0;int prog_active=0;
        const bool has_prog=cs_shell_read_transfer_progress(path,&prog_done,&prog_total,&prog_active)==S_OK&&prog_active!=0;

        std::wstring custom_fqid;
        std::vector<std::wstring> state_ids,state_vals,state_icons;
        // System.StorageProviderCustomStates (120) contains serialized
        // per-item properties. 118 is DescendantSharingStatus, not a blob.
        PropertyValue blob;
        const BYTE* bytes=nullptr;
        ULONG length=0;
        if(SUCCEEDED(item->GetProperty(custom_states_key,&blob.value))){
            if(blob.value.vt==(VT_VECTOR|VT_UI1)){
                bytes=blob.value.caub.pElems;
                length=blob.value.caub.cElems;
            }else if(blob.value.vt==VT_BLOB){
                bytes=blob.value.blob.pBlobData;
                length=blob.value.blob.cbSize;
            }
        }
        if(bytes&&length>0&&length<=1024*1024){
            winrt::com_ptr<IPropertyStore> mem;
            if(SUCCEEDED(PSCreateMemoryPropertyStore(__uuidof(IPropertyStore),mem.put_void()))){
                auto persist=mem.try_as<IPersistSerializedPropStorage>();
                if(persist&&SUCCEEDED(persist->SetPropertyStorage(reinterpret_cast<PCUSERIALIZEDPROPSTORAGE>(bytes),length))){
                    PropertyValue fqid,ids,vals,icons;
                    if(SUCCEEDED(mem->GetValue(custom_fqid_key,&fqid.value))&&fqid.value.vt==VT_LPWSTR&&fqid.value.pwszVal)
                        custom_fqid=fqid.value.pwszVal;
                    if(SUCCEEDED(mem->GetValue(custom_ids_key,&ids.value)))state_ids=propvariant_string_vector(ids.value);
                    if(SUCCEEDED(mem->GetValue(custom_vals_key,&vals.value)))state_vals=propvariant_string_vector(vals.value);
                    if(SUCCEEDED(mem->GetValue(custom_icons_key,&icons.value)))state_icons=propvariant_string_vector(icons.value);
                }
            }
        }
        const size_t n=std::max(state_ids.size(),std::max(state_vals.size(),state_icons.size()));
        std::string states_json="[";
        for(size_t i=0;i<n;++i){
            if(i)states_json+=",";
            const auto& raw_id=i<state_ids.size()?state_ids[i]:std::wstring{};
            const auto& val=i<state_vals.size()?state_vals[i]:std::wstring{};
            const auto& ico=i<state_icons.size()?state_icons[i]:std::wstring{};
            int32_t parsed_id=0;
            if(!raw_id.empty())parsed_id=static_cast<int32_t>(std::wcstol(raw_id.c_str(),nullptr,10));
            states_json+="{\"id\":"+std::to_string(parsed_id)+",\"id_raw\":"+json_string(raw_id)+",\"value\":"+json_string(val)+",\"icon_reference\":"+json_string(ico)+"}";
        }
        states_json+="]";

        std::string json="{";
        json+="\"placeholder_status\":"+placeholder_status+",";
        json+="\"provider_state\":"+provider_state+",";
        json+="\"sync_transfer_status\":"+(has_sync_flags?std::to_string(sync_flags):std::string("null"))+",";
        json+="\"transfer_progress\":"+(has_prog?("["+std::to_string(prog_done)+","+std::to_string(prog_total)+"]"):std::string("null"))+",";
        json+="\"custom_provider_fqid\":"+json_string(custom_fqid)+",";
        json+="\"custom_states\":"+states_json;
        json+="}";
        return write_json_buffer(json,out,cap,written);
    }catch(...){return shell_exception_code();}
}
#include "shell_joint_v3_production.inc"
