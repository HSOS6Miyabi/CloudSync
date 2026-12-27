#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <combaseapi.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <propkey.h>
#include <propvarutil.h>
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
#include <memory>
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
#include <appmodel.h>
#endif

extern "C" int32_t cs_root_owned(const wchar_t*);
namespace {
using namespace winrt;
using namespace Windows::Storage;
using namespace Windows::Storage::Provider;
using namespace Windows::Security::Cryptography;
constexpr winrt::guid provider{0x47fd9afa,0x242a,0x4437,{0x91,0xf3,0x9a,0x5b,0x89,0x56,0x82,0x1c}};
struct Handle {
    HANDLE h;
    ~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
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
// The Explorer status-column progress contract follows Microsoft's CloudMirror
// sample: two UINT64s (transferred,total), plus System.SyncTransferStatus in
// the volatile property store. It does not change any file contents or ADS.
constexpr PROPERTYKEY transfer_progress_key={{0xE77E90DF,0x6271,0x4F5B,{0x83,0x4F,0x2D,0xD1,0xF2,0x45,0xDD,0xA4}},4};
struct PropertyApartment{
    HRESULT status=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    PropertyApartment(){if(FAILED(status)&&status!=RPC_E_CHANGED_MODE)throw_hresult(status);}
    ~PropertyApartment(){if(SUCCEEDED(status))CoUninitialize();}
};
struct PropertyValue{
    PROPVARIANT value{};
    ~PropertyValue(){PropVariantClear(&value);}
};
constexpr UINT32 progress_flags(UINT32 prior,bool active){
    const UINT32 transfer=static_cast<UINT32>(STS_TRANSFERRING);
    return active?(prior|transfer):(prior&~transfer);
}
constexpr UINT32 feedback_flags(UINT32 prior,int state){
    switch(state){
        case 0:return progress_flags(prior,false); // no ownership proof for older diagnostics
        case 1:return prior|STS_EXCLUDED;
        case 2:return prior|STS_HASERROR;
        case 3:case 4:return prior|STS_HASWARNING;
        case 5:return prior&~static_cast<UINT32>(STS_EXCLUDED); // verified reinclusion only
        default:return prior;
    }
}
static_assert(progress_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED,true)
              ==(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_TRANSFERRING));
static_assert(progress_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_TRANSFERRING,false)
              ==(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED|STS_TRANSFERRING,0)
              ==(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_HASERROR|STS_EXCLUDED,4)==(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED));
static_assert(feedback_flags(STS_HASERROR|STS_HASWARNING|STS_EXCLUDED,5)==(STS_HASERROR|STS_HASWARNING));
UINT32 existing_sync_flags(IPropertyStore* store){
    PropertyValue prior;
    check_hresult(store->GetValue(PKEY_SyncTransferStatus,&prior.value));
    if(prior.value.vt==VT_EMPTY||prior.value.vt==VT_NULL)return 0;
    if(prior.value.vt!=VT_UI4)throw_hresult(E_UNEXPECTED);
    return prior.value.ulVal;
}
std::wstring shell_path(const wchar_t* root){
    std::wstring p(root);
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
struct UpdatePidl {
    PIDLIST_ABSOLUTE value=nullptr;
    ~UpdatePidl(){CoTaskMemFree(value);}
};
// The property store and its already resolved Shell item are both alive.
// Obtain the desktop-relative PIDL from that item, not by parsing/opening a
// second pathname. SHChangeNotify is advisory, not an Explorer display ACK.
HRESULT notify_property_update(IShellItem2* item,const wchar_t* path){
    UpdatePidl pidl;
    const auto hr=SHGetIDListFromObject(item,&pidl.value);
    const bool available=SUCCEEDED(hr)&&pidl.value;
    if(update_notification(available,0)==UpdateNotification::ItemIdList){
        SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_IDLIST|SHCNF_FLUSHNOWAIT,pidl.value,nullptr);
        return S_OK;
    }
    auto display=shell_path(path);
    if(update_notification(false,display.size())==UpdateNotification::ShortPath){
        SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
        return S_OK;
    }
    // PATHW requires a MAX_PATH-bounded string. The property commit already
    // succeeded; report unavailable advisory notification, not false success.
    return HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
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
        if(GetFileAttributesW(desktop.c_str())!=INVALID_FILE_ATTRIBUTES)return desktop.wstring()+L",0";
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
#include "shell_selection_scope.inc"
#include "shell_processor_glyph_map.inc"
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
    }catch(...){return winrt::to_hresult();}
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
    }catch(...){return winrt::to_hresult();}
}
extern "C" int32_t cs_shell_transfer_progress(const wchar_t* path,uint64_t completed,uint64_t total,int active){
    try{
        if(!path||!*path||completed>total)return E_INVALIDARG;
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        PropertyValue progress,status;
        UINT64 values[]{active?completed:0,active?total:0};
        // Observed Windows volatile store normalizes to two UINT32s and
        // rejects either value above UINT32_MAX. It consumes the ratio;
        // preserve real byte progress as a ppm fraction only for larger
        // totals. The SDK/taskbar protocol retains full 64-bit actual bytes.
        if(active&&total>UINT32_MAX){
            constexpr UINT64 precision=1000000;
            if(completed==total){values[0]=precision;}
            else{
                const auto scaled=static_cast<UINT64>((static_cast<long double>(completed)/static_cast<long double>(total))*precision);
                values[0]=scaled<precision?scaled:precision-1;
            }
            values[1]=precision;
        }
        check_hresult(InitPropVariantFromUInt64Vector(values,2,&progress.value));
        check_hresult(InitPropVariantFromUInt32(progress_flags(existing_sync_flags(store.get()),active!=0),&status.value));
        check_hresult(store->SetValue(transfer_progress_key,progress.value));
        check_hresult(store->SetValue(PKEY_SyncTransferStatus,status.value));
        check_hresult(store->Commit());
        return notify_property_update(item.get(),path);
    }catch(...){return winrt::to_hresult();}
}
// Standard Explorer state flags. Only call following verified provider
// events; display failures must not change synchronization decisions.
extern "C" int32_t cs_shell_sync_status(const wchar_t* path,int state){
    try{
        if(!path||!*path)return E_INVALIDARG;
        if(state<0||state>5)return E_INVALIDARG;
        PropertyApartment apartment;
        winrt::com_ptr<IShellItem2> item;
        auto store=volatile_properties(path,&item);
        const UINT32 value=feedback_flags(existing_sync_flags(store.get()),state);
        PropertyValue status;
        check_hresult(InitPropVariantFromUInt32(value,&status.value));
        check_hresult(store->SetValue(PKEY_SyncTransferStatus,status.value));
        check_hresult(store->Commit());
        return notify_property_update(item.get(),path);
    }catch(...){return winrt::to_hresult();}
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
    }catch(...){return winrt::to_hresult();}
}
extern "C" int32_t cs_shell_read_transfer_progress(const wchar_t* path,uint64_t* completed,uint64_t* total,int* active){
    try{
        if(!path||!completed||!total||!active)return E_INVALIDARG;
        *completed=0;*total=0;*active=0;
        PropertyApartment apartment;
        auto store=volatile_properties(path);
        PropertyValue progress,status;
        check_hresult(store->GetValue(PKEY_SyncTransferStatus,&status.value));
        if(status.value.vt!=VT_UI4||!(status.value.ulVal&STS_TRANSFERRING))return S_FALSE;
        check_hresult(store->GetValue(transfer_progress_key,&progress.value));
        if(progress.value.vt==(VT_VECTOR|VT_UI8)&&progress.value.cauh.cElems==2){
            *completed=progress.value.cauh.pElems[0].QuadPart;*total=progress.value.cauh.pElems[1].QuadPart;
        }else if(progress.value.vt==(VT_VECTOR|VT_UI4)&&progress.value.caul.cElems==2){
            *completed=progress.value.caul.pElems[0];*total=progress.value.caul.pElems[1];
        }else{return E_INVALIDARG;}
        if(*total==0||*completed>*total)return E_INVALIDARG;
        *active=1;
        return S_OK;
    }catch(...){return winrt::to_hresult();}
}
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
namespace {
struct HostedAdmissionScope{
    std::wstring path;
    BY_HANDLE_FILE_INFORMATION physical;
};
thread_local std::unique_ptr<HostedAdmissionScope> hosted_admission_scope;
bool hosted_admission_matches(const wchar_t* root) noexcept{
    try{
        if(!hosted_admission_scope||!same_path(shell_path(root),hosted_admission_scope->path))return false;
        auto a=folder_id(root),b=hosted_admission_scope->physical;
        return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow;
    }catch(...){return false;}
}
bool hosted_token_user(HANDLE token,std::vector<uint8_t>& data){
    DWORD required=0;
    if(GetTokenInformation(token,TokenUser,nullptr,0,&required)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||
       required<sizeof(TOKEN_USER)||required>65536)return false;
    data.resize(required);
    return GetTokenInformation(token,TokenUser,data.data(),required,&required)!=FALSE&&required>=sizeof(TOKEN_USER);
}
const char* hosted_package_context() noexcept{
    UINT32 length=0;
    const LONG status=GetCurrentPackageFullName(&length,nullptr);
    if(status==APPMODEL_ERROR_NO_PACKAGE)return "none";
    if(status==ERROR_INSUFFICIENT_BUFFER&&length>0)return "present";
    return "unknown";
}
const char* hosted_exact_collection(const wchar_t* root,std::wstring const& id) noexcept{
    try{
        // The collection is available only in this explicitly owned hosted
        // fixture. Inspect IDs solely for equality to our already-qualified ID.
        // Never inspect unrelated paths, fields, or emit any collection counts.
        if(!registry_root(id,root)||cs_root_owned(root)!=S_OK)return "unknown";
        auto roots=StorageProviderSyncRootManager::GetCurrentSyncRoots();
        if(!roots)return "unknown";
        const auto count=roots.Size();
        if(count>128)return "unknown";
        bool found=false;
        for(uint32_t i=0;i<count;++i){
            auto item=roots.GetAt(i);
            if(!item)return "unknown";
            if(item.Id()!=id)continue;
            if(found)return "unknown";
            found=true;
        }
        if(!registry_root(id,root)||cs_root_owned(root)!=S_OK)return "unknown";
        return found?"present":"not_observed";
    }catch(...){return "unknown";}
}
void hosted_admission_observe(std::wstring const& id,bool existing) noexcept{
    try{
        Handle process{nullptr};
        std::vector<uint8_t> a,b;
        const bool known=OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&process.h)&&
            hosted_token_user(process.h,a)&&hosted_token_user(GetCurrentThreadEffectiveToken(),b);
        int same=-1;
        if(known){
            auto pa=reinterpret_cast<TOKEN_USER*>(a.data())->User.Sid;
            auto pb=reinterpret_cast<TOKEN_USER*>(b.data())->User.Sid;
            if(pa&&pb&&IsValidSid(pa)&&IsValidSid(pb))same=EqualSid(pa,pb)?1:0;
        }
        int supported=-1;
        try{supported=StorageProviderSyncRootManager::IsSupported()?1:0;}catch(...){}
        std::fprintf(stderr,"HOSTED_REGISTRATION_ADMISSION existing=%d token_user_equal=%d id_length=%zu id_within_limit=%d supported=%d package_context=%s\n",
                     int(existing),same,id.size(),int(id.size()<=174),supported,hosted_package_context());
    }catch(...){std::fprintf(stderr,"HOSTED_REGISTRATION_ADMISSION observation=unavailable\n");}
}
}
extern "C" int32_t cs_begin_owned_hosted_registration_admission(const wchar_t* root){
    try{
        if(!root||!*root||hosted_admission_scope)return E_ACCESSDENIED;
        const auto physical=folder_id(root);
        if(!(physical.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(physical.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return E_ACCESSDENIED;
        hosted_admission_scope=std::make_unique<HostedAdmissionScope>(HostedAdmissionScope{shell_path(root),physical});
        return S_OK;
    }catch(...){return winrt::to_hresult();}
}
extern "C" void cs_end_owned_hosted_registration_admission(){hosted_admission_scope.reset();}
#endif
extern "C" int32_t cs_shell_register(const wchar_t* root,const uint8_t* identity,uint32_t len,int32_t new_scope_registration){
    const char* operation="initialize";
    try{
        Apartment apartment;
        auto id=root_id(root);
        operation="read existing registration";
        const bool existing=registry_root(id,root);
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
        const bool observe_admission=hosted_admission_matches(root);
        if(observe_admission)hosted_admission_observe(id,existing);
#endif
        ScopeIcons scope_icons;
        const bool qualified_icons=new_scope_registration==1&&installed_scope_icons(scope_icons);
        if(existing){
            // The established root is never migrated or re-registered by this
            // new path. If supported identity readback is unavailable, preserve
            // the prior registration and leave custom feedback unqualified.
            const char* stage="lookup";
            try{
                auto current=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                if(same_lifecycle_registration(current,root,&stage))return S_OK;
                std::fprintf(stderr,"CloudSync Explorer existing WinRT registration mismatch (%s)\n",stage);
                return E_ACCESSDENIED;
            }catch(...){
                const auto hr=winrt::to_hresult();
                std::fprintf(stderr,"CloudSync Explorer existing WinRT registration error (%s): 0x%08lx\n",
                             stage,static_cast<unsigned long>(hr.value));
                return hr;
            }
        }
        operation="open storage folder";
        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        operation="configure registration";
        StorageProviderSyncRootInfo info;
        info.Id(id);
        info.Path(folder);
        info.ProviderId(provider);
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
        if(!existing&&qualified_icons){
            StorageProviderItemPropertyDefinition scope;
            scope.Id(scope_property_id);scope.DisplayNameResource(scope_property_name);
            info.StorageProviderItemPropertyDefinitions().Append(scope);
        }
        operation="register sync root";
        for(int attempt=0;attempt<3;++attempt){
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
            bool register_returned=false;
#endif
            try{
                StorageProviderSyncRootManager::Register(info);
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
                register_returned=true;
                if(observe_admission)std::fprintf(stderr,"HOSTED_REGISTRATION_ADMISSION register_hresult=0x00000000\n");
#endif
                operation="verify registry";
                if(registry_root(id,root)){
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
                    // Observe immediately, before leaving this registration apartment.
                    // Neither WinRT outcome is authority or changes the original S_OK.
                    if(observe_admission&&hosted_admission_matches(root)){
                        const char* by_id="other";
                        const char* by_folder="other";
                        try{
                            auto current=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                            by_id=current?"present":"empty";
                        }catch(hresult_error const& e){
                            if(e.code().value==HRESULT_FROM_WIN32(ERROR_NOT_FOUND))by_id="not_found";
                        }catch(...){}
                        try{
                            auto current=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
                            by_folder=current?"present":"empty";
                        }catch(hresult_error const& e){
                            if(e.code().value==HRESULT_FROM_WIN32(ERROR_NOT_FOUND))by_folder="not_found";
                        }catch(...){}
                        std::fprintf(stderr,"HOSTED_REGISTRATION_ADMISSION immediate_by_id=%s immediate_by_folder=%s\n",by_id,by_folder);
                    }
#endif
                    return S_OK;
                }
                throw_hresult(E_FAIL);
            }catch(hresult_error const& e){
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
                if(observe_admission&&!register_returned)std::fprintf(stderr,"HOSTED_REGISTRATION_ADMISSION register_hresult=0x%08lx\n",static_cast<unsigned long>(e.code().value));
#endif
                shell_error(operation,e);
                if(attempt==2)throw;
                Sleep(250*(attempt+1));
                operation="register sync root";
            }
        }
        return existing&&registry_root(id,root)?S_OK:E_FAIL;
    }catch(hresult_error const& e){shell_error(operation,e);return e.code();}
    catch(...){return winrt::to_hresult();}
}
extern "C" int32_t cs_shell_registered(const wchar_t* root){
    try{return registry_root(root_id(root),root)?S_OK:S_FALSE;}
    catch(...){return winrt::to_hresult();}
}
#ifdef CLOUDSYNC_OWNED_HOSTED_REGISTRATION_WITNESS
// Debug synthetic-test-only observer. Never used as registration authority.
extern "C" void cs_observe_owned_hosted_registration(const wchar_t* root){
    const char* stage="apartment";
    try{
        Apartment apartment;
        stage="own scope";
        const auto id=root_id(root);
        if(!registry_root(id,root)||cs_root_owned(root)!=S_OK){
            std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS own_scope=unqualified\n");return;
        }
        stage="lookup by ID";
        try{
            auto current=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
            if(!current){
                std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS lookup_by_id=empty\n");return;
            }
            std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS lookup_by_id=available\n");return;
        }catch(hresult_error const& e){
            if(e.code().value!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))throw;
            std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS lookup_by_id=not_found\n");
        }
        stage="exact folder";
        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        if(!folder||!same_path(folder.Path().c_str(),shell_path(root))){
            std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS folder=unqualified\n");return;
        }
        stage="lookup by folder";
        StorageProviderSyncRootInfo current{nullptr};
        try{
            current=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
        }catch(hresult_error const& e){
            if(e.code().value!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))throw;
            std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS stage=%s hresult=0x%08lx\n",stage,static_cast<unsigned long>(e.code().value));
            // Both targeted lookups actually returned NOT_FOUND. The
            // collection answer is diagnostic only, never absence/authority.
            std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS exact_collection=%s\n",hosted_exact_collection(root,id));
            return;
        }
        if(!current){std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS folder_lookup=empty\n");return;}
        stage="fields";
        const bool idMatch=current.Id()==id;
        const auto currentFolder=current.Path();
        const bool pathMatch=currentFolder&&same_path(currentFolder.Path().c_str(),shell_path(root));
        const auto contextObject=current.Context();
        winrt::com_array<uint8_t> context;
        if(contextObject)CryptographicBuffer::CopyToByteArray(contextObject,context);
        constexpr char own[]="CloudSync.Native";
        const bool contextMatch=context.size()==sizeof own&&memcmp(context.data(),own,sizeof own)==0;
        const auto guid=current.ProviderId();
        const bool providerMatch=guid==provider,providerNull=guid==winrt::guid{};
        const bool registryMatch=registry_root(id,root),cfMatch=cs_root_owned(root)==S_OK;
        std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS folder_lookup=available id=%d path=%d context=%d provider=%d provider_null=%d registry=%d cf=%d\n",
                     int(idMatch),int(pathMatch),int(contextMatch),int(providerMatch),int(providerNull),int(registryMatch),int(cfMatch));
    }catch(hresult_error const& e){
        std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS stage=%s hresult=0x%08lx\n",stage,static_cast<unsigned long>(e.code().value));
    }catch(...){
        std::fprintf(stderr,"HOSTED_REGISTRATION_WITNESS stage=%s unavailable\n",stage);
    }
}
#endif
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
            catch(...){result=winrt::to_hresult();}
        });
        worker.join();
        return result;
    }catch(...){return winrt::to_hresult();}
}
