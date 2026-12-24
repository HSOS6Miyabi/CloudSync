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
winrt::com_ptr<IPropertyStore> volatile_properties(const wchar_t* path){
    winrt::com_ptr<IShellItem2> item;
    check_hresult(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),item.put_void()));
    winrt::com_ptr<IPropertyStore> store;
    check_hresult(item->GetPropertyStore(static_cast<GETPROPERTYSTOREFLAGS>(GPS_READWRITE|GPS_VOLATILEPROPERTIESONLY),__uuidof(IPropertyStore),store.put_void()));
    return store;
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
    if(bytes>65536)return false;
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
extern "C" int32_t cs_shell_transfer_progress(const wchar_t* path,uint64_t completed,uint64_t total,int active){
    try{
        if(!path||!*path||completed>total)return E_INVALIDARG;
        PropertyApartment apartment;
        auto store=volatile_properties(path);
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
        auto display=shell_path(path);
        SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
        return S_OK;
    }catch(...){return winrt::to_hresult();}
}
// Standard Explorer state flags. Only call following verified provider
// events; display failures must not change synchronization decisions.
extern "C" int32_t cs_shell_sync_status(const wchar_t* path,int state){
    try{
        if(!path||!*path)return E_INVALIDARG;
        if(state<0||state>5)return E_INVALIDARG;
        PropertyApartment apartment;
        auto store=volatile_properties(path);
        const UINT32 value=feedback_flags(existing_sync_flags(store.get()),state);
        PropertyValue status;
        check_hresult(InitPropVariantFromUInt32(value,&status.value));
        check_hresult(store->SetValue(PKEY_SyncTransferStatus,status.value));
        check_hresult(store->Commit());
        auto display=shell_path(path);
        SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
        return S_OK;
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
extern "C" int32_t cs_shell_register(const wchar_t* root,const uint8_t* identity,uint32_t len,int32_t new_scope_registration){
    const char* operation="initialize";
    try{
        Apartment apartment;
        auto id=root_id(root);
        operation="read existing registration";
        const bool existing=registry_root(id,root);
        ScopeIcons scope_icons;
        const bool qualified_icons=new_scope_registration==1&&installed_scope_icons(scope_icons);
        if(existing){
            // The established root is never migrated or re-registered by this
            // new path. If supported identity readback is unavailable, preserve
            // the prior registration and leave custom feedback unqualified.
            try{
                auto current=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                if(same_owned_registration(current,root))return S_OK;
                return E_ACCESSDENIED;
            }catch(...){return winrt::to_hresult();}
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
            try{
                StorageProviderSyncRootManager::Register(info);
                operation="verify registry";
                if(registry_root(id,root))return S_OK;
                throw_hresult(E_FAIL);
            }catch(hresult_error const& e){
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
extern "C" int32_t cs_shell_unregister(const wchar_t* root){
    try{
        auto id=root_id(root);
        if(!registry_root(id,root))return S_FALSE;
        int32_t result=E_FAIL;
        std::thread worker([&]{
            const char* operation="initialize unregister apartment";
            try{
                Apartment apartment;
                for(int attempt=0;attempt<3;++attempt){
                    operation="unregister sync root";
                    try{StorageProviderSyncRootManager::Unregister(id);}
                    catch(hresult_error const& e){shell_error(operation,e);}
                    operation="verify unregistered root";
                    if(!registry_root(id,root)){result=S_OK;return;}
                    Sleep(250*(attempt+1));
                }
            }catch(hresult_error const& e){shell_error(operation,e);result=e.code();}
            catch(...){result=winrt::to_hresult();}
        });
        worker.join();
        return result;
    }catch(...){return winrt::to_hresult();}
}
