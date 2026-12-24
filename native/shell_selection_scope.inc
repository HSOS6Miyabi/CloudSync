// Detached source-only include for native/shell.cpp. Existing provider guid,
// root_id, shell_path, Handle and root helpers are reused in this TU.
// No registry writes or content I/O. Qualified installation is deliberately
// restricted to the default per-user installed product directory.
#include <cfapi.h>
#include <cstring>
#include <cstddef>
#include <memory>
#pragma comment(lib,"CldApi.lib")
namespace {
constexpr int scope_property_id=1;
constexpr wchar_t scope_property_name[]=L"CloudSync selection scope / \u540C\u6B65\u8303\u56F4";
struct ScopeApartment {
    ScopeApartment(){winrt::init_apartment(winrt::apartment_type::multi_threaded);}
    ~ScopeApartment(){winrt::uninit_apartment();}
};
struct ModuleData {
    HMODULE value{};
    ~ModuleData(){if(value)FreeLibrary(value);}
};
bool same_path(std::wstring const& a,std::wstring const& b){
    return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,FALSE)==CSTR_EQUAL;
}
std::wstring final_name(HANDLE h){
    wchar_t out[32768]{};
    const auto n=GetFinalPathNameByHandleW(h,out,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_GUID);
    if(!n||n>=32768)winrt::throw_last_error();return std::wstring(out,n);
}
bool identity(HANDLE h,uint64_t volume,uint64_t id){
    BY_HANDLE_FILE_INFORMATION f{};
    return GetFileInformationByHandle(h,&f)&&f.dwVolumeSerialNumber==volume&&
      ((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow)==id;
}
struct ScopeIcons { Handle directory{INVALID_HANDLE_VALUE}; Handle file{INVALID_HANDLE_VALUE}; ModuleData image; std::wstring module; };
bool installed_scope_icons(ScopeIcons& icons){
    wchar_t current[32768]{};
    auto n=GetModuleFileNameW(nullptr,current,32768);if(!n||n>=32768)return false;
    PWSTR known=nullptr;
    if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,KF_FLAG_DEFAULT,nullptr,&known))||!known)return false;
    const std::filesystem::path expected=std::filesystem::path(known)/L"Programs"/L"CloudSync";
    CoTaskMemFree(known);
    const auto executable=expected/L"cloudsync.exe";
    if(!same_path(current,executable.wstring()))return false;
    const auto desktop=expected/L"CloudSyncDesktop.exe";
    auto& directory=icons.directory;directory.h=CreateFileW(expected.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    auto& file=icons.file;file.h=CreateFileW(desktop.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    FILE_ATTRIBUTE_TAG_INFO a{},b{};
    if(directory.h==INVALID_HANDLE_VALUE||file.h==INVALID_HANDLE_VALUE||
       !GetFileInformationByHandleEx(directory.h,FileAttributeTagInfo,&a,sizeof a)||
       !GetFileInformationByHandleEx(file.h,FileAttributeTagInfo,&b,sizeof b)||
       (a.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||(b.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return false;
    if(!same_path(std::filesystem::path(final_name(file.h)).parent_path().wstring(),final_name(directory.h)))return false;
    auto& image=icons.image;image.value=LoadLibraryExW(desktop.c_str(),nullptr,LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if(!image.value||!FindResourceW(image.value,MAKEINTRESOURCEW(231),MAKEINTRESOURCEW(14))||
       !FindResourceW(image.value,MAKEINTRESOURCEW(202),MAKEINTRESOURCEW(14)))return false;
    icons.module=desktop.wstring();return true;
}
bool same_owned_registration(StorageProviderSyncRootInfo const& info,const wchar_t* root){
    if(!info||info.ProviderId()!=provider||info.Id()!=root_id(root)||!info.Path()||
       !same_path(info.Path().Path().c_str(),shell_path(root)))return false;
    if(!info.Context())return false;
    winrt::com_array<uint8_t> context;
    CryptographicBuffer::CopyToByteArray(info.Context(),context);
    constexpr char own[]="CloudSync.Native";
    return context.size()==sizeof own&&memcmp(context.data(),own,sizeof own)==0;
}
bool scope_definition(StorageProviderSyncRootInfo const& info){
    unsigned count=0;
    for(auto const& d:info.StorageProviderItemPropertyDefinitions()){
        if(d.Id()==scope_property_id){
            if(d.DisplayNameResource()!=scope_property_name)return false;
            ++count;
        }
    }
    return count==1;
}
bool root_witness(HANDLE h,uint64_t id){
    std::vector<uint8_t> buffer(8192);DWORD used=0;
    auto hr=CfGetSyncRootInfoByHandle(h,CF_SYNC_ROOT_INFO_STANDARD,buffer.data(),static_cast<DWORD>(buffer.size()),&used);
    constexpr char own[]="CloudSync.Native";
    constexpr size_t offset=offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity);
    if(FAILED(hr)||used<offset||used>buffer.size())return false;
    auto* r=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO*>(buffer.data());
    return uint64_t(r->SyncRootFileId.QuadPart)==id&&r->SyncRootIdentityLength==sizeof own&&
       used-offset>=sizeof own&&memcmp(r->SyncRootIdentity,own,sizeof own)==0;
}
bool item_witness(HANDLE h,uint64_t root_file,uint64_t id,const uint8_t* expected,uint32_t len,bool excluded){
    if(!expected||!len||len>4096)return false;
    std::vector<uint8_t> buffer(8192);DWORD used=0;
    auto hr=CfGetPlaceholderInfo(h,CF_PLACEHOLDER_INFO_STANDARD,buffer.data(),static_cast<DWORD>(buffer.size()),&used);
    constexpr size_t offset=offsetof(CF_PLACEHOLDER_STANDARD_INFO,FileIdentity);
    if(FAILED(hr)||used<offset||used>buffer.size())return false;
    auto* i=reinterpret_cast<CF_PLACEHOLDER_STANDARD_INFO*>(buffer.data());
    return uint64_t(i->SyncRootFileId.QuadPart)==root_file&&uint64_t(i->FileId.QuadPart)==id&&
       i->FileIdentityLength==len&&used-offset>=len&&memcmp(i->FileIdentity,expected,len)==0&&
       (i->PinState==CF_PIN_STATE_EXCLUDED)==excluded;
}
}
extern "C" int32_t cs_shell_selection_scope_qualified(const wchar_t* root){
    try{
        if(!root||!*root)return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!installed_scope_icons(icons))return S_FALSE;
        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        return same_owned_registration(info,root)&&scope_definition(info)?S_OK:S_FALSE;
    }catch(...){return winrt::to_hresult();}
}
extern "C" int32_t cs_shell_publish_selection_scope(const wchar_t* root,const wchar_t* path,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,const uint8_t* expected,uint32_t len,int32_t exclude,int32_t(*current)(void*),void* context){
    bool attempted=false;
    try{
        if(!root||!path||!current||(exclude!=0&&exclude!=1)||!current(context))return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!installed_scope_icons(icons))return S_FALSE;
        auto registered=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        if(!same_owned_registration(registered,root)||!scope_definition(registered))return S_FALSE;
        const auto rp=std::filesystem::path(root), ip=std::filesystem::path(path);
        if(!rp.is_absolute()||!ip.is_absolute())return S_FALSE;
        const auto relative=ip.lexically_relative(rp);
        if(relative.empty()||relative.is_absolute())return S_FALSE;
        size_t depth=0;
        for(auto const& part:relative){
            const auto text=part.wstring();
            if(text.empty()||text==L"."||text==L".."||text.find(L':')!=std::wstring::npos||++depth>32)return S_FALSE;
        }
        if(!depth)return S_FALSE;
        Handle rh{CreateFileW(root,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(rh.h==INVALID_HANDLE_VALUE||!identity(rh.h,root_volume,root_file)||!root_witness(rh.h,root_file))return S_FALSE;
        // Retain every ordinary parent handle; refuse any reparse parent,
        // nested other volume/root, or path replacement. No content reads.
        struct Ancestor { std::unique_ptr<Handle> handle; uint64_t id; std::wstring leaf; };
        std::vector<Ancestor> ancestors;
        std::filesystem::path cursor=rp;const auto root_final=final_name(rh.h);auto parent_final=root_final;size_t i=0;
        for(auto const& part:relative){
            if(++i==depth)break;
            cursor/=part;
            std::unique_ptr<Handle> parent(new Handle{INVALID_HANDLE_VALUE});
            parent->h=CreateFileW(cursor.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            FILE_ATTRIBUTE_TAG_INFO meta{};BY_HANDLE_FILE_INFORMATION physical{};
            if(parent->h==INVALID_HANDLE_VALUE||!GetFileInformationByHandleEx(parent->h,FileAttributeTagInfo,&meta,sizeof meta)||
                !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(meta.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
                !GetFileInformationByHandle(parent->h,&physical)||physical.dwVolumeSerialNumber!=root_volume||
                !root_witness(parent->h,root_file))return S_FALSE;
            const auto actual=final_name(parent->h);
            if(!same_path(std::filesystem::path(actual).parent_path().wstring(),parent_final)||
                !same_path(std::filesystem::path(actual).filename().wstring(),part.wstring()))return S_FALSE;
            const uint64_t parent_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
            ancestors.push_back(Ancestor{std::move(parent),parent_file,part.wstring()});parent_final=actual;
        }
        Handle ih{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(ih.h==INVALID_HANDLE_VALUE)return S_FALSE;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&tag,sizeof tag)||(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY))return S_FALSE;
        auto verify=[&]{
            if(!current(context)||!identity(rh.h,root_volume,root_file)||!identity(ih.h,volume,file)||root_volume!=volume||
                !root_witness(rh.h,root_file)||!root_witness(ih.h,root_file)||!same_path(final_name(rh.h),root_final))return false;
            auto last=root_final;
            for(auto const& parent:ancestors){
                FILE_ATTRIBUTE_TAG_INFO meta{};
                if(!GetFileInformationByHandleEx(parent.handle->h,FileAttributeTagInfo,&meta,sizeof meta)||
                   !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(meta.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
                   !identity(parent.handle->h,root_volume,parent.id)||!root_witness(parent.handle->h,root_file))return false;
                const auto actual=std::filesystem::path(final_name(parent.handle->h));
                if(!same_path(actual.parent_path().wstring(),last)||!same_path(actual.filename().wstring(),parent.leaf))return false;
                last=actual.wstring();
            }
            const auto leaf=std::filesystem::path(final_name(ih.h));
            return same_path(last,parent_final)&&same_path(leaf.parent_path().wstring(),last)&&
              same_path(leaf.filename().wstring(),ip.filename().wstring())&&item_witness(ih.h,root_file,file,expected,len,exclude!=0);
        };
        if(!verify())return S_FALSE;
        auto item=StorageFile::GetFileFromPathAsync(shell_path(path)).get().as<IStorageItem>();
        if(!same_path(item.Path().c_str(),shell_path(path))||!verify())return S_FALSE;
        StorageProviderItemProperty property;
        property.Id(scope_property_id);
        property.Value(exclude?L"Excluded from sync / \u5DF2\u6392\u9664\u540C\u6B65":L"Included in sync scope / \u5DF2\u7EB3\u5165\u540C\u6B65\u8303\u56F4");
        property.IconResource(icons.module+(exclude?L",-231":L",-202"));
        auto properties=winrt::single_threaded_vector<StorageProviderItemProperty>();properties.Append(property);
        if(!verify())return S_FALSE;
        attempted=true;
        StorageProviderItemProperties::SetAsync(item,properties).get();
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        return S_OK;
    }catch(...){if(attempted)return HRESULT_FROM_WIN32(ERROR_RETRY);return static_cast<int32_t>(winrt::to_hresult());}
}
