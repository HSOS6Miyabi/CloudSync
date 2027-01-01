// Detached source-only include for native/shell.cpp. Existing provider guid,
// root_id, shell_path, Handle and root helpers are reused in this TU.
// No registry writes or content I/O. Qualified installation is deliberately
// restricted to the exact default per-user install or qualified fixed machine generation.
#include <cfapi.h>
#include "joint_registration.h"
#include <cstring>
#include <cstddef>
#include <memory>
#include "cloudsync_blake3.h"
#pragma comment(lib,"CldApi.lib")
extern "C" int32_t cs_machine_witness_context(wchar_t*,uint32_t,wchar_t*,uint32_t);
namespace {
constexpr int scope_property_id=1;
constexpr wchar_t scope_property_name[]=L"CloudSync selection scope / \u540C\u6B65\u8303\u56F4";
struct JointPropertySpec { int32_t id; const wchar_t* name; };
inline constexpr JointPropertySpec joint_property_definitions[]={
    {1,scope_property_name},
    {2,L"CloudSync sync status / \u540C\u6B65\u72B6\u6001"},
    {3,L"CloudSync encryption policy / \u52A0\u5BC6\u7B56\u7565"},
    {4,L"CloudSync compression policy / \u538B\u7F29\u7B56\u7565"},
    {5,L"CloudSync packing policy / \u6253\u5305\u7B56\u7565"},
    {6,L"CloudSync preview policy / \u9884\u89C8\u7B56\u7565"},
};
struct ScopeApartment {
    ScopeApartment(){winrt::init_apartment(winrt::apartment_type::multi_threaded);}
    ~ScopeApartment(){winrt::uninit_apartment();}
};
struct ModuleData {
    HMODULE value = nullptr;
    ModuleData() = default;
    explicit ModuleData(HMODULE m) noexcept : value(m) {}
    ~ModuleData(){if(value)FreeLibrary(value);}
    ModuleData(const ModuleData&)=delete;
    ModuleData& operator=(const ModuleData&)=delete;
    ModuleData(ModuleData&& other) noexcept : value(other.value){other.value=nullptr;}
    ModuleData& operator=(ModuleData&& other) noexcept {
        if(this!=&other){
            if(value)FreeLibrary(value);
            value=other.value;
            other.value=nullptr;
        }
        return *this;
    }
};
std::wstring trim_sync_path(std::wstring s){
    if(s.starts_with(L"\\\\?\\UNC\\"))s=L"\\\\"+s.substr(8);
    else if(s.starts_with(L"\\\\?\\"))s=s.substr(4);
    while(s.size()>1&&s.back()==L'\\'&&!(s.size()==3&&s[1]==L':'))s.pop_back();
    return s;
}
bool same_path(std::wstring const& a,std::wstring const& b){
    const auto na=trim_sync_path(a),nb=trim_sync_path(b);
    return CompareStringOrdinal(na.c_str(),static_cast<int>(na.size()),nb.c_str(),static_cast<int>(nb.size()),TRUE)==CSTR_EQUAL;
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
bool unlinked_item_identity(HANDLE h,uint64_t volume,uint64_t id,bool is_directory){
    BY_HANDLE_FILE_INFORMATION f{};
    return GetFileInformationByHandle(h,&f)&&f.dwVolumeSerialNumber==volume&&
      ((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow)==id&&
      bool(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==is_directory&&
      (is_directory||f.nNumberOfLinks==1);
}
struct ScopeIcons {
    Handle machineAdmission{INVALID_HANDLE_VALUE};
    std::vector<std::unique_ptr<Handle>> machineHeld;
    Handle directory{INVALID_HANDLE_VALUE}; Handle file{INVALID_HANDLE_VALUE};
    ModuleData image; std::wstring module;
};
void qualify_machine_acl(HANDLE,DWORD,DWORD,SE_OBJECT_TYPE,DWORD);
bool scope_trusted_machine_sid(PSID sid){
    if(!sid||!IsValidSid(sid))return false;
    if(IsWellKnownSid(sid,WinLocalSystemSid)||IsWellKnownSid(sid,WinBuiltinAdministratorsSid))return true;
    PSID installer=nullptr;
    if(!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&installer))return false;
    const auto equal=EqualSid(sid,installer)!=FALSE;LocalFree(installer);return equal;
}
bool scope_machine_protected(HANDLE h){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    const auto status=GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd);
    struct Free{PSECURITY_DESCRIPTOR p;~Free(){if(p)LocalFree(p);}} free{sd};
    if(status||!scope_trusted_machine_sid(owner)||!dacl||!IsValidAcl(dacl))return false;
    constexpr DWORD write=FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD|DELETE|WRITE_DAC|WRITE_OWNER;
    GENERIC_MAPPING mapping{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_GENERIC_EXECUTE,FILE_ALL_ACCESS};
    for(DWORD i=0;i<dacl->AceCount;++i){
        void* raw=nullptr;if(!GetAce(dacl,i,&raw)||!raw)return false;
        const auto* header=static_cast<ACE_HEADER*>(raw);
        if(header->AceFlags&INHERIT_ONLY_ACE)continue;
        if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE||header->AceSize<sizeof(ACCESS_ALLOWED_ACE))return false;
        const auto* ace=static_cast<ACCESS_ALLOWED_ACE const*>(raw);
        auto sid=reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
        if(!IsValidSid(sid)||offsetof(ACCESS_ALLOWED_ACE,SidStart)+GetLengthSid(sid)>header->AceSize)return false;
        DWORD mask=ace->Mask;MapGenericMask(&mask,&mapping);
        if((mask&write)&&!scope_trusted_machine_sid(sid))return false;
    }
    return true;
}
bool scope_machine_hold(ScopeIcons& icons,std::filesystem::path const& path,bool directory,bool data){
    std::unique_ptr<Handle> held(new Handle{INVALID_HANDLE_VALUE});
    const DWORD access=READ_CONTROL|FILE_READ_ATTRIBUTES|(directory?FILE_LIST_DIRECTORY:(data?GENERIC_READ:0));
    held->h=CreateFileW(path.c_str(),access,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr);
    BY_HANDLE_FILE_INFORMATION meta{};
    if(held->h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(held->h,&meta)||(meta.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
        bool(meta.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory||(!directory&&meta.nNumberOfLinks!=1)||
        !scope_machine_protected(held->h))return false;
    if(!icons.machineHeld.empty()){
        const auto actual=std::filesystem::path(final_name(held->h));
        // Only direct, named children of the preceding retained directory are
        // accepted by each chain; callers hold the exact expected parent.
        if(!same_path(actual.filename().wstring(),path.filename().wstring()))return false;
    }
    icons.machineHeld.push_back(std::move(held));return true;
}
bool scope_machine_child(ScopeIcons const& icons,size_t child,size_t parent){
    return same_path(std::filesystem::path(final_name(icons.machineHeld.at(child)->h)).parent_path().wstring(),
        final_name(icons.machineHeld.at(parent)->h));
}
bool scope_machine_manifest_hash(HANDLE h,std::wstring const& expected){
    LARGE_INTEGER size{};if(!GetFileSizeEx(h,&size)||size.QuadPart<1||size.QuadPart>65536)return false;
    const auto digest=cloudsync_blake3_file_hex(h,static_cast<uint64_t>(size.QuadPart));
    if(digest.size()!=64)return false;
    const std::wstring hash(digest.begin(),digest.end());
    return CompareStringOrdinal(hash.c_str(),static_cast<int>(hash.size()),expected.c_str(),static_cast<int>(expected.size()),TRUE)==CSTR_EQUAL;
}
bool scope_machine_install(ScopeIcons& icons,std::filesystem::path const& expected){
    wchar_t base[32768]{},sid[512]{},againBase[32768]{},againSid[512]{};
    if(cs_machine_witness_context(base,32768,sid,512)!=S_OK)return false;
    auto lock=std::filesystem::path(base)/L"admission.lock";
    icons.machineAdmission.h=CreateFileW(lock.c_str(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    BY_HANDLE_FILE_INFORMATION lockInfo{};
    if(icons.machineAdmission.h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(icons.machineAdmission.h,&lockInfo)||
        (lockInfo.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||lockInfo.nNumberOfLinks!=1||
        lockInfo.nFileSizeHigh||lockInfo.nFileSizeLow)return false;
    qualify_machine_acl(icons.machineAdmission.h,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_GENERIC_READ|FILE_GENERIC_WRITE,
        SE_FILE_OBJECT,FILE_ALL_ACCESS);
    OVERLAPPED offset{};
    if(!LockFileEx(icons.machineAdmission.h,LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&offset))return false;
    // Lease is held through resource use and actual SetAsync/targeted refresh.
    if(cs_machine_witness_context(againBase,32768,againSid,512)!=S_OK||
        !same_path(base,againBase)||!same_path(sid,againSid))return false;
    const wchar_t markerName[]=LR"(Software\CloudSync\MachineInstallV1)";
    struct Reg{HKEY h{};~Reg(){if(h)RegCloseKey(h);}} marker;
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,markerName,0,KEY_READ|KEY_WOW64_64KEY,&marker.h)!=ERROR_SUCCESS)return false;
    qualify_machine_acl(marker.h,KEY_READ,KEY_READ,SE_REGISTRY_KEY,KEY_ALL_ACCESS);
    DWORD pendingType=0,pendingBytes=0;
    if(RegQueryValueExW(marker.h,L"PendingGeneration",nullptr,&pendingType,nullptr,&pendingBytes)!=ERROR_FILE_NOT_FOUND)return false;
    wchar_t generation[65]{};DWORD bytes=sizeof generation;
    if(RegGetValueW(marker.h,nullptr,L"ShellGeneration",RRF_RT_REG_SZ,nullptr,generation,&bytes)!=ERROR_SUCCESS||
        bytes!=sizeof generation||generation[64])return false;
    const std::wstring gen(generation);
    if(gen.size()!=64||gen.find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)return false;
    // Match the installer protected code path/active generation manifest under
    // its shared admission lease; do not run scripts or load executable code.
    const auto genParent=expected/L"shell-generations",genDir=genParent/gen;
    if(!scope_machine_hold(icons,expected.parent_path(),true,false)||!scope_machine_hold(icons,expected,true,false)||
        !scope_machine_child(icons,1,0)||!scope_machine_hold(icons,expected/L"cloudsync.exe",false,false)||
        !scope_machine_child(icons,2,1)||!scope_machine_hold(icons,expected/L"CloudSyncDesktop.exe",false,false)||
        !scope_machine_child(icons,3,1)||!scope_machine_hold(icons,genParent,true,false)||!scope_machine_child(icons,4,1)||
        !scope_machine_hold(icons,genDir,true,false)||!scope_machine_child(icons,5,4)||
        !scope_machine_hold(icons,genDir/L"shell-generation.manifest",false,true)||!scope_machine_child(icons,6,5)||
        !scope_machine_manifest_hash(icons.machineHeld[6]->h,gen))return false;
    return true;
}
bool installed_scope_icons(ScopeIcons& icons){
    wchar_t current[32768]{};
    auto n=GetModuleFileNameW(nullptr,current,32768);if(!n||n>=32768)return false;
    PWSTR known=nullptr;
    if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,KF_FLAG_DEFAULT,nullptr,&known))||!known)return false;
    std::filesystem::path expected=std::filesystem::path(known)/L"Programs"/L"CloudSync";
    CoTaskMemFree(known);
    if(!same_path(current,(expected/L"cloudsync.exe").wstring())){
        PWSTR pf=nullptr;
        if(FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DEFAULT,nullptr,&pf))||!pf)return false;
        expected=std::filesystem::path(pf)/L"CloudSync";CoTaskMemFree(pf);
        if(!same_path(current,(expected/L"cloudsync.exe").wstring())||!scope_machine_install(icons,expected))return false;
    }
    const auto desktop=expected/L"CloudSyncDesktop.exe";
    auto& directory=icons.directory;directory.h=CreateFileW(expected.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    auto& file=icons.file;file.h=CreateFileW(desktop.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    FILE_ATTRIBUTE_TAG_INFO a{},b{};
    if(directory.h==INVALID_HANDLE_VALUE||file.h==INVALID_HANDLE_VALUE||
       !GetFileInformationByHandleEx(directory.h,FileAttributeTagInfo,&a,sizeof a)||
       !GetFileInformationByHandleEx(file.h,FileAttributeTagInfo,&b,sizeof b)||
       (a.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||(b.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return false;
    if(!same_path(std::filesystem::path(final_name(file.h)).parent_path().wstring(),final_name(directory.h)))return false;
    if(icons.machineAdmission.h!=INVALID_HANDLE_VALUE){
        FILE_ID_INFO rootId{},heldRoot{},fileId{},heldFile{};
        if(icons.machineHeld.size()!=7||
            !GetFileInformationByHandleEx(directory.h,FileIdInfo,&rootId,sizeof rootId)||
            !GetFileInformationByHandleEx(icons.machineHeld[1]->h,FileIdInfo,&heldRoot,sizeof heldRoot)||
            !GetFileInformationByHandleEx(file.h,FileIdInfo,&fileId,sizeof fileId)||
            !GetFileInformationByHandleEx(icons.machineHeld[3]->h,FileIdInfo,&heldFile,sizeof heldFile)||
            rootId.VolumeSerialNumber!=heldRoot.VolumeSerialNumber||fileId.VolumeSerialNumber!=heldFile.VolumeSerialNumber||
            memcmp(rootId.FileId.Identifier,heldRoot.FileId.Identifier,16)||memcmp(fileId.FileId.Identifier,heldFile.FileId.Identifier,16)||
            !scope_machine_protected(icons.machineHeld[1]->h)||!scope_machine_protected(icons.machineHeld[3]->h))return false;
    }
    auto& image=icons.image;image.value=LoadLibraryExW(desktop.c_str(),nullptr,LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if(!image.value||!FindResourceW(image.value,MAKEINTRESOURCEW(231),MAKEINTRESOURCEW(14))||
       !FindResourceW(image.value,MAKEINTRESOURCEW(202),MAKEINTRESOURCEW(14)))return false;
    icons.module=desktop.wstring();return true;
}
bool verify_all_joint_icon_resources(HMODULE image){
    if(!image)return false;
    constexpr unsigned short required[]={202,231,232,233,241,242,243,244};
    for(const auto id:required){
        if(!FindResourceW(image,MAKEINTRESOURCEW(id),MAKEINTRESOURCEW(14)))return false;
    }
    return true;
}
bool verify_desktop_icon_module_at(ScopeIcons& icons,std::filesystem::path const& desktop){
    if(CompareStringOrdinal(desktop.filename().c_str(),-1,L"CloudSyncDesktop.exe",-1,FALSE)!=CSTR_EQUAL)return false;
    const auto parent=desktop.parent_path();
    if(parent.empty()||!desktop.is_absolute())return false;
    icons.directory.h=CreateFileW(parent.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    icons.file.h=CreateFileW(desktop.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    FILE_ATTRIBUTE_TAG_INFO a{},b{};
    if(icons.directory.h==INVALID_HANDLE_VALUE||icons.file.h==INVALID_HANDLE_VALUE||
       !GetFileInformationByHandleEx(icons.directory.h,FileAttributeTagInfo,&a,sizeof a)||
       !GetFileInformationByHandleEx(icons.file.h,FileAttributeTagInfo,&b,sizeof b)||
       (a.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||(b.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return false;
    if(!same_path(std::filesystem::path(final_name(icons.file.h)).parent_path().wstring(),final_name(icons.directory.h)))return false;
    icons.image.value=LoadLibraryExW(desktop.c_str(),nullptr,LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if(!verify_all_joint_icon_resources(icons.image.value))return false;
    icons.module=desktop.wstring();
    return true;
}
bool joint_schema_icons(ScopeIcons& icons){
    if(installed_scope_icons(icons)&&verify_all_joint_icon_resources(icons.image.value))return true;
    icons=ScopeIcons{};
    wchar_t current[32768]{};
    const auto n=GetModuleFileNameW(nullptr,current,32768);
    if(n&&n<32768){
        const auto colocated=std::filesystem::path(current).parent_path()/L"CloudSyncDesktop.exe";
        if(verify_desktop_icon_module_at(icons,colocated))return true;
        icons=ScopeIcons{};
    }
    wchar_t testFlag[8]{};
    if(GetEnvironmentVariableW(L"CLOUDSYNC_EXPLORER_TEST",testFlag,8)==1&&testFlag[0]==L'1'){
        wchar_t explicitDesktop[32768]{};
        const auto len=GetEnvironmentVariableW(L"CLOUDSYNC_DESKTOP_ICON_EXE",explicitDesktop,32768);
        if(len>0&&len<32768&&verify_desktop_icon_module_at(icons,std::filesystem::path(explicitDesktop)))return true;
        icons=ScopeIcons{};
    }
    return false;
}
bool matching_registration_fields(StorageProviderSyncRootInfo const& info,const wchar_t* root,const char** stage){
    // Only reconnect requests diagnostics. Keep identity data out of logs.
    if(stage)*stage="registration object";
    if(!info)return false;
    if(stage)*stage="root ID";
    const auto expected_id=root_id(root);
    const std::wstring actual_id(info.Id());
    if(CompareStringOrdinal(actual_id.c_str(),static_cast<int>(actual_id.size()),
                            expected_id.c_str(),static_cast<int>(expected_id.size()),TRUE)!=CSTR_EQUAL)return false;
    if(stage)*stage="folder object";
    if(!info.Path())return false;
    if(stage)*stage="folder path";
    if(!same_path(info.Path().Path().c_str(),shell_path(root)))return false;
    if(stage)*stage="context object";
    if(!info.Context())return false;
    winrt::com_array<uint8_t> context;
    if(stage)*stage="context read";
    CryptographicBuffer::CopyToByteArray(info.Context(),context);
    if(stage)*stage="context contents";
    if(cs_registration::is_legacy(context.data(),context.size()))return true;
    cs_registration::Identity joint{};
    return cs_registration::decode(context.data(),context.size(),folder_id(root),joint);
}
bool same_owned_registration(StorageProviderSyncRootInfo const& info,const wchar_t* root){
    return info&&info.ProviderId()==kProviderId&&matching_registration_fields(info,root,nullptr);
}
bool registry_provider_admitted(std::wstring const& id){
    const auto key=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\"+id;
    DWORD bytes=0;
    auto status=RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),L"ProviderId",
        RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,nullptr,&bytes);
    if(status==ERROR_FILE_NOT_FOUND||status==ERROR_PATH_NOT_FOUND)return true;
    if(status!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes>256||(bytes%sizeof(wchar_t))!=0)return false;
    std::vector<wchar_t> text(bytes/sizeof(wchar_t)+1,0);
    status=RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),L"ProviderId",
        RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,text.data(),&bytes);
    if(status!=ERROR_SUCCESS)return false;
    GUID parsed{};
    return SUCCEEDED(IIDFromString(text.data(),&parsed))&&IsEqualGUID(parsed,cs_registration::provider_id);
}
// Do not infer ownership from GUID_NULL. Require an exact, versioned provider
// and generation in both WinRT lookups and the kernel's root identity.
bool joint_schema_definition(StorageProviderSyncRootInfo const& info);
bool joint_registration(StorageProviderSyncRootInfo const& info,const wchar_t* root,cs_registration::Identity& binding,bool require_schema=false){
    const auto id=root_id(root);
    if(!matching_registration_fields(info,root,nullptr)||!registry_root(id,root)||!registry_provider_admitted(id))return false;
    if(info.ProviderId()!=kProviderId&&info.ProviderId()!=winrt::guid{})return false;
    winrt::com_array<uint8_t> context;
    CryptographicBuffer::CopyToByteArray(info.Context(),context);
    auto f=folder_id(root);
    if(!cs_registration::decode(context.data(),context.size(),f,binding))return false;
    auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(info.Path());
    if(!matching_registration_fields(by_folder,root,nullptr)||
        (by_folder.ProviderId()!=kProviderId&&by_folder.ProviderId()!=winrt::guid{}))return false;
    winrt::com_array<uint8_t> other;
    CryptographicBuffer::CopyToByteArray(by_folder.Context(),other);
    if(other.size()!=sizeof binding||memcmp(other.data(),&binding,sizeof binding)!=0)return false;
    if(require_schema&&!cs_registration::complete_joint_schema_pair(joint_schema_definition(info),joint_schema_definition(by_folder)))return false;
    std::vector<uint8_t> storage(8192);DWORD used=0;
    auto hr=CfGetSyncRootInfoByPath(root,CF_SYNC_ROOT_INFO_STANDARD,storage.data(),static_cast<DWORD>(storage.size()),&used);
    if(FAILED(hr)||used>storage.size()||used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)+sizeof binding)return false;
    const auto r=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO*>(storage.data());
    return r->SyncRootIdentityLength==sizeof binding&&memcmp(r->SyncRootIdentity,&binding,sizeof binding)==0&&
        uint64_t(r->SyncRootFileId.QuadPart)==((uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow);
}
bool same_lifecycle_registration(StorageProviderSyncRootInfo const& info,const wchar_t* root,const char** stage=nullptr){
    if(!matching_registration_fields(info,root,stage))return false;
    winrt::com_array<uint8_t> bytes;
    CryptographicBuffer::CopyToByteArray(info.Context(),bytes);
    if(!cs_registration::is_legacy(bytes.data(),bytes.size())){
        if(stage)*stage="joint registration generation";
        cs_registration::Identity current{};
        return joint_registration(info,root,current);
    }
    if(stage)*stage="provider ID";
    const auto current=info.ProviderId();
    if(current==kProviderId)return true;
    // Some Windows builds return GUID_NULL for a registered desktop provider.
    // Require exact Cloud Filter file ID and identity in addition to the
    // SID-specific registry mapping, WinRT ID, folder path and context above.
    if(current!=winrt::guid{})return false;
    if(stage)*stage="Cloud Filter identity";
    return cs_root_owned(root)==S_OK;
}
bool scope_definition(StorageProviderSyncRootInfo const& info){
    unsigned count=0;
    for(auto const& d:info.StorageProviderItemPropertyDefinitions()){
        // A scope-only write must never omit properties of a newer schema.
        if(d.Id()!=scope_property_id)return false;
        if(d.DisplayNameResource()!=scope_property_name)return false;
        ++count;
    }
    return count==1;
}
bool joint_schema_definition(StorageProviderSyncRootInfo const& info){
    size_t count=0;
    for(auto const& d:info.StorageProviderItemPropertyDefinitions()){
        if(count>=std::size(joint_property_definitions))return false;
        if(d.Id()!=joint_property_definitions[count].id)return false;
        if(d.DisplayNameResource()!=joint_property_definitions[count].name)return false;
        ++count;
    }
    return count==std::size(joint_property_definitions);
}
bool joint_schema_definition_v3(StorageProviderSyncRootInfo const& info);
// Configure an unregistered in-memory object only; no Register, CF connect,
// SetAsync or existing-root route. The future owner must acquire the actual
// current evidence and pass the fresh preparation before calling Register.
[[maybe_unused]] bool prepare_fresh_joint_v3_definition(
    StorageProviderSyncRootInfo const& info,cs_registration::FreshV3Admission const& admission,GUID const& generation){
    cs_registration::IdentityV3 identity{};
    if(!info||!cs_registration::prepare_fresh_v3_identity(admission,generation,identity)||
       (info.Context()&&info.Context().Length()!=0)||info.StorageProviderItemPropertyDefinitions().Size()!=0)return false;
    static_assert(std::size(joint_property_definitions)+1==cs_registration::joint_v3_definition_count);
    const auto bytes=reinterpret_cast<const uint8_t*>(&identity);
    info.Context(CryptographicBuffer::CreateFromByteArray(array_view<const uint8_t>(bytes,bytes+sizeof identity)));
    for(auto const& def:joint_property_definitions){
        StorageProviderItemPropertyDefinition p;
        p.Id(def.id);p.DisplayNameResource(def.name);
        info.StorageProviderItemPropertyDefinitions().Append(p);
    }
    StorageProviderItemPropertyDefinition split;
    split.Id(cs_registration::joint_v3_split_property_id);
    split.DisplayNameResource(cs_registration::joint_v3_split_property_name);
    info.StorageProviderItemPropertyDefinitions().Append(split);
    winrt::com_array<uint8_t> actual;
    CryptographicBuffer::CopyToByteArray(info.Context(),actual);
    return actual.size()==sizeof identity&&memcmp(actual.data(),&identity,sizeof identity)==0&&joint_schema_definition_v3(info);
}
// Strict V3 observation only; do not change V2 schema or lifecycle admission.
bool joint_schema_definition_v3(StorageProviderSyncRootInfo const& info){
    size_t count=0;
    for(auto const& d:info.StorageProviderItemPropertyDefinitions()){
        if(count<std::size(joint_property_definitions)){
            if(d.Id()!=joint_property_definitions[count].id||
               d.DisplayNameResource()!=joint_property_definitions[count].name)return false;
        }else if(count==std::size(joint_property_definitions)){
            if(d.Id()!=cs_registration::joint_v3_split_property_id||d.DisplayNameResource()!=cs_registration::joint_v3_split_property_name)return false;
        }else return false;
        ++count;
    }
    return count==cs_registration::joint_v3_definition_count;
}
bool joint_v3_view(StorageProviderSyncRootInfo const& info,const wchar_t* root,
    BY_HANDLE_FILE_INFORMATION const& physical,cs_registration::IdentityV3& binding){
    if(!info||info.Id()!=root_id(root)||!info.Path()||
       !same_path(info.Path().Path().c_str(),shell_path(root))||
       !info.Context()||(info.ProviderId()!=kProviderId&&info.ProviderId()!=winrt::guid{})||
       !joint_schema_definition_v3(info))return false;
    winrt::com_array<uint8_t> context;
    CryptographicBuffer::CopyToByteArray(info.Context(),context);
    return cs_registration::decode_v3(context.data(),context.size(),physical,binding);
}
bool cloud_placeholder_or_plain_dir_tag(FILE_ATTRIBUTE_TAG_INFO const& tag){
    if(!(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return true;
    return (tag.ReparseTag&0xFFFF0000u)==0x90000000u;
}
// SetAsync replaces the full vector. Its mandatory scope item must be first;
// an ID2/processor-only vector is never a qualified complete V2 state.
constexpr bool joint_has_scope_entry(uint8_t prop_id,uint16_t icon_id){
    return prop_id==1&&(icon_id==202||icon_id==231);
}
static_assert(joint_has_scope_entry(1,202)&&joint_has_scope_entry(1,231));
static_assert(!joint_has_scope_entry(1,232)&&!joint_has_scope_entry(2,232)&&!joint_has_scope_entry(3,241));

bool map_joint_property_entry(uint8_t prop_id,uint16_t icon_id,std::wstring const& module,StorageProviderItemProperty& out){
    const wchar_t* label=nullptr;
    if(prop_id==1&&icon_id==202)label=L"Included in sync scope / \u5DF2\u7EB3\u5165\u540C\u6B65\u8303\u56F4";
    else if(prop_id==1&&icon_id==231)label=L"Excluded from sync / \u5DF2\u6392\u9664\u540C\u6B65";
    else if(prop_id==2&&icon_id==232)label=L"Sync failed / \u540C\u6B65\u5931\u8D25";
    else if(prop_id==2&&icon_id==233)label=L"Sync conflict / \u540C\u6B65\u51B2\u7A81";
    else{
        for(auto const& spec:processor_glyph_map::specs){
            if(spec.property==static_cast<int>(prop_id)&&spec.icon==icon_id){label=spec.label;break;}
        }
    }
    if(!label)return false;
    out.Id(static_cast<int32_t>(prop_id));
    out.Value(label);
    out.IconResource(module+L",-"+std::to_wstring(icon_id));
    return true;
}
bool root_witness(HANDLE h,uint64_t id,const cs_registration::Identity* binding=nullptr){
    std::vector<uint8_t> buffer(8192);DWORD used=0;
    auto hr=CfGetSyncRootInfoByHandle(h,CF_SYNC_ROOT_INFO_STANDARD,buffer.data(),static_cast<DWORD>(buffer.size()),&used);
    constexpr char own[]="CloudSync.Native";
    constexpr size_t offset=offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity);
    if(FAILED(hr)||used<offset||used>buffer.size())return false;
    auto* r=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO*>(buffer.data());
    if(binding)return uint64_t(r->SyncRootFileId.QuadPart)==id&&r->SyncRootIdentityLength==sizeof *binding&&
        used-offset>=sizeof *binding&&memcmp(r->SyncRootIdentity,binding,sizeof *binding)==0;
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
bool parse_json_string_literal(std::wstring const& s,size_t& pos,std::wstring& out){
    if(pos>=s.size()||s[pos]!=L'"')return false;
    ++pos;out.clear();
    while(pos<s.size()){
        const wchar_t ch=s[pos++];
        if(ch==L'"')return true;
        if(ch<0x20)return false;
        if(ch!=L'\\'){out.push_back(ch);continue;}
        if(pos>=s.size())return false;
        const wchar_t esc=s[pos++];
        switch(esc){
            case L'"':case L'\\':case L'/':out.push_back(esc);break;
            case L'b':out.push_back(L'\b');break;
            case L'f':out.push_back(L'\f');break;
            case L'n':out.push_back(L'\n');break;
            case L'r':out.push_back(L'\r');break;
            case L't':out.push_back(L'\t');break;
            case L'u':{
                if(pos+4>s.size())return false;
                uint32_t code=0;
                for(size_t k=0;k<4;++k){
                    const wchar_t hx=s[pos++];
                    code<<=4;
                    if(hx>=L'0'&&hx<=L'9')code|=uint32_t(hx-L'0');
                    else if(hx>=L'a'&&hx<=L'f')code|=uint32_t(hx-L'a'+10);
                    else if(hx>=L'A'&&hx<=L'F')code|=uint32_t(hx-L'A'+10);
                    else return false;
                }
                out.push_back(static_cast<wchar_t>(code));
                break;
            }
            default:return false;
        }
    }
    return false;
}
void skip_json_ws(std::wstring const& s,size_t& pos){
    while(pos<s.size()&&(s[pos]==L' '||s[pos]==L'\t'||s[pos]==L'\r'||s[pos]==L'\n'))++pos;
}
bool skip_json_any_value(std::wstring const& s,size_t& pos){
    skip_json_ws(s,pos);
    if(pos>=s.size())return false;
    if(s[pos]==L'"'){std::wstring ignored;return parse_json_string_literal(s,pos,ignored);}
    if(s[pos]==L'{'||s[pos]==L'['){
        std::vector<wchar_t> stack{s[pos++]==L'{'?L'}':L']'};
        while(!stack.empty()){
            skip_json_ws(s,pos);
            if(pos>=s.size())return false;
            if(s[pos]==L'"'){std::wstring ignored;if(!parse_json_string_literal(s,pos,ignored))return false;continue;}
            if(s[pos]==L'{'||s[pos]==L'['){stack.push_back(s[pos++]==L'{'?L'}':L']');continue;}
            if(s[pos]==L'}'||s[pos]==L']'){if(s[pos++]!=stack.back())return false;stack.pop_back();continue;}
            ++pos;
        }
        return true;
    }
    const size_t start=pos;
    while(pos<s.size()&&s[pos]!=L','&&s[pos]!=L'}'&&s[pos]!=L']'&&s[pos]!=L' '&&s[pos]!=L'\t'&&s[pos]!=L'\r'&&s[pos]!=L'\n')++pos;
    return pos>start;
}
bool decode_native_cf_identity_json(const uint8_t* raw,uint32_t len,std::wstring& out_provider,std::wstring& out_path){
    if(!raw||!len||len>4096)return false;
    const int wide_len=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,reinterpret_cast<const char*>(raw),static_cast<int>(len),nullptr,0);
    if(wide_len<=0)return false;
    std::wstring s(static_cast<size_t>(wide_len),L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,reinterpret_cast<const char*>(raw),static_cast<int>(len),s.data(),wide_len)!=wide_len)return false;
    size_t pos=0;skip_json_ws(s,pos);
    if(pos>=s.size()||s[pos++]!=L'{')return false;
    bool got_provider=false,got_path=false;
    skip_json_ws(s,pos);
    if(pos<s.size()&&s[pos]==L'}')return false;
    while(pos<s.size()){
        skip_json_ws(s,pos);
        std::wstring key;
        if(!parse_json_string_literal(s,pos,key))return false;
        skip_json_ws(s,pos);
        if(pos>=s.size()||s[pos++]!=L':')return false;
        skip_json_ws(s,pos);
        if(key==L"provider"){
            if(got_provider||!parse_json_string_literal(s,pos,out_provider))return false;
            got_provider=true;
        }else if(key==L"path"){
            if(got_path||!parse_json_string_literal(s,pos,out_path))return false;
            got_path=true;
        }else{
            if(!skip_json_any_value(s,pos))return false;
        }
        skip_json_ws(s,pos);
        if(pos<s.size()&&s[pos]==L','){++pos;continue;}
        if(pos<s.size()&&s[pos]==L'}'){++pos;break;}
        return false;
    }
    skip_json_ws(s,pos);
    return pos==s.size()&&got_provider&&got_path;
}
bool joint_cf_item_qualified(HANDLE h,FILE_ATTRIBUTE_TAG_INFO const& tag,uint64_t root_file,uint64_t item_file,
    bool is_directory,std::wstring const& expected_rel_slash,uint8_t first_prop_id,uint16_t first_icon_id){
    if(!(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return true;
    if((tag.ReparseTag&0xFFFF0000u)!=0x90000000u)return false;
    const auto cf_state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
    if(cf_state==CF_PLACEHOLDER_STATE_INVALID||!(cf_state&CF_PLACEHOLDER_STATE_PLACEHOLDER))return false;
    std::vector<uint8_t> buffer(8192);DWORD used=0;
    const auto hr=CfGetPlaceholderInfo(h,CF_PLACEHOLDER_INFO_STANDARD,buffer.data(),static_cast<DWORD>(buffer.size()),&used);
    constexpr size_t offset=offsetof(CF_PLACEHOLDER_STANDARD_INFO,FileIdentity);
    if(FAILED(hr)||used<offset||used>buffer.size())return false;
    const auto* info=reinterpret_cast<CF_PLACEHOLDER_STANDARD_INFO const*>(buffer.data());
    if(uint64_t(info->SyncRootFileId.QuadPart)!=root_file||uint64_t(info->FileId.QuadPart)!=item_file||
       info->FileIdentityLength==0||info->FileIdentityLength>4096||used-offset<info->FileIdentityLength)return false;
    constexpr char excluded_marker[]="CloudSync.Excluded";
    if(info->FileIdentityLength==sizeof(excluded_marker)-1&&
       memcmp(info->FileIdentity,excluded_marker,sizeof(excluded_marker)-1)==0){
        return info->PinState==CF_PIN_STATE_EXCLUDED&&(first_prop_id!=1||first_icon_id==231);
    }
    if(is_directory)return false;
    std::wstring cf_provider,cf_path;
    if(!decode_native_cf_identity_json(info->FileIdentity,info->FileIdentityLength,cf_provider,cf_path))return false;
    if(!same_path(cf_provider,L"CloudSync.Native")||!same_path(cf_path,expected_rel_slash))return false;
    if(info->PinState==CF_PIN_STATE_EXCLUDED&&first_prop_id==1&&first_icon_id!=231)return false;
    return true;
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
    }catch(...){return shell_exception_code();}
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
        auto latest=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        if(!same_owned_registration(latest,root)||!scope_definition(latest)||!verify())return S_FALSE;
        attempted=true;
        StorageProviderItemProperties::SetAsync(item,properties).get();
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        // Queue only a targeted item refresh while the path and handles are
        // still qualified; this is not an Explorer acknowledgement.
        const auto display=shell_path(path);
        // PATHW accepts at most MAX_PATH characters including the terminator.
        // Preserve the existing long-path publication contract; no refresh claim.
        if(display.size()<MAX_PATH){
            SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
            cs_shell_record_notification(0);
        }
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        return S_OK;
    }catch(...){if(attempted)return HRESULT_FROM_WIN32(ERROR_RETRY);return static_cast<int32_t>(shell_exception_code());}
}
extern "C" int32_t cs_shell_joint_generation(const wchar_t* root,uint8_t* generation){
    try{
        if(!root||!*root)return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!joint_schema_icons(icons))return S_FALSE;
        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        cs_registration::Identity binding{};
        if(!generation||!joint_registration(info,root,binding,true))return S_FALSE;
        memcpy(generation,&binding.generation,sizeof(GUID));
        return S_OK;
    }catch(...){return shell_exception_code();}
}
// Read-only observation of an already qualified V3 registration. Never
// register, reconnect, unregister, change properties or imply policy authority.
extern "C" int32_t cs_shell_observe_joint_v3_registration(const wchar_t* root,uint8_t* generation,uint64_t* volume,uint64_t* file){
    try{
        if(!root||!*root||!generation||!volume||!file)return E_INVALIDARG;
        memset(generation,0,sizeof(GUID));*volume=0;*file=0;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!joint_schema_icons(icons)||!FindResourceW(icons.image.value,MAKEINTRESOURCEW(cs_registration::joint_v3_split_resource_id),MAKEINTRESOURCEW(14)))return S_FALSE;
        Handle held{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(held.h==INVALID_HANDLE_VALUE)return S_FALSE;
        BY_HANDLE_FILE_INFORMATION physical{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandle(held.h,&physical)||!physical.dwVolumeSerialNumber||
           !(physical.nFileIndexHigh||physical.nFileIndexLow)||
           !GetFileInformationByHandleEx(held.h,FileAttributeTagInfo,&tag,sizeof tag)||
           !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(tag))return S_FALSE;
        const auto initial_name=final_name(held.h);
        const uint64_t root_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
        const auto id=root_id(root);
        auto observe=[&](cs_registration::IdentityV3& binding){
            if(!registry_root(id,root)||!registry_provider_admitted(id)||
               !identity(held.h,physical.dwVolumeSerialNumber,root_file)||!same_path(final_name(held.h),initial_name))return false;
            const auto named=folder_id(root);
            if(named.dwVolumeSerialNumber!=physical.dwVolumeSerialNumber||
               named.nFileIndexHigh!=physical.nFileIndexHigh||named.nFileIndexLow!=physical.nFileIndexLow)return false;
            auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
            if(!joint_v3_view(by_id,root,physical,binding))return false;
            auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(by_id.Path());
            cs_registration::IdentityV3 other{};
            if(!joint_v3_view(by_folder,root,physical,other)||memcmp(&binding,&other,sizeof binding)!=0)return false;
            std::vector<uint8_t> storage(8192);DWORD used=0;
            const auto hr=CfGetSyncRootInfoByHandle(held.h,CF_SYNC_ROOT_INFO_STANDARD,storage.data(),static_cast<DWORD>(storage.size()),&used);
            if(FAILED(hr)||used>storage.size()||used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)+sizeof binding)return false;
            const auto* cf=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO const*>(storage.data());
            return cf->SyncRootIdentityLength==sizeof binding&&memcmp(cf->SyncRootIdentity,&binding,sizeof binding)==0&&
                uint64_t(cf->SyncRootFileId.QuadPart)==root_file;
        };
        cs_registration::IdentityV3 first{},last{};
        if(!observe(first)||!observe(last)||memcmp(&first,&last,sizeof first)!=0||
           !identity(held.h,physical.dwVolumeSerialNumber,root_file)||!same_path(final_name(held.h),initial_name))return S_FALSE;
        memcpy(generation,&last.generation,sizeof(GUID));*volume=physical.dwVolumeSerialNumber;*file=root_file;
        return S_OK;
    }catch(...){return shell_exception_code();}
}
// Explicit diagnostic only: two complete, matching observations of the exact
// existing root under a non-deletable physical lease. Never mutate a root.
extern "C" int32_t cs_shell_explorer_schema_status(const wchar_t* root,uint32_t* status){
    using namespace cs_registration;
    try{
        if(!root||!*root||!status)return E_INVALIDARG;
        *status=0;
        if(!std::filesystem::path(root).is_absolute())return E_INVALIDARG;
        ScopeApartment apartment;
        Handle held{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(held.h==INVALID_HANDLE_VALUE)return S_FALSE;
        BY_HANDLE_FILE_INFORMATION physical{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandle(held.h,&physical)||!physical.dwVolumeSerialNumber||
           !(physical.nFileIndexHigh||physical.nFileIndexLow)||
           !GetFileInformationByHandleEx(held.h,FileAttributeTagInfo,&tag,sizeof tag)||
           !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(tag))return S_FALSE;
        const auto initial_name=final_name(held.h);
        if(initial_name.empty())return S_FALSE;
        const uint64_t root_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
        const auto id=root_id(root);
        auto view=[](StorageProviderSyncRootInfo const& info){
            if(info.StorageProviderItemPropertyDefinitions().Size()==0)return SchemaView::Empty;
            if(scope_definition(info))return SchemaView::ScopeOnly;
            if(joint_schema_definition(info))return SchemaView::CompleteJointV2;
            return SchemaView::Other;
        };
        struct Snapshot { ExistingSchema schema{ExistingSchema::Unknown};std::vector<uint8_t> context; };
        auto observe=[&](Snapshot& result){
            if(!registry_root(id,root)||!registry_provider_admitted(id)||
               !identity(held.h,physical.dwVolumeSerialNumber,root_file)||!same_path(final_name(held.h),initial_name))return false;
            const auto named=folder_id(root);
            if(named.dwVolumeSerialNumber!=physical.dwVolumeSerialNumber||
               named.nFileIndexHigh!=physical.nFileIndexHigh||named.nFileIndexLow!=physical.nFileIndexLow)return false;
            auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
            if(!matching_registration_fields(by_id,root,nullptr)||
               (by_id.ProviderId()!=kProviderId&&by_id.ProviderId()!=winrt::guid{}))return false;
            auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(by_id.Path());
            if(!matching_registration_fields(by_folder,root,nullptr)||
               (by_folder.ProviderId()!=kProviderId&&by_folder.ProviderId()!=winrt::guid{}))return false;
            winrt::com_array<uint8_t> a,b;
            CryptographicBuffer::CopyToByteArray(by_id.Context(),a);
            CryptographicBuffer::CopyToByteArray(by_folder.Context(),b);
            if(a.size()==0||a.size()!=b.size()||memcmp(a.data(),b.data(),a.size()))return false;
            const bool is_legacy_reg=is_legacy(a.data(),a.size());
            Identity v2{};
            const bool joint=decode(a.data(),a.size(),physical,v2);
            if(is_legacy_reg==joint||!root_witness(held.h,root_file,joint?&v2:nullptr))return false;
            auto first=view(by_id),second=view(by_folder);
            bool resource_qualified=false;
            if(joint&&first==SchemaView::CompleteJointV2&&second==first){
                ScopeIcons icons;resource_qualified=joint_schema_icons(icons);
            }
            result.schema=classify_existing_schema(is_legacy_reg,joint,first,second,resource_qualified);
            result.context.assign(a.begin(),a.end());
            return result.schema!=ExistingSchema::Unknown;
        };
        Snapshot first,last;
        if(!observe(first)||!observe(last)||first.schema!=last.schema||first.context!=last.context||
           !identity(held.h,physical.dwVolumeSerialNumber,root_file)||!same_path(final_name(held.h),initial_name))return S_FALSE;
        *status=static_cast<uint32_t>(last.schema);
        return S_OK;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_publish_joint_vector(const wchar_t* root,const wchar_t* path,const uint8_t* generation,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,int32_t is_directory,const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count){
    bool attempted=false;
    try{
        if(!root||!path||(is_directory!=0&&is_directory!=1)||count==0||count>6||!prop_ids||!icon_ids)return E_INVALIDARG;
        if(!joint_has_scope_entry(prop_ids[0],icon_ids[0]))return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!joint_schema_icons(icons))return S_FALSE;
        auto registered=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        cs_registration::Identity binding{};
        if(!generation||!joint_registration(registered,root,binding,true)||
           memcmp(generation,&binding.generation,sizeof(GUID))!=0)return S_FALSE;
        const auto rp=std::filesystem::path(root),ip=std::filesystem::path(path);
        if(!rp.is_absolute()||!ip.is_absolute())return S_FALSE;
        const auto relative=ip.lexically_relative(rp);
        if(relative.empty()||relative.is_absolute())return S_FALSE;
        size_t depth=0;
        std::wstring expected_rel_slash;
        for(auto const& part:relative){
            const auto text=part.wstring();
            if(text.empty()||text==L"."||text==L".."||text.find(L':')!=std::wstring::npos||++depth>32)return S_FALSE;
            if(!expected_rel_slash.empty())expected_rel_slash.push_back(L'/');
            expected_rel_slash+=text;
        }
        if(!depth)return S_FALSE;
        Handle rh{CreateFileW(root,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(rh.h==INVALID_HANDLE_VALUE||!identity(rh.h,root_volume,root_file)||!root_witness(rh.h,root_file,&binding))return S_FALSE;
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
                !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(meta)||
                !GetFileInformationByHandle(parent->h,&physical)||physical.dwVolumeSerialNumber!=root_volume||
                !root_witness(parent->h,root_file,&binding))return S_FALSE;
            const auto actual=final_name(parent->h);
            if(!same_path(std::filesystem::path(actual).parent_path().wstring(),parent_final)||
                !same_path(std::filesystem::path(actual).filename().wstring(),part.wstring()))return S_FALSE;
            const uint64_t parent_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
            ancestors.push_back(Ancestor{std::move(parent),parent_file,part.wstring()});parent_final=actual;
        }
        Handle ih{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(ih.h==INVALID_HANDLE_VALUE)return S_FALSE;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&tag,sizeof tag)||
            bool(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=bool(is_directory!=0)||
            !cloud_placeholder_or_plain_dir_tag(tag))return S_FALSE;
        auto properties=winrt::single_threaded_vector<StorageProviderItemProperty>();
        uint8_t prev_id=0;
        for(uint32_t k=0;k<count;++k){
            if(prop_ids[k]<=prev_id)return E_INVALIDARG;
            prev_id=prop_ids[k];
            StorageProviderItemProperty prop;
            if(!map_joint_property_entry(prop_ids[k],icon_ids[k],icons.module,prop))return E_INVALIDARG;
            // Included is an implicit display default. Semantic scope and
            // all original held-item qualification remain unchanged.
            if(prop_ids[k]!=1||icon_ids[k]!=202)properties.Append(prop);
        }
        auto verify=[&]{
            FILE_ATTRIBUTE_TAG_INFO live_tag{};
            if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&live_tag,sizeof live_tag)||
               bool(live_tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=bool(is_directory!=0)||
               !cloud_placeholder_or_plain_dir_tag(live_tag))return false;
            if(!identity(rh.h,root_volume,root_file)||!unlinked_item_identity(ih.h,volume,file,is_directory!=0)||root_volume!=volume||
                !root_witness(rh.h,root_file,&binding)||!root_witness(ih.h,root_file,&binding)||
                !joint_cf_item_qualified(ih.h,live_tag,root_file,file,is_directory!=0,expected_rel_slash,prop_ids[0],icon_ids[0])||
                !same_path(final_name(rh.h),root_final))return false;
            Handle reopened{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
            if(reopened.h==INVALID_HANDLE_VALUE||!unlinked_item_identity(reopened.h,volume,file,is_directory!=0))return false;
            auto last=root_final;
            for(auto const& parent:ancestors){
                FILE_ATTRIBUTE_TAG_INFO meta{};
                if(!GetFileInformationByHandleEx(parent.handle->h,FileAttributeTagInfo,&meta,sizeof meta)||
                   !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(meta)||
                   !identity(parent.handle->h,root_volume,parent.id)||!root_witness(parent.handle->h,root_file,&binding))return false;
                const auto actual=std::filesystem::path(final_name(parent.handle->h));
                if(!same_path(actual.parent_path().wstring(),last)||!same_path(actual.filename().wstring(),parent.leaf))return false;
                last=actual.wstring();
            }
            const auto leaf=std::filesystem::path(final_name(ih.h));
            return same_path(last,parent_final)&&same_path(leaf.parent_path().wstring(),last)&&
              same_path(leaf.filename().wstring(),ip.filename().wstring());
        };
        if(!verify())return S_FALSE;
        IStorageItem item=is_directory?
            StorageFolder::GetFolderFromPathAsync(shell_path(path)).get().as<IStorageItem>():
            StorageFile::GetFileFromPathAsync(shell_path(path)).get().as<IStorageItem>();
        if(!same_path(item.Path().c_str(),shell_path(path))||!verify())return S_FALSE;
        auto latest=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        cs_registration::Identity current{};if(!joint_registration(latest,root,current,true)||memcmp(&binding,&current,sizeof binding)!=0||!verify())return S_FALSE;
        attempted=true;
        StorageProviderItemProperties::SetAsync(item,properties).get();
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        notify_joint_property_update(path);
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        return S_OK;
    }catch(...){if(attempted)return HRESULT_FROM_WIN32(ERROR_RETRY);return static_cast<int32_t>(shell_exception_code());}
}
extern "C" int32_t cs_shell_test_register_joint_fixture(const wchar_t* root,const uint8_t* provider_guid,
    const uint8_t* winrt_context,uint32_t winrt_context_len,const uint8_t* cf_identity,uint32_t cf_identity_len,
    int32_t persist_registry_provider){
    try{
        wchar_t env[8]{};
        if(GetEnvironmentVariableW(L"CLOUDSYNC_EXPLORER_TEST",env,8)!=1||env[0]!=L'1')return E_ACCESSDENIED;
        if(!root||!*root||!provider_guid||!winrt_context||!winrt_context_len||!cf_identity||!cf_identity_len)return E_INVALIDARG;
        ScopeApartment apartment;
        const auto id=root_id(root);
        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        GUID raw_guid{};
        memcpy(&raw_guid,provider_guid,sizeof(GUID));
        StorageProviderSyncRootInfo info;
        info.Id(id);
        info.Path(folder);
        info.ProviderId(winrt::guid{raw_guid});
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
        info.Context(CryptographicBuffer::CreateFromByteArray(winrt::array_view<const uint8_t>(winrt_context,winrt_context+winrt_context_len)));
        for(auto const& def:joint_property_definitions){
            StorageProviderItemPropertyDefinition prop;
            prop.Id(def.id);prop.DisplayNameResource(def.name);
            info.StorageProviderItemPropertyDefinitions().Append(prop);
        }
        StorageProviderSyncRootManager::Register(info);
        if(persist_registry_provider){
            wchar_t guid_str[64]{};
            if(StringFromGUID2(raw_guid,guid_str,64)<=0)return E_FAIL;
            const auto key_path=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\"+id;
            HKEY hkey=nullptr;
            const auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,key_path.c_str(),0,KEY_SET_VALUE|KEY_WOW64_64KEY,&hkey);
            if(rc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(rc);
            struct CloseHKey{HKEY h;~CloseHKey(){if(h)RegCloseKey(h);}} close_key{hkey};
            const DWORD cb=static_cast<DWORD>((wcslen(guid_str)+1)*sizeof(wchar_t));
            const auto wc=RegSetValueExW(hkey,L"ProviderId",0,REG_SZ,reinterpret_cast<const BYTE*>(guid_str),cb);
            if(wc!=ERROR_SUCCESS)return HRESULT_FROM_WIN32(wc);
        }
        if(cf_identity_len!=winrt_context_len||memcmp(cf_identity,winrt_context,cf_identity_len)!=0){
            CF_SYNC_REGISTRATION reg{};
            reg.StructSize=sizeof(reg);
            reg.ProviderName=L"CloudSync";
            reg.ProviderVersion=L"0.1";
            reg.ProviderId=raw_guid;
            reg.SyncRootIdentity=cf_identity;
            reg.SyncRootIdentityLength=cf_identity_len;
            CF_SYNC_POLICIES pol{};
            pol.StructSize=sizeof(pol);
            pol.Hydration.Primary=CF_HYDRATION_POLICY_PROGRESSIVE;
            pol.Hydration.Modifier=CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED;
            pol.Population.Primary=CF_POPULATION_POLICY_ALWAYS_FULL;
            pol.InSync=CF_INSYNC_POLICY_TRACK_FILE_ALL;
            auto hr=CfRegisterSyncRoot(root,&reg,&pol,CF_REGISTER_FLAG_UPDATE);
            if(FAILED(hr))hr=CfRegisterSyncRoot(root,&reg,&pol,CF_REGISTER_FLAG_NONE);
            if(FAILED(hr)){
                try{StorageProviderSyncRootManager::Unregister(id);}catch(...){}
                return hr;
            }
        }
        return S_OK;
    }catch(...){return shell_exception_code();}
}
extern "C" int32_t cs_shell_test_unregister_joint_fixture(const wchar_t* root){
    try{
        wchar_t env[8]{};
        if(GetEnvironmentVariableW(L"CLOUDSYNC_EXPLORER_TEST",env,8)!=1||env[0]!=L'1')return E_ACCESSDENIED;
        if(!root||!*root)return E_INVALIDARG;
        ScopeApartment apartment;
        const auto id=root_id(root);
        try{StorageProviderSyncRootManager::Unregister(id);}catch(...){}
        const auto hr=CfUnregisterSyncRoot(root);
        if(FAILED(hr)&&hr!=HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)&&hr!=HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE))return hr;
        return S_OK;
    }catch(...){return shell_exception_code();}
}
