// Detached source-only include for native/shell.cpp. Existing provider guid,
// root_id, shell_path, Handle and root helpers are reused in this TU.
// No registry writes or content I/O. Qualified installation is deliberately
// restricted to the exact default per-user install or qualified fixed machine generation.
#include <cfapi.h>
#include <cstring>
#include <cstddef>
#include <memory>
#include <winrt/Windows.Security.Cryptography.Core.h>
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
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart));DWORD read=0;
    if(!ReadFile(h,bytes.data(),static_cast<DWORD>(bytes.size()),&read,nullptr)||read!=bytes.size())return false;
    auto provider=winrt::Windows::Security::Cryptography::Core::HashAlgorithmProvider::OpenAlgorithm(L"SHA256");
    auto hash=CryptographicBuffer::EncodeToHexString(provider.HashData(CryptographicBuffer::CreateFromByteArray(winrt::array_view<const uint8_t>(bytes))));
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
    if(info.Id()!=root_id(root))return false;
    if(stage)*stage="folder object";
    if(!info.Path())return false;
    if(stage)*stage="folder path";
    if(!same_path(info.Path().Path().c_str(),shell_path(root)))return false;
    if(stage)*stage="context object";
    if(!info.Context())return false;
    winrt::com_array<uint8_t> context;
    if(stage)*stage="context read";
    CryptographicBuffer::CopyToByteArray(info.Context(),context);
    constexpr char own[]="CloudSync.Native";
    if(stage)*stage="context length";
    if(context.size()!=sizeof own)return false;
    if(stage)*stage="context contents";
    return memcmp(context.data(),own,sizeof own)==0;
}
// Some actual desktop WinRT registrations return GUID_NULL. This is not an
// absent provider and never permits an unknown/foreign nonnull provider.
// Only the independently positively proved lifecycle identity may compensate.
constexpr bool provider_identity_admitted(bool expected,bool missing,bool allow_alternate,bool exact_alternate) noexcept {
    return expected||(missing&&allow_alternate&&exact_alternate);
}
static_assert(provider_identity_admitted(true,false,false,false));
static_assert(provider_identity_admitted(false,true,true,true));
static_assert(!provider_identity_admitted(false,true,true,false));
static_assert(!provider_identity_admitted(false,true,false,true));
static_assert(!provider_identity_admitted(false,false,true,true));
bool root_witness(HANDLE h,uint64_t id);
bool same_property_definitions(StorageProviderSyncRootInfo const& a,StorageProviderSyncRootInfo const& b){
    auto ad=a.StorageProviderItemPropertyDefinitions(),bd=b.StorageProviderItemPropertyDefinitions();
    if(!ad||!bd||ad.Size()!=bd.Size()||ad.Size()==0||ad.Size()>6)return false;
    for(uint32_t i=0;i<ad.Size();++i){
        auto left=ad.GetAt(i),right=bd.GetAt(i);
        if(!left||!right||left.Id()!=right.Id()||left.DisplayNameResource()!=right.DisplayNameResource())return false;
    }
    return true;
}
bool same_owned_registration(StorageProviderSyncRootInfo const& info,const wchar_t* root,
    bool allow_alternate=false,const char** stage=nullptr){
    if(!matching_registration_fields(info,root,stage))return false;
    if(stage)*stage="provider ID";
    const auto current=info.ProviderId();
    if(provider_identity_admitted(current==provider,current==winrt::guid{},allow_alternate,false))return true;
    if(current!=winrt::guid{}||!allow_alternate)return false;
    // Alternate exact positive proof for the current SID's root. Retain the
    // physical CF root against replacement across both WinRT readbacks.
    auto id=root_id(root);
    if(stage)*stage="current SID registry mapping";
    if(!registry_root(id,root))return false;
    if(stage)*stage="held Cloud Filter root identity";
    Handle held{CreateFileW(root,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    BY_HANDLE_FILE_INFORMATION f{};
    if(held.h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(held.h,&f)||
        !(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return false;
    const uint64_t volume=f.dwVolumeSerialNumber;
    const uint64_t physical=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
    if(!volume||!physical||!root_witness(held.h,physical)||cs_root_owned(root)!=S_OK)return false;
    const auto provider_agrees=[](StorageProviderSyncRootInfo const& candidate){
        if(!candidate)return false;
        const auto p=candidate.ProviderId();return p==provider||p==winrt::guid{};
    };
    if(stage)*stage="symmetric WinRT root";
    auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
    auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
    auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
    if(!provider_agrees(by_folder)||!provider_agrees(by_id)||
       !matching_registration_fields(by_folder,root,nullptr)||!matching_registration_fields(by_id,root,nullptr))return false;
    if(stage)*stage="symmetric property schema";
    if(!same_property_definitions(info,by_folder)||!same_property_definitions(info,by_id))return false;
    if(stage)*stage="final current SID and held Cloud Filter identity";
    Handle reopen{CreateFileW(root,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    const bool exact=reopen.h!=INVALID_HANDLE_VALUE&&identity(held.h,volume,physical)&&
        identity(reopen.h,volume,physical)&&root_witness(held.h,physical)&&root_witness(reopen.h,physical)&&
        registry_root(id,root)&&cs_root_owned(root)==S_OK;
    return provider_identity_admitted(false,true,allow_alternate,exact);
}
bool same_lifecycle_registration(StorageProviderSyncRootInfo const& info,const wchar_t* root,const char** stage=nullptr){
    if(!matching_registration_fields(info,root,stage))return false;
    if(stage)*stage="provider ID";
    const auto current=info.ProviderId();
    if(current==provider)return true;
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
bool cloud_placeholder_or_plain_dir_tag(FILE_ATTRIBUTE_TAG_INFO const& tag){
    if(!(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return true;
    return (tag.ReparseTag&0xFFFF0000u)==0x90000000u;
}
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
bool item_witness(HANDLE h,uint64_t root_file,uint64_t id,const uint8_t* expected,uint32_t len,bool excluded,bool require_resolved=false){
    if(!expected||!len||len>4096)return false;
    std::vector<uint8_t> buffer(8192);DWORD used=0;
    auto hr=CfGetPlaceholderInfo(h,CF_PLACEHOLDER_INFO_STANDARD,buffer.data(),static_cast<DWORD>(buffer.size()),&used);
    constexpr size_t offset=offsetof(CF_PLACEHOLDER_STANDARD_INFO,FileIdentity);
    if(FAILED(hr)||used<offset||used>buffer.size())return false;
    auto* i=reinterpret_cast<CF_PLACEHOLDER_STANDARD_INFO*>(buffer.data());
    return uint64_t(i->SyncRootFileId.QuadPart)==root_file&&uint64_t(i->FileId.QuadPart)==id&&
       i->FileIdentityLength==len&&used-offset>=len&&memcmp(i->FileIdentity,expected,len)==0&&
       (i->PinState==CF_PIN_STATE_EXCLUDED)==excluded&&(!require_resolved||(i->InSyncState==CF_IN_SYNC_STATE_IN_SYNC&&i->ModifiedDataSize.QuadPart==0));
}
}
extern "C" int32_t cs_shell_selection_scope_qualified(const wchar_t* root){
    try{
        if(!root||!*root)return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!installed_scope_icons(icons))return S_FALSE;
        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        const char* stage=nullptr;
        if(!same_owned_registration(info,root,true,&stage)){
            std::fprintf(stderr,"CloudSync Explorer selection scope identity not qualified (%s)\n",stage?stage:"unknown");
            return S_FALSE;
        }
        return scope_definition(info)?S_OK:S_FALSE;
    }catch(...){return winrt::to_hresult();}
}
static int32_t publish_selection_scope_impl(const wchar_t* root,const wchar_t* path,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,const uint8_t* expected,uint32_t len,int32_t exclude,int32_t(*current)(void*),void* context,bool strict_handles){
    bool attempted=false;
    try{
        if(!root||!path||!current||(exclude!=0&&exclude!=1)||!current(context))return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!installed_scope_icons(icons))return S_FALSE;
        auto registered=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        if(!same_owned_registration(registered,root,true)||!scope_definition(registered))return S_FALSE;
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
        Handle rh{CreateFileW(root,FILE_READ_ATTRIBUTES|(strict_handles?FILE_LIST_DIRECTORY:0),FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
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
            parent->h=CreateFileW(cursor.c_str(),FILE_READ_ATTRIBUTES|(strict_handles?FILE_LIST_DIRECTORY:0),FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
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
        Handle ih{CreateFileW(path,FILE_READ_ATTRIBUTES|(strict_handles?FILE_READ_DATA:0),FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|(strict_handles?FILE_FLAG_OPEN_NO_RECALL:0),nullptr)};
        if(ih.h==INVALID_HANDLE_VALUE)return S_FALSE;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&tag,sizeof tag)||(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY))return S_FALSE;
        auto verify=[&]{
            if(strict_handles){BY_HANDLE_FILE_INFORMATION f{};if(!GetFileInformationByHandle(ih.h,&f)||f.nNumberOfLinks!=1)return false;}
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
        if(!same_owned_registration(latest,root,true)||!scope_definition(latest)||!verify())return S_FALSE;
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
    }catch(...){if(attempted)return HRESULT_FROM_WIN32(ERROR_RETRY);return static_cast<int32_t>(winrt::to_hresult());}
}
extern "C" int32_t cs_shell_publish_selection_scope(const wchar_t* root,const wchar_t* path,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,const uint8_t* expected,uint32_t len,int32_t exclude,int32_t(*current)(void*),void* context){
    return publish_selection_scope_impl(root,path,root_volume,root_file,volume,file,expected,len,exclude,current,context,false);
}
// Native producer uses real no-delete share handles and never reads file data.
extern "C" int32_t cs_shell_publish_native_selection_scope(const wchar_t* root,const wchar_t* path,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,const uint8_t* expected,uint32_t len,int32_t exclude,int32_t(*current)(void*),void* context){
    return publish_selection_scope_impl(root,path,root_volume,root_file,volume,file,expected,len,exclude,current,context,true);
}
extern "C" int32_t cs_shell_joint_schema_qualified(const wchar_t* root){
    try{
        if(!root||!*root)return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!joint_schema_icons(icons))return S_FALSE;
        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        const char* stage=nullptr;
        if(!same_owned_registration(info,root,true,&stage)){
            std::fprintf(stderr,"CloudSync Explorer joint scope identity not qualified (%s)\n",stage?stage:"unknown");
            return S_FALSE;
        }
        return joint_schema_definition(info)?S_OK:S_FALSE;
    }catch(...){return winrt::to_hresult();}
}
static int32_t publish_joint_vector_impl(const wchar_t* root,const wchar_t* path,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,int32_t is_directory,const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count,
    const uint8_t* expected=nullptr,uint32_t expected_len=0,int32_t expected_excluded=0,int32_t resolved_prior=0,
    int32_t(*current)(void*)=nullptr,void* context=nullptr,bool directory_checked=false){
    bool attempted=false;
    const bool checked=current!=nullptr;
    const auto current_ok=[&]{return !checked||current(context)==1;};
    try{
        if(!root||!path||(is_directory!=0&&is_directory!=1)||count==0||count>6||!prop_ids||!icon_ids)return E_INVALIDARG;
        if(directory_checked){
            if(!checked||!is_directory||expected||expected_len||expected_excluded||resolved_prior||
                prop_ids[0]!=1||icon_ids[0]!=202||!current_ok())return E_INVALIDARG;
        }else if(checked){
            constexpr char marker[]="CloudSync.Excluded";
            if(is_directory||!expected||!expected_len||expected_len>4096||
                (expected_excluded!=0&&expected_excluded!=1)||
                (expected_len==sizeof marker-1&&memcmp(expected,marker,sizeof marker-1)==0)||
                prop_ids[0]!=1||icon_ids[0]!=(expected_excluded?231:202)||!current_ok())return E_INVALIDARG;
        }
        if(resolved_prior&&(!checked||expected_excluded||(resolved_prior!=1&&resolved_prior!=2)))return E_INVALIDARG;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!joint_schema_icons(icons))return S_FALSE;
        if(resolved_prior&&!FindResourceW(icons.image.value,MAKEINTRESOURCEW(237),MAKEINTRESOURCEW(14)))return S_FALSE;
        auto registered=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        if(!same_owned_registration(registered,root,checked)||!joint_schema_definition(registered))return S_FALSE;
        const auto rp=std::filesystem::path(root),ip=std::filesystem::path(path);
        if(!rp.is_absolute()||!ip.is_absolute())return S_FALSE;
        const auto relative=ip.lexically_relative(rp);
        if(relative.empty()||relative.is_absolute())return S_FALSE;
        size_t depth=0;
        for(auto const& part:relative){
            const auto text=part.wstring();
            if(text.empty()||text==L"."||text==L".."||text.find(L':')!=std::wstring::npos||++depth>32)return S_FALSE;
        }
        if(!depth)return S_FALSE;
        Handle rh{CreateFileW(root,FILE_READ_ATTRIBUTES|(checked?FILE_LIST_DIRECTORY:0),FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(rh.h==INVALID_HANDLE_VALUE||!identity(rh.h,root_volume,root_file)||!root_witness(rh.h,root_file))return S_FALSE;
        struct Ancestor { std::unique_ptr<Handle> handle; uint64_t id; std::wstring leaf; };
        std::vector<Ancestor> ancestors;
        std::filesystem::path cursor=rp;const auto root_final=final_name(rh.h);auto parent_final=root_final;size_t i=0;
        for(auto const& part:relative){
            if(++i==depth)break;
            cursor/=part;
            std::unique_ptr<Handle> parent(new Handle{INVALID_HANDLE_VALUE});
            parent->h=CreateFileW(cursor.c_str(),FILE_READ_ATTRIBUTES|(checked?FILE_LIST_DIRECTORY:0),FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            FILE_ATTRIBUTE_TAG_INFO meta{};BY_HANDLE_FILE_INFORMATION physical{};
            if(parent->h==INVALID_HANDLE_VALUE||!GetFileInformationByHandleEx(parent->h,FileAttributeTagInfo,&meta,sizeof meta)||
                !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(meta)||
                !GetFileInformationByHandle(parent->h,&physical)||physical.dwVolumeSerialNumber!=root_volume||
                !root_witness(parent->h,root_file))return S_FALSE;
            const auto actual=final_name(parent->h);
            if(!same_path(std::filesystem::path(actual).parent_path().wstring(),parent_final)||
                !same_path(std::filesystem::path(actual).filename().wstring(),part.wstring()))return S_FALSE;
            const uint64_t parent_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
            ancestors.push_back(Ancestor{std::move(parent),parent_file,part.wstring()});parent_final=actual;
        }
        Handle ih{CreateFileW(path,FILE_READ_ATTRIBUTES|(checked?(directory_checked?FILE_LIST_DIRECTORY:FILE_READ_DATA):0),FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|(checked?FILE_FLAG_OPEN_NO_RECALL:0),nullptr)};
        if(ih.h==INVALID_HANDLE_VALUE)return S_FALSE;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&tag,sizeof tag)||
            bool(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=bool(is_directory!=0)||
            !cloud_placeholder_or_plain_dir_tag(tag))return S_FALSE;
        auto verify=[&]{
            if(!current_ok()||!identity(rh.h,root_volume,root_file)||!identity(ih.h,volume,file)||root_volume!=volume||
                !root_witness(rh.h,root_file)||!root_witness(ih.h,root_file)||!same_path(final_name(rh.h),root_final))return false;
            if(directory_checked){
                FILE_ATTRIBUTE_TAG_INFO directory{};
                if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&directory,sizeof directory)||
                    !(directory.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(directory.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
            }else if(checked){
                BY_HANDLE_FILE_INFORMATION f{};
                if(!GetFileInformationByHandle(ih.h,&f)||f.nNumberOfLinks!=1||
                    !item_witness(ih.h,root_file,file,expected,expected_len,expected_excluded!=0,resolved_prior!=0))return false;
            }
            auto last=root_final;
            for(auto const& parent:ancestors){
                FILE_ATTRIBUTE_TAG_INFO meta{};
                if(!GetFileInformationByHandleEx(parent.handle->h,FileAttributeTagInfo,&meta,sizeof meta)||
                   !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(meta)||
                   !identity(parent.handle->h,root_volume,parent.id)||!root_witness(parent.handle->h,root_file))return false;
                const auto actual=std::filesystem::path(final_name(parent.handle->h));
                if(!same_path(actual.parent_path().wstring(),last)||!same_path(actual.filename().wstring(),parent.leaf))return false;
                last=actual.wstring();
            }
            const auto leaf=std::filesystem::path(final_name(ih.h));
            return same_path(last,parent_final)&&same_path(leaf.parent_path().wstring(),last)&&
              same_path(leaf.filename().wstring(),ip.filename().wstring());
        };
        if(!verify())return S_FALSE;
        auto properties=winrt::single_threaded_vector<StorageProviderItemProperty>();
        uint8_t prev_id=0;bool resolved_written=false;
        for(uint32_t k=0;k<count;++k){
            if(prop_ids[k]<=prev_id||(directory_checked&&prop_ids[k]==2))return E_INVALIDARG;
            prev_id=prop_ids[k];
            StorageProviderItemProperty prop;
            if(prop_ids[k]==2&&icon_ids[k]==237){
                if(!resolved_prior)return E_INVALIDARG;
                prop.Id(2);prop.Value(L"Sync issue resolved / \u540C\u6B65\u95EE\u9898\u5DF2\u89E3\u51B3");
                prop.IconResource(icons.module+L",-237");resolved_written=true;
            }else{
                if(resolved_prior&&prop_ids[k]==2)return E_INVALIDARG;
                if(!map_joint_property_entry(prop_ids[k],icon_ids[k],icons.module,prop))return E_INVALIDARG;
            }
            properties.Append(prop);
        }
        if(resolved_prior&&!resolved_written)return E_INVALIDARG;
        IStorageItem item=is_directory?
            StorageFolder::GetFolderFromPathAsync(shell_path(path)).get().as<IStorageItem>():
            StorageFile::GetFileFromPathAsync(shell_path(path)).get().as<IStorageItem>();
        if(!same_path(item.Path().c_str(),shell_path(path))||!verify())return S_FALSE;
        auto latest=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
        if(!same_owned_registration(latest,root,checked)||!joint_schema_definition(latest)||!verify())return S_FALSE;
        attempted=true;
        StorageProviderItemProperties::SetAsync(item,properties).get();
        if(checked){
            auto after=StorageProviderSyncRootManager::GetSyncRootInformationForId(root_id(root));
            if(!same_owned_registration(after,root,true)||!joint_schema_definition(after))return HRESULT_FROM_WIN32(ERROR_RETRY);
        }
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        winrt::com_ptr<IShellItem2> shellItem;
        if(SUCCEEDED(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),shellItem.put_void()))&&shellItem){
            notify_property_update(shellItem.get(),path,false);
        }else{
            const auto display=shell_path(path);
            if(display.size()<MAX_PATH){
                SHChangeNotify(SHCNE_UPDATEITEM,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,display.c_str(),nullptr);
                cs_shell_record_notification(0);
            }
        }
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        return S_OK;
    }catch(...){if(attempted)return HRESULT_FROM_WIN32(ERROR_RETRY);return static_cast<int32_t>(winrt::to_hresult());}
}
extern "C" int32_t cs_shell_publish_joint_vector(const wchar_t* root,const wchar_t* path,uint64_t root_volume,uint64_t root_file,
    uint64_t volume,uint64_t file,int32_t is_directory,const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count){
    return publish_joint_vector_impl(root,path,root_volume,root_file,volume,file,is_directory,prop_ids,icon_ids,count);
}
// Ordinary remote-placeholder status publication. Caller owns the verified
// complete desired vector, exclusive root lifetime, current committed source
// and durable pre-dispatch receipt. For a resolved diagnostic the caller also
// proves the actual prior issue and successful same-object recovery; never
// infer it from a missing entry or the additional native in-sync evidence.
extern "C" int32_t cs_shell_publish_joint_vector_checked(const wchar_t* root,const wchar_t* path,
    uint64_t root_volume,uint64_t root_file,uint64_t volume,uint64_t file,const uint8_t* expected,uint32_t expected_len,
    int32_t expected_excluded,int32_t resolved_prior,const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count,
    int32_t(*current)(void*),void* context){
    if(!current)return E_INVALIDARG;
    return publish_joint_vector_impl(root,path,root_volume,root_file,volume,file,0,prop_ids,icon_ids,count,
        expected,expected_len,expected_excluded,resolved_prior,current,context);
}
// Narrow ordinary-directory path. The callback must retain the exact live
// root+directory handles and verify the committed directory receipt and the
// authorized complete vector, including durable pre-dispatch state. An ordinary
// directory without that receipt provides no raw placeholder identity.
extern "C" int32_t cs_shell_publish_joint_indexed_directory_checked(const wchar_t* root,const wchar_t* path,
    uint64_t root_volume,uint64_t root_file,uint64_t volume,uint64_t file,
    const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count,int32_t(*current)(void*),void* context){
    if(!current)return E_INVALIDARG;
    return publish_joint_vector_impl(root,path,root_volume,root_file,volume,file,1,prop_ids,icon_ids,count,
        nullptr,0,0,0,current,context,true);
}
// Native no-timestamp creation, preserving cs_create's existing semantics.
// The separate attempted flag is authoritative for whether the ordinary
// create was dispatched; no caller may retry a possibly attempted create.
#include <string_view>
namespace {
constexpr bool valid_joint_native_leaf(std::wstring_view leaf) noexcept {
    if(leaf.empty()||leaf.size()>255||leaf==L"."||leaf==L".."||leaf.back()==L'.'||leaf.back()==L' ')return false;
    for(wchar_t c:leaf)if(c<32||c==L'\\'||c==L'/'||c==L':'||c==L'*'||c==L'?'||c==L'"'||c==L'<'||c==L'>'||c==L'|')return false;
    return true;
}
static_assert(valid_joint_native_leaf(L"file.txt")&&!valid_joint_native_leaf(L"..")&&!valid_joint_native_leaf(L"a/b")&&!valid_joint_native_leaf(L"C:x"));
}
extern "C" int32_t cs_create(const wchar_t*,const wchar_t*,int64_t,const uint8_t*,uint32_t);
extern "C" int32_t cs_create_joint_genesis(const wchar_t* root,const wchar_t* dir,const wchar_t* name,
    int64_t size,const uint8_t* id,uint32_t len,uint64_t root_volume,uint64_t root_file,
    uint64_t expected_parent_file,int32_t(*current)(void*),void* context,uint64_t* out_item_volume,uint64_t* out_item_file,int32_t* genesis,int32_t* attempted){
    if(!out_item_volume||!out_item_file||!genesis||!attempted)return E_INVALIDARG;
    *out_item_volume=0;*out_item_file=0;*genesis=0;*attempted=0;
    if(!root||!*root||!dir||!*dir||!name||!id||!len||len>4096||size<0||!root_file||!expected_parent_file||
       !current||!valid_joint_native_leaf(std::wstring_view(name)))return E_INVALIDARG;
    bool dispatched=false;int32_t result=E_UNEXPECTED;
    try{
        if(current(context)!=1||cs_shell_joint_schema_qualified(root)!=S_OK)return E_ACCESSDENIED;
        const std::filesystem::path rp(root),dp(dir),target=dp/name;
        if(!rp.is_absolute()||!dp.is_absolute())return E_ACCESSDENIED;
        const auto relative=target.lexically_relative(rp);
        if(relative.empty()||relative.is_absolute())return E_ACCESSDENIED;
        size_t depth=0;
        for(auto const& part:relative){
            if(!valid_joint_native_leaf(part.wstring())||++depth>32)return E_ACCESSDENIED;
        }
        if(!depth)return E_ACCESSDENIED;
        Handle rh{CreateFileW(root,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(rh.h==INVALID_HANDLE_VALUE||!identity(rh.h,root_volume,root_file)||!root_witness(rh.h,root_file))return E_ACCESSDENIED;
        struct Ancestor{std::unique_ptr<Handle> handle;uint64_t file;std::wstring leaf;};
        std::vector<Ancestor> ancestors;
        const auto root_final=final_name(rh.h);auto parent_final=root_final;
        std::filesystem::path cursor=rp;size_t i=0;uint64_t parent_file=root_file;
        for(auto const& part:relative){
            if(++i==depth)break;
            cursor/=part;
            auto held=std::unique_ptr<Handle>(new Handle{INVALID_HANDLE_VALUE});
            held->h=CreateFileW(cursor.c_str(),FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            BY_HANDLE_FILE_INFORMATION f{};
            if(held->h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(held->h,&f)||
               !(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
               f.dwVolumeSerialNumber!=root_volume||!root_witness(held->h,root_file))return E_ACCESSDENIED;
            const auto actual=std::filesystem::path(final_name(held->h));
            if(!same_path(actual.parent_path().wstring(),parent_final)||!same_path(actual.filename().wstring(),part.wstring()))return E_ACCESSDENIED;
            parent_file=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
            ancestors.push_back(Ancestor{std::move(held),parent_file,part.wstring()});parent_final=actual.wstring();
        }
        if(parent_file!=expected_parent_file)return E_ACCESSDENIED;
        auto verify_parents=[&]{
            if(current(context)!=1||!identity(rh.h,root_volume,root_file)||!root_witness(rh.h,root_file)||
               !same_path(final_name(rh.h),root_final))return false;
            auto last=root_final;
            for(auto const& ancestor:ancestors){
                FILE_ATTRIBUTE_TAG_INFO tag{};
                if(!GetFileInformationByHandleEx(ancestor.handle->h,FileAttributeTagInfo,&tag,sizeof tag)||
                   !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
                   !identity(ancestor.handle->h,root_volume,ancestor.file)||!root_witness(ancestor.handle->h,root_file))return false;
                const auto actual=std::filesystem::path(final_name(ancestor.handle->h));
                if(!same_path(actual.parent_path().wstring(),last)||!same_path(actual.filename().wstring(),ancestor.leaf))return false;
                last=actual.wstring();
            }
            // Re-open the exact caller parent, without following a reparse leaf,
            // and compare its current physical object with the retained chain.
            Handle current_parent{CreateFileW(dir,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
            return current_parent.h!=INVALID_HANDLE_VALUE&&identity(current_parent.h,root_volume,expected_parent_file)&&
                root_witness(current_parent.h,root_file)&&same_path(final_name(current_parent.h),last)&&same_path(last,parent_final);
        };
        if(!verify_parents())return E_ACCESSDENIED;
        Handle absent{CreateFileW(target.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(absent.h!=INVALID_HANDLE_VALUE)return HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
        const DWORD missing=GetLastError();
        if(missing!=ERROR_FILE_NOT_FOUND)return HRESULT_FROM_WIN32(missing);
        if(!verify_parents())return E_ACCESSDENIED;
        // This is the existing one-placeholder create with MARK_IN_SYNC only;
        // no SUPERSEDE flag, no fallback to conversion, no automatic retry.
        dispatched=true;*attempted=1;result=cs_create(dir,name,size,id,len);
        if(result!=S_OK)return result;
        Handle ih{CreateFileW(target.c_str(),FILE_READ_ATTRIBUTES|FILE_READ_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL,nullptr)};
        BY_HANDLE_FILE_INFORMATION f{};
        if(ih.h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(ih.h,&f)||
           (f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||f.nNumberOfLinks!=1||f.dwVolumeSerialNumber!=root_volume)return result;
        const auto file=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
        const auto actual=std::filesystem::path(final_name(ih.h));
        const bool same_item=file!=0&&same_path(actual.parent_path().wstring(),parent_final)&&same_path(actual.filename().wstring(),name)&&
            identity(ih.h,root_volume,file)&&root_witness(ih.h,root_file)&&item_witness(ih.h,root_file,file,id,len,false);
        const bool parents=verify_parents();
        const bool qualified=parents&&same_item&&cs_shell_joint_schema_qualified(root)==S_OK&&verify_parents()&&
            item_witness(ih.h,root_file,file,id,len,false)&&current(context)==1;
        if(result==S_OK&&parents&&same_item&&qualified){
            *out_item_volume=root_volume;*out_item_file=file;*genesis=1;
        }
        return result;
    }catch(...){
        // A completed create remains completed; no evidence of new ownership.
        // An exception with unknown dispatch result must not be retried here.
        return dispatched?(result==S_OK?S_OK:E_UNEXPECTED):static_cast<int32_t>(winrt::to_hresult());
    }
}
