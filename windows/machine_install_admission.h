#pragma once
// Native installed-process admission. Portable copies outside the fixed machine
// image do not acquire the global lock or read its marker. No creation/repair.
#include <windows.h>
#include "modern_dialog.h"
#include <shlobj.h>
#include <aclapi.h>
#include <sddl.h>
#include <filesystem>
#include <string>
#include <vector>
#include <cstddef>
#pragma comment(lib,"uuid.lib")
namespace machine_install_admission {
namespace fs=std::filesystem;
enum class role { desktop, shell_host };
enum class outcome { portable, admitted, maintenance, invalid };
struct handle {
    HANDLE value=INVALID_HANDLE_VALUE;
    handle()=default;explicit handle(HANDLE h):value(h){}
    ~handle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    handle(handle const&)=delete;handle& operator=(handle const&)=delete;
};
struct known_folder {
    PWSTR value=nullptr;
    explicit known_folder(REFKNOWNFOLDERID id){if(FAILED(SHGetKnownFolderPath(id,KF_FLAG_DEFAULT,nullptr,&value)))value=nullptr;}
    ~known_folder(){if(value)CoTaskMemFree(value);}
};
inline bool ordinal_equal(std::wstring const& a,std::wstring const& b){
    if(a.size()>32767||b.size()>32767)return false;
    return CompareStringOrdinal(a.c_str(),static_cast<int>(a.size()),b.c_str(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
inline bool within(fs::path const& path,fs::path const& base){
    auto p=path.lexically_normal(),b=base.lexically_normal();auto i=p.begin();
    for(auto j=b.begin();j!=b.end();++j,++i)if(i==p.end()||!ordinal_equal(i->wstring(),j->wstring()))return false;
    return true;
}
inline bool same(fs::path const&a,fs::path const&b){std::error_code ec;return fs::equivalent(a,b,ec)&&!ec;}
inline bool ordinary_directory(fs::path const& path){
    handle h{CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    BY_HANDLE_FILE_INFORMATION i{};
    return h.value!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(h.value,&i)&&(i.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&!(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT);
}
inline bool qualify_acl(HANDLE object,DWORD userAllowed,DWORD userRequired,SE_OBJECT_TYPE type=SE_FILE_OBJECT,DWORD ownerRequired=FILE_ALL_ACCESS){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    auto result=GetSecurityInfo(object,type,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd);
    struct free_sd{PSECURITY_DESCRIPTOR p;~free_sd(){if(p)LocalFree(p);}} cleanup{sd};
    if(result||!owner||!dacl||!sd||!IsValidSid(owner)||(!IsWellKnownSid(owner,WinLocalSystemSid)&&!IsWellKnownSid(owner,WinBuiltinAdministratorsSid)))return false;
    SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision=0;
    if(!GetSecurityDescriptorControl(sd,&control,&revision)||!(control&SE_DACL_PROTECTED)||dacl->AceCount!=3)return false;
    bool system=false,admin=false,users=false;
    for(DWORD i=0;i<dacl->AceCount;++i){
        void* raw=nullptr;if(!GetAce(dacl,i,&raw)||!raw)return false;
        auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceSize<sizeof(ACCESS_ALLOWED_ACE))return false;
        auto sid=reinterpret_cast<PSID>(&ace->SidStart);
        if(!IsValidSid(sid)||offsetof(ACCESS_ALLOWED_ACE,SidStart)+GetLengthSid(sid)>ace->Header.AceSize)return false;
        if(IsWellKnownSid(sid,WinLocalSystemSid)){if(system||(ace->Header.AceFlags&INHERIT_ONLY_ACE)||(ace->Mask&ownerRequired)!=ownerRequired)return false;system=true;}
        else if(IsWellKnownSid(sid,WinBuiltinAdministratorsSid)){if(admin||(ace->Header.AceFlags&INHERIT_ONLY_ACE)||(ace->Mask&ownerRequired)!=ownerRequired)return false;admin=true;}
        else if(IsWellKnownSid(sid,WinBuiltinUsersSid)){if(users||ace->Header.AceFlags!=0||(ace->Mask&~userAllowed)||(ace->Mask&userRequired)!=userRequired)return false;users=true;}
        else return false;
    }
    return system&&admin&&users;
}
inline bool sid_equals_sddl(PSID sid,wchar_t const* sddl)noexcept{
    PSID target=nullptr;if(!ConvertStringSidToSidW(sddl,&target)||!target)return false;
    const bool match=EqualSid(sid,target)!=FALSE;LocalFree(target);return match;
}
inline bool is_trusted_installer_sid(PSID sid)noexcept{
    return sid_equals_sddl(sid,L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
}
inline bool qualify_program_files_sd(PSID owner,PACL dacl,DWORD userRequired,bool isDirectory)noexcept{
    if(!owner||!dacl||!IsValidSid(owner)||dacl->AceCount<3)return false;
    if(!IsWellKnownSid(owner,WinLocalSystemSid)&&!IsWellKnownSid(owner,WinBuiltinAdministratorsSid)&&!is_trusted_installer_sid(owner))return false;
    constexpr DWORD forbiddenWrite=FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|DELETE|FILE_DELETE_CHILD|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
    constexpr DWORD allowedReadExec=FILE_GENERIC_READ|FILE_GENERIC_EXECUTE|FILE_TRAVERSE|GENERIC_READ|GENERIC_EXECUTE|SYNCHRONIZE;
    constexpr DWORD privModifyMask=FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_GENERIC_EXECUTE|DELETE|SYNCHRONIZE;
    bool system=false,admin=false,users=false;
    for(DWORD i=0;i<dacl->AceCount;++i){
        void* raw=nullptr;if(!GetAce(dacl,i,&raw)||!raw)return false;
        auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceSize<sizeof(ACCESS_ALLOWED_ACE))return false;
        auto sid=reinterpret_cast<PSID>(&ace->SidStart);
        if(!IsValidSid(sid)||offsetof(ACCESS_ALLOWED_ACE,SidStart)+GetLengthSid(sid)>ace->Header.AceSize)return false;
        const bool inheritOnly=(ace->Header.AceFlags&INHERIT_ONLY_ACE)!=0;
        if(IsWellKnownSid(sid,WinLocalSystemSid)){if(!inheritOnly&&((ace->Mask&privModifyMask)==privModifyMask||(ace->Mask&GENERIC_ALL)))system=true;}
        else if(IsWellKnownSid(sid,WinBuiltinAdministratorsSid)){if(!inheritOnly&&((ace->Mask&privModifyMask)==privModifyMask||(ace->Mask&GENERIC_ALL)))admin=true;}
        else if(is_trusted_installer_sid(sid)){}
        else if(IsWellKnownSid(sid,WinCreatorOwnerSid)){if(!isDirectory||!inheritOnly)return false;}
        else if(IsWellKnownSid(sid,WinBuiltinUsersSid)||sid_equals_sddl(sid,L"S-1-15-2-1")||sid_equals_sddl(sid,L"S-1-15-2-2")){
            if((ace->Mask&forbiddenWrite)||(ace->Mask&~allowedReadExec))return false;
            if(IsWellKnownSid(sid,WinBuiltinUsersSid)&&!inheritOnly&&(ace->Mask&userRequired)==userRequired)users=true;
        }else return false;
    }
    return system&&admin&&users;
}
inline bool qualify_program_files_acl(HANDLE object,DWORD userRequired,bool isDirectory)noexcept{
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    auto result=GetSecurityInfo(object,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd);
    struct free_sd{PSECURITY_DESCRIPTOR p;~free_sd(){if(p)LocalFree(p);}} cleanup{sd};
    return !result&&sd&&qualify_program_files_sd(owner,dacl,userRequired,isDirectory);
}
inline bool qualify_program_files_directory(fs::path const& p)noexcept{
    handle h{CreateFileW(p.c_str(),FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if(h.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(h.value,&info)||!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
    return qualify_program_files_acl(h.value,FILE_LIST_DIRECTORY|FILE_TRAVERSE|FILE_READ_ATTRIBUTES|READ_CONTROL,true);
}
inline bool qualify_directory(fs::path const& p,bool allowChild){
    handle h{CreateFileW(p.c_str(),FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if(h.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(h.value,&info)||!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
    DWORD required=FILE_LIST_DIRECTORY|FILE_TRAVERSE|FILE_READ_ATTRIBUTES|READ_CONTROL;
    DWORD allowed=FILE_GENERIC_READ|FILE_TRAVERSE|(allowChild?FILE_ADD_SUBDIRECTORY:0);
    return qualify_acl(h.value,allowed,required|(allowChild?FILE_ADD_SUBDIRECTORY:0));
}
inline bool marker_matches(fs::path const& fixed){
    const wchar_t key[]=L"Software\\CloudSync\\MachineInstallV1";
    struct reg_key{HKEY h{};~reg_key(){if(h)RegCloseKey(h);}} marker;
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,key,0,KEY_READ|KEY_WOW64_64KEY,&marker.h)!=ERROR_SUCCESS)return false;
    if(!qualify_acl(marker.h,KEY_READ,KEY_READ,SE_REGISTRY_KEY,KEY_ALL_ACCESS))return false;
    DWORD bytes=0;
    if(RegGetValueW(marker.h,nullptr,L"InstallDirectory",RRF_RT_REG_SZ,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes>65536||bytes%sizeof(wchar_t))return false;
    std::vector<wchar_t> value(bytes/sizeof(wchar_t));
    if(RegGetValueW(marker.h,nullptr,L"InstallDirectory",RRF_RT_REG_SZ,nullptr,value.data(),&bytes)!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes%sizeof(wchar_t)||bytes/sizeof(wchar_t)>value.size()||value[bytes/sizeof(wchar_t)-1])return false;
    std::wstring installed(value.data(),bytes/sizeof(wchar_t)-1);
    return !installed.empty()&&installed.find(L'\0')==std::wstring::npos&&ordinary_directory(fs::path(installed))&&same(fixed,fs::path(installed));
}
inline bool generation_name(std::wstring const& name){
    if(name.size()!=64)return false;
    for(auto c:name)if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;
    return true;
}
class lease {
    handle lock_;
    fs::path installed_;
public:
    fs::path const& installed_root()const noexcept{return installed_;}
    void release()noexcept{if(lock_.value!=INVALID_HANDLE_VALUE){CloseHandle(lock_.value);lock_.value=INVALID_HANDLE_VALUE;}}
    outcome acquire(role image) noexcept {
        try{
            known_folder pf(FOLDERID_ProgramFiles);if(!pf.value||!*pf.value)return outcome::invalid;
            wchar_t module[32768]{};auto n=GetModuleFileNameW(nullptr,module,32768);if(!n||n>=32768)return outcome::invalid;
            auto raw=fs::path(std::wstring(module,n)).parent_path(),fixed=fs::path(pf.value)/L"CloudSync";
            std::error_code ec;auto physical=fs::canonical(raw,ec);if(ec)return outcome::invalid;
            auto physicalPF=fs::canonical(fs::path(pf.value),ec);if(ec)return outcome::invalid;
            auto expected=physicalPF/L"CloudSync";
            bool atMachine=within(raw,fixed)||within(physical,expected);
            auto attributes=GetFileAttributesW(fixed.c_str());
            if(attributes!=INVALID_FILE_ATTRIBUTES){
                for(auto ancestor=physical;!ancestor.empty();){if(same(ancestor,fixed)){atMachine=true;break;}auto parent=ancestor.parent_path();if(parent==ancestor)break;ancestor=parent;}
            }
            if(!atMachine)return outcome::portable;
            if(attributes==INVALID_FILE_ATTRIBUTES||!ordinary_directory(fixed))return outcome::invalid;
            bool direct=same(physical,fixed);
            bool generation=image==role::shell_host&&generation_name(physical.filename().wstring())&&ordinary_directory(physical)&&
                same(physical.parent_path().parent_path(),fixed)&&ordinal_equal(physical.parent_path().filename().wstring(),L"shell-generations")&&ordinary_directory(physical.parent_path());
            if(!direct&&!generation)return outcome::invalid;
            known_folder pd(FOLDERID_ProgramData);if(!pd.value||!*pd.value)return outcome::invalid;
            auto parent=fs::path(pd.value)/L"CloudSync",base=parent/L"MachineRegistrationV1";
            if(!qualify_directory(parent,false)||!qualify_directory(base,true))return outcome::invalid;
            bool locked=false;
            for(int attempt=0;attempt<25;++attempt){
                lock_.value=CreateFileW((base/L"admission.lock").c_str(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
                if(lock_.value==INVALID_HANDLE_VALUE){
                    if(GetLastError()==ERROR_SHARING_VIOLATION){
                        if(attempt+1<25){Sleep(200);continue;}
                        return outcome::maintenance;
                    }
                    return outcome::invalid;
                }
                BY_HANDLE_FILE_INFORMATION info{};
                if(!GetFileInformationByHandle(lock_.value,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||info.nNumberOfLinks!=1||info.nFileSizeHigh||info.nFileSizeLow)return outcome::invalid;
                if(!qualify_acl(lock_.value,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_GENERIC_READ|FILE_GENERIC_WRITE))return outcome::invalid;
                OVERLAPPED offset{};
                if(LockFileEx(lock_.value,LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&offset)){locked=true;break;}
                auto e=GetLastError();
                release();
                if(e==ERROR_LOCK_VIOLATION||e==ERROR_SHARING_VIOLATION){
                    if(attempt+1<25){Sleep(200);continue;}
                    return outcome::maintenance;
                }
                return outcome::invalid;
            }
            if(!locked)return outcome::maintenance;
            // Requalify protected parents and exact marker under the held shared lease.
            if(!qualify_directory(parent,false)||!qualify_directory(base,true)||!ordinary_directory(fixed)||!marker_matches(fixed))return outcome::invalid;
            installed_=fixed;return outcome::admitted;
        }catch(...){return outcome::invalid;}
    }
};
inline void explain(outcome state) noexcept{
    const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
    const bool maintaining=state==outcome::maintenance;
    const wchar_t* instruction=maintaining?
        (zh?L"CloudSync 正在维护":L"CloudSync is undergoing maintenance"):
        (zh?L"无法验证 CloudSync 的安装状态":L"The CloudSync installation could not be verified");
    const wchar_t* message=maintaining?
        (zh?L"正在安装、更新或卸载。请等待维护完成后重新打开。":L"Installation, update or removal is in progress. Wait for maintenance to finish, then reopen CloudSync."):
        (zh?L"请通过正式安装程序修复后重试。":L"Repair CloudSync using the official installer, then retry.");
    modern_dialog::alert(nullptr,L"CloudSync",instruction,message,modern_dialog::icon::warning);
}
}
