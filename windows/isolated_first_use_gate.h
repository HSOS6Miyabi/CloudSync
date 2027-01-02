#pragma once
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
#include <algorithm>
#ifndef CLOUDSYNC_TEST_DISPOSABLE_SID
#define CLOUDSYNC_TEST_DISPOSABLE_SID L""
#endif
namespace isolated_first_use {
namespace fs=std::filesystem;
struct Handle {HANDLE value=INVALID_HANDLE_VALUE;Handle()=default;~Handle(){if(value!=INVALID_HANDLE_VALUE&&value)CloseHandle(value);}Handle(Handle const&)=delete;Handle& operator=(Handle const&)=delete;};
inline Handle result_handle,trace_handle;
inline bool exact_args(std::vector<std::wstring> const& args){
    if(args.size()!=3||args[0]!=L"--profile")return false;
    std::wstring_view prefix;
    if(args[2]==L"--first-use-local-test")prefix=L"dot-first-use-test-review-only-";
    else if(args[2]==L"--first-use-restic-legacy-final-test")prefix=L"dot-first-use-test-restic-legacy-";
    else return false;
    if(!args[1].starts_with(prefix)||args[1].size()!=prefix.size()+32)return false;
    return std::all_of(args[1].begin()+prefix.size(),args[1].end(),[](wchar_t c){return(c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');});
}
inline bool verified_principal(){
    // Empty by default; exact SID must be configured only after independent operator verification of a disposable non-administrator user.
    std::wstring expected=CLOUDSYNC_TEST_DISPOSABLE_SID;if(expected.empty())return false;
    Handle token;HANDLE raw{};if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))return false;token.value=raw;
    DWORD bytes=0;GetTokenInformation(token.value,TokenUser,nullptr,0,&bytes);if(!bytes||bytes>65536)return false;
    std::vector<BYTE> storage(bytes);if(!GetTokenInformation(token.value,TokenUser,storage.data(),bytes,&bytes))return false;
    auto user=reinterpret_cast<TOKEN_USER const*>(storage.data());LPWSTR sid{};if(!ConvertSidToStringSidW(user->User.Sid,&sid))return false;
    bool same=expected==sid;LocalFree(sid);if(!same)return false;
    TOKEN_ELEVATION elevation{};if(!GetTokenInformation(token.value,TokenElevation,&elevation,sizeof elevation,&bytes)||elevation.TokenIsElevated)return false;
    TOKEN_ELEVATION_TYPE type{};if(!GetTokenInformation(token.value,TokenElevationType,&type,sizeof type,&bytes)||type!=TokenElevationTypeDefault)return false;
    BYTE admin[SECURITY_MAX_SID_SIZE]{};DWORD adminBytes=sizeof admin;BOOL membership=FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admin,&adminBytes)&&CheckTokenMembership(nullptr,admin,&membership)&&!membership;
}
inline fs::path known_folder(REFKNOWNFOLDERID id){PWSTR raw=nullptr;if(FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&raw))||!raw)return {};fs::path p(raw);CoTaskMemFree(raw);return p;}
inline fs::path environment_path(wchar_t const* name){wchar_t b[32768]{};auto n=GetEnvironmentVariableW(name,b,32768);return n&&n<32768?fs::path(std::wstring(b,n)):fs::path{};}
inline bool ordinary_directory(fs::path const& p){
    if(!p.is_absolute()||!p.has_root_name()||p.lexically_normal()!=p)return false;
    auto drive=p.root_name().wstring();if(drive.size()!=2||drive[1]!=L':'||GetDriveTypeW(p.root_path().c_str())!=DRIVE_FIXED)return false;
    for(auto current=p;!current.empty();){auto a=GetFileAttributesW(current.c_str());if(a==INVALID_FILE_ATTRIBUTES||(a&FILE_ATTRIBUTE_REPARSE_POINT)||!(a&FILE_ATTRIBUTE_DIRECTORY))return false;auto parent=current.parent_path();if(parent==current)break;current=parent;}
    return true;
}
inline bool equal_path(fs::path const& a,fs::path const& b){return _wcsicmp(a.c_str(),b.c_str())==0;}
inline bool absent_cloudsync_user_hive(){
    // Only after verifying the isolated principal and scratch path. Never inspect values, delete or reuse an existing profile.
    HKEY key{};auto rc=RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\CloudSync",0,KEY_READ,&key);if(rc==ERROR_SUCCESS)RegCloseKey(key);return rc==ERROR_FILE_NOT_FOUND;
}
inline bool open_new_output(Handle& h,fs::path const& path){h.value=CreateFileW(path.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);return h.value!=INVALID_HANDLE_VALUE;}
inline bool authorize(std::vector<std::wstring> const& args) noexcept{
    try{
        if(!exact_args(args)||!verified_principal())return false;
        auto profile=known_folder(FOLDERID_Profile),appdata=known_folder(FOLDERID_LocalAppData);
        if(!ordinary_directory(profile)||!ordinary_directory(appdata)||!equal_path(appdata,profile/L"AppData"/L"Local"))return false;
        auto scratch=appdata/L"CloudSyncFirstUseScratch"/args[1];
        if(!ordinary_directory(scratch)||!equal_path(environment_path(L"LOCALAPPDATA"),appdata)||!equal_path(environment_path(L"TEMP"),scratch)||!equal_path(environment_path(L"TMP"),scratch)||!equal_path(fs::temp_directory_path(),scratch))return false;
        if(!equal_path(environment_path(L"CLOUDSYNC_UI_TEST_RESULT"),scratch/L"result.txt")||!equal_path(environment_path(L"CLOUDSYNC_UI_TEST_TRACE"),scratch/L"trace.txt"))return false;
        if(fs::directory_iterator(scratch)!=fs::directory_iterator{}||!absent_cloudsync_user_hive())return false;
        // Exclusive creation with retained handles prevents later environment redirection or overwriting existing output.
        return open_new_output(result_handle,scratch/L"result.txt")&&open_new_output(trace_handle,scratch/L"trace.txt");
    }catch(...){return false;}
}
inline void write_line(Handle const& h,std::string const& line) noexcept{
    if(h.value==INVALID_HANDLE_VALUE||line.size()>65536)return;DWORD written=0;WriteFile(h.value,line.data(),static_cast<DWORD>(line.size()),&written,nullptr);constexpr char nl='\n';WriteFile(h.value,&nl,1,&written,nullptr);FlushFileBuffers(h.value);
}
inline void report(std::string const& value) noexcept{write_line(result_handle,value);}
inline void trace(std::string const& value) noexcept{write_line(trace_handle,value);}
}
