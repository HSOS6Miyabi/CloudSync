#pragma once
// This normal helper reads only its explicitly named existing local Managed
// profile and existing DPAPI cache. No generic launch/registry write/repair.
#include "managed_selection_settings_installed.h"
#include "managed_master_cache.h"
namespace managed_selection_settings_profile {
namespace tr=managed_workspace_picker::transport;namespace wire=managed_workspace_picker::wire;namespace fs=std::filesystem;
struct RegKey{HKEY value{};~RegKey(){if(value)RegCloseKey(value);}RegKey()=default;RegKey(RegKey const&)=delete;RegKey& operator=(RegKey const&)=delete;};
inline std::wstring key(std::wstring const& profile){if(!managed_master_cache::valid_profile(profile))throw std::runtime_error("invalid managed profile");return L"Software\\CloudSync\\Desktop\\Profiles\\"+profile;}
inline std::optional<std::wstring> read_record(HKEY h){DWORD bytes=0;if(RegGetValueW(h,nullptr,L"ManagedLocalManualV1",RRF_RT_REG_SZ,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes>131072||bytes%sizeof(wchar_t))return {};
    std::vector<wchar_t> raw(bytes/sizeof(wchar_t));if(RegGetValueW(h,nullptr,L"ManagedLocalManualV1",RRF_RT_REG_SZ,nullptr,raw.data(),&bytes)!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes%sizeof(wchar_t)||bytes/sizeof(wchar_t)>raw.size()||raw[bytes/sizeof(wchar_t)-1])return {};
    std::wstring result(raw.data(),bytes/sizeof(wchar_t)-1);if(result.empty()||result.find(L'\0')!=result.npos)return {};return result;}
struct Profile{
    std::wstring id,rawRecord,physicalToken;tr::Binding binding;std::shared_ptr<tr::ProfileLease> lease;
};
inline std::optional<Profile> observe(std::wstring const& profile){try{
    RegKey h;if(RegOpenKeyExW(HKEY_CURRENT_USER,key(profile).c_str(),0,KEY_QUERY_VALUE,&h.value)!=ERROR_SUCCESS)return {};auto raw=read_record(h.value);if(!raw)return {};
    auto j=wire::Json::Parse(winrt::hstring(*raw));wire::fields(j,12);if(j.GetNamedString(L"processor_family")!=L"cloudsync"||j.GetNamedString(L"profile")!=profile)return {};if(wire::number(j,L"schema",1)!=1||j.GetNamedString(L"mode")!=L"managed_local_manual_v1"||!wire::number(j,L"generation",managed_workspace_picker::max_generation))return {};
    auto compression=j.GetNamedString(L"compression");if(compression!=L"raw"&&compression!=L"gzip"&&compression!=L"zstd")return {};static_cast<void>(j.GetNamedBoolean(L"content_crypt"));
    tr::Binding b{wire::string(j,L"repository_id",64),fs::path(wire::string(j,L"workspace",32768)),fs::path(wire::string(j,L"repository",32768)),fs::path(wire::string(j,L"state",32768)),profile,fs::path(wire::string(j,L"storage",32768))};
    if(!managed_master_cache::valid_repository(b.repositoryId)||!tr::safe_absolute(b.workspace)||!tr::safe_absolute(b.repository)||!tr::safe_absolute(b.state)||!tr::safe_absolute(b.storage))return {};
    machine_install_admission::known_folder local(FOLDERID_LocalAppData);if(!local.value)return {};auto expected=fs::path(local.value)/L"CloudSync"/L"ManagedLocal"/profile;
    if(!machine_install_admission::same(expected,b.state.parent_path())||!b.state.filename().wstring().starts_with(L"state-"))return {};
    // Existing profile physical directories and profile.json are held through
    // the lifetime of this helper. Canonicalization cannot bridge a reparse:
    // first qualify the exact original directory ancestor chain, then keep it.
    auto originalLease=tr::lock_profile(b);if(!originalLease)return {};
    b.workspace=fs::canonical(b.workspace);b.repository=fs::canonical(b.repository);b.state=fs::canonical(b.state);
    auto canonicalLease=tr::lock_profile(b);if(!canonicalLease||!tr::same_held_file(originalLease->profile.value,canonicalLease->profile.value))return {};
    auto token=tr::profile_token(b);if(!token||read_record(h.value)!=raw)return {};
    auto lease=std::make_shared<tr::ProfileLease>(std::move(*canonicalLease));for(auto& entry:originalLease->ancestors)lease->ancestors.push_back(std::move(entry));
    return Profile{profile,std::move(*raw),std::move(*token),std::move(b),std::move(lease)};
}catch(...){return {};}}
inline std::optional<std::wstring> current_master(Profile const& profile,std::shared_ptr<managed_selection_settings_installed::Verified const> const& installed){try{
    if(!installed||!installed->recheck()||!profile.lease||tr::profile_token(profile.binding)!=std::optional<std::wstring>(profile.physicalToken)||!tr::same_named_file(profile.binding.state/L"profile.json",profile.lease->profile.value)||!tr::same_named_file(profile.binding.storage,profile.lease->storage.value))return {};
    RegKey h;if(RegOpenKeyExW(HKEY_CURRENT_USER,key(profile.id).c_str(),0,KEY_QUERY_VALUE,&h.value)!=ERROR_SUCCESS||read_record(h.value)!=std::optional<std::wstring>(profile.rawRecord))return {};
    DWORD bytes=0;if(RegGetValueW(h.value,nullptr,L"ManagedLocalMasterV1",RRF_RT_REG_BINARY,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||!bytes||bytes>131072)return {};
    std::vector<BYTE> encrypted(bytes);struct WipeBytes{std::vector<BYTE>& b;~WipeBytes(){if(!b.empty())SecureZeroMemory(b.data(),b.size());}} wipe{encrypted};
    auto expected=bytes;if(RegGetValueW(h.value,nullptr,L"ManagedLocalMasterV1",RRF_RT_REG_BINARY,nullptr,encrypted.data(),&bytes)!=ERROR_SUCCESS||bytes!=expected||read_record(h.value)!=std::optional<std::wstring>(profile.rawRecord))return {};
    auto master=managed_master_cache::unprotect(encrypted,profile.id,profile.binding.repositoryId);if(!master)return {};
    // Any exception or refusal after DPAPI succeeds wipes the plaintext.
    bool returning=false;struct ClearOnFailure{std::wstring& value;bool& success;~ClearOnFailure(){if(!success&&!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}} clear{*master,returning};
    if(!installed->recheck()||read_record(h.value)!=std::optional<std::wstring>(profile.rawRecord)||tr::profile_token(profile.binding)!=std::optional<std::wstring>(profile.physicalToken))return {};
    returning=true;
    // Return only to the exact authorized Host, which passes it transiently
    // to the independently held paired CLI and wipes its own local storage.
    return master;
}catch(...){return {};}}
}