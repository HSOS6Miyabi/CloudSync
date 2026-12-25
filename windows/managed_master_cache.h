#pragma once
#include <windows.h>
#include <wincrypt.h>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
namespace managed_master_cache {
inline bool valid_profile(std::wstring const& id){return !id.empty()&&id!=L"default"&&id.size()<=64&&id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")==std::wstring::npos;}
inline bool valid_repository(std::wstring const& id){return id.size()==64&&id.find_first_not_of(L"0123456789abcdef")==std::wstring::npos;}
inline std::wstring entropy(std::wstring const& profile,std::wstring const& repository){
    if(!valid_profile(profile)||!valid_repository(repository))throw std::runtime_error("Invalid managed repository binding");
    return L"CloudSync.Managed.Master.v1|"+profile+L"|"+repository;
}
struct Wipe{std::wstring& value;~Wipe(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}};
inline std::vector<BYTE> protect(std::wstring const& master,std::wstring const& profile,std::wstring const& repository){
    if(master.empty()||master.size()>1024||master.find(L'\0')!=std::wstring::npos)throw std::runtime_error("Invalid shared master key");
    auto bindingText=entropy(profile,repository);
    DATA_BLOB input{static_cast<DWORD>(master.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(const_cast<wchar_t*>(master.data()))},
        binding{static_cast<DWORD>(bindingText.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(bindingText.data())},output{};
    if(!CryptProtectData(&input,L"CloudSync managed local key",&binding,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output))throw std::runtime_error("Cannot protect the local shared master key");
    struct Free{BYTE* value;~Free(){if(value)LocalFree(value);}} free{output.pbData};
    return std::vector<BYTE>(output.pbData,output.pbData+output.cbData);
}
inline std::optional<std::wstring> unprotect(std::vector<BYTE>& encrypted,std::wstring const& profile,std::wstring const& repository){
    if(encrypted.empty()||encrypted.size()>131072||!valid_profile(profile)||!valid_repository(repository))return {};
    auto bindingText=entropy(profile,repository);
    DATA_BLOB input{static_cast<DWORD>(encrypted.size()),encrypted.data()},binding{static_cast<DWORD>(bindingText.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(bindingText.data())},output{};
    if(!CryptUnprotectData(&input,nullptr,&binding,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output))return {};
    struct Free{DATA_BLOB& value;~Free(){if(value.pbData){SecureZeroMemory(value.pbData,value.cbData);LocalFree(value.pbData);}}} free{output};
    if(!output.cbData||output.cbData%sizeof(wchar_t)||output.cbData/sizeof(wchar_t)>1024)return {};
    std::wstring value(reinterpret_cast<wchar_t*>(output.pbData),output.cbData/sizeof(wchar_t));
    if(value.empty()||value.find(L'\0')!=std::wstring::npos){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));return {};}
    return value;
}
}