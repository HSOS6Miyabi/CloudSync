#pragma once
// Pure C++ settings contract shared by all native configuration editors and
// the standalone cloud-drive JSON parser/serializer; no WinUI dependencies.
#include <array>
#include <cstddef>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>

namespace connection_security_ui {
inline constexpr std::array<wchar_t const*,4> keys{
    L"ignore_tls_certificate_errors",L"follow_redirects",
    L"allow_cross_domain_redirects",L"allow_credential_forwarding"
};
enum class Transport { Http, Ssh, Ftps, NoTls };
using Options=std::map<std::wstring,std::wstring>;
struct Settings {
    // Order matches keys, automation IDs, and the typed backend default.
    std::array<bool,4> flags{false,true,false,false};
    bool operator==(Settings const&) const=default;
};
inline bool supported(Transport transport,std::size_t i){
    return transport==Transport::Http||(i==0&&
        (transport==Transport::Ssh||transport==Transport::Ftps));
}
inline Settings from_options(Options const& options){
    Settings result;
    for(std::size_t i=0;i<keys.size();++i){
        if(auto it=options.find(keys[i]);it!=options.end()){
            if(it->second!=L"true"&&it->second!=L"false")
                throw std::runtime_error("Connection security options must be true or false");
            result.flags[i]=it->second==L"true";
        }
    }
    return result;
}
inline void reject_credentials(Options const& credentials){
    for(auto key:keys)if(credentials.contains(key))
        throw std::runtime_error("Connection security options cannot be environment credential references");
}
inline void write_options(Options& options,Settings const& settings,Transport transport){
    for(std::size_t i=0;i<keys.size();++i)
        if(supported(transport,i))options[keys[i]]=settings.flags[i]?L"true":L"false";
}
inline bool is_option(std::wstring_view key){
    for(auto candidate:keys)if(key==candidate)return true;
    return false;
}
// Native client and detach both expose the same four explicit Clap bool
// arguments; derive their spelling from the single canonical option list.
inline std::wstring native_cli_arguments(Settings const& settings){
    std::wstring result;
    for(std::size_t i=0;i<keys.size();++i){
        result+=L" --";
        for(wchar_t ch:std::wstring_view(keys[i]))result+=ch==L'_'?L'-':ch;
        result+=settings.flags[i]?L"=true":L"=false";
    }
    return result;
}
} // namespace connection_security_ui
