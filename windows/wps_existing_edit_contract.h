#pragma once
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace cloudsync::wps_existing_edit {
using Map=std::map<std::wstring,std::wstring>;
struct Scope {
    std::wstring mode,folders;
    bool operator==(Scope const&) const=default;
};
inline Scope scope(Map const& options){
    auto it=options.find(L"scope");
    auto mode=it==options.end()?std::wstring(L"drive"):it->second;
    if(mode!=L"drive"&&mode!=L"folders")throw std::runtime_error("Unsupported saved WPS scope; original configuration retained");
    if(mode==L"drive")return {std::move(mode),L""};
    auto folders=options.find(L"folders");
    if(folders==options.end()||folders->second.empty())throw std::runtime_error("Unsupported saved WPS folder selection; original configuration retained");
    return {std::move(mode),folders->second};
}
inline std::optional<std::wstring> cookie_reference(Map const& credentials){
    auto it=credentials.find(L"cookie");
    if(it==credentials.end())return {};
    return it->second;
}
inline bool controlled_option(std::wstring const& key){
    return key==L"scope"||key==L"folders"||key==L"delete_remote"||key==L"delete_local"||
        key==L"delete_remote_mode"||key==L"delete_local_mode"||key==L"cloud_files"||
        key==L"conflict_policy"||key==L"enable_rapid_upload"||key==L"cookie";
}
inline std::optional<std::wstring> option_value(Map const& options,std::wstring const& key){
    auto it=options.find(key);if(it==options.end())return {};return it->second;
}
inline bool has_advanced(Map const& options,Map const& credentials){
    for(auto const& [key,value]:options)if(!controlled_option(key))return true;
    for(auto const& [key,value]:credentials)if(key!=L"cookie")return true;
    return false;
}
inline bool unchanged_cookie_value(std::wstring const& opened,std::wstring const& verified,
                                    std::wstring const& entered,std::wstring const& current){
    return !opened.empty()&&opened==verified&&opened==entered&&opened==current;
}
struct Merge{Map options,credentials;};
inline Merge preserve(Map const& previous_options,Map const& previous_credentials,
    Map next_options,Map next_credentials,bool unchanged_signin){
    auto old_scope=scope(previous_options);
    auto new_scope=scope(next_options);
    auto old_conflict=previous_options.find(L"conflict_policy");
    // The two-state wizard cannot represent the SDK's local/remote/other
    // saved policy. Do not silently turn it into "copy" during a rapid edit.
    if(old_conflict!=previous_options.end()&&old_conflict->second!=L"copy"&&old_conflict->second!=L"latest")
        throw std::runtime_error("Saved WPS conflict policy is not represented in this editor; original configuration retained");
    if(has_advanced(previous_options,previous_credentials)&&(!unchanged_signin||old_scope!=new_scope))
        throw std::runtime_error("Advanced WPS settings require the original sign-in and folder selection; create a separate configuration for another scope");
    if(next_options.contains(L"cookie")||!next_credentials.contains(L"cookie")||next_credentials.at(L"cookie").empty())
        throw std::runtime_error("WPS saved configuration requires a credential reference");
    // The caller creates and validates the normal wizard-controlled fields.
    // Everything else is preserved as-is only within the original identity
    // and selection; the old inline cookie/reference never overrides the
    // normal saved credential publication.
    for(auto const& [key,value]:previous_options){
        if(!controlled_option(key)){
            if(next_options.contains(key))throw std::runtime_error("Conflicting WPS advanced option; original configuration retained");
            next_options.emplace(key,value);
        }
    }
    for(auto const& [key,value]:previous_credentials){
        if(key!=L"cookie"){
            if(next_credentials.contains(key))throw std::runtime_error("Conflicting WPS advanced credential reference; original configuration retained");
            next_credentials.emplace(key,value);
        }
    }
    return {std::move(next_options),std::move(next_credentials)};
}
}
