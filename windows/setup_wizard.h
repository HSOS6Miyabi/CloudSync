// General setup wizard: mode-neutral state, validation, first-run decisions
// and safety explanations. Kept free of WinUI types so the smoke test can
// exercise the same rules the dialog uses without laying out a window.
//
// Secrets (server token, Restic password, storage credentials) are never part
// of a display summary. Validation helpers only return messages; they never
// echo token or password contents.
#pragma once
#include "folder_path_input.h"
#include "processor_family_ui.h"
#include "wizard_footer_layout.h"
#include "wizard_close_gate.h"
#include "direct_deletion_notice.h"
#include "cloud_drive_config_ui.h"
#include <atomic>
#include <cstddef>
#include <cwctype>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#ifndef CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST
#include <shellapi.h>
#include <winhttp.h>
#include "connection_security_winhttp.h"
#include "theme_brushes.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <winrt/Windows.System.h>
#endif

namespace setup_ui {
namespace fs=std::filesystem;
// Match the agent's WPS option grammar; missing retains legacy off.
inline bool wps_bool_space(wchar_t c) noexcept {
    return (c>=0x0009&&c<=0x000d)||c==0x0020||c==0x0085||c==0x00a0||
        c==0x1680||(c>=0x2000&&c<=0x200a)||c==0x2028||c==0x2029||
        c==0x202f||c==0x205f||c==0x3000;
}
inline std::optional<bool> wps_cloud_option(std::wstring_view value) {
    while(!value.empty()&&wps_bool_space(value.front()))value.remove_prefix(1);
    while(!value.empty()&&wps_bool_space(value.back()))value.remove_suffix(1);
    std::wstring normalized(value);
    for(auto& c:normalized)if(c>=L'A'&&c<=L'Z')c=wchar_t(c+L'a'-L'A');
    if(normalized==L"true"||normalized==L"1"||normalized==L"yes"||normalized==L"on")return true;
    if(normalized==L"false"||normalized==L"0"||normalized==L"no"||normalized==L"off")return false;
    return {};
}
template<class Options>
inline std::optional<bool> wps_cloud_config(Options const& options) {
    auto it=options.find(L"cloud_files");
    return it==options.end()?std::optional<bool>(false):wps_cloud_option(it->second);
}


// Card order is the user-facing order. It is deliberately different from the
// historical Settings mode index (Restic is 2 there and WPS 365 is 3).
// Read status must be supplied by the typed registry boundary, never by a
// generic fallback. Confirmed missing preserves the original default.
enum class PersistedModeRead { Missing, Present, Unreadable };
// Cloud Drive providers (Google Drive = 5, OneDrive = 6). Registry value 4
// remains unsupported.
constexpr int google_drive_mode=5;
constexpr int google_drive_combo_index=4;
constexpr int onedrive_mode=6;
constexpr int onedrive_combo_index=5;
constexpr int settings_combo_index(int mode) noexcept {
    if(mode==onedrive_mode)return onedrive_combo_index;
    return mode==google_drive_mode?google_drive_combo_index:mode;
}
constexpr int mode_for_combo(int index) noexcept {
    if(index==onedrive_combo_index)return onedrive_mode;
    return index==google_drive_combo_index?google_drive_mode:index;
}
constexpr std::optional<int> checked_persisted_mode(PersistedModeRead state,std::wstring_view raw={}) noexcept {
    if(state==PersistedModeRead::Missing)return 0;
    if(state!=PersistedModeRead::Present)return std::nullopt;
    if(raw==L"5")return google_drive_mode;
    if(raw==L"6")return onedrive_mode;
    if(raw.size()!=1||raw[0]<L'0'||raw[0]>L'3')return std::nullopt;
    return int(raw[0]-L'0');
}
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"4"));
static_assert(checked_persisted_mode(PersistedModeRead::Present,L"5")==google_drive_mode);
static_assert(mode_for_combo(settings_combo_index(google_drive_mode))==google_drive_mode);
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"05"));
static_assert(checked_persisted_mode(PersistedModeRead::Present,L"6")==onedrive_mode);
static_assert(mode_for_combo(settings_combo_index(onedrive_mode))==onedrive_mode);
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"06"));
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"7"));
#ifdef CLOUDSYNC_FIRST_USE_TESTS
static_assert(checked_persisted_mode(PersistedModeRead::Missing)==0);
static_assert(!checked_persisted_mode(PersistedModeRead::Unreadable));
static_assert(checked_persisted_mode(PersistedModeRead::Present,L"0")==0);
static_assert(checked_persisted_mode(PersistedModeRead::Present,L"1")==1);
static_assert(checked_persisted_mode(PersistedModeRead::Present,L"2")==2);
static_assert(checked_persisted_mode(PersistedModeRead::Present,L"3")==3);
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L""));
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"-1"));
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"1extra"));
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"ordinary-local"));
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L" 0"));
static_assert(!checked_persisted_mode(PersistedModeRead::Present,L"00"));
#endif
enum class Mode { Server=0, Direct=1, Wps=2, Restic=3, GoogleDrive=4, OneDrive=5 };
enum class Step { Welcome=0, Family=1, Configure=2, Encryption=3, Folder=4, Safety=5, Review=6, Result=7 };
// Preserve mode_count = 4 for the primary 2x2 grid (mode_card(0..3), mode_button(0..3));
// Google Drive & OneDrive live in the dedicated Cloud Drives section below them.
constexpr int mode_count=4;
constexpr int last_form_step=static_cast<int>(Step::Review);
constexpr int wizard_step_count=7; // Welcome..Review, family/encryption independent
constexpr bool is_cloud_drive_mode(Mode mode) noexcept {
    return mode==Mode::GoogleDrive||mode==Mode::OneDrive;
}

enum class ConfigIntent { CreateNew=0, ImportExisting=1 };
enum class CloudDriveAppChoice { OfficialApp=0, CustomApp=1 };

constexpr ConfigIntent default_config_intent(std::wstring_view storage_config) noexcept {
    for(wchar_t c:storage_config){
        if(!wps_bool_space(c))return ConfigIntent::ImportExisting;
    }
    return ConfigIntent::CreateNew;
}

inline int settings_mode_index(Mode mode);
inline CloudDriveAppChoice default_cloud_drive_app_choice(Mode mode) noexcept {
    return cloud_drive_config_ui::has_official_app(settings_mode_index(mode))
        ? CloudDriveAppChoice::OfficialApp
        : CloudDriveAppChoice::CustomApp;
}

inline int settings_mode_index(Mode mode){
    switch(mode){
        case Mode::Direct:return 1;
        case Mode::Restic:return 2;
        case Mode::Wps:return 3;
        case Mode::GoogleDrive:return google_drive_mode;
        case Mode::OneDrive:return onedrive_mode;
        default:return 0;
    }
}
inline Mode mode_from_settings_index(int index){
    switch(index){
        case 1:return Mode::Direct;
        case 2:return Mode::Restic;
        case 3:return Mode::Wps;
        case google_drive_mode:return Mode::GoogleDrive;
        case onedrive_mode:return Mode::OneDrive;
        default:return Mode::Server;
    }
}
inline wchar_t const* mode_key(Mode mode){
    switch(mode){
        case Mode::Direct:return L"direct";
        case Mode::Wps:return L"wps";
        case Mode::Restic:return L"restic";
        case Mode::GoogleDrive:return L"google-drive";
        case Mode::OneDrive:return L"onedrive";
        default:return L"server";
    }
}
inline Mode mode_from_key(std::wstring_view key){
    if(key==L"direct")return Mode::Direct;
    if(key==L"wps")return Mode::Wps;
    if(key==L"restic")return Mode::Restic;
    if(key==L"google-drive")return Mode::GoogleDrive;
    if(key==L"onedrive")return Mode::OneDrive;
    return Mode::Server;
}
inline wchar_t const* mode_title(Mode mode){
    switch(mode){
        case Mode::Direct:return L"Direct storage";
        case Mode::Wps:return L"WPS 365";
        case Mode::Restic:return L"Restic (advanced)";
        case Mode::GoogleDrive:return L"Google Drive";
        case Mode::OneDrive:return L"Microsoft OneDrive (Personal & Business)";
        default:return L"CloudSync Server";
    }
}
inline wchar_t const* mode_card_description(Mode mode){
    switch(mode){
        case Mode::Direct:return L"One workspace mirrors local files to local storage, S3, WebDAV, FTP, FTPS or SFTP. This is one-way, not multi-device sync.";
        case Mode::Wps:return L"Sync with your WPS 365 cloud drive. Guided WPS sign-in opens in CloudSync and stays in charge of the WPS cookie.";
        case Mode::Restic:return L"Advanced: attach an existing encrypted Restic repository as a versioned, snapshot-backed workspace.";
        case Mode::GoogleDrive:return L"Two-way ordinary-file sync with Google Drive using OAuth credentials referenced by environment variable name. Deletion propagation stays off.";
        case Mode::OneDrive:return L"Two-way ordinary-file sync with Microsoft OneDrive (Personal & Business) using OAuth credentials referenced by environment variable name. Deletion propagation stays off.";
        default:return L"Sync a local folder with a CloudSync server that you or your team run. Best when you already have a server address and access token.";
    }
}
inline wchar_t const* mode_card_glyph(Mode mode){
    switch(mode){
        case Mode::Direct:return L"\uE7F4";      // storage/drive
        case Mode::Wps:return L"\uE8A5";         // cloud document
        case Mode::Restic:return L"\uE81C";      // history
        case Mode::GoogleDrive:return L"\uE753"; // cloud
        case Mode::OneDrive:return L"\uE753";    // cloud
        default:return L"\uE968";                // server
    }
}
inline wchar_t const* step_title(Step step){
    switch(step){
        case Step::Welcome:return L"Setup wizard";
        case Step::Family:return L"Preprocessor family";
        case Step::Configure:return L"Connect";
        case Step::Encryption:return L"Encryption";
        case Step::Folder:return L"Local folder";
        case Step::Safety:return L"Safety";
        case Step::Review:return L"Review and connect";
        default:return L"You're all set";
    }
}

// First-run policy: only auto-open while the user has never completed/skipped
// the wizard AND there is no existing usable configuration. Configured users
// are never nagged by an upgrade.
inline bool should_auto_open(std::wstring const& completed,std::wstring const& skipped,bool configured){
    return completed.empty()&&skipped.empty()&&!configured;
}
// Cancel keeps the flags as they were (so an unfinished first run may ask
// again next launch); Skip records dismissal; a completed setup records
// success and clears a previous dismissal.
inline bool flag_after_skip(bool current_completed){return current_completed;}
inline wchar_t const* completed_after_connect(){return L"1";}

inline std::wstring trim_copy(std::wstring value){
    size_t first=0,last=value.size();
    while(first<last&&iswspace(value[first]))++first;
    while(last>first&&iswspace(value[last-1]))--last;
    return value.substr(first,last-first);
}
inline bool starts_with_ci(std::wstring const& value,std::wstring_view prefix){
    if(value.size()<prefix.size())return false;
    for(size_t i=0;i<prefix.size();++i)
        if(towlower(value[i])!=towlower(prefix[i]))return false;
    return true;
}
inline std::wstring lower_copy(std::wstring value){
    for(auto& ch:value)ch=static_cast<wchar_t>(towlower(ch));
    return value;
}
// Trailing slashes are cosmetic for the client (it appends /v1/... itself);
// removing them keeps the test probe and the agent on the same endpoint.
inline std::wstring normalize_server_url(std::wstring const& raw){
    auto value=trim_copy(raw);
    while(value.size()>1&&value.back()==L'/')value.pop_back();
    return value;
}
inline std::wstring server_url_problem(std::wstring const& raw){
    auto value=normalize_server_url(raw);
    if(value.empty())return L"Enter the address of your CloudSync server, for example https://sync.example.com.";
    if(value.size()>2048)return L"The server URL is too long (maximum 2048 characters).";
    const bool https=starts_with_ci(value,L"https://"),http=starts_with_ci(value,L"http://");
    if(!https&&!http)return L"The server URL must start with https:// or http://.";
    auto rest=value.substr(https?8:7);
    if(rest.empty())return L"Enter a server host name, for example sync.example.com.";
    for(wchar_t ch:rest){if(ch<=0x20||ch==0x7f)return L"The server URL cannot contain spaces or control characters.";}
    if(rest.find(L'@')!=std::wstring::npos)return L"Do not include a user name or password in the server URL. Enter the access token separately.";
    if(rest.find(L'?')!=std::wstring::npos||rest.find(L'#')!=std::wstring::npos)return L"Use the server base URL without a query string or fragment.";
    auto slash=rest.find(L'/');
    auto authority=rest.substr(0,slash);
    if(authority.empty())return L"Enter a server host name, for example sync.example.com.";
    auto colon=authority.rfind(L':');
    auto valid_port=[](std::wstring const& digits){
        if(digits.empty()||digits.size()>5)return false;
        unsigned long port=0;
        for(wchar_t ch:digits){if(ch<L'0'||ch>L'9')return false;port=port*10+static_cast<unsigned long>(ch-L'0');}
        return port>=1&&port<=65535;
    };
    if(authority.starts_with(L"[")){
        auto close=authority.find(L']');
        if(close==std::wstring::npos||close==1)return L"Enter a valid IPv6 address in square brackets.";
        auto tail=authority.substr(close+1);
        if(!tail.empty()&&(tail[0]!=L':'||!valid_port(tail.substr(1))))
            return L"Enter a valid port number from 1 to 65535 after the IPv6 address.";
    }else{
        if(colon!=std::wstring::npos){
            auto host=authority.substr(0,colon);
            if(host.empty())return L"Enter a server host name before the port number.";
            if(!valid_port(authority.substr(colon+1)))return L"Enter a valid port number from 1 to 65535.";
            authority=host;
        }
        for(wchar_t ch:authority){
            if(ch==L'['||ch==L']'||ch==L'\\'||ch==L'<'||ch==L'>'||ch==L'"')
                return L"The server host name contains characters that are not valid in a URL.";
        }
        if(authority.find(L"..")!=std::wstring::npos)return L"Enter a valid server host name.";
        if(authority.front()==L'.'||authority.back()==L'.')return L"Enter a valid server host name.";
    }
    return {};
}
struct ParsedServerUrl{
    bool valid=false;
    bool https=false;
    std::wstring host,basePath;
    unsigned short port=0;
};
inline ParsedServerUrl parse_server_url(std::wstring const& raw){
    ParsedServerUrl result;
    auto value=normalize_server_url(raw);
    if(!server_url_problem(value).empty())return result;
    result.https=starts_with_ci(value,L"https://");
    auto rest=value.substr(result.https?8:7);
    auto slash=rest.find(L'/');
    auto authority=rest.substr(0,slash);
    result.basePath=slash==std::wstring::npos?std::wstring{}:rest.substr(slash);
    if(authority.starts_with(L"[")){
        auto close=authority.find(L']');
        result.host=authority.substr(1,close-1);
        auto tail=authority.substr(close+1);
        result.port=tail.empty()?(result.https?443:80):static_cast<unsigned short>(std::stoul(tail.substr(1)));
    }else{
        auto colon=authority.rfind(L':');
        if(colon!=std::wstring::npos){
            result.host=authority.substr(0,colon);
            result.port=static_cast<unsigned short>(std::stoul(authority.substr(colon+1)));
        }else{
            result.host=authority;
            result.port=result.https?443:80;
        }
    }
    result.valid=true;
    return result;
}
inline std::wstring token_problem(std::wstring const& raw){
    auto value=trim_copy(raw);
    if(value.empty())return L"Enter the server access token.";
    if(value.size()<16)return L"The access token must be at least 16 characters. Check that you copied the whole token.";
    if(value.size()>65536)return L"The access token is too long (maximum 64 KiB).";
    for(wchar_t ch:value){if(ch<0x20||ch==0x7f)return L"The access token contains control characters. Copy the token again.";}
    return {};
}
inline std::wstring restic_password_problem(std::wstring const& password){
    if(password.empty())return L"Enter the Restic repository password.";
    if(password.size()>4096)return L"The Restic repository password is too long.";
    return {};
}
inline std::wstring restic_label_problem(std::wstring const& raw){
    auto value=trim_copy(raw);
    if(value.empty())return L"Enter a workspace label for this repository, such as Documents.";
    if(value.size()>64)return L"Use a workspace label of 64 characters or fewer.";
    for(wchar_t ch:value){if(ch<0x20||ch==0x7f)return L"The workspace label contains control characters.";}
    return {};
}
inline std::wstring normalized_path_key(std::wstring value){
    for(auto& ch:value)if(ch==L'/')ch=L'\\';
    while(value.size()>3&&value.back()==L'\\')value.pop_back();
    value=lower_copy(std::move(value));
    return value;
}
// Case-insensitive containment used for the "index outside the sync folder"
// check. Both inputs should be absolute; callers canonicalize when possible.
inline bool path_within(std::wstring const& child,std::wstring const& parent){
    auto c=normalized_path_key(child),p=normalized_path_key(parent);
    if(p.empty()||c.size()<p.size())return false;
    if(c.compare(0,p.size(),p)!=0)return false;
    if(c.size()==p.size())return true;
    if(p.back()==L'\\')return true;
    return c[p.size()]==L'\\';
}

// New workspaces use the backend's one reserved, hidden ownership-marked
// index directory. Existing explicit external indexes remain unchanged.
inline std::wstring default_index_directory(std::wstring const& folder){
    auto local=trim_copy(folder);if(local.empty())return {};
    return (fs::path(local)/L".cloudsync-work"/L"index").lexically_normal().wstring();
}
inline bool default_index_selected(std::wstring const& folder,std::wstring const& state){
    if(trim_copy(state).empty())return true;
    return !trim_copy(folder).empty()&&normalized_path_key(fs::path(trim_copy(state)).lexically_normal().wstring())==
        normalized_path_key(default_index_directory(folder));
}
inline bool exact_internal_index_path(std::wstring const& folder,std::wstring const& state){
    try{
        auto root=fs::canonical(fs::path(trim_copy(folder)));
        auto path=fs::absolute(fs::path(trim_copy(state)));
        if(normalized_path_key(path.filename().wstring())!=L"index"||
            normalized_path_key(path.parent_path().filename().wstring())!=L".cloudsync-work")return false;
        return normalized_path_key(fs::canonical(path.parent_path().parent_path()).wstring())==normalized_path_key(root.wstring());
    }catch(...){return false;}
}
inline bool safe_internal_index_directories(std::wstring const& folder){
    try{
        auto work=fs::canonical(fs::path(trim_copy(folder)))/L".cloudsync-work";
        auto safe=[](fs::path const& p){
            auto attributes=GetFileAttributesW(p.c_str());
            if(attributes==INVALID_FILE_ATTRIBUTES){auto error=GetLastError();return error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND;}
            return (attributes&FILE_ATTRIBUTE_DIRECTORY)!=0&&(attributes&FILE_ATTRIBUTE_REPARSE_POINT)==0;
        };
        return safe(work)&&safe(work/L"index");
    }catch(...){return false;}
}
struct Values{
    bool mode_chosen=false;
    Mode mode=Mode::Server;
    Mode driver_mode=Mode::Server;
    std::optional<processor_family_ui::Family> processor_family=processor_family_ui::Family::CloudSync;
    bool cloudsync_encrypt=false,restic_initialize=false,cloudsync_existing=false;
    bool policy_sync_enabled=false;
    std::wstring policy_sync_meta_path;
    std::wstring server_url,token;
    std::wstring storage_config,restic_password,restic_label,restic_confirm,cloudsync_password,cloudsync_confirm;
    std::wstring local_folder,state_folder;
};
inline std::wstring normalize_remote_policy_path(std::wstring_view raw){
    auto path=trim_copy(std::wstring(raw));
    for(auto& c:path)if(c==L'\\')c=L'/';
    return path;
}
inline std::wstring policy_sync_meta_path_problem(std::wstring_view raw){
    auto norm=normalize_remote_policy_path(raw);
    if(norm.empty())return L"Enter a relative remote path for the workspace policy meta file (for example personal/_cloudsync-workspace_.txt).";
    if(norm.front()==L'/'||norm.back()==L'/')return L"The remote policy meta path must be relative, without a leading or trailing slash.";
    if(norm.find(L':')!=std::wstring::npos)return L"The remote policy meta path must not contain drive letters or colons.";
    size_t start=0;
    while(start<=norm.size()){
        auto slash=norm.find(L'/',start);
        auto seg=norm.substr(start,slash==std::wstring::npos?std::wstring::npos:slash-start);
        if(seg.empty()||seg==L"."||seg==L"..")return L"The remote policy meta path contains an invalid segment.";
        if(slash==std::wstring::npos)break;
        start=slash+1;
    }
    return {};
}
inline std::wstring configure_problem(Values const& values){
    switch(values.mode){
        case Mode::Server:{
            auto url=server_url_problem(values.server_url);if(!url.empty())return url;
            return token_problem(values.token);
        }
        case Mode::Direct:
            if(trim_copy(values.storage_config).empty())
                return L"Choose an existing storage configuration, or select Configure storage to create one.";
            return {};
        case Mode::Wps:
            if(trim_copy(values.storage_config).empty())
                return L"Complete the WPS 365 guided setup first, then review the connection here.";
            return {};
        case Mode::Restic:{
            if(trim_copy(values.storage_config).empty())
                return L"Choose an existing storage configuration for the Restic repository, or select Configure storage to create one.";
            return restic_label_problem(values.restic_label);
        }
        case Mode::OneDrive:
            if(trim_copy(values.storage_config).empty())
                return L"Import an existing OneDrive JSON configuration, or create one visually.";
            return {};
        case Mode::GoogleDrive:
            if(trim_copy(values.storage_config).empty())
                return L"Import an existing Google Drive JSON configuration, or create one visually.";
            return {};
    }
    return {};
}
inline std::wstring folder_problem(Values const& values){
    auto folder=trim_copy(values.local_folder),state=trim_copy(values.state_folder);
    if(folder.empty())return L"Choose an existing local folder for your files.";
    std::error_code ec;
    if(!fs::is_directory(fs::path(folder),ec)||ec)
        return L"The local folder does not exist. Choose an existing folder, or create it first.";
    if(state.empty())return L"Choose an index directory for synchronization state.";
    if(fs::exists(fs::path(state),ec)&&!fs::is_directory(fs::path(state),ec))
        return L"The index directory path is a file. Choose a folder instead.";
    auto canon=[](std::wstring const& path){
        std::error_code inner;
        auto value=fs::weakly_canonical(fs::path(path),inner);
        return inner?path:value.wstring();
    };
    auto canonicalFolder=canon(folder),canonicalState=canon(state);
    if(values.mode==Mode::OneDrive){
        if(cloud_drive_config_ui::paths_overlap(state,folder))
            return L"Choose a separate external index directory outside the OneDrive local sync folder.";
        auto cfg=trim_copy(values.storage_config);
        if(!cfg.empty()){
            if(auto overlap=cloud_drive_config_ui::validate_config_output_path(cfg,folder,state);!overlap.empty())
                return overlap;
        }
        return {};
    }
    if(values.mode==Mode::GoogleDrive){
        auto cfg=trim_copy(values.storage_config);
        if(!cfg.empty()){
            if(auto overlap=cloud_drive_config_ui::validate_config_output_path(cfg,folder,state);!overlap.empty())
                return overlap;
        }
    }
    if(exact_internal_index_path(folder,state)){
        if(!safe_internal_index_directories(folder))return L"The recommended index must not be a file or a reparse point.";
        // The backend verifies ownership and creates its hidden marker and lock.
        return {};
    }
    if(path_within(canonicalState,canonicalFolder)||path_within(state,folder))
        return L"Choose an index directory outside the local sync folder so the index is not synchronized.";
    return {};
}
inline std::wstring validation_problem(Step step,Values const& values){
    switch(step){
        case Step::Welcome:
            return values.mode_chosen?std::wstring{}:L"Choose how CloudSync should sync your files.";
        case Step::Family:
            return values.processor_family&&processor_family_ui::permitted(*values.processor_family,settings_mode_index(values.driver_mode))?std::wstring{}:L"Choose a supported preprocessor family. Existing storage cannot change family.";
        case Step::Configure:return configure_problem(values);
        case Step::Encryption:
            if(!values.processor_family)return L"The storage processor family is unavailable.";
            if(*values.processor_family==processor_family_ui::Family::Restic){
                auto problem=restic_password_problem(values.restic_password);if(!problem.empty())return problem;
                if(values.restic_initialize&&!processor_family_ui::password_matches(values.restic_password,values.restic_confirm,true))return L"Confirm the new Restic repository password.";
            }else if(values.cloudsync_encrypt&&!values.cloudsync_existing&&!processor_family_ui::password_matches(values.cloudsync_password,values.cloudsync_confirm,true))return L"Enter and confirm the CloudSync encryption password.";
            return {};
        case Step::Folder:return folder_problem(values);
        case Step::Safety:
            if(values.processor_family==processor_family_ui::Family::CloudSync&&values.policy_sync_enabled)
                return policy_sync_meta_path_problem(values.policy_sync_meta_path);
            return {};
        case Step::Review:{
            auto family=validation_problem(Step::Family,values);if(!family.empty())return family;
            auto configured=configure_problem(values);if(!configured.empty())return configured;
            auto encryption=validation_problem(Step::Encryption,values);if(!encryption.empty())return encryption;
            auto folder=folder_problem(values);if(!folder.empty())return folder;
            return validation_problem(Step::Safety,values);
        }
        default:return {};
    }
}

// --- Safety summaries (full sentences are translated by ui::tr) ----------
inline std::wstring conflict_effect(Mode mode,bool keep_both){
    if(mode==Mode::Direct)return L"One-way mirror — one workspace owns the destination. Other workspaces cannot take it over. Local edits may replace destination copies; destination-only changes are not downloaded or merged. Remote-change checks do not guarantee conflict detection.";
    if(mode==Mode::Restic)return L"Snapshots preserve earlier versions. Local edits become a new snapshot, not a two-way merge.";
    if(mode!=Mode::Wps)
        return L"CloudSync groups file conflicts for review. Choose Keep both copies or select a version to keep.";
    return keep_both
        ?L"CloudSync groups file conflicts for review. If you keep both, the WPS version keeps its name and your local edit is saved separately."
        :L"Newest edit wins — the older edit is replaced (ties go to local); file and folder type changes still keep a copy.";
}
inline std::wstring deletion_effect(Mode mode,bool propagate){
    switch(mode){
        case Mode::Server:
            return L"On (fixed for CloudSync Server) — a server deletion can remove an unchanged local copy. If a local item goes missing between scans, CloudSync asks before deleting it on the server. Windows Recycle Bin recovery is not guaranteed. Back up your files first.";
        case Mode::Direct:
            return direct_deletion_ui::wizard(propagate);
        case Mode::Wps:
            return propagate
                ?L"On — WPS deletions may permanently remove unchanged files from this PC. If a local item goes missing between scans, CloudSync asks before deleting it from WPS."
                :L"Off — no automatic deletion on the other side. When a local item is missing, CloudSync asks whether you deleted it.";
        case Mode::Restic:
            return L"Off — snapshots are never overwritten. Deleting a local file only omits it from future snapshots; earlier snapshots still contain it.";
        case Mode::GoogleDrive:
        case Mode::OneDrive:
            return L"Off (fixed) — deletions do not propagate automatically. CloudSync asks about missing local files and folders.";
    }
    return {};
}
inline std::wstring on_demand_effect(Mode mode,bool supported,bool on){
    if(mode==Mode::Direct)
        return L"Files On-Demand is unavailable for one-way direct storage.";
    if(is_cloud_drive_mode(mode))
        return L"Off — ordinary local files are synchronized directly without Windows Cloud Filter placeholders.";
    if(mode==Mode::Restic)
#ifndef CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST
        return ui::chinese()?L"Restic 工作区基于快照，必须使用 NTFS 和 Windows Cloud Filter 按需还原文件。连接时验证实际支持，不能关闭按需文件。":L"Restic workspaces require NTFS and Windows Cloud Filter to materialize snapshot-backed files on demand. Support is verified when connecting; Files On-Demand cannot be turned off in Restic mode.";
#else
        return L"Restic workspaces require NTFS and Windows Cloud Filter to materialize snapshot-backed files on demand. Support is verified when connecting; Files On-Demand cannot be turned off in Restic mode.";
#endif
    if(!supported)
        return L"Unavailable on this PC (requires NTFS and Windows Cloud Filter) — files download normally.";
    return on
        ?L"On — online-only files may hydrate when opened; files you create or edit locally stay ordinary files."
        :L"Off — every file is downloaded; no placeholders are created.";
}
inline std::wstring secret_effect(bool entered,bool remember,bool restic=false){
    if(!entered)return L"Not entered";
    if(restic)return remember?L"Entered (hidden) · saved encrypted with Windows DPAPI":L"Entered (hidden) · used for this connection only";
    return remember?L"Entered (hidden) · saved encrypted with Windows DPAPI":L"Entered (hidden) · used for this connection only";
}
inline std::wstring connect_action_label(Mode mode){
    return mode==Mode::Restic?L"Restore & connect":L"Connect & start syncing";
}
// The wizard never puts token/password values into a review string. These
// helpers are the only place a secret can be described in the wizard.
inline std::wstring endpoint_summary(Mode mode,std::wstring const& target,bool entered,bool remember){
    switch(mode){
        case Mode::Server:
            return normalize_server_url(target)+L" · "+secret_effect(entered,remember);
        case Mode::Direct:
            return target;
        case Mode::Wps:
            return target;
        case Mode::Restic:
            return target+L" · "+secret_effect(entered,remember,true);
        case Mode::GoogleDrive:
        case Mode::OneDrive:
            return target;
    }
    return target;
}

#ifndef CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST
// ---- Server access test (WinHTTP) ---------------------------------------
inline std::wstring winhttp_problem_key(DWORD error){
    switch(error){
        case ERROR_WINHTTP_NAME_NOT_RESOLVED:return L"The server name could not be resolved. Check the address.";
        case ERROR_WINHTTP_CANNOT_CONNECT:return L"The server could not be reached. Check that it is running and the port is correct.";
        case ERROR_WINHTTP_TIMEOUT:return L"The connection timed out. Check the address and network, then try again.";
        case ERROR_WINHTTP_SECURE_FAILURE:return L"The server's HTTPS certificate could not be verified. Check the address or certificate.";
        default:return L"Could not reach the server. Check the address, network and firewall, then try again.";
    }
}
struct ProbeResult{
    bool ok=false;
    unsigned long status=0;
    std::wstring key;
};
// Sends the token only in an Authorization header. The URL, error text and
// returned message never contain the token. GET /v1/snapshot is read-only.
inline ProbeResult probe_cloudsync_server(std::wstring const& raw_url,std::wstring const& raw_token,
    ::connection_security_ui::Settings const& security={}){
    ProbeResult result;
    auto parsed=parse_server_url(raw_url);
    if(!parsed.valid){result.key=L"Enter a valid server URL.";return result;}
    if(auto problem=token_problem(raw_token);!problem.empty()){result.key=std::move(problem);return result;}
    auto reply=::connection_security_winhttp::get(normalize_server_url(raw_url)+L"/v1/snapshot",
        trim_copy(raw_token),security,L"CloudSyncDesktop/" CLOUDSYNC_VERSION);
    result.status=reply.status;
    if(reply.error){result.key=winhttp_problem_key(reply.error);return result;}
    if(!reply.terminal){result.key=L"The server returned an unexpected response.";return result;}
    if(reply.status==200&&reply.token_sent){result.ok=true;result.key=L"Connection test passed: the server accepted your access token.";}
    else if(reply.status==200)result.key=L"The server responded after an anonymous redirect, but the access token was not verified.";
    else if(reply.status==401||reply.status==403)result.key=L"The server rejected the access token. Check that you copied the full token.";
    else if(reply.status==404)result.key=L"The server responded, but the CloudSync API was not found. Check the server URL.";
    else result.key=L"The server returned an unexpected response.";
    return result;
}
// Test helper: reserve an unused loopback TCP port. Used only by the smoke
// test so the real server can be started on an arbitrary local port.
inline unsigned short pick_free_loopback_port(){
    WSADATA data{};
    if(WSAStartup(MAKEWORD(2,2),&data)!=0)return 0;
    SOCKET sock=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    unsigned short port=0;
    if(sock!=INVALID_SOCKET){
        sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);address.sin_port=0;
        if(bind(sock,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0){
            sockaddr_in bound{};int length=sizeof(bound);
            if(getsockname(sock,reinterpret_cast<sockaddr*>(&bound),&length)==0)port=ntohs(bound.sin_port);
        }
        closesocket(sock);
    }
    WSACleanup();
    return port;
}

// ---- WinUI overlay -------------------------------------------------------
// Built into the settings window as an opaque full-window layer rather than a
// second ContentDialog, so the existing storage editor and WPS guided setup
// can open on top of it without nested-dialog limitations.
enum class DirectStartChoice{Unchosen,Existing,InitializeEmpty};
struct Initial{
    int mode_index=0; // actual driver, not effective runtime tag
    std::optional<processor_family_ui::Family> processor_family=processor_family_ui::Family::CloudSync;
    bool configured=false,connected=false,resume_wps=false;
    std::wstring server_url,token,storage_config,restic_password,restic_label,root,state;
    ::connection_security_ui::Settings server_security;
    bool remember_token=false,cloud_on=false,direct_delete=false,direct_initialize=false;
    bool native_cloud=false,wps_conflict_keep_both=true,wps_delete=false,wps_cloud_on=false;
    bool policy_sync_enabled=false;
    std::wstring policy_sync_meta_path;
    bool preselect_explicit_fresh_wps=false;
    std::wstring profile_id;
};
struct Final{
    int mode_index=0; // actual driver
    Mode mode=Mode::Server; // actual driver
    int runtime_mode_index=0;
    processor_family_ui::Family processor_family=processor_family_ui::Family::CloudSync;
    bool cloudsync_encrypt=false,cloudsync_existing=false,restic_initialize=false;
    bool policy_sync_enabled=false;
    std::wstring policy_sync_meta_path;
    std::wstring cloudsync_password;
    std::optional<int> restic_compression_level;
    // New-repository format intent, absent when unlocking an existing repo.
    std::optional<bool> restic_compatible;
    bool fresh_compatibility_config=false;
    // New CloudSync workspace only; no implicit change on reconnect.
    std::optional<std::wstring> split_checksum_compatibility;
    std::wstring server_url,token,storage_config,restic_password,restic_label,root,state;
    ::connection_security_ui::Settings server_security;
    bool remember_token=true,conflict_keep_both=true,delete_propagation=false,on_demand=false,mount_after=false,direct_initialize=false;
};
enum class ConnectResult{Connected,Starting,Reconnecting,Failed};
struct Host{
    std::function<ElementTheme()> theme;
    std::function<void()> admit_profile;
    std::function<Initial()> snapshot;
    std::function<bool(TextBox const&,bool)> browse;
    std::function<void()> open_wps;
    std::function<bool(std::wstring const&,std::wstring const&,std::wstring const&)> remember_wps_selection;
    std::function<void()> edit_storage;
    std::function<ConnectResult(Final const&,std::wstring&)> connect;
    std::function<void()> stop_connecting;
    std::function<bool()> can_resume_first_sync;
    std::function<void()> resume_first_sync;
    std::function<void(bool)> connected;
    std::function<void()> mount;
    std::function<void()> open_folder;
    std::function<void(bool,bool)> closed;
    // Optional hooks for OneDrive / Google Drive visual JSON builder & index recommendation.
    // Safe defaults are used automatically when omitted so existing callers compile unchanged.
    std::function<void(int,std::wstring const&,std::wstring const&,std::wstring const&,std::function<void(std::wstring const&)>)> open_cloud_drive_config;
    std::function<std::wstring(int,std::wstring const&)> recommended_index;
    // Defaults deliberately HOLD. Real host must qualify the exact selected
    // storage/config and requested format before exposing a writable choice.
    std::function<bool(std::wstring const&)> split_checksum_seed_ready;
    std::function<bool(std::wstring const&,bool)> restic_format_writer_ready;
};

class WizardUi:public std::enable_shared_from_this<WizardUi>{
public:
    explicit WizardUi(Host host):host_(std::move(host)){}

    void build(Grid const& owner){
        theme_=host_.theme?host_.theme():ElementTheme::Light;
        root_=Grid();root_.Visibility(Visibility::Collapsed);root_.IsTabStop(false);
        root_.TabFocusNavigation(Microsoft::UI::Xaml::Input::KeyboardNavigationMode::Cycle);
        Automation::AutomationProperties::SetAutomationId(root_,hstring(L"SetupWizardOverlay"));
        root_.PreviewKeyDown([weak=weak_from_this()](auto&&,Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const& args){
            auto self=weak.lock();
            if(!self||!self->active_)return;
            using Windows::System::VirtualKey;
            if(args.Key()==VirtualKey::Escape){
                if(wizard_close_gate::cancel_test_allowed(self->active_,self->testing_,self->connecting_,self->connected_)||
                   wizard_close_gate::cancel_action(self->active_,self->testing_,self->connecting_,self->connected_,self->stopping_connection_,static_cast<bool>(self->host_.stop_connecting))!=wizard_close_gate::CancelAction::Refuse){
                    args.Handled(true);
                    self->cancel();
                }
                return;
            }
            if(args.Key()==VirtualKey::Enter&&(GetKeyState(VK_SHIFT)&0x8000)==0){
                auto xr=self->root_.XamlRoot();if(!xr)return;
                auto focused=Microsoft::UI::Xaml::Input::FocusManager::GetFocusedElement(xr);
                if(focused&&(focused.try_as<TextBox>()||focused.try_as<PasswordBox>())){
                    args.Handled(true);
                    if(self->step_==Step::Result)self->finish();
                    else if(!self->testing_&&!self->connecting_&&!self->connected_){
                        if(self->step_==Step::Configure&&self->mode_==Mode::Wps&&self->storagePathBox_&&
                           focused==self->storagePathBox_&&
                           trim_copy(std::wstring(self->storagePathBox_.Text()))!=self->storage_config_){
                            self->accept_wps_configuration_path(std::wstring(self->storagePathBox_.Text()));
                        }else{
                            self->next();
                        }
                    }
                }
            }
        });
        root_.SizeChanged([weak=weak_from_this()](auto&&,SizeChangedEventArgs const& args){
            auto self=weak.lock();if(!self)return;
            const bool compact=args.NewSize().Height>0&&args.NewSize().Height<560.0f;
            if(compact==self->compact_viewport_)return;
            self->compact_viewport_=compact;
            self->apply_viewport_chrome();
        });
        panel_=Border();panel_.CornerRadius({12,12,12,12});panel_.BorderThickness({1,1,1,1});
        panel_.Padding({0,0,0,0});panel_.HorizontalAlignment(HorizontalAlignment::Stretch);
        panel_.VerticalAlignment(VerticalAlignment::Stretch);panel_.MaxWidth(1000);
        root_.Children().Append(panel_);
        auto layout=Grid();row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);
        header_=StackPanel();header_.Spacing(6);layout.Children().Append(header_);
        body_=StackPanel();body_.Spacing(12);
        bodyScroll_=ScrollViewer();bodyScroll_.Content(body_);bodyScroll_.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
        bodyScroll_.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);bodyDefaultTabStop_=bodyScroll_.IsTabStop();Grid::SetRow(bodyScroll_,1);layout.Children().Append(bodyScroll_);
        footer_=Border();footer_.BorderThickness({0,1,0,0});Grid::SetRow(footer_,2);layout.Children().Append(footer_);
        panel_.Child(layout);
        owner.Children().Append(root_);
        apply_viewport_chrome();
        apply_theme(theme_);
    }
    UIElement root() const{return root_;}
    bool active() const{return active_;}
    bool waiting_for_reconnect() const{return active_&&connecting_&&!connected_;}
    bool stopping_connection() const{return stopping_connection_;}
    bool first_sync_protective_held() const{return first_sync_identity_hold_;}
    Mode mode() const{return driver_mode_;}
    std::optional<processor_family_ui::Family> family()const{return family_;}
    bool fresh_storage_config(std::wstring const& path)const{
        return active_&&!initial_.configured&&!initial_.connected&&!path.empty()&&
            path==storage_config_&&path==fresh_storage_path_;
    }
    int runtime_mode_index() const{return family_?processor_family_ui::runtime_mode(*family_,settings_mode_index(driver_mode_)):-1;}
    Step step() const{return step_;}
    bool mode_chosen() const{return mode_chosen_;}
    bool connected() const{return connected_;}
    bool test_passed() const{return test_passed_;}
    bool testing() const{return testing_;}
    bool connecting() const{return connecting_;}
    bool mount_requested() const{return mount_requested_;}
    std::wstring const& error() const{return error_;}
    std::wstring const& test_message() const{return test_message_;}
    std::wstring const& status() const{return status_;}
    std::wstring const& storage_config() const{return storage_config_;}
    std::wstring const& local_folder() const{return local_folder_;}
    std::wstring const& state_folder() const{return state_folder_;}
    bool delete_propagation() const{return delete_propagation_;}
    DirectStartChoice direct_start_choice() const{
        return mode_==Mode::Direct&&direct_choice_config_==trim_copy(storage_config_)&&direct_choice_root_==trim_copy(local_folder_)&&direct_choice_state_==trim_copy(state_folder_)?direct_choice_:DirectStartChoice::Unchosen;
    }
    RadioButton direct_existing_button() const{return directExistingBtn_;}
    RadioButton direct_initialize_button() const{return directInitializeBtn_;}
    bool conflict_keep_both() const{return conflict_keep_both_;}
    bool on_demand() const{return on_demand_;}
    bool mount_after() const{return mount_after_;}
    bool remember_token() const{return remember_token_;}
    bool review_contains(std::wstring const& needle) const{return review_text_.find(needle)!=std::wstring::npos;}
    TextBlock title_block() const{return titleBlock_;}
    TextBlock step_block() const{return stepBlock_;}
    TextBlock error_block() const{return errorText_;}
    TextBlock test_block() const{return testStatus_;}
    TextBlock status_block() const{return statusText_;}
    TextBlock review_block() const{return reviewBlock_;}
    Button next_button() const{return nextBtn_;}
    Button back_button() const{return backBtn_;}
    Button skip_button() const{return skipBtn_;}
    Button cancel_button() const{return cancelBtn_;}
    Button test_button() const{return testBtn_;}
    Button done_button() const{return doneBtn_;}
    Button mount_button() const{return mountBtn_;}
    Button open_folder_button() const{return openFolderBtn_;}
    Button choose_config_button() const{return chooseConfigBtn_;}
    Button edit_config_button() const{return editConfigBtn_;}
    Button open_wps_button() const{return openWpsBtn_;}
    Button create_cloud_drive_config_button() const{return createCloudDriveBtn_;}
    Button recheck_cloud_drive_env_button() const{return recheckCloudDriveEnvBtn_;}
    ConfigIntent config_intent() const noexcept{return config_intent_;}
    CloudDriveAppChoice cloud_app_choice() const noexcept{return cloud_app_choice_;}
    RadioButton intent_create_button() const{return intentCreateBtn_;}
    RadioButton intent_import_button() const{return intentImportBtn_;}
    RadioButton cloud_app_official_button() const{return cloudAppOfficialBtn_;}
    RadioButton cloud_app_custom_button() const{return cloudAppCustomBtn_;}
    Border create_section_card() const{return createSectionCard_;}
    Border import_section_card() const{return importSectionCard_;}
    Border cloud_drive_env_card() const{return cloudDriveEnvCard_;}
    RadioButton mode_button(int index) const{return index>=0&&index<mode_count?modeButtons_[index]:nullptr;}
    Border mode_card(int index) const{return index>=0&&index<mode_count?modeCards_[index]:nullptr;}
    RadioButton onedrive_button() const{return oneDriveBtn_;}
    RadioButton google_drive_button() const{return googleDriveBtn_;}
    Border onedrive_card() const{return oneDriveCard_;}
    Border google_drive_card() const{return googleDriveCard_;}
    RadioButton conflict_keep_button() const{return conflictKeepBtn_;}
    RadioButton conflict_latest_button() const{return conflictLatestBtn_;}
    ToggleSwitch delete_toggle() const{return deleteToggle_;}
    ToggleSwitch on_demand_toggle() const{return onDemandToggle_;}
    ToggleSwitch mount_toggle() const{return mountToggle_;}
    ToggleSwitch remember_toggle() const{return rememberToggle_;}
    TextBox server_url_box() const{return serverUrlBox_;}
    CheckBox server_security_box(size_t i) const{return serverSecurityCard_&&i<serverSecurityCard_->controls.size()?serverSecurityCard_->controls[i]:CheckBox(nullptr);}
    PasswordBox token_box() const{return tokenBox_;}
    TextBox root_box() const{return rootBox_;}
    TextBox state_box() const{return stateBox_;}
    TextBox storage_path_box() const{return storagePathBox_;}
    PasswordBox restic_password_box() const{return resticPasswordBox_;}
    TextBox restic_label_box() const{return resticLabelBox_;}

    void apply_theme(ElementTheme theme){
        theme_=theme;
        if(!root_)return;
        root_.RequestedTheme(theme);
        bool dark=::theme_brushes::resolve_effective_theme(theme_)==ElementTheme::Dark;
        root_.Background(lookup_theme_brush(L"SolidBackgroundFillColorBaseBrush",theme_,dark?brush(24,24,24):brush(243,243,243)));
        panel_.Background(lookup_theme_brush(L"LayerFillColorDefaultBrush",theme_,dark?brush(38,38,38):brush(252,252,252)));
        panel_.BorderBrush(lookup_theme_brush(L"CardStrokeColorDefaultBrush",theme_,dark?brush(72,72,72):brush(212,212,212)));
        footer_.BorderBrush(brush(128,128,128,dark?55:45));
        auto accentText=accent_text_brush(theme_);
        auto accentFill=accent_fill_brush(theme_);
        if(eyebrowIcon_)eyebrowIcon_.Foreground(accentText);
        if(eyebrowText_)eyebrowText_.Foreground(accentText);
        if(stepBar_)stepBar_.Foreground(accentFill);
        if(errorText_)errorText_.Foreground(critical_brush(theme_));
        if(testStatus_)testStatus_.Foreground(feedback_brush(test_status_kind_));
        if(statusText_)statusText_.Foreground(feedback_brush(status_kind_));
        if(folderWarning_)folderWarning_.Foreground(warning_brush(theme_));
        if(wpsPathPendingHint_)wpsPathPendingHint_.Foreground(warning_brush(theme_));
        if(reviewWarning_)reviewWarning_.Foreground(warning_brush(theme_));
        if(reviewDeletionValue_)reviewDeletionValue_.Foreground(review_deletion_risky_?warning_brush(theme_):success_brush(theme_));
        if(resultSuccessIcon_)resultSuccessIcon_.Foreground(success_brush(theme_));
        if(resultWarning_)resultWarning_.Foreground(warning_brush(theme_));
        if(resultNotice_)resultNotice_.Foreground(warning_brush(theme_));
        if(resultMountNote_)resultMountNote_.Foreground(warning_brush(theme_));
        auto cardBg=card_bg_brush(theme_);
        auto cardBorder=card_border_brush(theme_);
        for(auto const& cardItem:themedCards_){
            if(!cardItem)continue;
            cardItem.Background(cardBg);
            cardItem.BorderBrush(cardBorder);
        }
        if(cloudDriveEnvPanel_)refresh_cloud_drive_env_panel();
        if(deleteNote_)update_safety_notes();
        style_mode_cards();
    }
    static ToggleSwitch make_toggle(std::wstring const& label,bool on){
        ToggleSwitch value;auto shown=ui::tr(label);value.Header(text(hstring(shown)));Automation::AutomationProperties::SetName(value,hstring(shown));value.IsOn(on);return value;
    }

    void open(Initial const& initial){
        initial_=initial;fresh_wps_focus_diagnosed_=false;
        active_=true;browsing_=false;
        invalidate_io_caches();
        step_=initial.resume_wps?Step::Configure:Step::Welcome;driver_mode_=mode_from_settings_index(initial.mode_index);family_=initial.processor_family;
        if(!initial.configured&&!initial.connected&&!initial.resume_wps){family_=processor_family_ui::Family::CloudSync;}
        if(driver_mode_==Mode::Restic)family_.reset(); // old persisted tag is not a family
        mode_=family_==processor_family_ui::Family::Restic?Mode::Restic:driver_mode_;
        mode_chosen_=initial.configured||initial.resume_wps||(initial.preselect_explicit_fresh_wps&&driver_mode_==Mode::Wps&&!initial.configured&&!initial.connected&&!initial.resume_wps&&initial.storage_config.empty());
        split_checksum_compatible_=false;split_checksum_rclone_=0;restic_compatible_=false;cloudsync_encrypt_=false;cloudsync_existing_=false;restic_initialize_=false;restic_compression_level_.reset();restic_confirm_.clear();cloudsync_password_.clear();cloudsync_confirm_.clear();fresh_storage_path_.clear();
        server_url_=initial.server_url;token_=initial.token;storage_config_=initial.storage_config;
        server_security_=initial.server_security;
        config_intent_=default_config_intent(storage_config_);
        cloud_app_choice_=default_cloud_drive_app_choice(mode_);
        restic_password_=initial.restic_password;restic_label_=initial.restic_label;
        local_folder_=initial.root;state_folder_=initial.state;
        automatic_state_=is_recommended_state_selected(local_folder_,state_folder_);
        if(automatic_state_)state_folder_=recommended_index_directory();
        remember_token_=initial.remember_token||(initial.token.empty()&&initial.restic_password.empty());
        conflict_keep_both_=true;delete_propagation_=false;on_demand_=false;mount_after_=false;mount_requested_=false;
        policy_sync_enabled_=initial.policy_sync_enabled;policy_sync_meta_path_=initial.policy_sync_meta_path;
        direct_choice_=DirectStartChoice::Unchosen;direct_choice_config_.clear();direct_choice_root_.clear();direct_choice_state_.clear();
        testing_=false;connecting_=false;stopping_connection_=false;connected_=false;test_passed_=false;first_sync_identity_hold_=false;
        cancel_active_test_handle();
        ++test_generation_;
        error_.clear();status_.clear();test_message_.clear();status_kind_=0;test_status_kind_=0;review_text_.clear();completion_notice_.clear();completion_recording_warning_.clear();
        if(initial.resume_wps){status_=ui::tr(L"Your unfinished WPS 365 setup was restored. Review the remaining steps to finish.");status_kind_=1;}
        apply_mode_defaults();
        root_.Visibility(Visibility::Visible);apply_theme(host_.theme?host_.theme():ElementTheme::Light);render(true);
    }
    // Hide without reporting a close. Used when the settings window is rebuilt
    // for a language change or the app is quitting.
    void abandon(){
        if(!active_)return;
        active_=false;browsing_=false;connecting_=false;stopping_connection_=false;testing_=false;first_sync_identity_hold_=false;
        cancel_active_test_handle();
        ++render_generation_;++test_generation_;
        invalidate_io_caches();
        clear_secrets();
        if(root_)root_.Visibility(Visibility::Collapsed);
        clear_visual_tree();
        reset_control_refs();
    }
    void choose_mode(Mode mode){
        if(!active_||testing_||connecting_||connected_||mode==Mode::Restic)return;
        if(initial_.configured&&mode!=driver_mode_)return;
        const bool wasOneDrive=mode_==Mode::OneDrive;
        if(driver_mode_!=mode){
            direct_choice_=DirectStartChoice::Unchosen;
            if(mode==mode_from_settings_index(initial_.mode_index)&&!initial_.storage_config.empty()){
                storage_config_=initial_.storage_config;
            }else{
                storage_config_.clear();
            }
            storageCache_.valid=false;
            wpsDeletion_.reset();wpsDeletionPath_.clear();wpsDeletionEdited_=false;
        }
        if(driver_mode_!=mode&&!initial_.configured){family_=processor_family_ui::Family::CloudSync;}
        driver_mode_=mode;mode_=family_==processor_family_ui::Family::Restic?Mode::Restic:driver_mode_;mode_chosen_=true;
        config_intent_=default_config_intent(storage_config_);
        cloud_app_choice_=default_cloud_drive_app_choice(mode_);
        if(automatic_state_||(mode_==Mode::OneDrive&&(trim_copy(state_folder_).empty()||default_index_selected(local_folder_,state_folder_)))){
            automatic_state_=true;
            state_folder_=recommended_index_directory();
        }else if(wasOneDrive&&mode_!=Mode::OneDrive&&normalized_path_key(trim_copy(state_folder_))==normalized_path_key(recommended_onedrive_index_directory())){
            automatic_state_=true;
            state_folder_=recommended_index_directory();
        }
        error_.clear();status_.clear();test_message_.clear();test_passed_=false;status_kind_=0;test_status_kind_=0;
        apply_mode_defaults();
        if(errorText_){errorText_.Text(L"");errorText_.Visibility(Visibility::Collapsed);}
        if(testStatus_){testStatus_.Text(L"");testStatus_.Visibility(Visibility::Collapsed);}
        if(testSpinner_){testSpinner_.IsActive(false);testSpinner_.Visibility(Visibility::Collapsed);}
        if(statusText_){statusText_.Text(L"");statusText_.Visibility(Visibility::Collapsed);}
        if(statusSpinner_){statusSpinner_.IsActive(false);statusSpinner_.Visibility(Visibility::Collapsed);}
        style_mode_cards();
        update_footer_labels();
    }
    void accept_wps_configuration_path(std::wstring selected){
        if(!active_||mode_!=Mode::Wps||testing_||connecting_||connected_||initial_.connected)return;
        selected=trim_copy(std::move(selected));
        if(selected==storage_config_)return;
        storage_config_=std::move(selected);invalidate_test();status_.clear();error_.clear();status_kind_=0;
        auto problem=config_file_problem();
        if(!problem.empty()){error_=ui::tr(problem);render();return;}
        if(!storage_config_.empty()){
            read_wps_safety_options();
            status_=ui::tr(L"Existing WPS 365 configuration selected. Review the remaining steps before connecting.");status_kind_=1;
            if(host_.remember_wps_selection&&!host_.remember_wps_selection(storage_config_,local_folder_,state_folder_)){
                error_=ui::tr(L"This configuration cannot be resumed automatically. Keep the wizard open until you finish.");status_kind_=2;
            }
        }
        render();
    }
    void next(){
        if(!active_||testing_||connecting_||connected_)return;
        if(step_==Step::Configure&&mode_==Mode::Wps&&storagePathBox_&&trim_copy(std::wstring(storagePathBox_.Text()))!=storage_config_){
            error_=ui::tr(L"Confirm the entered WPS configuration path before continuing.");status_.clear();status_kind_=0;
            if(statusText_){statusText_.Text(L"");statusText_.Visibility(Visibility::Collapsed);}
            if(errorText_){errorText_.Text(hstring(error_));errorText_.Visibility(Visibility::Visible);errorText_.StartBringIntoView();}
            return;
        }
        capture_controls();
        auto problem=full_validation(step_);
        if(!problem.empty()){error_=ui::tr(problem);status_.clear();status_kind_=0;render();return;}
        error_.clear();status_.clear();status_kind_=0;
        if(step_==Step::Welcome){step_=Step::Family;render(true);return;}
        if(step_==Step::Family){const bool freshWps=mode_==Mode::Wps&&!initial_.configured&&!initial_.resume_wps&&!fresh_wps_focus_diagnosed_&&storage_config_.empty();if(freshWps)fresh_wps_focus_diagnosed_=true;step_=Step::Configure;render(true,freshWps);return;}
        if(step_==Step::Configure){test_message_.clear();test_status_kind_=0;load_existing_encryption();step_=Step::Encryption;render(true);return;}
        if(step_==Step::Encryption){step_=Step::Folder;render(true);return;}
        if(step_==Step::Folder){if(!on_demand_available())on_demand_=false;
            if(mode_==Mode::Wps&&host_.remember_wps_selection)host_.remember_wps_selection(storage_config_,local_folder_,state_folder_);
            if(mode_==Mode::Wps&&!wpsDeletionEdited_)read_wps_deletion();
            step_=Step::Safety;test_message_.clear();test_status_kind_=0;render(true);return;}
        if(step_==Step::Safety){test_message_.clear();test_status_kind_=0;step_=Step::Review;render(true);return;}
        if(step_==Step::Review)start_connect();
    }
    void back(){
        if(!active_||testing_||connecting_||connected_)return;
        capture_controls();
        if(step_==Step::Welcome)return;
        int value=static_cast<int>(step_);if(value<=0)return;
        step_=static_cast<Step>(value-1);error_.clear();status_.clear();status_kind_=0;test_message_.clear();test_status_kind_=0;render(true);
    }
    void skip(){
        if(!wizard_close_gate::skip_allowed(active_,testing_,connecting_,connected_))return;
        close_and_notify(true,false);
    }
    void cancel(){
        if(wizard_close_gate::cancel_test_allowed(active_,testing_,connecting_,connected_)){
            cancel_active_test_handle();
            ++test_generation_;
            testing_=false;
            test_passed_=false;
            test_status_kind_=0;
            test_message_=ui::chinese()?L"已取消访问测试。":L"Access test canceled.";
            error_.clear();
            render();
            return;
        }
        const auto action=wizard_close_gate::cancel_action(active_,testing_,connecting_,connected_,stopping_connection_,static_cast<bool>(host_.stop_connecting));
        if(action==wizard_close_gate::CancelAction::Refuse)return;
        if(action==wizard_close_gate::CancelAction::StopConnection){
            stopping_connection_=true;error_.clear();status_=ui::tr(L"Stopping the first synchronization…");status_kind_=0;
            render();
            try{host_.stop_connecting();}
            catch(...){stopping_connection_=false;error_=ui::tr(L"Could not stop the synchronization agent. Review the activity log.");status_.clear();status_kind_=2;render();}
            return;
        }
        close_and_notify(false,false);
    }
    void finish(){
        if(!active_||!connected_)return;
        close_and_notify(false,true);
    }
    void test_access(){
        if(!active_||testing_||connecting_||connected_)return;
        capture_controls();
        if(mode_==Mode::Restic&&restic_initialize_){error_=ui::chinese()?L"新仓库将在确认连接时初始化；不能提前打开不存在的仓库。":L"A new repository is initialized only on confirmed connection; an unopened repository cannot be tested yet.";render();return;}
        auto problem=full_validation(step_==Step::Review?Step::Review:mode_==Mode::Restic?Step::Encryption:Step::Configure);
        if(!problem.empty()){error_=ui::tr(problem);test_passed_=false;test_message_.clear();test_status_kind_=0;render();return;}
        error_.clear();status_.clear();status_kind_=0;test_passed_=false;test_status_kind_=0;
        testing_=true;
        test_message_=ui::tr(
            mode_==Mode::Server?L"Connecting to the server…":
            mode_==Mode::Direct?L"Testing storage access — creates, reads back and attempts to remove one temporary test object…":
            mode_==Mode::Wps?(ui::chinese()?L"正在只读验证 WPS 365 登录和空间列表…":L"Checking WPS 365 sign-in and space listing (read-only)…"):
            mode_==Mode::OneDrive?(ui::chinese()?L"正在只读验证 OneDrive 访问权限…":L"Checking OneDrive access in read-only mode…"):
            mode_==Mode::GoogleDrive?(ui::chinese()?L"正在只读验证 Google Drive 访问权限…":L"Checking Google Drive access in read-only mode…"):
            L"Testing the Restic repository — listing snapshots…");
        render();
        test_access_async();
    }
    void mark_connected(std::wstring const& completion_notice={}){
        if(!active_||connected_||stopping_connection_||first_sync_identity_hold_)return;
        connecting_=false;stopping_connection_=false;connected_=true;step_=Step::Result;error_.clear();status_.clear();test_message_.clear();status_kind_=0;test_status_kind_=0;completion_notice_=capped_text(completion_notice,500);completion_recording_warning_.clear();
        if(mount_after_)mount_requested_=true;
        if(host_.connected)host_.connected(mount_after_);
        render(true);
    }
    // The connected host callback runs before mark_connected renders Result.
    // Keep actual sync success distinct from durable setup/reconnect recording.
    void set_completion_recording_warning(std::wstring const& warning){
        if(active_&&connected_&&step_==Step::Result)completion_recording_warning_=capped_text(warning,500);
    }
    void connection_canceled(bool guarded_incomplete){
        if(!waiting_for_reconnect()||!stopping_connection_)return;
        connecting_=false;stopping_connection_=false;first_sync_identity_hold_=false;error_.clear();test_message_.clear();status_kind_=0;test_status_kind_=0;
        status_=ui::tr(mode_==Mode::Restic
            ?L"Connection canceled before the first sync completed. Choose Restore & connect to try again when ready."
            :L"Connection canceled before the first sync completed. Choose Connect & start syncing to try again when ready.");
        if(guarded_incomplete)status_+=L" "+ui::tr(L"Reopening the app will not reconnect automatically.");
        render();
    }
    void connect_failed(std::wstring const& message,bool protective_hold=false){
        if(!active_)return;
        connecting_=false;stopping_connection_=false;first_sync_identity_hold_=false;status_.clear();error_=ui::tr(L"Could not connect: ")+capped_text(message,500);if(mode_==Mode::Direct&&!protective_hold)error_+=L"\n"+ui::tr(L"Check the destination setup and index selection. Initialize only a new empty destination and new index; do not remove existing data or indexes.");status_kind_=2;render();
    }
    void first_sync_phase(std::wstring const& detail){
        if(!active_||!connecting_||stopping_connection_||first_sync_identity_hold_||detail.empty())return;
        status_=capped_text(detail,500);status_kind_=0;
        if(statusText_){statusText_.Text(hstring(status_));statusText_.Foreground(feedback_brush(status_kind_));statusText_.Visibility(Visibility::Visible);}
        if(statusSpinner_){statusSpinner_.IsActive(true);statusSpinner_.Visibility(Visibility::Visible);}
    }
    void first_sync_retry(std::wstring const& detail={}){
        if(!active_||!connecting_||stopping_connection_)return;
        if(first_sync_identity_hold_)return;auto note=ui::tr(L"The first synchronization was interrupted. CloudSync is retrying automatically. Cancel to stop.");
        if(!detail.empty())note+=L"\n"+capped_text(detail,350);
        if(error_==note)return;
        error_=std::move(note);status_.clear();status_kind_=2;render();
    }
    // A typed attention category is not proof of a retryable interruption.
    // Keep Cancel and a later actual SYNC OK available; do not display a
    // promise of automatic recovery or manufacture a permanent state.
    void first_sync_attention(std::wstring const& detail){
        if(!active_||!connecting_||stopping_connection_||first_sync_identity_hold_||detail.empty())return;
        auto note=capped_text(detail,500);
        if(error_==note)return;
        error_=std::move(note);status_.clear();status_kind_=2;render();
    }
    void first_sync_protective_hold(std::wstring const& detail){
        if(!active_||!connecting_||stopping_connection_||first_sync_identity_hold_)return;
        first_sync_identity_hold_=true;error_=capped_text(detail,500);status_.clear();status_kind_=2;render();
    }
    void first_sync_identity_hold(){
        if(!active_||!connecting_||stopping_connection_||first_sync_identity_hold_)return;
        first_sync_identity_hold_=true;error_=ui::chinese()?L"SFTP 服务器指纹尚未验证，已在登录前停止连接。请取消本次连接，通过独立可信渠道向管理员核实该主机及端口的指纹，再选择已验证的 known_hosts 文件并手动重连。不会自动信任新指纹。":L"SFTP server fingerprint is unverified. Connection stopped before sign-in. Cancel this connection, independently verify the fingerprint with your server administrator for this exact host and port, then select a verified known_hosts file and reconnect explicitly. No automatic trust change.";status_.clear();status_kind_=2;render();
    }
    bool can_resume_first_sync() const{
        return waiting_for_reconnect()&&!stopping_connection_&&!first_sync_identity_hold_&&host_.can_resume_first_sync&&host_.resume_first_sync&&host_.can_resume_first_sync();
    }
    void first_sync_paused(){
        if(!can_resume_first_sync())return;
        error_.clear();status_=ui::tr(L"The saved synchronization pause remains in effect. Resume syncing or cancel the connection.");status_kind_=0;render();
    }
    void first_sync_resume_requested(){
        if(!waiting_for_reconnect()||stopping_connection_||first_sync_identity_hold_)return;
        error_.clear();status_=ui::tr(L"Waiting for the synchronization agent.");status_kind_=0;render();
    }
    void first_sync_resumed(){
        if(!waiting_for_reconnect()||stopping_connection_||first_sync_identity_hold_)return;
        error_.clear();status_=ui::tr(L"Connecting and completing the first synchronization…");status_kind_=0;render();
    }
    void first_sync_started(bool retain_retry_notice=false){
        if(!active_||!connecting_||stopping_connection_||first_sync_identity_hold_||error_.empty())return;
        // A new automatic pass is not a successful first pass. For the exact
        // guarded Native Files On-Demand child, keep the previous retry error
        // beside Cancel until success or an explicit user transition.
        if(retain_retry_notice){
            first_sync_phase(ui::tr(L"Connecting and completing the first synchronization…"));
            return;
        }
        error_.clear();status_=ui::tr(L"Connecting and completing the first synchronization…");status_kind_=0;render();
    }
    void mount_now(){
        if(!connected_||mount_requested_)return;
        error_.clear();
        mount_requested_=true;
        try{
            if(host_.mount)host_.mount();
        }catch(hresult_error const& e){
            mount_requested_=false;
            error_=ui::tr(L"Could not mount the Cloud drive: ")+capped_text(std::wstring(e.message()),500);
            status_kind_=2;
        }catch(std::exception const& e){
            mount_requested_=false;
            error_=ui::tr(L"Could not mount the Cloud drive: ")+capped_text(translate_exception_text(e.what()),500);
            status_kind_=2;
        }catch(...){
            mount_requested_=false;
            error_=ui::tr(L"Could not mount the Cloud drive: ")+ui::tr(L"Unexpected error.");
            status_kind_=2;
        }
        render();
    }
    void after_wps_result(bool saved,std::wstring const& config,std::wstring const& root,std::wstring const& state,bool freshly_created=false){
        if(!active_)return;
        if(!saved){
            error_.clear();
            status_=ui::tr(L"WPS 365 guided setup was cancelled. You can open it again when you are ready.");status_kind_=0;render();return;
        }
        if(!config.empty()){if(freshly_created)fresh_storage_path_=config;storage_config_=config;}
        local_folder_=root;state_folder_=state;
        automatic_state_=default_index_selected(local_folder_,state_folder_);
        if(automatic_state_)state_folder_=default_index_directory(local_folder_);
        invalidate_io_caches();
        read_wps_safety_options();
        test_passed_=false;test_message_.clear();test_status_kind_=0;error_.clear();
        status_=ui::tr(L"WPS 365 guided setup saved. Review the remaining steps to finish.");status_kind_=1;render();
    }
    void read_wps_deletion(){
        wpsDeletion_.reset();
        delete_propagation_=false;
        wpsDeletionEdited_=false;
        wpsDeletionPath_=storage_config_;
        if(storage_config_.empty())return;
        try{
            auto json=read_storage_json(fs::path(storage_config_));
            if(json.GetNamedString(L"backend")!=L"wps")return;
            wpsDeletion_=wps_ui::LegacyDeletion::read(storage_map(json,L"options"));
            delete_propagation_=!wpsDeletion_->unsupported&&wpsDeletion_->both();
        }catch(...){}
    }
    void read_wps_safety_options(){
        read_wps_deletion();
        try{
            auto json=read_storage_json(fs::path(storage_config_));
            if(std::wstring(json.GetNamedString(L"backend"))==L"wps"){
                auto options=storage_map(json,L"options");
                conflict_keep_both_=!(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest");
                on_demand_=wps_cloud_config(options).value_or(false)&&on_demand_available();
            }
        }catch(...){}
    }
    void on_external_storage_config(std::wstring const& path,bool freshly_created=false){
        if(!active_||path.empty()||testing_||connecting_||connected_)return;
        bool different=storage_config_!=path;
        storage_config_=path;if(freshly_created)fresh_storage_path_=path;
        storageCache_.valid=false;
        if(mode_==Mode::Wps&&(different||!wpsDeletionEdited_))read_wps_deletion();
        invalidate_direct_choice_if_binding_changed();test_passed_=false;test_message_.clear();test_status_kind_=0;error_.clear();status_.clear();status_kind_=0;
        if(step_==Step::Configure||step_==Step::Review||((mode_==Mode::Wps||mode_==Mode::Direct)&&step_==Step::Safety))render();
    }
    void external_error(std::wstring const& message){
        if(!active_)return;
        error_=capped_text(message,600);test_message_.clear();test_status_kind_=0;status_.clear();status_kind_=2;testing_=false;
        render();
    }

private:
    struct BrowseGuard{
        bool& flag;
        ~BrowseGuard(){flag=false;}
    };
    struct StorageFileCache{
        bool valid=false;
        bool chinese=false;
        bool parsed_ok=false;
        std::wstring path;
        uint64_t size=0,mtime=0;
        std::wstring backend;
        std::wstring description;
    };
    static std::wstring translate_exception_text(char const* what){
        auto raw=std::wstring(to_hstring(what?what:""));
        if(raw.find_first_of(L"\r\n")==std::wstring::npos)return ui::tr(raw);
        return ui::tr_multiline(raw);
    }
    static Brush lookup_theme_brush(wchar_t const* key,ElementTheme theme,SolidColorBrush const& fallback){
        auto const fallbackColor=fallback?fallback.Color():winrt::Windows::UI::Color{0,0,0,0};
        return ::theme_brushes::lookup_brush(key,theme,fallbackColor,fallbackColor);
    }
    static Brush accent_text_brush(ElementTheme theme){
        return ::theme_brushes::accent_text_brush(theme);
    }
    static Brush accent_fill_brush(ElementTheme theme){
        return ::theme_brushes::accent_fill_brush(theme);
    }
    static Brush secondary_text_brush(ElementTheme theme){
        return ::theme_brushes::text_secondary_brush(theme);
    }
    static Brush card_bg_brush(ElementTheme theme){
        return ::theme_brushes::card_background_brush(theme);
    }
    static Brush card_border_brush(ElementTheme theme){
        return ::theme_brushes::card_stroke_brush(theme);
    }
    Brush feedback_brush(int kind) const{
        if(kind==2)return critical_brush(theme_);
        if(kind==1)return success_brush(theme_);
        return secondary_text_brush(theme_);
    }
    Border make_section_card(UIElement const& content,Thickness padding={16,14,16,14}){
        auto box=Border();
        box.CornerRadius({8,8,8,8});
        box.Padding(padding);
        box.BorderThickness({1,1,1,1});
        box.Background(card_bg_brush(theme_));
        box.BorderBrush(card_border_brush(theme_));
        box.Child(content);
        themedCards_.push_back(box);
        return box;
    }
    void apply_viewport_chrome(){
        if(!panel_||!header_||!body_||!footer_)return;
        if(compact_viewport_){
            panel_.Margin({12,10,12,10});
            header_.Padding({18,12,18,6});
            body_.Padding({18,6,18,10});
            footer_.Padding({18,8,18,12});
        }else{
            panel_.Margin({24,20,24,20});
            header_.Padding({28,22,28,10});
            body_.Padding({28,8,28,14});
            footer_.Padding({28,12,28,16});
        }
    }
    void invalidate_io_caches() const{
        storageCache_=StorageFileCache{};
        volCacheValid_=false;volCachePath_.clear();volCacheFs_.clear();
    }
    void clear_visual_tree(){
        if(header_)header_.Children().Clear();
        if(body_)body_.Children().Clear();
        if(footer_)footer_.Child(nullptr);
    }
    void clear_secrets(){
        if(!token_.empty()){SecureZeroMemory(token_.data(),token_.size()*sizeof(wchar_t));token_.clear();}
        if(!restic_password_.empty()){SecureZeroMemory(restic_password_.data(),restic_password_.size()*sizeof(wchar_t));restic_password_.clear();}
        for(auto* value:{&restic_confirm_,&cloudsync_password_,&cloudsync_confirm_})if(!value->empty()){SecureZeroMemory(value->data(),value->size()*sizeof(wchar_t));value->clear();}
    }
    void reset_control_refs(){
        titleBlock_=nullptr;stepBlock_=nullptr;errorText_=nullptr;testStatus_=nullptr;statusText_=nullptr;reviewBlock_=nullptr;stepBar_=nullptr;
        eyebrowIcon_=nullptr;eyebrowText_=nullptr;testSpinner_=nullptr;statusSpinner_=nullptr;
        nextBtn_=nullptr;backBtn_=nullptr;skipBtn_=nullptr;cancelBtn_=nullptr;testBtn_=nullptr;doneBtn_=nullptr;mountBtn_=nullptr;openFolderBtn_=nullptr;
        chooseConfigBtn_=nullptr;editConfigBtn_=nullptr;openWpsBtn_=nullptr;applyWpsPathBtn_=nullptr;deleteBothOffBtn_=nullptr;
        createCloudDriveBtn_=nullptr;recheckCloudDriveEnvBtn_=nullptr;cloudDriveEnvPanel_=nullptr;cloudDriveEnvCard_=nullptr;
        intentCreateBtn_=nullptr;intentImportBtn_=nullptr;intentCreateCard_=nullptr;intentImportCard_=nullptr;intentCreateIcon_=nullptr;intentImportIcon_=nullptr;
        createSectionCard_=nullptr;importSectionCard_=nullptr;
        cloudAppOfficialBtn_=nullptr;cloudAppCustomBtn_=nullptr;cloudAppOfficialCard_=nullptr;cloudAppCustomCard_=nullptr;cloudAppOfficialIcon_=nullptr;cloudAppCustomIcon_=nullptr;
        cloudAppOfficialPanel_=nullptr;cloudAppCustomPanel_=nullptr;cloudPortalBtn_=nullptr;switchToCustomAppBtn_=nullptr;
        for(auto& button:modeButtons_)button=nullptr;for(auto& card:modeCards_)card=nullptr;for(auto& icon:modeIcons_)icon=nullptr;
        oneDriveBtn_=nullptr;googleDriveBtn_=nullptr;oneDriveCard_=nullptr;googleDriveCard_=nullptr;oneDriveIcon_=nullptr;googleDriveIcon_=nullptr;
        conflictKeepBtn_=nullptr;conflictLatestBtn_=nullptr;deleteToggle_=nullptr;onDemandToggle_=nullptr;mountToggle_=nullptr;rememberToggle_=nullptr;
        policySyncToggle_=nullptr;policySyncPathBox_=nullptr;
        directExistingBtn_=nullptr;directInitializeBtn_=nullptr;
        serverUrlBox_=nullptr;tokenBox_=nullptr;rootBox_=nullptr;stateBox_=nullptr;storagePathBox_=nullptr;resticPasswordBox_=nullptr;resticLabelBox_=nullptr;
        serverSecurityCard_.reset();
        wizardSplitChecksum_=nullptr;wizardSplitHash_=nullptr;wizardResticCompatible_=nullptr;familyCloudBtn_=nullptr;familyResticBtn_=nullptr;cryptEnable_=nullptr;resticInitializeToggle_=nullptr;resticCompression_=nullptr;resticConfirmBox_=nullptr;cloudsyncPasswordBox_=nullptr;cloudsyncConfirmBox_=nullptr;
        conflictNote_=nullptr;deleteNote_=nullptr;onDemandNote_=nullptr;
        folderWarning_=nullptr;wpsPathPendingHint_=nullptr;reviewWarning_=nullptr;reviewDeletionValue_=nullptr;review_deletion_risky_=false;
        resultSuccessIcon_=nullptr;resultWarning_=nullptr;resultNotice_=nullptr;resultMountNote_=nullptr;
        themedCards_.clear();
    }
    std::wstring cached_volume_filesystem(std::wstring const& rawFolder) const{
        auto folder=trim_copy(rawFolder);
        if(folder.empty())return {};
        auto key=normalized_path_key(folder);
        if(volCacheValid_&&volCachePath_==key)return volCacheFs_;
        auto fsName=volume_filesystem(folder);
        volCachePath_=std::move(key);volCacheFs_=fsName;volCacheValid_=true;
        return fsName;
    }
    StorageFileCache const& cached_storage_info(std::wstring const& rawPath) const{
        auto path=trim_copy(rawPath);
        if(path.empty()){
            storageCache_=StorageFileCache{};
            return storageCache_;
        }
        WIN32_FILE_ATTRIBUTE_DATA attr{};
        bool statOk=GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&attr)!=0&&
                    (attr.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==0;
        const uint64_t fsize=statOk?((static_cast<uint64_t>(attr.nFileSizeHigh)<<32)|attr.nFileSizeLow):0;
        const uint64_t fmtime=statOk?((static_cast<uint64_t>(attr.ftLastWriteTime.dwHighDateTime)<<32)|attr.ftLastWriteTime.dwLowDateTime):0;
        const bool zh=ui::chinese();
        if(storageCache_.valid&&storageCache_.chinese==zh&&storageCache_.path==path&&
           storageCache_.parsed_ok==statOk&&(!statOk||(storageCache_.size==fsize&&storageCache_.mtime==fmtime))){
            return storageCache_;
        }
        storageCache_=StorageFileCache{};
        storageCache_.valid=true;storageCache_.chinese=zh;storageCache_.path=path;storageCache_.size=fsize;storageCache_.mtime=fmtime;
        if(!statOk){
            storageCache_.parsed_ok=false;
            storageCache_.description=ui::tr(L"Configuration is unavailable or invalid");
            return storageCache_;
        }
        try{
            auto json=read_storage_json(fs::path(path));
            auto backend=lower_copy(std::wstring(json.GetNamedString(L"backend")));
            auto options=storage_map(json,L"options");
            storageCache_.parsed_ok=true;
            storageCache_.backend=backend;
            if(backend==L"wps"){
                auto scope=options.contains(L"scope")?options.at(L"scope"):L"drive";
                std::wstring name=ui::tr(L"WPS 365")+L" · ";
                if(scope==L"folders"){
                    auto count=wps_ui::split_folders(options.contains(L"folders")?options.at(L"folders"):L"").size();
                    name+=std::to_wstring(count)+ui::tr(count==1?L" selected folder":L" selected folders");
                }else name+=ui::tr(L"Entire WPS drive");
                if(wps_cloud_config(options).value_or(false))name+=ui::tr(L" · Files On-Demand");
                name+=ui::tr(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest"?L" · Conflicts: latest":L" · Ask about conflicts");
                storageCache_.description=std::move(name);
            }else if(backend==L"onedrive"){
                std::wstring name=ui::tr(L"Microsoft OneDrive");
                if(options.contains(L"account_type")&&!options.at(L"account_type").empty()){
                    auto const& acct=options.at(L"account_type");
                    if(acct==L"personal")name+=L" · "+ui::tr(L"OneDrive Personal");
                    else if(acct==L"business")name+=L" · "+ui::tr(L"OneDrive for Business");
                    else if(acct==L"auto")name+=L" · "+std::wstring(ui::chinese()?L"自动":L"Auto");
                    else name+=L" · "+acct;
                }
                if(options.contains(L"root")&&!options.at(L"root").empty())name+=L" · "+options.at(L"root");
                else name+=ui::tr(L" · Entire drive");
                storageCache_.description=std::move(name);
            }else if(backend==L"google-drive"){
                std::wstring name=ui::tr(L"Google Drive");
                if(options.contains(L"root_id")&&!options.at(L"root_id").empty()){
                    auto const& rid=options.at(L"root_id");
                    name+=rid==L"root"?(L" · "+ui::tr(L"My Drive")):(ui::tr(L" · Folder ")+rid);
                }
                if(options.contains(L"drive_id")&&!options.at(L"drive_id").empty())name+=L" · "+ui::tr(L"Shared drive");
                storageCache_.description=std::move(name);
            }else{
                std::wstring name;
                if(backend==L"local")name=ui::tr(L"Local folder");
                else if(backend==L"s3")name=ui::tr(L"S3-compatible object storage");
                else if(backend==L"webdav")name=L"WebDAV";
                else if(backend==L"sftp")name=ui::tr(L"SFTP (SSH)");
                else if(backend==L"ftp")name=L"FTP";
                else if(backend==L"ftps")name=L"FTPS";
                else name=backend.empty()?ui::tr(L"Storage"):backend;
                if(options.contains(L"endpoint"))name+=L" · "+options.at(L"endpoint");
                if(options.contains(L"bucket"))name+=L" / "+options.at(L"bucket");
                if(options.contains(L"root"))name+=L" · "+options.at(L"root");
                storageCache_.description=std::move(name);
            }
        }catch(...){
            storageCache_.parsed_ok=false;
            storageCache_.backend.clear();
            storageCache_.description=ui::tr(L"Configuration is unavailable or invalid");
        }
        return storageCache_;
    }
    std::wstring cached_direct_backend() const{
        auto const& info=cached_storage_info(storage_config_);
        return info.parsed_ok?info.backend:std::wstring{};
    }
    bool on_demand_available() const{
        if(mode_!=Mode::Server&&mode_!=Mode::Wps)return false;
        if(!wps_cloud_filter_supported())return false;
        auto folder=trim_copy(local_folder_);
        if(folder.empty())return true;
        auto filesystem=cached_volume_filesystem(folder);
        return filesystem.empty()||_wcsicmp(filesystem.c_str(),L"NTFS")==0;
    }
    void apply_mode_defaults(){
        conflict_keep_both_=mode_==Mode::Wps?initial_.wps_conflict_keep_both:true;
        delete_propagation_=mode_==Mode::Direct?initial_.direct_delete:(mode_==Mode::Wps?initial_.wps_delete:false);
        if(mode_==Mode::Wps)read_wps_deletion();
        else{wpsDeletion_.reset();wpsDeletionPath_.clear();wpsDeletionEdited_=false;}
        if(mode_==Mode::Server)on_demand_=initial_.native_cloud&&on_demand_available();
        else if(mode_==Mode::Wps)on_demand_=initial_.wps_cloud_on&&on_demand_available();
        else if(mode_==Mode::Restic)on_demand_=true;
        else on_demand_=false;
    }
    Values values() const{
        Values v;v.mode_chosen=mode_chosen_;v.mode=mode_;v.driver_mode=driver_mode_;v.processor_family=family_;
        v.cloudsync_encrypt=cloudsync_encrypt_;v.cloudsync_existing=cloudsync_existing_;v.restic_initialize=restic_initialize_;
        v.policy_sync_enabled=policy_sync_enabled_;v.policy_sync_meta_path=policy_sync_meta_path_;
        v.restic_confirm=restic_confirm_;v.cloudsync_password=cloudsync_password_;v.cloudsync_confirm=cloudsync_confirm_;
        v.server_url=server_url_;v.token=token_;
        v.storage_config=storage_config_;v.restic_password=restic_password_;v.restic_label=restic_label_;
        v.local_folder=local_folder_;v.state_folder=state_folder_;return v;
    }
    std::wstring config_file_problem() const{
        if(mode_==Mode::Server)return {};
        auto path=trim_copy(storage_config_);if(path.empty())return {};
        std::error_code ec;
        if(!fs::is_regular_file(fs::path(path),ec)||ec)return L"The selected storage configuration file does not exist.";
        auto const& info=cached_storage_info(path);
        if(!info.parsed_ok)return L"The selected file is not a valid CloudSync storage configuration.";
        auto const& backend=info.backend;
        try{if(!family_||required_storage_family(read_storage_json(fs::path(path)))!=*family_)return L"The selected storage has a different or missing preprocessor family. Existing storage cannot change family.";}
        catch(...){return L"The selected storage has a missing or invalid preprocessor family. Existing bytes were retained.";}
        if(mode_==Mode::Direct){
            if(backend==L"wps")return L"The selected configuration is for WPS 365. Choose WPS 365 as the connection type, or choose a direct-storage configuration.";
            if(backend!=L"local"&&backend!=L"s3"&&backend!=L"webdav"&&backend!=L"sftp"&&backend!=L"ftp"&&backend!=L"ftps")
                return L"Unsupported direct-storage backend. Choose local storage, S3, WebDAV, FTP, FTPS or SFTP.";
            return {};
        }
        if(mode_==Mode::Wps){
            if(backend!=L"wps")return L"The selected configuration must be a WPS 365 configuration. Complete the WPS 365 guided setup first.";
            return {};
        }
        if(mode_==Mode::OneDrive){
            std::wstring err;
            auto raw=cloud_drive_config_ui::read_json_file(fs::path(path),err);
            if(!raw)return err.empty()?L"The selected OneDrive JSON configuration could not be read.":err;
            if(!cloud_drive_config_ui::parse_onedrive_json(*raw,&err))
                return err.empty()?L"Choose a Microsoft OneDrive JSON configuration with backend onedrive.":err;
            return {};
        }
        if(mode_==Mode::GoogleDrive){
            std::wstring err;
            auto raw=cloud_drive_config_ui::read_json_file(fs::path(path),err);
            if(!raw)return err.empty()?L"The selected Google Drive JSON configuration could not be read.":err;
            if(!cloud_drive_config_ui::parse_google_drive_json(*raw,&err))
                return err.empty()?L"Choose a Google Drive JSON configuration with backend google-drive.":err;
            return {};
        }
        if(mode_==Mode::Restic){if(backend!=L"local"&&backend!=L"s3"&&backend!=L"webdav"&&backend!=L"sftp"&&backend!=L"ftp"&&backend!=L"ftps")return L"Restic is not qualified for this storage driver.";return {};}
        return {};
    }
    std::wstring full_validation(Step step) const{
        if(step==Step::Welcome)return validation_problem(Step::Welcome,values());
        auto family=validation_problem(Step::Family,values());if(!family.empty())return family;
        if(step==Step::Family)return {};
        auto configured=configure_problem(values());if(!configured.empty())return configured;
        auto config=config_file_problem();if(!config.empty())return config;
        if(static_cast<int>(step)>=static_cast<int>(Step::Encryption)){
            auto encryption=validation_problem(Step::Encryption,values());if(!encryption.empty())return encryption;
            if(family_==processor_family_ui::Family::Restic){
                if(restic_initialize_){
                    if(!fresh_storage_config(storage_config_)||!host_.restic_format_writer_ready||!host_.restic_format_writer_ready(storage_config_,restic_compatible_))
                        return ui::chinese()?L"所选仓库格式暂不可创建；必须明确选择实际可用格式。":L"The selected repository format is unavailable; explicitly choose a qualified format.";
                }else{
                    // Without a recorded format the agent asks the repository itself and refuses
                    // everything but the proven standard format.
                    try{auto format=storage_format_field(read_storage_json(fs::path(storage_config_)),L"restic_repository_format");
                        if(format&&*format!=L"restic_sha256"&&*format!=L"native_blake3")
                            return L"Existing repository format must first be verified; no guessing or conversion.";
                    }catch(...){return L"Cannot verify the existing repository format.";}
                }
            }
        }
        if(static_cast<int>(step)>=static_cast<int>(Step::Folder)){
            auto folder=validation_problem(Step::Folder,values());if(!folder.empty())return folder;
            if(mode_==Mode::Restic){
                const auto filesystem=cached_volume_filesystem(trim_copy(local_folder_));
                if(!filesystem.empty()&&_wcsicmp(filesystem.c_str(),L"NTFS")!=0)
                    return ui::chinese()?L"Restic 需要 NTFS 文件夹和 Windows Cloud Filter。请选择 NTFS 文件夹；此模式不能关闭按需文件。":L"Restic requires an NTFS folder and Windows Cloud Filter. Choose an NTFS folder; Files On-Demand cannot be turned off in this mode.";
            }
        }
        if(mode_==Mode::Direct&&static_cast<int>(step)>=static_cast<int>(Step::Safety)){
            auto choice=direct_start_choice();
            if(choice==DirectStartChoice::Unchosen)return L"Choose whether to use an existing synchronization destination and its original index or initialize a new empty destination.";
            if(initial_.connected&&choice==DirectStartChoice::InitializeEmpty)return L"Disconnect before initializing a new synchronization destination.";
        }
        return {};
    }
    std::wstring describe_storage() const{
        if(trim_copy(storage_config_).empty())return ui::tr(L"No storage configuration selected yet");
        return cached_storage_info(storage_config_).description;
    }

    void close_and_notify(bool skipped,bool connected){
        active_=false;browsing_=false;connecting_=false;testing_=false;first_sync_identity_hold_=false;
        cancel_active_test_handle();
        ++render_generation_;++test_generation_;
        invalidate_io_caches();
        if(root_)root_.Visibility(Visibility::Collapsed);
        clear_visual_tree();
        clear_secrets();reset_control_refs();
        auto callback=host_.closed;if(callback)callback(skipped,connected);
    }
    void invalidate_direct_choice_if_binding_changed(){
        if(direct_choice_!=DirectStartChoice::Unchosen&&direct_start_choice()==DirectStartChoice::Unchosen)direct_choice_=DirectStartChoice::Unchosen;
    }
    void capture_controls(){
        if(serverUrlBox_)server_url_=trim_copy(std::wstring(serverUrlBox_.Text()));
        if(tokenBox_)token_=std::wstring(tokenBox_.Password());
        if(serverSecurityCard_)server_security_=serverSecurityCard_->value();
        if(storagePathBox_&&mode_!=Mode::Wps)storage_config_=trim_copy(std::wstring(storagePathBox_.Text()));
        if(resticPasswordBox_)restic_password_=std::wstring(resticPasswordBox_.Password());
        if(resticConfirmBox_)restic_confirm_=std::wstring(resticConfirmBox_.Password());
        if(cloudsyncPasswordBox_)cloudsync_password_=std::wstring(cloudsyncPasswordBox_.Password());
        if(cloudsyncConfirmBox_)cloudsync_confirm_=std::wstring(cloudsyncConfirmBox_.Password());
        if(cryptEnable_&&!cloudsync_existing_)cloudsync_encrypt_=cryptEnable_.IsOn();
        if(resticInitializeToggle_)restic_initialize_=resticInitializeToggle_.IsOn();
        if(wizardSplitChecksum_)split_checksum_compatible_=wizardSplitChecksum_.IsChecked()&&wizardSplitChecksum_.IsChecked().Value();
        if(wizardSplitHash_)split_checksum_rclone_=wizardSplitHash_.SelectedIndex();
        if(wizardResticCompatible_)restic_compatible_=wizardResticCompatible_.IsChecked()&&wizardResticCompatible_.IsChecked().Value();
        if(resticCompression_){int i=resticCompression_.SelectedIndex();restic_compression_level_=i<=0?std::optional<int>{}:i==1?std::optional<int>{0}:i<=8?std::optional<int>{i-9}:std::optional<int>{i-8};}
        if(resticLabelBox_)restic_label_=trim_copy(std::wstring(resticLabelBox_.Text()));
        if(rootBox_)local_folder_=folder_path_input::unwrap_explorer_copy(trim_copy(std::wstring(rootBox_.Text())));
        if(stateBox_)state_folder_=folder_path_input::unwrap_explorer_copy(trim_copy(std::wstring(stateBox_.Text())));
        if(automatic_state_)state_folder_=recommended_index_directory();
        if(rememberToggle_)remember_token_=rememberToggle_.IsOn();
        if(mode_==Mode::Wps&&conflictLatestBtn_)conflict_keep_both_=!(conflictLatestBtn_.IsChecked()&&conflictLatestBtn_.IsChecked().Value());
        if(mode_==Mode::Direct&&deleteToggle_&&direct_deletion_ui::can_request(cached_direct_backend()))delete_propagation_=deleteToggle_.IsOn();
        if((mode_==Mode::Server||mode_==Mode::Wps)&&onDemandToggle_)on_demand_=onDemandToggle_.IsOn()&&on_demand_available();
        if(mode_==Mode::Restic)on_demand_=true;
        if(mountToggle_)mount_after_=mountToggle_.IsOn();
        if(policySyncToggle_)policy_sync_enabled_=policySyncToggle_.IsOn();
        if(policySyncPathBox_)policy_sync_meta_path_=trim_copy(std::wstring(policySyncPathBox_.Text()));
        invalidate_direct_choice_if_binding_changed();
    }
    // Scope edits clear the previous explicit initialization decision.
    void on_edit(){
        if(testing_||connecting_||connected_)return;
        invalidate_direct_choice_if_binding_changed();
        error_.clear();test_passed_=false;test_message_.clear();test_status_kind_=0;status_.clear();status_kind_=0;
        if(errorText_){errorText_.Text(L"");errorText_.Visibility(Visibility::Collapsed);}
        if(testStatus_){testStatus_.Text(L"");testStatus_.Visibility(Visibility::Collapsed);}
        if(testSpinner_){testSpinner_.IsActive(false);testSpinner_.Visibility(Visibility::Collapsed);}
        if(statusText_){statusText_.Text(L"");statusText_.Visibility(Visibility::Collapsed);}
        if(statusSpinner_){statusSpinner_.IsActive(false);statusSpinner_.Visibility(Visibility::Collapsed);}
        update_footer_labels();
    }
    void invalidate_test(){
        test_passed_=false;test_message_.clear();test_status_kind_=0;
        if(testStatus_){testStatus_.Text(L"");testStatus_.Visibility(Visibility::Collapsed);}
        if(testSpinner_){testSpinner_.IsActive(false);testSpinner_.Visibility(Visibility::Collapsed);}
    }
    void style_mode_cards(){
        if(!root_)return;
        auto accentFill=accent_fill_brush(theme_);
        auto accentText=accent_text_brush(theme_);
        auto idleBorder=card_border_brush(theme_);
        auto idleBg=card_bg_brush(theme_);
        auto selectedBg=::theme_brushes::subtle_secondary_brush(theme_);
        for(int i=0;i<mode_count;++i){
            if(modeIcons_[i])modeIcons_[i].Foreground(accentText);
            if(!modeCards_[i])continue;
            bool selected=mode_chosen_&&static_cast<int>(driver_mode_)==i;
            modeCards_[i].BorderBrush(selected?accentFill:idleBorder);
            modeCards_[i].Background(selected?selectedBg:idleBg);
            modeCards_[i].BorderThickness({selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0});
        }
        auto styleCloudCard=[&](Border const& card,FontIcon const& icon,Mode target){
            if(icon)icon.Foreground(accentText);
            if(!card)return;
            bool selected=mode_chosen_&&driver_mode_==target;
            card.BorderBrush(selected?accentFill:idleBorder);
            card.Background(selected?selectedBg:idleBg);
            card.BorderThickness({selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0});
        };
        styleCloudCard(oneDriveCard_,oneDriveIcon_,Mode::OneDrive);
        styleCloudCard(googleDriveCard_,googleDriveIcon_,Mode::GoogleDrive);
        auto styleChoiceCard=[&](Border const& card,FontIcon const& icon,bool selected){
            if(icon)icon.Foreground(accentText);
            if(!card)return;
            card.BorderBrush(selected?accentFill:idleBorder);
            card.Background(selected?selectedBg:idleBg);
            card.BorderThickness({selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0});
        };
        styleChoiceCard(intentCreateCard_,intentCreateIcon_,config_intent_==ConfigIntent::CreateNew);
        styleChoiceCard(intentImportCard_,intentImportIcon_,config_intent_==ConfigIntent::ImportExisting);
        styleChoiceCard(cloudAppOfficialCard_,cloudAppOfficialIcon_,cloud_app_choice_==CloudDriveAppChoice::OfficialApp);
        styleChoiceCard(cloudAppCustomCard_,cloudAppCustomIcon_,cloud_app_choice_==CloudDriveAppChoice::CustomApp);
    }
    void set_button_label(Button const& target,std::wstring const& english,bool dynamic=false){
        auto shown=dynamic?english:ui::tr(english);
        if(auto label=target.Content().try_as<TextBlock>())label.Text(hstring(shown));
        else target.Content(box_value(hstring(shown)));
        Automation::AutomationProperties::SetName(target,hstring(shown));
    }
    void update_footer_labels(){
        if(!nextBtn_)return;
        if(step_==Step::Review){set_button_label(nextBtn_,connect_action_label(mode_));}
        else{set_button_label(nextBtn_,L"Next");}
    }
    bool fixed_review_error() const{return step_==Step::Review&&connecting_&&!error_.empty();}
    void append_error(StackPanel const& body){
        errorText_=TextBlock();errorText_.TextWrapping(TextWrapping::Wrap);errorText_.Foreground(critical_brush(theme_));
        errorText_.IsTextSelectionEnabled(true);
        errorText_.Text(hstring(error_));errorText_.Visibility(error_.empty()?Visibility::Collapsed:Visibility::Visible);
        Automation::AutomationProperties::SetLiveSetting(errorText_,Automation::Peers::AutomationLiveSetting::Assertive);
        Automation::AutomationProperties::SetAutomationId(errorText_,hstring(L"WizardError"));
        body.Children().Append(errorText_);
    }
    void append_status(StackPanel const& body){
        auto testRow=Grid();testRow.ColumnSpacing(8);col_def(testRow,GridUnitType::Auto);col_def(testRow,GridUnitType::Star);
        testSpinner_=ProgressRing();testSpinner_.Width(16);testSpinner_.Height(16);testSpinner_.VerticalAlignment(VerticalAlignment::Center);
        testSpinner_.IsActive(testing_);testSpinner_.Visibility(testing_?Visibility::Visible:Visibility::Collapsed);
        testRow.Children().Append(testSpinner_);
        testStatus_=TextBlock();testStatus_.TextWrapping(TextWrapping::Wrap);testStatus_.Text(hstring(test_message_));
        testStatus_.IsTextSelectionEnabled(true);testStatus_.VerticalAlignment(VerticalAlignment::Center);
        testStatus_.Visibility(test_message_.empty()?Visibility::Collapsed:Visibility::Visible);
        testStatus_.Foreground(feedback_brush(test_status_kind_));
        testStatus_.Opacity(test_message_.empty()?0.0:1.0);
        Automation::AutomationProperties::SetLiveSetting(testStatus_,Automation::Peers::AutomationLiveSetting::Polite);
        Automation::AutomationProperties::SetAutomationId(testStatus_,hstring(L"WizardTestStatus"));
        Grid::SetColumn(testStatus_,1);testRow.Children().Append(testStatus_);
        body.Children().Append(testRow);

        auto statusRow=Grid();statusRow.ColumnSpacing(8);col_def(statusRow,GridUnitType::Auto);col_def(statusRow,GridUnitType::Star);
        statusSpinner_=ProgressRing();statusSpinner_.Width(16);statusSpinner_.Height(16);statusSpinner_.VerticalAlignment(VerticalAlignment::Center);
        const bool showConnectSpinner=connecting_&&!status_.empty()&&!can_resume_first_sync();
        statusSpinner_.IsActive(showConnectSpinner);statusSpinner_.Visibility(showConnectSpinner?Visibility::Visible:Visibility::Collapsed);
        statusRow.Children().Append(statusSpinner_);
        statusText_=TextBlock();statusText_.TextWrapping(TextWrapping::Wrap);statusText_.Text(hstring(status_));
        statusText_.IsTextSelectionEnabled(true);statusText_.VerticalAlignment(VerticalAlignment::Center);
        statusText_.Visibility(status_.empty()?Visibility::Collapsed:Visibility::Visible);
        statusText_.Foreground(feedback_brush(status_kind_));
        Automation::AutomationProperties::SetLiveSetting(statusText_,Automation::Peers::AutomationLiveSetting::Polite);
        Automation::AutomationProperties::SetAutomationId(statusText_,hstring(L"WizardStatus"));
        Grid::SetColumn(statusText_,1);statusRow.Children().Append(statusText_);
        body.Children().Append(statusRow);
    }

    void render(bool reset_position=false,bool diagnoseFreshWps=false){
        if(!active_||!body_)return;
        auto generation=++render_generation_;
        reset_control_refs();
        clear_visual_tree();
        review_text_.clear();
        auto eyebrow=StackPanel();eyebrow.Orientation(Orientation::Horizontal);eyebrow.Spacing(8);
        eyebrowIcon_=glyph(L"\uE945",15);eyebrowIcon_.Foreground(accent_text_brush(theme_));eyebrow.Children().Append(eyebrowIcon_);
        eyebrowText_=text(L"Setup wizard",13,true);eyebrowText_.Foreground(accent_text_brush(theme_));eyebrow.Children().Append(eyebrowText_);
        if(step_!=Step::Welcome)header_.Children().Append(eyebrow);
        titleBlock_=text(hstring(ui::tr(step_title(step_))),24,true);heading(titleBlock_);header_.Children().Append(titleBlock_);
        stepBlock_=subdued(hstring(step_==Step::Result?ui::tr(L"Complete"):ui::tr(step_label(step_))),12);header_.Children().Append(stepBlock_);
        stepBar_=ProgressBar();stepBar_.Minimum(0);stepBar_.Maximum(wizard_step_count);stepBar_.Value(step_==Step::Result?wizard_step_count:static_cast<double>(step_)+1.0);
        stepBar_.Height(4);stepBar_.Foreground(accent_fill_brush(theme_));stepBar_.Background(brush(128,128,128,40));stepBar_.Margin({0,6,0,0});
        Automation::AutomationProperties::SetName(stepBar_,ui::htr(L"Setup wizard progress"));
        Automation::AutomationProperties::SetAutomationId(stepBar_,hstring(L"WizardProgress"));
        header_.Children().Append(stepBar_);
        switch(step_){
            case Step::Welcome:render_welcome();break;
            case Step::Family:render_family();break;
            case Step::Configure:render_configure();break;
            case Step::Encryption:render_encryption();break;
            case Step::Folder:render_folder();break;
            case Step::Safety:render_safety();break;
            case Step::Review:render_review();break;
            case Step::Result:render_result();break;
        }
        render_footer();
        bodyScroll_.IsTabStop(step_==Step::Safety||bodyDefaultTabStop_);
        Automation::AutomationProperties::SetAutomationId(bodyScroll_,hstring(step_==Step::Safety?L"WizardSafetyContent":L"WizardBodyScroll"));
        if(reset_position){
            // A new step is a new reading context. ScrollViewer otherwise
            // carries the previous step's offset through the rebuilt content.
            auto weak=weak_from_this();
            bodyScroll_.DispatcherQueue().TryEnqueue([weak,generation,diagnoseFreshWps]{
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=generation)return;
                self->bodyScroll_.UpdateLayout();
                Control target{nullptr};
                switch(self->step_){
                    case Step::Welcome:
                        if(self->mode_chosen_&&self->driver_mode_==Mode::OneDrive)target=self->oneDriveBtn_;
                        else if(self->mode_chosen_&&self->driver_mode_==Mode::GoogleDrive)target=self->googleDriveBtn_;
                        else target=self->modeButtons_[self->mode_chosen_?static_cast<int>(self->driver_mode_):0];
                        break;
                    case Step::Family:target=self->familyCloudBtn_;break;
                    case Step::Encryption:target=self->resticPasswordBox_?self->resticPasswordBox_.as<Control>():self->cryptEnable_.as<Control>();break;
                    case Step::Configure:
                        if(self->mode_==Mode::Server)target=self->serverUrlBox_;
                        else if(self->config_intent_==ConfigIntent::ImportExisting)target=self->chooseConfigBtn_?self->chooseConfigBtn_.as<Control>():self->storagePathBox_.as<Control>();
                        else if(self->mode_==Mode::Wps)target=self->openWpsBtn_&&self->openWpsBtn_.IsEnabled()?self->openWpsBtn_:self->chooseConfigBtn_;
                        else if(is_cloud_drive_mode(self->mode_)){
                            if(self->cloud_app_choice_==CloudDriveAppChoice::OfficialApp&&self->switchToCustomAppBtn_&&self->switchToCustomAppBtn_.Visibility()==Visibility::Visible)
                                target=self->switchToCustomAppBtn_;
                            else if(self->createCloudDriveBtn_&&self->createCloudDriveBtn_.IsEnabled())
                                target=self->createCloudDriveBtn_;
                            else target=self->intentCreateBtn_;
                        }
                        else target=self->editConfigBtn_&&self->editConfigBtn_.IsEnabled()?self->editConfigBtn_:self->chooseConfigBtn_;
                        break;
                    case Step::Folder:target=self->rootBox_;break;
                    case Step::Safety:break;
                    case Step::Review:target=self->nextBtn_;break;
                    case Step::Result:target=self->doneBtn_;break;
                }
                auto resetScroll=[&]{self->bodyScroll_.ChangeView(nullptr,box_value(0.0).as<Windows::Foundation::IReference<double>>(),nullptr,true);};
                if(self->step_==Step::Safety){
                    // A neutral scroll surface, not a deletion/connection action, is the first keyboard stop.
                    resetScroll();
                    self->bodyScroll_.Focus(FocusState::Programmatic);
                    auto focused=Microsoft::UI::Xaml::Input::FocusManager::GetFocusedElement(self->root_.XamlRoot()).try_as<UIElement>();
                    if(focused!=self->bodyScroll_.as<UIElement>()){
                        auto safe=[](Control const& c){return c&&c.Visibility()==Visibility::Visible&&c.IsEnabled()&&c.IsTabStop()&&c.Focus(FocusState::Programmatic);};
                        if(!safe(self->onDemandToggle_)&&!safe(self->mountToggle_))safe(self->backBtn_);
                    }
                }else{
                    const bool diagnostic=diagnoseFreshWps&&self->step_==Step::Configure&&self->mode_==Mode::Wps&&self->storage_config_.empty();
                    auto noteTrace=[](char const* message) noexcept {try{trace(message);}catch(...){}};
                    auto noteFocus=[&](char const* stage) noexcept {
                        if(!diagnostic)return;
                        try{
                            auto xr=self->root_.XamlRoot();
                            if(!xr){noteTrace("wizard WPS focus: XamlRoot unavailable");return;}
                            auto focused=Microsoft::UI::Xaml::Input::FocusManager::GetFocusedElement(xr).try_as<Control>();
                            noteTrace(stage);
                            noteTrace(focused&&focused==target?"wizard WPS focus: target true":"wizard WPS focus: target false");
                            // This is XAML focus modality, not evidence of user input.
                            noteTrace(focused&&focused.FocusState()==FocusState::Pointer?"wizard WPS focus: pointer true":"wizard WPS focus: pointer false");
                            noteTrace(focused&&focused.FocusState()==FocusState::Keyboard?"wizard WPS focus: keyboard true":"wizard WPS focus: keyboard false");
                        }catch(...){}
                    };
                    noteFocus("wizard WPS focus: before request");
                    if(target&&target.IsEnabled()){
                        const bool requested=target.Focus(FocusState::Programmatic);
                        if(diagnostic)noteTrace(requested?"wizard WPS focus: request true":"wizard WPS focus: request false");
                    }else if(diagnostic)noteTrace("wizard WPS focus: target enabled false");
                    noteFocus("wizard WPS focus: after request");
                    resetScroll();
                    noteFocus("wizard WPS focus: after reset");
                }
            });
        }else if((!fixed_review_error()&&!error_.empty()&&errorText_)||(!test_message_.empty()&&testStatus_)||(!status_.empty()&&statusText_)){
            const bool showError=!fixed_review_error()&&!error_.empty()&&errorText_;
            const bool showTest=!showError&&!test_message_.empty()&&testStatus_;
            auto weak=weak_from_this();
            bodyScroll_.DispatcherQueue().TryEnqueue([weak,generation,showError,showTest]{
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=generation||!self->bodyScroll_)return;
                self->bodyScroll_.UpdateLayout();
                if(showError&&self->errorText_&&self->errorText_.Visibility()==Visibility::Visible)self->errorText_.StartBringIntoView();
                else if(showTest&&self->testStatus_&&self->testStatus_.Visibility()==Visibility::Visible)self->testStatus_.StartBringIntoView();
                else if(!showError&&!showTest&&self->statusText_&&self->statusText_.Visibility()==Visibility::Visible)self->statusText_.StartBringIntoView();
            });
        }
    }
    static wchar_t const* step_label(Step step){
        switch(step){
            case Step::Welcome:return L"Step 1 of 7";
            case Step::Family:return L"Step 2 of 7";
            case Step::Configure:return L"Step 3 of 7";
            case Step::Encryption:return L"Step 4 of 7";
            case Step::Folder:return L"Step 5 of 7";
            case Step::Safety:return L"Step 6 of 7";
            case Step::Review:return L"Step 7 of 7";
            default:return L"Complete";
        }
    }
    void render_welcome(){
        body_.Children().Append(text(L"How should CloudSync sync your files?",17,true));
        body_.Children().Append(subdued(L"Pick the storage driver. The next step selects the preprocessor family, which stays fixed after storage is created. Review the destination, encryption, local folder and safety choices before anything starts."));
        auto grid=Grid();grid.ColumnSpacing(12);grid.RowSpacing(12);grid.VerticalAlignment(VerticalAlignment::Top);
        // Grid::SetRow does not create definitions. Without both explicit
        // rows, WPS/Restic were laid over Server/Direct on the single row.
        row_def(grid,GridUnitType::Auto);row_def(grid,GridUnitType::Auto);
        col_def(grid,GridUnitType::Star);col_def(grid,GridUnitType::Star);
        grid.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
            auto cardsGrid=sender.template try_as<Grid>();
            auto width=args.NewSize().Width;if(!cardsGrid||width<=0)return;
            auto columns=width<560?1u:2u;
            if(cardsGrid.ColumnDefinitions().Size()==columns)return;
            cardsGrid.ColumnDefinitions().Clear();cardsGrid.RowDefinitions().Clear();
            for(uint32_t i=0;i<columns;++i)col_def(cardsGrid,GridUnitType::Star);
            auto children=cardsGrid.Children();
            for(uint32_t i=0;i<(children.Size()+columns-1)/columns;++i)row_def(cardsGrid,GridUnitType::Auto);
            for(uint32_t i=0;i<children.Size();++i){auto cardItem=children.GetAt(i).template try_as<FrameworkElement>();if(!cardItem)continue;Grid::SetRow(cardItem,static_cast<int>(i/columns));Grid::SetColumn(cardItem,static_cast<int>(i%columns));}
        });
        auto& cards=modeCards_;
        for(int index=0;index<mode_count;++index){
            auto mode=static_cast<Mode>(index);if(mode==Mode::Restic)continue; // family is a separate step
            auto border=Border();border.CornerRadius({8,8,8,8});border.Padding({2,2,2,2});
            auto radio=RadioButton();radio.GroupName(L"SetupWizardMode");radio.HorizontalAlignment(HorizontalAlignment::Stretch);
            radio.HorizontalContentAlignment(HorizontalAlignment::Stretch);radio.VerticalContentAlignment(VerticalAlignment::Top);radio.Padding({14,14,14,14});
            radio.VerticalAlignment(VerticalAlignment::Stretch);
            auto inner=Grid();inner.ColumnSpacing(10);inner.RowSpacing(6);inner.VerticalAlignment(VerticalAlignment::Top);
            col_def(inner,GridUnitType::Auto);col_def(inner,GridUnitType::Star);
            row_def(inner,GridUnitType::Auto);row_def(inner,GridUnitType::Auto);
            auto symbol=glyph(mode_card_glyph(mode),20);symbol.Foreground(accent_text_brush(theme_));symbol.VerticalAlignment(VerticalAlignment::Top);inner.Children().Append(symbol);
            auto title=text(hstring(ui::tr(mode_title(mode))),16,true);title.TextWrapping(TextWrapping::Wrap);title.VerticalAlignment(VerticalAlignment::Top);Grid::SetColumn(title,1);inner.Children().Append(title);
            auto description=subdued(hstring(ui::tr(mode_card_description(mode))),13);description.TextWrapping(TextWrapping::Wrap);Grid::SetRow(description,1);Grid::SetColumn(description,1);inner.Children().Append(description);
            radio.Content(inner);radio.IsChecked(mode_chosen_&&static_cast<int>(driver_mode_)==index);
            radio.Checked([weak=weak_from_this(),mode](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->testing_||self->connecting_||self->connected_)return;
                self->choose_mode(mode);
            });
            Automation::AutomationProperties::SetAutomationId(radio,hstring(std::wstring(L"WizardMode")+mode_key(mode)));
            Automation::AutomationProperties::SetName(radio,hstring(ui::tr(mode_title(mode))+L" — "+ui::tr(mode_card_description(mode))));
            border.Child(radio);
            Grid::SetRow(border,index/2);Grid::SetColumn(border,index%2);grid.Children().Append(border);
            cards[index]=border;modeButtons_[index]=radio;modeIcons_[index]=symbol;
        }
        body_.Children().Append(grid);

        auto cloudHeading=text(hstring(ui::chinese()?L"云盘同步":L"Cloud Drives"),15,true);
        cloudHeading.Margin({0,6,0,0});
        body_.Children().Append(cloudHeading);
        auto cloudGrid=Grid();cloudGrid.ColumnSpacing(12);cloudGrid.RowSpacing(12);cloudGrid.VerticalAlignment(VerticalAlignment::Top);
        row_def(cloudGrid,GridUnitType::Auto);
        col_def(cloudGrid,GridUnitType::Star);col_def(cloudGrid,GridUnitType::Star);
        cloudGrid.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
            auto cardsGrid=sender.template try_as<Grid>();
            auto width=args.NewSize().Width;if(!cardsGrid||width<=0)return;
            auto columns=width<560?1u:2u;
            if(cardsGrid.ColumnDefinitions().Size()==columns)return;
            cardsGrid.ColumnDefinitions().Clear();cardsGrid.RowDefinitions().Clear();
            for(uint32_t i=0;i<columns;++i)col_def(cardsGrid,GridUnitType::Star);
            auto children=cardsGrid.Children();
            for(uint32_t i=0;i<(children.Size()+columns-1)/columns;++i)row_def(cardsGrid,GridUnitType::Auto);
            for(uint32_t i=0;i<children.Size();++i){auto cardItem=children.GetAt(i).template try_as<FrameworkElement>();if(!cardItem)continue;Grid::SetRow(cardItem,static_cast<int>(i/columns));Grid::SetColumn(cardItem,static_cast<int>(i%columns));}
        });
        auto makeCloudDriveCard=[&](Mode mode,wchar_t const* automationId,std::wstring const& titleText,std::wstring const& descText,int col,Border& outCard,RadioButton& outBtn,FontIcon& outIcon){
            auto border=Border();border.CornerRadius({8,8,8,8});border.Padding({2,2,2,2});
            auto radio=RadioButton();radio.GroupName(L"SetupWizardMode");radio.HorizontalAlignment(HorizontalAlignment::Stretch);
            radio.HorizontalContentAlignment(HorizontalAlignment::Stretch);radio.VerticalContentAlignment(VerticalAlignment::Top);radio.Padding({14,14,14,14});
            radio.VerticalAlignment(VerticalAlignment::Stretch);
            auto inner=Grid();inner.ColumnSpacing(10);inner.RowSpacing(6);inner.VerticalAlignment(VerticalAlignment::Top);
            col_def(inner,GridUnitType::Auto);col_def(inner,GridUnitType::Star);
            row_def(inner,GridUnitType::Auto);row_def(inner,GridUnitType::Auto);
            auto symbol=glyph(mode_card_glyph(mode),20);symbol.Foreground(accent_text_brush(theme_));symbol.VerticalAlignment(VerticalAlignment::Top);inner.Children().Append(symbol);
            auto title=raw_text(hstring(titleText),16,true);title.TextWrapping(TextWrapping::Wrap);title.VerticalAlignment(VerticalAlignment::Top);Grid::SetColumn(title,1);inner.Children().Append(title);
            auto description=raw_subdued(hstring(descText),13);description.TextWrapping(TextWrapping::Wrap);Grid::SetRow(description,1);Grid::SetColumn(description,1);inner.Children().Append(description);
            radio.Content(inner);radio.IsChecked(mode_chosen_&&mode_==mode);
            radio.Checked([weak=weak_from_this(),mode](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->testing_||self->connecting_||self->connected_)return;
                self->choose_mode(mode);
            });
            Automation::AutomationProperties::SetAutomationId(radio,hstring(automationId));
            Automation::AutomationProperties::SetName(radio,hstring(titleText+L" — "+descText));
            border.Child(radio);
            Grid::SetRow(border,0);Grid::SetColumn(border,col);cloudGrid.Children().Append(border);
            outCard=border;outBtn=radio;outIcon=symbol;
        };
        makeCloudDriveCard(
            Mode::OneDrive,L"WizardChoiceOneDrive",
            ui::chinese()?L"Microsoft OneDrive（个人版和企业版）":L"Microsoft OneDrive (Personal & Business)",
            ui::chinese()?L"双向同步普通文件。下一步可选择创建新配置或导入现有配置，默认不传播删除。":L"Two-way ordinary-file sync. Next, choose whether to create a new config or import an existing one. Deletion propagation stays off.",
            0,oneDriveCard_,oneDriveBtn_,oneDriveIcon_);
        makeCloudDriveCard(
            Mode::GoogleDrive,L"WizardChoiceGoogleDrive",
            L"Google Drive",
            ui::chinese()?L"双向同步普通文件。下一步可选择创建新配置或导入现有配置，默认不传播删除。":L"Two-way ordinary-file sync. Next, choose whether to create a new config or import an existing one. Deletion propagation stays off.",
            1,googleDriveCard_,googleDriveBtn_,googleDriveIcon_);
        body_.Children().Append(cloudGrid);

        style_mode_cards();
        body_.Children().Append(subdued(L"Not sure? CloudSync Server is for a server you or your team run. Direct storage works without a CloudSync server. WPS 365, OneDrive and Google Drive sync with your cloud drives."));
        append_error(body_);append_status(body_);
    }
    TextBox path_box(std::wstring const& value,std::wstring const& id,bool read_only=false){
        auto box=TextBox();box.IsReadOnly(read_only);box.Text(hstring(value));box.TextWrapping(TextWrapping::Wrap);
        box.MaxHeight(96);ScrollViewer::SetVerticalScrollBarVisibility(box,ScrollBarVisibility::Auto);
        Automation::AutomationProperties::SetAutomationId(box,hstring(id));return box;
    }
    void update_configure_visibility(){
        const bool isCreate=config_intent_==ConfigIntent::CreateNew;
        if(createSectionCard_)createSectionCard_.Visibility(isCreate?Visibility::Visible:Visibility::Collapsed);
        if(importSectionCard_)importSectionCard_.Visibility(isCreate?Visibility::Collapsed:Visibility::Visible);
        if(is_cloud_drive_mode(mode_)){
            const bool isOfficial=cloud_app_choice_==CloudDriveAppChoice::OfficialApp;
            if(cloudAppOfficialPanel_)cloudAppOfficialPanel_.Visibility(isOfficial?Visibility::Visible:Visibility::Collapsed);
            if(cloudAppCustomPanel_)cloudAppCustomPanel_.Visibility(isOfficial?Visibility::Collapsed:Visibility::Visible);
            if(cloudDriveEnvCard_){
                cloudDriveEnvCard_.Visibility(trim_copy(storage_config_).empty()?Visibility::Collapsed:Visibility::Visible);
            }
        }
        style_mode_cards();
    }
    void set_config_intent(ConfigIntent intent){
        if(!active_||testing_||connecting_||connected_)return;
        config_intent_=intent;
        if(intentCreateBtn_&&(!intentCreateBtn_.IsChecked()||intentCreateBtn_.IsChecked().Value()!=(intent==ConfigIntent::CreateNew)))
            intentCreateBtn_.IsChecked(intent==ConfigIntent::CreateNew);
        if(intentImportBtn_&&(!intentImportBtn_.IsChecked()||intentImportBtn_.IsChecked().Value()!=(intent==ConfigIntent::ImportExisting)))
            intentImportBtn_.IsChecked(intent==ConfigIntent::ImportExisting);
        update_configure_visibility();
    }
    void set_cloud_app_choice(CloudDriveAppChoice choice){
        if(!active_||testing_||connecting_||connected_)return;
        cloud_app_choice_=choice;
        if(cloudAppOfficialBtn_&&(!cloudAppOfficialBtn_.IsChecked()||cloudAppOfficialBtn_.IsChecked().Value()!=(choice==CloudDriveAppChoice::OfficialApp)))
            cloudAppOfficialBtn_.IsChecked(choice==CloudDriveAppChoice::OfficialApp);
        if(cloudAppCustomBtn_&&(!cloudAppCustomBtn_.IsChecked()||cloudAppCustomBtn_.IsChecked().Value()!=(choice==CloudDriveAppChoice::CustomApp)))
            cloudAppCustomBtn_.IsChecked(choice==CloudDriveAppChoice::CustomApp);
        update_configure_visibility();
    }
    UIElement build_intent_selector(size_t rendered,std::wstring const& createTitle,std::wstring const& createDesc,std::wstring const& importTitle,std::wstring const& importDesc){
        auto section=StackPanel();section.Spacing(8);
        section.Children().Append(raw_text(hstring(ui::chinese()?L"你希望如何开始？":L"How would you like to start?"),15,true));
        auto grid=Grid();grid.ColumnSpacing(12);grid.RowSpacing(10);grid.VerticalAlignment(VerticalAlignment::Top);
        row_def(grid,GridUnitType::Auto);
        col_def(grid,GridUnitType::Star);col_def(grid,GridUnitType::Star);
        grid.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
            auto cardsGrid=sender.template try_as<Grid>();
            auto width=args.NewSize().Width;if(!cardsGrid||width<=0)return;
            auto columns=width<520?1u:2u;
            if(cardsGrid.ColumnDefinitions().Size()==columns)return;
            cardsGrid.ColumnDefinitions().Clear();cardsGrid.RowDefinitions().Clear();
            for(uint32_t i=0;i<columns;++i)col_def(cardsGrid,GridUnitType::Star);
            auto children=cardsGrid.Children();
            for(uint32_t i=0;i<(children.Size()+columns-1)/columns;++i)row_def(cardsGrid,GridUnitType::Auto);
            for(uint32_t i=0;i<children.Size();++i){auto cardItem=children.GetAt(i).template try_as<FrameworkElement>();if(!cardItem)continue;Grid::SetRow(cardItem,static_cast<int>(i/columns));Grid::SetColumn(cardItem,static_cast<int>(i%columns));}
        });
        auto makeCard=[&](ConfigIntent intent,wchar_t const* autoId,wchar_t const* glyphCode,std::wstring const& titleText,std::wstring const& descText,int col,Border& outCard,RadioButton& outBtn,FontIcon& outIcon){
            auto border=Border();border.CornerRadius({8,8,8,8});border.Padding({2,2,2,2});
            auto radio=RadioButton();radio.GroupName(L"WizardConfigIntent");radio.HorizontalAlignment(HorizontalAlignment::Stretch);
            radio.HorizontalContentAlignment(HorizontalAlignment::Stretch);radio.VerticalContentAlignment(VerticalAlignment::Top);
            radio.Padding({12,12,12,12});radio.VerticalAlignment(VerticalAlignment::Stretch);
            radio.IsEnabled(!testing_&&!connecting_);
            auto inner=Grid();inner.ColumnSpacing(10);inner.RowSpacing(4);inner.VerticalAlignment(VerticalAlignment::Top);
            col_def(inner,GridUnitType::Auto);col_def(inner,GridUnitType::Star);
            row_def(inner,GridUnitType::Auto);row_def(inner,GridUnitType::Auto);
            auto symbol=glyph(glyphCode,18);symbol.Foreground(accent_text_brush(theme_));symbol.VerticalAlignment(VerticalAlignment::Top);inner.Children().Append(symbol);
            auto title=raw_text(hstring(titleText),14,true);title.TextWrapping(TextWrapping::Wrap);Grid::SetColumn(title,1);inner.Children().Append(title);
            auto desc=raw_subdued(hstring(descText),12);desc.TextWrapping(TextWrapping::Wrap);Grid::SetRow(desc,1);Grid::SetColumn(desc,1);inner.Children().Append(desc);
            radio.Content(inner);radio.IsChecked(config_intent_==intent);
            radio.Checked([weak=weak_from_this(),rendered,intent](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=rendered||self->testing_||self->connecting_||self->connected_)return;
                self->config_intent_=intent;
                self->update_configure_visibility();
            });
            Automation::AutomationProperties::SetAutomationId(radio,hstring(autoId));
            Automation::AutomationProperties::SetName(radio,hstring(titleText+L" — "+descText));
            border.Child(radio);
            Grid::SetRow(border,0);Grid::SetColumn(border,col);grid.Children().Append(border);
            outCard=border;outBtn=radio;outIcon=symbol;
        };
        makeCard(ConfigIntent::CreateNew,L"WizardIntentCreateNew",L"\uE710",createTitle,createDesc,0,intentCreateCard_,intentCreateBtn_,intentCreateIcon_);
        makeCard(ConfigIntent::ImportExisting,L"WizardIntentImportExisting",L"\uE8E5",importTitle,importDesc,1,intentImportCard_,intentImportBtn_,intentImportIcon_);
        section.Children().Append(grid);
        return section;
    }
    void choose_family(processor_family_ui::Family choice){
        if(!active_||testing_||connecting_||connected_||initial_.configured||!processor_family_ui::permitted(choice,settings_mode_index(driver_mode_)))return;
        if(family_==choice)return;
        // Family selection changes only fresh draft state. Never rewrite an
        // existing storage configuration to match the selection.
        family_=choice;mode_=choice==processor_family_ui::Family::Restic?Mode::Restic:driver_mode_;
        if(!storage_config_.empty()){
            try{if(required_storage_family(read_storage_json(fs::path(storage_config_)))!=choice){storage_config_.clear();fresh_storage_path_.clear();}}
            catch(...){storage_config_.clear();fresh_storage_path_.clear();}
        }
        storageCache_.valid=false;config_intent_=default_config_intent(storage_config_);apply_mode_defaults();
        error_.clear();render();
    }
    void render_family(){
        using F=processor_family_ui::Family;
        body_.Children().Append(raw_text(hstring(ui::chinese()?L"选择前处理器大类":L"Choose the preprocessor family"),17,true));
        body_.Children().Append(raw_subdued(hstring(ui::chinese()?L"存储驱动与前处理器独立。存储创建后，大类不可修改。":L"Storage driver and preprocessor family are independent. The family cannot change after storage is created.")));
        auto make=[&](F option,wchar_t const* id,wchar_t const* title,wchar_t const* desc){
            auto b=RadioButton();b.GroupName(L"WizardProcessorFamily");b.IsChecked(family_&&*family_==option);
            auto box=StackPanel();box.Spacing(6);box.Children().Append(raw_text(hstring(title),15,true));box.Children().Append(raw_subdued(hstring(desc),13));b.Content(box);
            b.IsEnabled(!initial_.configured&&processor_family_ui::permitted(option,settings_mode_index(driver_mode_)));
            b.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(b,hstring(id));
            b.Checked([weak=weak_from_this(),option](auto&&,auto&&){if(auto self=weak.lock())self->choose_family(option);});
            body_.Children().Append(b);return b;
        };
        familyCloudBtn_=make(F::CloudSync,L"WizardFamilyCloudSync",ui::chinese()?L"CloudSync（默认）":L"CloudSync (default)",ui::chinese()?L"使用 CloudSync 统一前处理与同步策略。":L"Use CloudSync's shared processing and synchronization policy.");
        familyResticBtn_=make(F::Restic,L"WizardFamilyRestic",L"Restic",ui::chinese()?L"原生加密、压缩和快照仓库。当前仅允许经过验证的直接存储。":L"Native encrypted, compressed snapshot repository. Currently qualified for Direct storage only.");
        if(!processor_family_ui::restic_driver_qualified(settings_mode_index(driver_mode_)))body_.Children().Append(raw_subdued(hstring(ui::chinese()?L"此存储驱动的 Restic 仓库能力尚未验收。":L"Restic repository capability for this storage driver is not yet qualified.")));
    }
    void load_existing_encryption(){
        cloudsync_existing_=false;
        if(family_!=processor_family_ui::Family::CloudSync)return;
        if(!storage_config_.empty()&&storage_config_!=fresh_storage_path_){
            cloudsync_existing_=true;
            try{auto opts=storage_map(read_storage_json(fs::path(storage_config_)),L"options");
                auto found=opts.find(L"transform_encrypt");cloudsync_encrypt_=found!=opts.end()&&wps_cloud_option(found->second).value_or(false);
            }catch(...){cloudsync_encrypt_=false;}
        }
        if(cloudsync_existing_){for(auto* s:{&cloudsync_password_,&cloudsync_confirm_}){if(!s->empty())SecureZeroMemory(s->data(),s->size()*sizeof(wchar_t));s->clear();}}
    }
    void render_encryption(){
        const bool editable=!testing_&&!connecting_&&!connected_;
        auto panel=StackPanel();panel.Spacing(10);
        auto password_box=[&](wchar_t const* id,wchar_t const* label,std::wstring const& value){
            PasswordBox b;b.Header(box_value(hstring(label)));b.MaxLength(4096);b.PasswordRevealMode(PasswordRevealMode::Peek);b.Password(hstring(value));b.IsEnabled(editable);
            Automation::AutomationProperties::SetAutomationId(b,hstring(id));Automation::AutomationProperties::SetName(b,hstring(label));
            b.PasswordChanged([weak=weak_from_this(),generation=render_generation_](auto&&,auto&&){if(auto self=weak.lock();self&&self->render_generation_==generation){self->capture_controls();self->on_edit();}});
            panel.Children().Append(b);return b;
        };
        if(family_==processor_family_ui::Family::Restic){
            panel.Children().Append(raw_text(hstring(ui::chinese()?L"Restic 原生加密（必需）":L"Native Restic encryption (required)"),16,true));
            resticInitializeToggle_=make_toggle(ui::chinese()?L"初始化新的空仓库":L"Initialize a new empty repository",restic_initialize_);resticInitializeToggle_.IsEnabled(editable&&!initial_.configured);
            Automation::AutomationProperties::SetAutomationId(resticInitializeToggle_,L"WizardResticInitialize");panel.Children().Append(resticInitializeToggle_);
            resticInitializeToggle_.Toggled([weak=weak_from_this(),generation=render_generation_](auto const& sender,auto&&){if(auto self=weak.lock();self&&self->active_&&self->render_generation_==generation&&self->resticInitializeToggle_&&sender==self->resticInitializeToggle_&&self->resticInitializeToggle_.IsOn()!=self->restic_initialize_){self->capture_controls();self->render();}});
            resticPasswordBox_=password_box(L"WizardResticPassword",ui::chinese()?L"仓库密码":L"Repository password",restic_password_);
            if(restic_initialize_){
                wizardResticCompatible_=CheckBox();wizardResticCompatible_.Content(box_value(hstring(ui::chinese()?L"兼容标准 Restic 仓库工具":L"Compatible with standard Restic repository tools")));
                wizardResticCompatible_.IsChecked(restic_compatible_);
                wizardResticCompatible_.IsEnabled(editable&&!initial_.configured&&host_.restic_format_writer_ready&&host_.restic_format_writer_ready(storage_config_,true));
                Automation::AutomationProperties::SetAutomationId(wizardResticCompatible_,L"WizardResticCompatibility");panel.Children().Append(wizardResticCompatible_);
                panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"默认关闭：CloudSync 专用 BLAKE3 仓库，不兼容标准 Restic 工具。开启：标准 SHA-256 格式。两种格式均须加密，创建后不得转换。":L"Off by default: private CloudSync BLAKE3 repository, not usable by standard Restic tools. On: standard SHA-256 format. Encryption is mandatory for both; the format is immutable after creation.")));
                if(!host_.restic_format_writer_ready||!host_.restic_format_writer_ready(storage_config_,false))
                    panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"当前专用 BLAKE3 仓库创建尚未开放；可明确选中兼容标准格式后再创建（若可用）。":L"Private BLAKE3 repository creation is currently unavailable; explicitly choose standard compatibility to create one if available.")));
                resticConfirmBox_=password_box(L"WizardResticPasswordConfirm",ui::chinese()?L"确认仓库密码":L"Confirm repository password",restic_confirm_);
                resticCompression_=ComboBox();resticCompression_.Header(box_value(hstring(ui::chinese()?L"原生压缩":L"Native compression")));
                resticCompression_.Items().Append(box_value(hstring(ui::chinese()?L"默认 Zstd":L"Default Zstd")));resticCompression_.Items().Append(box_value(hstring(ui::chinese()?L"不压缩":L"Off")));
                for(int level=-7;level<=22;++level)if(level)resticCompression_.Items().Append(box_value(hstring(L"Zstd " + std::to_wstring(level))));
                int selected=!restic_compression_level_?0:*restic_compression_level_==0?1:*restic_compression_level_<0?*restic_compression_level_+9:*restic_compression_level_+8;
                resticCompression_.SelectedIndex(selected);Automation::AutomationProperties::SetAutomationId(resticCompression_,L"WizardResticCompression");panel.Children().Append(resticCompression_);
            }else panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"已有仓库将使用仓库密码解锁，按实际格式识别并保留既有格式与压缩配置；不进行转换。":L"Unlock the existing repository with its password. Detect and preserve its actual format and compression; no conversion.")));
            rememberToggle_=make_toggle(L"Remember credentials on this device",remember_token_);rememberToggle_.IsEnabled(editable);panel.Children().Append(rememberToggle_);
        }else{
            panel.Children().Append(raw_text(hstring(ui::chinese()?L"CloudSync 内容加密（可选）":L"CloudSync content encryption (optional)"),16,true));
            cryptEnable_=make_toggle(ui::chinese()?L"启用文件内容加密":L"Encrypt file contents",cloudsync_encrypt_);cryptEnable_.IsEnabled(editable&&!cloudsync_existing_&&driver_mode_!=Mode::Server);
            if(driver_mode_==Mode::Server)panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"此服务器连接尚未开放内容加密配置。":L"This server connection does not expose content encryption configuration.")));panel.Children().Append(cryptEnable_);
            Automation::AutomationProperties::SetAutomationId(cryptEnable_,L"WizardContentEncryption");
            cryptEnable_.Toggled([weak=weak_from_this(),generation=render_generation_](auto const& sender,auto&&){if(auto self=weak.lock();self&&self->active_&&self->render_generation_==generation&&self->cryptEnable_&&sender==self->cryptEnable_&&self->cryptEnable_.IsOn()!=self->cloudsync_encrypt_){self->capture_controls();self->render();}});
            wizardSplitChecksum_=CheckBox();wizardSplitChecksum_.Content(box_value(hstring(ui::chinese()?L"兼容 rclone / OpenList 分块校验和":L"Compatible rclone / OpenList split checksums")));
            wizardSplitChecksum_.IsChecked(!cloudsync_existing_&&split_checksum_compatible_);
            const bool compatibleReady=editable&&!initial_.configured&&!cloudsync_existing_&&host_.split_checksum_seed_ready&&host_.split_checksum_seed_ready(storage_config_);
            wizardSplitChecksum_.IsEnabled(compatibleReady);Automation::AutomationProperties::SetAutomationId(wizardSplitChecksum_,L"WizardSplitChecksumCompatibility");panel.Children().Append(wizardSplitChecksum_);
            wizardSplitHash_=ComboBox();wizardSplitHash_.Header(box_value(hstring(ui::chinese()?L"rclone 校验算法":L"rclone checksum algorithm")));wizardSplitHash_.Items().Append(box_value(hstring(L"MD5")));wizardSplitHash_.Items().Append(box_value(hstring(L"SHA1")));wizardSplitHash_.SelectedIndex(split_checksum_rclone_);
            wizardSplitHash_.IsEnabled(compatibleReady&&split_checksum_compatible_);Automation::AutomationProperties::SetAutomationId(wizardSplitHash_,L"WizardSplitChecksumRcloneAlgorithm");panel.Children().Append(wizardSplitHash_);
            wizardSplitChecksum_.Checked([weak=weak_from_this(),generation=render_generation_](auto&&,auto&&){if(auto self=weak.lock();self&&self->render_generation_==generation&&self->wizardSplitHash_)self->wizardSplitHash_.IsEnabled(self->wizardSplitChecksum_.IsEnabled());});
            wizardSplitChecksum_.Unchecked([weak=weak_from_this(),generation=render_generation_](auto&&,auto&&){if(auto self=weak.lock();self&&self->render_generation_==generation&&self->wizardSplitHash_)self->wizardSplitHash_.IsEnabled(false);});
            panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"默认关闭，仅用 BLAKE3。此处保存未来格式偏好，只有实际支持且启用分块后才生效；不会启用分块。相应格式附加一个 rclone MD5/SHA1 或 OpenList SHA-256，协议强制校验和加密完整性独立。":L"Off by default, BLAKE3 only. This saves a future format preference; it does not enable split processing. It applies only when split is supported and enabled, adding one rclone MD5/SHA1 or OpenList SHA-256 as appropriate. Required protocol checksums and encryption integrity are independent.")));
            if(!compatibleReady)panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"当前不是已确认的全新配置，或暂不能保存创建偏好；不修改原设置。":L"Fresh configuration not confirmed or creation preference unavailable; existing settings will not be changed.")));
            if(cloudsync_existing_){panel.Children().Append(raw_subdued(hstring(ui::chinese()?L"已有配置的加密设置和密钥引用保持不变。":L"The existing configuration's encryption setting and key references are preserved.")));}
            else if(cloudsync_encrypt_){cloudsyncPasswordBox_=password_box(L"WizardContentPassword",ui::chinese()?L"内容加密密码":L"Content encryption password",cloudsync_password_);cloudsyncConfirmBox_=password_box(L"WizardContentPasswordConfirm",ui::chinese()?L"确认内容加密密码":L"Confirm content encryption password",cloudsync_confirm_);}
        }
        body_.Children().Append(make_section_card(panel));
    }
    void render_configure(){
        auto connectedNote=initial_.connected;
        const bool editable=!testing_&&!connecting_;
        if(connectedNote)body_.Children().Append(text(L"CloudSync is connected. To create or edit storage or WPS 365 settings, disconnect first. You can still finish and reconnect with the current configuration.",13));
        const auto rendered=render_generation_;
        switch(mode_){
            case Mode::Server:{
                body_.Children().Append(subdued(L"Enter the server address and access token you received from the person who runs your CloudSync server. The token is sent to the server as a sign-in header; it is never added to commands, page titles or logs."));
                auto serverCardBody=StackPanel();serverCardBody.Spacing(10);
                serverUrlBox_=path_box(server_url_,L"WizardServerUrl",false);
                serverUrlBox_.IsEnabled(editable);
                serverUrlBox_.Header(box_value(ui::tr(L"Server URL")));serverUrlBox_.PlaceholderText(L"https://sync.example.com");
                Automation::AutomationProperties::SetName(serverUrlBox_,ui::htr(L"Server URL"));
                // WinUI can deliver initialization events after rebuilding the form.
                auto serverEdit=[weak=weak_from_this(),rendered](bool url){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered)return;
                    if(url){
                        if(!self->serverUrlBox_||std::wstring_view(self->serverUrlBox_.Text())==self->server_url_)return;
                    }else if(!self->tokenBox_||std::wstring_view(self->tokenBox_.Password())==self->token_)return;
                    self->on_edit();
                };
                serverUrlBox_.TextChanged([serverEdit](auto const&,auto&&){serverEdit(true);});
                serverCardBody.Children().Append(serverUrlBox_);
                tokenBox_=PasswordBox();tokenBox_.Header(box_value(ui::tr(L"Access token")));tokenBox_.PlaceholderText(ui::htr(L"Paste the access token (at least 16 characters)"));
                tokenBox_.PasswordRevealMode(PasswordRevealMode::Peek);tokenBox_.MaxLength(65536);tokenBox_.Password(hstring(token_));tokenBox_.IsEnabled(editable);
                Automation::AutomationProperties::SetAutomationId(tokenBox_,hstring(L"WizardServerToken"));Automation::AutomationProperties::SetName(tokenBox_,ui::htr(L"Access token"));
                tokenBox_.PasswordChanged([serverEdit](auto&&,auto&&){serverEdit(false);});
                serverCardBody.Children().Append(tokenBox_);
                rememberToggle_=make_toggle(L"Remember credentials on this device",remember_token_);rememberToggle_.IsEnabled(editable);
                Automation::AutomationProperties::SetAutomationId(rememberToggle_,hstring(L"WizardRememberCredentials"));
                rememberToggle_.Toggled([weak=weak_from_this(),rendered](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->rememberToggle_)return;
                    self->remember_token_=self->rememberToggle_.IsOn();
                });
                serverCardBody.Children().Append(rememberToggle_);
                serverSecurityCard_=std::make_unique<connection_security_card_ui::Card>(::connection_security_ui::Transport::Http);
                serverSecurityCard_->set(server_security_);
                // Ignore delayed initialization events from obsolete rendered controls.
                auto securityEdit=[weak=weak_from_this(),rendered](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->serverSecurityCard_||self->testing_||self->connecting_||self->connected_)return;
                    auto value=self->serverSecurityCard_->value();
                    if(value==self->server_security_)return;
                    self->server_security_=value;
                    self->on_edit();
                };
                for(auto const& check:serverSecurityCard_->controls){
                    check.IsEnabled(editable&&!connected_);
                    check.Checked(securityEdit);check.Unchecked(securityEdit);
                }
                serverCardBody.Children().Append(serverSecurityCard_->panel);
                serverCardBody.Children().Append(subdued(L"When remembered, the token is encrypted with Windows DPAPI for this Windows account. Tests sign in without changing any files.",13));
                auto testRow=StackPanel();testRow.Orientation(Orientation::Horizontal);testRow.Spacing(10);
                testBtn_=action_button(L"Test connection",L"WizardTestConnection");testBtn_.IsEnabled(!testing_&&!connecting_);
                testBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->test_access();});
                testRow.Children().Append(testBtn_);
                serverCardBody.Children().Append(testRow);
                body_.Children().Append(make_section_card(serverCardBody));
                break;
            }
            case Mode::Direct:{
                body_.Children().Append(subdued(L"Direct storage uploads new and changed files from one workspace only. Destination-only edits are not downloaded; another device must not use this same destination for Direct sync. Choose local storage, S3, WebDAV, FTP, FTPS or SFTP. Credentials are encrypted with Windows DPAPI."));
                body_.Children().Append(build_intent_selector(
                    rendered,
                    ui::chinese()?L"创建新的存储配置":L"Create a new storage config",
                    ui::chinese()?L"可视化配置本地目录、S3、WebDAV、FTP/FTPS 或 SFTP。":L"Configure a local folder, S3, WebDAV, FTP/FTPS or SFTP visually.",
                    ui::chinese()?L"导入现有配置":L"Import an existing config",
                    ui::chinese()?L"选择已有的直接存储 JSON 配置文件。":L"Select an existing direct-storage JSON configuration file."));

                auto createBody=StackPanel();createBody.Spacing(10);
                createBody.Children().Append(raw_subdued(hstring(ui::chinese()?L"点击下方按钮配置存储后端与凭据，保存后将自动回到此向导继续下一步。":L"Configure your backend and credentials below. After saving, you will return here to finish setup."),13));
                editConfigBtn_=action_button(L"Configure storage…",L"WizardConfigureStorage",true);
                editConfigBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                editConfigBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                editConfigBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->testing_||self->connecting_||self->connected_)return;
                    self->capture_controls();if(self->host_.edit_storage)self->host_.edit_storage();
                });
                createBody.Children().Append(editConfigBtn_);
                auto createSummary=text(hstring(describe_storage()),14,true);createSummary.TextWrapping(TextWrapping::Wrap);
                if(!trim_copy(storage_config_).empty())createBody.Children().Append(createSummary);
                if(connectedNote)createBody.Children().Append(subdued(L"Disconnect before using Configure storage. Choosing an existing configuration still works.",13));
                createSectionCard_=make_section_card(createBody);
                body_.Children().Append(createSectionCard_);

                auto importBody=StackPanel();importBody.Spacing(10);
                auto summary=text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);importBody.Children().Append(summary);
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",false);
                storagePathBox_.IsEnabled(editable);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));storagePathBox_.PlaceholderText(ui::htr(L"No storage configuration selected"));
                storagePathBox_.MinHeight(44);
                Automation::AutomationProperties::SetName(storagePathBox_,ui::htr(L"Configuration file"));
                auto weakDirectSummary=winrt::make_weak(summary);
                auto weakCreateSummary=winrt::make_weak(createSummary);
                storagePathBox_.TextChanged([weak=weak_from_this(),rendered,weakDirectSummary,weakCreateSummary](auto const& sender,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->storagePathBox_||sender!=self->storagePathBox_||self->testing_||self->connecting_)return;
                    self->storage_config_=trim_copy(std::wstring(self->storagePathBox_.Text()));
                    self->storageCache_.valid=false;
                    auto desc=hstring(self->describe_storage());
                    if(auto sum=weakDirectSummary.get())sum.Text(desc);
                    if(auto csum=weakCreateSummary.get())csum.Text(desc);
                    if(!self->storage_config_.empty()&&self->config_intent_!=ConfigIntent::ImportExisting){
                        self->set_config_intent(ConfigIntent::ImportExisting);
                    }
                    self->on_edit();
                });
                chooseConfigBtn_=action_button(L"Choose existing configuration…",L"WizardChooseConfig");
                chooseConfigBtn_.IsEnabled(!testing_&&!connecting_);
                chooseConfigBtn_.MinHeight(44);chooseConfigBtn_.VerticalAlignment(VerticalAlignment::Bottom);
                chooseConfigBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->browse_current_configuration();});
                auto pathRow=Grid();pathRow.ColumnSpacing(8);pathRow.RowSpacing(8);
                col_def(pathRow,GridUnitType::Star);col_def(pathRow,GridUnitType::Auto);
                row_def(pathRow,GridUnitType::Auto);row_def(pathRow,GridUnitType::Auto);
                pathRow.Children().Append(storagePathBox_);Grid::SetColumn(chooseConfigBtn_,1);pathRow.Children().Append(chooseConfigBtn_);
                pathRow.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto row=sender.template try_as<Grid>();if(!row||row.Children().Size()<2)return;
                    auto btn=row.Children().GetAt(1).template try_as<Button>();if(!btn)return;
                    bool stack=args.NewSize().Width>0&&args.NewSize().Width<520.0f;
                    if(Grid::GetRow(btn)==(stack?1:0))return;
                    row.ColumnDefinitions().GetAt(1).Width(stack?GridLength{0,GridUnitType::Pixel}:GridLength{1,GridUnitType::Auto});
                    row.ColumnSpacing(stack?0:8);
                    Grid::SetRow(btn,stack?1:0);Grid::SetColumn(btn,stack?0:1);
                    btn.HorizontalAlignment(stack?HorizontalAlignment::Stretch:HorizontalAlignment::Left);
                    btn.VerticalAlignment(stack?VerticalAlignment::Top:VerticalAlignment::Bottom);
                });
                importBody.Children().Append(pathRow);
                importBody.Children().Append(subdued(L"The selected configuration must be a direct-storage configuration. Provider credentials stay inside the configuration and are never shown here.",13));
                importSectionCard_=make_section_card(importBody);
                body_.Children().Append(importSectionCard_);
                update_configure_visibility();
                break;
            }
            case Mode::Wps:{
                body_.Children().Append(subdued(L"WPS 365 has its own guided sign-in and scope selection. Open the WPS 365 guided setup, sign in, choose what to sync and save. You return here to finish the folder and safety steps."));
                body_.Children().Append(build_intent_selector(
                    rendered,
                    ui::chinese()?L"创建新的 WPS 365 配置":L"Create a new WPS 365 config",
                    ui::chinese()?L"通过引导登录 WPS 365 并选择要同步的文件夹。":L"Sign in to WPS 365 through guided setup and pick folders to sync.",
                    ui::chinese()?L"导入现有配置":L"Import an existing config",
                    ui::chinese()?L"选择已保存的 WPS 365 配置文件路径。":L"Select an existing WPS 365 configuration file path."));

                auto primaryCardBody=StackPanel();primaryCardBody.Spacing(10);
                openWpsBtn_=action_button(L"Open WPS 365 guided setup…",L"WizardOpenWps",true);
                openWpsBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);openWpsBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                openWpsBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->testing_||self->connecting_||self->connected_)return;
                    self->capture_controls();if(self->host_.open_wps)self->host_.open_wps();
                });
                primaryCardBody.Children().Append(openWpsBtn_);
                auto summary=text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);primaryCardBody.Children().Append(summary);
                if(connectedNote)primaryCardBody.Children().Append(subdued(L"Disconnect before changing WPS 365 settings.",13));
                createSectionCard_=make_section_card(primaryCardBody);
                body_.Children().Append(createSectionCard_);

                auto existingCardBody=StackPanel();existingCardBody.Spacing(10);
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",connectedNote);
                storagePathBox_.IsEnabled(editable);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));
                storagePathBox_.PlaceholderText(ui::htr(L"No storage configuration selected"));
                storagePathBox_.MinHeight(44);
                Automation::AutomationProperties::SetName(storagePathBox_,ui::htr(L"Configuration file"));
                existingCardBody.Children().Append(storagePathBox_);
                chooseConfigBtn_=action_button(L"Choose existing configuration…",L"WizardChooseWpsConfig");
                chooseConfigBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                chooseConfigBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                chooseConfigBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->browse_current_configuration();});
                applyWpsPathBtn_=action_button(L"Confirm entered configuration path",L"WizardApplyWpsConfigPath");
                applyWpsPathBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                applyWpsPathBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                applyWpsPathBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||!self->storagePathBox_)return;
                    self->accept_wps_configuration_path(std::wstring(self->storagePathBox_.Text()));
                });
                auto wpsPathActions=Grid();wpsPathActions.ColumnSpacing(8);wpsPathActions.RowSpacing(8);
                col_def(wpsPathActions,GridUnitType::Star);col_def(wpsPathActions,GridUnitType::Star);
                row_def(wpsPathActions,GridUnitType::Auto);row_def(wpsPathActions,GridUnitType::Auto);
                wpsPathActions.Children().Append(applyWpsPathBtn_);Grid::SetColumn(chooseConfigBtn_,1);wpsPathActions.Children().Append(chooseConfigBtn_);
                wpsPathActions.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto row=sender.template try_as<Grid>();if(!row||row.Children().Size()<2)return;
                    auto second=row.Children().GetAt(1).template try_as<FrameworkElement>();if(!second)return;
                    bool stack=args.NewSize().Width>0&&args.NewSize().Width<480.0f;
                    if(Grid::GetRow(second)==(stack?1:0))return;
                    row.ColumnDefinitions().GetAt(1).Width(stack?GridLength{0,GridUnitType::Pixel}:GridLength{1,GridUnitType::Star});
                    row.ColumnSpacing(stack?0:8);
                    Grid::SetRow(second,stack?1:0);Grid::SetColumn(second,stack?0:1);
                });
                existingCardBody.Children().Append(wpsPathActions);
                wpsPathPendingHint_=text(L"Confirm the entered WPS configuration path before continuing.",12);
                wpsPathPendingHint_.Foreground(warning_brush(theme_));
                wpsPathPendingHint_.Visibility(Visibility::Collapsed);
                existingCardBody.Children().Append(wpsPathPendingHint_);
                storagePathBox_.TextChanged([weak=weak_from_this(),rendered](auto const& sender,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->storagePathBox_||sender!=self->storagePathBox_)return;
                    if(!trim_copy(std::wstring(self->storagePathBox_.Text())).empty()&&self->config_intent_!=ConfigIntent::ImportExisting){
                        self->set_config_intent(ConfigIntent::ImportExisting);
                    }
                    self->on_edit();
                    self->update_wps_apply_highlight();
                });
                update_wps_apply_highlight();
                if(connectedNote)existingCardBody.Children().Append(subdued(L"Disconnect before changing WPS 365 settings.",13));
                existingCardBody.Children().Append(subdued(L"The WPS cookie stays masked in the guided setup and is stored encrypted with Windows DPAPI. Completing the guided setup returns to this wizard; WPS 365 connects only when you finish the review step.",13));
                importSectionCard_=make_section_card(existingCardBody);
                body_.Children().Append(importSectionCard_);
                update_configure_visibility();
                break;
            }
            case Mode::Restic:{
                body_.Children().Append(subdued(L"Advanced: attach an existing encrypted Restic repository as a workspace. CloudSync restores the latest snapshot into your local folder and continues saving new snapshots. File version history is available from Help & settings."));
                body_.Children().Append(build_intent_selector(
                    rendered,
                    ui::chinese()?L"创建新的存储配置":L"Create a new storage config",
                    ui::chinese()?L"配置用于访问已有 Restic 仓库的后端连接。":L"Configure the backend connection for an existing Restic repository.",
                    ui::chinese()?L"导入现有配置":L"Import an existing config",
                    ui::chinese()?L"选择已有的存储配置文件。":L"Select an existing storage configuration file."));

                auto createBody=StackPanel();createBody.Spacing(10);
                createBody.Children().Append(raw_subdued(hstring(ui::chinese()?L"先创建用于连接 Restic 仓库的存储配置，然后填写工作区标签。":L"Create a storage configuration for your Restic repository first, then fill in the workspace label."),13));
                editConfigBtn_=action_button(L"Configure storage…",L"WizardConfigureStorage",true);
                editConfigBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);editConfigBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                editConfigBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->testing_||self->connecting_||self->connected_)return;
                    self->capture_controls();if(self->host_.edit_storage)self->host_.edit_storage();
                });
                createBody.Children().Append(editConfigBtn_);
                auto createSummary=text(hstring(describe_storage()),14,true);createSummary.TextWrapping(TextWrapping::Wrap);
                if(!trim_copy(storage_config_).empty())createBody.Children().Append(createSummary);
                if(connectedNote)createBody.Children().Append(subdued(L"Disconnect before using Configure storage. Choosing an existing configuration still works.",13));
                createSectionCard_=make_section_card(createBody);
                body_.Children().Append(createSectionCard_);

                auto storageCardBody=StackPanel();storageCardBody.Spacing(10);
                auto summary=text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);storageCardBody.Children().Append(summary);
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",false);
                storagePathBox_.IsEnabled(editable);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));storagePathBox_.PlaceholderText(ui::htr(L"No storage configuration selected"));
                storagePathBox_.MinHeight(44);
                Automation::AutomationProperties::SetName(storagePathBox_,ui::htr(L"Configuration file"));
                auto weakResticSummary=winrt::make_weak(summary);
                auto weakResticCreateSummary=winrt::make_weak(createSummary);
                storagePathBox_.TextChanged([weak=weak_from_this(),rendered,weakResticSummary,weakResticCreateSummary](auto const& sender,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->storagePathBox_||sender!=self->storagePathBox_||self->testing_||self->connecting_)return;
                    self->storage_config_=trim_copy(std::wstring(self->storagePathBox_.Text()));
                    self->storageCache_.valid=false;
                    auto desc=hstring(self->describe_storage());
                    if(auto sum=weakResticSummary.get())sum.Text(desc);
                    if(auto csum=weakResticCreateSummary.get())csum.Text(desc);
                    if(!self->storage_config_.empty()&&self->config_intent_!=ConfigIntent::ImportExisting){
                        self->set_config_intent(ConfigIntent::ImportExisting);
                    }
                    self->on_edit();
                });
                chooseConfigBtn_=action_button(L"Choose existing configuration…",L"WizardChooseConfig");chooseConfigBtn_.IsEnabled(!testing_&&!connecting_);
                chooseConfigBtn_.MinHeight(44);chooseConfigBtn_.VerticalAlignment(VerticalAlignment::Bottom);
                chooseConfigBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->browse_current_configuration();});
                auto pathRow=Grid();pathRow.ColumnSpacing(8);pathRow.RowSpacing(8);
                col_def(pathRow,GridUnitType::Star);col_def(pathRow,GridUnitType::Auto);
                row_def(pathRow,GridUnitType::Auto);row_def(pathRow,GridUnitType::Auto);
                pathRow.Children().Append(storagePathBox_);Grid::SetColumn(chooseConfigBtn_,1);pathRow.Children().Append(chooseConfigBtn_);
                pathRow.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto row=sender.template try_as<Grid>();if(!row||row.Children().Size()<2)return;
                    auto btn=row.Children().GetAt(1).template try_as<Button>();if(!btn)return;
                    bool stack=args.NewSize().Width>0&&args.NewSize().Width<520.0f;
                    if(Grid::GetRow(btn)==(stack?1:0))return;
                    row.ColumnDefinitions().GetAt(1).Width(stack?GridLength{0,GridUnitType::Pixel}:GridLength{1,GridUnitType::Auto});
                    row.ColumnSpacing(stack?0:8);
                    Grid::SetRow(btn,stack?1:0);Grid::SetColumn(btn,stack?0:1);
                    btn.HorizontalAlignment(stack?HorizontalAlignment::Stretch:HorizontalAlignment::Left);
                    btn.VerticalAlignment(stack?VerticalAlignment::Top:VerticalAlignment::Bottom);
                });
                storageCardBody.Children().Append(pathRow);
                importSectionCard_=make_section_card(storageCardBody);
                body_.Children().Append(importSectionCard_);

                auto credCardBody=StackPanel();credCardBody.Spacing(10);
                resticLabelBox_=path_box(restic_label_,L"WizardResticLabel",false);resticLabelBox_.IsEnabled(editable);resticLabelBox_.Header(box_value(ui::tr(L"Workspace label")));resticLabelBox_.PlaceholderText(ui::htr(L"Documents"));
                Automation::AutomationProperties::SetName(resticLabelBox_,ui::htr(L"Workspace label"));
                resticLabelBox_.TextChanged([weak=weak_from_this(),rendered](auto const& sender,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->resticLabelBox_||sender!=self->resticLabelBox_)return;
                    self->on_edit();
                });
                credCardBody.Children().Append(resticLabelBox_);
                credCardBody.Children().Append(raw_subdued(hstring(ui::chinese()?L"下一步设置原生仓库密码和压缩。":L"Configure the native repository password and compression in the next step."),13));
                body_.Children().Append(make_section_card(credCardBody));
                update_configure_visibility();
                break;
            }
            case Mode::OneDrive:
            case Mode::GoogleDrive:{
                const bool isOneDrive=mode_==Mode::OneDrive;
                const int modeId=settings_mode_index(mode_);
                const bool hasOfficial=cloud_drive_config_ui::has_official_app(modeId);
                const auto portalUrl=std::wstring(cloud_drive_config_ui::app_registration_portal_url(modeId));
                body_.Children().Append(raw_subdued(hstring(isOneDrive
                    ?(ui::chinese()?L"请选择创建新的 OneDrive 配置，或导入已有的 JSON 配置文件。配置仅记录环境变量名称，不保存明文 OAuth 令牌。":L"Choose whether to create a new OneDrive configuration or import an existing JSON file. Only environment variable names are stored — never plaintext OAuth tokens.")
                    :(ui::chinese()?L"请选择创建新的 Google Drive 配置，或导入已有的 JSON 配置文件。配置仅记录环境变量名称，不保存明文 OAuth 令牌。":L"Choose whether to create a new Google Drive configuration or import an existing JSON file. Only environment variable names are stored — never plaintext OAuth tokens.")),13));

                body_.Children().Append(build_intent_selector(
                    rendered,
                    ui::chinese()?L"创建新的存储配置":L"Create a new storage config",
                    ui::chinese()?(isOneDrive?L"选择使用官方应用或你自己注册的 Entra 应用来生成 JSON 配置。":L"选择使用官方应用或你自己注册的 Google Cloud 应用来生成 JSON 配置。")
                                 :(isOneDrive?L"Choose CloudSync's official app or your own Entra app to create JSON.":L"Choose CloudSync's official app or your own Google Cloud app to create JSON."),
                    ui::chinese()?L"导入现有配置":L"Import an existing config",
                    ui::chinese()?L"选择之前已保存的 JSON 配置文件并检测凭据环境变量。":L"Select an existing JSON config file and inspect credential env vars."));

                // CreateNew card: OAuth app origin selector + dedicated official/custom panels.
                auto createBody=StackPanel();createBody.Spacing(12);
                createBody.Children().Append(raw_text(hstring(ui::chinese()?L"选择 OAuth 应用来源":L"Choose OAuth app"),15,true));
                auto appGrid=Grid();appGrid.ColumnSpacing(12);appGrid.RowSpacing(10);appGrid.VerticalAlignment(VerticalAlignment::Top);
                row_def(appGrid,GridUnitType::Auto);
                col_def(appGrid,GridUnitType::Star);col_def(appGrid,GridUnitType::Star);
                appGrid.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto cardsGrid=sender.template try_as<Grid>();
                    auto width=args.NewSize().Width;if(!cardsGrid||width<=0)return;
                    auto columns=width<520?1u:2u;
                    if(cardsGrid.ColumnDefinitions().Size()==columns)return;
                    cardsGrid.ColumnDefinitions().Clear();cardsGrid.RowDefinitions().Clear();
                    for(uint32_t i=0;i<columns;++i)col_def(cardsGrid,GridUnitType::Star);
                    auto children=cardsGrid.Children();
                    for(uint32_t i=0;i<(children.Size()+columns-1)/columns;++i)row_def(cardsGrid,GridUnitType::Auto);
                    for(uint32_t i=0;i<children.Size();++i){auto cardItem=children.GetAt(i).template try_as<FrameworkElement>();if(!cardItem)continue;Grid::SetRow(cardItem,static_cast<int>(i/columns));Grid::SetColumn(cardItem,static_cast<int>(i%columns));}
                });
                auto makeAppCard=[&](CloudDriveAppChoice choice,wchar_t const* autoId,wchar_t const* glyphCode,std::wstring const& titleText,std::wstring const& descText,int col,Border& outCard,RadioButton& outBtn,FontIcon& outIcon){
                    auto border=Border();border.CornerRadius({8,8,8,8});border.Padding({2,2,2,2});
                    auto radio=RadioButton();radio.GroupName(L"WizardCloudAppChoice");radio.HorizontalAlignment(HorizontalAlignment::Stretch);
                    radio.HorizontalContentAlignment(HorizontalAlignment::Stretch);radio.VerticalContentAlignment(VerticalAlignment::Top);
                    radio.Padding({12,12,12,12});radio.VerticalAlignment(VerticalAlignment::Stretch);
                    radio.IsEnabled(!testing_&&!connecting_);
                    auto inner=Grid();inner.ColumnSpacing(10);inner.RowSpacing(4);inner.VerticalAlignment(VerticalAlignment::Top);
                    col_def(inner,GridUnitType::Auto);col_def(inner,GridUnitType::Star);
                    row_def(inner,GridUnitType::Auto);row_def(inner,GridUnitType::Auto);
                    auto symbol=glyph(glyphCode,18);symbol.Foreground(accent_text_brush(theme_));symbol.VerticalAlignment(VerticalAlignment::Top);inner.Children().Append(symbol);
                    auto title=raw_text(hstring(titleText),14,true);title.TextWrapping(TextWrapping::Wrap);Grid::SetColumn(title,1);inner.Children().Append(title);
                    auto desc=raw_subdued(hstring(descText),12);desc.TextWrapping(TextWrapping::Wrap);Grid::SetRow(desc,1);Grid::SetColumn(desc,1);inner.Children().Append(desc);
                    radio.Content(inner);radio.IsChecked(cloud_app_choice_==choice);
                    radio.Checked([weak=weak_from_this(),rendered,choice](auto&&,auto&&){
                        auto self=weak.lock();
                        if(!self||!self->active_||self->render_generation_!=rendered||self->testing_||self->connecting_||self->connected_)return;
                        self->cloud_app_choice_=choice;
                        self->update_configure_visibility();
                    });
                    Automation::AutomationProperties::SetAutomationId(radio,hstring(autoId));
                    Automation::AutomationProperties::SetName(radio,hstring(titleText+L" — "+descText));
                    border.Child(radio);
                    Grid::SetRow(border,0);Grid::SetColumn(border,col);appGrid.Children().Append(border);
                    outCard=border;outBtn=radio;outIcon=symbol;
                };
                makeAppCard(
                    CloudDriveAppChoice::OfficialApp,L"WizardCloudAppOfficial",L"\uE73E",
                    ui::chinese()?L"使用 CloudSync 官方应用":L"Use CloudSync official app",
                    hasOfficial
                        ?(ui::chinese()?L"已内置官方 OAuth 应用 ID，直接生成配置即可。":L"Official OAuth app ID is bundled and ready to use.")
                        :(ui::chinese()?L"当前构建未内置官方应用 ID，请改用你自己的应用。":L"Not bundled in this build — use your own app instead."),
                    0,cloudAppOfficialCard_,cloudAppOfficialBtn_,cloudAppOfficialIcon_);
                makeAppCard(
                    CloudDriveAppChoice::CustomApp,L"WizardCloudAppCustom",L"\uE713",
                    ui::chinese()?L"使用我自己建立的应用":L"Use my own app",
                    ui::chinese()?L"按下方步骤在云平台创建应用并使用环境变量引用凭据。":L"Follow the steps below to register your own app and use env var references.",
                    1,cloudAppCustomCard_,cloudAppCustomBtn_,cloudAppCustomIcon_);
                createBody.Children().Append(appGrid);

                // Official app panel
                cloudAppOfficialPanel_=StackPanel();cloudAppOfficialPanel_.Spacing(10);
                if(hasOfficial){
                    cloudAppOfficialPanel_.Children().Append(raw_subdued(hstring(ui::chinese()?L"将使用 CloudSync 内置的官方 OAuth 客户端 ID。你仍需在系统环境变量中提供对应的刷新令牌或访问令牌名称，绝不保存明文密钥。":L"Uses CloudSync's bundled official OAuth client ID. Reference your refresh or access token via environment variable name only."),13));
                    auto officialCreateBtn=action_button(
                        ui::chinese()?L"使用官方应用创建 JSON 配置…":L"Create JSON with official app…",
                        L"WizardCreateCloudDriveConfigOfficial",true);
                    officialCreateBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
                    officialCreateBtn.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                    officialCreateBtn.Click([weak=weak_from_this()](auto&&,auto&&){
                        if(auto self=weak.lock())self->open_cloud_drive_builder();
                    });
                    cloudAppOfficialPanel_.Children().Append(officialCreateBtn);
                }else{
                    auto notice=InfoBar();
                    notice.Severity(InfoBarSeverity::Informational);
                    notice.IsClosable(false);notice.IsOpen(true);
                    notice.Title(hstring(ui::chinese()?L"当前版本未内置官方 OAuth 应用":L"Official OAuth app is not bundled in this build"));
                    notice.Message(hstring(ui::chinese()?(isOneDrive?L"你可以在 Microsoft Entra 免费注册自己的桌面应用并填写 Client ID；完成配置后即可正常使用 OneDrive 同步。":L"你可以在 Google Cloud 控制台免费创建自己的 OAuth 客户端并使用环境变量引用凭据；完成配置后即可正常使用 Google Drive 同步。"):L"Register your own free OAuth desktop app in the provider console to continue. No fake Client ID is pre-filled."));
                    cloudAppOfficialPanel_.Children().Append(notice);
                    switchToCustomAppBtn_=action_button(
                        ui::chinese()?L"按说明使用我自己的应用":L"Follow steps to use my own app",
                        L"WizardSwitchToCustomApp",true);
                    switchToCustomAppBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                    switchToCustomAppBtn_.IsEnabled(!testing_&&!connecting_);
                    switchToCustomAppBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                        if(auto self=weak.lock())self->set_cloud_app_choice(CloudDriveAppChoice::CustomApp);
                    });
                    cloudAppOfficialPanel_.Children().Append(switchToCustomAppBtn_);
                }
                createBody.Children().Append(cloudAppOfficialPanel_);

                // Custom app panel
                cloudAppCustomPanel_=StackPanel();cloudAppCustomPanel_.Spacing(10);
                cloudAppCustomPanel_.Children().Append(raw_text(hstring(ui::chinese()?L"自建应用配置步骤":L"Steps to use your own app"),14,true));
                auto stepsText=raw_subdued(hstring(isOneDrive
                    ?(ui::chinese()
                        ?L"1. 在 Microsoft Entra 管理中心注册一个“公共客户端 / 桌面应用”，记录 Client ID 并授予 Files.ReadWrite 权限。\n2. 在系统环境变量中设置 CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN（或访问令牌环境变量），切勿把令牌写入 JSON 文件。\n3. 点击下方按钮可视化生成并保存 JSON 配置（请保存在同步目录和索引目录之外）。"
                        :L"1. Register a public client / desktop app in Microsoft Entra, copy its Client ID, and grant Files.ReadWrite permission.\n2. Set CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN (or an access token env var) in your environment — never store tokens in JSON.\n3. Click below to visually generate and save the JSON configuration outside your sync and index folders.")
                    :(ui::chinese()
                        ?L"1. 在 Google Cloud 控制台启用 Google Drive API，并创建桌面应用的 OAuth 2.0 客户端 ID。\n2. 在系统环境变量中设置 CLOUDSYNC_DRIVE_CLIENT_ID、CLOUDSYNC_DRIVE_CLIENT_SECRET 和 CLOUDSYNC_DRIVE_REFRESH_TOKEN。\n3. 点击下方按钮可视化生成并保存 JSON 配置（请保存在同步目录和索引目录之外）。"
                        :L"1. Enable the Google Drive API in Google Cloud Console and create a Desktop OAuth 2.0 Client ID.\n2. Set CLOUDSYNC_DRIVE_CLIENT_ID, CLOUDSYNC_DRIVE_CLIENT_SECRET, and CLOUDSYNC_DRIVE_REFRESH_TOKEN in your environment.\n3. Click below to visually generate and save the JSON configuration outside your sync and index folders.")),13);
                stepsText.TextWrapping(TextWrapping::Wrap);
                cloudAppCustomPanel_.Children().Append(stepsText);

                auto customActions=Grid();customActions.ColumnSpacing(8);customActions.RowSpacing(8);
                col_def(customActions,GridUnitType::Star);col_def(customActions,GridUnitType::Auto);
                row_def(customActions,GridUnitType::Auto);row_def(customActions,GridUnitType::Auto);
                createCloudDriveBtn_=action_button(
                    storage_config_.empty()
                        ?(ui::chinese()?L"可视化创建并保存 JSON 配置…":L"Create and save JSON config…")
                        :(ui::chinese()?L"可视化编辑 JSON 配置…":L"Edit JSON config…"),
                    L"WizardCreateCloudDriveConfig",true);
                createCloudDriveBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                createCloudDriveBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                createCloudDriveBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    if(auto self=weak.lock())self->open_cloud_drive_builder();
                });
                cloudPortalBtn_=action_button(
                    isOneDrive?(ui::chinese()?L"打开 Microsoft Entra 应用注册页…":L"Open Entra app registrations…")
                              :(ui::chinese()?L"打开 Google Cloud 控制台…":L"Open Google Cloud Console…"),
                    L"WizardOpenCloudPortal");
                cloudPortalBtn_.Click([portalUrl](auto&&,auto&&){
                    if(!portalUrl.empty())ShellExecuteW(nullptr,L"open",portalUrl.c_str(),nullptr,nullptr,SW_SHOWNORMAL);
                });
                customActions.Children().Append(createCloudDriveBtn_);
                Grid::SetColumn(cloudPortalBtn_,1);customActions.Children().Append(cloudPortalBtn_);
                customActions.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto row=sender.template try_as<Grid>();if(!row||row.Children().Size()<2)return;
                    auto btn=row.Children().GetAt(1).template try_as<Button>();if(!btn)return;
                    bool stack=args.NewSize().Width>0&&args.NewSize().Width<560.0f;
                    if(Grid::GetRow(btn)==(stack?1:0))return;
                    row.ColumnDefinitions().GetAt(1).Width(stack?GridLength{0,GridUnitType::Pixel}:GridLength{1,GridUnitType::Auto});
                    row.ColumnSpacing(stack?0:8);
                    Grid::SetRow(btn,stack?1:0);Grid::SetColumn(btn,stack?0:1);
                    btn.HorizontalAlignment(stack?HorizontalAlignment::Stretch:HorizontalAlignment::Left);
                });
                cloudAppCustomPanel_.Children().Append(customActions);
                createBody.Children().Append(cloudAppCustomPanel_);

                if(connectedNote)createBody.Children().Append(subdued(L"Disconnect before creating or editing the JSON configuration. Choosing an existing JSON still works.",13));
                createSectionCard_=make_section_card(createBody);
                body_.Children().Append(createSectionCard_);

                // ImportExisting card: JSON file picker + path box.
                auto cfgCardBody=StackPanel();cfgCardBody.Spacing(10);
                auto summary=raw_text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);
                cfgCardBody.Children().Append(summary);
                chooseConfigBtn_=action_button(
                    ui::chinese()?L"导入现有 JSON…":L"Import existing JSON…",
                    L"WizardChooseConfig");
                chooseConfigBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                chooseConfigBtn_.IsEnabled(!testing_&&!connecting_);
                chooseConfigBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    if(auto self=weak.lock())self->browse_current_configuration();
                });
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",false);
                storagePathBox_.IsEnabled(editable);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));
                storagePathBox_.PlaceholderText(hstring(isOneDrive
                    ?(ui::chinese()?L"例如 C:\\Users\\You\\AppData\\Local\\CloudSync\\configs\\onedrive.json":L"e.g. C:\\Users\\You\\AppData\\Local\\CloudSync\\configs\\onedrive.json")
                    :(ui::chinese()?L"例如 C:\\Users\\You\\AppData\\Local\\CloudSync\\configs\\google-drive.json":L"e.g. C:\\Users\\You\\AppData\\Local\\CloudSync\\configs\\google-drive.json")));
                storagePathBox_.MinHeight(44);
                Automation::AutomationProperties::SetName(storagePathBox_,ui::htr(L"Configuration file"));
                auto weakCloudSummary=winrt::make_weak(summary);
                storagePathBox_.TextChanged([weak=weak_from_this(),rendered,weakCloudSummary](auto const& sender,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->active_||self->render_generation_!=rendered||!self->storagePathBox_||sender!=self->storagePathBox_||self->testing_||self->connecting_)return;
                    self->storage_config_=trim_copy(std::wstring(self->storagePathBox_.Text()));
                    self->storageCache_.valid=false;
                    if(auto sum=weakCloudSummary.get())sum.Text(hstring(self->describe_storage()));
                    if(!self->storage_config_.empty()&&self->config_intent_!=ConfigIntent::ImportExisting){
                        self->set_config_intent(ConfigIntent::ImportExisting);
                    }
                    self->on_edit();
                    self->refresh_cloud_drive_env_panel();
                });
                auto cloudPathRow=Grid();cloudPathRow.ColumnSpacing(8);cloudPathRow.RowSpacing(8);
                col_def(cloudPathRow,GridUnitType::Star);col_def(cloudPathRow,GridUnitType::Auto);
                row_def(cloudPathRow,GridUnitType::Auto);row_def(cloudPathRow,GridUnitType::Auto);
                cloudPathRow.Children().Append(storagePathBox_);
                chooseConfigBtn_.MinHeight(44);chooseConfigBtn_.VerticalAlignment(VerticalAlignment::Bottom);
                Grid::SetColumn(chooseConfigBtn_,1);cloudPathRow.Children().Append(chooseConfigBtn_);
                cloudPathRow.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto row=sender.template try_as<Grid>();if(!row||row.Children().Size()<2)return;
                    auto btn=row.Children().GetAt(1).template try_as<Button>();if(!btn)return;
                    bool stack=args.NewSize().Width>0&&args.NewSize().Width<520.0f;
                    if(Grid::GetRow(btn)==(stack?1:0))return;
                    row.ColumnDefinitions().GetAt(1).Width(stack?GridLength{0,GridUnitType::Pixel}:GridLength{1,GridUnitType::Auto});
                    row.ColumnSpacing(stack?0:8);
                    Grid::SetRow(btn,stack?1:0);Grid::SetColumn(btn,stack?0:1);
                    btn.HorizontalAlignment(stack?HorizontalAlignment::Stretch:HorizontalAlignment::Left);
                    btn.VerticalAlignment(stack?VerticalAlignment::Top:VerticalAlignment::Bottom);
                });
                cfgCardBody.Children().Append(cloudPathRow);
                cfgCardBody.Children().Append(raw_subdued(hstring(ui::chinese()?L"请将 JSON 配置保存在同步目录和索引目录之外。":L"Keep the JSON configuration outside both the sync folder and index directory."),12));
                importSectionCard_=make_section_card(cfgCardBody);
                body_.Children().Append(importSectionCard_);

                // Live env status card: hidden while storage_config_ is empty so users do NOT
                // see a premature yellow missing-env-var warning before creating/importing a config.
                auto envCardBody=StackPanel();envCardBody.Spacing(8);
                envCardBody.Children().Append(raw_text(hstring(ui::chinese()?L"环境变量凭据状态":L"Live environment variable status"),15,true));
                cloudDriveEnvPanel_=StackPanel();cloudDriveEnvPanel_.Spacing(4);
                Automation::AutomationProperties::SetAutomationId(cloudDriveEnvPanel_,hstring(L"WizardCloudDriveEnvStatus"));
                envCardBody.Children().Append(cloudDriveEnvPanel_);
                auto envActions=Grid();envActions.ColumnSpacing(8);envActions.RowSpacing(8);
                col_def(envActions,GridUnitType::Star);col_def(envActions,GridUnitType::Star);
                row_def(envActions,GridUnitType::Auto);row_def(envActions,GridUnitType::Auto);
                recheckCloudDriveEnvBtn_=action_button(ui::chinese()?L"重新检测环境变量":L"Re-check environment",L"WizardRecheckCloudDriveEnv");
                recheckCloudDriveEnvBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                recheckCloudDriveEnvBtn_.IsEnabled(!testing_&&!connecting_);
                recheckCloudDriveEnvBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    if(auto self=weak.lock())self->refresh_cloud_drive_env_panel();
                });
                envActions.Children().Append(recheckCloudDriveEnvBtn_);

                testBtn_=action_button(ui::chinese()?L"只读测试连接":L"Test access (read-only)",L"WizardTestAccess");
                testBtn_.HorizontalAlignment(HorizontalAlignment::Stretch);
                testBtn_.IsEnabled(!testing_&&!connecting_);
                testBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->test_access();});
                Grid::SetColumn(testBtn_,1);envActions.Children().Append(testBtn_);
                envActions.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
                    auto row=sender.template try_as<Grid>();if(!row||row.Children().Size()<2)return;
                    auto second=row.Children().GetAt(1).template try_as<FrameworkElement>();if(!second)return;
                    bool stack=args.NewSize().Width>0&&args.NewSize().Width<460.0f;
                    if(Grid::GetRow(second)==(stack?1:0))return;
                    row.ColumnDefinitions().GetAt(1).Width(stack?GridLength{0,GridUnitType::Pixel}:GridLength{1,GridUnitType::Star});
                    row.ColumnSpacing(stack?0:8);
                    Grid::SetRow(second,stack?1:0);Grid::SetColumn(second,stack?0:1);
                });
                envCardBody.Children().Append(envActions);
                envCardBody.Children().Append(raw_subdued(hstring(ui::chinese()?L"仅检测环境变量是否存在，绝不读取、显示或记录密钥内容。":L"Checks environment variable presence only. Secret values are never displayed or logged."),12));
                cloudDriveEnvCard_=make_section_card(envCardBody);
                body_.Children().Append(cloudDriveEnvCard_);
                refresh_cloud_drive_env_panel();
                update_configure_visibility();
                break;
            }
        }
        append_error(body_);append_status(body_);
    }
    void open_cloud_drive_builder(){
        if(!active_||!is_cloud_drive_mode(mode_)||testing_||connecting_||connected_||initial_.connected)return;
        capture_controls();
        const int modeId=settings_mode_index(mode_);
        const auto currentPath=storage_config_;
        const auto rootDir=local_folder_;
        const auto stateDir=state_folder_;
        auto onSaved=[weak=weak_from_this(),expectedMode=mode_,fresh=currentPath.empty()](std::wstring const& savedPath){
            auto self=weak.lock();
            if(!self||!self->active_||self->mode_!=expectedMode||self->testing_||self->connecting_||self->connected_)return;
            self->storage_config_=trim_copy(savedPath);
            if(fresh)self->fresh_storage_path_=self->storage_config_;
            self->storageCache_.valid=false;
            self->invalidate_test();
            self->error_.clear();
            self->status_=ui::chinese()?L"JSON 配置已保存。请继续确认文件夹与安全默认项。":L"JSON configuration saved. Continue to review folders and safety defaults.";
            self->status_kind_=1;
            self->render();
        };
        if(host_.open_cloud_drive_config){
            host_.open_cloud_drive_config(modeId,currentPath,rootDir,stateDir,std::move(onSaved));
            return;
        }
        if(root_&&root_.XamlRoot()){
            const auto origin=cloud_app_choice_==CloudDriveAppChoice::OfficialApp
                ? cloud_drive_config_ui::CloudDriveAppOrigin::OfficialApp
                : cloud_drive_config_ui::CloudDriveAppOrigin::CustomApp;
            cloud_drive_config_ui::show_cloud_drive_config_dialog(
                root_.XamlRoot(),modeId,currentPath,rootDir,stateDir,std::move(onSaved),nullptr,nullptr,origin);
        }
    }
    void refresh_cloud_drive_env_panel(){
        if(cloudDriveEnvCard_){
            cloudDriveEnvCard_.Visibility(trim_copy(storage_config_).empty()?Visibility::Collapsed:Visibility::Visible);
        }
        if(!cloudDriveEnvPanel_||!is_cloud_drive_mode(mode_))return;
        auto path=trim_copy(storage_config_);
        if(path.empty()){
            cloudDriveEnvPanel_.Children().Clear();
            return;
        }
        std::vector<cloud_drive_config_ui::EnvVarStatus> statuses;
        std::wstring parseErr;
        statuses=cloud_drive_config_ui::inspect_config_file_env_vars(settings_mode_index(mode_),fs::path(path),&parseErr);
        if(statuses.empty()){
            if(!parseErr.empty()){
                cloudDriveEnvPanel_.Children().Clear();
                auto note=raw_subdued(hstring(ui::tr(parseErr)),12);
                note.Foreground(warning_brush(theme_));
                cloudDriveEnvPanel_.Children().Append(note);
                return;
            }
            if(mode_==Mode::OneDrive)statuses=cloud_drive_config_ui::inspect_onedrive_env_vars(cloud_drive_config_ui::OneDriveConfigDraft{});
            else statuses=cloud_drive_config_ui::inspect_google_drive_env_vars(cloud_drive_config_ui::GoogleDriveConfigDraft{});
        }
        cloud_drive_config_ui::ui_dialog_detail::populate_env_status_panel(cloudDriveEnvPanel_,statuses,theme_);
    }
    std::wstring cloud_drive_env_summary() const{
        auto path=trim_copy(storage_config_);
        if(path.empty())return ui::tr(L"No JSON configuration selected");
        std::wstring parseErr;
        auto statuses=cloud_drive_config_ui::inspect_config_file_env_vars(settings_mode_index(mode_),fs::path(path),&parseErr);
        if(statuses.empty())return parseErr.empty()?ui::tr(L"Could not inspect credential environment variables"):ui::tr(parseErr);
        size_t presentCount=0;
        for(auto const& s:statuses)if(s.present)++presentCount;
        return ui::tr(L"Environment variable references only (no secrets in JSON) · ")+std::to_wstring(presentCount)+L"/"+std::to_wstring(statuses.size())+ui::tr(L" set in environment");
    }
    std::wstring recommended_onedrive_index_directory() const{
        if(host_.recommended_index){
            auto custom=trim_copy(host_.recommended_index(onedrive_mode,local_folder_));
            if(!custom.empty())return custom;
        }
        auto localAppData=cloud_drive_config_ui::ui_dialog_detail::local_app_data_safe();
        return cloud_drive_config_ui::default_onedrive_index_directory(localAppData,initial_.profile_id);
    }
    std::wstring recommended_index_directory() const{
        if(host_.recommended_index){
            auto custom=trim_copy(host_.recommended_index(settings_mode_index(mode_),local_folder_));
            if(!custom.empty())return custom;
        }
        if(mode_==Mode::OneDrive)return recommended_onedrive_index_directory();
        return default_index_directory(local_folder_);
    }
    bool is_recommended_state_selected(std::wstring const& folder,std::wstring const& state) const{
        auto trimmedState=trim_copy(state);
        if(trimmedState.empty())return true;
        if(mode_==Mode::OneDrive){
            auto rec=recommended_onedrive_index_directory();
            return !rec.empty()&&normalized_path_key(fs::path(trimmedState).lexically_normal().wstring())==normalized_path_key(rec);
        }
        return default_index_selected(folder,state);
    }
    void browse_current_configuration(){
        if(!active_||step_!=Step::Configure||mode_==Mode::Server||browsing_||testing_||connecting_||connected_||
           (mode_==Mode::Wps&&initial_.connected)||!storagePathBox_||!host_.browse)return;
        auto lifetime=shared_from_this();
        browsing_=true;BrowseGuard guard{browsing_};
        auto field=storagePathBox_;const auto before=field.Text();const auto rendered=render_generation_;
        const auto selectedMode=mode_;
        // Explicit modal outcome is essential: a WPS path may have been typed
        // but not confirmed. Cancel never confirms it or persists a selection.
        if(!host_.browse(field,false)||!active_||step_!=Step::Configure||mode_!=selectedMode||
           render_generation_!=rendered||field!=storagePathBox_||testing_||connecting_||connected_)return;
        if(selectedMode==Mode::Wps){capture_controls();accept_wps_configuration_path(std::wstring(field.Text()));return;}
        if(field.Text()==before)return;
        capture_controls();storage_config_=trim_copy(std::wstring(field.Text()));
        invalidate_test();error_.clear();status_.clear();status_kind_=0;render();
    }
    void qualify_folder_box(TextBox const& box){
        // Enable visual wrapping without permitting pasted path lists or an
        // accidental newline to become the synchronization path.
        box.AcceptsReturn(true);box.TextWrapping(TextWrapping::Wrap);box.MinHeight(44);box.MaxHeight(96);
        ScrollViewer::SetVerticalScrollBarVisibility(box,ScrollBarVisibility::Auto);
        box.BeforeTextChanging([](TextBox const&,TextBoxBeforeTextChangingEventArgs const& args){
            if(!folder_path_input::normalize_single_folder_edit(std::wstring(args.NewText())))args.Cancel(true);
        });
    }
    void refresh_automatic_state(){
        if(!automatic_state_)return;
        state_folder_=recommended_index_directory();
        if(stateBox_){updating_state_=true;stateBox_.Text(hstring(state_folder_));updating_state_=false;}
    }
    bool folder_error_is_index() const{
        auto local=trim_copy(local_folder_);
        if(local.empty())return false;
        std::error_code ec;
        if(!fs::is_directory(fs::path(local),ec)||ec)return false;
        return !folder_problem(values()).empty();
    }
    void browse_current_folder(bool local){
        if(!active_||step_!=Step::Folder||browsing_||testing_||connecting_||connected_||!host_.browse)return;
        auto lifetime=shared_from_this();
        auto field=local?rootBox_:stateBox_;
        if(!field)return;
        browsing_=true;BrowseGuard guard{browsing_};
        const auto rendered=render_generation_;
        const auto before=field.Text();
        if(!host_.browse(field,true))return;
        // Native folder dialog is modal and may pump UI events. Cancel (or
        // selecting the identical path) must not clear a current validation
        // error, invalidate an existing test, or recompute the index. Ignore
        // results from an old page if a new render took ownership meanwhile.
        if(!active_||step_!=Step::Folder||render_generation_!=rendered||
           field!=(local?rootBox_:stateBox_)||field.Text()==before||testing_||connecting_||connected_)return;
        const auto value=folder_path_input::wizard_folder_value(std::wstring(field.Text()));
        if(local){local_folder_=value;volCacheValid_=false;refresh_automatic_state();}
        else state_folder_=value;
        on_edit();
    }
    void render_folder(){
        refresh_automatic_state();
        const auto rendered=render_generation_;
        body_.Children().Append(mode_==Mode::OneDrive
            ?raw_subdued(hstring(ui::chinese()?L"选择本地普通文件同步目录。OneDrive 必须使用独立的外部索引目录（推荐使用 %LOCALAPPDATA%\\CloudSync\\OneDrive\\<工作区>），并且 JSON 配置文件必须位于这两个目录之外。":L"Pick an existing local folder for ordinary files. OneDrive requires a separate external index directory (recommended: %LOCALAPPDATA%\\CloudSync\\OneDrive\\<profile>), and the JSON configuration file must stay outside both folders."),13)
            :subdued(L"Pick an existing local folder CloudSync may synchronize. The recommended index is hidden inside that folder and never synchronized. You can choose an external index if needed."));
        auto folderCardBody=StackPanel();folderCardBody.Spacing(10);
        rootBox_=path_box(local_folder_,L"WizardLocalFolder",false);rootBox_.Header(box_value(ui::tr(L"Local sync folder")));rootBox_.PlaceholderText(L"C:\\Users\\You\\Documents\\CloudSync");
        qualify_folder_box(rootBox_);
        Automation::AutomationProperties::SetName(rootBox_,ui::htr(L"Local sync folder"));
        auto sanitizingRoot=std::make_shared<bool>(false);
        auto acceptedRoot=std::make_shared<std::wstring>(std::wstring(rootBox_.Text()));
        rootBox_.TextChanging([weak=weak_from_this(),rendered,sanitizingRoot,acceptedRoot](TextBox const& sender,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||sender!=self->rootBox_||*sanitizingRoot)return;
            auto raw=std::wstring(sender.Text());auto normalized=folder_path_input::normalize_single_folder_edit(raw);
            auto display=normalized?*normalized:*acceptedRoot;
            if(display!=raw){*sanitizingRoot=true;try{sender.Text(hstring(display));}catch(...){*sanitizingRoot=false;throw;}*sanitizingRoot=false;}
            if(!normalized)return;
            *acceptedRoot=display;self->local_folder_=folder_path_input::wizard_folder_value(display);self->volCacheValid_=false;self->refresh_automatic_state();
        });
        rootBox_.TextChanged([weak=weak_from_this(),rendered](auto&& sender,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||sender!=self->rootBox_)return;
            self->on_edit();
        });
        auto folderRow=Grid();folderRow.ColumnSpacing(8);col_def(folderRow,GridUnitType::Star);col_def(folderRow,GridUnitType::Auto);
        folderRow.Children().Append(rootBox_);
        auto folderBrowse=action_button(L"Browse…",L"WizardBrowseLocalFolder");folderBrowse.MinHeight(44);folderBrowse.VerticalAlignment(VerticalAlignment::Bottom);
        Automation::AutomationProperties::SetName(folderBrowse,ui::htr(L"Browse for the local sync folder"));
        folderBrowse.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->browse_current_folder(true);});
        Grid::SetColumn(folderBrowse,1);folderRow.Children().Append(folderBrowse);folderCardBody.Children().Append(folderRow);
        folderWarning_=text(L"For a first test, use an empty folder. Files already in the folder may be uploaded to the destination when you connect.",13);
        folderWarning_.Foreground(warning_brush(theme_));folderCardBody.Children().Append(folderWarning_);
        folderCardBody.Children().Append(subdued(L"CloudSync does not delete existing local files during setup. If the folder already contains files, CloudSync compares them with the destination before transferring anything.",13));
        if(mode_==Mode::Server||mode_==Mode::Wps)
            folderCardBody.Children().Append(subdued(L"Files On-Demand requires an NTFS folder; online-only files may hydrate when opened.",13));
        body_.Children().Append(make_section_card(folderCardBody));

        auto indexBody=StackPanel();indexBody.Spacing(10);
        stateBox_=path_box(state_folder_,L"WizardIndexFolder",false);stateBox_.Header(box_value(ui::tr(L"Index directory (synchronization state)")));
        stateBox_.PlaceholderText(L"C:\\Users\\You\\AppData\\Local\\CloudSync\\Workspace");
        qualify_folder_box(stateBox_);
        Automation::AutomationProperties::SetName(stateBox_,ui::htr(L"Index directory (synchronization state)"));
        auto sanitizingState=std::make_shared<bool>(false);
        auto acceptedState=std::make_shared<std::wstring>(std::wstring(stateBox_.Text()));
        stateBox_.TextChanging([weak=weak_from_this(),rendered,sanitizingState,acceptedState](TextBox const& sender,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||sender!=self->stateBox_||*sanitizingState)return;
            auto raw=std::wstring(sender.Text());auto normalized=folder_path_input::normalize_single_folder_edit(raw);
            auto display=normalized?*normalized:*acceptedState;
            if(display!=raw){*sanitizingState=true;try{sender.Text(hstring(display));}catch(...){*sanitizingState=false;throw;}*sanitizingState=false;}
            if(!normalized)return;
            *acceptedState=display;self->state_folder_=folder_path_input::wizard_folder_value(display);if(!self->updating_state_)self->automatic_state_=self->is_recommended_state_selected(self->local_folder_,self->state_folder_);
        });
        stateBox_.TextChanged([weak=weak_from_this(),rendered](auto&& sender,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||sender!=self->stateBox_)return;
            self->on_edit();
        });
        auto stateRow=Grid();stateRow.ColumnSpacing(8);col_def(stateRow,GridUnitType::Star);col_def(stateRow,GridUnitType::Auto);
        stateRow.Children().Append(stateBox_);
        auto stateBrowse=action_button(L"Browse…",L"WizardBrowseIndexFolder");stateBrowse.MinHeight(44);stateBrowse.VerticalAlignment(VerticalAlignment::Bottom);
        Automation::AutomationProperties::SetName(stateBrowse,ui::htr(L"Browse for the index directory"));
        stateBrowse.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->browse_current_folder(false);});
        Grid::SetColumn(stateBrowse,1);stateRow.Children().Append(stateBrowse);indexBody.Children().Append(stateRow);
        auto recommended=action_button(L"Use recommended index directory",L"WizardUseDefaultIndex");
        recommended.Click([weak=weak_from_this()](auto&&,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->testing_||self->connecting_||self->connected_)return;
            self->automatic_state_=true;self->refresh_automatic_state();self->on_edit();
        });
        indexBody.Children().Append(recommended);
        indexBody.Children().Append(mode_==Mode::OneDrive
            ?raw_subdued(hstring(ui::chinese()?L"OneDrive 需要将索引目录放在同步文件夹之外（例如 %LOCALAPPDATA%\\CloudSync\\OneDrive\\<工作区>）。CloudSync 会自动创建该目录。":L"OneDrive requires an external index directory outside the local sync folder (for example %LOCALAPPDATA%\\CloudSync\\OneDrive\\<profile>). CloudSync creates it automatically."),13)
            :subdued(L"CloudSync creates the recommended hidden index automatically. Only the reserved .cloudsync-work/index may be inside the sync folder; an external custom index is also supported.",13));
        auto indexExpander=Expander();
        indexExpander.Header(box_value(ui::htr(L"Advanced: Index directory")));
        indexExpander.HorizontalAlignment(HorizontalAlignment::Stretch);
        indexExpander.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        indexExpander.CornerRadius({8,8,8,8});
        indexExpander.IsExpanded(mode_==Mode::OneDrive||!automatic_state_||(!error_.empty()&&folder_error_is_index()));
        indexExpander.Content(indexBody);
        body_.Children().Append(indexExpander);
        append_error(body_);append_status(body_);
    }
    void choose_direct_start(DirectStartChoice choice){
        if(!active_||mode_!=Mode::Direct||step_!=Step::Safety||testing_||connecting_||connected_||
            (initial_.connected&&choice==DirectStartChoice::InitializeEmpty))return;
        direct_choice_=choice;direct_choice_config_=trim_copy(storage_config_);direct_choice_root_=trim_copy(local_folder_);direct_choice_state_=trim_copy(state_folder_);
        on_edit();
    }
    void render_safety(){
        const auto rendered=render_generation_;
        body_.Children().Append(subdued(L"These defaults protect your files on the first sync. You can change them later in Help & settings where available."));
        if(mode_==Mode::Direct){
            auto destCard=StackPanel();destCard.Spacing(8);
            destCard.Children().Append(text(L"Destination setup",15,true));
            auto choice=direct_start_choice();
            directExistingBtn_=RadioButton();directExistingBtn_.GroupName(L"WizardDirectSetupChoice");
            directExistingBtn_.Content(box_value(ui::tr(L"Use an existing destination and its original index")));
            Automation::AutomationProperties::SetName(directExistingBtn_,ui::htr(L"Use an existing destination and its original index"));
            Automation::AutomationProperties::SetAutomationId(directExistingBtn_,L"WizardDirectUseExisting");
            directExistingBtn_.IsChecked(choice==DirectStartChoice::Existing);
            directExistingBtn_.Checked([weak=weak_from_this(),rendered](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=rendered)return;
                self->choose_direct_start(DirectStartChoice::Existing);
            });
            destCard.Children().Append(directExistingBtn_);
            directInitializeBtn_=RadioButton();directInitializeBtn_.GroupName(L"WizardDirectSetupChoice");
            directInitializeBtn_.Content(box_value(ui::tr(L"Initialize a new empty destination")));
            Automation::AutomationProperties::SetName(directInitializeBtn_,ui::htr(L"Initialize a new empty destination"));
            Automation::AutomationProperties::SetAutomationId(directInitializeBtn_,L"WizardDirectInitializeNew");directInitializeBtn_.IsEnabled(!initial_.connected);
            directInitializeBtn_.IsChecked(choice==DirectStartChoice::InitializeEmpty);
            directInitializeBtn_.Checked([weak=weak_from_this(),rendered](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=rendered)return;
                self->choose_direct_start(DirectStartChoice::InitializeEmpty);
            });
            destCard.Children().Append(directInitializeBtn_);
            destCard.Children().Append(subdued(L"Choose initialize only for a new, empty destination and new index. CloudSync verifies both before initializing. Do not remove existing files or indexes to make this option succeed.",13));
            body_.Children().Append(make_section_card(destCard));
        }

        auto conflictCard=StackPanel();conflictCard.Spacing(8);
        conflictCard.Children().Append(text(mode_==Mode::Direct?L"Direction and destination changes":mode_==Mode::Restic?L"Snapshot versions":L"When the same file changed in both places",15,true));
        conflictKeepBtn_=RadioButton();conflictKeepBtn_.GroupName(L"WizardConflictPolicy");conflictKeepBtn_.Content(box_value(ui::tr(L"Ask me when files conflict (recommended)")));
        Automation::AutomationProperties::SetAutomationId(conflictKeepBtn_,hstring(L"WizardConflictKeepBoth"));
        Automation::AutomationProperties::SetName(conflictKeepBtn_,ui::htr(L"Ask me when files conflict (recommended)"));
        conflictKeepBtn_.IsChecked(conflict_keep_both_);conflictKeepBtn_.IsEnabled(mode_==Mode::Wps);
        conflictKeepBtn_.Checked([weak=weak_from_this(),rendered](auto&&,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||self->testing_||self->connecting_||self->connected_)return;
            if(self->conflictKeepBtn_&&self->conflictKeepBtn_.IsChecked()&&self->conflictKeepBtn_.IsChecked().Value()){
                self->conflict_keep_both_=true;
                if(self->conflictNote_)self->conflictNote_.Text(hstring(ui::tr(conflict_effect(self->mode_,self->conflict_keep_both_))));
            }
        });
        conflictLatestBtn_=RadioButton();conflictLatestBtn_.GroupName(L"WizardConflictPolicy");conflictLatestBtn_.Content(box_value(ui::tr(L"Newest edit wins (WPS 365 only)")));
        Automation::AutomationProperties::SetAutomationId(conflictLatestBtn_,hstring(L"WizardConflictLatest"));
        Automation::AutomationProperties::SetName(conflictLatestBtn_,ui::htr(L"Newest edit wins (WPS 365 only)"));
        conflictLatestBtn_.IsChecked(!conflict_keep_both_);conflictLatestBtn_.IsEnabled(mode_==Mode::Wps);
        conflictLatestBtn_.Checked([weak=weak_from_this(),rendered](auto&&,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||self->testing_||self->connecting_||self->connected_)return;
            if(self->conflictLatestBtn_&&self->conflictLatestBtn_.IsChecked()&&self->conflictLatestBtn_.IsChecked().Value()){
                self->conflict_keep_both_=false;
                if(self->conflictNote_)self->conflictNote_.Text(hstring(ui::tr(conflict_effect(self->mode_,self->conflict_keep_both_))));
            }
        });
        if(mode_==Mode::Direct||mode_==Mode::Restic||is_cloud_drive_mode(mode_)){
            conflictKeepBtn_.Visibility(Visibility::Collapsed);
            conflictLatestBtn_.Visibility(Visibility::Collapsed);
        }else{
            conflictCard.Children().Append(conflictKeepBtn_);
            conflictCard.Children().Append(conflictLatestBtn_);
        }
        conflictNote_=subdued(hstring(ui::tr(conflict_effect(mode_,conflict_keep_both_))),13);
        conflictCard.Children().Append(conflictNote_);
        if(mode_==Mode::Server)conflictCard.Children().Append(subdued(L"CloudSync Server uses this fixed conflict policy.",13));
        body_.Children().Append(make_section_card(conflictCard));

        auto deletionCard=StackPanel();deletionCard.Spacing(8);
        deletionCard.Children().Append(text(L"Deleting files",15,true));
        auto effectiveDelete=mode_==Mode::Server?true:((mode_==Mode::Restic||is_cloud_drive_mode(mode_))?false:delete_propagation_);
        deleteToggle_=make_toggle(mode_==Mode::Direct?L"Propagate local file deletions":L"Propagate deletions",effectiveDelete);
        Automation::AutomationProperties::SetAutomationId(deleteToggle_,hstring(L"WizardDeletePropagation"));
        deleteToggle_.IsEnabled((mode_==Mode::Direct&&direct_deletion_ui::can_request(cached_direct_backend()))||(mode_==Mode::Wps&&wpsDeletion_&&!wpsDeletion_->unsupported));
        // Initial IsOn was set by make_toggle before subscribing.
        deleteToggle_.Toggled([weak=weak_from_this(),rendered](auto const& sender,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->testing_||self->connecting_||self->connected_||rendered!=self->render_generation_||!self->deleteToggle_||sender!=self->deleteToggle_)return;
            if(self->mode_==Mode::Wps){
                if(!self->wpsDeletion_||self->wpsDeletion_->unsupported||self->wpsDeletionPath_!=self->storage_config_)return;
                self->delete_propagation_=self->deleteToggle_.IsOn();
                self->wpsDeletionEdited_=self->wpsDeletion_->edited_after_toggle(self->delete_propagation_);
                self->update_safety_notes();
            }else if(self->mode_==Mode::Direct&&direct_deletion_ui::can_request(self->cached_direct_backend())){
                self->delete_propagation_=self->deleteToggle_.IsOn();
                self->update_safety_notes();
            }
        });
        deletionCard.Children().Append(deleteToggle_);
        if(mode_==Mode::Wps&&wpsDeletion_&&wpsDeletion_->explicit_off_available(wpsDeletionEdited_,delete_propagation_)){
            deleteBothOffBtn_=action_button(ui::chinese()?L"关闭两个方向的删除传播":L"Turn both deletion directions off",L"WizardDisableBothDeletion");
            deleteBothOffBtn_.IsEnabled(!testing_&&!connecting_&&!connected_);
            deleteBothOffBtn_.Click([weak=weak_from_this(),rendered](auto const& sender,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->testing_||self->connecting_||self->connected_||rendered!=self->render_generation_||
                   !self->deleteBothOffBtn_||sender!=self->deleteBothOffBtn_||self->mode_!=Mode::Wps||
                   !self->wpsDeletion_||self->wpsDeletionPath_!=self->storage_config_||!self->deleteToggle_||
                   !self->wpsDeletion_->explicit_off_available(self->wpsDeletionEdited_,self->deleteToggle_.IsOn()))return;
                self->delete_propagation_=false;self->wpsDeletionEdited_=true;self->update_safety_notes();
            });
            deletionCard.Children().Append(deleteBothOffBtn_);
        }
        deleteNote_=TextBlock();deleteNote_.TextWrapping(TextWrapping::Wrap);deleteNote_.FontSize(13);deletionCard.Children().Append(deleteNote_);
        if(mode_==Mode::Wps){
            auto recoveryDetails=Expander();
            recoveryDetails.Header(box_value(ui::htr(L"Recycle Bin & recovery details")));
            recoveryDetails.HorizontalAlignment(HorizontalAlignment::Stretch);
            recoveryDetails.HorizontalContentAlignment(HorizontalAlignment::Stretch);
            recoveryDetails.CornerRadius({8,8,8,8});
            recoveryDetails.IsExpanded(false);
            auto detailText=cloudsync::wps_deletion_display::new_configuration_default_note(ui::chinese())+L"\n\n"+
                            cloudsync::wps_deletion_display::recovery_limits(ui::chinese());
            recoveryDetails.Content(raw_subdued(hstring(detailText),12));
            deletionCard.Children().Append(recoveryDetails);
        }
        body_.Children().Append(make_section_card(deletionCard));

        auto onDemandCard=StackPanel();onDemandCard.Spacing(8);
        onDemandCard.Children().Append(text(L"On-demand files",15,true));
        auto available=on_demand_available();
        onDemandToggle_=make_toggle(L"Files On-Demand",mode_==Mode::Restic?true:(available&&on_demand_));
        Automation::AutomationProperties::SetAutomationId(onDemandToggle_,hstring(L"WizardOnDemand"));
        onDemandToggle_.IsEnabled((mode_==Mode::Server||mode_==Mode::Wps)&&available);
        onDemandToggle_.Toggled([weak=weak_from_this(),rendered](auto&&,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||self->testing_||self->connecting_||self->connected_)return;
            if(self->mode_==Mode::Server||self->mode_==Mode::Wps){
                self->on_demand_=self->onDemandToggle_&&self->onDemandToggle_.IsOn()&&self->on_demand_available();
                self->update_safety_notes();
            }
        });
        onDemandCard.Children().Append(onDemandToggle_);
        onDemandNote_=TextBlock();onDemandNote_.TextWrapping(TextWrapping::Wrap);onDemandNote_.FontSize(13);onDemandCard.Children().Append(onDemandNote_);
        if(mode_==Mode::Server||mode_==Mode::Wps)onDemandCard.Children().Append(subdued(L"Files On-Demand uses Windows Cloud Filter placeholders. It needs NTFS and the Cloud Filter driver; otherwise files download normally.",13));
        body_.Children().Append(make_section_card(onDemandCard));

        auto mountCard=StackPanel();mountCard.Spacing(8);
        mountCard.Children().Append(text(L"After connecting",15,true));
        mountToggle_=make_toggle(L"Mount as network drive after setup",mount_after_);
        Automation::AutomationProperties::SetAutomationId(mountToggle_,hstring(L"WizardMountAfter"));
        mountToggle_.Toggled([weak=weak_from_this(),rendered](auto&&,auto&&){
            auto self=weak.lock();
            if(!self||!self->active_||self->render_generation_!=rendered||!self->mountToggle_)return;
            self->mount_after_=self->mountToggle_.IsOn();
        });
        mountCard.Children().Append(mountToggle_);
        mountCard.Children().Append(subdued(L"Uses WinFsp to show the synced storage as a network drive (for example R:) in File Explorer. You can also mount later from Help & settings.",13));
        body_.Children().Append(make_section_card(mountCard));

        if(family_==processor_family_ui::Family::CloudSync){
            auto recommended=recommended_workspace_meta_path();
            auto placeholder=recommended.empty()?
                std::wstring(ui::chinese()?L"例如：个人空间/_cloudsync-workspace_.txt":L"Example: personal/_cloudsync-workspace_.txt"):
                recommended;
            auto policyCard=StackPanel();policyCard.Spacing(8);
            policyCard.Children().Append(text(ui::chinese()?L"工作区配置同步（可选）":L"Workspace config sync (optional)",15,true));
            policySyncToggle_=make_toggle(ui::chinese()?L"同步工作区级配置到云端元文件":L"Sync workspace-level settings to a remote meta file",policy_sync_enabled_);
            Automation::AutomationProperties::SetAutomationId(policySyncToggle_,hstring(L"WizardPolicySync"));
            policyCard.Children().Append(policySyncToggle_);
            policySyncPathBox_=TextBox();
            policySyncPathBox_.PlaceholderText(hstring(placeholder));
            policySyncPathBox_.Text(hstring(policy_sync_meta_path_));
            policySyncPathBox_.IsEnabled(policy_sync_enabled_);
            policySyncPathBox_.Visibility(policy_sync_enabled_?Visibility::Visible:Visibility::Collapsed);
            Automation::AutomationProperties::SetAutomationId(policySyncPathBox_,hstring(L"WizardPolicySyncPath"));
            policySyncPathBox_.TextChanged([weak=weak_from_this(),rendered](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=rendered||!self->policySyncPathBox_)return;
                self->policy_sync_meta_path_=trim_copy(std::wstring(self->policySyncPathBox_.Text()));
                self->on_edit();
            });
            policySyncToggle_.Toggled([weak=weak_from_this(),rendered](auto&&,auto&&){
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=rendered||!self->policySyncToggle_)return;
                self->policy_sync_enabled_=self->policySyncToggle_.IsOn();
                if(self->policy_sync_enabled_&&trim_copy(self->policy_sync_meta_path_).empty()){
                    auto suggestion=self->recommended_workspace_meta_path();
                    if(!suggestion.empty()){
                        self->policy_sync_meta_path_=suggestion;
                        if(self->policySyncPathBox_)self->policySyncPathBox_.Text(hstring(suggestion));
                    }
                }
                if(self->policySyncPathBox_){
                    self->policySyncPathBox_.IsEnabled(self->policy_sync_enabled_);
                    self->policySyncPathBox_.Visibility(self->policy_sync_enabled_?Visibility::Visible:Visibility::Collapsed);
                }
                self->on_edit();
            });
            policyCard.Children().Append(policySyncPathBox_);
            policyCard.Children().Append(subdued(ui::chinese()?
                L"单文件加密、压缩、分块和默认 .clsy 会自动感知；目录递归规则按需存入 _cloudsync-policy_.txt。开启此项会自动推荐当前同步范围内的可写默认路径，也可手动改为任意可写相对路径（统一 /）。密钥、密码与凭据绝不会上传。":
                L"Per-file encryption, compression, chunking, and default .clsy are auto-detected; directory rules use _cloudsync-policy_.txt on demand. Enabling this auto-fills a recommended writable path from your selected scope (editable relative path using /). Secrets and credentials are never uploaded.",13));
            body_.Children().Append(make_section_card(policyCard));
        }

        update_safety_notes();
        append_error(body_);append_status(body_);
    }
    std::wstring recommended_workspace_meta_path() const{
        if(mode_==Mode::Server||mode_==Mode::Direct||mode_==Mode::OneDrive||mode_==Mode::GoogleDrive){
            return L"_cloudsync-workspace_.txt";
        }
        if(mode_==Mode::Wps&&!storage_config_.empty()){
            try{
                auto json=read_storage_json(fs::path(storage_config_));
                if(json.GetNamedString(L"backend")==L"wps"){
                    auto options=storage_map(json,L"options");
                    for(wchar_t const* key:{L"selected_folder_names",L"folder_names"}){
                        if(!options.contains(key))continue;
                        std::vector<std::wstring> names;
                        auto const& raw=options.at(key);
                        size_t start=0;
                        while(start<=raw.size()){
                            auto comma=raw.find(L',',start);
                            auto item=normalize_remote_policy_path(raw.substr(start,comma==std::wstring::npos?std::wstring::npos:comma-start));
                            if(!item.empty()&&item.front()!=L'/'&&item.back()!=L'/'&&item.find(L':')==std::wstring::npos){
                                names.push_back(item);
                            }
                            if(comma==std::wstring::npos)break;
                            start=comma+1;
                        }
                        if(!names.empty()){
                            std::sort(names.begin(),names.end());
                            return names.front()+L"/_cloudsync-workspace_.txt";
                        }
                    }
                }
            }catch(...){}
        }
        return {};
    }
    void update_safety_notes(){
        if(deleteBothOffBtn_){
            bool available=mode_==Mode::Wps&&wpsDeletion_&&wpsDeletion_->explicit_off_available(wpsDeletionEdited_,delete_propagation_);
            deleteBothOffBtn_.Visibility(available?Visibility::Visible:Visibility::Collapsed);
            deleteBothOffBtn_.IsEnabled(available&&active_&&!testing_&&!connecting_&&!connected_);
        }
        if(deleteNote_){
            bool effective=mode_==Mode::Server?true:((mode_==Mode::Restic||is_cloud_drive_mode(mode_))?false:delete_propagation_);
            bool unknown=mode_==Mode::Wps&&(!wpsDeletion_||wpsDeletion_->unsupported);
            bool preserveMixed=mode_==Mode::Wps&&wpsDeletion_&&!wpsDeletion_->unsupported&&!wpsDeletionEdited_&&wpsDeletion_->asymmetrical();
            auto backend=mode_==Mode::Direct?cached_direct_backend():std::wstring{};
            bool unavailableDirect=mode_==Mode::Direct&&!direct_deletion_ui::can_request(backend);
            auto deletionText=unavailableDirect?std::wstring(direct_deletion_ui::unavailable(backend,delete_propagation_,ui::chinese())):unknown?ui::tr(wps_ui::legacy_deletion_hold):preserveMixed?wps_ui::legacy_deletion_preserved_detail(*wpsDeletion_):ui::tr(deletion_effect(mode_,effective));
            deleteNote_.Text(hstring(deletionText));
            bool risky=unknown||preserveMixed||mode_==Mode::Server||((mode_==Mode::Direct||mode_==Mode::Wps)&&effective);
            if(risky)deleteNote_.Foreground(warning_brush(theme_));else deleteNote_.ClearValue(TextBlock::ForegroundProperty());
            deleteNote_.Opacity(risky?1.0:.82);
        }
        if(onDemandNote_){
            bool available=on_demand_available();
            bool effective=mode_==Mode::Restic?true:((mode_==Mode::Server||mode_==Mode::Wps)&&available&&on_demand_);
            onDemandNote_.Text(hstring(ui::tr(on_demand_effect(mode_,available,effective))));
            onDemandNote_.Opacity(.82);
        }
    }
    TextBlock add_review_row(StackPanel const& target,std::wstring const& label,std::wstring const& value,bool translate=true,Brush accent=nullptr){
        auto row=Grid();row.Padding({0,4,0,4});row.RowSpacing(2);
        // Start with the existing stacked reading order. On a wide summary,
        // put the same label/value peers into the intended two-column row.
        col_def(row,GridUnitType::Star);col_def(row,GridUnitType::Pixel,0);
        row_def(row,GridUnitType::Auto);row_def(row,GridUnitType::Auto);
        auto left=text(hstring(label),13,true);left.Opacity(.86);row.Children().Append(left);
        auto right=translate?text(hstring(value),13):raw_text(hstring(value),13);
        right.TextWrapping(TextWrapping::Wrap);right.IsTextSelectionEnabled(true);Grid::SetRow(right,1);if(accent)right.Foreground(accent);row.Children().Append(right);
        row.SizeChanged([](auto const& sender,SizeChangedEventArgs const& args){
            auto layout=sender.template try_as<Grid>();if(!layout||layout.Children().Size()!=2)return;
            auto rightBlock=layout.Children().GetAt(1).template try_as<TextBlock>();if(!rightBlock)return;
            bool stacked=wizard_footer_layout::stack_review_row(args.NewSize().Width);
            if(Grid::GetRow(rightBlock)==(stacked?1:0))return;
            layout.ColumnDefinitions().GetAt(0).Width({stacked?1.0:150.0,stacked?GridUnitType::Star:GridUnitType::Pixel});
            layout.ColumnDefinitions().GetAt(1).Width({stacked?0.0:1.0,stacked?GridUnitType::Pixel:GridUnitType::Star});
            layout.ColumnSpacing(stacked?0:12);layout.RowSpacing(stacked?2:0);
            Grid::SetColumn(rightBlock,stacked?0:1);Grid::SetRow(rightBlock,stacked?1:0);
        });
        target.Children().Append(row);
        review_text_+=label+L": "+value+L"\n";
        return right;
    }
    void render_review(){
        auto intro=subdued(L"The connection or restore action below starts the requested operation. Optional access testing is separate.");
        Automation::AutomationProperties::SetAutomationId(intro,hstring(L"WizardReviewIntro"));body_.Children().Append(intro);
        auto rows=StackPanel();rows.Spacing(0);
        add_review_row(rows,L"Storage driver",ui::tr(mode_title(driver_mode_)));
        add_review_row(rows,L"Preprocessor family",family_==processor_family_ui::Family::Restic?L"Restic":L"CloudSync");
        add_review_row(rows,L"Encryption",family_==processor_family_ui::Family::Restic?L"Restic (required)":cloudsync_existing_?L"Existing configuration":cloudsync_encrypt_?L"Enabled (hidden password)":L"Off");
        if(family_==processor_family_ui::Family::Restic)
            add_review_row(rows,ui::chinese()?L"仓库格式":L"Repository format",restic_initialize_?
                (restic_compatible_?L"Restic SHA-256":L"CloudSync BLAKE3"):(ui::chinese()?L"读取已有真实格式（不转换）":L"Detect existing format (no conversion)"));
        else add_review_row(rows,ui::chinese()?L"分块兼容校验":L"External split checksums",cloudsync_existing_?
            (ui::chinese()?L"保留现有设置":L"Preserve existing setting"):split_checksum_compatible_?
            (split_checksum_rclone_==1?L"rclone SHA1 / OpenList SHA-256":L"rclone MD5 / OpenList SHA-256"):L"Off");
        if(mode_==Mode::Server){
            add_review_row(rows,L"Server URL",normalize_server_url(server_url_),false);
            for(size_t i=0;i<server_security_.flags.size();++i)
                add_review_row(rows,std::wstring(connection_security_card_ui::caption(::connection_security_ui::Transport::Http,i)),ui::tr(server_security_.flags[i]?L"On":L"Off"),false);
            add_review_row(rows,L"Access token",ui::tr(secret_effect(!token_.empty(),remember_token_)),false);
        }else if(mode_==Mode::Direct){
            add_review_row(rows,L"Storage type",describe_storage());
            add_review_row(rows,L"Configuration file",storage_config_,false);
            auto destinationChoice=direct_start_choice();add_review_row(rows,L"Destination setup",ui::tr(destinationChoice==DirectStartChoice::InitializeEmpty?L"Initialize a new empty destination":destinationChoice==DirectStartChoice::Existing?L"Use an existing destination and its original index":L"Choose destination setup before connecting"));
        }else if(mode_==Mode::Wps){
            add_review_row(rows,L"WPS 365",describe_storage());
            add_review_row(rows,L"Sign-in",ui::tr(L"Stored encrypted with Windows DPAPI in the WPS configuration"));
        }else if(is_cloud_drive_mode(mode_)){
            add_review_row(rows,mode_==Mode::OneDrive?L"Microsoft OneDrive":L"Google Drive",describe_storage(),false);
            add_review_row(rows,L"Configuration file",storage_config_,false);
            add_review_row(rows,L"Credentials",cloud_drive_env_summary(),false);
        }else{
            add_review_row(rows,L"Repository",describe_storage());
            add_review_row(rows,L"Workspace label",restic_label_,false);
            add_review_row(rows,L"Repository password",ui::tr(secret_effect(!restic_password_.empty(),remember_token_,true)),false);
        }
        add_review_row(rows,L"Local folder",local_folder_,false);
        add_review_row(rows,L"Index directory",state_folder_,false);
        add_review_row(rows,L"Conflicts",ui::tr(conflict_effect(mode_,conflict_keep_both_)));
        bool effectiveDelete=mode_==Mode::Server?true:((mode_==Mode::Restic||is_cloud_drive_mode(mode_))?false:delete_propagation_);
        bool deletionUnknown=mode_==Mode::Wps&&(!wpsDeletion_||wpsDeletion_->unsupported);
        bool preserveMixed=mode_==Mode::Wps&&wpsDeletion_&&!wpsDeletion_->unsupported&&!wpsDeletionEdited_&&wpsDeletion_->asymmetrical();
        auto directBackend=mode_==Mode::Direct?cached_direct_backend():std::wstring{};
        bool unavailableDirect=mode_==Mode::Direct&&!direct_deletion_ui::can_request(directBackend);
        auto directUnavailableText=std::wstring(direct_deletion_ui::unavailable(directBackend,delete_propagation_,ui::chinese()));
        bool risky=deletionUnknown||preserveMixed||mode_==Mode::Server||((mode_==Mode::Direct||mode_==Mode::Wps)&&effectiveDelete);
        review_deletion_risky_=risky||unavailableDirect;
        Brush deletionAccent=review_deletion_risky_?warning_brush(theme_):success_brush(theme_);
        if(unavailableDirect)reviewDeletionValue_=add_review_row(rows,L"Deletions",directUnavailableText,false,deletionAccent);
        else if(deletionUnknown)reviewDeletionValue_=add_review_row(rows,L"Deletions",ui::tr(wps_ui::legacy_deletion_hold),false,deletionAccent);
        else if(preserveMixed)reviewDeletionValue_=add_review_row(rows,L"Deletions",wps_ui::legacy_deletion_preserved_detail(*wpsDeletion_),false,deletionAccent);
        else reviewDeletionValue_=add_review_row(rows,L"Deletions",ui::tr(deletion_effect(mode_,effectiveDelete)),false,deletionAccent);
        add_review_row(rows,L"Files On-Demand",ui::tr(on_demand_effect(mode_,on_demand_available(),mode_==Mode::Restic?true:on_demand_)));
        add_review_row(rows,L"After connecting",ui::tr(mount_after_?L"Mount as a network drive after connecting":L"Do not mount automatically"));
        if(family_==processor_family_ui::Family::CloudSync){
            auto policyLabel=ui::chinese()?L"工作区配置同步":L"Workspace config sync";
            auto policyValue=policy_sync_enabled_?normalize_remote_policy_path(policy_sync_meta_path_):std::wstring(ui::chinese()?L"关闭":L"Off");
            add_review_row(rows,policyLabel,policyValue,false);
        }
        body_.Children().Append(make_section_card(rows,{16,12,16,12}));
        reviewBlock_=text(hstring(review_text_),12);reviewBlock_.Visibility(Visibility::Collapsed);body_.Children().Append(reviewBlock_);
        if(risky&&!unavailableDirect&&!deletionUnknown&&!preserveMixed){
            reviewWarning_=text(L"Deletion warning: deletions propagate as shown above. Keep a backup before the first sync.",13);
            reviewWarning_.Foreground(warning_brush(theme_));body_.Children().Append(reviewWarning_);
        }
        auto testCardBody=StackPanel();testCardBody.Spacing(8);
        auto testActionRow=StackPanel();testActionRow.Orientation(Orientation::Horizontal);testActionRow.Spacing(10);
        testBtn_=action_button(L"Test access",L"WizardTestAccess");testBtn_.IsEnabled(!testing_&&!connecting_&&!(mode_==Mode::Restic&&restic_initialize_));
        testBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->test_access();});
        testActionRow.Children().Append(testBtn_);
        testCardBody.Children().Append(testActionRow);
        wchar_t const* explanation=mode_==Mode::Direct?L"Optional. Creates one temporary test object, reads it back and attempts to remove it. A cleanup failure may leave the test object.":
            mode_==Mode::Wps?(ui::chinese()?L"可选。仅验证 WPS 365 登录和空间列表，不写入任何文件。":L"Optional. Checks WPS 365 sign-in and lists spaces without writing any files."):
            mode_==Mode::OneDrive?(ui::chinese()?L"可选。仅只读检查 OneDrive 访问权限与目标目录，不写入任何文件。":L"Optional. Checks OneDrive access and target folder in read-only mode without writing any files."):
            mode_==Mode::GoogleDrive?(ui::chinese()?L"可选。仅只读检查 Google Drive 访问权限与根目录，不写入任何文件。":L"Optional. Checks Google Drive access and root folder in read-only mode without writing any files."):
            mode_==Mode::Restic?L"Optional. Opens the repository and reads its snapshot list; does not start synchronization.":
            L"Optional. Checks the server connection and sign-in; does not start synchronization.";
        auto note=subdued(explanation,12);Automation::AutomationProperties::SetAutomationId(note,hstring(L"WizardReviewTestExplanation"));testCardBody.Children().Append(note);
        body_.Children().Append(make_section_card(testCardBody,{16,12,16,12}));
        // In-flight errors belong beside Cancel, not after the scrollable summary.
        if(!fixed_review_error())append_error(body_);
        append_status(body_);
    }
    void render_result(){
        auto center=StackPanel();center.Spacing(8);center.HorizontalAlignment(HorizontalAlignment::Left);
        resultSuccessIcon_=glyph(L"\uE73E",30);resultSuccessIcon_.Foreground(success_brush(theme_));center.Children().Append(resultSuccessIcon_);
        if(completion_recording_warning_.empty())
            center.Children().Append(text(L"CloudSync completed the first synchronization and will keep this folder synchronized.",16,true));
        else{
            center.Children().Append(text(ui::chinese()?L"首轮同步已完成。":L"The first synchronization completed.",16,true));
            resultWarning_=raw_text(hstring(completion_recording_warning_),14);resultWarning_.TextWrapping(TextWrapping::Wrap);resultWarning_.Foreground(warning_brush(theme_));
            Automation::AutomationProperties::SetAutomationId(resultWarning_,hstring(L"WizardCompletionRecordingWarning"));center.Children().Append(resultWarning_);
        }
        center.Children().Append(subdued(L"If synchronization runs into a problem, open Help & settings to see the activity log."));
        if(!completion_notice_.empty()){resultNotice_=raw_text(hstring(completion_notice_),14);resultNotice_.TextWrapping(TextWrapping::Wrap);resultNotice_.Foreground(warning_brush(theme_));center.Children().Append(resultNotice_);}
        body_.Children().Append(center);
        auto rows=StackPanel();rows.Spacing(0);
        add_review_row(rows,L"Storage driver",ui::tr(mode_title(driver_mode_)));
        add_review_row(rows,L"Preprocessor family",family_==processor_family_ui::Family::Restic?L"Restic":L"CloudSync");
        add_review_row(rows,L"Encryption",family_==processor_family_ui::Family::Restic?L"Restic (required)":cloudsync_existing_?L"Existing configuration":cloudsync_encrypt_?L"Enabled (hidden password)":L"Off");
        if(family_==processor_family_ui::Family::Restic)
            add_review_row(rows,ui::chinese()?L"仓库格式":L"Repository format",restic_initialize_?
                (restic_compatible_?L"Restic SHA-256":L"CloudSync BLAKE3"):(ui::chinese()?L"读取已有真实格式（不转换）":L"Detect existing format (no conversion)"));
        else add_review_row(rows,ui::chinese()?L"分块兼容校验":L"External split checksums",cloudsync_existing_?
            (ui::chinese()?L"保留现有设置":L"Preserve existing setting"):split_checksum_compatible_?
            (split_checksum_rclone_==1?L"rclone SHA1 / OpenList SHA-256":L"rclone MD5 / OpenList SHA-256"):L"Off");
        if(mode_==Mode::Server){
            add_review_row(rows,L"Server URL",normalize_server_url(server_url_),false);
            for(size_t i=0;i<server_security_.flags.size();++i)
                add_review_row(rows,std::wstring(connection_security_card_ui::caption(::connection_security_ui::Transport::Http,i)),ui::tr(server_security_.flags[i]?L"On":L"Off"),false);
        }
        else add_review_row(rows,L"Destination",describe_storage());
        add_review_row(rows,L"Local folder",local_folder_,false);
        add_review_row(rows,L"Conflicts",ui::tr(conflict_effect(mode_,conflict_keep_both_)));
        body_.Children().Append(make_section_card(rows,{16,12,16,12}));
        // Keep the same collapsed text mirror as Review so callers/tests can
        // inspect the summary without touching secrets.
        reviewBlock_=text(hstring(review_text_),12);reviewBlock_.Visibility(Visibility::Collapsed);body_.Children().Append(reviewBlock_);
        if(mount_requested_){
            resultMountNote_=text(L"Mounting the Cloud drive… Use the Cloud drive card in Help & settings to check the result.",13);resultMountNote_.Foreground(warning_brush(theme_));body_.Children().Append(resultMountNote_);
        }else if(mount_after_){
            body_.Children().Append(subdued(L"Mount as a network drive was requested. Check the Cloud drive card in Help & settings for the mount status.",13));
        }else{
            body_.Children().Append(subdued(L"Tip: you can also mount this storage as a network drive later from Help & settings.",13));
        }
        if(!error_.empty())append_error(body_);
    }
    void render_footer(){
        auto grid=Grid();col_def(grid,GridUnitType::Star);col_def(grid,GridUnitType::Auto);row_def(grid,GridUnitType::Auto);row_def(grid,GridUnitType::Auto);grid.ColumnSpacing(8);
        auto left=StackPanel();left.Orientation(Orientation::Horizontal);left.Spacing(8);left.VerticalAlignment(VerticalAlignment::Center);
        auto right=StackPanel();right.Orientation(Orientation::Horizontal);right.Spacing(8);right.HorizontalAlignment(HorizontalAlignment::Right);Grid::SetColumn(right,1);
        if(step_==Step::Result){
            openFolderBtn_=action_button(L"Open folder",L"WizardOpenFolder");
            openFolderBtn_.Click([weak=weak_from_this()](auto&&,auto&&){auto self=weak.lock();if(self&&self->active_&&self->host_.open_folder)self->host_.open_folder();});
            left.Children().Append(openFolderBtn_);
            mountBtn_=action_button(L"Mount as network drive",L"WizardMountNow");mountBtn_.IsEnabled(!mount_requested_);
            mountBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->mount_now();});
            right.Children().Append(mountBtn_);
            doneBtn_=action_button(L"Done",L"WizardDone",true);
            doneBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->finish();});
            right.Children().Append(doneBtn_);
        }else{
            skipBtn_=action_button(step_==Step::Welcome?L"Skip for now":L"Skip setup",L"WizardSkip");skipBtn_.IsEnabled(wizard_close_gate::skip_allowed(active_,testing_,connecting_,connected_));
            skipBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->skip();});
            left.Children().Append(skipBtn_);
            const bool canCancelTest=wizard_close_gate::cancel_test_allowed(active_,testing_,connecting_,connected_);
            cancelBtn_=action_button(connecting_?L"Cancel connection":(canCancelTest?(ui::chinese()?L"取消测试":L"Cancel test"):L"Cancel"),L"WizardCancel");
            cancelBtn_.IsEnabled(canCancelTest||wizard_close_gate::cancel_action(active_,testing_,connecting_,connected_,stopping_connection_,static_cast<bool>(host_.stop_connecting))!=wizard_close_gate::CancelAction::Refuse);
            cancelBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->cancel();});
            left.Children().Append(cancelBtn_);
            backBtn_=action_button(L"Back",L"WizardBack");backBtn_.IsEnabled(step_!=Step::Welcome&&!connecting_&&!testing_);
            backBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->back();});
            right.Children().Append(backBtn_);
            if(can_resume_first_sync()){
                nextBtn_=action_button(L"Resume syncing",L"WizardResumeSync",true);
                nextBtn_.Click([weak=weak_from_this()](auto&&,auto&&){
                    auto self=weak.lock();
                    if(!self||!self->can_resume_first_sync())return;
                    try{self->host_.resume_first_sync();}
                    catch(hresult_error const& e){self->external_error(ui::tr(L"Could not resume synchronization: ")+std::wstring(e.message()));}
                    catch(std::exception const& e){self->external_error(ui::tr(L"Could not resume synchronization: ")+translate_exception_text(e.what()));}
                });
            }else{
                nextBtn_=action_button(L"Next",L"WizardNext",true);
                if(step_==Step::Review)set_button_label(nextBtn_,connect_action_label(mode_));
                nextBtn_.IsEnabled(!connecting_&&!testing_);
                nextBtn_.Click([weak=weak_from_this()](auto&&,auto&&){if(auto self=weak.lock())self->next();});
            }
            right.Children().Append(nextBtn_);
        }
        // These remain the same buttons and handlers for every width. A group
        // can stack without revisiting the wizard state or focus.
        for(auto const& group:{left,right})for(auto const& child:group.Children())
            if(auto b=child.try_as<Button>())if(auto label=b.Content().try_as<TextBlock>())label.TextWrapping(TextWrapping::Wrap);
        grid.Children().Append(left);grid.Children().Append(right);
        struct FooterMeasureState{double width=-1;wizard_footer_layout::arrangement last{};bool applied=false;};
        auto measureState=std::make_shared<FooterMeasureState>();
        grid.SizeChanged([left,right,measureState](auto const& sender,SizeChangedEventArgs const& args){
            auto layout=sender.template try_as<Grid>();auto width=static_cast<double>(args.NewSize().Width);
            if(!layout||!std::isfinite(width)||width<=0||measureState->width==width)return;
            measureState->width=width;
            auto intrinsic=[](StackPanel const& group){
                double result=0;auto children=group.Children();
                for(auto const& child:children){child.Measure({10000.0f,10000.0f});result+=child.DesiredSize().Width;}
                if(children.Size()>1)result+=group.Spacing()*(children.Size()-1);
                return result;
            };
            auto next=wizard_footer_layout::choose(width,intrinsic(left),intrinsic(right),layout.ColumnSpacing());
            if(measureState->applied&&next==measureState->last)return;
            measureState->applied=true;measureState->last=next;
            Grid::SetRow(left,0);Grid::SetColumn(left,0);Grid::SetColumnSpan(left,next.separate_rows?2:1);
            Grid::SetRow(right,next.separate_rows?1:0);Grid::SetColumn(right,next.separate_rows?0:1);Grid::SetColumnSpan(right,next.separate_rows?2:1);
            layout.RowSpacing(next.separate_rows?8:0);
            left.Orientation(next.left_vertical?Orientation::Vertical:Orientation::Horizontal);
            right.Orientation(next.right_vertical?Orientation::Vertical:Orientation::Horizontal);
            left.HorizontalAlignment(next.left_vertical?HorizontalAlignment::Stretch:HorizontalAlignment::Left);
            right.HorizontalAlignment(next.right_vertical?HorizontalAlignment::Stretch:HorizontalAlignment::Right);
            for(auto const& group:{left,right})for(auto const& child:group.Children())if(auto b=child.try_as<Button>())
                b.HorizontalAlignment(group.Orientation()==Orientation::Vertical?HorizontalAlignment::Stretch:HorizontalAlignment::Left);
        });
        if(fixed_review_error()){
            // Keep one assertive WizardError peer in a stationary area. The
            // bounded detail viewport preserves room for the cancellation action.
            auto fixed=StackPanel();fixed.Spacing(8);
            auto notice=StackPanel();append_error(notice);
            auto detail=ScrollViewer();detail.MaxHeight(96);detail.Content(notice);
            detail.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
            detail.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
            detail.IsTabStop(true);Automation::AutomationProperties::SetAutomationId(detail,hstring(L"WizardErrorDetailScroll"));
            Automation::AutomationProperties::SetName(detail,hstring(ui::chinese()?L"首次同步错误详情":L"First synchronization error details"));
            fixed.Children().Append(detail);fixed.Children().Append(grid);footer_.Child(fixed);
        }else footer_.Child(grid);
    }
    void apply_primary_button_style(Button const& value,bool primary) const{
        if(!primary){
            value.ClearValue(FrameworkElement::StyleProperty());
            value.ClearValue(Control::BackgroundProperty());
            value.ClearValue(Control::ForegroundProperty());
            return;
        }
        bool styled=false;
        try{
            if(auto app=Application::Current()){
                if(auto found=app.Resources().TryLookup(box_value(hstring(L"AccentButtonStyle")))){
                    if(auto accentStyle=found.try_as<Microsoft::UI::Xaml::Style>()){
                        value.Style(accentStyle);
                        styled=true;
                    }
                }
            }
        }catch(...){}
        if(!styled){
            value.Background(accent_fill_brush(theme_));
            value.Foreground(::theme_brushes::text_on_accent_brush(theme_));
        }
    }
    void update_wps_apply_highlight(){
        if(!applyWpsPathBtn_||!storagePathBox_)return;
        const bool dirty=!initial_.connected&&trim_copy(std::wstring(storagePathBox_.Text()))!=storage_config_;
        applyWpsPathBtn_.IsEnabled(dirty&&!testing_&&!connecting_);
        apply_primary_button_style(applyWpsPathBtn_,dirty);
        if(wpsPathPendingHint_)wpsPathPendingHint_.Visibility(dirty?Visibility::Visible:Visibility::Collapsed);
    }
    Button action_button(std::wstring const& english,std::wstring const& id,bool primary=false){
        auto value=button(hstring(english));
        if(auto label=value.Content().try_as<TextBlock>()){
            label.TextWrapping(TextWrapping::Wrap);
            label.TextAlignment(TextAlignment::Center);
        }
        if(primary)apply_primary_button_style(value,true);
        value.Padding({16,9,16,9});Automation::AutomationProperties::SetAutomationId(value,hstring(id));return value;
    }
    std::wstring wps_storage_options_error(std::wstring& error){
        try{
            auto path=fs::path(storage_config_);
            auto json=read_storage_json(path);
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")throw std::runtime_error("not a WPS configuration");
            auto options=storage_map(json,L"options");
            auto disk=wps_ui::LegacyDeletion::read(options);
            if(disk.unsupported){error=ui::tr(wps_ui::legacy_deletion_hold);return L"apply-failed";}
            if(!wpsDeletion_||wpsDeletionPath_!=storage_config_||disk!=*wpsDeletion_){
                error=ui::tr(wps_ui::legacy_deletion_changed);return L"apply-failed";
            }
            if(wpsDeletionEdited_)wps_ui::LegacyDeletion::replace_both(options,delete_propagation_);
            options[L"conflict_policy"]=conflict_keep_both_?L"copy":L"latest";
            options[L"cloud_files"]=(on_demand_available()&&on_demand_)?L"true":L"false";
            if(required_storage_family(json)!=processor_family_ui::Family::CloudSync){error=L"WPS storage has an incompatible processor family.";return L"apply-failed";}
            StorageJson next=StorageJson::Parse(json.Stringify());next.Insert(L"backend",StorageValue::CreateStringValue(L"wps"));
            StorageJson rebuiltOptions;
            for(auto const& [key,value]:options)rebuiltOptions.Insert(hstring(key),StorageValue::CreateStringValue(hstring(value)));
            next.Insert(L"options",rebuiltOptions);
            if(json.HasKey(L"credentials"))next.Insert(L"credentials",json.GetNamedObject(L"credentials"));
            StorageMap secrets;
            save_storage_configuration(next,secrets,storage_config_);
            storageCache_.valid=false;
            return {};
        }catch(hresult_error const& e){error=std::wstring(e.message());return L"apply-failed";}
        catch(std::exception const& e){error=translate_exception_text(e.what());return L"apply-failed";}
    }
    void start_connect(){
        if(connecting_||testing_||connected_)return;
        capture_controls();
        auto problem=full_validation(Step::Review);
        if(!problem.empty()){error_=ui::tr(problem);render();return;}
        trace("wizard: start_connect validated");
        Final final;final.mode=driver_mode_;final.mode_index=settings_mode_index(driver_mode_);final.runtime_mode_index=runtime_mode_index();
        final.processor_family=*family_;final.cloudsync_encrypt=cloudsync_encrypt_;final.cloudsync_existing=cloudsync_existing_;final.cloudsync_password=cloudsync_password_;
        final.restic_initialize=restic_initialize_;final.restic_compression_level=restic_compression_level_;
        final.fresh_compatibility_config=fresh_storage_config(storage_config_);
        if(final.processor_family==processor_family_ui::Family::Restic&&final.restic_initialize){
            if(!final.fresh_compatibility_config||!host_.restic_format_writer_ready||!host_.restic_format_writer_ready(storage_config_,restic_compatible_)){
                error_=ui::chinese()?L"所选仓库格式尚未核验写入能力，不能初始化。":L"The selected repository format is not qualified for creation.";render();return;
            }
            final.restic_compatible=restic_compatible_;
        }else if(final.processor_family==processor_family_ui::Family::Restic){
            try{
                auto format=storage_format_field(read_storage_json(fs::path(storage_config_)),L"restic_repository_format");
                if(format&&*format!=L"restic_sha256"&&*format!=L"native_blake3"){
                    error_=ui::chinese()?L"已有仓库必须先确认实际格式；不会自动猜测或转换。":L"Existing repository format must first be verified; no guessing or conversion.";render();return;
                }
            }catch(...){error_=ui::chinese()?L"无法核验已有仓库格式。":L"Cannot verify the existing repository format.";render();return;}
        }
        if(final.processor_family==processor_family_ui::Family::CloudSync&&final.fresh_compatibility_config&&!cloudsync_existing_){
            if(split_checksum_compatible_){
                if(!host_.split_checksum_seed_ready||!host_.split_checksum_seed_ready(storage_config_)||split_checksum_rclone_<0||split_checksum_rclone_>1){
                    error_=ui::chinese()?L"兼容校验写入能力尚未核验。":L"External checksum writer capability is not qualified.";render();return;
                }
                final.split_checksum_compatibility=split_checksum_rclone_==0?L"rclone_md5_open_list_sha256":L"rclone_sha1_open_list_sha256";
            }else final.split_checksum_compatibility=L"off";
        }
        final.server_url=normalize_server_url(server_url_);final.token=token_;final.storage_config=storage_config_;
        final.server_security=server_security_;
        final.restic_password=restic_password_;final.restic_label=restic_label_;final.root=trim_copy(local_folder_);final.state=trim_copy(state_folder_);
        final.remember_token=remember_token_;final.conflict_keep_both=conflict_keep_both_;final.delete_propagation=delete_propagation_;
        final.direct_initialize=mode_==Mode::Direct&&direct_start_choice()==DirectStartChoice::InitializeEmpty;
        final.on_demand=mode_==Mode::Restic?true:on_demand_;final.mount_after=mount_after_;
        final.policy_sync_enabled=family_==processor_family_ui::Family::CloudSync&&policy_sync_enabled_;
        final.policy_sync_meta_path=final.policy_sync_enabled?normalize_remote_policy_path(policy_sync_meta_path_):std::wstring{};
        error_.clear();status_=ui::tr(L"Connecting and completing the first synchronization…");status_kind_=0;test_message_.clear();test_status_kind_=0;
        if(mode_==Mode::Wps){std::wstring applyError;if(wps_storage_options_error(applyError)==L"apply-failed"){status_.clear();error_=ui::tr(L"The selected storage options could not be applied: ")+capped_text(applyError,400);render();return;}}
        connecting_=true;stopping_connection_=false;first_sync_identity_hold_=false;render();if(root_)root_.UpdateLayout();trace("wizard: connecting rendered");
        std::wstring failure;ConnectResult result=ConnectResult::Failed;
        try{
            if(host_.connect)result=host_.connect(final,failure);
            else failure=L"Connect is not available.";
            trace("wizard: host connect returned "+std::to_string(static_cast<int>(result)));
        }catch(hresult_error const& e){failure=std::wstring(e.message());}
        catch(std::exception const& e){failure=translate_exception_text(e.what());}
        if(!final.token.empty()){SecureZeroMemory(final.token.data(),final.token.size()*sizeof(wchar_t));final.token.clear();}
        if(!final.restic_password.empty()){SecureZeroMemory(final.restic_password.data(),final.restic_password.size()*sizeof(wchar_t));final.restic_password.clear();}
        if(!final.cloudsync_password.empty()){SecureZeroMemory(final.cloudsync_password.data(),final.cloudsync_password.size()*sizeof(wchar_t));final.cloudsync_password.clear();}
        if(result==ConnectResult::Failed){connecting_=false;status_.clear();auto message=failure.empty()?std::wstring(L"CloudSync could not start with these settings."):failure;if(ui::chinese()&&message.find_first_of(L"\r\n")==std::wstring::npos){auto const& translated=ui::lookup(message);if(!translated.empty())message=translated;}error_=ui::tr(L"Could not connect: ")+capped_text(message,500);render();return;}
        if(result==ConnectResult::Connected){trace("wizard: calling mark_connected");mark_connected();trace("wizard: mark_connected done");return;}
        status_=ui::tr(result==ConnectResult::Reconnecting?L"Applying settings and reconnecting…":L"Connecting and completing the first synchronization…");status_kind_=0;render();
    }
    struct ActiveTestCancel{
        std::atomic<bool> canceled{false};
        void request_cancel() noexcept { canceled.store(true,std::memory_order_release); }
        bool is_canceled() const noexcept { return canceled.load(std::memory_order_acquire); }
    };
    void cancel_active_test_handle() noexcept {
        if(active_test_){
            active_test_->request_cancel();
            active_test_.reset();
        }
    }
    static std::string run_cancellable_test_agent(
        std::wstring arguments,
        std::wstring password,
        std::wstring const& storage,
        std::shared_ptr<ActiveTestCancel> const& cancelToken,
        DWORD timeoutMs=45000){
        struct PasswordWipe{std::wstring& p;~PasswordWipe(){if(!p.empty())SecureZeroMemory(p.data(),p.size()*sizeof(wchar_t));}} pwWipe{password};
        if(cancelToken&&cancelToken->is_canceled())throw std::runtime_error("Access test canceled");
        desktop_ipc::external_command_gate commandAdmission;
        if(!commandAdmission)throw std::runtime_error("Workspace retirement has paused desktop commands");
        auto exe=executable_dir()/L"cloudsync.exe";
        auto env=child_environment(L"",password,storage);
        if(!password.empty()){SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));password.clear();}
        struct EnvWipe{std::vector<wchar_t>& e;~EnvWipe(){if(!e.empty())SecureZeroMemory(e.data(),e.size()*sizeof(wchar_t));}} envWipe{env};
        auto opts=companion_command_options(exe,16u*1024u*1024u);
        opts.timeout=std::chrono::milliseconds{timeoutMs};
        opts.after_eof_timeout=std::chrono::seconds{3};
        opts.termination_wait_ms=3000;
        opts.cancel_flag=cancelToken?&cancelToken->canceled:nullptr;
        auto result=process_runner::run_process(exe,arguments,env,opts);
        if(result.cancelled||(cancelToken&&cancelToken->is_canceled()))throw std::runtime_error("Access test canceled");
        if(result.launch_failed)throw std::runtime_error(result.pipe_setup_failed?"Cannot create command output pipe":"Cannot start CloudSync command");
        if(result.timed_out)throw std::runtime_error("Access test timed out after 45 seconds");
        if(result.win32_error||!result.exit_observed||!result.stdout_eof)throw std::runtime_error("CloudSync command failed");
        if(result.exit_code)throw std::runtime_error(result.stdout_bytes.empty()?"CloudSync command failed":result.stdout_bytes);
        if(result.truncated)throw std::runtime_error("Command result exceeds the display limit");
        return std::move(result.stdout_bytes);
    }
    void test_access_async(){
        cancel_active_test_handle();
        auto weak=weak_from_this();
        auto testGen=++test_generation_;
        auto cancelToken=std::make_shared<ActiveTestCancel>();
        active_test_=cancelToken;
        auto mode=mode_;
        auto serverUrl=server_url_,token=token_,config=storage_config_,password=restic_password_;
        auto serverSecurity=server_security_;
        winrt::apartment_context ui;
        struct Runner:std::enable_shared_from_this<Runner>{
            std::weak_ptr<WizardUi> weak;size_t testGen=0;Mode mode=Mode::Server;std::wstring serverUrl,token,config,password;::connection_security_ui::Settings serverSecurity;winrt::apartment_context ui;std::function<void()> admit_profile;std::shared_ptr<ActiveTestCancel> cancelToken;
            winrt::fire_and_forget run(){
                auto keep=shared_from_this();
                std::wstring message;bool ok=false;
                co_await winrt::resume_background();
                try{
                    if(!admit_profile)throw std::runtime_error("Missing profile admission guard");admit_profile();
                    if(cancelToken&&cancelToken->is_canceled())throw std::runtime_error("Access test canceled");
                    if(mode==Mode::Server){
                        auto result=probe_cloudsync_server(serverUrl,token,serverSecurity);
                        ok=result.ok;
                        message=ui::tr(result.key);
                        if(!ok&&result.status!=0&&result.status!=401&&result.status!=403&&result.status!=404)message+=L" (HTTP "+std::to_wstring(result.status)+L")";
                    }else if(mode==Mode::Direct){
                        run_cancellable_test_agent(L"storage-test --storage "+quote(config)+L" --write",L"",config,cancelToken,45000);
                        ok=true;message=ui::tr(L"Storage test passed: connection, listing, write, read-back and deletion verified.");
                    }else if(mode==Mode::Wps){
                        run_cancellable_test_agent(L"storage-test --storage "+quote(config)+L" --saved-card-mode wps",L"",config,cancelToken,45000);
                        ok=true;message=ui::chinese()?L"WPS 登录和空间列表验证通过。未写入任何文件。":L"WPS sign-in and space listing verified. No files were written.";
                    }else if(mode==Mode::OneDrive){
                        run_cancellable_test_agent(L"storage-test --storage "+quote(config)+L" --saved-card-mode onedrive",L"",config,cancelToken,45000);
                        ok=true;message=ui::chinese()?L"OneDrive 访问验证通过，未写入文件。":L"OneDrive access verified. No files were written.";
                    }else if(mode==Mode::GoogleDrive){
                        run_cancellable_test_agent(L"storage-test --storage "+quote(config)+L" --saved-card-mode google-drive",L"",config,cancelToken,45000);
                        ok=true;message=ui::chinese()?L"Google Drive 访问验证通过，未写入文件。":L"Google Drive access verified. No files were written.";
                    }else{
                        auto pass=password;
                        run_cancellable_test_agent(L"--processor-family restic restic --storage "+quote(config)+L" snapshots",pass,config,cancelToken,45000);
                        ok=true;message=ui::tr(L"Restic repository opened and snapshot list read.");
                    }
                }catch(hresult_error const& e){message=ui::tr(mode==Mode::Restic?L"Restic repository test failed: ":L"Storage access test failed: ")+capped_text(std::wstring(e.message()),500);}
                catch(std::exception const& e){
                    std::string_view what=e.what()?e.what():"";
                    if(what=="Access test timed out after 45 seconds"){
                        message=ui::chinese()?L"访问测试超时（45 秒）。请检查网络与连接设置后重试。":L"Access test timed out after 45 seconds. Check your network and settings, then try again.";
                    }else{
                        message=ui::tr(mode==Mode::Restic?L"Restic repository test failed: ":L"Storage access test failed: ")+capped_text(translate_exception_text(e.what()),500);
                    }
                }
                if(!token.empty()){SecureZeroMemory(token.data(),token.size()*sizeof(wchar_t));token.clear();}
                if(!password.empty()){SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));password.clear();}
                co_await ui;
                auto self=weak.lock();
                if(!self||!self->active_||!self->testing_||self->test_generation_!=testGen)co_return;
                if(self->active_test_==cancelToken)self->active_test_.reset();
                self->testing_=false;self->test_passed_=ok;self->test_status_kind_=ok?1:2;self->test_message_=std::move(message);
                if(ok)self->status_.clear();
                self->render();
            }
        };
        auto runner=std::make_shared<Runner>();
        runner->weak=weak;runner->testGen=testGen;runner->mode=mode;runner->serverUrl=serverUrl;runner->serverSecurity=serverSecurity;runner->token=token;runner->config=config;runner->password=password;
        runner->ui=ui;runner->admit_profile=host_.admit_profile;runner->cancelToken=cancelToken;
        runner->run();
    }

    Host host_;
    Grid root_{nullptr};
    Border panel_{nullptr},footer_{nullptr};
    ScrollViewer bodyScroll_{nullptr};
    bool bodyDefaultTabStop_=false;
    StackPanel body_{nullptr},header_{nullptr};
    ProgressBar stepBar_{nullptr};
    ProgressRing testSpinner_{nullptr},statusSpinner_{nullptr};
    FontIcon eyebrowIcon_{nullptr},resultSuccessIcon_{nullptr};
    FontIcon modeIcons_[mode_count]{nullptr,nullptr,nullptr,nullptr};
    FontIcon oneDriveIcon_{nullptr},googleDriveIcon_{nullptr};
    TextBlock eyebrowText_{nullptr};
    TextBlock titleBlock_{nullptr},stepBlock_{nullptr},errorText_{nullptr},testStatus_{nullptr},statusText_{nullptr},reviewBlock_{nullptr},conflictNote_{nullptr},deleteNote_{nullptr},onDemandNote_{nullptr};
    TextBlock folderWarning_{nullptr},wpsPathPendingHint_{nullptr},reviewWarning_{nullptr},reviewDeletionValue_{nullptr},resultWarning_{nullptr},resultNotice_{nullptr},resultMountNote_{nullptr};
    Button nextBtn_{nullptr},backBtn_{nullptr},skipBtn_{nullptr},cancelBtn_{nullptr},testBtn_{nullptr},doneBtn_{nullptr},mountBtn_{nullptr},openFolderBtn_{nullptr},
        chooseConfigBtn_{nullptr},editConfigBtn_{nullptr},openWpsBtn_{nullptr},applyWpsPathBtn_{nullptr},deleteBothOffBtn_{nullptr};
    Button createCloudDriveBtn_{nullptr},recheckCloudDriveEnvBtn_{nullptr},cloudPortalBtn_{nullptr},switchToCustomAppBtn_{nullptr};
    StackPanel cloudDriveEnvPanel_{nullptr},cloudAppOfficialPanel_{nullptr},cloudAppCustomPanel_{nullptr};
    RadioButton modeButtons_[mode_count]{nullptr,nullptr,nullptr,nullptr},conflictKeepBtn_{nullptr},conflictLatestBtn_{nullptr};
    RadioButton oneDriveBtn_{nullptr},googleDriveBtn_{nullptr};
    RadioButton intentCreateBtn_{nullptr},intentImportBtn_{nullptr};
    RadioButton cloudAppOfficialBtn_{nullptr},cloudAppCustomBtn_{nullptr};
    RadioButton directExistingBtn_{nullptr},directInitializeBtn_{nullptr};
    Border modeCards_[mode_count]{nullptr,nullptr,nullptr,nullptr};
    Border oneDriveCard_{nullptr},googleDriveCard_{nullptr};
    Border intentCreateCard_{nullptr},intentImportCard_{nullptr},createSectionCard_{nullptr},importSectionCard_{nullptr};
    Border cloudAppOfficialCard_{nullptr},cloudAppCustomCard_{nullptr},cloudDriveEnvCard_{nullptr};
    FontIcon intentCreateIcon_{nullptr},intentImportIcon_{nullptr},cloudAppOfficialIcon_{nullptr},cloudAppCustomIcon_{nullptr};
    ConfigIntent config_intent_=ConfigIntent::CreateNew;
    CloudDriveAppChoice cloud_app_choice_=CloudDriveAppChoice::CustomApp;
    std::vector<Border> themedCards_;
    ToggleSwitch deleteToggle_{nullptr},onDemandToggle_{nullptr},mountToggle_{nullptr},rememberToggle_{nullptr};
    ToggleSwitch policySyncToggle_{nullptr};
    TextBox policySyncPathBox_{nullptr};
    TextBox serverUrlBox_{nullptr},rootBox_{nullptr},stateBox_{nullptr},storagePathBox_{nullptr},resticLabelBox_{nullptr};
    PasswordBox tokenBox_{nullptr},resticPasswordBox_{nullptr};
    std::unique_ptr<connection_security_card_ui::Card> serverSecurityCard_;
    ::connection_security_ui::Settings server_security_;
    Initial initial_;
    DirectStartChoice direct_choice_=DirectStartChoice::Unchosen;
    std::wstring direct_choice_config_,direct_choice_root_,direct_choice_state_;
    std::optional<wps_ui::LegacyDeletion> wpsDeletion_;
    std::wstring wpsDeletionPath_;
    bool wpsDeletionEdited_=false;
    Mode mode_=Mode::Server,driver_mode_=Mode::Server;Step step_=Step::Welcome;
    std::optional<processor_family_ui::Family> family_=processor_family_ui::Family::CloudSync;
    RadioButton familyCloudBtn_{nullptr},familyResticBtn_{nullptr};ToggleSwitch cryptEnable_{nullptr},resticInitializeToggle_{nullptr};ComboBox resticCompression_{nullptr};
    PasswordBox resticConfirmBox_{nullptr},cloudsyncPasswordBox_{nullptr},cloudsyncConfirmBox_{nullptr};
    bool cloudsync_encrypt_=false,cloudsync_existing_=false,restic_initialize_=false;
    bool split_checksum_compatible_=false,restic_compatible_=false;int split_checksum_rclone_=0;
    CheckBox wizardSplitChecksum_{nullptr},wizardResticCompatible_{nullptr};ComboBox wizardSplitHash_{nullptr};
    std::optional<int> restic_compression_level_;
    std::wstring cloudsync_password_,cloudsync_confirm_,restic_confirm_,fresh_storage_path_;
    bool active_=false,browsing_=false,mode_chosen_=false,testing_=false,connecting_=false,stopping_connection_=false,connected_=false,test_passed_=false,first_sync_identity_hold_=false;
    bool automatic_state_=true,updating_state_=false,compact_viewport_=false,review_deletion_risky_=false;
    bool remember_token_=true,conflict_keep_both_=true,delete_propagation_=false,on_demand_=false,mount_after_=false,mount_requested_=false;
    bool policy_sync_enabled_=false;
    std::wstring policy_sync_meta_path_;
    int status_kind_=0,test_status_kind_=0;
    bool fresh_wps_focus_diagnosed_=false;
    size_t render_generation_=0,test_generation_=0;
    std::shared_ptr<ActiveTestCancel> active_test_;
    ElementTheme theme_=ElementTheme::Light;
    mutable StorageFileCache storageCache_;
    mutable std::wstring volCachePath_,volCacheFs_;
    mutable bool volCacheValid_=false;
    std::wstring server_url_,token_,storage_config_,restic_password_,restic_label_,local_folder_,state_folder_,completion_notice_,completion_recording_warning_;
    std::wstring error_,status_,test_message_,review_text_;
};
#endif // CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST
} // namespace setup_ui
