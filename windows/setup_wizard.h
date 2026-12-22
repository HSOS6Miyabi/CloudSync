// General setup wizard: mode-neutral state, validation, first-run decisions
// and safety explanations. Kept free of WinUI types so the smoke test can
// exercise the same rules the dialog uses without laying out a window.
//
// Secrets (server token, Restic password, storage credentials) are never part
// of a display summary. Validation helpers only return messages; they never
// echo token or password contents.
#pragma once
#include <cstddef>
#include <cwctype>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <winhttp.h>
#include <winsock2.h>
#include <ws2tcpip.h>

namespace setup_ui {
namespace fs=std::filesystem;

// Card order is the user-facing order. It is deliberately different from the
// historical Settings mode index (Restic is 2 there and WPS 365 is 3).
enum class Mode { Server=0, Direct=1, Wps=2, Restic=3 };
enum class Step { Welcome=0, Configure=1, Folder=2, Safety=3, Review=4, Result=5 };
constexpr int mode_count=4;
constexpr int last_form_step=static_cast<int>(Step::Review); // 4
constexpr int wizard_step_count=5;                            // Welcome..Review

inline int settings_mode_index(Mode mode){
    switch(mode){
        case Mode::Direct:return 1;
        case Mode::Restic:return 2;
        case Mode::Wps:return 3;
        default:return 0;
    }
}
inline Mode mode_from_settings_index(int index){
    switch(index){
        case 1:return Mode::Direct;
        case 2:return Mode::Restic;
        case 3:return Mode::Wps;
        default:return Mode::Server;
    }
}
inline wchar_t const* mode_key(Mode mode){
    switch(mode){
        case Mode::Direct:return L"direct";
        case Mode::Wps:return L"wps";
        case Mode::Restic:return L"restic";
        default:return L"server";
    }
}
inline Mode mode_from_key(std::wstring_view key){
    if(key==L"direct")return Mode::Direct;
    if(key==L"wps")return Mode::Wps;
    if(key==L"restic")return Mode::Restic;
    return Mode::Server;
}
inline wchar_t const* mode_title(Mode mode){
    switch(mode){
        case Mode::Direct:return L"Direct storage";
        case Mode::Wps:return L"WPS 365";
        case Mode::Restic:return L"Restic (advanced)";
        default:return L"CloudSync Server";
    }
}
inline wchar_t const* mode_card_description(Mode mode){
    switch(mode){
        case Mode::Direct:return L"Sync a local folder directly with S3, WebDAV, FTP, FTPS or SFTP storage. No CloudSync server is needed.";
        case Mode::Wps:return L"Sync with your WPS 365 cloud drive. Guided WPS sign-in opens in CloudSync and stays in charge of the WPS cookie.";
        case Mode::Restic:return L"Advanced: attach an existing encrypted Restic repository as a versioned, snapshot-backed workspace.";
        default:return L"Sync a local folder with a CloudSync server that you or your team run. Best when you already have a server address and access token.";
    }
}
inline wchar_t const* mode_card_glyph(Mode mode){
    switch(mode){
        case Mode::Direct:return L"\uE7F4"; // storage/drive
        case Mode::Wps:return L"\uE8A5";    // cloud document
        case Mode::Restic:return L"\uE81C"; // history
        default:return L"\uE968";           // server
    }
}
inline wchar_t const* step_title(Step step){
    switch(step){
        case Step::Welcome:return L"Setup wizard";
        case Step::Configure:return L"Connect";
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
    std::wstring server_url,token;
    std::wstring storage_config,restic_password,restic_label;
    std::wstring local_folder,state_folder;
};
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
            auto label=restic_label_problem(values.restic_label);if(!label.empty())return label;
            return restic_password_problem(values.restic_password);
        }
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
        case Step::Configure:return configure_problem(values);
        case Step::Folder:return folder_problem(values);
        case Step::Safety:return {};
        case Step::Review:{
            auto configured=configure_problem(values);if(!configured.empty())return configured;
            return folder_problem(values);
        }
        default:return {};
    }
}

// --- Safety summaries (full sentences are translated by ui::tr) ----------
inline std::wstring conflict_effect(Mode mode,bool keep_both){
    if(mode!=Mode::Wps)
        return L"Keep both copies — when a file changed on both sides, the local version is saved as a separate conflict copy; nothing is overwritten.";
    return keep_both
        ?L"Keep both copies — the WPS original stays canonical and your local edit is saved as a separate conflict copy, then uploaded."
        :L"Newest edit wins — the older edit is replaced (ties go to local); file and folder type changes still keep a copy.";
}
inline std::wstring deletion_effect(Mode mode,bool propagate){
    switch(mode){
        case Mode::Server:
            return L"On (fixed for CloudSync Server) — this mode mirrors the folder: deleting a file on either side deletes its counterpart. Keep backups before the first sync.";
        case Mode::Direct:
            return propagate
                ?L"On — deleting a local file also deletes the remote copy; deleting a remote file removes the local copy."
                :L"Off — local deletions do not delete remote files, and remote deletions do not remove local files. Choose this default until you trust the connection.";
        case Mode::Wps:
            return propagate
                ?L"On — files deleted locally are also deleted in WPS 365, and files deleted in WPS 365 are deleted on this PC."
                :L"Off — deletions stay on the side where they happened; nothing is deleted remotely. You can review deletions before enabling propagation.";
        case Mode::Restic:
            return L"Off — snapshots are never overwritten. Deleting a local file only omits it from future snapshots; earlier snapshots still contain it.";
    }
    return {};
}
inline std::wstring on_demand_effect(Mode mode,bool supported,bool on){
    if(mode==Mode::Direct)
        return L"Unavailable for direct storage — files download normally.";
    if(mode==Mode::Restic)
        return L"Built in — Restic workspaces are snapshot-backed and materialize files on demand.";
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
    }
    return target;
}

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
inline ProbeResult probe_cloudsync_server(std::wstring const& raw_url,std::wstring const& raw_token){
    ProbeResult result;
    auto parsed=parse_server_url(raw_url);
    if(!parsed.valid){result.key=L"Enter a valid server URL.";return result;}
    auto token=trim_copy(raw_token);
    HINTERNET session=WinHttpOpen(L"CloudSyncDesktop/" CLOUDSYNC_VERSION,WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session)session=WinHttpOpen(L"CloudSyncDesktop/" CLOUDSYNC_VERSION,WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session){result.key=L"Could not reach the server. Check the address, network and firewall, then try again.";return result;}
    WinHttpSetTimeouts(session,5000,5000,8000,8000);
    HINTERNET connection=nullptr,request=nullptr;
    auto close=[&](){if(request)WinHttpCloseHandle(request);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);};
    auto fail=[&](std::wstring key){SecureZeroMemory(token.data(),token.size()*sizeof(wchar_t));close();result.key=std::move(key);return result;};
    connection=WinHttpConnect(session,parsed.host.c_str(),parsed.port,0);
    if(!connection)return fail(winhttp_problem_key(GetLastError()));
    auto route=parsed.basePath+L"/v1/snapshot";
    DWORD flags=parsed.https?WINHTTP_FLAG_SECURE:0;
    request=WinHttpOpenRequest(connection,L"GET",route.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,flags);
    if(!request)return fail(winhttp_problem_key(GetLastError()));
    if(parsed.https){
        DWORD protocols=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        WinHttpSetOption(request,WINHTTP_OPTION_SECURE_PROTOCOLS,&protocols,sizeof(protocols));
    }
    std::wstring headers=L"Authorization: Bearer "+token+L"\r\nAccept: application/json\r\n";
    BOOL sent=WinHttpSendRequest(request,headers.c_str(),static_cast<DWORD>(headers.size()),WINHTTP_NO_REQUEST_DATA,0,0,0);
    DWORD error=sent?0:GetLastError();
    SecureZeroMemory(headers.data(),headers.size()*sizeof(wchar_t));
    if(!sent)return fail(winhttp_problem_key(error));
    if(!WinHttpReceiveResponse(request,nullptr))return fail(winhttp_problem_key(GetLastError()));
    DWORD status=0,size=sizeof(status);
    if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX))
        return fail(L"The server returned an unexpected response.");
    result.status=status;
    SecureZeroMemory(token.data(),token.size()*sizeof(wchar_t));
    close();
    if(status==200){result.ok=true;result.key=L"Connection test passed: the server accepted your access token.";}
    else if(status==401||status==403)result.key=L"The server rejected the access token. Check that you copied the full token.";
    else if(status==404)result.key=L"The server responded, but the CloudSync API was not found. Check the server URL.";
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
struct Initial{
    int mode_index=0;
    bool configured=false,connected=false,resume_wps=false;
    std::wstring server_url,token,storage_config,restic_password,restic_label,root,state;
    bool remember_token=false,cloud_on=false,direct_delete=false;
    bool native_cloud=false,wps_conflict_keep_both=true,wps_delete=false,wps_cloud_on=false;
};
struct Final{
    int mode_index=0;
    Mode mode=Mode::Server;
    std::wstring server_url,token,storage_config,restic_password,restic_label,root,state;
    bool remember_token=true,conflict_keep_both=true,delete_propagation=false,on_demand=false,mount_after=false;
};
enum class ConnectResult{Connected,Starting,Reconnecting,Failed};
struct Host{
    std::function<ElementTheme()> theme;
    std::function<Initial()> snapshot;
    std::function<void(TextBox const&,bool)> browse;
    std::function<void()> open_wps;
    std::function<bool(std::wstring const&,std::wstring const&,std::wstring const&)> remember_wps_selection;
    std::function<void()> edit_storage;
    std::function<ConnectResult(Final const&,std::wstring&)> connect;
    std::function<void()> stop_connecting;
    std::function<void(bool)> connected;
    std::function<void()> mount;
    std::function<void()> open_folder;
    std::function<void(bool,bool)> closed;
};

class WizardUi:public std::enable_shared_from_this<WizardUi>{
public:
    explicit WizardUi(Host host):host_(std::move(host)){}

    void build(Grid const& owner){
        theme_=host_.theme?host_.theme():ElementTheme::Light;
        root_=Grid();root_.Visibility(Visibility::Collapsed);root_.IsTabStop(false);
        root_.Background(brush(243,243,243));
        Automation::AutomationProperties::SetAutomationId(root_,hstring(L"SetupWizardOverlay"));
        panel_=Border();panel_.CornerRadius({16,16,16,16});panel_.BorderThickness({1,1,1,1});
        panel_.Padding({0,0,0,0});panel_.HorizontalAlignment(HorizontalAlignment::Stretch);
        panel_.VerticalAlignment(VerticalAlignment::Stretch);panel_.MaxWidth(1000);panel_.Margin({24,20,24,20});
        root_.Children().Append(panel_);
        auto layout=Grid();row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);
        header_=StackPanel();header_.Spacing(6);header_.Padding({28,24,28,10});layout.Children().Append(header_);
        body_=StackPanel();body_.Spacing(13);body_.Padding({28,8,28,16});
        bodyScroll_=ScrollViewer();bodyScroll_.Content(body_);bodyScroll_.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
        bodyScroll_.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);Grid::SetRow(bodyScroll_,1);layout.Children().Append(bodyScroll_);
        footer_=Border();footer_.Padding({28,12,28,18});footer_.BorderThickness({0,1,0,0});Grid::SetRow(footer_,2);layout.Children().Append(footer_);
        panel_.Child(layout);
        owner.Children().Append(root_);
        apply_theme(theme_);
    }
    UIElement root() const{return root_;}
    bool active() const{return active_;}
    bool waiting_for_reconnect() const{return active_&&connecting_&&!connected_;}
    Mode mode() const{return mode_;}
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
    RadioButton mode_button(int index) const{return index>=0&&index<mode_count?modeButtons_[index]:nullptr;}
    Border mode_card(int index) const{return index>=0&&index<mode_count?modeCards_[index]:nullptr;}
    RadioButton conflict_keep_button() const{return conflictKeepBtn_;}
    RadioButton conflict_latest_button() const{return conflictLatestBtn_;}
    ToggleSwitch delete_toggle() const{return deleteToggle_;}
    ToggleSwitch on_demand_toggle() const{return onDemandToggle_;}
    ToggleSwitch mount_toggle() const{return mountToggle_;}
    ToggleSwitch remember_toggle() const{return rememberToggle_;}
    TextBox server_url_box() const{return serverUrlBox_;}
    PasswordBox token_box() const{return tokenBox_;}
    TextBox root_box() const{return rootBox_;}
    TextBox state_box() const{return stateBox_;}
    TextBox storage_path_box() const{return storagePathBox_;}
    PasswordBox restic_password_box() const{return resticPasswordBox_;}
    TextBox restic_label_box() const{return resticLabelBox_;}

    void apply_theme(ElementTheme theme){
        theme_=theme;
        if(!root_)return;
        bool dark=theme==ElementTheme::Dark;
        root_.Background(brush(dark?24:243,dark?24:243,dark?24:243));
        panel_.Background(brush(dark?38:252,dark?38:252,dark?38:252));
        panel_.BorderBrush(brush(dark?72:212,dark?72:212,dark?72:212));
        footer_.BorderBrush(brush(128,128,128,dark?55:45));
        style_mode_cards();
    }
    static ToggleSwitch make_toggle(std::wstring const& label,bool on){
        ToggleSwitch value;auto shown=ui::tr(label);value.Header(text(hstring(shown)));Automation::AutomationProperties::SetName(value,hstring(shown));value.IsOn(on);return value;
    }

    void open(Initial const& initial){
        initial_=initial;
        active_=true;step_=initial.resume_wps?Step::Configure:Step::Welcome;mode_=mode_from_settings_index(initial.mode_index);mode_chosen_=initial.configured||initial.resume_wps;
        server_url_=initial.server_url;token_=initial.token;storage_config_=initial.storage_config;
        restic_password_=initial.restic_password;restic_label_=initial.restic_label;
        local_folder_=initial.root;state_folder_=initial.state;
        automatic_state_=default_index_selected(local_folder_,state_folder_);
        if(automatic_state_)state_folder_=default_index_directory(local_folder_);
        remember_token_=initial.remember_token||(initial.token.empty()&&initial.restic_password.empty());
        conflict_keep_both_=true;delete_propagation_=false;on_demand_=false;mount_after_=false;mount_requested_=false;
        testing_=false;connecting_=false;stopping_connection_=false;connected_=false;test_passed_=false;
        error_.clear();status_.clear();test_message_.clear();status_kind_=0;review_text_.clear();
        if(initial.resume_wps){status_=ui::tr(L"Your unfinished WPS 365 setup was restored. Review the remaining steps to finish.");status_kind_=1;}
        apply_mode_defaults();
        root_.Visibility(Visibility::Visible);apply_theme(host_.theme?host_.theme():ElementTheme::Light);render(true);
    }
    // Hide without reporting a close. Used when the settings window is rebuilt
    // for a language change or the app is quitting.
    void abandon(){
        if(!active_)return;
        active_=false;connecting_=false;stopping_connection_=false;testing_=false;clear_secrets();
        if(root_)root_.Visibility(Visibility::Collapsed);
        reset_control_refs();
    }
    void choose_mode(Mode mode){
        if(!active_||testing_||connecting_||connected_)return;
        mode_=mode;mode_chosen_=true;
        error_.clear();status_.clear();test_message_.clear();test_passed_=false;status_kind_=0;
        apply_mode_defaults();
        if(errorText_){errorText_.Text(L"");errorText_.Visibility(Visibility::Collapsed);}
        if(testStatus_){testStatus_.Text(L"");testStatus_.Visibility(Visibility::Collapsed);}
        if(statusText_){statusText_.Text(L"");statusText_.Visibility(Visibility::Collapsed);}
        style_mode_cards();
        update_footer_labels();
    }
    void next(){
        if(!active_||testing_||connecting_||connected_)return;
        capture_controls();
        auto problem=full_validation(step_);
        if(!problem.empty()){error_=ui::tr(problem);status_.clear();render();return;}
        error_.clear();status_.clear();status_kind_=0;
        if(step_==Step::Welcome){step_=Step::Configure;render(true);return;}
        if(step_==Step::Configure){test_message_.clear();step_=Step::Folder;render(true);return;}
        if(step_==Step::Folder){if(!on_demand_available())on_demand_=false;
            if(mode_==Mode::Wps&&host_.remember_wps_selection)host_.remember_wps_selection(storage_config_,local_folder_,state_folder_);
            step_=Step::Safety;test_message_.clear();render(true);return;}
        if(step_==Step::Safety){test_message_.clear();step_=Step::Review;render(true);return;}
        if(step_==Step::Review)start_connect();
    }
    void back(){
        if(!active_||testing_||connecting_||connected_)return;
        capture_controls();
        if(step_==Step::Welcome)return;
        int value=static_cast<int>(step_);if(value<=0)return;
        step_=static_cast<Step>(value-1);error_.clear();status_.clear();status_kind_=0;test_message_.clear();render(true);
    }
    void skip(){
        if(!active_||connecting_||connected_)return;
        close_and_notify(true,false);
    }
    void cancel(){
        if(!active_||connected_)return;
        if(connecting_){
            if(stopping_connection_||!host_.stop_connecting)return;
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
        auto problem=full_validation(step_==Step::Review?Step::Review:Step::Configure);
        if(!problem.empty()){error_=ui::tr(problem);test_passed_=false;test_message_.clear();render();return;}
        error_.clear();status_.clear();status_kind_=0;test_passed_=false;
        testing_=true;
        test_message_=ui::tr(mode_==Mode::Server?L"Connecting to the server…":mode_==Mode::Direct?L"Testing storage access — writes, reads and removes one temporary test object…":mode_==Mode::Wps?L"Testing WPS 365 access — writes, reads and removes one temporary test file…":L"Testing the Restic repository — listing snapshots…");
        render();
        test_access_async();
    }
    void mark_connected(){
        if(!active_||connected_||stopping_connection_)return;
        connecting_=false;stopping_connection_=false;connected_=true;step_=Step::Result;error_.clear();status_.clear();test_message_.clear();status_kind_=0;
        if(mount_after_)mount_requested_=true;
        if(host_.connected)host_.connected(mount_after_);
        render(true);
    }
    void connect_failed(std::wstring const& message){
        if(!active_)return;
        connecting_=false;stopping_connection_=false;status_.clear();error_=ui::tr(L"Could not connect: ")+capped_text(message,500);status_kind_=2;render();
    }
    void first_sync_retry(){
        if(!active_||!connecting_||stopping_connection_)return;
        auto note=ui::tr(L"The first synchronization was interrupted. CloudSync is retrying automatically. Cancel to stop.");
        if(error_==note)return;
        error_=std::move(note);status_.clear();status_kind_=2;render();
    }
    void first_sync_started(){
        if(!active_||!connecting_||stopping_connection_||error_.empty())return;
        error_.clear();status_=ui::tr(L"Connecting and completing the first synchronization…");status_kind_=0;render();
    }
    void mount_now(){
        if(!connected_||mount_requested_)return;
        mount_requested_=true;
        if(host_.mount)host_.mount();
        render();
    }
    void after_wps_result(bool saved,std::wstring const& config,std::wstring const& root,std::wstring const& state){
        if(!active_)return;
        if(!saved){
            status_=ui::tr(L"WPS 365 guided setup was cancelled. You can open it again when you are ready.");status_kind_=0;render();return;
        }
        if(!config.empty())storage_config_=config;
        local_folder_=root;state_folder_=state;
        automatic_state_=default_index_selected(local_folder_,state_folder_);
        if(automatic_state_)state_folder_=default_index_directory(local_folder_);
        read_wps_safety_options();
        test_passed_=false;test_message_.clear();error_.clear();
        status_=ui::tr(L"WPS 365 guided setup saved. Review the remaining steps to finish.");status_kind_=1;render();
    }
    void read_wps_safety_options(){
        try{
            auto json=read_storage_json(fs::path(storage_config_));
            if(std::wstring(json.GetNamedString(L"backend"))==L"wps"){
                auto options=storage_map(json,L"options");
                conflict_keep_both_=!(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest");
                delete_propagation_=!(options.contains(L"delete_remote")&&options.at(L"delete_remote")==L"false")&&
                                     !(options.contains(L"delete_local")&&options.at(L"delete_local")==L"false");
                on_demand_=options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true"&&on_demand_available();
            }
        }catch(...){}
    }
    void on_external_storage_config(std::wstring const& path){
        if(!active_||path.empty()||testing_||connecting_||connected_)return;
        storage_config_=path;test_passed_=false;test_message_.clear();error_.clear();status_.clear();status_kind_=0;
        if(step_==Step::Configure||step_==Step::Review)render();
    }
    void external_error(std::wstring const& message){
        if(!active_)return;
        error_=capped_text(message,600);test_message_.clear();status_.clear();status_kind_=2;testing_=false;
        render();
    }

private:
    void clear_secrets(){
        if(!token_.empty()){SecureZeroMemory(token_.data(),token_.size()*sizeof(wchar_t));token_.clear();}
        if(!restic_password_.empty()){SecureZeroMemory(restic_password_.data(),restic_password_.size()*sizeof(wchar_t));restic_password_.clear();}
    }
    void reset_control_refs(){
        titleBlock_=nullptr;stepBlock_=nullptr;errorText_=nullptr;testStatus_=nullptr;statusText_=nullptr;reviewBlock_=nullptr;stepBar_=nullptr;
        nextBtn_=nullptr;backBtn_=nullptr;skipBtn_=nullptr;cancelBtn_=nullptr;testBtn_=nullptr;doneBtn_=nullptr;mountBtn_=nullptr;openFolderBtn_=nullptr;
        chooseConfigBtn_=nullptr;editConfigBtn_=nullptr;openWpsBtn_=nullptr;
        for(auto& button:modeButtons_)button=nullptr;for(auto& card:modeCards_)card=nullptr;
        conflictKeepBtn_=nullptr;conflictLatestBtn_=nullptr;deleteToggle_=nullptr;onDemandToggle_=nullptr;mountToggle_=nullptr;rememberToggle_=nullptr;
        serverUrlBox_=nullptr;tokenBox_=nullptr;rootBox_=nullptr;stateBox_=nullptr;storagePathBox_=nullptr;resticPasswordBox_=nullptr;resticLabelBox_=nullptr;
        deleteNote_=nullptr;onDemandNote_=nullptr;
    }
    bool on_demand_available() const{
        if(mode_!=Mode::Server&&mode_!=Mode::Wps)return false;
        if(!wps_cloud_filter_supported())return false;
        auto folder=trim_copy(local_folder_);
        if(folder.empty())return true;
        auto filesystem=volume_filesystem(folder);
        return filesystem.empty()||_wcsicmp(filesystem.c_str(),L"NTFS")==0;
    }
    void apply_mode_defaults(){
        conflict_keep_both_=mode_==Mode::Wps?initial_.wps_conflict_keep_both:true;
        delete_propagation_=mode_==Mode::Direct?initial_.direct_delete:(mode_==Mode::Wps?initial_.wps_delete:false);
        if(mode_==Mode::Server)on_demand_=initial_.cloud_on&&on_demand_available();
        else if(mode_==Mode::Wps)on_demand_=initial_.wps_cloud_on&&on_demand_available();
        else if(mode_==Mode::Restic)on_demand_=true;
        else on_demand_=false;
    }
    Values values() const{
        Values v;v.mode_chosen=mode_chosen_;v.mode=mode_;v.server_url=server_url_;v.token=token_;
        v.storage_config=storage_config_;v.restic_password=restic_password_;v.restic_label=restic_label_;
        v.local_folder=local_folder_;v.state_folder=state_folder_;return v;
    }
    std::wstring config_file_problem() const{
        if(mode_==Mode::Server)return {};
        auto path=trim_copy(storage_config_);if(path.empty())return {};
        std::error_code ec;
        if(!fs::is_regular_file(fs::path(path),ec)||ec)return L"The selected storage configuration file does not exist.";
        try{
            auto json=read_storage_json(fs::path(path));
            auto backend=lower_copy(std::wstring(json.GetNamedString(L"backend")));
            if(mode_==Mode::Direct){
                if(backend==L"wps")return L"The selected configuration is for WPS 365. Choose WPS 365 as the connection type, or choose a direct-storage configuration.";
                if(backend!=L"local"&&backend!=L"s3"&&backend!=L"webdav"&&backend!=L"sftp"&&backend!=L"ftp"&&backend!=L"ftps")
                    return L"Unsupported direct-storage backend. Choose S3, WebDAV, FTP, FTPS or SFTP storage.";
                return {};
            }
            if(mode_==Mode::Wps){
                if(backend!=L"wps")return L"The selected configuration must be a WPS 365 configuration. Complete the WPS 365 guided setup first.";
                return {};
            }
            if(mode_==Mode::Restic){if(backend.empty())return L"The selected file is not a valid CloudSync storage configuration.";return {};}
        }catch(...){return L"The selected file is not a valid CloudSync storage configuration.";}
        return {};
    }
    std::wstring full_validation(Step step) const{
        if(step==Step::Welcome)return validation_problem(Step::Welcome,values());
        auto configured=configure_problem(values());if(!configured.empty())return configured;
        auto config=config_file_problem();if(!config.empty())return config;
        if(static_cast<int>(step)>=static_cast<int>(Step::Folder))
            return validation_problem(Step::Folder,values());
        return {};
    }
    std::wstring describe_storage() const{
        try{
            auto json=read_storage_json(fs::path(storage_config_));auto backend=lower_copy(std::wstring(json.GetNamedString(L"backend")));
            auto options=storage_map(json,L"options");
            if(backend==L"wps"){
                auto scope=options.contains(L"scope")?options.at(L"scope"):L"drive";
                std::wstring name=ui::tr(L"WPS 365")+L" · ";
                if(scope==L"folders"){
                    auto count=wps_ui::split_folders(options.contains(L"folders")?options.at(L"folders"):L"").size();
                    name+=std::to_wstring(count)+ui::tr(count==1?L" selected folder":L" selected folders");
                }else name+=ui::tr(L"Entire WPS drive");
                if(options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true")name+=ui::tr(L" · Files On-Demand");
                name+=ui::tr(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest"?L" · Conflicts: latest":L" · Conflicts: copies");
                return name;
            }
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
            return name;
        }catch(...){return ui::tr(L"Configuration is unavailable or invalid");}
    }

    void close_and_notify(bool skipped,bool connected){
        active_=false;connecting_=false;testing_=false;
        if(root_)root_.Visibility(Visibility::Collapsed);
        clear_secrets();reset_control_refs();
        auto callback=host_.closed;if(callback)callback(skipped,connected);
    }
    void capture_controls(){
        if(serverUrlBox_)server_url_=trim_copy(std::wstring(serverUrlBox_.Text()));
        if(tokenBox_)token_=std::wstring(tokenBox_.Password());
        if(storagePathBox_&&!storagePathBox_.Text().empty())storage_config_=trim_copy(std::wstring(storagePathBox_.Text()));
        if(resticPasswordBox_)restic_password_=std::wstring(resticPasswordBox_.Password());
        if(resticLabelBox_)restic_label_=trim_copy(std::wstring(resticLabelBox_.Text()));
        if(rootBox_)local_folder_=trim_copy(std::wstring(rootBox_.Text()));
        if(stateBox_)state_folder_=trim_copy(std::wstring(stateBox_.Text()));
        if(automatic_state_)state_folder_=default_index_directory(local_folder_);
        if(rememberToggle_)remember_token_=rememberToggle_.IsOn();
        if(mode_==Mode::Wps&&conflictLatestBtn_)conflict_keep_both_=!(conflictLatestBtn_.IsChecked()&&conflictLatestBtn_.IsChecked().Value());
        if((mode_==Mode::Direct||mode_==Mode::Wps)&&deleteToggle_)delete_propagation_=deleteToggle_.IsOn();
        if((mode_==Mode::Server||mode_==Mode::Wps)&&onDemandToggle_)on_demand_=onDemandToggle_.IsOn()&&on_demand_available();
        if(mode_==Mode::Restic)on_demand_=true;
        if(mountToggle_)mount_after_=mountToggle_.IsOn();
    }
    void on_edit(){
        error_.clear();test_passed_=false;test_message_.clear();status_.clear();status_kind_=0;
        if(errorText_){errorText_.Text(L"");errorText_.Visibility(Visibility::Collapsed);}
        if(testStatus_){testStatus_.Text(L"");testStatus_.Visibility(Visibility::Collapsed);}
        if(statusText_){statusText_.Text(L"");statusText_.Visibility(Visibility::Collapsed);}
        update_footer_labels();
    }
    void invalidate_test(){
        test_passed_=false;test_message_.clear();
        if(testStatus_){testStatus_.Text(L"");testStatus_.Visibility(Visibility::Collapsed);}
    }
    void style_mode_cards(){
        if(!root_)return;
        for(int i=0;i<mode_count;++i){
            if(!modeCards_[i])continue;
            bool selected=mode_chosen_&&static_cast<int>(mode_)==i;
            modeCards_[i].BorderBrush(selected?brush(23,110,199):brush(128,128,128,theme_==ElementTheme::Dark?72:62));
            modeCards_[i].Background(selected?brush(23,110,199,30):brush(128,128,128,theme_==ElementTheme::Dark?16:10));
            modeCards_[i].BorderThickness({selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0,selected?2.0:1.0});
        }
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
    void append_error(StackPanel const& body){
        errorText_=TextBlock();errorText_.TextWrapping(TextWrapping::Wrap);errorText_.Foreground(critical_brush(theme_));
        errorText_.Text(hstring(error_));errorText_.Visibility(error_.empty()?Visibility::Collapsed:Visibility::Visible);
        Automation::AutomationProperties::SetLiveSetting(errorText_,Automation::Peers::AutomationLiveSetting::Assertive);
        Automation::AutomationProperties::SetAutomationId(errorText_,hstring(L"WizardError"));
        body.Children().Append(errorText_);
    }
    void append_status(StackPanel const& body){
        testStatus_=TextBlock();testStatus_.TextWrapping(TextWrapping::Wrap);testStatus_.Text(hstring(test_message_));
        testStatus_.Visibility(test_message_.empty()?Visibility::Collapsed:Visibility::Visible);
        testStatus_.Foreground(status_kind_==2?critical_brush(theme_):status_kind_==1?success_brush(theme_):brush(128,128,128));
        testStatus_.Opacity(test_message_.empty()?0.0:1.0);
        Automation::AutomationProperties::SetLiveSetting(testStatus_,Automation::Peers::AutomationLiveSetting::Polite);
        Automation::AutomationProperties::SetAutomationId(testStatus_,hstring(L"WizardTestStatus"));
        body.Children().Append(testStatus_);
        statusText_=TextBlock();statusText_.TextWrapping(TextWrapping::Wrap);statusText_.Text(hstring(status_));
        statusText_.Visibility(status_.empty()?Visibility::Collapsed:Visibility::Visible);
        statusText_.Foreground(status_kind_==2?critical_brush(theme_):status_kind_==1?success_brush(theme_):brush(128,128,128));
        Automation::AutomationProperties::SetLiveSetting(statusText_,Automation::Peers::AutomationLiveSetting::Polite);
        Automation::AutomationProperties::SetAutomationId(statusText_,hstring(L"WizardStatus"));
        body.Children().Append(statusText_);
    }

    void render(bool reset_position=false){
        if(!active_||!body_)return;
        auto generation=++render_generation_;
        reset_control_refs();
        body_.Children().Clear();header_.Children().Clear();footer_.Child(nullptr);
        review_text_.clear();
        auto eyebrow=StackPanel();eyebrow.Orientation(Orientation::Horizontal);eyebrow.Spacing(8);
        auto icon=glyph(L"\uE945",15);icon.Foreground(brush(23,110,199));eyebrow.Children().Append(icon);
        auto eyebrowText=text(L"Setup wizard",13,true);eyebrowText.Foreground(brush(23,110,199));eyebrow.Children().Append(eyebrowText);
        header_.Children().Append(eyebrow);
        titleBlock_=text(hstring(ui::tr(step_title(step_))),24,true);heading(titleBlock_);header_.Children().Append(titleBlock_);
        stepBlock_=subdued(hstring(step_==Step::Result?ui::tr(L"Complete"):ui::tr(step_label(step_))),12);header_.Children().Append(stepBlock_);
        stepBar_=ProgressBar();stepBar_.Minimum(0);stepBar_.Maximum(wizard_step_count);stepBar_.Value(step_==Step::Result?wizard_step_count:static_cast<double>(step_)+1.0);
        stepBar_.Height(4);stepBar_.Foreground(brush(23,110,199));stepBar_.Background(brush(128,128,128,40));stepBar_.Margin({0,6,0,0});
        Automation::AutomationProperties::SetName(stepBar_,ui::htr(L"Setup wizard progress"));
        Automation::AutomationProperties::SetAutomationId(stepBar_,hstring(L"WizardProgress"));
        header_.Children().Append(stepBar_);
        switch(step_){
            case Step::Welcome:render_welcome();break;
            case Step::Configure:render_configure();break;
            case Step::Folder:render_folder();break;
            case Step::Safety:render_safety();break;
            case Step::Review:render_review();break;
            case Step::Result:render_result();break;
        }
        render_footer();
        if(reset_position){
            // A new step is a new reading context. ScrollViewer otherwise
            // carries the previous step's offset through the rebuilt content.
            auto weak=weak_from_this();
            bodyScroll_.DispatcherQueue().TryEnqueue([weak,generation]{
                auto self=weak.lock();
                if(!self||!self->active_||self->render_generation_!=generation)return;
                self->bodyScroll_.UpdateLayout();
                Control target{nullptr};
                switch(self->step_){
                    case Step::Welcome:target=self->modeButtons_[self->mode_chosen_?static_cast<int>(self->mode_):0];break;
                    case Step::Configure:
                        if(self->mode_==Mode::Server)target=self->serverUrlBox_;
                        else if(self->mode_==Mode::Wps)target=self->storage_config_.empty()?self->openWpsBtn_:self->chooseConfigBtn_;
                        else target=self->chooseConfigBtn_;
                        break;
                    case Step::Folder:target=self->rootBox_;break;
                    case Step::Safety:target=self->conflictKeepBtn_;break;
                    case Step::Review:target=self->nextBtn_;break;
                    case Step::Result:target=self->doneBtn_;break;
                }
                if(target&&target.IsEnabled())target.Focus(FocusState::Programmatic);
                self->bodyScroll_.ChangeView(nullptr,box_value(0.0).as<Windows::Foundation::IReference<double>>(),nullptr,true);
            });
        }
    }
    static wchar_t const* step_label(Step step){
        switch(step){
            case Step::Welcome:return L"Step 1 of 5";
            case Step::Configure:return L"Step 2 of 5";
            case Step::Folder:return L"Step 3 of 5";
            case Step::Safety:return L"Step 4 of 5";
            case Step::Review:return L"Step 5 of 5";
            default:return L"Complete";
        }
    }
    void render_welcome(){
        body_.Children().Append(text(L"How should CloudSync sync your files?",17,true));
        body_.Children().Append(subdued(L"Pick one option. You can change it later in Help & settings. Every choice lets you review the destination, local folder, safety defaults and connection before anything starts."));
        auto grid=Grid();grid.ColumnSpacing(12);grid.RowSpacing(12);
        // Grid::SetRow does not create definitions. Without both explicit
        // rows, WPS/Restic were laid over Server/Direct on the single row.
        row_def(grid,GridUnitType::Auto);row_def(grid,GridUnitType::Auto);
        col_def(grid,GridUnitType::Star);col_def(grid,GridUnitType::Star);
        auto& cards=modeCards_;
        for(int index=0;index<mode_count;++index){
            auto mode=static_cast<Mode>(index);
            auto border=Border();border.CornerRadius({11,11,11,11});border.Padding({2,2,2,2});
            auto radio=RadioButton();radio.GroupName(L"SetupWizardMode");radio.HorizontalAlignment(HorizontalAlignment::Stretch);
            radio.HorizontalContentAlignment(HorizontalAlignment::Stretch);radio.Padding({12,12,12,12});radio.MinHeight(132);
            radio.VerticalAlignment(VerticalAlignment::Stretch);
            auto inner=StackPanel();inner.Spacing(7);
            auto titleRow=StackPanel();titleRow.Orientation(Orientation::Horizontal);titleRow.Spacing(9);
            auto symbol=glyph(mode_card_glyph(mode),20);symbol.Foreground(brush(23,110,199));titleRow.Children().Append(symbol);
            titleRow.Children().Append(text(hstring(ui::tr(mode_title(mode))),16,true));
            inner.Children().Append(titleRow);
            auto description=subdued(hstring(ui::tr(mode_card_description(mode))),13);description.TextWrapping(TextWrapping::Wrap);inner.Children().Append(description);
            radio.Content(inner);radio.IsChecked(mode_chosen_&&static_cast<int>(mode_)==index);
            radio.Checked([this,mode](auto&&,auto&&){if(active_&&!testing_&&!connecting_&&!connected_)choose_mode(mode);});
            Automation::AutomationProperties::SetAutomationId(radio,hstring(std::wstring(L"WizardMode")+mode_key(mode)));
            Automation::AutomationProperties::SetName(radio,hstring(ui::tr(mode_title(mode))+L" — "+ui::tr(mode_card_description(mode))));
            border.Child(radio);
            Grid::SetRow(border,index/2);Grid::SetColumn(border,index%2);grid.Children().Append(border);
            cards[index]=border;modeButtons_[index]=radio;
        }
        body_.Children().Append(grid);
        style_mode_cards();
        body_.Children().Append(subdued(L"Not sure? CloudSync Server is for a server you or your team run. Direct storage works without a CloudSync server. WPS 365 uses your WPS account. Restic is for existing snapshot repositories."));
        append_error(body_);append_status(body_);
    }
    TextBox path_box(std::wstring const& value,std::wstring const& id,bool read_only=false){
        auto box=TextBox();box.IsReadOnly(read_only);box.Text(hstring(value));box.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(box,hstring(id));return box;
    }
    void render_configure(){
        auto connectedNote=initial_.connected;
        if(connectedNote)body_.Children().Append(text(L"CloudSync is connected. To create or edit storage or WPS 365 settings, disconnect first. You can still finish and reconnect with the current configuration.",13));
        switch(mode_){
            case Mode::Server:{
                body_.Children().Append(subdued(L"Enter the server address and access token you received from the person who runs your CloudSync server. The token is sent to the server as a sign-in header; it is never added to commands, page titles or logs."));
                serverUrlBox_=path_box(server_url_,L"WizardServerUrl",false);
                serverUrlBox_.Header(box_value(ui::tr(L"Server URL")));serverUrlBox_.PlaceholderText(L"https://sync.example.com");
                Automation::AutomationProperties::SetName(serverUrlBox_,ui::htr(L"Server URL"));
                serverUrlBox_.TextChanged([this](auto const&,auto&&){invalidate_test();error_.clear();status_.clear();if(errorText_)errorText_.Visibility(Visibility::Collapsed);if(statusText_)statusText_.Visibility(Visibility::Collapsed);});
                body_.Children().Append(serverUrlBox_);
                tokenBox_=PasswordBox();tokenBox_.Header(box_value(ui::tr(L"Access token")));tokenBox_.PlaceholderText(ui::htr(L"Paste the access token (at least 16 characters)"));
                tokenBox_.PasswordRevealMode(PasswordRevealMode::Peek);tokenBox_.MaxLength(65536);tokenBox_.Password(hstring(token_));
                Automation::AutomationProperties::SetAutomationId(tokenBox_,hstring(L"WizardServerToken"));Automation::AutomationProperties::SetName(tokenBox_,ui::htr(L"Access token"));
                tokenBox_.PasswordChanged([this](auto&&,auto&&){invalidate_test();error_.clear();status_.clear();if(errorText_)errorText_.Visibility(Visibility::Collapsed);});
                body_.Children().Append(tokenBox_);
                rememberToggle_=make_toggle(L"Remember credentials on this device",remember_token_);
                Automation::AutomationProperties::SetAutomationId(rememberToggle_,hstring(L"WizardRememberCredentials"));
                rememberToggle_.Toggled([this](auto&&,auto&&){if(rememberToggle_)remember_token_=rememberToggle_.IsOn();});
                body_.Children().Append(rememberToggle_);
                body_.Children().Append(subdued(L"When remembered, the token is encrypted with Windows DPAPI for this Windows account. Tests sign in without changing any files.",13));
                auto testRow=StackPanel();testRow.Orientation(Orientation::Horizontal);testRow.Spacing(10);
                testBtn_=action_button(L"Test connection",L"WizardTestConnection");testBtn_.IsEnabled(!testing_&&!connecting_);
                testBtn_.Click([this](auto&&,auto&&){test_access();});
                testRow.Children().Append(testBtn_);
                body_.Children().Append(testRow);
                break;
            }
            case Mode::Direct:{
                body_.Children().Append(subdued(L"Direct storage syncs your folder with an S3, WebDAV, FTP, FTPS or SFTP destination without a CloudSync server. Choose an existing configuration, or open the storage editor to create one. Credentials are stored encrypted with Windows DPAPI."));
                auto summary=text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);body_.Children().Append(summary);
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",true);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));storagePathBox_.PlaceholderText(ui::htr(L"No storage configuration selected"));
                storagePathBox_.TextChanged([this](auto&&,auto&&){if(storagePathBox_){storage_config_=trim_copy(std::wstring(storagePathBox_.Text()));}invalidate_test();error_.clear();status_.clear();});
                body_.Children().Append(storagePathBox_);
                auto actions=StackPanel();actions.Orientation(Orientation::Horizontal);actions.Spacing(8);
                chooseConfigBtn_=action_button(L"Choose existing configuration…",L"WizardChooseConfig");chooseConfigBtn_.IsEnabled(!testing_&&!connecting_);
                chooseConfigBtn_.Click([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;capture_controls();if(storagePathBox_&&host_.browse){host_.browse(storagePathBox_,false);storage_config_=trim_copy(std::wstring(storagePathBox_.Text()));invalidate_test();error_.clear();status_.clear();render();}});
                actions.Children().Append(chooseConfigBtn_);
                editConfigBtn_=action_button(L"Configure storage…",L"WizardConfigureStorage");
                editConfigBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                editConfigBtn_.Click([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;capture_controls();if(host_.edit_storage)host_.edit_storage();});
                actions.Children().Append(editConfigBtn_);
                body_.Children().Append(actions);
                if(connectedNote)body_.Children().Append(subdued(L"Disconnect before using Configure storage. Choosing an existing configuration still works.",13));
                body_.Children().Append(subdued(L"The selected configuration must be a direct-storage configuration. Provider credentials stay inside the configuration and are never shown here.",13));
                break;
            }
            case Mode::Wps:{
                body_.Children().Append(subdued(L"WPS 365 has its own guided sign-in and scope selection. Open the WPS 365 guided setup, sign in, choose what to sync and save. You return here to finish the folder and safety steps."));
                auto summary=text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);body_.Children().Append(summary);
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",true);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));
                storagePathBox_.PlaceholderText(ui::htr(L"No storage configuration selected"));
                body_.Children().Append(storagePathBox_);
                chooseConfigBtn_=action_button(L"Choose existing configuration…",L"WizardChooseWpsConfig");
                chooseConfigBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                chooseConfigBtn_.Click([this](auto&&,auto&&){
                    if(!active_||testing_||connecting_||connected_||!storagePathBox_||!host_.browse)return;
                    capture_controls();host_.browse(storagePathBox_,false);
                    auto selected=trim_copy(std::wstring(storagePathBox_.Text()));
                    if(selected==storage_config_)return;
                    storage_config_=selected;invalidate_test();status_.clear();error_.clear();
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
                });
                body_.Children().Append(chooseConfigBtn_);
                openWpsBtn_=action_button(L"Open WPS 365 guided setup…",L"WizardOpenWps");openWpsBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                openWpsBtn_.Click([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;capture_controls();if(host_.open_wps)host_.open_wps();});
                body_.Children().Append(openWpsBtn_);
                if(connectedNote)body_.Children().Append(subdued(L"Disconnect before changing WPS 365 settings.",13));
                body_.Children().Append(subdued(L"The WPS cookie stays masked in the guided setup and is stored encrypted with Windows DPAPI. Completing the guided setup returns to this wizard; WPS 365 connects only when you finish the review step.",13));
                break;
            }
            case Mode::Restic:{
                body_.Children().Append(subdued(L"Advanced: attach an existing encrypted Restic repository as a workspace. CloudSync restores the latest snapshot into your local folder and continues saving new snapshots. File version history is available from Help & settings."));
                auto summary=text(hstring(describe_storage()),15,true);summary.TextWrapping(TextWrapping::Wrap);body_.Children().Append(summary);
                storagePathBox_=path_box(storage_config_,L"WizardStorageConfigPath",true);
                storagePathBox_.Header(box_value(ui::tr(L"Configuration file")));storagePathBox_.PlaceholderText(ui::htr(L"No storage configuration selected"));
                storagePathBox_.TextChanged([this](auto&&,auto&&){if(storagePathBox_)storage_config_=trim_copy(std::wstring(storagePathBox_.Text()));invalidate_test();error_.clear();status_.clear();});
                body_.Children().Append(storagePathBox_);
                auto actions=StackPanel();actions.Orientation(Orientation::Horizontal);actions.Spacing(8);
                chooseConfigBtn_=action_button(L"Choose existing configuration…",L"WizardChooseConfig");chooseConfigBtn_.IsEnabled(!testing_&&!connecting_);
                chooseConfigBtn_.Click([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;capture_controls();if(storagePathBox_&&host_.browse){host_.browse(storagePathBox_,false);storage_config_=trim_copy(std::wstring(storagePathBox_.Text()));invalidate_test();error_.clear();status_.clear();render();}});
                actions.Children().Append(chooseConfigBtn_);
                editConfigBtn_=action_button(L"Configure storage…",L"WizardConfigureStorage");editConfigBtn_.IsEnabled(!connectedNote&&!testing_&&!connecting_);
                editConfigBtn_.Click([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;capture_controls();if(host_.edit_storage)host_.edit_storage();});
                actions.Children().Append(editConfigBtn_);body_.Children().Append(actions);
                resticLabelBox_=path_box(restic_label_,L"WizardResticLabel",false);resticLabelBox_.Header(box_value(ui::tr(L"Workspace label")));resticLabelBox_.PlaceholderText(ui::htr(L"Documents"));
                Automation::AutomationProperties::SetName(resticLabelBox_,ui::htr(L"Workspace label"));
                resticLabelBox_.TextChanged([this](auto&&,auto&&){invalidate_test();error_.clear();status_.clear();});body_.Children().Append(resticLabelBox_);
                resticPasswordBox_=PasswordBox();resticPasswordBox_.Header(box_value(ui::tr(L"Restic repository password")));
                resticPasswordBox_.PasswordRevealMode(PasswordRevealMode::Peek);resticPasswordBox_.MaxLength(4096);resticPasswordBox_.Password(hstring(restic_password_));
                Automation::AutomationProperties::SetAutomationId(resticPasswordBox_,hstring(L"WizardResticPassword"));Automation::AutomationProperties::SetName(resticPasswordBox_,ui::htr(L"Restic repository password"));
                resticPasswordBox_.PasswordChanged([this](auto&&,auto&&){invalidate_test();error_.clear();status_.clear();});body_.Children().Append(resticPasswordBox_);
                rememberToggle_=make_toggle(L"Remember credentials on this device",remember_token_);
                Automation::AutomationProperties::SetAutomationId(rememberToggle_,hstring(L"WizardRememberCredentials"));
                rememberToggle_.Toggled([this](auto&&,auto&&){if(rememberToggle_)remember_token_=rememberToggle_.IsOn();});
                body_.Children().Append(rememberToggle_);
                body_.Children().Append(subdued(L"The repository must already exist. To create a new empty repository, finish this wizard and use Account → Initialize Restic repository, or initialize it with the restic command line.",13));
                if(connectedNote)body_.Children().Append(subdued(L"Disconnect before using Configure storage. Choosing an existing configuration still works.",13));
                break;
            }
        }
        append_error(body_);append_status(body_);
    }
    void refresh_automatic_state(){
        if(!automatic_state_)return;
        state_folder_=default_index_directory(local_folder_);
        if(stateBox_){updating_state_=true;stateBox_.Text(hstring(state_folder_));updating_state_=false;}
    }
    void render_folder(){
        refresh_automatic_state();
        body_.Children().Append(subdued(L"Pick an existing local folder CloudSync may synchronize. The recommended index is hidden inside that folder and never synchronized. You can choose an external index if needed."));
        auto folderLabel=StackPanel();folderLabel.Spacing(6);
        rootBox_=path_box(local_folder_,L"WizardLocalFolder",false);rootBox_.Header(box_value(ui::tr(L"Local sync folder")));rootBox_.PlaceholderText(L"C:\\Users\\You\\Documents\\CloudSync");
        Automation::AutomationProperties::SetName(rootBox_,ui::htr(L"Local sync folder"));
        rootBox_.TextChanged([this](auto&&,auto&&){if(rootBox_)local_folder_=trim_copy(std::wstring(rootBox_.Text()));refresh_automatic_state();on_edit();});
        auto folderRow=Grid();folderRow.ColumnSpacing(8);col_def(folderRow,GridUnitType::Star);col_def(folderRow,GridUnitType::Auto);
        folderRow.Children().Append(rootBox_);
        auto folderBrowse=action_button(L"Browse…",L"WizardBrowseLocalFolder");folderBrowse.VerticalAlignment(VerticalAlignment::Bottom);
        folderBrowse.Click([this](auto&&,auto&&){if(rootBox_&&host_.browse)host_.browse(rootBox_,true);if(rootBox_)local_folder_=trim_copy(std::wstring(rootBox_.Text()));refresh_automatic_state();on_edit();});
        Grid::SetColumn(folderBrowse,1);folderRow.Children().Append(folderBrowse);body_.Children().Append(folderRow);
        stateBox_=path_box(state_folder_,L"WizardIndexFolder",false);stateBox_.Header(box_value(ui::tr(L"Index directory (synchronization state)")));
        stateBox_.PlaceholderText(L"C:\\Users\\You\\AppData\\Local\\CloudSync\\Workspace");
        Automation::AutomationProperties::SetName(stateBox_,ui::htr(L"Index directory (synchronization state)"));
        stateBox_.TextChanged([this](auto&&,auto&&){if(stateBox_){state_folder_=trim_copy(std::wstring(stateBox_.Text()));if(!updating_state_)automatic_state_=!state_folder_.empty()&&default_index_selected(local_folder_,state_folder_);}on_edit();});
        auto stateRow=Grid();stateRow.ColumnSpacing(8);col_def(stateRow,GridUnitType::Star);col_def(stateRow,GridUnitType::Auto);
        stateRow.Children().Append(stateBox_);
        auto stateBrowse=action_button(L"Browse…",L"WizardBrowseIndexFolder");stateBrowse.VerticalAlignment(VerticalAlignment::Bottom);
        stateBrowse.Click([this](auto&&,auto&&){if(stateBox_&&host_.browse)host_.browse(stateBox_,true);if(stateBox_)state_folder_=trim_copy(std::wstring(stateBox_.Text()));on_edit();});
        Grid::SetColumn(stateBrowse,1);stateRow.Children().Append(stateBrowse);body_.Children().Append(stateRow);
        auto recommended=action_button(L"Use recommended index directory",L"WizardUseDefaultIndex");
        recommended.Click([this](auto&&,auto&&){automatic_state_=true;refresh_automatic_state();on_edit();});
        body_.Children().Append(recommended);
        body_.Children().Append(subdued(L"CloudSync creates the recommended hidden index automatically. Only the reserved .cloudsync-work/index may be inside the sync folder; an external custom index is also supported.",13));
        auto warning=text(L"For a first test, use an empty folder. Files already in the folder may be uploaded to the destination when you connect.",13);
        warning.Foreground(warning_brush(theme_));body_.Children().Append(warning);
        body_.Children().Append(subdued(L"CloudSync does not delete existing local files during setup. If the folder already contains files, CloudSync compares them with the destination before transferring anything.",13));
        if(mode_==Mode::Server||mode_==Mode::Wps)
            body_.Children().Append(subdued(L"Files On-Demand requires an NTFS folder; online-only files may hydrate when opened.",13));
        append_error(body_);append_status(body_);
    }
    void render_safety(){
        body_.Children().Append(subdued(L"These defaults protect your files on the first sync. You can change them later in Help & settings where available."));
        body_.Children().Append(text(L"When the same file changed in both places",15,true));
        conflictKeepBtn_=RadioButton();conflictKeepBtn_.GroupName(L"WizardConflictPolicy");conflictKeepBtn_.Content(box_value(ui::tr(L"Keep both copies (recommended)")));
        Automation::AutomationProperties::SetAutomationId(conflictKeepBtn_,hstring(L"WizardConflictKeepBoth"));
        Automation::AutomationProperties::SetName(conflictKeepBtn_,ui::htr(L"Keep both copies (recommended)"));
        conflictKeepBtn_.IsChecked(conflict_keep_both_);conflictKeepBtn_.IsEnabled(true);
        conflictKeepBtn_.Checked([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;if(conflictKeepBtn_&&conflictKeepBtn_.IsChecked()&&conflictKeepBtn_.IsChecked().Value()){conflict_keep_both_=true;render();}});
        body_.Children().Append(conflictKeepBtn_);
        conflictLatestBtn_=RadioButton();conflictLatestBtn_.GroupName(L"WizardConflictPolicy");conflictLatestBtn_.Content(box_value(ui::tr(L"Newest edit wins (WPS 365 only)")));
        Automation::AutomationProperties::SetAutomationId(conflictLatestBtn_,hstring(L"WizardConflictLatest"));
        Automation::AutomationProperties::SetName(conflictLatestBtn_,ui::htr(L"Newest edit wins (WPS 365 only)"));
        conflictLatestBtn_.IsChecked(!conflict_keep_both_);conflictLatestBtn_.IsEnabled(mode_==Mode::Wps);
        conflictLatestBtn_.Checked([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;if(conflictLatestBtn_&&conflictLatestBtn_.IsChecked()&&conflictLatestBtn_.IsChecked().Value()){conflict_keep_both_=false;render();}});
        body_.Children().Append(conflictLatestBtn_);
        auto conflictNote=subdued(hstring(ui::tr(conflict_effect(mode_,conflict_keep_both_))),13);body_.Children().Append(conflictNote);
        if(mode_!=Mode::Wps)body_.Children().Append(subdued(L"Only WPS 365 can replace the older edit. Other connection types always keep both copies.",13));
        body_.Children().Append(text(L"Deleting files",15,true));
        auto effectiveDelete=mode_==Mode::Server?true:(mode_==Mode::Restic?false:delete_propagation_);
        deleteToggle_=make_toggle(L"Propagate deletions",effectiveDelete);
        Automation::AutomationProperties::SetAutomationId(deleteToggle_,hstring(L"WizardDeletePropagation"));
        deleteToggle_.IsEnabled(mode_==Mode::Direct||mode_==Mode::Wps);
        deleteToggle_.Toggled([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;if(mode_==Mode::Direct||mode_==Mode::Wps){delete_propagation_=deleteToggle_&&deleteToggle_.IsOn();update_safety_notes();}});
        body_.Children().Append(deleteToggle_);
        deleteNote_=TextBlock();deleteNote_.TextWrapping(TextWrapping::Wrap);deleteNote_.FontSize(13);body_.Children().Append(deleteNote_);
        update_safety_notes();
        body_.Children().Append(text(L"On-demand files",15,true));
        auto available=on_demand_available();
        onDemandToggle_=make_toggle(L"Files On-Demand",mode_==Mode::Restic?true:(available&&on_demand_));
        Automation::AutomationProperties::SetAutomationId(onDemandToggle_,hstring(L"WizardOnDemand"));
        onDemandToggle_.IsEnabled((mode_==Mode::Server||mode_==Mode::Wps)&&available);
        onDemandToggle_.Toggled([this](auto&&,auto&&){if(!active_||testing_||connecting_||connected_)return;if(mode_==Mode::Server||mode_==Mode::Wps){on_demand_=onDemandToggle_&&onDemandToggle_.IsOn()&&on_demand_available();update_safety_notes();}});
        body_.Children().Append(onDemandToggle_);
        onDemandNote_=TextBlock();onDemandNote_.TextWrapping(TextWrapping::Wrap);onDemandNote_.FontSize(13);body_.Children().Append(onDemandNote_);
        update_safety_notes();
        body_.Children().Append(subdued(L"Files On-Demand uses Windows Cloud Filter placeholders. It needs NTFS and the Cloud Filter driver; otherwise files download normally.",13));
        body_.Children().Append(text(L"After connecting",15,true));
        mountToggle_=make_toggle(L"Mount as network drive after setup",mount_after_);
        Automation::AutomationProperties::SetAutomationId(mountToggle_,hstring(L"WizardMountAfter"));
        mountToggle_.Toggled([this](auto&&,auto&&){if(mountToggle_)mount_after_=mountToggle_.IsOn();});
        body_.Children().Append(mountToggle_);
        body_.Children().Append(subdued(L"Uses WinFsp to show the synced storage as a network drive (for example R:) in File Explorer. You can also mount later from Help & settings.",13));
        append_error(body_);append_status(body_);
    }
    void update_safety_notes(){
        if(deleteNote_){
            bool effective=mode_==Mode::Server?true:(mode_==Mode::Restic?false:delete_propagation_);
            deleteNote_.Text(hstring(ui::tr(deletion_effect(mode_,effective))));
            bool risky=mode_==Mode::Server||((mode_==Mode::Direct||mode_==Mode::Wps)&&effective);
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
    void add_review_row(StackPanel const& target,std::wstring const& label,std::wstring const& value,bool translate=true,Brush accent=nullptr){
        auto row=Grid();row.ColumnSpacing(12);row.Padding({0,4,0,4});col_def(row,GridUnitType::Pixel,150);col_def(row,GridUnitType::Star);
        auto left=text(hstring(label),13,true);left.Opacity(.86);target.Children().Append(left);
        auto right=translate?text(hstring(value),13):raw_text(hstring(value),13);
        right.TextWrapping(TextWrapping::Wrap);right.IsTextSelectionEnabled(true);Grid::SetColumn(right,1);if(accent)right.Foreground(accent);target.Children().Append(right);
        review_text_+=label+L": "+value+L"\n";
    }
    void render_review(){
        body_.Children().Append(subdued(L"Check the summary below. No files are changed until you select the button at the bottom."));
        auto summaryBorder=Border();summaryBorder.CornerRadius({10,10,10,10});summaryBorder.Padding({16,12,16,12});
        summaryBorder.Background(brush(128,128,128,theme_==ElementTheme::Dark?18:11));summaryBorder.BorderBrush(brush(128,128,128,45));summaryBorder.BorderThickness({1,1,1,1});
        auto rows=StackPanel();rows.Spacing(0);
        add_review_row(rows,L"Connection type",ui::tr(mode_title(mode_)));
        if(mode_==Mode::Server){
            add_review_row(rows,L"Server URL",normalize_server_url(server_url_),false);
            add_review_row(rows,L"Access token",ui::tr(secret_effect(!token_.empty(),remember_token_)),false);
        }else if(mode_==Mode::Direct){
            add_review_row(rows,L"Storage type",describe_storage());
            add_review_row(rows,L"Configuration file",storage_config_,false);
        }else if(mode_==Mode::Wps){
            add_review_row(rows,L"WPS 365",describe_storage());
            add_review_row(rows,L"Sign-in",ui::tr(L"Stored encrypted with Windows DPAPI in the WPS configuration"));
        }else{
            add_review_row(rows,L"Repository",describe_storage());
            add_review_row(rows,L"Workspace label",restic_label_,false);
            add_review_row(rows,L"Repository password",ui::tr(secret_effect(!restic_password_.empty(),remember_token_,true)),false);
        }
        add_review_row(rows,L"Local folder",local_folder_,false);
        add_review_row(rows,L"Index directory",state_folder_,false);
        add_review_row(rows,L"Conflicts",ui::tr(conflict_effect(mode_,conflict_keep_both_)));
        bool effectiveDelete=mode_==Mode::Server?true:(mode_==Mode::Restic?false:delete_propagation_);
        add_review_row(rows,L"Deletions",ui::tr(deletion_effect(mode_,effectiveDelete)));
        add_review_row(rows,L"Files On-Demand",ui::tr(on_demand_effect(mode_,on_demand_available(),mode_==Mode::Restic?true:on_demand_)));
        add_review_row(rows,L"After connecting",ui::tr(mount_after_?L"Mount as a network drive after connecting":L"Do not mount automatically"));
        summaryBorder.Child(rows);body_.Children().Append(summaryBorder);
        reviewBlock_=text(hstring(review_text_),12);reviewBlock_.Visibility(Visibility::Collapsed);body_.Children().Append(reviewBlock_);
        bool risky=mode_==Mode::Server||((mode_==Mode::Direct||mode_==Mode::Wps)&&effectiveDelete);
        auto warning=text(risky?L"Deletion warning: deletions propagate as shown above. Keep a backup before the first sync.":L"Deletion protection is on: deleting a file on one side keeps its counterpart on the other side.",13);
        warning.Foreground(risky?warning_brush(theme_):success_brush(theme_));body_.Children().Append(warning);
        auto testRow=StackPanel();testRow.Orientation(Orientation::Horizontal);testRow.Spacing(10);
        testBtn_=action_button(L"Test access",L"WizardTestAccess");testBtn_.IsEnabled(!testing_&&!connecting_);
        testBtn_.Click([this](auto&&,auto&&){test_access();});testRow.Children().Append(testBtn_);
        testRow.Children().Append(subdued(L"Optional. Signs in or lists the destination, and storage tests write, read back and remove one temporary test object.",12));
        body_.Children().Append(testRow);
        if(!error_.empty()||!test_message_.empty()||!status_.empty()){append_error(body_);append_status(body_);}
        else{append_error(body_);append_status(body_);}
    }
    void render_result(){
        auto center=StackPanel();center.Spacing(8);center.HorizontalAlignment(HorizontalAlignment::Left);
        auto successIcon=glyph(L"\uE73E",30);successIcon.Foreground(success_brush(theme_));center.Children().Append(successIcon);
        center.Children().Append(text(L"CloudSync completed the first synchronization and will keep this folder synchronized.",16,true));
        center.Children().Append(subdued(L"If synchronization runs into a problem, open Help & settings to see the activity log."));
        body_.Children().Append(center);
        auto summaryBorder=Border();summaryBorder.CornerRadius({10,10,10,10});summaryBorder.Padding({16,12,16,12});
        summaryBorder.Background(brush(128,128,128,theme_==ElementTheme::Dark?18:11));summaryBorder.BorderBrush(brush(128,128,128,45));summaryBorder.BorderThickness({1,1,1,1});
        auto rows=StackPanel();rows.Spacing(0);
        add_review_row(rows,L"Connection type",ui::tr(mode_title(mode_)));
        if(mode_==Mode::Server)add_review_row(rows,L"Server URL",normalize_server_url(server_url_),false);
        else add_review_row(rows,L"Destination",describe_storage());
        add_review_row(rows,L"Local folder",local_folder_,false);
        add_review_row(rows,L"Conflicts",ui::tr(conflict_effect(mode_,conflict_keep_both_)));
        summaryBorder.Child(rows);body_.Children().Append(summaryBorder);
        // Keep the same collapsed text mirror as Review so callers/tests can
        // inspect the summary without touching secrets.
        reviewBlock_=text(hstring(review_text_),12);reviewBlock_.Visibility(Visibility::Collapsed);body_.Children().Append(reviewBlock_);
        if(mount_requested_){
            auto note=text(L"Mounting the Cloud drive… Use the Cloud drive card in Help & settings to check the result.",13);note.Foreground(warning_brush(theme_));body_.Children().Append(note);
        }else if(mount_after_){
            body_.Children().Append(subdued(L"Mount as a network drive was requested. Check the Cloud drive card in Help & settings for the mount status.",13));
        }else{
            body_.Children().Append(subdued(L"Tip: you can also mount this storage as a network drive later from Help & settings.",13));
        }
    }
    void render_footer(){
        auto grid=Grid();col_def(grid,GridUnitType::Star);col_def(grid,GridUnitType::Auto);
        auto left=StackPanel();left.Orientation(Orientation::Horizontal);left.Spacing(8);left.VerticalAlignment(VerticalAlignment::Center);
        auto right=StackPanel();right.Orientation(Orientation::Horizontal);right.Spacing(8);right.HorizontalAlignment(HorizontalAlignment::Right);Grid::SetColumn(right,1);
        if(step_==Step::Result){
            openFolderBtn_=action_button(L"Open folder",L"WizardOpenFolder");openFolderBtn_.Click([this](auto&&,auto&&){if(host_.open_folder)host_.open_folder();});left.Children().Append(openFolderBtn_);
            mountBtn_=action_button(L"Mount as network drive",L"WizardMountNow");mountBtn_.IsEnabled(!mount_requested_);
            mountBtn_.Click([this](auto&&,auto&&){mount_now();});right.Children().Append(mountBtn_);
            doneBtn_=action_button(L"Done",L"WizardDone",true);doneBtn_.Click([this](auto&&,auto&&){finish();});right.Children().Append(doneBtn_);
        }else{
            skipBtn_=action_button(step_==Step::Welcome?L"Skip for now":L"Skip setup",L"WizardSkip");skipBtn_.IsEnabled(!connecting_&&!testing_);
            skipBtn_.Click([this](auto&&,auto&&){skip();});left.Children().Append(skipBtn_);
            cancelBtn_=action_button(connecting_?L"Cancel connection":L"Cancel",L"WizardCancel");cancelBtn_.IsEnabled(!testing_&&(!connecting_||(!stopping_connection_&&static_cast<bool>(host_.stop_connecting))));
            cancelBtn_.Click([this](auto&&,auto&&){cancel();});left.Children().Append(cancelBtn_);
            backBtn_=action_button(L"Back",L"WizardBack");backBtn_.IsEnabled(step_!=Step::Welcome&&!connecting_&&!testing_);
            backBtn_.Click([this](auto&&,auto&&){back();});right.Children().Append(backBtn_);
            nextBtn_=action_button(L"Next",L"WizardNext",true);
            if(step_==Step::Review)set_button_label(nextBtn_,connect_action_label(mode_));
            nextBtn_.IsEnabled(!connecting_&&!testing_);
            nextBtn_.Click([this](auto&&,auto&&){next();});right.Children().Append(nextBtn_);
        }
        grid.Children().Append(left);grid.Children().Append(right);footer_.Child(grid);
    }
    Button action_button(std::wstring const& english,std::wstring const& id,bool primary=false){
        auto value=button(hstring(english));
        if(primary){value.Background(brush(23,110,199));value.Foreground(brush(255,255,255));}
        value.Padding({16,9,16,9});Automation::AutomationProperties::SetAutomationId(value,hstring(id));return value;
    }
    std::wstring wps_storage_options_error(std::wstring& error){
        try{
            auto path=fs::path(storage_config_);
            auto json=read_storage_json(path);
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")throw std::runtime_error("not a WPS configuration");
            auto options=storage_map(json,L"options");
            options[L"delete_remote"]=delete_propagation_?L"true":L"false";
            options[L"delete_local"]=delete_propagation_?L"true":L"false";
            options[L"conflict_policy"]=conflict_keep_both_?L"copy":L"latest";
            options[L"cloud_files"]=(on_demand_available()&&on_demand_)?L"true":L"false";
            StorageJson next;next.Insert(L"backend",StorageValue::CreateStringValue(L"wps"));
            StorageJson rebuiltOptions;
            for(auto const& [key,value]:options)rebuiltOptions.Insert(hstring(key),StorageValue::CreateStringValue(hstring(value)));
            next.Insert(L"options",rebuiltOptions);
            if(json.HasKey(L"credentials"))next.Insert(L"credentials",json.GetNamedObject(L"credentials"));
            StorageMap secrets;
            save_storage_configuration(next,secrets,storage_config_);
            return {};
        }catch(hresult_error const& e){error=std::wstring(e.message());return L"apply-failed";}
        catch(std::exception const& e){error=std::wstring(to_hstring(e.what()));return L"apply-failed";}
    }
    void start_connect(){
        if(connecting_||testing_||connected_)return;
        capture_controls();
        auto problem=full_validation(Step::Review);
        if(!problem.empty()){error_=ui::tr(problem);render();return;}
        trace("wizard: start_connect validated");
        Final final;final.mode=mode_;final.mode_index=settings_mode_index(mode_);
        final.server_url=normalize_server_url(server_url_);final.token=token_;final.storage_config=storage_config_;
        final.restic_password=restic_password_;final.restic_label=restic_label_;final.root=trim_copy(local_folder_);final.state=trim_copy(state_folder_);
        final.remember_token=remember_token_;final.conflict_keep_both=conflict_keep_both_;final.delete_propagation=delete_propagation_;
        final.on_demand=mode_==Mode::Restic?true:on_demand_;final.mount_after=mount_after_;
        error_.clear();status_.clear();status_kind_=0;test_message_.clear();
        if(mode_==Mode::Wps){std::wstring applyError;if(wps_storage_options_error(applyError)==L"apply-failed"){error_=ui::tr(L"The selected storage options could not be applied: ")+capped_text(applyError,400);render();return;}}
        connecting_=true;stopping_connection_=false;render();trace("wizard: connecting rendered");
        std::wstring failure;ConnectResult result=ConnectResult::Failed;
        try{
            if(host_.connect)result=host_.connect(final,failure);
            else failure=L"Connect is not available.";
            trace("wizard: host connect returned "+std::to_string(static_cast<int>(result)));
        }catch(hresult_error const& e){failure=std::wstring(e.message());}
        catch(std::exception const& e){failure=std::wstring(to_hstring(e.what()));}
        if(!final.token.empty()){SecureZeroMemory(final.token.data(),final.token.size()*sizeof(wchar_t));final.token.clear();}
        if(!final.restic_password.empty()){SecureZeroMemory(final.restic_password.data(),final.restic_password.size()*sizeof(wchar_t));final.restic_password.clear();}
        if(result==ConnectResult::Failed){connecting_=false;error_=ui::tr(L"Could not connect: ")+capped_text(failure.empty()?L"CloudSync could not start with these settings.":failure,500);render();return;}
        if(result==ConnectResult::Connected){trace("wizard: calling mark_connected");mark_connected();trace("wizard: mark_connected done");return;}
        status_=ui::tr(result==ConnectResult::Reconnecting?L"Applying settings and reconnecting…":L"Connecting and completing the first synchronization…");status_kind_=0;render();
    }
    void test_access_async(){
        auto self=shared_from_this();
        auto mode=mode_;
        auto serverUrl=server_url_,token=token_,config=storage_config_,password=restic_password_;
        winrt::apartment_context ui;
        struct Runner:std::enable_shared_from_this<Runner>{
            std::shared_ptr<WizardUi> self;Mode mode;std::wstring serverUrl,token,config,password;winrt::apartment_context ui;
            winrt::fire_and_forget run(){
                auto keep=shared_from_this();
                std::wstring message;bool ok=false;
                co_await winrt::resume_background();
                try{
                    if(mode==Mode::Server){
                        auto result=probe_cloudsync_server(serverUrl,token);
                        ok=result.ok;
                        message=ui::tr(result.key);
                        if(!ok&&result.status!=0&&result.status!=401&&result.status!=403&&result.status!=404)message+=L" (HTTP "+std::to_wstring(result.status)+L")";
                    }else if(mode==Mode::Direct){
                        run_agent(L"storage-test --storage "+quote(config)+L" --write",L"",config);
                        ok=true;message=ui::tr(L"Storage test passed: connection, listing, write, read-back and deletion verified.");
                    }else if(mode==Mode::Wps){
                        run_agent(L"storage-test --storage "+quote(config)+L" --write",L"",config);
                        ok=true;message=ui::tr(L"WPS 365 test passed: sign-in, listing, upload, read-back and deletion verified.");
                    }else{
                        auto pass=password;
                        run_agent(L"restic --storage "+quote(config)+L" snapshots",pass,config);
                        ok=true;message=ui::tr(L"Restic repository opened and snapshot list read.");
                    }
                }catch(hresult_error const& e){message=ui::tr(mode==Mode::Restic?L"Restic repository test failed: ":L"Storage access test failed: ")+capped_text(std::wstring(e.message()),500);}
                catch(std::exception const& e){message=ui::tr(mode==Mode::Restic?L"Restic repository test failed: ":L"Storage access test failed: ")+capped_text(std::wstring(to_hstring(e.what())),500);}
                if(!token.empty()){SecureZeroMemory(token.data(),token.size()*sizeof(wchar_t));token.clear();}
                if(!password.empty()){SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));password.clear();}
                co_await ui;
                if(!self->active_||!self->testing_)co_return;
                self->testing_=false;self->test_passed_=ok;self->test_message_=std::move(message);
                if(ok)self->status_.clear();
                self->render();
            }
        };
        auto runner=std::make_shared<Runner>();
        runner->self=self;runner->mode=mode;runner->serverUrl=serverUrl;runner->token=token;runner->config=config;runner->password=password;
        runner->ui=ui;
        runner->run();
    }

    Host host_;
    Grid root_{nullptr};
    Border panel_{nullptr},footer_{nullptr};
    ScrollViewer bodyScroll_{nullptr};
    StackPanel body_{nullptr},header_{nullptr};
    ProgressBar stepBar_{nullptr};
    TextBlock titleBlock_{nullptr},stepBlock_{nullptr},errorText_{nullptr},testStatus_{nullptr},statusText_{nullptr},reviewBlock_{nullptr},deleteNote_{nullptr},onDemandNote_{nullptr};
    Button nextBtn_{nullptr},backBtn_{nullptr},skipBtn_{nullptr},cancelBtn_{nullptr},testBtn_{nullptr},doneBtn_{nullptr},mountBtn_{nullptr},openFolderBtn_{nullptr},
        chooseConfigBtn_{nullptr},editConfigBtn_{nullptr},openWpsBtn_{nullptr};
    RadioButton modeButtons_[mode_count]{nullptr,nullptr,nullptr,nullptr},conflictKeepBtn_{nullptr},conflictLatestBtn_{nullptr};
    Border modeCards_[mode_count]{nullptr,nullptr,nullptr,nullptr};
    ToggleSwitch deleteToggle_{nullptr},onDemandToggle_{nullptr},mountToggle_{nullptr},rememberToggle_{nullptr};
    TextBox serverUrlBox_{nullptr},rootBox_{nullptr},stateBox_{nullptr},storagePathBox_{nullptr},resticLabelBox_{nullptr};
    PasswordBox tokenBox_{nullptr},resticPasswordBox_{nullptr};
    Initial initial_;
    Mode mode_=Mode::Server;Step step_=Step::Welcome;
    bool active_=false,mode_chosen_=false,testing_=false,connecting_=false,stopping_connection_=false,connected_=false,test_passed_=false;
    bool automatic_state_=true,updating_state_=false;
    bool remember_token_=true,conflict_keep_both_=true,delete_propagation_=false,on_demand_=false,mount_after_=false,mount_requested_=false;
    int status_kind_=0;
    size_t render_generation_=0;
    ElementTheme theme_=ElementTheme::Light;
    std::wstring server_url_,token_,storage_config_,restic_password_,restic_label_,local_folder_,state_folder_;
    std::wstring error_,status_,test_message_,review_text_;
};
} // namespace setup_ui
