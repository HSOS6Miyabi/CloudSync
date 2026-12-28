#include "paired_cli_system_environment.h"
#include <windows.h>
#include <sddl.h>
#include "../native/workspace_retirement_idle.h"
#ifdef CLOUDSYNC_WPS_PENDING_RECOVERY_ONLY
#error Historical owner-specific pending recovery was retired; no generic replacement authority.
#endif
#include <dwmapi.h>
#include <set>
#include <array>
#include <optional>
#include <atomic>
#include <utility>
#include <map>
#include <iterator>
#include <cwctype>
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#include <appmodel.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <winsvc.h>
#include <microsoft.ui.xaml.window.h>
#include <cmath>
#include <ctime>
#include <cstdint>
#include <deque>
#include <sstream>
#include <iomanip>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <winrt/Microsoft.UI.Text.h>
#include <fstream>
#include <string>
#include "agent_line_framer.h"
#include "native_sync_activity_fallback.h"
#include "transfer_advisory_v2_receiver.h"
#include "native_advisory_launch_admission.h"
#include "wps_thumbnail_policy.h"
#include "explorer_processing_notice.h"
#include "cloud_media_http.h"
#include "agent_exit_drain_contract.h"
#include "local_build_identity_label.h"
#include "wps_login_action_grid.h"
#include "machine_install_admission.h"
#ifndef CLOUDSYNC_LOCAL_BUILD_ID
#define CLOUDSYNC_LOCAL_BUILD_ID L""
#endif
#include <vector>
#include <chrono>
#include <algorithm>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Text.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include <winrt/Microsoft.UI.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>
#include "desktop_notifications.h"
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Provider.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.Web.WebView2.Core.h>

extern "C" {
HRESULT __stdcall MddBootstrapInitialize2(UINT32,PCWSTR,PACKAGE_VERSION,UINT32) noexcept;
void __stdcall MddBootstrapShutdown() noexcept;
}
using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
#include "ui_language.h"
#include "wps_startup_diagnostic.h"
#include "wps_startup_stop_guard.h"
#include "wps_watch_diagnostic.h"
#include "desktop_ipc.h"
#include "sftp_capability_status.h"
#include "sftp_identity_notice.h"
#include "webdav_move_notice.h"
#include "s3_publication_notice.h"
#include "workspace_name_syntax.h"
#include "workspace_name_reuse.h"
#include "workspace_profile_cleanup.h"
#include "workspace_reconnect_guard.h"
#include "launch_path_snapshot.h"
#include "first_wizard_retry_hold.h"
#include "native_cf_first_use_notice.h"
#include "workspace_retirement_failure.h"
#include "pause_marker_contract.h"
#include "workspace_fresh_layout.h"
#include "settings_window_layout.h"
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
#include "isolated_first_use_gate.h"
#endif
#ifdef CLOUDSYNC_FIRST_USE_TESTS
#include "ordinary_sync_setup_preview.h"
#endif
extern "C" int32_t cs_lock_verified_update(const wchar_t*,const wchar_t*,const uint8_t*,HANDLE*);
namespace fs=std::filesystem;
namespace {
std::wstring local_app_data(){
    wchar_t buffer[32768];auto n=GetEnvironmentVariableW(L"LOCALAPPDATA",buffer,32768);
    if(!n||n>=32768)throw std::runtime_error("LOCALAPPDATA unavailable");
    return std::wstring(buffer,n);
}
fs::path executable_dir(){
    wchar_t buffer[32768];auto n=GetModuleFileNameW(nullptr,buffer,32768);
    if(!n||n>=32768)throw std::runtime_error("executable path unavailable");
    return fs::path(std::wstring(buffer,n)).parent_path();
}
std::wstring quote(std::wstring const& value){
    std::wstring out=L"\"";size_t slashes=0;
    for(wchar_t c:value){
        if(c==L'\\'){++slashes;continue;}
        if(c==L'"'){out.append(slashes*2+1,L'\\');out.push_back(c);}
        else{out.append(slashes,L'\\');out.push_back(c);}slashes=0;
    }
    out.append(slashes*2,L'\\');out.push_back(L'"');return out;
}
void trace(std::string const& stage) noexcept{
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
    isolated_first_use::trace(stage);return;
#endif
    try{
        wchar_t p[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRACE",p,32768);
        if(n&&n<32768){std::ofstream out(fs::path(p),std::ios::app);out<<stage<<"\n";out.flush();}
    }catch(...){}
}
// Opt-in evidence from the ordinary product path. Fixed reason codes and PIDs
// only; never copy profile names, paths, URLs, credentials or arguments.
enum class StartupGateTrace { WpsRecovery, FirstWizard, PendingWps, ManualDisconnect, AutomaticConnect, NoConfiguredWorkspace };
void trace_startup_gate(StartupGateTrace gate) noexcept{
    try{
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRACE",nullptr,0)==0)return;
        char const* reason=nullptr;
        switch(gate){
            case StartupGateTrace::WpsRecovery:reason="wps-recovery-required";break;
            case StartupGateTrace::FirstWizard:reason="first-wizard-open";break;
            case StartupGateTrace::PendingWps:reason="unfinished-wps-hold";break;
            case StartupGateTrace::ManualDisconnect:reason="manual-disconnect-hold";break;
            case StartupGateTrace::AutomaticConnect:reason="automatic-connect-requested";break;
            case StartupGateTrace::NoConfiguredWorkspace:reason="no-configured-workspace";break;
        }
        if(reason)trace(std::string("DESKTOP STARTUP GATE V1 pid=")+std::to_string(GetCurrentProcessId())+" reason="+reason);
    }catch(...){}
}
void trace_sync_agent_started(HANDLE process) noexcept{
    try{
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRACE",nullptr,0)==0)return;
        const DWORD pid=process?GetProcessId(process):0;
        trace(std::string("DESKTOP SYNC AGENT START V1 pid=")+std::to_string(GetCurrentProcessId())+" child_pid="+std::to_string(pid));
    }catch(...){}
}
std::wstring baseSettings=L"Software\\CloudSync\\Desktop";
std::wstring startupKey=L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
fs::path smokeDirectory;
std::wstring smokeRetiredName;
bool smokeCleanup=false,smokeRetryNoticeOnly=false;
std::atomic_bool smokePassed{false};
std::atomic_bool smokeRetainDirectory{false};
std::wstring profileId=L"default",settingsPath=baseSettings,historySelection;
std::wstring shellMountPath,shellPinPath;
bool shellOpenRequested=false,managedLocalSetupRequested=false,workspaceChooserRequested=false,workspaceBackgroundRequested=false,workspacePendingRecoveryRequested=false,freshWorkspaceSetupRequested=false,newWorkspaceNameRequested=false;std::wstring freshWorkspaceRoot,freshWorkspaceIndex;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
bool managedProductTestRequested=false,managedLauncherTestRequested=false;
#endif
const wchar_t* settingsKey=settingsPath.c_str();
std::wstring profile_key(std::wstring const& id){return id==L"default"?baseSettings:baseSettings+L"\\Profiles\\"+id;}
void choose_profile(std::wstring const& id){
    if(id.empty()||id.size()>64||id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")!=std::wstring::npos)throw std::runtime_error("Invalid workspace profile");
    profileId=id;settingsPath=profile_key(id);settingsKey=settingsPath.c_str();
}
std::wstring profile_title(){return profileId==L"default"?L"CloudSync":L"CloudSync "+profileId;}
// Window routing, command lines and notifications always use the immutable ID.
std::wstring workspace_label(std::wstring const& id){
    workspace_reuse::Key profiles;
    if(id==L"default"||RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,KEY_READ,&profiles.handle)!=ERROR_SUCCESS)return id;
    return workspace_reuse::label(profiles.handle,id);
}
std::wstring workspace_caption(){
    return profileId==L"default"?L"CloudSync":L"CloudSync "+workspace_label(profileId);
}
enum class WorkspaceRetireStatus{unknown,active,retired,retired_pending,unregistered};
WorkspaceRetireStatus query_workspace_retirement(std::wstring const& id) noexcept;
bool profile_retirement_marker(std::wstring const& id,wchar_t const* name){
    HKEY key{};auto result=RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_QUERY_VALUE,&key);
    if(result==ERROR_FILE_NOT_FOUND||result==ERROR_PATH_NOT_FOUND)return false;
    if(result!=ERROR_SUCCESS)throw std::runtime_error("Cannot confirm workspace retirement marker");
    DWORD bytes=0;result=RegQueryValueExW(key,name,nullptr,nullptr,nullptr,&bytes);RegCloseKey(key);
    if(result==ERROR_FILE_NOT_FOUND)return false;
    if(result!=ERROR_SUCCESS)throw std::runtime_error("Cannot confirm workspace retirement marker");
    return true; // malformed marker is also fail-closed
}
bool profile_retired_marker(std::wstring const& id){return profile_retirement_marker(id,L"WorkspaceRetiredV1");}
bool profile_retirement_pending(std::wstring const& id){return profile_retirement_marker(id,L"WorkspaceRetirementPendingV1");}
bool strictly_absent_workspace_name(std::wstring const& id){
    HKEY key{};auto result=RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_READ,&key);
    if(result==ERROR_SUCCESS){RegCloseKey(key);return false;}
    return result==ERROR_FILE_NOT_FOUND||result==ERROR_PATH_NOT_FOUND;
}
std::vector<std::wstring> profile_ids(){
    std::vector<std::wstring> ids{L"default"};HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,KEY_READ,&key)==ERROR_SUCCESS){
        for(DWORD i=0;;++i){wchar_t b[256]{};DWORD n=256;auto r=RegEnumKeyExW(key,i,b,&n,nullptr,nullptr,nullptr,nullptr);if(r==ERROR_NO_MORE_ITEMS)break;if(r!=ERROR_SUCCESS){RegCloseKey(key);throw std::runtime_error("Cannot enumerate profiles");}
            std::wstring id(b,n);if(!id.empty()&&id.size()<=64&&id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")==std::wstring::npos)ids.push_back(id);}
        RegCloseKey(key);
    }ids.erase(std::remove_if(ids.begin(),ids.end(),[](auto const& id){return profile_retired_marker(id)||profile_retirement_pending(id);}),ids.end());return ids;
}
// A malformed managed marker still blocks ordinary background startup. Never
// reinterpret a manual repository as an ordinary workspace or a Direct root.
bool profile_is_managed_manual(std::wstring const& id){
    if(id==L"default")return false;HKEY key{};if(RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_QUERY_VALUE,&key)!=ERROR_SUCCESS)return false;
    DWORD bytes=0;auto status=RegQueryValueExW(key,L"ManagedLocalManualV1",nullptr,nullptr,nullptr,&bytes);RegCloseKey(key);return status==ERROR_SUCCESS;
}
bool profile_exists(std::wstring const& id){HKEY key{};auto status=RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_READ,&key);if(status==ERROR_SUCCESS)RegCloseKey(key);return status==ERROR_SUCCESS;}
// These auxiliary windows are activated by exact caption. Keep the immutable
// ID for disambiguation, but put the recognizable display name first.
std::wstring auxiliary_workspace_caption(){
    auto caption=workspace_caption();
    return caption==profile_title()?caption:caption+L" ["+profileId+L"]";
}
std::wstring pending_window_title(){
    return auxiliary_workspace_caption()+L" — "+(ui::chinese()?L"待处理":L"Pending recovery");
}
std::wstring managed_window_title(){return auxiliary_workspace_caption()+L" — "+(ui::chinese()?L"受管理本地仓库":L"Managed Local repository");}
bool profile_autostart(std::wstring const& id){
    if(profile_is_managed_manual(id)||profile_retired_marker(id)||profile_retirement_pending(id))return false;
    wchar_t b[8]{};DWORD bytes=sizeof b;return RegGetValueW(HKEY_CURRENT_USER,profile_key(id).c_str(),L"Autostart",RRF_RT_REG_SZ,nullptr,b,&bytes)==ERROR_SUCCESS&&wcscmp(b,L"1")==0;
}
void open_profile(std::wstring const& id,bool background=false,bool managedSetup=false){
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
    throw std::runtime_error("Profile launch is unavailable in the isolated first-use runner");
#endif
    auto retirement=query_workspace_retirement(id);
    if(profile_retired_marker(id)||profile_retirement_pending(id)||retirement==WorkspaceRetireStatus::retired||retirement==WorkspaceRetireStatus::retired_pending)throw std::runtime_error("Workspace has been removed; choose a new workspace name");
    if(retirement==WorkspaceRetireStatus::unknown)throw std::runtime_error("Cannot confirm workspace retirement status with the paired CLI");
    auto exe=executable_dir()/L"CloudSyncDesktop.exe";auto args=L"--profile "+quote(id)+(background?L" --background":L"")+(managedSetup?L" --managed-local-setup":L"");
#ifdef CLOUDSYNC_FIRST_USE_TESTS
    if(managedSetup&&managedLauncherTestRequested)args+=L" --first-use-managed-product-test";
#endif
    if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",exe.c_str(),args.c_str(),nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("Cannot open workspace profile");
}
std::wstring load_setting(wchar_t const* name,std::wstring fallback={}){
    DWORD bytes=0;
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,name,RRF_RT_REG_SZ,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||bytes>131072)return fallback;
    std::vector<wchar_t> b(bytes/sizeof(wchar_t)+1);
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,name,RRF_RT_REG_SZ,nullptr,b.data(),&bytes)!=ERROR_SUCCESS)return fallback;
    return std::wstring(b.data());
}
std::optional<int> read_checked_profile_mode();
std::wstring unsupported_profile_mode_message(){
    return ui::chinese()?L"此工作区的同步模式无效或无法读取。检测到此问题时，将拒绝启动同步、保存同步配置或开始存储测试；不代表已运行的操作自动停止。请新建独立配置，或使用支持该模式的版本修复此配置；请保留原文件和索引。":
        L"This workspace's synchronization mode is invalid or cannot be read. When this problem is detected, new synchronization, saving sync configuration and storage tests are refused; already running operations are not automatically stopped. Open a new independent profile or repair this profile with a version that supports its mode. Keep the original files and index.";
}
int require_known_profile_mode(){
    auto mode=read_checked_profile_mode();
    if(!mode)throw hresult_error(E_FAIL,hstring(unsupported_profile_mode_message()));
    return *mode;
}
void save_setting(wchar_t const* name,std::wstring const& value){
    HKEY key{};
    if(RegCreateKeyExW(HKEY_CURRENT_USER,settingsKey,0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)!=ERROR_SUCCESS)throw std::runtime_error("cannot save settings");
    auto e=RegSetValueExW(key,name,0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)));
    RegCloseKey(key);if(e!=ERROR_SUCCESS)throw std::runtime_error("cannot save settings");
}
void save_secret(std::wstring const& secret,const wchar_t* name=L"Token"){
    DATA_BLOB input{static_cast<DWORD>(secret.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(const_cast<wchar_t*>(secret.data()))},encrypted{};
    if(!CryptProtectData(&input,L"CloudSync",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&encrypted))throw std::runtime_error("cannot protect credentials");
    HKEY key{};auto r=RegCreateKeyExW(HKEY_CURRENT_USER,settingsKey,0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr);
    if(r==ERROR_SUCCESS){r=RegSetValueExW(key,name,0,REG_BINARY,encrypted.pbData,encrypted.cbData);RegCloseKey(key);}
    LocalFree(encrypted.pbData);if(r!=ERROR_SUCCESS)throw std::runtime_error("cannot save credentials");
}
std::wstring load_secret(const wchar_t* name=L"Token"){
    DWORD bytes=0;
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,name,RRF_RT_REG_BINARY,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||bytes>131072)return {};
    std::vector<BYTE> b(bytes);
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,name,RRF_RT_REG_BINARY,nullptr,b.data(),&bytes)!=ERROR_SUCCESS)return {};
    DATA_BLOB input{bytes,b.data()},plain{};
    if(!CryptUnprotectData(&input,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&plain))return {};
    std::wstring out(reinterpret_cast<wchar_t*>(plain.pbData),plain.cbData/sizeof(wchar_t));
    SecureZeroMemory(plain.pbData,plain.cbData);LocalFree(plain.pbData);return out;
}
std::vector<std::pair<std::wstring,std::wstring>> storage_environment(std::wstring const& path);
// A disposable WPS configuration contains only a random environment reference.
struct WpsCandidateSecret{
    std::wstring const& name;
    std::wstring const& value;
};
void append_wps_candidate_environment(std::vector<std::wstring>& entries,WpsCandidateSecret const& secret){
    const std::wstring prefix=L"CLOUDSYNC_WPS_CANDIDATE_";
    if(!secret.name.starts_with(prefix)||secret.name.size()!=prefix.size()+32||
       secret.name.substr(prefix.size()).find_first_not_of(L"0123456789abcdefABCDEF")!=std::wstring::npos||
       secret.value.empty()||secret.value.find(L'\0')!=std::wstring::npos)
        throw std::runtime_error("Invalid WPS candidate credential reference");
    auto key=secret.name+L"=";
    std::erase_if(entries,[&](auto const& item){return _wcsnicmp(item.c_str(),key.c_str(),key.size())==0;});
    entries.push_back(key+secret.value);
}
std::vector<wchar_t> child_environment(std::wstring const& token,std::wstring const& password={},std::wstring const& storage={},std::wstring const& wpsStorage={},WpsCandidateSecret const* candidate=nullptr){
    auto credentials=storage_environment(storage);
    LPWCH block=GetEnvironmentStringsW();if(!block)throw std::runtime_error("cannot read environment");
    std::vector<std::wstring> entries;
    for(auto p=block;*p;p+=wcslen(p)+1){std::wstring s(p);if(!s.starts_with(L"=")&&(_wcsnicmp(s.c_str(),L"CLOUDSYNC_TOKEN=",16)==0||_wcsnicmp(s.c_str(),L"RESTIC_PASSWORD=",16)==0||_wcsnicmp(s.c_str(),L"CLOUDSYNC_DESKTOP_PROFILE=",26)==0||_wcsnicmp(s.c_str(),L"CLOUDSYNC_WPS_STORAGE=",23)==0||_wcsnicmp(s.c_str(),L"CLOUDSYNC_MANAGED_MASTER=",wcslen(L"CLOUDSYNC_MANAGED_MASTER="))==0))continue;entries.push_back(std::move(s));}
    FreeEnvironmentStringsW(block);
    for(auto& [name,value]:credentials){
        auto prefix=name+L"=";
        std::erase_if(entries,[&](auto const& item){return _wcsnicmp(item.c_str(),prefix.c_str(),prefix.size())==0;});
        entries.push_back(prefix+value);SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
    }
    if(candidate)append_wps_candidate_environment(entries,*candidate);
    entries.push_back(L"CLOUDSYNC_TOKEN="+token);entries.push_back(L"RESTIC_PASSWORD="+password);entries.push_back(L"CLOUDSYNC_DESKTOP_PROFILE="+profileId);
    if(!wpsStorage.empty()){entries.push_back(L"CLOUDSYNC_WPS_STORAGE="+wpsStorage);entries.push_back(L"CLOUDSYNC_WPS_THUMBNAIL_POLICY="+std::wstring(::cloudsync_desktop_thumbnail_policy::desktop_default));}
    std::sort(entries.begin(),entries.end(),[](auto const& a,auto const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    std::vector<wchar_t> out;for(auto const& s:entries){out.insert(out.end(),s.begin(),s.end());out.push_back(0);}out.push_back(0);
    for(auto& entry:entries)SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));
    return out;
}
std::string run_agent(std::wstring arguments,std::wstring password={},std::wstring const& storage={},WpsCandidateSecret const* candidate=nullptr){
    desktop_ipc::external_command_gate commandAdmission;if(!commandAdmission){if(!password.empty())SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));throw std::runtime_error("Workspace retirement has paused desktop commands");}
    auto exe=executable_dir()/L"cloudsync.exe";auto cmd=quote(exe.wstring())+L" "+arguments;
    auto env=child_environment(L"",password,storage,L"",candidate);SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE reader=nullptr,writer=nullptr;
    if(!CreatePipe(&reader,&writer,&sa,0)){SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));throw std::runtime_error("Cannot create command output pipe");}SetHandleInformation(reader,HANDLE_FLAG_INHERIT,0);
    STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;
    PROCESS_INFORMATION pi{};
    BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),exe.parent_path().c_str(),&si,&pi);
    SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));CloseHandle(writer);if(!ok){CloseHandle(reader);throw std::runtime_error("Cannot start CloudSync command");}
    CloseHandle(pi.hThread);std::string out;char b[8192];DWORD n=0;bool truncated=false;while(ReadFile(reader,b,sizeof b,&n,nullptr)&&n){if(out.size()+n<=16*1024*1024)out.append(b,n);else truncated=true;}
    CloseHandle(reader);WaitForSingleObject(pi.hProcess,INFINITE);DWORD code=1;GetExitCodeProcess(pi.hProcess,&code);CloseHandle(pi.hProcess);
    if(code)throw std::runtime_error(out.empty()?"CloudSync command failed":out);if(truncated)throw std::runtime_error("Command result exceeds the display limit");return out;
}
// Startup checks pending by presence. Keep version in the same value so a
// subsequent legacy intent cannot accidentally reuse evidence from V2.
struct RetirementGuard {
    HANDLE handle=nullptr;
    RetirementGuard()=default;
    RetirementGuard(RetirementGuard const&)=delete;
    RetirementGuard& operator=(RetirementGuard const&)=delete;
    ~RetirementGuard(){if(handle)CloseHandle(handle);}
    bool acquire(std::wstring const& id) noexcept {
        try{
            if(handle||!workspace_name_ui::valid_syntax(id)||id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")!=std::wstring::npos)return false;
            HANDLE token{};
            if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return false;
            alignas(TOKEN_USER) BYTE storage[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]{};
            DWORD bytes{};
            auto ok=GetTokenInformation(token,TokenUser,storage,sizeof(storage),&bytes);
            CloseHandle(token);
            LPWSTR sid{};
            if(!ok||!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage)->User.Sid,&sid))return false;
            struct SidText{LPWSTR p;~SidText(){LocalFree(p);}} cleanup{sid};
            auto name=std::wstring(L"Global\\CloudSync.Retirement.V2.")+sid+L"."+id;
            SetLastError(ERROR_SUCCESS);
            auto eventHandle=CreateEventW(nullptr,TRUE,FALSE,name.c_str());
            if(!eventHandle)return false;
            if(GetLastError()==ERROR_ALREADY_EXISTS){CloseHandle(eventHandle);return false;}
            handle=eventHandle;
            return true;
        }catch(...){return false;}
    }
};
bool guarded_pending_value(std::wstring const& id){
    HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_QUERY_VALUE,&key)!=ERROR_SUCCESS)return false;
    wchar_t value[2]{};DWORD type{},bytes=sizeof(value);
    auto result=RegQueryValueExW(key,L"WorkspaceRetirementPendingV1",nullptr,&type,reinterpret_cast<BYTE*>(value),&bytes);
    RegCloseKey(key);
    return result==ERROR_SUCCESS&&type==REG_SZ&&bytes==sizeof(value)&&value[0]==L'2'&&value[1]==0;
}
bool review_interrupted_removal(std::wstring const& id){
    RetirementGuard guard;
    if(!guard.acquire(id)||profile_retired_marker(id)||!guarded_pending_value(id)||query_workspace_retirement(id)!=WorkspaceRetireStatus::active)return false;
    HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_QUERY_VALUE|KEY_SET_VALUE,&key)!=ERROR_SUCCESS)return false;
    struct CloseKey{HKEY key;~CloseKey(){RegCloseKey(key);}} closeKey{key};
    constexpr wchar_t off[]=L"0";
    if(RegSetValueExW(key,L"Autostart",0,REG_SZ,reinterpret_cast<const BYTE*>(off),sizeof(off))!=ERROR_SUCCESS||RegFlushKey(key)!=ERROR_SUCCESS)return false;
    auto removed=RegDeleteValueW(key,L"WorkspaceRetirementRecoveryV1");
    if(removed!=ERROR_SUCCESS&&removed!=ERROR_FILE_NOT_FOUND)return false;
    return guarded_pending_value(id)&&RegDeleteValueW(key,L"WorkspaceRetirementPendingV1")==ERROR_SUCCESS&&RegFlushKey(key)==ERROR_SUCCESS;
}
struct RetirementCommandResult{std::string output;bool terminal=false;workspace_retirement_failure::Kind failure=workspace_retirement_failure::Kind::Unknown;};
// Local-only metadata process, no provider environment or credentials. A
// read-only deadline is UNKNOWN; mutation retains the child to natural exit.
RetirementCommandResult retirement_command(std::wstring const& arguments,bool mutation,std::wstring const& recoveryCredential={},HANDLE lifetimeGuard=nullptr,bool classifyOrdinaryRetireFailure=false) noexcept {
    struct Guard{HANDLE value=nullptr;~Guard(){if(value)CloseHandle(value);}};
    RetirementCommandResult result;
    try{
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe)){result.terminal=true;return result;}
        wchar_t windows[32768]{},local[32768]{};auto n=GetSystemWindowsDirectoryW(windows,32768);auto ln=GetEnvironmentVariableW(L"LOCALAPPDATA",local,32768);
        if(!n||n>=32768||!ln||ln>=32768||!fs::path(local).is_absolute()){result.terminal=true;return result;}
        std::wstring system(windows,n);std::vector<wchar_t> env;
        auto systemDrive=paired_cli_system_environment::system_drive(system);if(systemDrive.empty()){result.terminal=true;return result;}
        struct WipeEnv{std::vector<wchar_t>& v;~WipeEnv(){if(!v.empty())SecureZeroMemory(v.data(),v.size()*sizeof(wchar_t));}} wipeEnv{env};
        if(!recoveryCredential.empty()){
            if(!mutation){result.terminal=true;return result;}
            const std::wstring prefix=L"CLOUDSYNC_UI_STORAGE_";
            auto const& name=recoveryCredential;
            if(!name.starts_with(prefix)||name.size()!=prefix.size()+32||name.substr(prefix.size()).find_first_not_of(L"0123456789abcdefABCDEF")!=std::wstring::npos){result.terminal=true;return result;}
            auto value=load_secret(name.c_str());
            struct WipeCredential{std::wstring& v;~WipeCredential(){if(!v.empty())SecureZeroMemory(v.data(),v.size()*sizeof(wchar_t));}} wipeCredential{value};
            if(value.empty()||value.size()>65536||value.find(L'\0')!=std::wstring::npos){result.terminal=true;return result;}
            auto profileEntry=L"CLOUDSYNC_DESKTOP_PROFILE="+profileId;
            env.reserve(profileEntry.size()+name.size()+value.size()+std::wstring(local,ln).size()+system.size()*3+128);
            env.insert(env.end(),profileEntry.begin(),profileEntry.end());env.push_back(0);
            env.insert(env.end(),name.begin(),name.end());env.push_back(L'=');env.insert(env.end(),value.begin(),value.end());env.push_back(0);
        }
        for(auto const& item:std::vector<std::wstring>{L"LOCALAPPDATA="+std::wstring(local,ln),L"Path="+system+L"\\System32",L"SystemDrive="+systemDrive,L"SystemRoot="+system,L"WINDIR="+system}){env.insert(env.end(),item.begin(),item.end());env.push_back(0);}env.push_back(0);
        SECURITY_ATTRIBUTES security{sizeof(security),nullptr,TRUE};Guard reader,writer,process,thread;
        if(!CreatePipe(&reader.value,&writer.value,&security,0)||!SetHandleInformation(reader.value,HANDLE_FLAG_INHERIT,0)){result.terminal=true;return result;}
        STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;startup.StartupInfo.hStdOutput=writer.value;startup.StartupInfo.hStdError=writer.value;
        SIZE_T need=0;InitializeProcThreadAttributeList(nullptr,1,0,&need);if(!need){result.terminal=true;return result;}
        std::vector<unsigned char> buffer(need);startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
        if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&need)){result.terminal=true;return result;}
        struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST value;~Attributes(){DeleteProcThreadAttributeList(value);}} attributes{startup.lpAttributeList};
        // The event fences readback even before the child executes its first instruction.
        Guard childGuard;
        if(mutation&&(!lifetimeGuard||!DuplicateHandle(GetCurrentProcess(),lifetimeGuard,GetCurrentProcess(),&childGuard.value,0,TRUE,DUPLICATE_SAME_ACCESS))){result.terminal=true;return result;}
        HANDLE inherited[]={writer.value,childGuard.value};
        if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,mutation?sizeof(inherited):sizeof(HANDLE),nullptr,nullptr)){result.terminal=true;return result;}
        PROCESS_INFORMATION info{};auto command=quote(exe.wstring())+L" "+arguments;result.output.reserve(4096);
        if(!CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env.data(),exe.parent_path().c_str(),&startup.StartupInfo,&info)){result.terminal=true;return result;}
        SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));process.value=info.hProcess;thread.value=info.hThread;CloseHandle(writer.value);writer.value=nullptr;auto deadline=GetTickCount64()+(!recoveryCredential.empty()?300000:(mutation?20000:3500));bool bad=false,pipeFailed=false;
        for(;;){
            if(GetTickCount64()>=deadline){bad=true;if(!mutation)return {};}
            DWORD available=0;if(!pipeFailed&&PeekNamedPipe(reader.value,nullptr,0,nullptr,&available,nullptr)&&available){
                char bytes[512];DWORD count=0;if(!ReadFile(reader.value,bytes,std::min<DWORD>(available,sizeof bytes),&count,nullptr)){bad=true;pipeFailed=true;CloseHandle(reader.value);reader.value=nullptr;}
                else if(result.output.size()+count>4096){bad=true;if(!mutation)return {};}
                else if(!bad)result.output.append(bytes,count);
                if(!pipeFailed)continue;
            }
            auto wait=WaitForSingleObject(process.value,20);if(wait==WAIT_OBJECT_0){
                bool diagnosticEof=false;
                if(!pipeFailed){
                    if(PeekNamedPipe(reader.value,nullptr,0,nullptr,&available,nullptr)){if(available)continue;}
                    else diagnosticEof=GetLastError()==ERROR_BROKEN_PIPE;
                }
                result.terminal=true;DWORD code=1;
                if(bad||!GetExitCodeProcess(process.value,&code))result.output.clear();
                else if(code){
                    if(classifyOrdinaryRetireFailure&&mutation&&recoveryCredential.empty()&&diagnosticEof)result.failure=workspace_retirement_failure::classify(result.output);
                    result.output.clear();
                }return result;
            }
            if(wait==WAIT_FAILED){result.output.clear();return result;}
        }
    }catch(...){result.output.clear();return result;}
}
bool query_workspace_capability(wchar_t const* name) noexcept{
    try{auto response=retirement_command(L"transport-capabilities",false);if(!response.terminal||response.output.empty())return false;
        auto r=Windows::Data::Json::JsonObject::Parse(to_hstring(response.output));return r.GetNamedBoolean(L"workspace_retirement_v1")&&r.GetNamedBoolean(name);
    }catch(...){return false;}
}
bool query_workspace_recovery_capability() noexcept{return query_workspace_capability(L"workspace_remove_local_recovery_v1");}
bool query_wps_startup_stop_pipe_capability() noexcept{
    try{auto result=retirement_command(L"wps-startup-stop-capabilities",false);if(!result.terminal||result.output.empty()||result.output.size()>4096)return false;
        auto value=Windows::Data::Json::JsonObject::Parse(to_hstring(result.output));return value.Size()==1&&value.GetNamedBoolean(L"wps_startup_stop_pipe_v1");
    }catch(...){return false;}
}
bool query_native_advisory_v2_capability() noexcept{
    try{auto result=retirement_command(std::wstring(native_advisory_launch::capability_command),false);
        return result.terminal&&native_advisory_launch::exact_reply(result.output);
    }catch(...){return false;}
}
WorkspaceRetireStatus query_workspace_retirement(std::wstring const& id) noexcept {
    try{
        if(!workspace_name_ui::valid_syntax(id))return WorkspaceRetireStatus::unknown;
        auto response=retirement_command(L"workspace-retirement-status --profile "+quote(id),false);if(!response.terminal||response.output.empty())return WorkspaceRetireStatus::unknown;auto reply=Windows::Data::Json::JsonObject::Parse(to_hstring(response.output));
        if(reply.Size()!=3||reply.GetNamedNumber(L"schema")!=1||std::wstring(reply.GetNamedString(L"profile"))!=id)return WorkspaceRetireStatus::unknown;
        auto status=reply.GetNamedString(L"status");
        if(status==L"active")return WorkspaceRetireStatus::active;
        if(status==L"retired")return WorkspaceRetireStatus::retired;if(status==L"retired_pending")return WorkspaceRetireStatus::retired_pending;
        if(status==L"unregistered")return WorkspaceRetireStatus::unregistered;
    }catch(...){}
    return WorkspaceRetireStatus::unknown;
}
enum class RetirementPreflight { ready, busy, unavailable, inactive };
RetirementPreflight retirement_preflight(std::wstring const& id) noexcept {
    auto idle=workspace_retirement::check_idle();
    if(idle==HRESULT_FROM_WIN32(ERROR_BUSY))return RetirementPreflight::busy;
    if(idle!=S_OK)return RetirementPreflight::unavailable;
    return query_workspace_retirement(id)==WorkspaceRetireStatus::active?
        RetirementPreflight::ready:RetirementPreflight::inactive;
}
std::wstring reserve_replacement_workspace(std::wstring const& name){
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
    throw std::runtime_error("Workspace replacement unavailable in isolated runner");
#else
    workspace_reuse::Key profiles;
    workspace_reuse::require(RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,
        KEY_READ|KEY_CREATE_SUB_KEY,&profiles.handle)==ERROR_SUCCESS);
    return workspace_reuse::reserve(profiles.handle,name,[](std::wstring const& key){
        using State=workspace_reuse::State;
        switch(query_workspace_retirement(key)){
            case WorkspaceRetireStatus::retired:return State::retired;
            case WorkspaceRetireStatus::unregistered:return State::unregistered;
            default:return State::unknown;
        }
    });
#endif
}
void open_replacement_workspace(std::wstring const& name){
    open_profile(reserve_replacement_workspace(name));
}
void open_new_named_workspace(std::wstring const& id){
    if(id==L"default"||!workspace_name_ui::valid_syntax(id)||!strictly_absent_workspace_name(id)||query_workspace_retirement(id)!=WorkspaceRetireStatus::unregistered)throw std::runtime_error("New workspace unavailable");
    auto exe=executable_dir()/L"CloudSyncDesktop.exe";auto args=L"--profile "+quote(id)+L" --fresh-workspace-name";
    if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",exe.c_str(),args.c_str(),nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("Cannot open new named workspace");
}
void open_pending_workspace_profile(std::wstring const& id){
    if(!workspace_name_ui::valid_syntax(id)||query_workspace_retirement(id)!=WorkspaceRetireStatus::retired_pending)throw std::runtime_error("Pending workspace state changed");
    auto exe=executable_dir()/L"CloudSyncDesktop.exe";auto args=L"--profile "+quote(id)+L" --workspace-retired-recovery";
    if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",exe.c_str(),args.c_str(),nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("Cannot open pending workspace recovery");
}
void open_workspace_chooser_process(){
    auto exe=executable_dir()/L"CloudSyncDesktop.exe";
    if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",exe.c_str(),L"--workspace-chooser",nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("Cannot open workspace chooser");
}
SolidColorBrush brush(uint8_t r,uint8_t g,uint8_t b,uint8_t a=255){return SolidColorBrush(Windows::UI::Color{a,r,g,b});}
TextBlock text(hstring const& value,double size=14,bool bold=false){
    TextBlock t;t.Text(hstring(ui::tr(std::wstring(value))));t.FontSize(size);t.TextWrapping(TextWrapping::Wrap);
    if(bold)t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());return t;
}
TextBlock raw_text(hstring const& value,double size=14,bool bold=false){
    TextBlock t;t.Text(value);t.FontSize(size);t.TextWrapping(TextWrapping::Wrap);
    if(bold)t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());return t;
}
Button button(hstring const& title){
    Button b;auto localized=ui::tr(std::wstring(title));auto label=text(hstring(localized));label.TextAlignment(TextAlignment::Center);
    b.Content(label);b.Padding({14,8,14,8});b.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetName(b,hstring(localized));return b;
}
Border card(UIElement const& body){
    Border b;b.CornerRadius({12,12,12,12});b.Padding({22,20,22,20});
    b.BorderThickness({1,1,1,1});b.BorderBrush(brush(128,128,128,45));b.Background(brush(128,128,128,13));b.Child(body);return b;
}
FontIcon glyph(hstring const& symbol,double size=18){
    FontIcon icon;icon.FontFamily(FontFamily(L"Segoe Fluent Icons"));icon.Glyph(symbol);icon.FontSize(size);return icon;
}
Button icon_button(hstring const& label,hstring const& symbol){
    Button b;b.Content(glyph(symbol));b.Padding({8,8,8,8});b.Background(brush(0,0,0,0));
    auto localized=ui::tr(std::wstring(label));Automation::AutomationProperties::SetName(b,hstring(localized));ToolTipService::SetToolTip(b,box_value(hstring(localized)));return b;
}
void row_def(Grid const& grid,GridUnitType unit,double value=1){RowDefinition r;r.Height({value,unit});grid.RowDefinitions().Append(r);}
void col_def(Grid const& grid,GridUnitType unit,double value=1){ColumnDefinition c;c.Width({value,unit});grid.ColumnDefinitions().Append(c);}
TextBlock subdued(hstring const& value,double size=13){auto t=text(value,size);t.Opacity(.72);return t;}
TextBlock raw_subdued(hstring const& value,double size=13){auto t=raw_text(value,size);t.Opacity(.72);return t;}
void ellipsis(TextBlock const& t){t.TextWrapping(TextWrapping::NoWrap);t.TextTrimming(TextTrimming::CharacterEllipsis);t.MaxLines(1);}
Border separator(){Border b;b.Height(1);b.Background(brush(128,128,128,45));return b;}
SolidColorBrush critical_brush(ElementTheme theme){return theme==ElementTheme::Dark?brush(255,163,163):brush(176,32,32);}
SolidColorBrush success_brush(ElementTheme theme){return theme==ElementTheme::Dark?brush(112,225,158):brush(20,122,62);}
SolidColorBrush warning_brush(ElementTheme theme){return theme==ElementTheme::Dark?brush(255,205,128):brush(148,82,0);}
std::wstring capped_text(std::wstring const& value,size_t limit=1200){
    if(value.size()<=limit)return value;
    std::wstring result=value.substr(0,limit);
    while(!result.empty()&&(result.back()==L'\r'||result.back()==L'\n'))result.pop_back();
    return result+L"…";
}
unsigned parse_interval(std::wstring raw,unsigned low,unsigned high,wchar_t const* message){
    size_t first=0,last=raw.size();while(first<last&&iswspace(raw[first]))++first;while(last>first&&iswspace(raw[last-1]))--last;
    auto value=raw.substr(first,last-first);size_t end=0;unsigned long number=0;
    auto fail=[&]{throw std::runtime_error(to_string(hstring(message)));};
    if(value.empty()||value.find_first_not_of(L"0123456789")!=std::wstring::npos)fail();try{number=std::stoul(value,&end);}catch(...){fail();}
    if(value.empty()||end!=value.size()||number<low||number>high)fail();
    return static_cast<unsigned>(number);
}
bool toggle_checked(Microsoft::UI::Xaml::Controls::Primitives::ToggleButton const& control){auto value=control.IsChecked();return value&&value.Value();}
bool wps_cloud_filter_supported(){
    static int cached=-1;if(cached>=0)return cached==1;
    bool api=false;
    auto ntdll=GetModuleHandleW(L"ntdll.dll");
    if(ntdll&&GetProcAddress(ntdll,"RtlSetProcessPlaceholderCompatibilityMode")){
        if(HMODULE cldapi=LoadLibraryExW(L"cldapi.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32)){
            api=GetProcAddress(cldapi,"CfRegisterSyncRoot")&&GetProcAddress(cldapi,"CfConnectSyncRoot")&&GetProcAddress(cldapi,"CfUpdatePlaceholder");
            FreeLibrary(cldapi);
        }
    }
    bool driver=false;
    if(api){
        SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
        if(manager){
            SC_HANDLE service=OpenServiceW(manager,L"cldflt",SERVICE_QUERY_STATUS);
            if(service){driver=true;CloseServiceHandle(service);}
            CloseServiceHandle(manager);
        }
        if(!driver){
            wchar_t system[32768]{};auto length=GetSystemDirectoryW(system,32768);
            if(length&&length<32768){std::error_code ec;driver=fs::is_regular_file(fs::path(std::wstring(system,length))/L"drivers"/L"cldflt.sys",ec)&&!ec;}
        }
    }
    cached=api&&driver?1:0;return cached==1;
}
std::wstring volume_filesystem(std::wstring const& path){
    if(path.empty())return {};
    std::error_code ec;if(!fs::is_directory(path,ec)||ec)return {};
    wchar_t mount[32768]{};if(!GetVolumePathNameW(path.c_str(),mount,32768))return {};
    wchar_t filesystem[64]{};if(!GetVolumeInformationW(mount,nullptr,0,nullptr,nullptr,nullptr,filesystem,64))return {};
    return filesystem;
}
bool fresh_wps_local_ntfs(std::wstring const& path,std::wstring const& filesystem){
    if(filesystem.empty()||_wcsicmp(filesystem.c_str(),L"NTFS")!=0)return false;
    wchar_t mount[32768]{};
    return GetVolumePathNameW(path.c_str(),mount,32768)&&GetDriveTypeW(mount)==DRIVE_FIXED;
}
std::wstring cloud_files_state(bool enabled,bool available){
    if(enabled&&available)return ui::tr(L"Configured on — actual Files On-Demand status is not confirmed.");
    if(enabled&&!available)return ui::tr(L"On in the configuration, but Windows Cloud Filter is unavailable on this PC — files download normally.");
    if(!available)return ui::tr(L"Unavailable on this PC (requires NTFS and Windows Cloud Filter) — files download normally.");
    return ui::tr(L"Off — files download normally.");
}
std::wstring read_clipboard_text(){
    if(!OpenClipboard(nullptr))throw std::runtime_error("Cannot open the clipboard. Try copying the cookie again.");
    std::wstring result;
    if(auto handle=GetClipboardData(CF_UNICODETEXT)){
        if(auto pointer=static_cast<wchar_t*>(GlobalLock(handle))){
            result=pointer;GlobalUnlock(handle);
        }
    }
    CloseClipboard();
    if(result.size()>2*1024*1024)result.resize(2*1024*1024);
    return result;
}
void heading(TextBlock const& block){
    block.FontSize(18);block.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
    Automation::AutomationProperties::SetHeadingLevel(block,Automation::Peers::AutomationHeadingLevel::Level2);
}
HWND hwnd(Window const& w){HWND h{};check_hresult(w.as<::IWindowNative>()->get_WindowHandle(&h));return h;}
#include "storage_settings.h"
#include "provider_recycle_capability_row_r2.h"
// Query only the companion executable at the normal installation location.
// No profile, storage config, credentials or user environment are passed.
std::string probe_transport_capabilities(bool selection=false,bool pauseHydration=false){
    struct Guard{HANDLE value=nullptr;~Guard(){if(value)CloseHandle(value);}};
    try{
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe))return {};
        wchar_t windows[32768]{};auto n=GetSystemWindowsDirectoryW(windows,32768);if(!n||n>=32768)return {};
        std::wstring system(windows,n);auto systemDrive=paired_cli_system_environment::system_drive(system);if(systemDrive.empty())return {};
        std::vector<wchar_t> env;for(auto const& item:std::vector<std::wstring>{L"Path="+system+L"\\System32",L"SystemDrive="+systemDrive,L"SystemRoot="+system,L"WINDIR="+system}){
            env.insert(env.end(),item.begin(),item.end());env.push_back(0);
        }env.push_back(0);
        SECURITY_ATTRIBUTES security{sizeof(security),nullptr,TRUE};Guard reader,writer,process,thread;
        if(!CreatePipe(&reader.value,&writer.value,&security,0)||!SetHandleInformation(reader.value,HANDLE_FLAG_INHERIT,0))return {};
        STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdOutput=writer.value;startup.StartupInfo.hStdError=writer.value;
        SIZE_T required=0;InitializeProcThreadAttributeList(nullptr,1,0,&required);if(!required)return {};
        std::vector<unsigned char> buffer(required);startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
        if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&required))return {};
        struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST value;~Attributes(){DeleteProcThreadAttributeList(value);}} attributes{startup.lpAttributeList};
        HANDLE inherited[]={writer.value};
        if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr))return {};
        PROCESS_INFORMATION info{};auto command=quote(exe.wstring())+(pauseHydration?L" pause-hydration-capabilities":selection?L" selection-capabilities":L" transport-capabilities");
        if(!CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
                           env.data(),exe.parent_path().c_str(),&startup.StartupInfo,&info))return {};
        process.value=info.hProcess;thread.value=info.hThread;CloseHandle(writer.value);writer.value=nullptr;
        auto deadline=GetTickCount64()+2500;std::string out;
        for(;;){
            DWORD avail=0;
            if(PeekNamedPipe(reader.value,nullptr,0,nullptr,&avail,nullptr)&&avail){
                char bytes[512];DWORD count=0;
                if(!ReadFile(reader.value,bytes,std::min<DWORD>(avail,sizeof bytes),&count,nullptr)){TerminateProcess(process.value,1);return {};}
                if(out.size()+count>4096){TerminateProcess(process.value,1);return {};}
                out.append(bytes,count);continue;
            }
            if(WaitForSingleObject(process.value,20)==WAIT_OBJECT_0){
                if(PeekNamedPipe(reader.value,nullptr,0,nullptr,&avail,nullptr)&&avail)continue;
                DWORD code=1;if(!GetExitCodeProcess(process.value,&code)||code)return {};return out;
            }
            if(GetTickCount64()>=deadline){TerminateProcess(process.value,1);WaitForSingleObject(process.value,250);return {};}
        }
    }catch(...){return {};}
}
// Fixed capability and actual runtime policy are deliberately independent of the saved preference.
std::optional<bool> parse_pause_hydration_capability(std::string const& raw){
    if(raw.empty()||raw.size()>4096)return {};
    try{auto json=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));if(json.Size()!=1||!json.HasKey(L"pause_hydration"))return {};return json.GetNamedBoolean(L"pause_hydration");}catch(...){return {};}
}
struct PauseHydrationActual{std::wstring policy;bool paused=false,rejectNewFetch=false;};
bool valid_pause_hydration_policy(std::wstring const& policy){return policy==L"allow"||policy==L"reject";}
std::wstring pause_hydration_preference(){
    // Only an explicitly missing key/value has the legacy default. An unreadable,
    // malformed or oversized value is invalid; never silently downgrade reject.
    wchar_t buffer[16]{};DWORD bytes=sizeof(buffer);
    auto rc=RegGetValueW(HKEY_CURRENT_USER,settingsKey,L"pause_hydration",RRF_RT_REG_SZ,nullptr,buffer,&bytes);
    if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return L"allow";
    if(rc!=ERROR_SUCCESS||bytes<sizeof(wchar_t)||bytes>sizeof(buffer)||bytes%sizeof(wchar_t)!=0||buffer[bytes/sizeof(wchar_t)-1]!=0)return {};
    std::wstring value(buffer,bytes/sizeof(wchar_t)-1);return valid_pause_hydration_policy(value)?value:std::wstring{};
}
std::optional<PauseHydrationActual> parse_pause_hydration_actual(std::string const& raw){
    if(raw.empty()||raw.size()>4096)return {};
    try{auto json=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));if(json.Size()!=3||!json.HasKey(L"policy")||!json.HasKey(L"paused")||!json.HasKey(L"reject_new_fetch"))return {};
        PauseHydrationActual state{std::wstring(json.GetNamedString(L"policy")),json.GetNamedBoolean(L"paused"),json.GetNamedBoolean(L"reject_new_fetch")};
        if(!valid_pause_hydration_policy(state.policy)||state.rejectNewFetch!=(state.paused&&state.policy==L"reject"))return {};return state;
    }catch(...){return {};}
}
#include "wps_setup.h"
#include "wps_test_target.h"
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
#include "seed_only_one_shot_supervisor.h"
#include "wps_future_fixture_lease.h"
#endif
#include "setup_wizard.h"
// Never use the generic registry fallback to decide which sync mode to open.
// Only a confirmed absent key/value has the legacy default. Require a single
// ASCII digit and the original REG_SZ terminator, not a partial integer parse.
std::optional<int> read_checked_profile_mode(){
    using setup_ui::PersistedModeRead;using setup_ui::checked_persisted_mode;
    HKEY key{};auto result=RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_QUERY_VALUE,&key);
    if(result==ERROR_FILE_NOT_FOUND)return checked_persisted_mode(PersistedModeRead::Missing);
    if(result!=ERROR_SUCCESS)return std::nullopt;
    wchar_t token[2]{};DWORD bytes=sizeof(token),type=0;
    result=RegQueryValueExW(key,L"Mode",nullptr,&type,reinterpret_cast<BYTE*>(token),&bytes);
    RegCloseKey(key);
    if(result==ERROR_FILE_NOT_FOUND)return checked_persisted_mode(PersistedModeRead::Missing);
    if(result!=ERROR_SUCCESS||type!=REG_SZ||bytes!=sizeof(token)||token[1]!=L'\0')
        return checked_persisted_mode(PersistedModeRead::Unreadable);
    return checked_persisted_mode(PersistedModeRead::Present,std::wstring_view(token,1));
}
#include "managed_local_setup_dialog.h"
#include "managed_local_manual.h"
#include "direct_selection_ui.h"
#include "manual_exclusions_editor.h"
#ifdef CLOUDSYNC_FIRST_USE_TESTS
#include "managed_master_setup_fixture.h"
#endif
std::vector<std::pair<std::wstring,std::wstring>> storage_environment(std::wstring const& path){
    std::vector<std::pair<std::wstring,std::wstring>> result;
    if(path.empty())return result;
    auto configuration=read_storage_json(fs::path(path));
    auto credentials=storage_map(configuration,L"credentials");
    if(configuration.GetNamedString(L"backend")==L"ftps"){
        auto options=storage_map(configuration,L"options");
        if(auto ca=options.find(L"tls_ca_file");ca!=options.end()&&!ca->second.empty()){
            validate_ftps_ca_file(ca->second);
            // Override only this dedicated child environment; never set the
            // process or OS trust store and never disable TLS verification.
            result.emplace_back(L"SSL_CERT_FILE",ca->second);
            result.emplace_back(L"SSL_CERT_DIR",L"");
        }
    }
    for(auto const& [key,name]:credentials){
        if(managed_storage_secret(name)){
            auto value=load_secret(name.c_str());
            if(value.empty())throw std::runtime_error("A saved storage credential is unavailable. Open Configure storage and enter it again.");
            result.emplace_back(name,std::move(value));
        }
    }
    return result;
}
fs::path screenshot_directory(){
    wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_SCREENSHOTS",path,32768);
    return n&&n<32768?fs::path(path):fs::path{};
}
void fit_settings(Window const& w,int widthDip,int heightDip){
    auto h=hwnd(w);MONITORINFO info{sizeof(info)};
    if(!GetMonitorInfoW(MonitorFromWindow(h,MONITOR_DEFAULTTONEAREST),&info))throw std::runtime_error("Cannot obtain display work area");
    auto dpi=GetDpiForWindow(h);if(!dpi)dpi=96;
    int availableWidth=info.rcWork.right-info.rcWork.left,availableHeight=info.rcWork.bottom-info.rcWork.top;
    if(availableWidth<=0||availableHeight<=0)throw std::runtime_error("Invalid display work area");
    int width=std::min(MulDiv(widthDip,dpi,96),availableWidth),height=std::min(MulDiv(heightDip,dpi,96),availableHeight);
    auto aw=w.AppWindow();
    if(auto p=aw.Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>()){
        p.PreferredMinimumWidth(box_value(std::min(MulDiv(settings_window_layout::minimum_width_dip(widthDip),dpi,96),availableWidth)).as<Windows::Foundation::IReference<int32_t>>());
        p.PreferredMinimumHeight(box_value(std::min(MulDiv(settings_window_layout::minimum_height_dip(heightDip),dpi,96),availableHeight)).as<Windows::Foundation::IReference<int32_t>>());
    }
    aw.MoveAndResize({int(info.rcWork.left)+(availableWidth-width)/2,int(info.rcWork.top)+(availableHeight-height)/2,width,height});
}
void apply_title_theme(Window const& window,ElementTheme theme){
    using Microsoft::UI::Windowing::AppWindowTitleBar;
    using Microsoft::UI::Windowing::TitleBarTheme;
    if(AppWindowTitleBar::IsCustomizationSupported()){
        window.AppWindow().TitleBar().PreferredTheme(theme==ElementTheme::Dark?TitleBarTheme::Dark:TitleBarTheme::Light);
    }
    BOOL dark=theme==ElementTheme::Dark;
    DwmSetWindowAttribute(hwnd(window),DWMWA_USE_IMMERSIVE_DARK_MODE,&dark,sizeof(dark));
}
bool is_our_window(HWND window){
    DWORD process=0;if(window)GetWindowThreadProcessId(window,&process);
    return process==GetCurrentProcessId();
}
std::wstring window_process_image(HWND window){
    DWORD pid=0;if(!window||!GetWindowThreadProcessId(window,&pid))return {};
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);if(!process)return {};
    wchar_t path[32768]{};DWORD length=32768;
    BOOL ok=QueryFullProcessImageNameW(process,0,path,&length);CloseHandle(process);
    return ok?std::wstring(path,length):std::wstring{};
}
bool is_setup_process(HWND window){
    auto image=window_process_image(window);
    wchar_t windows[32768]{};auto length=GetWindowsDirectoryW(windows,32768);
    if(!length||length>=32768||image.size()<=length||_wcsnicmp(image.c_str(),windows,length)!=0||image[length]!=L'\\')return false;
    auto name=fs::path(image).filename().wstring();
    for(auto candidate:{L"CloudExperienceHost.exe",L"CloudExperienceHostBroker.exe",L"UserOOBEBroker.exe",L"msoobe.exe"})
        if(_wcsicmp(name.c_str(),candidate)==0)return true;
    if(image.find(L"\\SystemApps\\Microsoft.Windows.CloudExperienceHost_")!=std::wstring::npos)return true;
    // WWAHost can host the first-run Microsoft account/privacy page.
    // Limit this recognition to the known system binary and window title.
    wchar_t system[32768]{},title[256]{};
    auto systemLength=GetSystemDirectoryW(system,32768);
    if(systemLength&&systemLength<32768&&_wcsicmp(image.c_str(),(fs::path(system)/L"WWAHost.exe").c_str())==0){
        GetWindowTextW(window,title,256);
        return _wcsicmp(title,L"Microsoft account")==0;
    }
    return false;
}
struct SetupWindowGuard{
    std::set<HWND> windows;
    ~SetupWindowGuard(){for(auto window:windows)if(IsWindow(window))ShowWindowAsync(window,SW_SHOWNA);}
    bool hide(HWND window){
        wchar_t environment[64]{};
        if(!GetEnvironmentVariableW(L"RUNNER_ENVIRONMENT",environment,64)||wcscmp(environment,L"github-hosted")!=0)return false;
        if(!window||is_our_window(window))return false;
        auto root=GetAncestor(window,GA_ROOT);if(!root)root=window;
        bool setup=is_setup_process(root)||is_setup_process(window);
        if(!setup)EnumChildWindows(root,[](HWND child,LPARAM data)->BOOL{
            if(is_setup_process(child)){*reinterpret_cast<bool*>(data)=true;return FALSE;}return TRUE;
        },reinterpret_cast<LPARAM>(&setup));
        if(!setup){
            auto image=window_process_image(root);wchar_t title[256]{},klass[128]{};GetWindowTextW(root,title,256);GetClassNameW(root,klass,128);
            RECT bounds{};GetWindowRect(root,&bounds);
            DWORD cloaked=0;DwmGetWindowAttribute(root,DWMWA_CLOAKED,&cloaked,sizeof(cloaked));
            trace("screenshot blocker: "+to_string(hstring(image))+" "+to_string(hstring(title))+" class="+to_string(hstring(klass))+
                " rect="+std::to_string(bounds.left)+","+std::to_string(bounds.top)+","+std::to_string(bounds.right)+","+std::to_string(bounds.bottom)+" cloaked="+std::to_string(cloaked));
            // Only hide ordinary folder windows and first-run setup on the isolated runner.
            wchar_t windowsPath[32768]{};
            auto length=GetWindowsDirectoryW(windowsPath,32768);
            const bool systemExplorer=length&&length<32768&&_wcsicmp(image.c_str(),(fs::path(windowsPath)/L"explorer.exe").c_str())==0;
            if(systemExplorer&&
                (_wcsicmp(klass,L"CabinetWClass")==0||_wcsicmp(klass,L"ExploreWClass")==0||_wcsicmp(klass,L"UserOOBEWindowClass")==0)){
                windows.insert(root);return ShowWindowAsync(root,SW_HIDE)!=FALSE;
            }
            return false;
        }
        trace("temporarily hide Windows first-run setup during isolated UI test");
        windows.insert(root);return ShowWindowAsync(root,SW_HIDE)!=FALSE;
    }
};
bool retirement_capture_enabled(){
    auto matches=[](const wchar_t* key,std::wstring_view expected){
        wchar_t value[32]{};
        return GetEnvironmentVariableW(key,value,32)==expected.size()&&expected==value;
    };
    return !smokeDirectory.empty()&&matches(L"CS_CAPTURE_RETIREMENT",L"1")&&
        matches(L"GITHUB_ACTIONS",L"true")&&matches(L"CS_RETIRE_RUNNER",L"github-hosted")&&
        matches(L"RUNNER_OS",L"Windows")&&matches(L"GITHUB_EVENT_NAME",L"workflow_dispatch");
}
// Print only our own WinUI window. Never sample the desktop, even on failure.
void capture_retirement(Window const& window,const wchar_t* stage){
    HWND h=hwnd(window);
    RECT bounds{};
    if(!is_our_window(h)||!IsWindowVisible(h)||IsIconic(h)||!GetWindowRect(h,&bounds))
        throw std::runtime_error("Retirement window unavailable");
    int width=bounds.right-bounds.left,height=bounds.bottom-bounds.top;
    if(width<200||height<150||width>8192||height>8192)
        throw std::runtime_error("Invalid retirement window size");
    BITMAPINFO info{};
    auto& format=info.bmiHeader;
    format.biSize=sizeof(format);format.biWidth=width;format.biHeight=-height;
    format.biPlanes=1;format.biBitCount=32;format.biCompression=BI_RGB;
    format.biSizeImage=static_cast<DWORD>(width*height*4);
    std::vector<uint8_t> pixels(format.biSizeImage);
    DwmFlush();
    void* data=nullptr;
    HDC dc=CreateCompatibleDC(nullptr);
    HBITMAP bitmap=dc?CreateDIBSection(dc,&info,DIB_RGB_COLORS,&data,nullptr,0):nullptr;
    HGDIOBJ previous=bitmap?SelectObject(dc,bitmap):nullptr;
    bool selected=previous&&previous!=HGDI_ERROR;
    bool ok=selected&&data&&PrintWindow(h,dc,PW_RENDERFULLCONTENT)&&GdiFlush();
    if(ok)CopyMemory(pixels.data(),data,pixels.size());
    if(selected)SelectObject(dc,previous);
    if(bitmap)DeleteObject(bitmap);
    if(dc)DeleteDC(dc);
    if(!ok)throw std::runtime_error("Retirement window capture failed");
    std::set<uint32_t> colors;
    for(size_t i=0;i<pixels.size()&&colors.size()<16;i+=4*13)
        colors.insert((uint32_t(pixels[i])<<16)|(uint32_t(pixels[i+1])<<8)|pixels[i+2]);
    if(colors.size()<16)throw std::runtime_error("Blank retirement window");
    BITMAPFILEHEADER header{};header.bfType=0x4d42;
    header.bfOffBits=sizeof(header)+sizeof(format);header.bfSize=header.bfOffBits+format.biSizeImage;
    std::ofstream out(smokeDirectory.parent_path()/(std::wstring(stage)+L".bmp"),std::ios::binary);
    out.write(reinterpret_cast<char const*>(&header),sizeof(header));
    out.write(reinterpret_cast<char const*>(&format),sizeof(format));
    out.write(reinterpret_cast<char const*>(pixels.data()),format.biSizeImage);
    out.close();
    if(!out)throw std::runtime_error("Cannot save retirement evidence");
}
void capture_visual(Window const& w,fs::path const& directory,std::wstring const& name,bool popup=false,SetupWindowGuard* setup=nullptr){
    auto h=hwnd(w);
    if(!IsWindowVisible(h)||IsIconic(h))throw std::runtime_error("Screenshot window is not visible");
    wchar_t skip[8]{};auto skipLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_SKIP_CAPTURE",skip,8);
    if(skipLength&&skipLength<8&&wcscmp(skip,L"1")==0){
        RECT bounds{};if(!GetWindowRect(h,&bounds)||bounds.right-bounds.left<200||bounds.bottom-bounds.top<150)
            throw std::runtime_error("Test window has an invalid size");
        fs::create_directories(directory);trace("screenshot skipped (local test hook) "+to_string(hstring(name)));return;
    }
    // The runner may display first-run system windows. Capture only when
    // the intended application is actually visible above other processes.
    if(!popup){
        SetWindowPos(h,HWND_TOPMOST,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_SHOWWINDOW);
        BringWindowToTop(h);SetForegroundWindow(h);DwmFlush();
    }
    RECT rect{};if(FAILED(DwmGetWindowAttribute(h,DWMWA_EXTENDED_FRAME_BOUNDS,&rect,sizeof(rect)))&&!GetWindowRect(h,&rect))
        throw std::runtime_error("Cannot locate screenshot window");
    MONITORINFO monitor{sizeof(monitor)};
    if(!GetMonitorInfoW(MonitorFromWindow(h,MONITOR_DEFAULTTONEAREST),&monitor))throw std::runtime_error("Cannot locate screenshot monitor");
    RECT visible{};if(!IntersectRect(&visible,&rect,&monitor.rcMonitor))throw std::runtime_error("Screenshot is outside the display");
    int width=visible.right-visible.left,height=visible.bottom-visible.top;
    if(width<200||height<150||width>8192||height>8192)throw std::runtime_error("Invalid screenshot size");
    if(width!=rect.right-rect.left||height!=rect.bottom-rect.top)throw std::runtime_error("Screenshot window is clipped by the display");
    auto owns_pixels=[&]{
        for(int y=1;y<=3;++y)for(int x=1;x<=3;++x){
            POINT point{visible.left+width*x/4,visible.top+height*y/4};
            auto window=WindowFromPoint(point);
            if(!is_our_window(window)){
                if(setup)setup->hide(window);
                return false;
            }
        }
        return true;
    };
    for(int attempt=0;!popup&&attempt<25&&!owns_pixels();++attempt){
        SetWindowPos(h,HWND_TOPMOST,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_SHOWWINDOW);
        BringWindowToTop(h);SetForegroundWindow(h);DwmFlush();Sleep(100);
    }
    const bool unobstructed=owns_pixels();
    DwmFlush();
    BITMAPINFO info{};info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);info.bmiHeader.biWidth=width;
    info.bmiHeader.biHeight=-height;info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
    void* raw=nullptr;HDC screen=GetDC(nullptr);
    if(!screen)throw std::runtime_error("Cannot open the Windows display");
    HDC memory=CreateCompatibleDC(screen);
    HBITMAP bitmap=memory?CreateDIBSection(screen,&info,DIB_RGB_COLORS,&raw,nullptr,0):nullptr;
    HGDIOBJ old=bitmap?SelectObject(memory,bitmap):nullptr;
    bool ok=old&&old!=HGDI_ERROR&&BitBlt(memory,0,0,width,height,screen,visible.left,visible.top,SRCCOPY|CAPTUREBLT);
    if(ok)GdiFlush();
    std::vector<uint8_t> pixels;
    if(ok){auto bytes=static_cast<size_t>(width)*height*4;auto begin=static_cast<uint8_t*>(raw);pixels.assign(begin,begin+bytes);}
    if(old&&old!=HGDI_ERROR)SelectObject(memory,old);if(bitmap)DeleteObject(bitmap);
    if(memory)DeleteDC(memory);ReleaseDC(nullptr,screen);
    if(!ok||pixels.empty())throw std::runtime_error("Windows desktop screenshot failed");
    const bool visibleThroughout=unobstructed&&owns_pixels();
    std::set<uint32_t> colors;
    for(size_t i=0;i<pixels.size();i+=4*13)colors.insert((uint32_t(pixels[i])<<16)|(uint32_t(pixels[i+1])<<8)|pixels[i+2]);
    const bool validImage=visibleThroughout&&colors.size()>=16;
    fs::create_directories(directory);
    BITMAPFILEHEADER header{};header.bfType=0x4d42;
    header.bfOffBits=sizeof(header)+sizeof(BITMAPINFOHEADER);header.bfSize=header.bfOffBits+static_cast<DWORD>(pixels.size());
    info.bmiHeader.biSizeImage=static_cast<DWORD>(pixels.size());
    std::ofstream out(directory/((validImage?L"":L"blocked-")+name+L".bmp"),std::ios::binary|std::ios::trunc);
    out.write(reinterpret_cast<char const*>(&header),sizeof(header));
    out.write(reinterpret_cast<char const*>(&info.bmiHeader),sizeof(info.bmiHeader));
    out.write(reinterpret_cast<char const*>(pixels.data()),pixels.size());out.close();
    if(!out)throw std::runtime_error("Cannot write Windows screenshot");
    trace("screenshot "+to_string(hstring(name))+" "+std::to_string(width)+"x"+std::to_string(height)+" dpi="+std::to_string(GetDpiForWindow(h)));
    if(!validImage)throw std::runtime_error("Screenshot not visible or blank: "+to_string(hstring(name)));
}
uint64_t unix_time(){return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());}
std::wstring size_text(uint64_t n){
    double value=static_cast<double>(n);const wchar_t* units[]={L"B",L"KB",L"MB",L"GB",L"TB",L"PB"};size_t u=0;
    while(value>=1024&&u<5){value/=1024;++u;}
    std::wostringstream stream;stream<<std::fixed<<std::setprecision(u?1:0)<<value<<L" "<<units[u];return stream.str();
}
std::wstring time_text(uint64_t stamp){
    std::time_t value=static_cast<std::time_t>(stamp);std::tm t{};
    if(localtime_s(&t,&value)!=0)return {};
    wchar_t b[64]{};wcsftime(b,64,ui::chinese()?L"%m月%d日 %H:%M":L"%b %d, %H:%M",&t);return b;
}
void startup_setting(bool enabled){
    for(auto const& id:profile_ids())enabled=enabled||profile_autostart(id);
    HKEY key{};if(RegCreateKeyExW(HKEY_CURRENT_USER,startupKey.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)!=ERROR_SUCCESS)throw std::runtime_error("cannot update Windows startup");
    LONG result=ERROR_SUCCESS;
    if(enabled){auto value=quote((executable_dir()/L"CloudSyncDesktop.exe").wstring())+L" --all-profiles --background";result=RegSetValueExW(key,L"CloudSync",0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)));}
    else {result=RegDeleteValueW(key,L"CloudSync");if(result==ERROR_FILE_NOT_FOUND)result=ERROR_SUCCESS;}
    RegCloseKey(key);if(result!=ERROR_SUCCESS)throw std::runtime_error("cannot update Windows startup");
}
// Keep legacy numeric call-site values stable. Unknown errors are retry/attention,
// never a permanent permission failure or a conflict unless reported explicitly.
constexpr int state_icon_count=7;
constexpr int state_synced=0,state_syncing=1,state_error=2,state_offline=3,state_paused=4,state_permanent_error=5,state_conflict=6;
bool state_stops_transfer(int state){return state==state_error||state==state_permanent_error||state==state_conflict;}
HICON make_state_icon(int state,int dim,bool /*overlay*/=false){
    if(dim<8||dim>64||state<0||state>=state_icon_count)return nullptr;
    constexpr int resources[]={227,225,224,228,226,222,223};
    return static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(resources[state]),IMAGE_ICON,dim,dim,LR_DEFAULTCOLOR));
}
HICON make_cloud_icon(int state){return make_state_icon(state,32,false);}
HICON make_overlay_icon(int state){return make_state_icon(state,16,true);}

// ---- Cloud drive mount and storage-capacity helpers -----------------------
std::wstring trim_copy(std::wstring value){
    size_t first=0,last=value.size();
    while(first<last&&iswspace(value[first]))++first;
    while(last>first&&iswspace(value[last-1]))--last;
    return value.substr(first,last-first);
}
std::string narrow_text(std::wstring const& value){return to_string(hstring(value));}
std::wstring widen_text(std::string const& value){auto text=to_hstring(value);return std::wstring(text.c_str(),text.size());}
std::wstring lower_copy(std::wstring value){for(auto& c:value)c=static_cast<wchar_t>(towlower(c));return value;}
bool same_text_ci(std::wstring const& a,std::wstring const& b){
    return a.size()==b.size()&&CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
std::wstring json_string(Windows::Data::Json::JsonObject const& object,wchar_t const* key){
    if(!object.HasKey(key))return {};
    auto value=object.GetNamedValue(key);
    return value.ValueType()==Windows::Data::Json::JsonValueType::String?std::wstring(value.GetString()):std::wstring{};
}
bool json_bool(Windows::Data::Json::JsonObject const& object,wchar_t const* key,bool fallback=false){
    if(!object.HasKey(key))return fallback;
    auto value=object.GetNamedValue(key);
    return value.ValueType()==Windows::Data::Json::JsonValueType::Boolean?value.GetBoolean():fallback;
}
bool json_uint(Windows::Data::Json::JsonObject const& object,wchar_t const* key,uint64_t& out){
    if(!object.HasKey(key))return false;
    auto value=object.GetNamedValue(key);
    if(value.ValueType()!=Windows::Data::Json::JsonValueType::Number)return false;
    auto number=value.GetNumber();if(!(number>=0))return false;
    out=static_cast<uint64_t>(std::llround(number));return true;
}
bool json_double(Windows::Data::Json::JsonObject const& object,wchar_t const* key,double& out){
    if(!object.HasKey(key))return false;
    auto value=object.GetNamedValue(key);
    if(value.ValueType()!=Windows::Data::Json::JsonValueType::Number)return false;
    out=value.GetNumber();return std::isfinite(out);
}
bool json_optional_string(Windows::Data::Json::JsonObject const& object,wchar_t const* key,std::wstring& out){
    if(!object.HasKey(key))return false;
    auto value=object.GetNamedValue(key);
    if(value.ValueType()!=Windows::Data::Json::JsonValueType::String)return false;
    out=std::wstring(value.GetString());return true;
}
MountInfo mount_info_from_json(Windows::Data::Json::JsonObject const& o){
    MountInfo m;
    m.mountpoint=json_string(o,L"mountpoint");m.remote=json_string(o,L"remote");m.backend=json_string(o,L"backend");
    m.state=json_string(o,L"state");m.cacheMode=json_string(o,L"cache_mode");m.cacheDir=json_string(o,L"cache_dir");
    m.cacheMaxSize=json_string(o,L"cache_max_size");m.readAhead=json_string(o,L"read_ahead");m.dirCacheTime=json_string(o,L"dir_cache_time");
    m.volname=json_string(o,L"volname");m.error=json_string(o,L"error");
    json_uint(o,L"pid",m.pid);json_uint(o,L"started_at",m.startedAt);
    m.networkMode=json_bool(o,L"network_mode",true);m.readOnly=json_bool(o,L"read_only",false);
    uint64_t driveType=0;if(json_uint(o,L"drive_type",driveType)){m.driveType=static_cast<int>(driveType);m.hasDriveType=true;}
    m.profile=json_string(o,L"profile");m.cacheMaxAge=json_string(o,L"cache_max_age");m.readChunkSize=json_string(o,L"read_chunk_size");m.attrTimeout=json_string(o,L"attr_timeout");
    m.hasError=json_optional_string(o,L"error",m.error);
    m.hasControlToken=json_optional_string(o,L"control_token",m.controlToken);m.hasRoot=json_optional_string(o,L"root",m.root);m.hasDriver=json_optional_string(o,L"driver",m.driver);
    uint64_t controlPort=0;if(json_uint(o,L"control_port",controlPort)){m.controlPort=static_cast<uint32_t>(controlPort);m.hasControlPort=true;}
    uint64_t daemonPid=0;if(json_uint(o,L"daemon_pid",daemonPid)){m.daemonPid=daemonPid;m.hasDaemonPid=true;}
    return m;
}
MountSnapshot parse_mount_status(std::string const& raw){
    MountSnapshot snapshot;
    try{
        auto root=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));
        if(!root.HasKey(L"mounts"))throw std::runtime_error("mounts array missing");
        auto mounts=root.GetNamedArray(L"mounts");
        for(auto const& item:mounts){
            if(item.ValueType()!=Windows::Data::Json::JsonValueType::Object)continue;
            auto info=mount_info_from_json(item.GetObject());
            if(!info.mountpoint.empty())snapshot.mounts.push_back(std::move(info));
        }
        if(root.HasKey(L"stale")){
            auto stale=root.GetNamedArray(L"stale");
            for(auto const& item:stale){
                if(item.ValueType()!=Windows::Data::Json::JsonValueType::Object)continue;
                auto info=mount_info_from_json(item.GetObject());
                if(!info.mountpoint.empty())snapshot.stale.push_back(std::move(info));
            }
        }
        snapshot.available=true;
    }catch(std::exception const& e){snapshot.error=widen_text(e.what());}
    catch(hresult_error const& e){snapshot.error=std::wstring(e.message());}
    return snapshot;
}
bool capacity_values_valid(CapacityInfo const& c){
    if(!c.valid||!c.collectedAt)return false;
    if(c.state==L"unknown"||c.state==L"unsupported"||c.state==L"error")
        return !c.hasTotal&&!c.hasUsed&&!c.hasFree&&!c.hasPercent;
    if(c.state!=L"ok")return false;
    if(c.source==L"sftp-volume")return c.backend==L"sftp"&&c.hasTotal&&c.hasFree&&c.free<=c.total&&!c.hasUsed&&!c.hasPercent&&!c.hasWorkspace;
    if(!(c.source==L"local-volume"||c.source==L"provider-quota"||c.source==L"workspace-usage"))return false;
    if((c.hasFree||c.hasPercent)&&!c.hasTotal)return false;
    if(c.hasTotal&&c.hasFree&&c.free>c.total)return false;
    if(c.hasTotal&&c.hasUsed){
        if(c.source==L"local-volume"&&c.used>c.total)return false;
        if(c.hasFree&&c.free!=(c.total>=c.used?c.total-c.used:0))return false;
    }
    if(c.hasPercent){
        if(!c.hasUsed||!std::isfinite(c.percent)||c.percent<0)return false;
        auto expected=c.total?100.0*static_cast<double>(c.used)/static_cast<double>(c.total):0.0;
        if(!c.total&&c.used!=0)return false;
        if(std::abs(c.percent-expected)>0.02)return false;
    }
    return c.hasUsed||c.hasFree||c.hasTotal||c.hasWorkspace;
}
CapacityInfo parse_capacity(std::string const& raw){
    CapacityInfo c;
    try{
        using namespace Windows::Data::Json;
        auto root=JsonObject::Parse(to_hstring(raw));
        auto number=[&](wchar_t const* k,uint64_t& n){
            auto v=root.GetNamedValue(k);
            if(v.ValueType()==JsonValueType::Null)return false;
            if(v.ValueType()!=JsonValueType::Number)throw std::runtime_error("Invalid capacity number");
            auto x=v.GetNumber();
            if(!std::isfinite(x)||x<0||x>9007199254740991.0||std::floor(x)!=x)
                throw std::runtime_error("Invalid capacity integer");
            n=static_cast<uint64_t>(x);return true;
        };
        uint64_t version=0;
        if(!number(L"version",version)||version!=1)throw std::runtime_error("Invalid capacity version");
        c.state=root.GetNamedString(L"state");c.backend=root.GetNamedString(L"backend");c.source=root.GetNamedString(L"source");
        c.detail=root.GetNamedString(L"detail");auto err=root.GetNamedValue(L"error");
        if(err.ValueType()==JsonValueType::String)c.error=err.GetString();
        else if(err.ValueType()!=JsonValueType::Null)throw std::runtime_error("Invalid capacity error");
        c.hasTotal=number(L"total_bytes",c.total);c.hasUsed=number(L"used_bytes",c.used);
        c.hasFree=number(L"free_bytes",c.free);c.hasWorkspace=number(L"workspace_bytes",c.workspace);
        auto pct=root.GetNamedValue(L"percent_used");
        if(pct.ValueType()==JsonValueType::Number){c.hasPercent=true;c.percent=pct.GetNumber();}
        else if(pct.ValueType()!=JsonValueType::Null)throw std::runtime_error("Invalid capacity percentage");
        if(!number(L"collected_at",c.collectedAt))throw std::runtime_error("Missing capacity time");
        c.valid=true;
        if(capacity_values_valid(c))return c;
    }catch(...){}
    c=CapacityInfo{};c.state=L"error";c.error=L"Invalid capacity response.";return c;
}
struct CapacityRequestFence{
    uint64_t generation=0,request=0;
    struct Token{uint64_t generation,request;};
    void invalidate(){++generation;++request;}
    Token begin(){return {generation,++request};}
    bool accepts(Token t)const{return generation==t.generation&&request==t.request;}
    static constexpr bool child_running(DWORD waitResult){return waitResult==WAIT_TIMEOUT;}
    // View state only: polling still owns finished-child closure and fence reset.
    static constexpr wchar_t const* unavailable_child_phase(bool confirmed,DWORD waitResult){
        if(waitResult==WAIT_OBJECT_0)return L"disconnected";
        if(!confirmed||!child_running(waitResult))return L"connecting";
        return nullptr;
    }
};
static_assert(std::wstring_view(CapacityRequestFence::unavailable_child_phase(true,WAIT_OBJECT_0))==L"disconnected");
static_assert(std::wstring_view(CapacityRequestFence::unavailable_child_phase(false,WAIT_OBJECT_0))==L"disconnected");
static_assert(std::wstring_view(CapacityRequestFence::unavailable_child_phase(false,WAIT_TIMEOUT))==L"connecting");
static_assert(std::wstring_view(CapacityRequestFence::unavailable_child_phase(true,WAIT_FAILED))==L"connecting");
static_assert(std::wstring_view(CapacityRequestFence::unavailable_child_phase(false,WAIT_FAILED))==L"connecting");
static_assert(CapacityRequestFence::unavailable_child_phase(true,WAIT_TIMEOUT)==nullptr);
struct CapacityPathStamp{
    uint64_t volume=0,file=0,size=0,writeTime=0;
    bool operator==(CapacityPathStamp const&)const=default;
};
std::optional<CapacityPathStamp> capacity_path_stamp(std::wstring const& path,bool directory){
    if(path.empty())return std::nullopt;
    auto h=CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                       nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(h==INVALID_HANDLE_VALUE)return std::nullopt;
    BY_HANDLE_FILE_INFORMATION i{};bool ok=!!GetFileInformationByHandle(h,&i);CloseHandle(h);
    if(!ok||((i.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory||(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return std::nullopt;
    CapacityPathStamp stamp{i.dwVolumeSerialNumber,(uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow,0,0};
    if(!directory){stamp.size=(uint64_t(i.nFileSizeHigh)<<32)|i.nFileSizeLow;stamp.writeTime=(uint64_t(i.ftLastWriteTime.dwHighDateTime)<<32)|i.ftLastWriteTime.dwLowDateTime;}
    return stamp;
}
struct CapacityConnection{
    enum class Kind{Pending,WorkspaceVolume,DestinationVolume,Unsupported,WpsUnverified,SftpVolume};
    Kind kind=Kind::Pending;
    std::wstring root,config,backend;
    std::optional<CapacityPathStamp> rootStamp,configStamp;
    bool stable()const{
        if(kind==Kind::SftpVolume)return !config.empty()&&configStamp&&capacity_path_stamp(config,false)==configStamp;
        if(!rootStamp||capacity_path_stamp(root,true)!=rootStamp)return false;
        return config.empty()||(configStamp&&capacity_path_stamp(config,false)==configStamp);
    }
};
constexpr wchar_t const* confirmed_local_capacity_label(CapacityConnection::Kind kind,bool confirmed,bool chinese){
    if(!confirmed)return nullptr;
    if(kind==CapacityConnection::Kind::DestinationVolume)return chinese?L"目标本机卷":L"Destination disk";
    if(kind==CapacityConnection::Kind::WorkspaceVolume)return chinese?L"工作区本机卷":L"Workspace disk";
    return nullptr;
}
static_assert(std::wstring_view(confirmed_local_capacity_label(CapacityConnection::Kind::DestinationVolume,true,false))==L"Destination disk");
static_assert(std::wstring_view(confirmed_local_capacity_label(CapacityConnection::Kind::WorkspaceVolume,true,false))==L"Workspace disk");
static_assert(confirmed_local_capacity_label(CapacityConnection::Kind::DestinationVolume,false,false)==nullptr);
static_assert(confirmed_local_capacity_label(CapacityConnection::Kind::WpsUnverified,true,false)==nullptr);
constexpr wchar_t const* confirmed_unknown_capacity_label(CapacityConnection::Kind kind,bool confirmed,std::wstring_view state,bool chinese){
    if(!confirmed||(state!=L"unknown"&&state!=L"unsupported"))return nullptr;
    if(kind==CapacityConnection::Kind::WpsUnverified)return chinese?L"WPS 365 配额未核实":L"WPS 365 quota not verified";
    if(kind==CapacityConnection::Kind::SftpVolume)return chinese?L"SFTP 卷容量不可用":L"SFTP volume capacity unavailable";
    if(kind==CapacityConnection::Kind::Unsupported&&state==L"unsupported")return chinese?L"远端配额不可用":L"Remote quota unavailable";
    return nullptr;
}
static_assert(std::wstring_view(confirmed_unknown_capacity_label(CapacityConnection::Kind::WpsUnverified,true,L"unknown",false))==L"WPS 365 quota not verified");
static_assert(std::wstring_view(confirmed_unknown_capacity_label(CapacityConnection::Kind::WpsUnverified,true,L"unsupported",true))==L"WPS 365 配额未核实");
static_assert(std::wstring_view(confirmed_unknown_capacity_label(CapacityConnection::Kind::Unsupported,true,L"unsupported",false))==L"Remote quota unavailable");
static_assert(std::wstring_view(confirmed_unknown_capacity_label(CapacityConnection::Kind::Unsupported,true,L"unsupported",true))==L"远端配额不可用");
static_assert(confirmed_unknown_capacity_label(CapacityConnection::Kind::WpsUnverified,false,L"unknown",false)==nullptr);
static_assert(confirmed_unknown_capacity_label(CapacityConnection::Kind::Unsupported,true,L"unknown",false)==nullptr);
static_assert(confirmed_unknown_capacity_label(CapacityConnection::Kind::WorkspaceVolume,true,L"unknown",false)==nullptr);
static_assert(confirmed_unknown_capacity_label(CapacityConnection::Kind::WpsUnverified,true,L"error",false)==nullptr);
CapacityConnection capture_capacity_connection(int mode,std::wstring const& workspace,std::wstring const& config){
    CapacityConnection c;
    try{
        if(mode==3){c.kind=CapacityConnection::Kind::WpsUnverified;c.backend=L"wps";return c;}
        if(mode==0||mode==2){
            c.root=workspace;c.rootStamp=capacity_path_stamp(c.root,true);
            if(c.rootStamp)c.kind=CapacityConnection::Kind::WorkspaceVolume;
            return c;
        }
        if(mode!=1||!fs::path(config).is_absolute())return c;
        c.config=fs::canonical(fs::path(config)).wstring();c.configStamp=capacity_path_stamp(c.config,false);
        if(!c.configStamp)return CapacityConnection{};
        auto json=read_storage_json(fs::path(c.config));
        auto backend=std::wstring(json.GetNamedString(L"backend"));
        if(capacity_path_stamp(c.config,false)!=c.configStamp)return CapacityConnection{};
        if(backend==L"sftp"){c.kind=CapacityConnection::Kind::SftpVolume;c.backend=backend;return c;}
        if(backend==L"s3"||backend==L"webdav"||backend==L"ftp"||backend==L"ftps"){
            c.kind=CapacityConnection::Kind::Unsupported;c.backend=backend;return c;
        }
        if(backend!=L"local")return CapacityConnection{};
        auto options=storage_map(json,L"options");
        auto it=options.find(L"root");if(it==options.end()||!fs::path(it->second).is_absolute())return CapacityConnection{};
        auto destination=fs::canonical(fs::path(it->second));
        if(fs::is_directory(destination/L"files"))destination=fs::canonical(destination/L"files");
        c.root=destination.wstring();c.rootStamp=capacity_path_stamp(c.root,true);
        if(c.rootStamp){c.kind=CapacityConnection::Kind::DestinationVolume;c.backend=L"local";}
        return c;
    }catch(...){return CapacityConnection{};}
}
// Binary IPC first (no JSON), then the unchanged CLI JSON fallback.  Both
// paths populate the same ShellSelection struct.
ShellSelection lookup_shell_selection(std::wstring const& path){
    ShellSelection selection;
    if(desktop_ipc::shell_lookup(path,selection))return selection;
    desktop_ipc::record_fallback();
    auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(run_agent(L"shell-lookup --path "+quote(path))));
    auto workspace=result.GetNamedObject(L"workspace");
    selection.valid=true;
    selection.profile=json_string(workspace,L"profile");selection.root=json_string(workspace,L"root");selection.state=json_string(workspace,L"state");selection.mode=json_string(workspace,L"mode");
    selection.cloud=json_bool(workspace,L"cloud",false);selection.rootId=json_string(workspace,L"root_id");selection.stateId=json_string(workspace,L"state_id");
    selection.relative=json_string(result,L"relative");selection.excluded=json_bool(result,L"excluded",false);selection.repositoryPath=json_string(result,L"repository_path");
    return selection;
}
// ---- WPS cloud media preview helpers (loopback HTTP, no file content) -----
using ::cloudsync_desktop_cloud_http::cloud_http_get;
std::string utf8_bytes(std::wstring const& value){
    if(value.empty())return {};
    int n=WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
    if(n<=0)throw std::runtime_error("Cannot encode text as UTF-8");
    std::string out(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),n,nullptr,nullptr);
    return out;
}
std::string url_encode(std::wstring const& value){
    auto bytes=utf8_bytes(value);std::string out;out.reserve(bytes.size()*3);
    static constexpr char hex[]="0123456789ABCDEF";
    for(unsigned char c:bytes){
        if((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c=='~')out.push_back(static_cast<char>(c));
        else{out.push_back('%');out.push_back(hex[c>>4]);out.push_back(hex[c&15]);}
    }
    return out;
}
std::string json_escape_utf8(std::wstring const& value){
    auto bytes=utf8_bytes(value);std::string out;out.reserve(bytes.size()+8);
    static constexpr char hex[]="0123456789abcdef";
    for(unsigned char c:bytes){
        if(c=='"'||c=='\\'){out.push_back('\\');out.push_back(static_cast<char>(c));}
        else if(c=='\b')out+="\\b";else if(c=='\f')out+="\\f";else if(c=='\n')out+="\\n";else if(c=='\r')out+="\\r";else if(c=='\t')out+="\\t";
        else if(c<0x20){out+="\\u00";out.push_back(hex[c>>4]);out.push_back(hex[c&15]);}
        else out.push_back(static_cast<char>(c));
    }
    return out;
}
bool json_raw_field(std::string const& object,std::string const& key,std::string& value){
    auto needle="\""+key+"\":";
    auto pos=object.find(needle);if(pos==std::string::npos)return false;
    pos+=needle.size();while(pos<object.size()&&(object[pos]==' '||object[pos]=='\t'||object[pos]=='\r'||object[pos]=='\n'))++pos;
    if(pos>=object.size())return false;
    if(object[pos]=='"'){
        ++pos;std::string out;
        while(pos<object.size()&&object[pos]!='"'){
            if(object[pos]=='\\'&&pos+1<object.size()){
                char c=object[pos+1];
                if(c=='"'||c=='\\'||c=='/'){out.push_back(c);pos+=2;continue;}
                if(c=='n'){out.push_back('\n');pos+=2;continue;}
                if(c=='t'){out.push_back('\t');pos+=2;continue;}
                if(c=='r'){out.push_back('\r');pos+=2;continue;}
                if(c=='u'&&pos+5<object.size()){unsigned code=0;try{code=std::stoul(object.substr(pos+2,4),nullptr,16);}catch(...){return false;}if(code<0x80)out.push_back(static_cast<char>(code));pos+=6;continue;}
            }
            out.push_back(object[pos++]);
        }
        if(pos>=object.size()||object[pos]!='"')return false;value=std::move(out);return true;
    }
    auto start=pos;
    while(pos<object.size()&&(std::isdigit(static_cast<unsigned char>(object[pos]))||object[pos]=='-'||object[pos]=='.'||object[pos]=='e'||object[pos]=='E'||object[pos]=='+'))++pos;
    if(pos==start)return false;value=object.substr(start,pos-start);return true;
}
bool json_find_snapshot_entry(std::string const& body,std::wstring const& path,std::string& object){
    try{
        std::string key="\""+json_escape_utf8(path)+"\":";
        auto entries=body.find("\"entries\":");if(entries==std::string::npos)return false;
        auto pos=body.find(key,entries+10);if(pos==std::string::npos)return false;
        pos+=key.size();while(pos<body.size()&&(body[pos]==' '||body[pos]=='\t'||body[pos]=='\r'||body[pos]=='\n'))++pos;
        if(pos>=body.size()||body[pos]!='{')return false;
        size_t start=pos,depth=0;bool inString=false;
        for(;pos<body.size();++pos){
            char c=body[pos];
            if(inString){if(c=='\\'){++pos;continue;}if(c=='"')inString=false;continue;}
            if(c=='"'){inString=true;continue;}
            if(c=='{')++depth;
            else if(c=='}'){--depth;if(!depth){if(pos-start>4*1024*1024)return false;object=body.substr(start,pos-start+1);return true;}}
        }
    }catch(...){}
    return false;
}
bool snapshot_entry_name_ci(std::string const& body,std::wstring const& wanted,std::wstring& actual){
    try{
        auto root=Windows::Data::Json::JsonObject::Parse(to_hstring(body));
        if(!root.HasKey(L"entries"))return false;
        for(auto const& item:root.GetNamedObject(L"entries")){
            auto key=std::wstring(item.Key());
            if(same_text_ci(key,wanted)){actual=key;return true;}
        }
    }catch(...){}
    return false;
}
std::wstring normalize_cloud_file_path(std::wstring raw,fs::path const& root){
    raw=trim_copy(raw);if(raw.empty())return {};
    std::replace(raw.begin(),raw.end(),L'\\',L'/');
    bool absolute=(raw.size()>=2&&iswalpha(raw[0])&&raw[1]==L':')||raw.starts_with(L"//")||raw.starts_with(L"/");
    if(absolute){
        std::error_code ec;auto file=fs::canonical(fs::path(raw),ec);
        if(ec||!fs::is_regular_file(file,ec)||ec)throw std::runtime_error("Choose an existing file inside the WPS 365 synchronized folder.");
        auto base=fs::canonical(root,ec);if(ec)throw std::runtime_error("The WPS 365 synchronized folder is unavailable.");
        auto rel=fs::relative(file,base,ec);if(ec||rel.empty())throw std::runtime_error("Choose a file inside the WPS 365 synchronized folder.");
        auto text=rel.generic_wstring();
        if(text==L".."||text.starts_with(L"../"))throw std::runtime_error("Choose a file inside the WPS 365 synchronized folder.");
        return text;
    }
    std::wstring out;size_t start=0;
    while(start<=raw.size()){
        auto slash=raw.find(L'/',start);auto part=raw.substr(start,slash==std::wstring::npos?std::wstring::npos:slash-start);
        if(part==L"."){}
        else if(part.empty()||part==L"..")throw std::runtime_error("Use a relative file path inside the WPS 365 synchronized folder.");
        else{
            for(wchar_t c:part)if(c<0x20||c==L':'||c==L'*'||c==L'?'||c==L'"'||c==L'<'||c==L'>'||c==L'|')throw std::runtime_error("The WPS 365 file path contains an unsupported character.");
            if(!out.empty())out.push_back(L'/');out+=part;
        }
        if(slash==std::wstring::npos)break;start=slash+1;
    }
    return out;
}
// Shared pure policy resolver matches the actual Desktop child default.
using ::cloudsync_desktop_thumbnail_policy::wps_policy_from_options;
std::wstring wps_thumbnail_policy(std::wstring const& config){
    try{
        auto json=read_storage_json(fs::path(config));
        if(json.GetNamedString(L"backend")!=L"wps")return L"unknown";
        if(!json.HasKey(L"options"))return wps_policy_from_options(L"",L"");
        auto options=json.GetNamedObject(L"options");
        auto value=[&](const wchar_t* name){return options.HasKey(name)?std::wstring(options.GetNamedString(name)):std::wstring{};};
        return wps_policy_from_options(value(L"thumbnail_policy"),value(L"cloud_thumbnail_preferred"));
    }catch(...){return L"unknown";}
}
std::wstring wps_reported_thumbnail_policy(std::string const& line){
    const std::string prefix="WPS cloud media enabled: thumbnail_policy=";
    if(!line.starts_with(prefix))return {};
    auto end=line.find(" (storage config ",prefix.size());
    if(end==std::string::npos)return {};
    auto value=line.substr(prefix.size(),end-prefix.size());
    if(value=="local")return L"local";
    if(value=="cloud_first")return L"cloud_first";
    if(value=="local_first")return L"local_first";
    return {};
}
std::wstring wps_thumbnail_policy_label(std::wstring const& policy){
    if(policy==L"local")return ui::tr(L"Local thumbnails only");
    if(policy==L"cloud_first")return ui::tr(L"Cloud thumbnails first");
    if(policy==L"local_first")return ui::tr(L"Local thumbnails first");
    if(policy==L"invalid")return ui::tr(L"Invalid thumbnail policy");
    return ui::tr(L"Thumbnail policy not confirmed");
}
std::wstring generate_cloud_media_token(){
    unsigned char bytes[32]{};
    if(BCryptGenRandom(nullptr,bytes,sizeof bytes,BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0)throw std::runtime_error("Cannot generate a secure cloud media access token");
    static constexpr wchar_t hex[]=L"0123456789abcdef";std::wstring token;token.reserve(sizeof(bytes)*2);
    for(auto b:bytes){token.push_back(hex[b>>4]);token.push_back(hex[b&15]);}
    SecureZeroMemory(bytes,sizeof bytes);return token;
}
std::wstring load_or_create_cloud_media_token(){
    auto saved=load_secret(L"CloudMediaToken");
    bool strong=saved.size()>=64;
    if(strong)for(wchar_t c:saved)if(!iswxdigit(c)){strong=false;break;}
    if(strong)return saved;
    SecureZeroMemory(saved.data(),saved.size()*sizeof(wchar_t));
    auto token=generate_cloud_media_token();save_secret(token,L"CloudMediaToken");return token;
}
bool parse_cloud_listening_endpoint(std::string const& raw,std::wstring& endpoint,unsigned short& port){
    const std::string marker="CloudSync listening on 127.0.0.1:";
    auto pos=raw.find(marker);if(pos==std::string::npos)return false;
    pos+=marker.size();size_t end=pos;while(end<raw.size()&&std::isdigit(static_cast<unsigned char>(raw[end])))++end;
    if(end==pos||end-pos>5)return false;
    auto value=std::stoul(raw.substr(pos,end-pos));if(value<1||value>65535)return false;
    port=static_cast<unsigned short>(value);endpoint=L"http://127.0.0.1:"+std::to_wstring(value);return true;
}
std::vector<std::pair<std::wstring,std::wstring>> format_cloud_properties(Windows::Data::Json::JsonObject const& root){
    std::vector<std::pair<std::wstring,std::wstring>> rows;
    auto add=[&](std::wstring label,std::wstring value){if(!value.empty())rows.emplace_back(std::move(label),std::move(value));};
    add(ui::tr(L"Name"),json_string(root,L"name"));
    auto kind=json_string(root,L"kind");uint64_t size=0,version=0,modified=0;
    if(json_uint(root,L"size",size)){
        std::wstring text;
        if(kind==L"file")text=ui::tr(L"File");else if(kind==L"dir")text=ui::tr(L"Folder");else if(!kind.empty())text=kind;
        if(!text.empty())text+=L" · ";text+=size_text(size);add(ui::tr(L"Size"),text);
    }
    if(json_uint(root,L"version",version))add(ui::tr(L"Version"),std::to_wstring(version));
    if(json_uint(root,L"modified_at",modified)&&modified>0)add(ui::tr(L"Modified"),time_text(modified));
    add(ui::tr(L"Owner"),capped_text(json_string(root,L"owner"),200));
    if(root.HasKey(L"group")){try{add(ui::tr(L"Space"),capped_text(json_string(root.GetNamedObject(L"group"),L"name"),200));}catch(...){}}
    if(root.HasKey(L"storage")){
        try{
            auto zone=root.GetNamedObject(L"storage");auto vendor=json_string(zone,L"vendor"),region=json_string(zone,L"region"),bucket=json_string(zone,L"bucket");
            std::wstring text=vendor;if(!region.empty())text+=(text.empty()?L"":L" · ")+region;if(!bucket.empty())text+=(text.empty()?L"":L" · ")+bucket;
            add(ui::tr(L"Cloud storage"),text);
        }catch(...){}
    }
    add(ui::tr(L"Link"),capped_text(json_string(root,L"link_url"),300));
    if(root.HasKey(L"user_acl")){
        try{
            std::wstring flags;
            for(auto const& item:root.GetNamedObject(L"user_acl")){
                if(item.Value().ValueType()!=Windows::Data::Json::JsonValueType::Boolean||!item.Value().GetBoolean())continue;
                auto key=std::wstring(item.Key());std::wstring label=key;
                if(key==L"read")label=ui::tr(L"Read");else if(key==L"download")label=ui::tr(L"Download");else if(key==L"print")label=ui::tr(L"Print");else if(key==L"modify")label=ui::tr(L"Modify");else if(key==L"rename")label=ui::tr(L"Rename");else if(key==L"delete")label=ui::tr(L"Delete");
                if(!flags.empty())flags+=L", ";flags+=label;
            }
            add(ui::tr(L"Permissions"),flags);
        }catch(...){}
    }
    if(root.HasKey(L"attributes")){try{auto attrs=root.GetNamedObject(L"attributes");add(ui::tr(L"Cloud attributes"),std::to_wstring(attrs.Size())+ui::tr(L" metadata fields"));}catch(...){}}
    return rows;
}
std::wstring mounted_drive_type_label(MountInfo const& m){
    if(m.networkMode||m.driveType==DRIVE_REMOTE)return ui::tr(L"Network drive");
    return ui::tr(L"Local disk");
}
int mount_cache_mode_index(std::wstring const& mode){
    if(mode==L"off")return 1;if(mode==L"minimal")return 2;if(mode==L"writes")return 3;if(mode==L"full")return 4;return 0;
}
wchar_t const* mount_cache_mode_key(int index){
    switch(index){case 1:return L"off";case 2:return L"minimal";case 3:return L"writes";case 4:return L"full";default:return L"auto";}
}
bool valid_cache_size(std::wstring const& raw){
    auto v=trim_copy(raw);
    if(v.empty()||same_text_ci(v,L"auto")||same_text_ci(v,L"off"))return true;
    bool digit=false;size_t i=0;
    for(;i<v.size();++i){auto c=v[i];if(c>=L'0'&&c<=L'9'){digit=true;continue;}if(c==L'.'&&digit)continue;break;}
    if(!digit)return false;
    auto suffix=lower_copy(v.substr(i));
    return suffix.empty()||suffix==L"b"||suffix==L"k"||suffix==L"kb"||suffix==L"ki"||suffix==L"kib"||suffix==L"m"||suffix==L"mb"||suffix==L"mi"||suffix==L"mib"||
        suffix==L"g"||suffix==L"gb"||suffix==L"gi"||suffix==L"gib"||suffix==L"t"||suffix==L"tb"||suffix==L"ti"||suffix==L"tib";
}
std::wstring normalize_mount_point(std::wstring raw){
    raw=trim_copy(raw);
    if(raw.size()>=2&&iswalpha(raw[0])&&raw[1]==L':'){
        raw[0]=static_cast<wchar_t>(towupper(raw[0]));
        if(raw.size()==2||(raw.size()==3&&raw[2]==L'\\'))return raw.substr(0,2);
    }
    while(raw.size()>3&&(raw.back()==L'\\'||raw.back()==L'/'))raw.pop_back();
    return raw;
}
std::wstring next_free_drive_letter(){
    DWORD mask=GetLogicalDrives();
    for(wchar_t letter=L'Z';letter>=L'D';--letter){
        auto bit=1u<<(letter-L'A');
        if(!(mask&bit))return std::wstring(1,letter)+L":";
    }
    return {};
}
// Shell "Open CloudSync" from a mounted drive needs the owning workspace
// profile. Remember which profile mounted each point (best effort; the Shell
// extension also infers it from the mount's remote/root when this is absent).
void save_mount_owner(std::wstring const& point,std::wstring const& profile){
    auto keyPath=baseSettings+L"\\MountOwners";
    HKEY key{};
    if(RegCreateKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)==ERROR_SUCCESS){
        RegSetValueExW(key,point.c_str(),0,REG_SZ,reinterpret_cast<const BYTE*>(profile.c_str()),static_cast<DWORD>((profile.size()+1)*sizeof(wchar_t)));
        RegCloseKey(key);
    }
}
void clear_mount_owner(std::wstring const& point){
    auto keyPath=baseSettings+L"\\MountOwners";
    HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,KEY_SET_VALUE,&key)==ERROR_SUCCESS){
        RegDeleteValueW(key,point.c_str());RegCloseKey(key);
    }
}
bool is_drive_root_point(std::wstring const& point){return point.size()==2&&iswalpha(point[0])&&point[1]==L':';}
bool path_within_point(std::wstring const& rawPath,std::wstring const& rawPoint){
    auto p=rawPath;for(auto& c:p)if(c==L'/')c=L'\\';
    if(p.starts_with(L"\\\\?\\"))p=p.substr(4);
    while(p.size()>3&&p.back()==L'\\')p.pop_back();
    auto point=normalize_mount_point(rawPoint);if(point.empty())return false;
    if(is_drive_root_point(point)){
        if(p.size()<2||towupper(p[0])!=point[0]||p[1]!=L':')return false;
        return p.size()==2||p[2]==L'\\';
    }
    while(point.size()>3&&point.back()==L'\\')point.pop_back();
    if(p.size()<point.size())return false;
    if(CompareStringOrdinal(p.data(),static_cast<int>(point.size()),point.data(),static_cast<int>(point.size()),TRUE)!=CSTR_EQUAL)return false;
    return p.size()==point.size()||p[point.size()]==L'\\';
}
}

struct App:ApplicationT<App,Markup::IXamlMetadataProvider>{
    App(){
        ResourceManagerRequested([](auto&&,ResourceManagerRequestedEventArgs const& args){
            auto module=GetModuleHandleW(L"Microsoft.UI.Xaml.dll");
            if(!module)module=LoadLibraryW(L"Microsoft.UI.Xaml.dll");
            if(!module)throw_last_error();
            wchar_t path[32768]{};
            auto n=GetModuleFileNameW(module,path,32768);
            if(!n||n>=32768)throw std::runtime_error("Cannot locate WinUI framework directory");
            auto pri=fs::path(std::wstring(path,n)).parent_path()/L"resources.pri";
            if(!fs::exists(pri))throw std::runtime_error("Windows App Runtime resources.pri is missing");
            trace("WinUI resource index: "+to_string(hstring(pri.wstring())));
            args.CustomResourceManager(Microsoft::Windows::ApplicationModel::Resources::ResourceManager(hstring(pri.wstring())));
        });
    }
    Microsoft::UI::Xaml::XamlTypeInfo::XamlControlsXamlMetaDataProvider metadata;
    Markup::IXamlType GetXamlType(Windows::UI::Xaml::Interop::TypeName const& type){return metadata.GetXamlType(type);}
    Markup::IXamlType GetXamlType(hstring const& name){return metadata.GetXamlType(name);}
    com_array<Markup::XmlnsDefinition> GetXmlnsDefinitions(){return metadata.GetXmlnsDefinitions();}

    Window settings{nullptr},panel{nullptr};
    TextBox server{nullptr},root{nullptr},state{nullptr},activity{nullptr},interval{nullptr},parallelism{nullptr};
    PasswordBox token{nullptr},repositoryPassword{nullptr};
    ComboBox storageMode{nullptr};TextBox storageConfig{nullptr},repositoryLabel{nullptr},remoteCheck{nullptr};
    Button configureStorage{nullptr},testStorage{nullptr},importStorage{nullptr};TextBlock storageSummary{nullptr},storageTestNote{nullptr};
    ContentControl providerRecycleContent{nullptr};provider_recycle::Storage providerRecycleStorage=provider_recycle::Storage::unknown;
    UIElement storageCard{nullptr},wpsCard{nullptr};Button wpsConfigure{nullptr},wpsTestStorage{nullptr};TextBlock wpsSummary{nullptr},wpsCloudSummary{nullptr},wpsDeletionSummary{nullptr},wpsTestNote{nullptr},wpsConnectionHint{nullptr};
    TextBox wpsConfigPath{nullptr};
    std::shared_ptr<wps_ui::WpsSetup> wpsSetup;
    std::shared_ptr<setup_ui::WizardUi> setupWizard;
    setup_ui::Initial wizardOriginal;
    HANDLE directPendingFirstChild=nullptr;
    HANDLE firstWizardRetryHoldChild=nullptr;
    bool directPendingFullPass=false;
    std::wstring directPendingFirstUseId;
    bool wizardActive=false,wizardWpsDefaults=false;
    std::wstring wizardReturnWorkspace;
    std::wstring wpsPolling=L"60";
    ProgressRing storageProgress{nullptr};
    // OneDrive-style storage capacity and Cloud drive (WinFsp mount) state.
    struct CapacityView{TextBlock summary{nullptr},detail{nullptr},source{nullptr},status{nullptr};ProgressBar bar{nullptr};Button refresh{nullptr};ProgressRing progress{nullptr};bool compact=false;};
    CapacityView capacitySettings,capacityPanel;
    TextBox mountPoint{nullptr},mountCacheSize{nullptr},mountCacheDir{nullptr};
    ComboBox mountCacheMode{nullptr};
    ToggleSwitch mountReadOnly{nullptr},mountNetwork{nullptr};
    TextBlock mountStatusText{nullptr},mountStatusDetail{nullptr},mountSourceText{nullptr},mountHint{nullptr};
    Button mountButton{nullptr},unmountButton{nullptr},mountRefreshButton{nullptr},mountNextLetter{nullptr};
    ProgressRing mountProgress{nullptr};
    UIElement mountCard{nullptr};Expander mountAccessExpander{nullptr};
    std::vector<MountInfo> mountList,staleMountList;
    bool mountStatusAvailable=false,mountBusy=false,mountStatusBusy=false,capacityBusy=false;
    uint64_t nextMountPoll=0,nextCapacityPoll=0;
    std::wstring mountStatusError;
    CapacityInfo capacity;
    CapacityRequestFence capacityFence;
    CapacityConnection capacityConnection;
    bool capacityConnectionConfirmed=false;sftp_status::VolumeSnapshot sftpVolumeSnapshot;
    // WPS cloud preview: authenticated loopback cloud-media server + panel.
    struct CloudPreviewView{
        UIElement card{nullptr};TextBox path{nullptr};TextBlock server{nullptr},status{nullptr},source{nullptr},note{nullptr},propertiesTitle{nullptr},details{nullptr};
        Image image{nullptr};Border imageFrame{nullptr};ProgressRing progress{nullptr};Button browseFile{nullptr},useRecent{nullptr},load{nullptr};
    };
    CloudPreviewView cloudPreview;UIElement previewCapabilityCard{nullptr};TextBlock previewCapabilityNote{nullptr};
    struct CloudPreviewResult{
        std::wstring path,error,thumbnailSource,thumbnailNote,propertiesError;
        bool thumbnailOk=false,propertiesOk=false,thumbnailDecodePending=false;
        std::string thumbnail;
        std::vector<std::pair<std::wstring,std::wstring>> properties;
        // A complete response is not evidence of a decoded bitmap. Keep the
        // selected path and independently loaded properties, but never display
        // a successful thumbnail source after the presentation failed.
        void begin_thumbnail_decode(){thumbnailDecodePending=thumbnailOk&&!thumbnail.empty();}
        void thumbnail_decode_succeeded(){thumbnailDecodePending=false;}
        void thumbnail_decode_failed(std::wstring note){
            thumbnailDecodePending=false;thumbnailOk=false;thumbnailSource.clear();thumbnail.clear();thumbnailNote=std::move(note);
        }
    };
    CloudPreviewResult cloudPreviewResult;
    std::wstring cloudPreviewPath;
    int cloudPreviewRequest=0,cloudPreviewBusyRequest=0;
    bool cloudPreviewBusy=false,cloudPreviewAuto=false;
    HANDLE cloudServer=nullptr,cloudServerPipe=nullptr;
    std::string cloudServerPending;
    std::wstring cloudServerEndpoint,cloudServerError,cloudServerPolicy,cloudMediaToken,activeConfig;
    unsigned short cloudServerPort=0;
    bool cloudServerReady=false,cloudServerStopping=false,cloudMediaAutoAttempted=false;
    uint64_t cloudServerStartedAt=0,cloudServerStopAt=0;
    int settingsStatusKind=0; std::wstring settingsOperationMessage,wpsPassMessage;
    bool storageEditorOpen=false,storageTestBusy=false;
    ToggleSwitch initializeDirect{nullptr},checkMtime{nullptr},deleteRemote{nullptr};TextBlock directDeleteNote{nullptr};bool historyOpen=false,nativeCloudPreference=true;
    ToggleSwitch cloud{nullptr},remember{nullptr},autostart{nullptr},notifyError{nullptr},notifyComplete{nullptr},automaticUpdates{nullptr};
    ComboBox transport{nullptr},pauseHydrationPicker{nullptr};
    StackPanel pauseHydrationRow{nullptr};Button pauseHydrationSave{nullptr};TextBlock pauseHydrationHint{nullptr},panelHydrationState{nullptr};
    std::optional<bool> pauseHydrationCapability;std::optional<PauseHydrationActual> pauseHydrationActual;bool pauseHydrationProbeBusy=false;std::wstring savedPauseHydration=L"allow";
    ComboBox languagePicker{nullptr};
    UIElement syncWelcomeCard{nullptr},syncOverviewCard{nullptr};StackPanel syncConfiguredContent{nullptr};TextBlock syncPageState{nullptr},syncPageDetail{nullptr};Button syncPageNow{nullptr},syncPagePause{nullptr},syncPageFolder{nullptr};
    bool notificationSaving=false,notifyErrorSaved=true,notifyCompleteSaved=false;
    ListBox workspaceList{nullptr};Expander workspaceAddExpander{nullptr},workspaceDetailsExpander{nullptr};TextBlock workspaceCurrentStatus{nullptr},workspaceCurrentMode{nullptr};
    int connectedWorkspaceMode=-1,savedWorkspaceMode=0;bool savedWorkspaceConfigured=false,workspaceConnectGuided=false,workspaceConnectReady=false;
    #ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
    std::wstring testWorkspaceLaunchIntent;uint64_t testWorkspaceLaunchCount=0;
#endif
    bool rebuilding=false;
    Window wpsLoginWindow{nullptr};
    WebView2 wpsLoginView{nullptr};
    TextBlock wpsLoginStatus{nullptr};
    Button wpsLoginUse{nullptr},wpsLoginCancel{nullptr};
    ProgressRing wpsLoginProgress{nullptr};
    Microsoft::UI::Dispatching::DispatcherQueueTimer wpsLoginTimer{nullptr};
    bool wpsLoginOpen=false,wpsLoginSessionDetected=false,wpsLoginChecking=false,wpsLoginCapturing=false,wpsLoginCoreReady=false,wpsLoginTimedOut=false;
    uint64_t wpsLoginGeneration=0;std::chrono::steady_clock::time_point wpsLoginActivityStarted{};
    Button gearButton{nullptr};MenuFlyout settingsMenu{nullptr},pauseOptions{nullptr};
    MenuFlyoutItem pauseCommand{nullptr},resumeItem{nullptr},firstPauseItem{nullptr},panelSyncCommand{nullptr}; Button panelSyncButton{nullptr},panelPauseButton{nullptr},settingsPauseButton{nullptr}; TextBlock panelSyncLabel{nullptr},panelPauseLabel{nullptr}; FontIcon panelPauseIcon{nullptr};
    enum class PauseTransition{Idle,Pausing,Resuming};PauseTransition pauseTransition=PauseTransition::Idle;
    bool openingPause=false;
    Button connect{nullptr},disconnect{nullptr},apply{nullptr},detachButton{nullptr},checkUpdateButton{nullptr},installUpdateButton{nullptr};
    ContentDialog smokeRetireDialog{nullptr};
    bool smokeRetireBusyObserved=false;
    Button quitInstance{nullptr},workspaceRetireButton{nullptr},settingsErrorDetails{nullptr};bool workspaceRetireProbeBusy=false,workspaceRetireBusy=false,workspaceRetiredConfirmed=false,workspaceRetirementUncertain=false,workspaceRetirementTerminal=false,workspaceRecoveryAvailable=false,workspaceRecoveryAttempt=false,workspaceCloudRecoveryAvailable=false,freshRecoveryBusy=false;
    UIElement onDemandCard{nullptr},advancedCard{nullptr},detachCard{nullptr};
    TextBlock status{nullptr},detail{nullptr},accountLabel{nullptr},summary{nullptr},settingsStatus{nullptr},settingsSyncStatus{nullptr},panelOperationStatus{nullptr},empty{nullptr},updateStatus{nullptr};
    TextBlock panelWebdavProtocol{nullptr},settingsWebdavProtocol{nullptr};std::wstring webdavActual;bool webdavFallback=false;
    TextBlock panelSftpCapabilities{nullptr},settingsSftpCapabilities{nullptr};std::optional<sftp_status::Actual> sftpActual;
    bool retainedDirectoryNotice=false,retainedDirectoryNoticeReported=false,pendingConflictCopyNotice=false;std::optional<uint64_t> retainedRemoteDirectories;
    HANDLE protectedMissingPassChild=nullptr;bool protectedMissingSummarySeen=false;std::optional<uint64_t> protectedMissingSelectedEntries;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
    uint64_t testRetainedSummaryUpdates=0;
#endif
    FontIcon statusIcon{nullptr};
    ProgressRing progress{nullptr}; ProgressBar panelTransferBar{nullptr},settingsTransferBar{nullptr}; TextBlock panelTransferDetail{nullptr},settingsTransferDetail{nullptr}; ScrollViewer panelBodyScroll{nullptr};
    StackPanel recent{nullptr},panelBodyContent{nullptr},panelFooterContent{nullptr};
    Grid panelHeaderContent{nullptr},panelQuickActions{nullptr};
    ScrollViewer panelFooterScroll{nullptr};
    int panelActionColumns=4;bool panelFitQueued=false;
    ListBox navigation{nullptr};
    ContentControl pageHost{nullptr};
    std::vector<UIElement> pages;
    Microsoft::UI::Dispatching::DispatcherQueueTimer timer{nullptr};
    HANDLE child=nullptr,pipe=nullptr,advisoryPipe=nullptr,job=nullptr,sftpIdentityHoldChild=nullptr,webdavMoveHoldChild=nullptr,wpsDiagnosticChild=nullptr;DWORD currentChildPid=0;bool wpsUnstructuredNotice=false;
    HWND trayWindow=nullptr;
    HICON trayIcon=nullptr;
    com_ptr<ITaskbarList3> taskbarList;
    enum class TransferDirection{Unknown,Upload,Download};
    struct TransferRecord{uint64_t done=0,total=0,reused=0;bool known=false,reuseKnown=false;TransferDirection direction=TransferDirection::Unknown;};
    struct TransferSummary{bool active=false,known=false,zeroTotal=false,reuseKnown=true;uint64_t done=0,total=0,reused=0;};
    std::map<std::wstring,TransferRecord> activeTransfers;
    bool transferOverflow=false;
    native_sync_activity_fallback::Pass nativeSyncActivity;bool panelNativeActivityLabel=false,settingsNativeActivityLabel=false;
    transfer_advisory_v2_receiver::Receiver nativeAdvisoryV2;
    transfer_advisory_v2_fixture::Generation advisoryGeneration{};
    std::string advisoryPending;
    std::optional<bool> nativeAdvisoryV2Capability;
    bool currentChildUsesAdvisoryV2=false,drainingAgentPipes=false,transferRenderDirty=false;
    uint64_t uiTransferRenderCount=0,uiTransferEventCount=0,uiTaskbarCallCount=0,uiAdvisoryV2FrameCount=0;
    TBPFLAG taskbarProgressFlag=TBPF_NOPROGRESS;
    uint64_t taskbarProgressDone=0,taskbarProgressTotal=0;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
    bool testTaskbarIntermediateApplied=false,testTaskbarUnknownApplied=false,testTaskbarCleared=false,testTransferStartZero=false;
    uint64_t testTransferMaxDone=0,testTransferIncreases=0;
#endif
    HICON overlayIcons[state_icon_count]{};
    int overlayIconState=-1;
    UINT taskbarCreated=0;
    bool trayAdded=false,panelVisible=false,settingsVisible=false,quitting=false,restart=false,menuOpen=false,paused=false,wasError=false,wasBusy=false,smoke=false;
    int iconState=-1; int panelStatusState=state_offline,pendingSyncErrorState=state_error; std::wstring panelStatusTitle=L"Not connected",panelStatusDetail=L"Connect to start syncing your files."; bool syncSummaryKnown=false; uint64_t syncSummaryFiles=0,syncSummaryBytes=0;
    wps_startup_ui::State wpsStartup;
    std::wstring directFirstUseFailure;bool directMoveStartupHold=false,pendingMoveReason=false,pendingS3Reason=false;
    enum class TlsStartupFailure{None,UntrustedRoot,HostMismatch};TlsStartupFailure tlsStartupFailure=TlsStartupFailure::None;
    native_cf_first_use_notice::Stage nativeCfFirstUseStage=native_cf_first_use_notice::Stage::None;
    bool updateBusy=false;
    uint64_t nextUpdateCheck=0;
    bool recentDirty=false,activeCloud=false,detaching=false,detachOnly=false,detachSucceeded=false;
    // An unnamed stop pipe exists only for its exact freshly launched WPS child.
    struct StartupStopPipe{
        HANDLE writer=nullptr,child=nullptr;
        fs::path root,state;
        void reset() noexcept {if(writer)CloseHandle(writer);writer=nullptr;child=nullptr;root.clear();state.clear();}
        ~StartupStopPipe(){reset();}
    } wpsStartupStop;
    std::optional<bool> wpsStartupStopPipeCapability;
    bool wpsStartupStopPipeProbeBusy=false;
    bool agentStopPending=false;
    bool connection_transition() const noexcept {
        return agentStopPending||restart||quitting||detaching||detachOnly||detachSucceeded;
    }
    void refresh_connected_actions(){
        const bool enabled=!connection_transition();
        connect.IsEnabled(false);disconnect.IsEnabled(enabled);apply.IsEnabled(enabled);
        detachButton.IsEnabled(enabled&&activeCloud);
    }
    fs::path activeState,activeRoot;
    std::wstring activeEndpoint;
    AgentLineFramer pending;
    std::optional<std::chrono::steady_clock::time_point> exitObserved;
    std::wstring log;
    // Private smoke-only counters: never display raw agent error content.
    bool smokeResumeDiagnosticArmed=false;
    unsigned smokeResumeErrorMask=0,smokeResumeErrorLines=0;
    struct Activity{std::wstring path,action;uint64_t size,time;std::shared_ptr<bool> filenameExpanded=std::make_shared<bool>(false);};
    std::deque<Activity> events;
    std::deque<std::shared_ptr<bool>> renderedRecent;
    std::optional<ElementTheme> renderedRecentTheme;
    static constexpr UINT trayMessage=WM_APP+42,activateMessage=WM_APP+43,shutdownMessage=WM_APP+44;
    static constexpr wchar_t trayClass[]=L"CloudSync.NotificationHost";

    void add_log(std::wstring const& line){
        log+=line+L"\r\n";if(log.size()>24000)log.erase(0,log.size()-18000);
        if(activity)activity.Text(hstring(ui::tr_multiline(log)));
    }
    ElementTheme settings_theme() const{
        if(settings)if(auto root=settings.Content().try_as<FrameworkElement>())return root.ActualTheme();
        return ElementTheme::Light;
    }
    ElementTheme panel_theme() const{
        if(panel)if(auto root=panel.Content().try_as<FrameworkElement>())return root.ActualTheme();
        return ElementTheme::Light;
    }
    void apply_settings_status_style(){
        if(!settingsStatus)return;
        settingsStatus.Opacity(settingsStatusKind==0?.72:1.0);
        if(settingsStatusKind==2)settingsStatus.Foreground(critical_brush(settings_theme()));
        else if(settingsStatusKind==1)settingsStatus.Foreground(success_brush(settings_theme()));
        else if(settingsStatusKind==3)settingsStatus.Foreground(warning_brush(settings_theme()));
        else settingsStatus.ClearValue(TextBlock::ForegroundProperty());
        Automation::AutomationProperties::SetLiveSetting(settingsStatus,settingsStatusKind==2?Automation::Peers::AutomationLiveSetting::Assertive:Automation::Peers::AutomationLiveSetting::Polite);
    }
    void render_settings_sync_status(){
        if(!settingsSyncStatus)return;
        auto shownTitle=ui::tr(panelStatusTitle),shownDetail=capped_text(ui::tr(panelStatusDetail));
        settingsSyncStatus.Text(hstring(shownTitle));
        Automation::AutomationProperties::SetName(settingsSyncStatus,hstring(ui::tr(L"Synchronization status")+L": "+shownTitle));
        Automation::AutomationProperties::SetHelpText(settingsSyncStatus,hstring(shownDetail));
        ToolTipService::SetToolTip(settingsSyncStatus,box_value(hstring(shownDetail)));
        if(panelStatusState==state_permanent_error)settingsSyncStatus.Foreground(critical_brush(settings_theme()));
        else if(panelStatusState==state_conflict||panelStatusState==state_error)settingsSyncStatus.Foreground(warning_brush(settings_theme()));
        else settingsSyncStatus.ClearValue(TextBlock::ForegroundProperty());
    }
    void render_operation_message(){
        auto shown=ui::tr(settingsOperationMessage);
        if(settingsStatus){auto bounded=capped_text(shown);settingsStatus.Text(hstring(settingsStatusKind==2?bounded:shown));settingsStatus.Visibility(shown.empty()?Visibility::Collapsed:Visibility::Visible);Automation::AutomationProperties::SetName(settingsStatus,hstring(bounded));ToolTipService::SetToolTip(settingsStatus,box_value(hstring(bounded)));apply_settings_status_style();} if(settingsErrorDetails)settingsErrorDetails.Visibility(settingsStatusKind==2&&!shown.empty()?Visibility::Visible:Visibility::Collapsed);
        if(panelOperationStatus){auto visible=settingsStatusKind==2&&!shown.empty();auto label=ui::tr(L"Last operation error: ")+capped_text(shown);panelOperationStatus.Text(hstring(label));panelOperationStatus.Visibility(visible?Visibility::Visible:Visibility::Collapsed);panelOperationStatus.Foreground(critical_brush(panel_theme()));ToolTipService::SetToolTip(panelOperationStatus,box_value(hstring(label)));}
    }
    void settings_message(std::wstring const& message,int kind=0){
        settingsOperationMessage=message;settingsStatusKind=kind;render_operation_message();
    }
    // Only the wizard's connected success is scoped to the active child.
    // Keep independent settings errors and newer operation feedback intact.
    void clear_connected_setup_success(){
        if(settingsStatusKind==1&&settingsOperationMessage==L"Setup complete. CloudSync is connected.")
            settings_message(L"",0);
    }
    void settings_failure(std::wstring const& prefix,std::wstring const& detail){
        add_log(prefix+detail);settings_message(ui::tr(prefix)+ui::tr(detail),2);
    }
    cs_notice::Notices notices;
    Expander activityExpander{nullptr};
    void open_activity(){
        if(quitting||!activityExpander)return;
        show_settings(0);activityExpander.IsExpanded(true);
        auto target=winrt::make_weak(activityExpander);
        settings.DispatcherQueue().TryEnqueue([target]{if(auto view=target.get())view.StartBringIntoView();});
    }
    void balloon(std::wstring const& title,std::wstring const& message,DWORD flags,cs_notice::Kind kind=cs_notice::Kind::attention){
        if(smoke||quitting||!trayAdded||(flags==NIIF_INFO?!notifyCompleteSaved:!notifyErrorSaved))return;NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_INFO;n.dwInfoFlags=flags;
        auto shownTitle=ui::tr(title),shownMessage=ui::tr(message);
        if(notices.show(trayWindow,flags==NIIF_INFO?cs_notice::Kind::complete:kind,ui::chinese(),shownTitle,shownMessage))return;
        wcsncpy_s(n.szInfoTitle,shownTitle.c_str(),_TRUNCATE);wcsncpy_s(n.szInfo,shownMessage.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&n);
    }
    static wchar_t const* taskbar_overlay_description(int icon){
        switch(icon){
            case state_synced:return L"CloudSync: Synced";
            case state_syncing:return L"CloudSync: Syncing";
            case state_error:return L"CloudSync: Sync interrupted";
            case state_permanent_error:return L"CloudSync: Action required";
            case state_conflict:return L"CloudSync: Sync conflict";
            case state_paused:return L"CloudSync: Paused";
            default:return L"CloudSync: Offline";
        }
    }
    void ensure_taskbar_list(){
        if(taskbarList)return;
        com_ptr<ITaskbarList3> list;
        check_hresult(CoCreateInstance(CLSID_TaskbarList,nullptr,CLSCTX_INPROC_SERVER,__uuidof(ITaskbarList3),reinterpret_cast<void**>(list.put())));
        check_hresult(list->HrInit());taskbarList=list;
    }
    void record_taskbar_overlay_result(int icon,HRESULT result){overlayIconState=SUCCEEDED(result)?icon:-1;}
    void apply_taskbar_overlay(int icon){
        overlayIconState=-1;
        if(icon<0||icon>=state_icon_count)icon=state_offline;
        if(!settings)return;
        try{
            ensure_taskbar_list();
            if(!taskbarList)return;
            if(!overlayIcons[icon])overlayIcons[icon]=make_overlay_icon(icon);
            if(overlayIcons[icon]){
                auto description=icon==state_conflict&&panelStatusTitle==L"Synchronization complete with retained folders"?std::wstring(ui::chinese()?L"CloudSync：":L"CloudSync: ")+ui::tr(panelStatusTitle):ui::tr(std::wstring(taskbar_overlay_description(icon)));
                record_taskbar_overlay_result(icon,taskbarList->SetOverlayIcon(hwnd(settings),overlayIcons[icon],description.c_str()));
                // Applied state records only successful HRESULT above.
            }
        }catch(...){}
    }
    TransferSummary current_transfer_progress(std::optional<TransferDirection> direction=std::nullopt) const{
        TransferSummary result;result.active=transferOverflow&&(!direction||*direction==TransferDirection::Unknown);result.known=!transferOverflow;
        for(auto const& [path,transfer]:activeTransfers){
            if(direction&&*direction!=transfer.direction)continue;
            result.active=true;
            if(!transfer.known||~uint64_t{0}-result.done<transfer.done||~uint64_t{0}-result.total<transfer.total){result.known=false;continue;}
            result.done+=transfer.done;result.total+=transfer.total;
            result.reuseKnown=result.reuseKnown&&transfer.reuseKnown;
            if(result.reuseKnown)result.reused+=transfer.reused; // each contribution is bounded by done
        }
        result.zeroTotal=result.active&&result.known&&result.total==0;
        if(!result.active||result.total==0)result.known=false;
        return result;
    }
    bool native_activity_visible(bool measured) const noexcept {
        return nativeSyncActivity.visible(reinterpret_cast<std::uintptr_t>(child),connectedWorkspaceMode==0,
            child&&wasBusy&&panelStatusState==state_syncing&&!paused&&pauseTransition==PauseTransition::Idle&&
            !detaching&&!quitting&&!restart&&panelStatusTitle!=L"Disconnecting",measured)&&
            !exitObserved&&WaitForSingleObject(child,0)==WAIT_TIMEOUT;
    }
    static char const* taskbar_flag_name(TBPFLAG flag) noexcept{
        switch(flag){
            case TBPF_INDETERMINATE:return "INDETERMINATE";
            case TBPF_NORMAL:return "NORMAL";
            case TBPF_ERROR:return "ERROR";
            case TBPF_PAUSED:return "PAUSED";
            default:return "NOPROGRESS";
        }
    }
    static char const* f1_status_key(std::wstring const& title) noexcept{
        if(title==L"Synchronization complete")return "synced";
        if(title==L"Synchronization complete with conflict copies")return "synced-conflict";
        if(title==L"Synchronization complete with retained folders")return "synced-retained";
        if(title==L"Syncing files")return "syncing";
        if(title==L"Connecting")return "connecting";
        if(title==L"Pausing synchronization")return "pausing";
        if(title==L"Syncing is paused")return "paused";
        if(title==L"Syncing is interrupted")return "interrupted";
        if(title==L"Synchronization needs attention"||title==L"CloudSync needs attention"||title==L"Attention required")return "needs-attention";
        if(title==L"Files are available locally")return "detached-local";
        if(title==L"Not connected")return "offline";
        return "other";
    }
    void emit_f1_metrics_trace(char const* stage,std::optional<DWORD> pidOverride=std::nullopt,std::optional<DWORD> exitCode=std::nullopt) noexcept{
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRACE",nullptr,0)==0)return;
        try{
            const auto tsMs=std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            const auto summary=current_transfer_progress();
            const bool syncBarVis=settingsTransferBar&&settingsTransferBar.Visibility()==Visibility::Visible;
            const bool panelBarVis=panelTransferBar&&panelTransferBar.Visibility()==Visibility::Visible;
            const DWORD pid=pidOverride.value_or(currentChildPid);
            const std::string exitText=exitCode?std::to_string(*exitCode):std::string("running");
            trace(std::string("f1-metrics(")+stage+"): events="+std::to_string(uiTransferEventCount)+
                " renders="+std::to_string(uiTransferRenderCount)+
                " taskbar="+std::to_string(uiTaskbarCallCount)+
                " v2_frames="+std::to_string(uiAdvisoryV2FrameCount)+
                " ts_ms="+std::to_string(tsMs)+
                " child_pid="+std::to_string(pid)+
                " exit_code="+exitText+
                " status_state="+std::to_string(panelStatusState)+
                " status_key="+f1_status_key(panelStatusTitle)+
                " sync_bar_visible="+(syncBarVis?"1":"0")+
                " panel_bar_visible="+(panelBarVis?"1":"0")+
                " transfer_done="+std::to_string(summary.done)+
                " transfer_total="+std::to_string(summary.total)+
                " transfer_reused="+std::to_string(summary.reuseKnown?summary.reused:0)+
                " taskbar_flag="+taskbar_flag_name(taskbarProgressFlag)+
                " taskbar_done="+std::to_string(taskbarProgressDone)+
                " taskbar_total="+std::to_string(taskbarProgressTotal)+
                " taskbar_overlay="+std::to_string(overlayIconState));
        }catch(...){}
    }
    void apply_taskbar_progress(){
        if(!settings)return;
        try{
            auto summary=current_transfer_progress();
            const bool nativeActivity=native_activity_visible(summary.active);
            const auto prevFlag=taskbarProgressFlag;
            const auto prevDone=taskbarProgressDone;
            const auto prevTotal=taskbarProgressTotal;
            if(!settingsVisible||(!summary.active&&!nativeActivity)){
                if(settingsVisible&&!taskbarList)ensure_taskbar_list();
                if(taskbarList){
                    ++uiTaskbarCallCount;
                    auto hr=taskbarList->SetProgressState(hwnd(settings),TBPF_NOPROGRESS);
                    if(SUCCEEDED(hr)){
                        taskbarProgressFlag=TBPF_NOPROGRESS;taskbarProgressDone=0;taskbarProgressTotal=0;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
                        testTaskbarCleared=true;
#endif
                        if(prevFlag!=TBPF_NOPROGRESS||prevDone!=0||prevTotal!=0)
                            emit_f1_metrics_trace("taskbar-update");
                    }
                }
                return;
            }
            ensure_taskbar_list();
            if(nativeActivity){
                ++uiTaskbarCallCount;
                auto hr=taskbarList->SetProgressState(hwnd(settings),TBPF_INDETERMINATE);
                if(SUCCEEDED(hr)){
                    taskbarProgressFlag=TBPF_INDETERMINATE;taskbarProgressDone=0;taskbarProgressTotal=0;
                    if(prevFlag!=TBPF_INDETERMINATE||prevDone!=0||prevTotal!=0)
                        emit_f1_metrics_trace("taskbar-update");
                }
                return;
            }
            if(!summary.known){
                auto progressState=paused||state_stops_transfer(panelStatusState)?TBPF_NOPROGRESS:TBPF_INDETERMINATE;
                ++uiTaskbarCallCount;
                auto hr=taskbarList->SetProgressState(hwnd(settings),progressState);
                if(SUCCEEDED(hr)){
                    taskbarProgressFlag=progressState;taskbarProgressDone=0;taskbarProgressTotal=0;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
                    if(progressState==TBPF_INDETERMINATE)testTaskbarUnknownApplied=true;
#endif
                    if(prevFlag!=progressState||prevDone!=0||prevTotal!=0)
                        emit_f1_metrics_trace("taskbar-update");
                }
                return;
            }
            auto desiredFlag=panelStatusState==state_permanent_error?TBPF_ERROR:paused||state_stops_transfer(panelStatusState)?TBPF_PAUSED:TBPF_NORMAL;
            ++uiTaskbarCallCount;
            auto stateResult=taskbarList->SetProgressState(hwnd(settings),desiredFlag);
            auto valueResult=taskbarList->SetProgressValue(hwnd(settings),summary.done,summary.total);
            if(SUCCEEDED(stateResult)&&SUCCEEDED(valueResult)){
                taskbarProgressFlag=desiredFlag;taskbarProgressDone=summary.done;taskbarProgressTotal=summary.total;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
                if(summary.done>0&&summary.done<summary.total){
                    testTaskbarIntermediateApplied=true;testTaskbarCleared=false;
                }
#endif
                if(prevFlag!=desiredFlag||prevDone!=summary.done||prevTotal!=summary.total)
                    emit_f1_metrics_trace("taskbar-update");
            }
        }catch(...){}
    }
    void render_transfer_surface(ProgressBar const& bar,TextBlock const& detailBlock,bool& nativeLabelFlag,ElementTheme theme){
        if(!bar||!detailBlock)return;
        auto transfer=current_transfer_progress();
        const bool nativeActivity=native_activity_visible(transfer.active);
        if(std::exchange(nativeLabelFlag,nativeActivity)!=nativeActivity){
            Automation::AutomationProperties::SetName(bar,nativeActivity?
                hstring(ui::chinese()?L"同步活动":L"Synchronization activity"):ui::htr(L"Active transfer progress"));
        }
        if(nativeActivity){
            auto label=hstring(ui::chinese()?L"正在同步，暂无字节级进度":L"Synchronizing; byte-level progress is not reported.");
            detailBlock.Visibility(Visibility::Visible);bar.Visibility(Visibility::Visible);
            bar.IsIndeterminate(true);bar.Value(0);bar.Foreground(brush(31,121,218));
            detailBlock.Text(label);Automation::AutomationProperties::SetHelpText(bar,label);
            ToolTipService::SetToolTip(detailBlock,box_value(label));return;
        }
        bool active=transfer.active;bool uncertain=!transfer.known;bool stopped=paused||state_stops_transfer(panelStatusState);
        detailBlock.Visibility(active?Visibility::Visible:Visibility::Collapsed);
        bar.Visibility(active&&(!uncertain||!stopped)?Visibility::Visible:Visibility::Collapsed);
        bar.IsIndeterminate(active&&uncertain&&!stopped);
        double percentage=active&&transfer.known?std::clamp(100.0*static_cast<double>(transfer.done)/static_cast<double>(transfer.total),0.0,100.0):0;
        bar.Value(percentage);
        bar.Foreground(panelStatusState==state_permanent_error?critical_brush(theme):panelStatusState==state_conflict?warning_brush(theme):paused||panelStatusState==state_error?brush(91,108,126):brush(31,121,218));
        auto prefix=paused?L"Paused transfers: ":stopped?L"Transfer progress before interruption: ":L"Active transfers: ";
        auto quantity=[stopped](auto const& part){
            if(part.known){auto value=size_text(part.done)+L" / "+size_text(part.total);if(!stopped&&part.done==part.total)value+=L" · "+std::wstring(ui::chinese()?L"等待传输结果":L"Waiting for transfer result");return value;}
            if(part.zeroTotal)return stopped?size_text(0):size_text(0)+L" · "+(ui::chinese()?L"等待传输结果":L"Waiting for transfer result");
            return ui::tr(L"total size not reported");
        };
        auto label=ui::tr(prefix)+quantity(transfer);
        for(auto const& [direction,key]:std::array<std::pair<TransferDirection,wchar_t const*>,3>{{{TransferDirection::Upload,L"Upload: "},{TransferDirection::Download,L"Download: "},{TransferDirection::Unknown,L"Direction not reported: "}}}){
            auto part=current_transfer_progress(direction);
            if(part.active){
                label+=L"\n"+ui::tr(key)+quantity(part);
                if(part.known&&part.reuseKnown&&part.reused){
                    label+=ui::chinese()?L"\n本次传输 ":L"\nTransferred this attempt ";
                    label+=size_text(part.done-part.reused);
                    label+=ui::chinese()?L" · 已复用 ":L" · Reused ";
                    label+=size_text(part.reused);
                }
            }
        }
        detailBlock.Text(hstring(label));
        Automation::AutomationProperties::SetHelpText(bar,hstring(label));
        ToolTipService::SetToolTip(detailBlock,box_value(hstring(label)));
    }
    void render_panel_transfer(){render_transfer_surface(panelTransferBar,panelTransferDetail,panelNativeActivityLabel,panel_theme());}
    void render_settings_transfer(){render_transfer_surface(settingsTransferBar,settingsTransferDetail,settingsNativeActivityLabel,settings_theme());}
    void render_current_transfers(){++uiTransferRenderCount;render_panel_transfer();render_settings_transfer();apply_taskbar_progress();}
    void request_transfer_render(){if(drainingAgentPipes){transferRenderDirty=true;return;}render_current_transfers();}
    void flush_transfer_render(){if(transferRenderDirty){transferRenderDirty=false;render_current_transfers();}}
    void clear_current_transfers(){
        activeTransfers.clear();transferOverflow=false;nativeSyncActivity.clear();request_transfer_render();
    }
    void close_advisory_pipe() noexcept{
        if(advisoryPipe){CloseHandle(advisoryPipe);advisoryPipe=nullptr;}
        advisoryPending.clear();advisoryGeneration={};
    }
    static bool parse_advisory_v2_pass_line(std::string_view line,transfer_advisory_v2_fixture::Generation& genOut,std::uint64_t& passOut)noexcept{
        constexpr std::string_view prefix="ADVISORY V2 PASS ";
        if(!line.starts_with(prefix))return false;
        line.remove_prefix(prefix.size());
        if(line.size()<34||line[32]!=' ')return false;
        auto gen=transfer_advisory_v2_fixture::parse_generation_hex(line.substr(0,32));
        if(!gen)return false;
        auto passText=line.substr(33);
        if(passText.empty()||passText.size()>20||passText[0]=='0')return false;
        std::uint64_t pass=0;
        for(char c:passText){
            if(c<'0'||c>'9')return false;
            auto digit=static_cast<std::uint64_t>(c-'0');
            if(pass>(UINT64_MAX-digit)/10)return false;
            pass=pass*10+digit;
        }
        if(!pass)return false;
        genOut=*gen;passOut=pass;return true;
    }
    void sync_advisory_v2_transfers(){
        if(!currentChildUsesAdvisoryV2)return;
        std::map<std::wstring,TransferRecord> next;
        if(child&&nativeAdvisoryV2.armed()){
            nativeAdvisoryV2.for_each_active(reinterpret_cast<std::uintptr_t>(child),advisoryGeneration,
                [&](transfer_advisory_v2_receiver::Snapshot const& snap){
                    auto wpath=std::wstring(to_hstring(snap.identity.path));
                    if(wpath.empty()||wpath.size()>32768)return;
                    TransferRecord rec;
                    rec.direction=snap.identity.direction==transfer_advisory_v2_fixture::Direction::Upload
                        ?TransferDirection::Upload:TransferDirection::Download;
                    rec.done=snap.counts.ready;
                    rec.known=snap.counts.total.has_value()&&snap.counts.ready<=*snap.counts.total;
                    rec.total=snap.counts.total.value_or(0);
                    rec.reused=snap.counts.ready>=snap.counts.transferred?(snap.counts.ready-snap.counts.transferred):0;
                    rec.reuseKnown=rec.known;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
                    if(rec.known&&rec.done==0)testTransferStartZero=true;
                    if(rec.known&&rec.done>testTransferMaxDone){testTransferMaxDone=rec.done;++testTransferIncreases;}
#endif
                    next.insert_or_assign(std::move(wpath),rec);
                });
        }
        auto same=[](TransferRecord const& a,TransferRecord const& b)noexcept{
            return a.done==b.done&&a.total==b.total&&a.reused==b.reused&&
                a.known==b.known&&a.reuseKnown==b.reuseKnown&&a.direction==b.direction;
        };
        bool changed=next.size()!=activeTransfers.size()||transferOverflow;
        if(!changed){
            for(auto itA=next.begin(),itB=activeTransfers.begin();itA!=next.end();++itA,++itB){
                if(itA->first!=itB->first||!same(itA->second,itB->second)){changed=true;break;}
            }
        }
        if(changed){
            activeTransfers=std::move(next);
            transferOverflow=false;
            request_transfer_render();
        }
    }
    void drain_advisory_v2_pipe(){
        if(!advisoryPipe||!child)return;
        const auto childId=reinterpret_cast<std::uintptr_t>(child);
        const auto gen=advisoryGeneration;
        std::size_t tickFrames=0,tickBytes=0;
        auto feedChunk=[&](std::string_view chunk)->bool{
            std::size_t pos=0;
            while(pos<chunk.size()&&tickFrames<256){
                auto slice=chunk.substr(pos,std::min<std::size_t>(chunk.size()-pos,transfer_advisory_v2_fixture::max_input));
                auto res=nativeAdvisoryV2.feed(childId,gen,slice);
                pos+=res.consumed;
                tickFrames+=res.frames;
                uiAdvisoryV2FrameCount+=res.frames;
                uiTransferEventCount+=res.frames;
                if(res.state==transfer_advisory_v2_fixture::FeedState::Closed){
                    close_advisory_pipe();return false;
                }
                if(res.state==transfer_advisory_v2_fixture::FeedState::BudgetReached&&res.consumed==0)break;
            }
            if(pos<chunk.size())advisoryPending.assign(chunk.data()+pos,chunk.size()-pos);
            return true;
        };
        if(!advisoryPending.empty()){
            std::string saved=std::move(advisoryPending);advisoryPending.clear();
            if(!feedChunk(saved)){sync_advisory_v2_transfers();return;}
        }
        while(advisoryPipe&&advisoryPending.empty()&&tickBytes<65536&&tickFrames<256){
            DWORD avail=0;
            if(!PeekNamedPipe(advisoryPipe,nullptr,0,nullptr,&avail,nullptr)){
                if(GetLastError()==ERROR_BROKEN_PIPE)nativeAdvisoryV2.eof(childId,gen);
                else nativeAdvisoryV2.retire();
                close_advisory_pipe();break;
            }
            if(!avail)break;
            char buf[8192];DWORD n=0;
            if(!ReadFile(advisoryPipe,buf,std::min<DWORD>(avail,sizeof buf),&n,nullptr)||!n){
                nativeAdvisoryV2.eof(childId,gen);
                close_advisory_pipe();break;
            }
            tickBytes+=n;
            if(!feedChunk(std::string_view(buf,n)))break;
        }
        sync_advisory_v2_transfers();
    }
    void read_transfer_event(Windows::Data::Json::JsonObject const& value){
        using Windows::Data::Json::JsonValueType;
        ++uiTransferEventCount;
        auto path=std::wstring(value.GetNamedString(L"path")),phase=std::wstring(value.GetNamedString(L"phase"));
        if(path.empty()||path.size()>32768)return;
        if(phase==L"complete"||phase==L"error"){activeTransfers.erase(path);request_transfer_render();return;}
        if(phase!=L"start"&&phase!=L"progress")return;
        auto number=[&](wchar_t const* name,uint64_t& out){
            if(!value.HasKey(name))return false;
            auto field=value.GetNamedValue(name);if(field.ValueType()!=JsonValueType::Number)return false;
            auto n=field.GetNumber();if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)return false;
            out=static_cast<uint64_t>(n);return true;
        };
        TransferRecord transfer;
        if(value.HasKey(L"direction")){auto field=value.GetNamedValue(L"direction");if(field.ValueType()==JsonValueType::String){auto direction=field.GetString();if(direction==L"upload")transfer.direction=TransferDirection::Upload;else if(direction==L"download")transfer.direction=TransferDirection::Download;}}
        auto haveDone=number(L"completed_bytes",transfer.done);
        transfer.known=haveDone&&number(L"total_bytes",transfer.total)&&transfer.done<=transfer.total;
        transfer.reuseKnown=transfer.known&&number(L"reused_bytes",transfer.reused)&&transfer.reused<=transfer.done;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        if(phase==L"start"&&transfer.known&&transfer.done==0)testTransferStartZero=true;
        if(phase==L"progress"&&transfer.known&&transfer.done>testTransferMaxDone){testTransferMaxDone=transfer.done;++testTransferIncreases;}
#endif
        if(activeTransfers.size()>=4096&&!activeTransfers.contains(path)){transferOverflow=true;request_transfer_render();return;}
        activeTransfers.insert_or_assign(std::move(path),transfer);request_transfer_render();
    }
    void release_taskbar_state(){
        try{if(taskbarList&&settings){taskbarList->SetProgressState(hwnd(settings),TBPF_NOPROGRESS);taskbarList->SetOverlayIcon(hwnd(settings),nullptr,nullptr);}}catch(...){}
        for(auto& icon:overlayIcons){if(icon){DestroyIcon(icon);icon=nullptr;}}
        overlayIconState=-1;taskbarProgressFlag=TBPF_NOPROGRESS;taskbarProgressDone=0;taskbarProgressTotal=0;taskbarList=nullptr;
    }
    void tray_update(int icon,hstring const& title){
        if(!trayAdded)return;
        if(icon<0||icon>=state_icon_count)icon=state_offline;
        if(iconState!=icon){auto next=make_cloud_icon(icon);if(next){if(trayIcon)DestroyIcon(trayIcon);trayIcon=next;}iconState=icon;}
        NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_TIP|NIF_SHOWTIP|NIF_ICON;n.hIcon=trayIcon;
        std::wstring tip=workspace_caption()+L" — "+ui::tr(std::wstring(title));wcsncpy_s(n.szTip,tip.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&n);
    }
    void render_sync_summary(){if(!summary)return;summary.Visibility(syncSummaryKnown?Visibility::Visible:Visibility::Collapsed);if(syncSummaryKnown)summary.Text(hstring((connectedWorkspaceMode==1?ui::tr(L"Indexed: "):std::wstring{})+std::to_wstring(syncSummaryFiles)+ui::tr(std::wstring(syncSummaryFiles==1?L" file · ":L" files · "))+size_text(syncSummaryBytes)));else summary.Text(ui::htr(child?L"Checking files…":L"No workspace connected"));} bool sftp_identity_held() const{return child&&sftpIdentityHoldChild==child;} bool sync_protectively_held()const{return sftp_identity_held()||(child&&webdavMoveHoldChild==child);} bool pause_action_enabled() const{
        return child&&!sync_protectively_held()&&!connection_transition()&&panelStatusTitle!=L"Disconnecting"&&pauseTransition==PauseTransition::Idle&&
            !(setupWizard&&setupWizard->waiting_for_reconnect()&&(!paused||setupWizard->stopping_connection()));
    }
    wchar_t const* pause_action_key() const{
        if(pauseTransition==PauseTransition::Pausing)return L"Pausing synchronization…";
        if(pauseTransition==PauseTransition::Resuming)return L"Resuming synchronization…";
        return paused?L"Resume syncing":L"Pause syncing";
    }
    void refresh_pause_actions(){
        auto label=ui::htr(pause_action_key());auto enabled=pause_action_enabled();
        if(panelPauseLabel)panelPauseLabel.Text(label);
        if(panelPauseIcon)panelPauseIcon.Glyph(paused?L"\uE768":L"\uE769");
        if(panelPauseButton){panelPauseButton.IsEnabled(enabled);Automation::AutomationProperties::SetName(panelPauseButton,label);ToolTipService::SetToolTip(panelPauseButton,box_value(label));}
        if(settingsPauseButton){settingsPauseButton.Content(box_value(label));settingsPauseButton.IsEnabled(enabled);Automation::AutomationProperties::SetName(settingsPauseButton,label);}
        if(pauseCommand)pauseCommand.IsEnabled(enabled&&!paused);
        if(resumeItem){resumeItem.Text(label);resumeItem.Icon(glyph(paused?L"\uE768":L"\uE769"));resumeItem.IsEnabled(enabled);}
    }
    void refresh_sync_page_controls(){
        bool configured=child||savedWorkspaceConfigured;
        if(syncWelcomeCard)syncWelcomeCard.Visibility(configured?Visibility::Collapsed:Visibility::Visible);
        if(syncOverviewCard)syncOverviewCard.Visibility(configured?Visibility::Visible:Visibility::Collapsed);
        if(syncConfiguredContent)syncConfiguredContent.Visibility(configured?Visibility::Visible:Visibility::Collapsed);
        if(syncPageState)syncPageState.Text(hstring(ui::tr(panelStatusTitle)));
        if(syncPageDetail)syncPageDetail.Text(hstring(capped_text(ui::tr(panelStatusDetail))));
        if(syncPageNow){auto label=ui::htr(child?L"Sync now":L"Open connection settings");syncPageNow.Content(box_value(label));Automation::AutomationProperties::SetName(syncPageNow,label);syncPageNow.IsEnabled(!sync_protectively_held()&&!quitting&&!detaching&&panelStatusTitle!=L"Disconnecting"&&(!child||(!paused&&pauseTransition==PauseTransition::Idle)));}
        if(syncPagePause){auto label=ui::htr(pause_action_key());syncPagePause.Content(box_value(label));Automation::AutomationProperties::SetName(syncPagePause,label);syncPagePause.Visibility(child?Visibility::Visible:Visibility::Collapsed);syncPagePause.IsEnabled(pause_action_enabled());}
        if(syncPageFolder){syncPageFolder.Visibility(child?Visibility::Visible:Visibility::Collapsed);syncPageFolder.IsEnabled(child&&!activeRoot.empty()&&!quitting);}
    }
    void open_current_connection_settings(){
        show_settings(1);if(!workspaceList)return;for(uint32_t i=0;i<workspaceList.Items().Size();++i){auto item=workspaceList.Items().GetAt(i).try_as<ListBoxItem>();if(item&&item.Tag()&&std::wstring(unbox_value<hstring>(item.Tag()))==profileId){workspaceList.SelectedIndex(static_cast<int>(i));break;}}
    }
    void save_notification_preference(ToggleSwitch const& control,bool& saved,wchar_t const* key){
        if(notificationSaving||rebuilding||!control)return;bool next=control.IsOn();if(next==saved)return;
        try{save_setting(key,next?L"1":L"0");saved=next;settings_message(L"Notification preference saved. Synchronization is unchanged.",1);}
        catch(...){notificationSaving=true;control.IsOn(saved);notificationSaving=false;settings_message(L"Could not confirm that the notification preference was saved. Reopen settings and try again.",2);}
    }
    void refresh_panel_sync_action(){
        auto label=ui::htr(!child?L"Connect":L"Sync now");
        auto enabled=!sync_protectively_held()&&!detaching&&panelStatusTitle!=L"Disconnecting"&&(!child||(!paused&&pauseTransition==PauseTransition::Idle));
        if(panelSyncLabel)panelSyncLabel.Text(label);
        if(panelSyncButton){panelSyncButton.IsEnabled(enabled);Automation::AutomationProperties::SetName(panelSyncButton,label);}
        if(panelSyncCommand){panelSyncCommand.Text(label);panelSyncCommand.IsEnabled(enabled);}
        refresh_pause_actions();refresh_sync_page_controls();
    } void update_status(hstring const& title,hstring const& description,bool busy,int icon=0){
        if(icon<0||icon>=state_icon_count)icon=state_offline;
        if(state_stops_transfer(icon))clear_connected_setup_success();
        if(!busy||icon!=state_syncing)nativeSyncActivity.clear();
        auto rawTitle=std::wstring(title),shownTitle=ui::tr(rawTitle),shownDescription=ui::tr(std::wstring(description));panelStatusTitle=rawTitle;panelStatusDetail=std::wstring(description);panelStatusState=icon;
        status.Text(hstring(shownTitle));render_workspace_overview();detail.Text(hstring(capped_text(shownDescription)));ToolTipService::SetToolTip(detail,box_value(hstring(capped_text(shownDescription))));render_settings_sync_status();
        Automation::AutomationProperties::SetLiveSetting(detail,icon==state_permanent_error||icon==state_conflict?Automation::Peers::AutomationLiveSetting::Assertive:Automation::Peers::AutomationLiveSetting::Polite);
        progress.IsActive(busy);
        progress.Visibility(busy?Visibility::Visible:Visibility::Collapsed);statusIcon.Visibility(busy?Visibility::Collapsed:Visibility::Visible);
        statusIcon.Glyph(icon==state_permanent_error?L"\uE711":icon==state_conflict?L"\uE7BA":icon==state_error?L"\uE917":icon==state_paused?L"\uE769":icon==state_offline?L"\uE753":icon==state_syncing?L"\uE895":L"\uE73E");
        statusIcon.Foreground(icon==state_permanent_error?critical_brush(panel_theme()):icon==state_conflict?warning_brush(panel_theme()):icon==state_paused||icon==state_error||icon==state_offline?brush(108,119,134):icon==state_syncing?brush(33,120,205):success_brush(panel_theme()));
        wasBusy=busy;refresh_panel_sync_action();tray_update(icon,hstring(shownTitle));apply_taskbar_overlay(icon);request_transfer_render();
    }
    void report_operation_error(std::wstring const& message,bool synchronizationStartup){
        add_log(message);
        if(synchronizationStartup&&!child)update_status(L"Attention required",hstring(message),false,state_error);
        settings_message(message,2);
        if(!settingsVisible&&!panelVisible&&!smoke)balloon(L"Attention required",L"Operation failed. Open CloudSync for details.",NIIF_ERROR);
    }
    void safe(std::function<void()> f,bool synchronizationStartup=false){
        try{f();}catch(hresult_error const& e){report_operation_error(std::wstring(e.message()),synchronizationStartup);}
        catch(std::exception const& e){report_operation_error(std::wstring(to_hstring(e.what())),synchronizationStartup);}
    }
    void browse(TextBox const& target,bool directory=true){
        auto dialog=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
        DWORD options{};check_hresult(dialog->GetOptions(&options));check_hresult(dialog->SetOptions(options|(directory?FOS_PICKFOLDERS:FOS_FILEMUSTEXIST)|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST));
        auto hr=dialog->Show(hwnd(settings));if(hr==HRESULT_FROM_WIN32(ERROR_CANCELLED))return;check_hresult(hr);
        com_ptr<IShellItem> item;check_hresult(dialog->GetResult(item.put()));
        PWSTR name=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&name));target.Text(hstring(name));CoTaskMemFree(name);
    }
    void request(wchar_t const* name,uint64_t value=1){
        if(!child)return;
        std::ofstream file(activeState/name,std::ios::trunc);if(!file)throw std::runtime_error("cannot signal synchronization agent");file<<value<<"\n";file.close();if(!file)throw std::runtime_error("cannot write agent request");
    }
    bool persisted_pause_requested() const{
        if(activeState.empty())return false;
        auto path=activeState/L"pause.request";std::error_code ec;
        auto marker=fs::symlink_status(path,ec);
        if(ec)return ec!=std::errc::no_such_file_or_directory;
        if(marker.type()==fs::file_type::not_found)return false;
        if(!fs::is_regular_file(marker))return true;
        // Empty, invalid, inaccessible, and partial/oversized reads cannot
        // prove that a pending pause has expired. No marker is removed here.
        std::ifstream file(path,std::ios::binary);if(!file)return true;
        char data[64]{};file.read(data,sizeof(data));auto n=file.gcount();
        if(file.bad()||!file.eof()||n>=static_cast<std::streamsize>(sizeof(data)))return true;
        return pause_marker::content_active(std::string_view(data,static_cast<size_t>(n)),unix_time());
    }
    void pause_for(uint64_t seconds){
        if(!pause_action_enabled()||paused)return;
        request(L"pause.request",seconds?unix_time()+seconds:0);
        // A request is not an acknowledged pause. Keep normal transfer
        // state until the actual agent sends SYNC PAUSED.
        pauseTransition=PauseTransition::Pausing;
        update_status(L"Pausing synchronization",L"Waiting for the current synchronization pass to finish and the agent to confirm the pause.",true,1);
    }
    void resume(){
        if(!pause_action_enabled()||!paused)return;
        std::error_code ec;fs::remove(activeState/L"pause.request",ec);if(ec)throw std::runtime_error("cannot resume synchronization");
        pauseTransition=PauseTransition::Resuming;
        update_status(L"Resuming synchronization…",L"Waiting for the synchronization agent.",true,1);
        if(setupWizard&&setupWizard->waiting_for_reconnect())setupWizard->first_sync_resume_requested();
        request(L"sync.request");
    }
    void pause_or_resume(){if(!pause_action_enabled())return;if(paused)resume();else pause_for(0);}
    void sync_now(){
        if(child){if(sync_protectively_held()||paused||pauseTransition!=PauseTransition::Idle)return;request(L"sync.request");update_status(L"Synchronizing",L"Checking for changes.",true,1);}
        else show_settings(1);
    }
    void open_folder(){
        auto path=child?activeRoot:fs::path(std::wstring(root.Text()));
        if(!fs::is_directory(path)){show_settings(1);return;}
        if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",path.c_str(),nullptr,nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("cannot open synchronized folder");
        hide_panel();
    }
    void open_online(){
        auto endpoint=child?activeEndpoint:(mode()==3?std::wstring(wps_ui::sign_in_url):std::wstring(server.Text()));
        if(!endpoint.starts_with(L"https://")&&!endpoint.starts_with(L"http://")){show_settings(1);return;}
        if(!endpoint.ends_with(L"/"))endpoint+=L"/";
        if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",endpoint.c_str(),nullptr,nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("cannot open server in browser");
        hide_panel();
    }
    unsigned scan_interval(){
        return parse_interval(std::wstring(interval.Text()),1,3600,L"Enter a synchronization interval from 1 to 3600 seconds.");
    }
    unsigned wps_polling_interval()const{
        return parse_interval(wpsPolling,10,3600,L"Enter a WPS 365 polling interval from 10 to 3600 seconds.");
    }
    std::wstring registered_root(){
        auto p=load_setting(L"RegisteredRoot");
        // `persist()` writes Cloud=1 before the very first launch has recorded
        // a Files-On-Demand registration. Only fall back to legacy settings
        // when a RegisteredMode was actually stored; otherwise a first-time
        // connect would mistake its own just-saved root for an old registered
        // workspace and refuse to start with the "keep files locally..." error.
        if(p.empty()&&load_setting(L"Cloud",L"0")==L"1"&&!load_setting(L"RegisteredMode").empty())p=load_setting(L"Root");
        return p;
    }
    std::wstring registered_endpoint(){
        return load_setting(L"RegisteredEndpoint",load_setting(L"Server"));
    }
    // Read only registration path metadata from the other local desktop profile.
    // This survives an AppData reset. Do not read cookies, passwords or tokens.
    static std::wstring other_profile_path_setting(std::wstring const& id,wchar_t const* name){
        HKEY key{};auto result=RegOpenKeyExW(HKEY_CURRENT_USER,profile_key(id).c_str(),0,KEY_QUERY_VALUE,&key);
        if(result==ERROR_FILE_NOT_FOUND||result==ERROR_PATH_NOT_FOUND)return {};
        if(result!=ERROR_SUCCESS)throw std::runtime_error("Cannot read saved workspace registration metadata");
        struct Close{HKEY key;~Close(){RegCloseKey(key);}} close{key};
        DWORD bytes=0;result=RegGetValueW(key,nullptr,name,RRF_RT_REG_SZ,nullptr,nullptr,&bytes);
        if(result==ERROR_FILE_NOT_FOUND)return {};
        if(result!=ERROR_SUCCESS||bytes>131072||bytes<sizeof(wchar_t)||bytes%sizeof(wchar_t))throw std::runtime_error("Cannot confirm saved workspace registration metadata");
        std::vector<wchar_t> text(bytes/sizeof(wchar_t)+1);
        result=RegGetValueW(key,nullptr,name,RRF_RT_REG_SZ,nullptr,text.data(),&bytes);
        if(result!=ERROR_SUCCESS)throw std::runtime_error("Cannot confirm saved workspace registration metadata");
        return std::wstring(text.data());
    }
    static std::vector<std::wstring> registered_profile_names_for_preflight(){
        std::vector<std::wstring> names{L"default"};HKEY key{};
        auto status=RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,KEY_READ,&key);
        if(status==ERROR_FILE_NOT_FOUND||status==ERROR_PATH_NOT_FOUND)return names;
        if(status!=ERROR_SUCCESS)throw std::runtime_error("Cannot enumerate saved workspace registration metadata");
        struct Close{HKEY key;~Close(){RegCloseKey(key);}} close{key};
        for(DWORD i=0;;++i){wchar_t buffer[256]{};DWORD n=256;status=RegEnumKeyExW(key,i,buffer,&n,nullptr,nullptr,nullptr,nullptr);
            if(status==ERROR_NO_MORE_ITEMS)break;
            if(status!=ERROR_SUCCESS)throw std::runtime_error("Cannot enumerate saved workspace registration metadata");
            std::wstring name(buffer,n);
            if(name==L"default"||!workspace_name_ui::valid_syntax(name))throw std::runtime_error("Cannot confirm saved workspace profile names");
            names.push_back(std::move(name));
        }
        return names;
    }
    static void check_workspace_disjoint_for_profile(std::wstring const& folder,std::wstring const& index,std::wstring const& exceptId,bool includeOrdinary=false){
        auto fail=[](){throw hresult_error(E_FAIL,hstring(ui::chinese()?L"无法确认新工作区与另一工作区保存的注册目录相互独立。请使用不同的本地目录和索引，不要复用旧工作区路径。":L"Cannot confirm the new workspace is disjoint from another saved workspace registration. Choose different local and index folders; do not reuse the previous workspace paths."));};
        auto path_names=[&](std::wstring const& value){
            if(value.empty())fail();std::error_code ec;auto raw=fs::path(value);if(!raw.is_absolute())fail();
            auto absolute=fs::absolute(raw,ec).lexically_normal();if(ec)fail();
            auto physical=fs::weakly_canonical(raw,ec);if(ec||physical.empty())fail();
            return std::array<std::wstring,2>{absolute.wstring(),physical.wstring()};
        };
        for(auto const& other:registered_profile_names_for_preflight()){
            if(other==exceptId)continue;
            auto otherRoot=other_profile_path_setting(other,L"RegisteredRoot"),cloudMarker=other_profile_path_setting(other,L"Cloud");
            if(!cloudMarker.empty()&&cloudMarker!=L"0"&&cloudMarker!=L"1")fail();
            if(otherRoot.empty()&&cloudMarker==L"1"){
                // Older saved Files On-Demand profiles may lack RegisteredMode.
                otherRoot=other_profile_path_setting(other,L"Root");if(otherRoot.empty())fail();
            }
            if(otherRoot.empty()&&!includeOrdinary)continue;
            auto otherIndex=other_profile_path_setting(other,L"RegisteredState");if(otherIndex.empty())otherIndex=other_profile_path_setting(other,L"State");
            if(otherRoot.empty()&&includeOrdinary)otherRoot=other_profile_path_setting(other,L"Root");
            if(otherRoot.empty()){
                if(includeOrdinary&&!otherIndex.empty()){
                    auto r=path_names(folder),s=path_names(index),oldS=path_names(otherIndex);
                    for(auto const& fresh:{r,s})for(auto const& x:fresh)for(auto const& y:oldS)if(setup_ui::path_within(x,y)||setup_ui::path_within(y,x))fail();
                }
                continue;
            }
            // Missing old index identity cannot establish a safe independent layout.
            auto r=path_names(folder),s=path_names(index),oldR=path_names(otherRoot),oldS=path_names(otherIndex);
            for(auto const& fresh:{r,s})for(auto const& prior:{oldR,oldS})for(auto const& x:fresh)for(auto const& y:prior)
                if(setup_ui::path_within(x,y)||setup_ui::path_within(y,x))fail();
        }
    }
    void check_new_workspace_disjoint(std::wstring const& folder,std::wstring const& index){
        if(!registered_root().empty())return; // Current reconnect has its own exact identity guard.
        check_workspace_disjoint_for_profile(folder,index,profileId);
    }
    bool stale_wps_registered_configuration() {
        try{
            auto registeredMode=load_setting(L"RegisteredMode");if(registered_root().empty()||!(registeredMode==L"3"||(registeredMode.empty()&&!load_setting(L"RegisteredRoot").empty()&&load_setting(L"Mode",L"0")==L"3")))return false;
            auto prior=registered_endpoint();std::error_code ec;
            return prior.empty()||!fs::is_regular_file(fs::path(prior),ec)||ec;
        }catch(...){return false;}
    }
    bool fresh_recovery_conflict()const{
        return quitting||rebuilding||child||cloudServer||wpsSetup||storageEditorOpen||storageTestBusy||
            workspaceRetireBusy||workspaceRetirementUncertain||workspaceRetiredConfirmed||detaching||detachOnly||
            mountBusy||updateBusy||directSelectionBusy||manualExclusionEditorBusy; // A read-only mount-status poll is not a mutation.
    }
    wchar_t const* fresh_recovery_wait_message()const noexcept{
        return ui::chinese()?L"正在核对旧注册与新工作区，请先完成或取消独立设置。":L"Reviewing the retained registration and new workspace; finish or cancel independent setup first.";
    }
    static bool missing_workspace_folder(std::wstring const& path){
        if(path.empty()||!fs::path(path).is_absolute())return false;
        if(GetFileAttributesW(path.c_str())!=INVALID_FILE_ATTRIBUTES)return false;
        auto code=GetLastError();
        return code==ERROR_FILE_NOT_FOUND||code==ERROR_PATH_NOT_FOUND;
    }
    bool workspace_layout_missing(){
        return missing_workspace_folder(load_setting(L"Root"))||missing_workspace_folder(load_setting(L"State"));
    }
    winrt::fire_and_forget offer_fresh_workspace_recovery(bool rebuild=false){
        auto eligible=[this,rebuild]{return rebuild?workspace_layout_missing():stale_wps_registered_configuration();};
        if(quitting||freshRecoveryBusy||!eligible())co_return;
        if(rebuild&&workspaceRetirementUncertain){
            settings_message(ui::chinese()?L"请先复核移除状态，再重建工作区。":L"Recheck removal status before rebuilding.",2);co_return;
        }
        if(fresh_recovery_conflict()){
            auto message=ui::chinese()?L"请等待当前操作结束，然后在工作区页面开始独立的新工作区设置。原注册目录仍保留。":L"Wait for the current operation to finish, then start independent setup from Workspaces. The previous registration remains reserved.";
            settings_message(message,2);if(wizardActive&&setupWizard)setupWizard->external_error(message);co_return;
        }
        auto lifetime=get_strong();winrt::apartment_context ui;auto recoveryProfile=profileId;struct FreshGuard{App* owner;~FreshGuard() noexcept{owner->freshRecoveryBusy=false;owner->nextMountPoll=0;owner->refresh_quit_instance();}} busy{this};freshRecoveryBusy=true;refresh_quit_instance();
        try{
        auto content=settings.Content().try_as<FrameworkElement>();
        if(!content||!content.XamlRoot())throw std::runtime_error("Recovery XamlRoot not ready");
        ContentDialog dialog;dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
        dialog.Title(box_value(hstring(ui::chinese()?L"原 WPS 工作区仍有注册记录":L"Previous WPS workspace registration remains")));
        auto panel=StackPanel();panel.Spacing(8);
        panel.Children().Append(text(hstring(ui::chinese()?L"原存储配置不可用，可能仍有在线占位文件。不能确认原工作区已断开，也不会清空注册、下载或移动原文件。您可以选择下方独立的新名称与两个空目录，直接开始新工作区设置；旧工作区仍保留。":L"The prior storage configuration is unavailable; online-only placeholders may remain. The former registration cannot be confirmed detached and will not be cleared, downloaded or moved. Choose a new name and two independent empty folders to start a new workspace; the previous one stays reserved.")));
        if(rebuild){
            dialog.Title(box_value(hstring(ui::chinese()?L"重建工作区":L"Rebuild workspace")));
            panel.Children().Clear();
            panel.Children().Append(text(hstring(ui::chinese()?L"本地目录或索引已丢失。请使用新名称和两个独立空目录。可在所选父目录下创建新目录。旧配置和已有文件将保留。请在向导中核对原云端位置后再连接，未上传的文件无法从云端恢复。":L"Local files or the index are missing. Use a new name and two separate empty folders. Existing files and settings stay intact. Confirm the original remote location in setup. Unsynced files cannot be restored from the cloud.")));
        }
        TextBox name;name.Header(box_value(hstring(ui::chinese()?L"新工作区名称":L"New workspace name")));name.PlaceholderText(L"wps-new");Automation::AutomationProperties::SetAutomationId(name,L"FreshWorkspaceName");panel.Children().Append(name);
        TextBox newRoot;newRoot.Header(box_value(hstring(ui::chinese()?L"新本地空文件夹":L"New empty local folder")));Automation::AutomationProperties::SetAutomationId(newRoot,L"FreshWorkspaceRoot");panel.Children().Append(newRoot);
        auto browseRoot=button(hstring(ui::chinese()?L"选择本地文件夹":L"Choose local folder"));browseRoot.Click([this,newRoot](auto&&,auto&&){safe([this,newRoot]{browse(newRoot);});});panel.Children().Append(browseRoot);
        TextBox newIndex;newIndex.Header(box_value(hstring(ui::chinese()?L"独立的新空索引文件夹":L"Independent new empty index folder")));Automation::AutomationProperties::SetAutomationId(newIndex,L"FreshWorkspaceIndex");panel.Children().Append(newIndex);
        if(rebuild){
            auto create=button(hstring(ui::chinese()?L"选择父目录并创建同步目录和索引":L"Create sync and index folders under…"));
            create.Click([this,name,newRoot,newIndex](auto&&,auto&&){safe([this,name,newRoot,newIndex]{
                TextBox selection;browse(selection);
                fs::path parent(std::wstring(selection.Text()));
                if(parent.empty())return;
                GUID guid{};check_hresult(CoCreateGuid(&guid));wchar_t buf[39]{};
                if(!StringFromGUID2(guid,buf,39))throw std::runtime_error("Cannot generate workspace name");
                auto label=std::wstring(L"cloudsync-")+std::wstring(buf+1,8);
                for(auto& c:label)if(c>=L'A'&&c<=L'F')c+=L'a'-L'A';
                auto base=parent/label;
                auto files=base/L"Files",index=base/L"Index";
                check_workspace_disjoint_for_profile(files.wstring(),index.wstring(),label,true);
                if(!fs::create_directory(base)||!fs::create_directory(files)||!fs::create_directory(index))
                    throw std::runtime_error("Cannot create empty workspace folders");
                if(name.Text().empty())name.Text(hstring(label));
                newRoot.Text(hstring(files.wstring()));newIndex.Text(hstring(index.wstring()));
            });});
            panel.Children().Append(create);
        }
        auto browseIndex=button(hstring(ui::chinese()?L"选择索引文件夹":L"Choose index folder"));browseIndex.Click([this,newIndex](auto&&,auto&&){safe([this,newIndex]{browse(newIndex);});});panel.Children().Append(browseIndex);
        auto error=raw_text(L"");error.TextWrapping(TextWrapping::Wrap);error.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(error,L"FreshWorkspaceRecoveryMessage");Automation::AutomationProperties::SetLiveSetting(error,Automation::Peers::AutomationLiveSetting::Assertive);
        struct Choice{std::wstring id,root,index;};auto selected=std::make_shared<Choice>();
        dialog.PrimaryButtonText(hstring(ui::chinese()?L"开始新工作区设置":L"Start new workspace setup"));dialog.SecondaryButtonText(hstring(ui::chinese()?L"工作区选择器":L"Workspace chooser"));dialog.CloseButtonText(ui::htr(L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
        dialog.PrimaryButtonClick([this,name,newRoot,newIndex,error,selected](auto&&,ContentDialogButtonClickEventArgs const& args){
            auto fail=[&](std::wstring const& message){args.Cancel(true);error.Text(hstring(message));Automation::AutomationProperties::SetName(error,error.Text());error.Visibility(Visibility::Visible);};
            auto id=std::wstring(name.Text());
            if(id==L"default"||!workspace_name_ui::valid_syntax(id)||!strictly_absent_workspace_name(id)){fail(ui::chinese()?L"请输入与现有工作区不同且可用的新名称。":L"Choose an available name different from existing workspaces.");return;}
            auto layout=workspace_fresh_layout::qualify(std::wstring(newRoot.Text()),std::wstring(newIndex.Text()));
            if(!layout){fail(ui::chinese()?L"请选择两个不同、互不包含、位于本地磁盘上的现有空目录。链接或重解析路径不可用。":L"Choose two existing empty folders on local disks that do not contain one another. Linked or reparse paths cannot be used.");return;}
            try{check_workspace_disjoint_for_profile(layout->root,layout->index,id,true);}catch(...){fail(ui::chinese()?L"无法证明新目录与保留的旧目录和索引独立。请改选其他空目录；若旧索引路径无法确认，需恢复原登记信息。":L"Cannot prove the new folders are disjoint from retained workspace paths. Choose different empty folders; if the old index path is unknown, recover the original registration metadata.");return;}
            *selected=Choice{id,layout->root,layout->index};
        });
        auto scroll=ScrollViewer();scroll.MaxHeight(480);scroll.MinHeight(0);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);scroll.Content(panel);
        // Validation errors must remain outside the scrolling form, adjacent to its top.
        // The form can shrink/scroll at small windows; the error row is reserved only on rejection.
        auto recoveryContent=Grid();row_def(recoveryContent,GridUnitType::Auto);row_def(recoveryContent,GridUnitType::Star);recoveryContent.RowSpacing(6);
        recoveryContent.Children().Append(error);Grid::SetRow(scroll,1);recoveryContent.Children().Append(scroll);dialog.Content(recoveryContent);
            auto result=co_await dialog.ShowAsync();
            if(result!=ContentDialogResult::Primary&&result!=ContentDialogResult::Secondary)co_return;
            if(fresh_recovery_conflict()||profileId!=recoveryProfile||!eligible())throw std::runtime_error("Fresh workspace state changed");
            if(result==ContentDialogResult::Secondary){open_workspace_chooser_process();co_return;}
            if(selected->id.empty())co_return;
            bool qualified=false;std::wstring rootPath,indexPath;
            co_await winrt::resume_background();
            try{
                if(strictly_absent_workspace_name(selected->id)&&query_workspace_retirement(selected->id)==WorkspaceRetireStatus::unregistered){
                    auto layout=workspace_fresh_layout::qualify(selected->root,selected->index);
                    if(layout){check_workspace_disjoint_for_profile(layout->root,layout->index,selected->id,true);rootPath=layout->root;indexPath=layout->index;qualified=true;}
                }
            }catch(...){}
            co_await ui;
            if(!qualified||fresh_recovery_conflict()||profileId!=recoveryProfile||!eligible()||!settingsVisible)throw std::runtime_error("Fresh workspace state changed");
            auto exe=executable_dir()/L"CloudSyncDesktop.exe";auto args=L"--profile "+quote(selected->id)+L" --fresh-workspace-root "+quote(rootPath)+L" --fresh-workspace-index "+quote(indexPath);
            if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",exe.c_str(),args.c_str(),nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("Cannot open fresh workspace setup");
            auto message=ui::chinese()?L"已打开独立的新工作区设置。原工作区未改变，请在新窗口继续。":L"Independent workspace setup opened. The previous workspace is unchanged; continue in the new window.";
            settings_message(message,1);if(wizardActive&&setupWizard)setupWizard->external_error(message);
        }catch(...){auto message=ui::chinese()?L"新工作区尚未启动，原工作区未改变。请在工作区页面点击“开始独立的新工作区设置”，并核对名称和目录。":L"New workspace has not started; the previous workspace is unchanged. Choose Start independent workspace setup on Workspaces and review the name and folders.";settings_message(message,2);if(wizardActive&&setupWizard)setupWizard->external_error(message);}
    }
    bool wps_config_cloud_files() const{
        try{
            auto json=read_storage_json(fs::path(std::wstring(storageConfig.Text())));
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")return false;
            auto options=storage_map(json,L"options");
            return setup_ui::wps_cloud_config(options).value_or(false);
        }catch(...){return false;}
    }
    int mode() const{return storageMode?std::clamp(storageMode.SelectedIndex(),0,3):0;}
    bool configured_pause_hydration() const{return mode()==2||(mode()==0&&cloud&&cloud.IsOn())||(mode()==3&&wps_config_cloud_files());}
    std::wstring paused_hydration_detail() const{
        if(pauseHydrationActual&&pauseHydrationActual->paused){if(pauseHydrationActual->rejectNewFetch)return L"Background synchronization is paused. New on-demand downloads are rejected. Downloaded and ordinary local files are not blocked. The pause is saved across restarts; resume syncing to restore normal downloads.";
            return L"Background synchronization is paused. On-demand downloads may still occur with a supported active connection. Downloaded and ordinary local files are not blocked. The pause is saved across restarts; resume syncing to restart background synchronization.";}
        return L"Pausing does not block downloaded or ordinary local files. On-demand downloads require a supported active connection. The pause is saved across restarts; resume syncing to restart background synchronization.";
    }
    void render_pause_hydration(){
        bool configured=configured_pause_hydration(),supported=pauseHydrationCapability.value_or(false),confirmed=child&&activeCloud&&pauseHydrationActual.has_value();
        if(pauseHydrationRow&&pauseHydrationPicker&&pauseHydrationSave&&pauseHydrationHint){
            pauseHydrationRow.Visibility(configured?Visibility::Visible:Visibility::Collapsed);
            bool enabled=configured&&supported&&(!child||confirmed)&&!quitting&&!detaching;
            pauseHydrationPicker.IsEnabled(enabled);pauseHydrationSave.IsEnabled(enabled&&pauseHydrationPicker.SelectedIndex()>=0);
            std::wstring note=ui::tr(L"Saved changes apply on the next connection. The current connection and saved pause are not changed.");
            if(!valid_pause_hydration_policy(savedPauseHydration))note=ui::tr(L"The saved on-demand pause setting is invalid. Select a valid policy before connecting.");
            else if(!supported)note=ui::tr(L"This synchronization agent has not confirmed support for the saved on-demand pause setting. A compatible agent is required to use it.");
            else if(child&&!confirmed)note=ui::tr(L"This connection has not confirmed an active Files On-Demand provider. Its current policy is not known.");
            else if(confirmed){note+=L"\n"+ui::tr(pauseHydrationActual->policy==L"reject"?L"Current connection: reject on-demand downloads while paused.":L"Current connection: allow on-demand downloads while paused.");}
            auto selected=pauseHydrationPicker.SelectedIndex();
            if(enabled&&(selected==0||selected==1)&&savedPauseHydration!=(selected==0?L"allow":L"reject"))
                note+=L"\n"+ui::tr(L"This selection is not saved. Use Save for next connection to keep it.");
            pauseHydrationHint.Text(hstring(note));
        }
        if(panelHydrationState){bool show=confirmed&&pauseHydrationActual->paused;panelHydrationState.Visibility(show?Visibility::Visible:Visibility::Collapsed);if(show)panelHydrationState.Text(ui::htr(pauseHydrationActual->rejectNewFetch?L"New on-demand downloads are rejected while paused.":L"On-demand downloads are allowed while paused."));}
    }
    winrt::fire_and_forget refresh_wps_startup_stop_pipe_capability(){
        if(wpsStartupStopPipeCapability.has_value()||wpsStartupStopPipeProbeBusy||quitting)co_return;
        wpsStartupStopPipeProbeBusy=true;auto lifetime=get_strong();winrt::apartment_context ui;
        co_await winrt::resume_background();auto supported=query_wps_startup_stop_pipe_capability();co_await ui;
        wpsStartupStopPipeProbeBusy=false;if(!quitting&&!wpsStartupStopPipeCapability.has_value())wpsStartupStopPipeCapability=supported;
    }
    winrt::fire_and_forget refresh_pause_hydration_capability(){
        if(pauseHydrationProbeBusy||quitting)co_return;pauseHydrationProbeBusy=true;auto lifetime=get_strong();winrt::apartment_context ui;
        co_await winrt::resume_background();auto capabilityRaw=probe_transport_capabilities(false,true);co_await ui;pauseHydrationProbeBusy=false;if(quitting)co_return;pauseHydrationCapability=parse_pause_hydration_capability(capabilityRaw);render_pause_hydration();
    }
    void save_pause_hydration(){
        if(quitting||detaching||!pauseHydrationCapability.value_or(false)||!configured_pause_hydration()||(child&&(!activeCloud||!pauseHydrationActual))||!pauseHydrationPicker)return;
        auto index=pauseHydrationPicker.SelectedIndex();if(index!=0&&index!=1)return;
        std::wstring next=index==1?L"reject":L"allow";
        save_setting(L"pause_hydration",next);savedPauseHydration=next;render_pause_hydration();settings_message(L"On-demand pause preference saved for the next connection.",1);
    }
    void read_pause_hydration_actual(std::string const& raw){
        if(!child||!activeCloud)return;pauseHydrationActual=parse_pause_hydration_actual(raw);render_pause_hydration();
        if(paused&&panelStatusState==state_paused)update_status(hstring(panelStatusTitle),hstring(paused_hydration_detail()),wasBusy,panelStatusState);
    }
    wchar_t const* workspace_mode_label(int selected) const{
        switch(selected){case 0:return L"CloudSync server";case 1:return L"Standard storage (one-way)";case 2:return L"Restic repository";case 3:return L"WPS 365";default:return L"Not configured";}
    }
    bool use_workspace_setup_action() const{
        if(child||savedWorkspaceConfigured||!setupWizard||selected_workspace_id()!=profileId||
           mode()!=0||!root.Text().empty()||!state.Text().empty()||!server.Text().empty()||
           !storageConfig.Text().empty()||repositoryLabel.Text()!=hstring(profileId)||
           remember.IsOn()||initializeDirect.IsOn()||checkMtime.IsOn()||deleteRemote.IsOn()||!nativeCloudPreference||
           interval.Text()!=L"5"||parallelism.Text()!=L"8"||transport.SelectedIndex()!=0||remoteCheck.Text()!=L"60")return false;
        // Presence (including empty, malformed or inaccessible) is not proof of a fresh workspace.
        // Only metadata is queried; no existing credential or configuration value is read here.
        HKEY key{};const auto open=RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_QUERY_VALUE,&key);
        if(open!=ERROR_SUCCESS&&open!=ERROR_FILE_NOT_FOUND)return false;
        bool fresh=true;
        if(open==ERROR_SUCCESS){
            for(auto name:{L"Mode",L"Root",L"State",L"Server",L"StorageConfig",L"RepositoryLabel",
                           L"Token",L"RepositoryPassword",L"RegisteredRoot",L"RegisteredState",L"RegisteredEndpoint",L"RegisteredMode",L"ShellRoot",
                           L"SetupWizardCompleted",L"SetupWizardPendingWps",directPendingValueName,directCompletionValueName}){
                DWORD size=0;
                if(RegQueryValueExW(key,name,nullptr,nullptr,nullptr,&size)!=ERROR_FILE_NOT_FOUND){fresh=false;break;}
            }
            RegCloseKey(key);
        }
        // Test only presence of in-memory manual input; never copy it to a std::wstring or log it.
        return fresh&&token.Password().empty()&&repositoryPassword.Password().empty();
    }
    void refresh_workspace_connect_action(){
        if(!workspaceConnectReady||!connect||!setupWizard||selected_workspace_id()!=profileId)return;
        workspaceConnectGuided=use_workspace_setup_action();
        const auto label=ui::htr(workspaceConnectGuided?L"Get started":L"Connect");
        if(unbox_value_or<hstring>(connect.Content(),hstring{})!=label){
            connect.Content(box_value(label));Automation::AutomationProperties::SetName(connect,label);
        }
    }
    void render_workspace_overview(){
        refresh_workspace_connect_action();
        if(workspaceCurrentStatus)workspaceCurrentStatus.Text(hstring(ui::tr(panelStatusTitle)));
        if(workspaceCurrentMode){auto selected=child?connectedWorkspaceMode:savedWorkspaceConfigured?savedWorkspaceMode:-1;workspaceCurrentMode.Text(hstring(ui::tr(L"Connection mode: ")+ui::tr(workspace_mode_label(selected))));}
        if(apply){auto label=ui::htr(child?L"Save and reconnect":L"Save settings");apply.Content(box_value(label));Automation::AutomationProperties::SetName(apply,label);}
    }
    std::wstring selected_workspace_id() const{
        if(!workspaceList)return {};auto item=workspaceList.SelectedItem().try_as<ListBoxItem>();return item&&item.Tag()?std::wstring(unbox_value<hstring>(item.Tag())):std::wstring{};
    }
    void refresh_workspace_list(){
        if(!workspaceList)return;auto selected=selected_workspace_id();if(selected.empty())selected=profileId;
        auto ids=profile_ids();if(std::find(ids.begin(),ids.end(),profileId)==ids.end())ids.push_back(profileId);
        int current=0,previous=-1;workspaceList.Items().Clear();
        for(auto const& id:ids){ListBoxItem item;auto line=StackPanel();line.Spacing(2);auto name=id==L"default"?ui::htr(L"Default workspace"):hstring(workspace_label(id));auto title=raw_text(name,14);title.TextWrapping(TextWrapping::Wrap);line.Children().Append(title);auto hint=subdued(id==profileId?L"Current workspace":L"Open to view its current status",12);hint.TextWrapping(TextWrapping::Wrap);line.Children().Append(hint);item.Content(line);item.Tag(box_value(hstring(id)));item.MinHeight(44);item.HorizontalContentAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetName(item,hstring(std::wstring(name)+L", "+ui::tr(id==profileId?L"Current workspace":L"Open to view its current status")));if(id==profileId)current=static_cast<int>(workspaceList.Items().Size());if(id==selected)previous=static_cast<int>(workspaceList.Items().Size());workspaceList.Items().Append(item);}
        workspaceList.SelectedIndex(previous>=0?previous:current);
    }
    winrt::fire_and_forget create_replacement(std::wstring name){
        auto lifetime=get_strong();winrt::apartment_context ui;bool opened=false;
        co_await winrt::resume_background();
        try{open_replacement_workspace(name);opened=true;}catch(...){}
        co_await ui;
        if(!quitting&&!opened)settings_message(ui::chinese()?L"无法新建同名工作区。请检查工作区列表和移除状态。":L"Cannot create a workspace with this name. Check the workspace list and removal status.",2);
    }
    void open_workspace_ui(std::wstring const& id,bool create){
        if(freshRecoveryBusy)throw std::runtime_error(to_string(hstring(fresh_recovery_wait_message())));
        if(!workspace_name_ui::valid_syntax(id))throw std::runtime_error("Use a unique name with lowercase letters, digits or hyphens");
        if(create&&id!=L"default"&&id!=profileId&&profile_retired_marker(id)){create_replacement(id);return;}
        if(create&&(id==L"default"||id==profileId||profile_exists(id)))throw std::runtime_error("This workspace name is already in use. Open the existing workspace instead.");
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
        testWorkspaceLaunchIntent=id;++testWorkspaceLaunchCount; // explicit isolated developer runner only; never launch another Windows process.
#else
        open_profile(id);
#endif
    }
    void update_mode_cards(){
        auto m=mode();
        auto wpsCloud=m==3&&wps_config_cloud_files();
        if(onDemandCard)onDemandCard.Visibility((m==0||m==2||wpsCloud)?Visibility::Visible:Visibility::Collapsed);
        if(m==3&&cloud)cloud.IsOn(wpsCloud);
        if(advancedCard)advancedCard.Visibility(m==0?Visibility::Visible:Visibility::Collapsed);
        // Files On-Demand detachment applies to registered cloud-backed
        // workspaces (native, Restic, and WPS 365 with cloud_files enabled).
        if(detachCard)detachCard.Visibility((!registered_root().empty()||activeCloud)?Visibility::Visible:Visibility::Collapsed);render_pause_hydration();
    }
    uint64_t remote_check(){
        return parse_interval(std::wstring(remoteCheck.Text()),0,86400,L"Remote checking interval must be 0 to 86400 seconds");
    }
    void check_workspace_settings(launch_path_snapshot::Paths const* launchPaths=nullptr){
        using namespace workspace_reconnect_guard;
        auto previous=registered_root();if(previous.empty())return;
        const auto selected=mode();auto next=launchPaths?launchPaths->root:std::wstring(root.Text()),nextIndex=launchPaths?launchPaths->index:std::wstring(state.Text()),nextMode=std::to_wstring(selected);
        auto nextEndpoint=selected==0?std::wstring(server.Text()):(launchPaths?launchPaths->config:std::wstring(storageConfig.Text()));auto nextLabel=std::wstring(repositoryLabel.Text());
        auto oldIndex=load_setting(L"RegisteredState",load_setting(L"State")),oldMode=load_setting(L"RegisteredMode",L"0"),oldEndpoint=registered_endpoint(),oldLabel=load_setting(L"RegisteredLabel",nextLabel);
        auto verdict=compare({previous,oldIndex,oldMode,oldEndpoint,oldLabel},{next,nextIndex,nextMode,nextEndpoint,nextLabel},selected==2||(selected==0&&cloud.IsOn())||(selected==3&&wps_config_cloud_files()));
        if(verdict==reason::none)return;
        const wchar_t* category=L"";switch(verdict){
            case reason::root:category=ui::chinese()?L"工作区目录":L"Workspace folder";break;
            case reason::mode:category=ui::chinese()?L"同步模式":L"Synchronization mode";break;
            case reason::on_demand:category=ui::chinese()?L"文件按需设置":L"Files On-Demand setting";break;
            case reason::endpoint:category=ui::chinese()?L"服务器或存储配置":L"Server or storage configuration";break;
            case reason::index:category=ui::chinese()?L"索引目录":L"Index folder";break;
            case reason::label:category=ui::chinese()?L"仓库标签":L"Repository label";break;
            default:break;
        }
        auto message=ui::tr(L"Keep files locally and disconnect the existing Files On-Demand workspace before changing its folder, server or Files On-Demand setting.");
        message+=ui::chinese()?L" 无法确认一致的设置：":L" Setting not confirmed unchanged: ";message+=category;
        throw hresult_error(E_FAIL,hstring(message));
    }
    unsigned transfer_parallelism(){
        return parse_interval(std::wstring(parallelism.Text()),1,32,L"Enter a transfer concurrency from 1 to 32.");
    }
    struct PersistNumbers{int mode;uint64_t remoteCheck;unsigned parallelism;uint64_t interval;std::optional<std::wstring> mountPoint;};
    PersistNumbers validate_persist(launch_path_snapshot::Paths const* launchPaths=nullptr){
        require_known_profile_mode();
        check_workspace_settings(launchPaths);check_new_workspace_disjoint(launchPaths?launchPaths->root:std::wstring(root.Text()),launchPaths?launchPaths->index:std::wstring(state.Text()));auto selected=mode();auto remote=remote_check();auto parallel=transfer_parallelism();auto seconds=selected==3?wps_polling_interval():scan_interval();std::optional<std::wstring> point;if(mountPoint)try{point=normalize_mount_point(std::wstring(mountPoint.Text()));}catch(...){}
        return {selected,remote,parallel,seconds,std::move(point)};
    }
    void persist(std::optional<PersistNumbers> preflight={}){
        if(freshRecoveryBusy)throw std::runtime_error(to_string(hstring(fresh_recovery_wait_message())));
        if(workspaceRetireBusy||workspaceRetirementUncertain||workspaceRetiredConfirmed||profile_retired_marker(profileId)||profile_retirement_pending(profileId))throw std::runtime_error("Workspace removal is active, uncertain or complete");
        require_known_profile_mode();
        auto validated=preflight?*preflight:validate_persist();const auto selectedMode=validated.mode;const auto validatedRemoteCheck=validated.remoteCheck;const auto validatedParallelism=validated.parallelism;const auto validatedInterval=validated.interval;
        if(selectedMode==1&&direct_setup_has_matching_completion_proof())
            throw std::runtime_error("A previous Direct setup completed. Restart to review its remaining setup marker before changing Direct settings.");
        // Applying unrelated settings must not rewrite another profile's global Windows startup command.
        const bool autostartChanged=profile_autostart(profileId)!=autostart.IsOn();
        try{save_setting(L"Mode",std::to_wstring(selectedMode));save_setting(L"StorageConfig",std::wstring(storageConfig.Text()));save_setting(L"NativeCloud",nativeCloudPreference?L"1":L"0");
        save_setting(L"RepositoryLabel",std::wstring(repositoryLabel.Text()));save_setting(L"RemoteCheck",std::to_wstring(validatedRemoteCheck));
        save_setting(L"DirectInitialize",initializeDirect.IsOn()?L"1":L"0");save_setting(L"DirectMtime",checkMtime.IsOn()?L"1":L"0");save_setting(L"DirectDelete",deleteRemote.IsOn()?L"1":L"0");
        save_setting(L"Server",std::wstring(server.Text()));save_setting(L"Root",std::wstring(root.Text()));save_setting(L"State",std::wstring(state.Text()));
        auto wpsCloud=mode()==3&&wps_config_cloud_files();
        save_setting(L"Cloud",(mode()==2||(mode()==0&&cloud.IsOn())||wpsCloud)?L"1":L"0");save_setting(L"Transport",std::to_wstring(transport.SelectedIndex()));save_setting(L"Parallelism",std::to_wstring(validatedParallelism));
        if(selectedMode==3)save_setting(L"WpsInterval",std::to_wstring(validatedInterval));
        else save_setting(L"Interval",std::to_wstring(validatedInterval));
        save_setting(L"Autostart",autostart.IsOn()?L"1":L"0");save_setting(L"NotifyError",notifyError.IsOn()?L"1":L"0");save_setting(L"NotifyComplete",notifyComplete.IsOn()?L"1":L"0");
        if(remember.IsOn()){auto secret=std::wstring(token.Password());if(secret.size()>=16)save_secret(secret);else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));}
        else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");
        if(remember.IsOn()){auto pass=std::wstring(repositoryPassword.Password());if(!pass.empty())save_secret(pass,L"RepositoryPassword");else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"RepositoryPassword");SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));}
        else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"RepositoryPassword");
        if(mountPoint){
            if(validated.mountPoint)save_setting(L"MountPoint",*validated.mountPoint);
            save_setting(L"MountCacheMode",mount_cache_mode_key(mountCacheMode?mountCacheMode.SelectedIndex():0));
            save_setting(L"MountCacheSize",trim_copy(std::wstring(mountCacheSize.Text())));
            save_setting(L"MountCacheDir",trim_copy(std::wstring(mountCacheDir.Text())));
            save_setting(L"MountReadOnly",mountReadOnly&&mountReadOnly.IsOn()?L"1":L"0");
            save_setting(L"MountNetwork",mountNetwork&&mountNetwork.IsOn()?L"1":L"0");
        }
        if(autostartChanged)startup_setting(autostart.IsOn());savedWorkspaceMode=selectedMode;savedWorkspaceConfigured=!root.Text().empty();render_workspace_overview();}catch(hresult_error const& e){throw std::runtime_error(to_string(hstring(ui::tr(L"Some settings may already have been saved. Review them before retrying. ")+std::wstring(e.message()))));}catch(std::exception const& e){throw std::runtime_error(to_string(hstring(ui::tr(L"Some settings may already have been saved. Review them before retrying. ")+std::wstring(to_hstring(e.what())))));}
    }
    void spawn_agent(fs::path const& exe,std::wstring cmd,std::wstring& secret,std::wstring password={},std::wstring const& storage={},HANDLE startupStopChild=nullptr,HANDLE advisoryChildWriter=nullptr){
        nativeAdvisoryV2.retire();close_advisory_pipe();currentChildUsesAdvisoryV2=false;
        auto env=child_environment(secret,password,storage);SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE writer=nullptr;
        if(!CreatePipe(&pipe,&writer,&sa,0))throw std::runtime_error("cannot create activity pipe");
        const bool pipePrivate=SetHandleInformation(pipe,HANDLE_FLAG_INHERIT,0)!=FALSE;
        STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;si.hStdInput=nullptr;
        PROCESS_INFORMATION pi{};
        BOOL ok=FALSE;
        if(startupStopChild||advisoryChildWriter){
            STARTUPINFOEXW sx{};sx.StartupInfo=si;sx.StartupInfo.cb=sizeof(sx);
            SIZE_T size=0;InitializeProcThreadAttributeList(nullptr,1,0,&size);
            try{
                if(pipePrivate&&size){
                    std::vector<unsigned char> storageBuf(size);
                    sx.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storageBuf.data());
                    if(InitializeProcThreadAttributeList(sx.lpAttributeList,1,0,&size)){
                        struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST value;~Attributes(){DeleteProcThreadAttributeList(value);}} attrs{sx.lpAttributeList};
                        HANDLE handles[3]={writer,nullptr,nullptr};
                        DWORD handleCount=1;
                        if(startupStopChild)handles[handleCount++]=startupStopChild;
                        if(advisoryChildWriter&&advisoryChildWriter!=startupStopChild)handles[handleCount++]=advisoryChildWriter;
                        if(UpdateProcThreadAttribute(sx.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,handleCount*sizeof(HANDLE),nullptr,nullptr)){
                            ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env.data(),executable_dir().c_str(),&sx.StartupInfo,&pi);
                        }
                    }
                }
            }catch(...){ok=FALSE;}
        }else ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),executable_dir().c_str(),&si,&pi);
        SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));CloseHandle(writer);
        if(!ok){CloseHandle(pipe);pipe=nullptr;throw std::runtime_error("cannot start synchronization agent");}
        clear_wps_pass_message();nativeSyncActivity.clear();pending.reset();child=pi.hProcess;currentChildPid=pi.dwProcessId;sftpIdentityHoldChild=nullptr;webdavMoveHoldChild=nullptr;pendingMoveReason=false;pendingS3Reason=false;wpsDiagnosticChild=nullptr;wpsUnstructuredNotice=false;CloseHandle(pi.hThread);
        if(job)AssignProcessToJobObject(job,child);
    }
    // Future explicit one-shot test UI admission seam only. Not connected to
    // normal launch(), watcher, profile persistence or any executable UI action.
    static bool seed_only_saved_reference_shape(StorageJson const& json) noexcept{
        try{
            if(json.Size()!=3||json.GetNamedString(L"backend")!=L"wps")return false;
            auto options=storage_map(json,L"options");
            auto credentials=storage_map(json,L"credentials");
            if(options.size()!=6||credentials.size()!=1||
                !managed_storage_secret(credentials.at(L"cookie")))return false;
            if(options.at(L"scope")!=L"folders"||options.at(L"delete_local")!=L"false"||
                options.at(L"delete_remote")!=L"false"||options.at(L"cloud_files")!=L"false"||
                options.at(L"conflict_policy")!=L"copy")return false;
            auto key=options.at(L"folders");
            auto colon=key.find(L':');
            if(colon==std::wstring::npos||key.find(L':',colon+1)!=std::wstring::npos)return false;
            auto group=wps_ui::parse_exact_decimal_identifier(key.substr(0,colon));
            auto file=wps_ui::parse_exact_decimal_identifier(key.substr(colon+1));
            return group>0&&file>0&&wps_ui::folder_key(group,file)==key;
        }catch(...){return false;}
    }
    // Normal one-shot supervisor owns the fixed R3 command grammar. This
    // helper only checks a user-approved synthetic basename for the selection.
    static bool seed_only_approved_basename(std::wstring const& name) noexcept{
        return !name.empty()&&name.size()<=120&&name!=L"."&&name!=L".."&&
            name.find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")==std::wstring::npos;
    }
    // One-shot UI dialog state. Metadata preflight and actual sync are distinct
    // explicit gestures; changing any nonsecret selection invalidates approval.
    // Owner-qualified authorities are a fixed opt-in build input, never text
    // from the WPS page, a URL, environment, or an end-user dialog.
    static bool seed_only_valid_storage_authority(std::string const& host) noexcept{
        if(host.empty()||host.size()>253||host.front()=='.'||host.back()=='.')return false;
        bool seenDot=false,seenLetter=false;std::size_t start=0;
        while(start<host.size()){
            auto end=host.find('.',start);if(end==std::string::npos)end=host.size();else seenDot=true;
            auto len=end-start;if(!len||len>63||host[start]=='-'||host[end-1]=='-')return false;
            for(std::size_t i=start;i<end;++i){char ch=host[i];
                if(ch>='a'&&ch<='z')seenLetter=true;
                else if(!((ch>='0'&&ch<='9')||ch=='-'))return false;
            }
            start=end+1;
        }
        return seenDot&&seenLetter;
    }
    static std::optional<std::vector<std::string>> seed_only_approved_storage_authorities(){
        std::vector<std::string> result;
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_STORAGE_AUTHORITIES
        std::string input=to_string(hstring(CLOUDSYNC_WPS_SEED_ONLY_APPROVED_STORAGE_AUTHORITIES));
        if(!input.empty()){
            std::size_t start=0;
            for(;;){
                auto end=input.find(',',start);if(end==std::string::npos)end=input.size();
                auto host=input.substr(start,end-start);
                if(!seed_only_valid_storage_authority(host)||result.size()>=4||
                    std::find(result.begin(),result.end(),host)!=result.end())return std::nullopt;
                result.push_back(std::move(host));
                if(end==input.size())break;start=end+1;
            }
            std::sort(result.begin(),result.end());
        }
#endif
        return result;
    }
    struct SeedOnlyUiSelection{
        std::wstring profile,root,state,reference,companionFingerprint,approvedFile;
        std::vector<std::string> approvedAuthorities;
        bool providerSignedStorage=false;std::uint64_t expectedFixtureBytes=0;std::wstring expectedFixtureSha;
        std::uint64_t referenceVolume=0,referenceFileIndex=0,referenceBytes=0,referenceWriteTime=0;
        std::optional<std::int64_t> remoteId,remoteVersion;
        bool operator==(SeedOnlyUiSelection const&) const=default;
        bool structurally_bound() const noexcept{
            return !profile.empty()&&profile!=L"default"&&!root.empty()&&!state.empty()&&!reference.empty()&&
                root!=state&&companionFingerprint.size()==64&&
                companionFingerprint.find_first_not_of(L"0123456789ABCDEF")==std::wstring::npos&&
                !approvedFile.empty()&&approvedFile.size()<=120&&approvedFile!=L"."&&approvedFile!=L".."&&
                approvedFile.find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")==std::wstring::npos&&
                referenceFileIndex!=0&&referenceBytes!=0&&referenceWriteTime!=0&&approvedAuthorities.size()<=4&&remoteId.has_value()==remoteVersion.has_value()&&(!remoteId||(providerSignedStorage&&*remoteId>0&&*remoteVersion>0))&&
                (providerSignedStorage?(approvedAuthorities.empty()&&expectedFixtureBytes>0&&expectedFixtureBytes<20ull*1024*1024&&expectedFixtureSha.size()==64&&expectedFixtureSha.find_first_not_of(L"0123456789ABCDEF")==std::wstring::npos):(!expectedFixtureBytes&&expectedFixtureSha.empty()));
        }
    };
    struct SeedOnlyChildTerminal{
        bool created=false,started=false,directExit=false,jobZero=false,cleanupConfirmed=false;
        std::uint32_t pid=0;std::uint64_t creation=0;
        std::optional<std::uint32_t> exitCode;
        bool known() const noexcept{
            return cleanupConfirmed&&jobZero&&(!created||(pid&&creation&&directExit&&exitCode.has_value()));
        }
        bool success() const noexcept{return created&&started&&known()&&exitCode.has_value()&&*exitCode==0;}
    };
    struct SeedOnlyMetadataProof{
        std::uint64_t generation=0;
        SeedOnlyUiSelection selection;
        SeedOnlyChildTerminal terminal;
        bool remoteScopeMatched=false,hostQualified=false,actualSync=false;
        std::uint32_t remoteCount=0,expectedCount=0;
        std::string scopeDigest;
        std::wstring localComponent;
        bool matched_expected_scope() const noexcept{
            return terminal.success()&&remoteScopeMatched&&remoteCount==expectedCount&&expectedCount==(selection.remoteId?1u:0u)&&!hostQualified&&!actualSync&&!localComponent.empty()&&localComponent.size()<=170&&scopeDigest.size()==64&&scopeDigest.find_first_not_of("0123456789abcdef")==std::string::npos;
        }
    };
    struct SeedOnlySyncProof{
        std::uint64_t generation=0;
        SeedOnlyUiSelection selection;
        SeedOnlyChildTerminal terminal;
        std::uint32_t remoteCount=0;
        std::uint64_t fileId=0,version=0;
        std::wstring name;
        std::string scopeDigest,operation,localBlake3;
        std::uint64_t localBytes=0,downloadBytes=0;bool downloadPresent=false;int downloadHttpStatus=0;std::string downloadBlake3;
        bool reported_one_transfer() const noexcept{
            if(!terminal.success()||remoteCount!=1||!fileId||!version||name!=selection.approvedFile||!selection.providerSignedStorage||
                localBytes!=selection.expectedFixtureBytes||!localBytes||localBlake3.size()!=64||localBlake3.find_first_not_of("0123456789abcdef")!=std::string::npos)return false;
            if(!selection.remoteId)return operation=="upload"&&!downloadPresent;
            return operation=="download"&&downloadPresent&&fileId==static_cast<std::uint64_t>(*selection.remoteId)&&
                version==static_cast<std::uint64_t>(*selection.remoteVersion)&&downloadHttpStatus==200&&downloadBytes==localBytes&&downloadBlake3==localBlake3;
        }
    };
    struct SeedOnlyUiGate{
        enum class Phase{Empty,MetadataRunning,MetadataAccepted,SyncRunning,Finished,Failed,Uncertain};
        Phase phase=Phase::Empty;
        std::optional<SeedOnlyUiSelection> selected;
        std::optional<SeedOnlyMetadataProof> proof;
        std::string activeScopeDigest;
        std::optional<SeedOnlyChildTerminal> uncertainChild;
        std::uint64_t generation=0;
        bool begin_metadata(SeedOnlyUiSelection const& value,bool explicitAction){
            if(!explicitAction||!value.structurally_bound()||phase==Phase::MetadataRunning||
                phase==Phase::SyncRunning||phase==Phase::Uncertain)return false;
            ++generation;selected=value;proof.reset();activeScopeDigest.clear();phase=Phase::MetadataRunning;return true;
        }
        bool metadata_terminal(SeedOnlyMetadataProof const& result){
            if(result.generation!=generation||!selected||*selected!=result.selection||phase!=Phase::MetadataRunning)return false;
            if(!result.terminal.known()){uncertainChild=result.terminal;phase=Phase::Uncertain;return false;}
            if(!result.matched_expected_scope()){phase=Phase::Failed;return false;}
            proof=result;phase=Phase::MetadataAccepted;return true;
        }
        void metadata_failed(std::uint64_t g,SeedOnlyChildTerminal const& terminal){
            if(g!=generation||phase!=Phase::MetadataRunning)return;
            proof.reset();
            if(terminal.known())phase=Phase::Failed;
            else{uncertainChild=terminal;phase=Phase::Uncertain;}
        }
        bool begin_sync(SeedOnlyUiSelection const& value,bool explicitAction){
            if(!explicitAction||!value.providerSignedStorage||!value.approvedAuthorities.empty()||!selected||*selected!=value||!proof||proof->generation!=generation||
                proof->selection!=value||!proof->matched_expected_scope()||phase!=Phase::MetadataAccepted)return false;
            // The literal sync-only host route rechecks remote scope immediately
            // before its first mutation. No GUI bool substitutes for this proof.
            activeScopeDigest=proof->scopeDigest;phase=Phase::SyncRunning;proof.reset();return true;
        }
        bool sync_terminal(SeedOnlySyncProof const& result){
            if(result.generation!=generation||!selected||*selected!=result.selection||phase!=Phase::SyncRunning)return false;
            if(!result.terminal.known()){uncertainChild=result.terminal;phase=Phase::Uncertain;return false;}
            if(!result.reported_one_transfer()||result.scopeDigest!=activeScopeDigest){phase=Phase::Failed;return false;}
            // Finished is a typed host result only, not independent byte acceptance.
            phase=Phase::Finished;return true;
        }
        void sync_failed(std::uint64_t g,SeedOnlyChildTerminal const& terminal){
            if(g!=generation||phase!=Phase::SyncRunning)return;
            if(terminal.known())phase=Phase::Failed;
            else{uncertainChild=terminal;phase=Phase::Uncertain;}
        }
        bool selection_changed(){
            if(phase==Phase::MetadataRunning||phase==Phase::SyncRunning||phase==Phase::Uncertain)return false;
            ++generation;selected.reset();proof.reset();activeScopeDigest.clear();phase=Phase::Empty;return true;
        }
        bool confirm_retained_cleanup(std::uint64_t g,SeedOnlyChildTerminal const& terminal){
            if(g!=generation||phase!=Phase::Uncertain||!uncertainChild||!uncertainChild->created||
                !terminal.created||!terminal.known()||terminal.pid!=uncertainChild->pid||
                terminal.creation!=uncertainChild->creation)return false;
            uncertainChild.reset();proof.reset();phase=Phase::Failed;return true;
        }
    };
    // Exact normal profile references only. No default profile, arbitrary
    // credential file, reparse ancestry, or non-managed saved config.
    static bool seed_only_ordinary_profile_reference(fs::path const& input){
        try{
            if(profileId==L"default"||input.empty()||!input.is_absolute()||input.extension()!=L".json")return false;
            auto file=input.filename().stem().wstring();
            if(file.size()!=32||file.find_first_not_of(L"0123456789abcdefABCDEF")!=std::wstring::npos)return false;
            if(!fs::is_regular_file(input)||!fs::equivalent(input.parent_path(),managed_storage_directory()))return false;
            for(auto p=input;!p.empty();){
                auto attrs=GetFileAttributesW(p.c_str());
                if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_REPARSE_POINT))return false;
                auto parent=p.parent_path();if(parent==p)break;p=std::move(parent);
            }
            // Future supervisor must retain an ordinary no-write/no-delete shared
            // read handle on this exact reference through both parsing and child
            // start; a lexical check alone is not a file identity lock.
            return true;
        }catch(...){return false;}
    }
    // Retain the exact managed reference and its ordinary directory chain
    // while admission and the independent one-shot child use its path.
    struct SeedOnlyHeldHandle{
        HANDLE value=nullptr;
        SeedOnlyHeldHandle()=default;
        explicit SeedOnlyHeldHandle(HANDLE h):value(h){}
        ~SeedOnlyHeldHandle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
        SeedOnlyHeldHandle(SeedOnlyHeldHandle const&)=delete;
        SeedOnlyHeldHandle& operator=(SeedOnlyHeldHandle const&)=delete;
        SeedOnlyHeldHandle(SeedOnlyHeldHandle&& other) noexcept:value(std::exchange(other.value,nullptr)){}
        SeedOnlyHeldHandle& operator=(SeedOnlyHeldHandle&& other) noexcept{
            if(this!=&other){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);value=std::exchange(other.value,nullptr);}
            return *this;
        }
    };
    struct SeedOnlyReferenceLease{
        fs::path path;
        std::vector<SeedOnlyHeldHandle> ancestors;
        SeedOnlyHeldHandle file;
        BY_HANDLE_FILE_INFORMATION identity{};
        static bool same_identity(BY_HANDLE_FILE_INFORMATION const& a,BY_HANDLE_FILE_INFORMATION const& b) noexcept{
            return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&
                a.nFileIndexLow==b.nFileIndexLow&&a.nFileSizeHigh==b.nFileSizeHigh&&a.nFileSizeLow==b.nFileSizeLow&&
                a.nNumberOfLinks==1&&b.nNumberOfLinks==1&&CompareFileTime(&a.ftLastWriteTime,&b.ftLastWriteTime)==0;
        }
        bool still_same_reference() const noexcept{
            try{
                BY_HANDLE_FILE_INFORMATION held{},reopened{};
                if(!file.value||!GetFileInformationByHandle(file.value,&held)||!same_identity(identity,held))return false;
                SeedOnlyHeldHandle check(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
                return check.value!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(check.value,&reopened)&&
                    !(reopened.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))&&same_identity(held,reopened);
            }catch(...){return false;}
        }
    };
    static std::shared_ptr<SeedOnlyReferenceLease> retain_seed_only_reference(fs::path const& selected,fs::path const& activeReference){
        try{
            if(!seed_only_ordinary_profile_reference(selected)||!seed_only_ordinary_profile_reference(activeReference)||!fs::equivalent(selected,activeReference))return {};
            auto lease=std::make_shared<SeedOnlyReferenceLease>();
            lease->path=fs::canonical(selected);
            if(!seed_only_ordinary_profile_reference(lease->path))return {};
            // Root-to-leaf directory leases deny rename/delete while allowing
            // ordinary reads/writes to unrelated existing directory contents.
            std::vector<fs::path> chain;
            for(auto p=lease->path.parent_path();!p.empty();){
                if(chain.size()>=64)return {};chain.push_back(p);auto parent=p.parent_path();if(parent==p)break;p=std::move(parent);
            }
            for(auto it=chain.rbegin();it!=chain.rend();++it){
                SeedOnlyHeldHandle h(CreateFileW(it->c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,
                    OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
                BY_HANDLE_FILE_INFORMATION info{};
                if(h.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(h.value,&info)||
                    !(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return {};
                lease->ancestors.push_back(std::move(h));
            }
            lease->file=SeedOnlyHeldHandle(CreateFileW(lease->path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            if(lease->file.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(lease->file.value,&lease->identity)||
                (lease->identity.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||
                lease->identity.nNumberOfLinks!=1||(lease->identity.nFileIndexHigh==0&&lease->identity.nFileIndexLow==0)||
                !seed_only_ordinary_profile_reference(lease->path)||!fs::equivalent(lease->path,activeReference)||!lease->still_same_reference())return {};
            wchar_t volume[MAX_PATH]{},filesystem[32]{};
            if(!GetVolumePathNameW(lease->path.c_str(),volume,MAX_PATH)||wcslen(volume)!=3||
                volume[1]!=L':'||volume[2]!=L'\\'||GetDriveTypeW(volume)!=DRIVE_FIXED||
                !GetVolumeInformationByHandleW(lease->file.value,nullptr,0,nullptr,nullptr,nullptr,filesystem,32)||
                _wcsicmp(filesystem,L"NTFS")!=0)return {};
            // Existing normal parser sees only this retained ordinary reference;
            // no credential values leave the application. The normal child
            // environment can later resolve its DPAPI reference internally.
            if(!seed_only_saved_reference_shape(read_storage_json(lease->path))||!lease->still_same_reference())return {};
            return lease;
        }catch(...){return {};}
    }
    // The companion fingerprint must come from a real independently verified
    // held companion identity, not an environment value or UI text field.
    static std::optional<SeedOnlyUiSelection> bind_seed_only_selection(
        std::shared_ptr<SeedOnlyReferenceLease> const& lease,fs::path const& rootPath,
        fs::path const& statePath,std::wstring const& verifiedCompanionFingerprint,std::wstring const& approvedFile,std::vector<std::string> const& approvedAuthorities,bool providerSignedStorage,std::uint64_t expectedFixtureBytes,std::wstring const& expectedFixtureSha){
        if(!lease||!lease->still_same_reference()||rootPath.empty()||statePath.empty()||
            !rootPath.is_absolute()||!statePath.is_absolute())return std::nullopt;
        auto const& i=lease->identity;
        SeedOnlyUiSelection selected{profileId,rootPath.wstring(),statePath.wstring(),
            lease->path.wstring(),verifiedCompanionFingerprint,approvedFile,approvedAuthorities,providerSignedStorage,expectedFixtureBytes,expectedFixtureSha,
            i.dwVolumeSerialNumber,
            (std::uint64_t(i.nFileIndexHigh)<<32)|i.nFileIndexLow,
            (std::uint64_t(i.nFileSizeHigh)<<32)|i.nFileSizeLow,
            (std::uint64_t(i.ftLastWriteTime.dwHighDateTime)<<32)|i.ftLastWriteTime.dwLowDateTime};
        if(!selected.structurally_bound())return std::nullopt;
        return selected;
    }
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
    // Explicit opt-in test build only; no normal profile or mode is migrated.
    SeedOnlyUiGate seedOnlyGate;
    bool seedOnlyBusy=false;
    std::shared_ptr<SeedOnlyReferenceLease> seedOnlyReferenceHold,seedOnlyCompanionHold;
    std::shared_ptr<wps_future_fixture_lease::UploadLease> seedOnlyFixtureHold;
    std::shared_ptr<wps_future_fixture_lease::DownloadLease> seedOnlyDownloadHold;
    std::shared_ptr<seed_only_one_shot::Result> seedOnlyUnresolved;
    bool seed_only_ui_blocking() const noexcept{
        return seedOnlyBusy||bool(seedOnlyUnresolved)||bool(seedOnlyFixtureHold)||bool(seedOnlyDownloadHold)||seedOnlyGate.phase==SeedOnlyUiGate::Phase::Uncertain;
    }
    static std::wstring seed_only_companion_hash(HANDLE file){
        // BCrypt hash object storage must outlive the hash handle.
        std::vector<unsigned char> object,buffer(65536),digest(32);
        struct Crypto{
            BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;
            ~Crypto(){if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);}
        } crypto;
        DWORD objectLength=0,hashLength=0,got=0;
        if(BCryptOpenAlgorithmProvider(&crypto.alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0||
            BCryptGetProperty(crypto.alg,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectLength),sizeof(objectLength),&got,0)<0||
            BCryptGetProperty(crypto.alg,BCRYPT_HASH_LENGTH,reinterpret_cast<PUCHAR>(&hashLength),sizeof(hashLength),&got,0)<0||
            objectLength==0||objectLength>1024*1024||hashLength!=32)return {};
        object.resize(objectLength);
        if(BCryptCreateHash(crypto.alg,&crypto.hash,object.data(),objectLength,nullptr,0,0)<0)return {};
        LARGE_INTEGER zero{};if(!SetFilePointerEx(file,zero,nullptr,FILE_BEGIN))return {};
        for(;;){DWORD n=0;if(!ReadFile(file,buffer.data(),static_cast<DWORD>(buffer.size()),&n,nullptr))return {};
            if(!n)break;if(BCryptHashData(crypto.hash,buffer.data(),n,0)<0)return {};}
        if(BCryptFinishHash(crypto.hash,digest.data(),32,0)<0||!SetFilePointerEx(file,zero,nullptr,FILE_BEGIN))return {};
        static constexpr wchar_t hex[]=L"0123456789ABCDEF";std::wstring answer;answer.reserve(64);
        for(auto b:digest){answer.push_back(hex[b>>4]);answer.push_back(hex[b&15]);}return answer;
    }
    static std::shared_ptr<SeedOnlyReferenceLease> retain_seed_only_companion(){
        try{
            auto path=executable_dir()/L"cloudsync.exe";auto lease=std::make_shared<SeedOnlyReferenceLease>();
            std::vector<fs::path> chain;
            for(auto p=path.parent_path();!p.empty();){if(chain.size()>=64)return {};chain.push_back(p);auto parent=p.parent_path();if(parent==p)break;p=std::move(parent);}
            for(auto it=chain.rbegin();it!=chain.rend();++it){
                SeedOnlyHeldHandle h(CreateFileW(it->c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,
                    OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));BY_HANDLE_FILE_INFORMATION i{};
                if(h.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(h.value,&i)||
                    !(i.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return {};
                lease->ancestors.push_back(std::move(h));
            }
            lease->path=fs::canonical(path);
            lease->file=SeedOnlyHeldHandle(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            if(lease->file.value==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(lease->file.value,&lease->identity)||
                (lease->identity.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||
                lease->identity.nNumberOfLinks!=1||(lease->identity.nFileIndexHigh==0&&lease->identity.nFileIndexLow==0)||!lease->still_same_reference())return {};
            const std::wstring expected=CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA;
            if(expected.size()!=64||seed_only_companion_hash(lease->file.value)!=expected||!lease->still_same_reference())return {};
            return lease;
        }catch(...){return {};}
    }
    struct SeedOnlyEnvironmentWiper{
        std::vector<wchar_t>& environment;
        ~SeedOnlyEnvironmentWiper(){if(!environment.empty())SecureZeroMemory(environment.data(),environment.size()*sizeof(wchar_t));}
    };
    static SeedOnlyChildTerminal seed_only_terminal(seed_only_one_shot::Result const& result){
        SeedOnlyChildTerminal t;t.created=result.process_created;t.started=result.started;
        t.directExit=result.direct_exit_confirmed;t.jobZero=result.job_zero_confirmed;t.cleanupConfirmed=result.cleanup_confirmed;
        // Actual returned pre-start refusal/failed CreateProcess has no child or
        // retained handles. Never infer this from an exception/default result.
        if(!result.process_created&&!result.started&&!result.job_assigned&&!result.unresolved_child&&!result.unresolved_job&&
            (result.outcome==seed_only_one_shot::Outcome::refused_before_start||result.outcome==seed_only_one_shot::Outcome::launch_failed)){
            t.jobZero=true;t.cleanupConfirmed=true;
        }
        t.pid=result.child_pid.value_or(0);t.creation=result.child_creation_filetime.value_or(0);
        if(result.exit_code)t.exitCode=static_cast<std::uint32_t>(*result.exit_code);return t;
    }
    bool seed_only_visible_reference_matches(fs::path const& selected){
        if(!seed_only_ordinary_profile_reference(selected))return false;
        auto active=std::wstring(storageConfig.Text());
        if(!active.empty())return seed_only_ordinary_profile_reference(fs::path(active))&&fs::equivalent(selected,fs::path(active));
        // Fresh saved-but-not-connected profile: require the sole exact normal
        // generated reference in its own managed storage, chosen visibly.
        unsigned count=0;bool match=false;
        for(auto const& e:fs::directory_iterator(managed_storage_directory())){
            if(e.path().extension()!=L".json")continue;
            if(!seed_only_ordinary_profile_reference(e.path()))return false;
            ++count;if(fs::equivalent(selected,e.path()))match=true;
        }
        return count==1&&match;
    }
    void seed_only_check_retained_cleanup(){
        if(seedOnlyBusy||seedOnlyGate.phase!=SeedOnlyUiGate::Phase::Uncertain||!seedOnlyUnresolved||
            !seedOnlyUnresolved->unresolved_child||!seedOnlyUnresolved->unresolved_job){
            settings_message(L"No exact retained cleanup proof is currently available. The test remains blocked.",2);return;
        }
        auto& evidence=*seedOnlyUnresolved;
        seed_only_one_shot::confirm_exit(evidence,evidence.unresolved_child.get(),evidence.unresolved_job.get());
        if(!seedOnlyGate.confirm_retained_cleanup(seedOnlyGate.generation,seed_only_terminal(evidence))){
            settings_message(L"Dedicated test cleanup is not yet confirmed. No new child will start.",2);return;
        }
        seedOnlyUnresolved.reset();seedOnlyReferenceHold.reset();seedOnlyCompanionHold.reset();seedOnlyFixtureHold.reset();seedOnlyDownloadHold.reset();
        // Historical pending-recovery lease no longer exists.
        refresh_quit_instance();
        settings_message(L"Dedicated test child cleanup confirmed. The previous test remains unsuccessful; a new explicit metadata check is required.",2);
    }
// Historical owner-specific pending recovery dialog intentionally retired from distributable source.
    winrt::fire_and_forget seed_only_test_dialog(){
        auto lifetime=get_strong();winrt::apartment_context ui;
        if(seed_only_ui_blocking()||child||cloudServer||quitting||rebuilding||wizardActive||wpsSetup||storageEditorOpen||storageTestBusy||
            !registered_root().empty()||mode()!=3){
            settings_message(L"Disconnect and close other WPS dialogs before the dedicated test.",2);co_return;
        }
        struct BusyGuard{bool& busy;std::function<void()> refresh;~BusyGuard(){busy=false;try{refresh();}catch(...){}}};
        BusyGuard busyGuard{seedOnlyBusy,[this]{refresh_quit_instance();}};seedOnlyBusy=true;refresh_quit_instance();
        std::shared_ptr<SeedOnlyReferenceLease> referenceLease,companionLease;
        std::shared_ptr<wps_future_fixture_lease::UploadLease> fixtureLease;
        std::shared_ptr<wps_future_fixture_lease::DownloadLease> downloadLease;
        std::optional<SeedOnlyUiSelection> selection;
        std::shared_ptr<seed_only_one_shot::Result> metadataResult,syncResult;
        bool metadataReturned=false,syncReturned=false;
        std::uint64_t generation=0;
        try{
            require_known_profile_mode();
            auto content=settings.Content().as<FrameworkElement>();
            ContentDialog dialog;dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
            dialog.Title(text(hstring(ui::chinese()?L"WPS 专用一次性测试":L"Dedicated WPS one-shot test"),20,true));
            auto form=StackPanel();form.Spacing(10);
            form.Children().Append(text(hstring(ui::chinese()?L"先只读确认专用云端文件夹为空，不同步、不删除。仅允许一个合成测试文件。":L"First verify the dedicated remote folder is empty, without syncing or deleting. Only one synthetic test file is allowed.")));
            TextBox config,local,index,name;
            config.Header(box_value(hstring(ui::chinese()?L"本工作区已保存配置引用":L"Saved reference in this workspace")));config.Text(storageConfig.Text());
            local.Header(box_value(hstring(ui::chinese()?L"独立测试本地目录":L"Dedicated test root")));local.Text(root.Text());
            index.Header(box_value(hstring(ui::chinese()?L"独立测试索引目录":L"Dedicated test index")));index.Text(state.Text());
            name.Header(box_value(hstring(ui::chinese()?L"获准的合成文件名（ASCII）":L"Approved synthetic filename (ASCII)")));
            form.Children().Append(config);form.Children().Append(local);form.Children().Append(index);form.Children().Append(name);
            dialog.Content(form);dialog.PrimaryButtonText(hstring(ui::chinese()?L"只读检查范围":L"Check scope read-only"));
            dialog.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
            if(co_await dialog.ShowAsync()!=ContentDialogResult::Primary)co_return;
            auto selected=fs::path(std::wstring(config.Text()));auto rootPath=fs::path(std::wstring(local.Text())),statePath=fs::path(std::wstring(index.Text()));
            auto approved=std::wstring(name.Text());
            bool providerSignedStorage=false;std::uint64_t expectedFixtureBytes=0;std::wstring expectedFixtureSha;
            fs::path ownerFixture;
            wps_future_fixture_lease::OwnerDirectoryIdentity ownerRoot,ownerState,ownerParent;
#ifdef CLOUDSYNC_WPS_SEED_ONLY_PROVIDER_SIGNED_STORAGE
            providerSignedStorage=true;expectedFixtureBytes=CLOUDSYNC_WPS_SEED_ONLY_OWNER_BYTES;expectedFixtureSha=CLOUDSYNC_WPS_SEED_ONLY_OWNER_SHA;
            ownerFixture=fs::path(CLOUDSYNC_WPS_SEED_ONLY_OWNER_FIXTURE).lexically_normal();
            ownerRoot={CLOUDSYNC_WPS_SEED_ONLY_OWNER_VOLUME,CLOUDSYNC_WPS_SEED_ONLY_OWNER_ROOT_FILEID};
            ownerState={CLOUDSYNC_WPS_SEED_ONLY_OWNER_VOLUME,CLOUDSYNC_WPS_SEED_ONLY_OWNER_STATE_FILEID};
            ownerParent={CLOUDSYNC_WPS_SEED_ONLY_OWNER_VOLUME,CLOUDSYNC_WPS_SEED_ONLY_OWNER_PARENT_FILEID};
            if(profileId!=CLOUDSYNC_WPS_SEED_ONLY_OWNER_PROFILE||approved!=CLOUDSYNC_WPS_SEED_ONLY_OWNER_FILE||
                fs::canonical(rootPath)!=fs::canonical(fs::path(CLOUDSYNC_WPS_SEED_ONLY_OWNER_ROOT))||
                fs::canonical(statePath)!=fs::canonical(fs::path(CLOUDSYNC_WPS_SEED_ONLY_OWNER_STATE))||
                !wps_future_fixture_lease::expected_sha(expectedFixtureSha)||!wps_future_fixture_lease::expected_bytes_ok(expectedFixtureBytes)||!ownerRoot.valid()||!ownerState.valid()||!ownerParent.valid())
                throw std::runtime_error("Owner dedicated fixture tuple refused");
#endif
            if(!seed_only_approved_basename(approved)||(!providerSignedStorage&&!approved.starts_with(L"dot-wps-"))||
                !seed_only_visible_reference_matches(selected)||!fs::is_directory(rootPath)||!fs::is_directory(statePath))
                throw std::runtime_error("Dedicated test selection refused");
            setup_ui::Values folders;folders.local_folder=rootPath.wstring();folders.state_folder=statePath.wstring();
            if(!setup_ui::folder_problem(folders).empty())throw std::runtime_error("Dedicated test roots refused");
            rootPath=fs::canonical(rootPath);statePath=fs::canonical(statePath);
            referenceLease=retain_seed_only_reference(selected,selected);companionLease=retain_seed_only_companion();
            if(!referenceLease||!companionLease)throw std::runtime_error("Saved-reference or companion identity refused");
            auto authorities=seed_only_approved_storage_authorities();if(!authorities||(providerSignedStorage&&!authorities->empty()))throw std::runtime_error("Dedicated authority configuration refused");
            selection=bind_seed_only_selection(referenceLease,rootPath,statePath,CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA,approved,*authorities,providerSignedStorage,expectedFixtureBytes,expectedFixtureSha);
            if(!selection||!seedOnlyGate.begin_metadata(*selection,true))throw std::runtime_error("Metadata gate refused");
            generation=seedOnlyGate.generation;
            seed_only_one_shot::ValidatedLaunch meta;
            meta.cli=companionLease->path;meta.root=rootPath;meta.state=statePath;meta.storage=referenceLease->path;
            meta.retained_cli_handle=companionLease->file.value;meta.action=seed_only_one_shot::Action::MetadataOnly;
            meta.approved_file=to_string(hstring(approved));
            meta.storage_authorities=selection->approvedAuthorities;meta.provider_signed_storage=selection->providerSignedStorage;
            settings_message(L"Checking dedicated WPS scope read-only…",0);
            co_await winrt::resume_background();
            try{
                metadataResult=std::make_shared<seed_only_one_shot::Result>();
                auto environment=child_environment(L"",L"",referenceLease->path.wstring());
                SeedOnlyEnvironmentWiper wipe{environment};
                *metadataResult=seed_only_one_shot::run(meta,std::move(environment),120000);metadataReturned=true;
            }catch(...){}
            co_await ui;
            if(!metadataResult||!metadataReturned){seedOnlyGate.metadata_failed(generation,{});seedOnlyUnresolved=metadataResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;
                settings_message(L"Dedicated metadata command outcome is uncertain. No synchronization was started.",2);co_return;}
            auto terminal=seed_only_terminal(*metadataResult);
            if(!metadataResult->preflight){seedOnlyGate.metadata_failed(generation,terminal);}
            else{
                auto const& m=*metadataResult->preflight;
                // Typed v3 result carries only the host-proven local component and exact owner list.
                if(m.approved_authorities!=selection->approvedAuthorities||m.provider_signed_storage!=selection->providerSignedStorage)seedOnlyGate.metadata_failed(generation,terminal);
                else{
                    SeedOnlyMetadataProof proof{generation,*selection,terminal,m.remote_scope_matched,m.host_qualified,m.actual_sync,
                        static_cast<std::uint32_t>(m.remote_count),static_cast<std::uint32_t>(m.expected_count),m.scope_digest,m.local_component};
                    seedOnlyGate.metadata_terminal(proof);
                }
            }
            if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Uncertain){
                seedOnlyUnresolved=metadataResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;
                settings_message(L"Dedicated metadata command cleanup is uncertain. No new child will start.",2);co_return;}
            if(seedOnlyGate.phase!=SeedOnlyUiGate::Phase::MetadataAccepted){
                settings_message(L"Dedicated WPS remote scope was not verified empty. No synchronization was started.",2);co_return;}
            // Only explicit special-only provider-signed policy plus owner fixture tuple may offer transfer.
            // Static V3 metadata remains read-only; no URL or authority from provider output activates anything.
            if(!selection->providerSignedStorage){
                seedOnlyGate.selection_changed();
                settings_message(ui::chinese()?L"WPS 专用范围已匹配，远端文件数为 0。服务端返回的本地文件夹名已通过格式校验；未验证本地目录，也未开始上传。":L"WPS test scope matched: zero remote files. The host-derived local folder name passed format validation; no local directory was verified and no upload was started.",1);co_return;
            }
            auto digest=seedOnlyGate.proof->scopeDigest;auto component=seedOnlyGate.proof->localComponent;
            if(!wps_future_mapping_v3::safe_component(component))throw std::runtime_error("Host local component rejected");
            ContentDialog confirm;confirm.XamlRoot(content.XamlRoot());confirm.RequestedTheme(content.ActualTheme());
            confirm.Title(text(hstring(ui::chinese()?L"只读范围检查通过":L"Read-only scope matched"),20,true));
            confirm.Content(text(hstring(ui::chinese()?L"已核验专用远端范围为空。继续后仅在已批准的私人本地测试目录内创建并核验既定合成样本，再向 WPS 正常签名的存储端点执行一次上传。不会开启连续同步、删除或文件按需。":L"The dedicated remote scope is empty. Continue to create and verify only the approved synthetic fixture in the approved private local test root, then upload once to the normal provider-signed WPS storage endpoint. No watch, deletion or Files On-Demand.")));
            confirm.PrimaryButtonText(hstring(ui::chinese()?L"执行一次测试上传":L"Run one test upload"));confirm.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));confirm.DefaultButton(ContentDialogButton::Close);
            if(co_await confirm.ShowAsync()!=ContentDialogResult::Primary){seedOnlyGate.selection_changed();co_return;}
            if(child||cloudServer||quitting||rebuilding||mode()!=3||!registered_root().empty()||!referenceLease->still_same_reference()||
                !companionLease->still_same_reference()||!seed_only_visible_reference_matches(selected))
                throw std::runtime_error("Dedicated test identity changed");
            // Explicit confirmation has occurred. Only the compile-time approved owner tuple can materialize.
            co_await winrt::resume_background();
            try{auto made=wps_future_fixture_lease::materialize_owned_upload(rootPath,statePath,ownerFixture,component,approved,
                    selection->expectedFixtureBytes,selection->expectedFixtureSha,ownerRoot,ownerState,ownerParent,[](HANDLE file){return seed_only_companion_hash(file);});
                if(made)fixtureLease=std::make_shared<wps_future_fixture_lease::UploadLease>(std::move(*made));}catch(...){}
            co_await ui;
            if(!fixtureLease||!fixtureLease->unchanged()||!wps_future_fixture_lease::owner_ids_match(fixtureLease->directory_chain,fixtureLease->state_chain,ownerRoot,ownerState,ownerParent)||child||cloudServer||quitting||rebuilding||mode()!=3||!registered_root().empty()||
                !referenceLease->still_same_reference()||!companionLease->still_same_reference()||!seed_only_visible_reference_matches(selected))
                throw std::runtime_error("Owned synthetic materialization or retained identity refused; partial owned fixture may remain");
            if(!seedOnlyGate.begin_sync(*selection,true))throw std::runtime_error("Dedicated test proof no longer current");
            seed_only_one_shot::ValidatedLaunch sync=meta;sync.action=seed_only_one_shot::Action::SyncOnce;sync.prior_scope_digest=digest;
            settings_message(L"Running one dedicated WPS test upload…",0);
            co_await winrt::resume_background();
            try{
                syncResult=std::make_shared<seed_only_one_shot::Result>();
                auto environment=child_environment(L"",L"",referenceLease->path.wstring());
                SeedOnlyEnvironmentWiper wipe{environment};
                *syncResult=seed_only_one_shot::run(sync,std::move(environment),120000);syncReturned=true;
            }catch(...){}
            co_await ui;
            if(!syncResult||!syncReturned){seedOnlyGate.sync_failed(generation,{});seedOnlyUnresolved=syncResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyFixtureHold=fixtureLease;seedOnlyDownloadHold=downloadLease;
                settings_message(L"Dedicated test outcome is uncertain. No new child will start.",2);co_return;}
            auto final=seed_only_terminal(*syncResult);
            if(!syncResult->sync){seedOnlyGate.sync_failed(generation,final);}
            else{
                auto const& result=*syncResult->sync;SeedOnlySyncProof proof;
                proof.generation=generation;proof.selection=*selection;proof.terminal=final;
                proof.remoteCount=static_cast<std::uint32_t>(result.remote_count);proof.fileId=result.file_id>0?static_cast<std::uint64_t>(result.file_id):0;
                proof.version=result.version>0?static_cast<std::uint64_t>(result.version):0;proof.name=std::wstring(to_hstring(result.name));
                proof.scopeDigest=result.scope_digest;proof.operation=result.operation;proof.localBytes=result.local_bytes;
                proof.localBlake3=result.local_blake3;proof.downloadPresent=result.download.has_value();
                if(result.download){proof.downloadBytes=result.download->bytes;proof.downloadHttpStatus=result.download->http_status;proof.downloadBlake3=result.download->blake3;}
                seedOnlyGate.sync_terminal(proof);
            }
            if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Uncertain){seedOnlyUnresolved=syncResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyFixtureHold=fixtureLease;seedOnlyDownloadHold=downloadLease;
                settings_message(L"Dedicated upload cleanup is uncertain. No new child will start.",2);co_return;}
            if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Finished&&syncResult->sync){
                auto const& result=*syncResult->sync;
                settings_message(L"Dedicated upload reported accepted file "+std::wstring(to_hstring(result.name))+L" (ID "+std::to_wstring(result.file_id)+
                    L", version "+std::to_wstring(result.version)+L", bytes "+std::to_wstring(result.local_bytes)+L"). Independent byte verification is still required.",1);
                // The prior typed upload has clean exit/job closure and exact approved bytes. A separate
                // explicit action archives only our exact local synthetic copy, preserving original reference.
                auto first=result;
                bool uploadLocalProof=false;co_await winrt::resume_background();
                try{uploadLocalProof=fixtureLease&&fixtureLease->unchanged()&&wps_future_fixture_lease::owner_ids_match(fixtureLease->directory_chain,fixtureLease->state_chain,ownerRoot,ownerState,ownerParent)&&
                    seed_only_companion_hash(fixtureLease->file.handle.value)==selection->expectedFixtureSha&&referenceLease->still_same_reference()&&companionLease->still_same_reference();}catch(...){}
                co_await ui;
                if(!uploadLocalProof||!seed_only_visible_reference_matches(selected)){settings_message(L"The upload reported a typed result, but retained local fixture identity or SHA-256 could not be reverified. No download will start.",2);co_return;}
                ContentDialog prepareDownload;prepareDownload.XamlRoot(content.XamlRoot());prepareDownload.RequestedTheme(content.ActualTheme());
                prepareDownload.Title(text(hstring(ui::chinese()?L"准备下载验证":L"Prepare download verification"),20,true));
                prepareDownload.Content(text(hstring(ui::chinese()?L"单次上传已返回文件版本。继续后仅将刚才创建的本地合成副本移到私人样本目录（保留原始参考），然后按返回的文件与版本重新只读核验范围。":L"The one-shot upload returned a file version. Continue to move only the newly created local synthetic copy to the private fixture directory (preserving the original reference), then recheck the remote scope read-only using the returned file and version.")));
                prepareDownload.PrimaryButtonText(hstring(ui::chinese()?L"保留副本并检查下载":L"Archive copy and check download"));prepareDownload.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));prepareDownload.DefaultButton(ContentDialogButton::Close);
                if(co_await prepareDownload.ShowAsync()!=ContentDialogResult::Primary)co_return;
                if(!fixtureLease||!fixtureLease->unchanged()||!wps_future_fixture_lease::owner_ids_match(fixtureLease->directory_chain,fixtureLease->state_chain,ownerRoot,ownerState,ownerParent)||child||cloudServer||quitting||rebuilding||mode()!=3||!registered_root().empty()||
                    !referenceLease->still_same_reference()||!companionLease->still_same_reference()||!seed_only_visible_reference_matches(selected))throw std::runtime_error("Prior upload fixture identity changed");
                co_await winrt::resume_background();
                try{auto prepared=wps_future_fixture_lease::archive_owned_upload(std::move(*fixtureLease),ownerFixture,[](HANDLE file){return seed_only_companion_hash(file);});
                    if(prepared)downloadLease=std::make_shared<wps_future_fixture_lease::DownloadLease>(std::move(*prepared));}catch(...){}
                co_await ui;
                if(!downloadLease||!downloadLease->unchanged()||!wps_future_fixture_lease::owner_ids_match(downloadLease->directory_chain,downloadLease->state_chain,ownerRoot,ownerState,ownerParent))throw std::runtime_error("Own archive/absent download target proof refused; retained fixture may remain");
                fixtureLease.reset();
                auto later=*selection;later.remoteId=first.file_id;later.remoteVersion=first.version;
                if(!seedOnlyGate.begin_metadata(later,true))throw std::runtime_error("Fresh known-file metadata gate refused");
                selection=later;generation=seedOnlyGate.generation;metadataResult.reset();metadataReturned=false;syncResult.reset();syncReturned=false;
                auto check=meta;check.remote_id=first.file_id;check.remote_version=first.version;check.prior_scope_digest.reset();
                settings_message(L"Checking the exact uploaded file and version read-only…",0);
                co_await winrt::resume_background();
                try{metadataResult=std::make_shared<seed_only_one_shot::Result>();auto environment=child_environment(L"",L"",referenceLease->path.wstring());SeedOnlyEnvironmentWiper wipe{environment};
                    *metadataResult=seed_only_one_shot::run(check,std::move(environment),120000);metadataReturned=true;}catch(...){}
                co_await ui;
                if(!metadataResult||!metadataReturned){seedOnlyGate.metadata_failed(generation,{});seedOnlyUnresolved=metadataResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyDownloadHold=downloadLease;
                    settings_message(L"Known-file metadata outcome is uncertain. No download was started.",2);co_return;}
                auto knownTerminal=seed_only_terminal(*metadataResult);
                if(!metadataResult->preflight)seedOnlyGate.metadata_failed(generation,knownTerminal);
                else{auto const& known=*metadataResult->preflight;
                    if(!known.provider_signed_storage||!known.approved_authorities.empty()||known.local_component!=component)seedOnlyGate.metadata_failed(generation,knownTerminal);
                    else{SeedOnlyMetadataProof knownProof{generation,*selection,knownTerminal,known.remote_scope_matched,known.host_qualified,known.actual_sync,
                        static_cast<std::uint32_t>(known.remote_count),static_cast<std::uint32_t>(known.expected_count),known.scope_digest,known.local_component};seedOnlyGate.metadata_terminal(knownProof);}}
                if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Uncertain){seedOnlyUnresolved=metadataResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyDownloadHold=downloadLease;
                    settings_message(L"Known-file metadata cleanup is uncertain. No download was started.",2);co_return;}
                if(seedOnlyGate.phase!=SeedOnlyUiGate::Phase::MetadataAccepted||!downloadLease->unchanged()||!wps_future_fixture_lease::owner_ids_match(downloadLease->directory_chain,downloadLease->state_chain,ownerRoot,ownerState,ownerParent)){settings_message(L"Known uploaded file or absent local destination was not verified. No download was started.",2);co_return;}
                auto downloadDigest=seedOnlyGate.proof->scopeDigest;
                ContentDialog confirmDownload;confirmDownload.XamlRoot(content.XamlRoot());confirmDownload.RequestedTheme(content.ActualTheme());
                confirmDownload.Title(text(hstring(ui::chinese()?L"已核验文件版本":L"Exact file version matched"),20,true));
                confirmDownload.Content(text(hstring(ui::chinese()?L"只读检查确认是刚才上传的单个文件版本，且本地目标仍不存在。执行一次下载并按私人原始合成样本的大小与 SHA-256 独立校验。":L"The fresh read-only check matched the exact uploaded file version and the local target remains absent. Download once and independently verify size and SHA-256 against the private original synthetic reference.")));
                confirmDownload.PrimaryButtonText(hstring(ui::chinese()?L"执行一次测试下载":L"Run one test download"));confirmDownload.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));confirmDownload.DefaultButton(ContentDialogButton::Close);
                if(co_await confirmDownload.ShowAsync()!=ContentDialogResult::Primary){seedOnlyGate.selection_changed();co_return;}
                if(!downloadLease->unchanged()||!wps_future_fixture_lease::owner_ids_match(downloadLease->directory_chain,downloadLease->state_chain,ownerRoot,ownerState,ownerParent)||child||cloudServer||quitting||rebuilding||mode()!=3||!registered_root().empty()||
                    !referenceLease->still_same_reference()||!companionLease->still_same_reference()||!seed_only_visible_reference_matches(selected)||!seedOnlyGate.begin_sync(*selection,true))throw std::runtime_error("Known-file download proof changed");
                auto download=check;download.action=seed_only_one_shot::Action::SyncOnce;download.prior_scope_digest=downloadDigest;
                settings_message(L"Running one dedicated WPS test download…",0);co_await winrt::resume_background();
                try{syncResult=std::make_shared<seed_only_one_shot::Result>();auto environment=child_environment(L"",L"",referenceLease->path.wstring());SeedOnlyEnvironmentWiper wipe{environment};
                    *syncResult=seed_only_one_shot::run(download,std::move(environment),120000);syncReturned=true;}catch(...){}
                co_await ui;
                if(!syncResult||!syncReturned){seedOnlyGate.sync_failed(generation,{});seedOnlyUnresolved=syncResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyDownloadHold=downloadLease;
                    settings_message(L"Dedicated download outcome is uncertain. No new child will start.",2);co_return;}
                auto downloadTerminal=seed_only_terminal(*syncResult);
                if(!syncResult->sync)seedOnlyGate.sync_failed(generation,downloadTerminal);
                else{auto const& received=*syncResult->sync;SeedOnlySyncProof downloaded;
                    downloaded.generation=generation;downloaded.selection=*selection;downloaded.terminal=downloadTerminal;downloaded.remoteCount=static_cast<std::uint32_t>(received.remote_count);
                    downloaded.fileId=received.file_id>0?static_cast<std::uint64_t>(received.file_id):0;downloaded.version=received.version>0?static_cast<std::uint64_t>(received.version):0;downloaded.name=std::wstring(to_hstring(received.name));
                    downloaded.scopeDigest=received.scope_digest;downloaded.operation=received.operation;downloaded.localBytes=received.local_bytes;downloaded.localBlake3=received.local_blake3;
                    downloaded.downloadPresent=received.download.has_value();if(received.download){downloaded.downloadBytes=received.download->bytes;downloaded.downloadHttpStatus=received.download->http_status;downloaded.downloadBlake3=received.download->blake3;}
                    if(received.local_blake3!=first.local_blake3||received.local_bytes!=first.local_bytes)seedOnlyGate.sync_failed(generation,downloadTerminal);else seedOnlyGate.sync_terminal(downloaded);}
                if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Uncertain){seedOnlyUnresolved=syncResult;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyDownloadHold=downloadLease;
                    settings_message(L"Dedicated download cleanup is uncertain. No new child will start.",2);co_return;}
                if(seedOnlyGate.phase!=SeedOnlyUiGate::Phase::Finished){settings_message(L"Dedicated download did not return the exact prior file/version/bytes witness.",2);co_return;}
                bool bytesVerified=false;co_await winrt::resume_background();
                try{bytesVerified=wps_future_fixture_lease::owner_ids_match(downloadLease->directory_chain,downloadLease->state_chain,ownerRoot,ownerState,ownerParent)&&referenceLease->still_same_reference()&&companionLease->still_same_reference()&&wps_future_fixture_lease::independently_verify_download(*downloadLease,[](HANDLE file){return seed_only_companion_hash(file);});}catch(...){}
                co_await ui;
                if(!bytesVerified){settings_message(L"Download returned a typed result, but the independent local size/SHA-256 verification failed. No retry will start.",2);co_return;}
                settings_message(ui::chinese()?L"单次上传与下载均已完成，下载文件的大小和 SHA-256 与私人合成样本一致。未开启连续同步或删除。":L"One-shot upload and download completed. The downloaded file size and SHA-256 match the private synthetic reference. Continuous synchronization and deletion were not enabled.",1);
            }else if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Failed&&syncResult->storage_authority&&
                syncResult->outcome==seed_only_one_shot::Outcome::storage_authority_required&&final.known()&&!final.success()){
                auto const& authority=*syncResult->storage_authority;
                if(seed_only_valid_storage_authority(authority.host)&&authority.port==443&&!authority.approved&&!authority.storage_request&&
                    (authority.purpose=="upload"||authority.purpose=="download")&&
                    std::find(selection->approvedAuthorities.begin(),selection->approvedAuthorities.end(),authority.host)==selection->approvedAuthorities.end()){
                    settings_message(L"WPS reported an unapproved storage authority: "+std::wstring(to_hstring(authority.host))+
                        L":443 ("+std::wstring(to_hstring(authority.purpose))+L"). No storage request was sent and no retry will start. Independent approval and a fresh scope check are required.",2);
                }else settings_message(L"Dedicated WPS upload did not return a verified typed result.",2);
            }else settings_message(L"Dedicated WPS upload did not return a verified typed result. No continuous synchronization was started.",2);
        }catch(...){
            // Keep a possibly-started child and its identity leases if completion
            // could not be observed. Do not expose provider errors or credentials.
            if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::MetadataRunning||seedOnlyGate.phase==SeedOnlyUiGate::Phase::SyncRunning){
                bool syncing=seedOnlyGate.phase==SeedOnlyUiGate::Phase::SyncRunning;
                auto observed=syncing?syncResult:metadataResult;
                auto terminal=observed&&(syncing?syncReturned:metadataReturned)?seed_only_terminal(*observed):SeedOnlyChildTerminal{};
                if(syncing)seedOnlyGate.sync_failed(generation,terminal);
                else seedOnlyGate.metadata_failed(generation,terminal);
                if(seedOnlyGate.phase==SeedOnlyUiGate::Phase::Uncertain){
                    seedOnlyUnresolved=observed;seedOnlyReferenceHold=referenceLease;seedOnlyCompanionHold=companionLease;seedOnlyFixtureHold=fixtureLease;seedOnlyDownloadHold=downloadLease;
                }
            }
            try{settings_message(L"Dedicated WPS test stopped without an accepted outcome.",2);}catch(...){}
        }
    }
#endif
    struct ReconnectBindingError : std::runtime_error {
        ReconnectBindingError():std::runtime_error(to_string(hstring(ui::chinese()?
            L"无法核实工作区与索引的绑定。请恢复原目录和索引，或为新工作区选择两个独立目录。":
            L"Cannot verify the workspace and index. Restore the original folders or choose two independent folders for a new workspace."))){}
    };
    void launch(bool preserveFirstWizardHold=false){
        if(freshRecoveryBusy)throw std::runtime_error(to_string(hstring(fresh_recovery_wait_message())));
        if(workspaceRetireBusy||workspaceRetirementUncertain||workspaceRetiredConfirmed||profile_retired_marker(profileId)||profile_retirement_pending(profileId))throw std::runtime_error("Workspace removal is active, uncertain or complete");
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        if(seed_only_ui_blocking())throw std::runtime_error("Wait for the dedicated WPS test to finish or resolve cleanup before connecting.");
#endif
        require_known_profile_mode();
        if(directSelectionBusy||manualExclusionEditorBusy)throw std::runtime_error("Close the folder selection or exclusion editor before connecting.");
        if(child)return;
        firstWizardRetryHoldChild=nullptr;
        directPendingFirstChild=nullptr;directPendingFullPass=false;directPendingFirstUseId.clear();
        directFirstUseFailure.clear();directMoveStartupHold=false;pendingMoveReason=false;pendingS3Reason=false;wpsStartup.reset();tlsStartupFailure=TlsStartupFailure::None;
        nativeCfFirstUseStage=native_cf_first_use_notice::Stage::None;
        auto selectedMode=mode();
        std::wstring endpoint(server.Text()),folder(root.Text()),db(state.Text()),secret(token.Password());
        std::wstring config(storageConfig.Text()),password(selectedMode==2?std::wstring(repositoryPassword.Password()):L""),label(repositoryLabel.Text());
        // The GUI validates paths in its own CWD; the child starts beside the
        // executable. Snapshot the same paths for validation, binding and launch.
        const auto callerCwd=fs::current_path(),childCwd=executable_dir();
        folder=launch_path_snapshot::in_caller(fs::path(setup_ui::trim_copy(folder)),callerCwd).wstring();
        db=launch_path_snapshot::in_caller(fs::path(setup_ui::trim_copy(db)),callerCwd).wstring();
        const auto originalConfig=config;fs::path configInput;
        if(selectedMode!=0){configInput=fs::path(config);config=launch_path_snapshot::in_caller(configInput,callerCwd).wstring();}
        setup_ui::Values folderValues;folderValues.local_folder=folder;folderValues.state_folder=db;
        if(auto problem=setup_ui::folder_problem(folderValues);!problem.empty())throw std::runtime_error(to_string(hstring(problem)));
        if(selectedMode==0&&((!endpoint.starts_with(L"http://")&&!endpoint.starts_with(L"https://"))||secret.size()<16))throw std::runtime_error("Enter a server URL and an access token of at least 16 characters.");
        if(selectedMode!=0&&!fs::is_regular_file(config))throw std::runtime_error("Select a storage configuration JSON file.");
        if(selectedMode!=0&&!configInput.is_absolute()){
            // A legacy relative config may previously have selected another
            // entry under the agent's CWD. Never silently rebind that destination.
            auto legacy=launch_path_snapshot::legacy_child_config(configInput,callerCwd,childCwd);
            if(!legacy||(*legacy!=fs::path(config)&&!workspace_reconnect_guard::same_existing_file_entry(config,legacy->wstring())))
                throw std::runtime_error(to_string(hstring(ui::chinese()?L"存储配置的相对路径在程序与同步代理中不一致。请选择绝对路径后再连接。":L"The relative storage configuration path is ambiguous. Select an absolute path before connecting.")));
        }
        if(selectedMode==2&&(password.empty()||label.empty()))throw std::runtime_error("Enter the repository password and workspace label.");
        bool wpsCloud=false;
        if(selectedMode==3){
            auto json=read_storage_json(fs::path(config));
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")throw std::runtime_error("Choose a WPS 365 storage configuration, or finish WPS 365 setup first.");
            auto options=storage_map(json,L"options");auto configuredCloud=setup_ui::wps_cloud_config(options);if(!configuredCloud)throw std::runtime_error("WPS option cloud_files must be true or false");wpsCloud=*configuredCloud;
        }
        bool wantsHydration=selectedMode==2||(selectedMode==0&&cloud.IsOn())||wpsCloud;
        auto policy=pause_hydration_preference();savedPauseHydration=policy;bool sendHydration=false;
        if(wantsHydration){
            if(!valid_pause_hydration_policy(policy))throw std::runtime_error("The saved on-demand pause setting is invalid. Select a valid policy before connecting.");
            pauseHydrationCapability=parse_pause_hydration_capability(probe_transport_capabilities(false,true));sendHydration=pauseHydrationCapability.value_or(false);render_pause_hydration();
            if(policy==L"reject"&&!sendHydration)throw std::runtime_error("The saved reject policy requires a compatible synchronization agent. Update the agent before connecting.");
        }
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe))throw std::runtime_error("cloudsync.exe must be beside CloudSyncDesktop.exe");
        bool startupStopSupported=false;
        if(selectedMode==3&&setup_ui::exact_internal_index_path(folder,db)){
            const auto attrs=GetFileAttributesW(db.c_str());const auto error=attrs==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_SUCCESS;
            if(attrs==INVALID_FILE_ATTRIBUTES&&(error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND)){
                // Resolve the capability before any settings/registration
                // change. Do not duplicate a pending background query.
                if(!wpsStartupStopPipeCapability.has_value()){
                    if(wpsStartupStopPipeProbeBusy)throw std::runtime_error(to_string(hstring(ui::chinese()?L"正在检查同步代理的启动取消能力，请稍后连接。":L"Checking the synchronization agent startup cancellation capability. Please connect shortly.")));
                    wpsStartupStopPipeCapability=query_wps_startup_stop_pipe_capability();
                }
                startupStopSupported=wpsStartupStopPipeCapability.value_or(false);
            }
        }
        if(fs::current_path()!=callerCwd)throw ReconnectBindingError();
        const launch_path_snapshot::Paths boundPaths{folder,db,config};
        auto validated=validate_persist(&boundPaths);auto secs=validated.interval;
        if(fs::current_path()!=callerCwd)throw ReconnectBindingError();
        // Do not create an index or clear a stop/detach marker in a replacement
        // directory. The agent repeats this check under the registration lock.
        auto binding=retirement_command(L"workspace-check-reconnect --profile "+quote(profileId)+
            L" --root "+quote(folder)+L" --state "+quote(db),false);
        if(!binding.terminal||binding.output!="workspace-reconnect-ok-v1")throw ReconnectBindingError();
        activeRoot=fs::canonical(folder);
        if(setup_ui::exact_internal_index_path(folder,db)){
            // The exclusive agent creates, hides, marks and locks this
            // reserved directory; do not race it by pre-creating an index.
            activeState=activeRoot/L".cloudsync-work"/L"index";
        }else{fs::create_directories(db);activeState=fs::canonical(db);}
        activeEndpoint=selectedMode==3?std::wstring(wps_ui::sign_in_url):endpoint;
        persist(validated);
        activeCloud=selectedMode==2||(selectedMode==0&&cloud.IsOn())||(selectedMode==3&&wpsCloud);detaching=false;detachOnly=false;detachSucceeded=false;
        if(activeCloud){save_setting(L"RegisteredRoot",activeRoot.wstring());save_setting(L"RegisteredEndpoint",selectedMode==0?endpoint:originalConfig);save_setting(L"RegisteredMode",std::to_wstring(selectedMode));save_setting(L"RegisteredLabel",label);save_setting(L"RegisteredState",activeState.wstring());}
        for(auto marker:{L"stop.request",L"detach.request"}){
            if(!DeleteFileW((activeState/marker).c_str())){
                auto error=GetLastError();
                if(error!=ERROR_FILE_NOT_FOUND&&error!=ERROR_PATH_NOT_FOUND)
                    throw std::runtime_error("Cannot clear a previous disconnect or detach request. Check the workspace index before reconnecting.");
            }
        }
        // A queued refresh belongs to the index. The agent consumes it only
        // when it admits a sync pass, including after a paused reconnect.
        const wchar_t* modes[]={L"sse",L"websocket",L"poll"};
        int mode=std::clamp(transport.SelectedIndex(),0,2);
        auto locations=L" --root "+quote(activeRoot.wstring())+L" --state "+quote(activeState.wstring());std::wstring cmd=quote(exe.wstring());
        if(selectedMode==0){cmd+=L" client"+locations+L" --server "+quote(endpoint)+L" --notify "+modes[mode]+L" --interval "+std::to_wstring(secs)+L" --parallelism "+std::to_wstring(validated.parallelism);if(cloud.IsOn())cmd+=L" --cloud-files";}
        else if(selectedMode==1){cmd+=L" direct"+locations+L" --storage "+quote(config)+L" --interval "+std::to_wstring(secs);if(initializeDirect.IsOn())cmd+=L" --initialize";if(checkMtime.IsOn())cmd+=L" --check-remote-mtime";if(deleteRemote.IsOn())cmd+=L" --delete-remote";}
        else if(selectedMode==2){cmd+=L" restic --storage "+quote(config)+L" mount"+locations+L" --label "+quote(label)+L" --remote-check-seconds "+std::to_wstring(validated.remoteCheck);}
        else{cmd+=L" wps"+locations+L" --storage "+quote(config)+L" --interval "+std::to_wstring(secs);}
        if(sendHydration)cmd+=L" --pause-hydration "+policy;pauseHydrationActual.reset();
        struct HandleGuard{HANDLE value=nullptr;~HandleGuard(){if(value)CloseHandle(value);}};
        HandleGuard startupReader,startupWriter,startupChild,advReader,advWriter;
        transfer_advisory_v2_fixture::Generation advGen{};
        bool useAdvisoryV2=false;
        if(selectedMode==0){
            if(!nativeAdvisoryV2Capability.has_value())nativeAdvisoryV2Capability=query_native_advisory_v2_capability();
            const native_advisory_launch::LaunchFacts facts{selectedMode,cloud.IsOn(),true,child!=nullptr,false};
            if(native_advisory_launch::shipping_admission(facts,nativeAdvisoryV2Capability.value_or(false))){
                for(int attempt=0;attempt<4&&!transfer_advisory_v2_fixture::nonzero(advGen);++attempt){
                    if(BCryptGenRandom(nullptr,advGen.data(),static_cast<ULONG>(advGen.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)advGen={};
                }
                if(transfer_advisory_v2_fixture::nonzero(advGen)&&
                   CreatePipe(&advReader.value,&advWriter.value,nullptr,65536)&&
                   SetHandleInformation(advWriter.value,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)){
                    useAdvisoryV2=true;
                    cmd+=L" --desktop-advisory-v2-pipe-handle "+std::to_wstring(reinterpret_cast<std::uintptr_t>(advWriter.value))+
                         L" --desktop-advisory-v2-generation "+transfer_advisory_v2_fixture::format_generation_hex_wide(advGen);
                }else{
                    advReader=HandleGuard{};advWriter=HandleGuard{};advGen={};
                }
            }
        }
        fs::path startupRoot,startupState;
        if(selectedMode==3&&setup_ui::exact_internal_index_path(folder,db)){
            const auto attrs=GetFileAttributesW(activeState.c_str());const auto missingError=attrs==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_SUCCESS;
            if(attrs==INVALID_FILE_ATTRIBUTES&&(missingError==ERROR_FILE_NOT_FOUND||missingError==ERROR_PATH_NOT_FOUND)){
                if(startupStopSupported){

                    if(!CreatePipe(&startupReader.value,&startupWriter.value,nullptr,0)
                        ||!DuplicateHandle(GetCurrentProcess(),startupReader.value,GetCurrentProcess(),&startupChild.value,GENERIC_READ,TRUE,0))
                        throw std::runtime_error("Cannot create private WPS startup cancellation");
                    CloseHandle(startupReader.value);startupReader.value=nullptr;
                    startupRoot=activeRoot;startupState=activeState;
                    cmd+=L" --desktop-startup-stop-pipe-handle "+std::to_wstring(reinterpret_cast<std::uintptr_t>(startupChild.value));
                }
            }
        }
        auto capacityScope=capture_capacity_connection(selectedMode,activeRoot.wstring(),config);
        wpsStartupStop.reset();
        spawn_agent(exe,cmd,secret,std::move(password),selectedMode==0?L"":config,startupChild.value,useAdvisoryV2?advWriter.value:nullptr);
        trace_sync_agent_started(child); // Only a successfully spawned real synchronization agent, not probes or detach.
        if(advWriter.value){CloseHandle(advWriter.value);advWriter.value=nullptr;}
        if(useAdvisoryV2&&advReader.value&&nativeAdvisoryV2.arm(reinterpret_cast<std::uintptr_t>(child),advGen)){
            advisoryPipe=advReader.value;advReader.value=nullptr;
            advisoryGeneration=advGen;currentChildUsesAdvisoryV2=true;
        }
        if(startupChild.value){CloseHandle(startupChild.value);startupChild.value=nullptr;}
        if(startupWriter.value){
            wpsStartupStop.writer=startupWriter.value;startupWriter.value=nullptr;wpsStartupStop.child=child;
            wpsStartupStop.root=std::move(startupRoot);wpsStartupStop.state=std::move(startupState);
        }
        connectedWorkspaceMode=selectedMode;if(selectedMode==3)wpsDiagnosticChild=child;
        if(preserveFirstWizardHold)firstWizardRetryHoldChild=child;
        else if(load_setting(L"ManualDisconnectV1")==L"1"){try{save_setting(L"ManualDisconnectV1",L"0");}catch(...){add_log(L"Automatic reconnect remains disabled.");}}
        reset_capacity_connection(std::move(capacityScope),true);
        activeConfig=selectedMode==3?config:std::wstring{};
        clear_webdav_protocol();clear_retained_remote_directories();
        clear_protected_missing_pass();
        cloudPreviewRequest++;cloudPreviewBusy=false;cloudPreviewBusyRequest=0;cloudPreviewAuto=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewPath.clear();
        cloudMediaAutoAttempted=false;
        if(selectedMode==3){
            // The primary sync agent owns first-time workspace/index creation.
            // Start the shared media view only after its first successful sync
            // instead of racing two processes against a brand-new index.
            update_cloud_preview_controls();apply_cloud_preview_result();
        }else stop_cloud_media_server_now();
        save_setting(L"ShellRoot",activeRoot.wstring());
        detachButton.IsEnabled(activeCloud);update_mode_cards();refresh_wps_card();
        connect.IsEnabled(false);disconnect.IsEnabled(true);accountLabel.Text(hstring(activeRoot.filename().wstring().empty()?activeRoot.wstring():activeRoot.filename().wstring()));
        events.clear();pendingConflictCopyNotice=false;pendingSyncErrorState=state_error;render_recent();syncSummaryKnown=false;render_sync_summary();clear_current_transfers();pending.reset();paused=false;wasError=false;
        pauseTransition=persisted_pause_requested()?PauseTransition::Pausing:PauseTransition::Idle;
        settings_message(L"",0);update_status(L"Connecting",pauseTransition==PauseTransition::Pausing?L"The saved pause remains in effect until resumed or its duration ends.":L"Checking local and remote files.",true,1);flush_transfer_render();emit_f1_metrics_trace("agent-spawn");add_log(L"Synchronization agent started.");
    }
    void hold_automatic_connection(){
        save_setting(L"ManualDisconnectV1",L"1");
        if(!flush_direct_setup_settings())throw std::runtime_error("Cannot persist manual disconnect");
    }
    void start_detach(){
        if(connection_transition())return;
        if(freshRecoveryBusy)throw std::runtime_error(to_string(hstring(fresh_recovery_wait_message())));
        if(detaching)return;
        if(child){
            if(!activeCloud)throw std::runtime_error("Disconnect the current connection before detaching the previous Files On-Demand workspace.");
            hold_automatic_connection();
            request(L"detach.request");detaching=true;detachOnly=false;
        }else{
            auto previous=registered_root();
            if(previous.empty()){settings_message(L"No Files On-Demand workspace to detach",0);return;}
            auto exe=executable_dir()/L"cloudsync.exe";
            std::wstring secret(token.Password());
            auto endpoint=registered_endpoint();
            std::wstring cmd=quote(exe.wstring());
            hold_automatic_connection();
            auto registeredMode=load_setting(L"RegisteredMode",L"0");
            if(registeredMode==L"2"){
                cmd+=L" restic --storage "+quote(endpoint)+L" detach-workspace --root "+quote(previous)+L" --state "+quote(load_setting(L"RegisteredState",load_setting(L"State")))+L" --label "+quote(load_setting(L"RegisteredLabel",load_setting(L"RepositoryLabel")));
                auto pass=std::wstring(repositoryPassword.Password());if(pass.empty())throw std::runtime_error("Enter the repository password to disconnect");
                spawn_agent(exe,cmd,secret,std::move(pass),endpoint);
            }else if(registeredMode==L"3"){
                cmd+=L" wps-detach --root "+quote(previous)+L" --state "+quote(load_setting(L"RegisteredState",load_setting(L"State")))+L" --storage "+quote(endpoint);
                SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));secret.clear();
                spawn_agent(exe,cmd,secret,L"",endpoint);wpsDiagnosticChild=child;
            }else{cmd+=L" detach --root "+quote(previous);if(secret.size()>=16&&!endpoint.empty())cmd+=L" --server "+quote(endpoint);spawn_agent(exe,cmd,secret);}
            detaching=true;detachOnly=true;detachSucceeded=false;activeCloud=false;
        }
        connect.IsEnabled(false);disconnect.IsEnabled(false);apply.IsEnabled(false);detachButton.IsEnabled(false);
        update_status(L"Keeping files on this device",L"Downloading online-only files before disconnecting. Your local edits are preserved.",true,1);
    }
    ContentDialog make_detach_dialog(){
        ContentDialog dialog;auto content=settings.Content().as<FrameworkElement>();
        dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
        dialog.Title(text(hstring(ui::tr(L"Keep files locally and disconnect?")),20,true));
        dialog.Content(text(hstring(ui::tr(L"CloudSync will restore every online-only file to a normal local file. This may require network access and free disk space. Your existing local changes and server files will be preserved."))));
        dialog.PrimaryButtonText(hstring(ui::tr(L"Keep files")));dialog.CloseButtonText(hstring(ui::tr(L"Cancel")));dialog.DefaultButton(ContentDialogButton::Close);
        return dialog;
    }
    winrt::fire_and_forget confirm_detach(){
        auto lifetime=get_strong();
        auto dialog=make_detach_dialog();
        try{if(co_await dialog.ShowAsync()==ContentDialogResult::Primary)safe([this]{start_detach();});}
        catch(hresult_error const& e){safe([&]{throw e;});}
    }
    void request_agent_stop(){
        try{request(L"stop.request");}
        catch(std::exception const& e){
            // Keep the existing connection and UI intent until the request succeeds.
            // If the agent nevertheless received it, its actual exit is authoritative.
            balloon(L"CloudSync needs attention",L"Operation failed. Open CloudSync for details.",NIIF_WARNING);
            throw;
        }
    }
        bool ordinary_wps_recovery_ready(std::wstring const& storage){
        try{
            if(!workspaceRecoveryAvailable||mode()!=3||load_setting(L"Mode",L"0")!=L"3"||!registered_root().empty()||storage.empty())return false;
            auto config=read_storage_json(fs::path(storage));auto credentials=storage_map(config,L"credentials");
            return config.GetNamedString(L"backend")==L"wps"&&setup_ui::wps_cloud_config(storage_map(config,L"options"))==std::optional<bool>(false)&&credentials.size()==1&&credentials.contains(L"cookie")&&managed_storage_secret(credentials.at(L"cookie"));
        }catch(...){return false;}
    }
    bool registered_wps_recovery_ready(std::wstring const& storage){
        try{
            if(load_setting(L"Mode",L"0")!=L"3"||load_setting(L"RegisteredMode",L"0")!=L"3"||storage.empty())return false;
            auto r=load_setting(L"Root"),s=load_setting(L"State"),rr=registered_root(),rs=load_setting(L"RegisteredState"),endpoint=load_setting(L"RegisteredEndpoint");
            if(rr.empty()||!workspace_reconnect_guard::same_existing_path(r,rr,true)||!workspace_reconnect_guard::same_existing_path(s,rs,true)||!workspace_reconnect_guard::same_existing_file_entry(storage,endpoint))return false;
            auto config=read_storage_json(fs::path(storage));auto credentials=storage_map(config,L"credentials");
            return config.GetNamedString(L"backend")==L"wps"&&setup_ui::wps_cloud_config(storage_map(config,L"options"))==std::optional<bool>(true)&&credentials.size()==1&&credentials.contains(L"cookie")&&managed_storage_secret(credentials.at(L"cookie"));
        }catch(...){return false;}
    }
    std::optional<std::wstring> choose_recovery_parent(std::wstring const& local,std::wstring const& index){
        auto picker=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
        DWORD options{};check_hresult(picker->GetOptions(&options));check_hresult(picker->SetOptions(options|FOS_PICKFOLDERS|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST));
        check_hresult(picker->SetTitle(ui::chinese()?L"选择恢复目录的父文件夹（同一磁盘）":L"Choose recovery parent folder (same volume)"));
        auto hr=picker->Show(hwnd(settings));if(hr==HRESULT_FROM_WIN32(ERROR_CANCELLED))return std::nullopt;check_hresult(hr);
        com_ptr<IShellItem> item;check_hresult(picker->GetResult(item.put()));PWSTR path=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&path));
        struct Free{PWSTR p;~Free(){if(p)CoTaskMemFree(p);}} free{path};if(!path)return std::nullopt;
        std::error_code ec;auto parent=fs::canonical(fs::path(path),ec);if(ec||!parent.is_absolute()||!fs::is_directory(parent,ec)||ec)return std::nullopt;
        auto root=fs::canonical(fs::path(local),ec);if(ec)return std::nullopt;auto state=fs::canonical(fs::path(index),ec);if(ec)return std::nullopt;
        if(setup_ui::path_within(parent.wstring(),root.wstring())||setup_ui::path_within(parent.wstring(),state.wstring())||_wcsicmp(parent.root_name().c_str(),root.root_name().c_str())!=0)return std::nullopt;
        auto attributes=GetFileAttributesW(path);if(attributes==INVALID_FILE_ATTRIBUTES||(attributes&FILE_ATTRIBUTE_REPARSE_POINT))return std::nullopt;
        return parent.wstring();
    }
    static std::wstring recovery_count(Windows::Data::Json::JsonObject const& result,wchar_t const* key){
        auto value=result.GetNamedValue(key);if(value.ValueType()==Windows::Data::Json::JsonValueType::Null)return ui::chinese()?L"未确认":L"Unconfirmed";
        if(value.ValueType()!=Windows::Data::Json::JsonValueType::Number)throw std::runtime_error("Invalid recovery count");
        double n=value.GetNumber();if(!std::isfinite(n)||n<0||n>100000.0||std::floor(n)!=n)throw std::runtime_error("Invalid recovery count");
        return std::to_wstring(static_cast<uint64_t>(n));
    }
    ContentDialog recovery_result_dialog(std::wstring const& message){
        auto content=settings.Content().as<FrameworkElement>();ContentDialog dialog;dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
        dialog.Title(box_value(hstring(ui::chinese()?L"本地文件处理结果":L"Local file recovery result")));auto body=text(hstring(message));body.TextWrapping(TextWrapping::Wrap);ScrollViewer scroll;scroll.MaxHeight(320);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.Content(body);dialog.Content(scroll);
        dialog.CloseButtonText(ui::htr(L"Close"));dialog.DefaultButton(ContentDialogButton::Close);return dialog;
    }
        void finish_workspace_retire_pending(){
        workspaceRetiredConfirmed=true;workspaceRetirementUncertain=false;
        try{save_setting(L"Autostart",L"0");save_setting(L"WorkspaceRetirementPendingV1",L"1");flush_direct_setup_settings();}catch(...){}
        if(workspaceRetireButton)workspaceRetireButton.Visibility(Visibility::Collapsed);if(connect)connect.IsEnabled(false);if(apply)apply.IsEnabled(false);
        try{open_workspace_chooser_process();quit();}catch(...){settings_message(ui::chinese()?L"工作区已停止，剩余按需文件待处理。重新启动 CloudSync 可进入工作区待处理页面。":L"Workspace stopped; remaining on-demand files are pending. Restart CloudSync to open pending workspace recovery.",1);}
    }
    void finish_workspace_retire_confirmed(){
        workspaceRetiredConfirmed=true;workspaceRetirementUncertain=false;
        try{save_setting(L"Autostart",L"0");save_setting(L"WorkspaceRetiredV1",L"1");RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementPendingV1");RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementRecoveryV1");}catch(...){}
        workspaceRetireButton.Visibility(Visibility::Collapsed);if(connect)connect.IsEnabled(false);if(apply)apply.IsEnabled(false);
        // The chooser is a separate process outside the volatile smoke registry.
        if(smoke)return;
        try{open_workspace_chooser_process();quit();}catch(...){settings_message(workspaceRecoveryAttempt?(ui::chinese()?L"工作区已移除。请检查恢复结果；重新启动可打开工作区选择器。":L"Workspace removed. Review recovery results; restart to open the workspace chooser."):(ui::chinese()?L"工作区已移除，文件保留。请重新启动 CloudSync 打开工作区选择器。":L"Workspace removed; files kept. Restart CloudSync to open the workspace chooser."),1);}
    }
    winrt::fire_and_forget refresh_workspace_retire_action(bool explicitReadback=false){
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
        co_return;
#endif
        if(!workspaceRetireButton||workspaceRetireProbeBusy||workspaceRetireBusy||quitting)co_return;
        if(workspaceRetirementUncertain&&!explicitReadback)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;auto id=profileId;RetirementGuard readbackGuard;
        if(workspaceRetirementUncertain&&!readbackGuard.acquire(id)){settings_message(ui::chinese()?L"工作区正忙，请稍后复核。":L"Workspace busy. Recheck later.",2);co_return;}
        workspaceRetireProbeBusy=true;
        co_await winrt::resume_background();auto status=query_workspace_retirement(id);auto recovery=status==WorkspaceRetireStatus::active&&query_workspace_recovery_capability();auto cloudRecovery=recovery&&query_workspace_capability(L"workspace_remove_local_cloud_partial_v1");co_await ui;
        workspaceRetireProbeBusy=false;if(quitting||id!=profileId||!workspaceRetireButton)co_return;workspaceRecoveryAvailable=recovery;workspaceCloudRecoveryAvailable=cloudRecovery;
        if(workspaceRetirementUncertain){
            if(status==WorkspaceRetireStatus::retired_pending){
                auto notice=recovery_result_dialog(ui::chinese()?L"工作区已停止，按需注册仍保留；部分已核实的普通文件可能已移出，在线文件未下载。移动结果未确认，请检查原目录和所选恢复父目录。不要重新连接。":L"Workspace stopped; Files On-Demand registration remains. Some verified ordinary files may have moved; online-only files were not downloaded. Move details are unconfirmed. Inspect the original and recovery folders. Do not reconnect.");
                try{co_await notice.ShowAsync();}catch(...){}finish_workspace_retire_pending();co_return;
            }
            if(status==WorkspaceRetireStatus::retired){
                if(workspaceRecoveryAttempt||load_setting(L"WorkspaceRetirementRecoveryV1")==L"1"){
                    auto notice=recovery_result_dialog(ui::chinese()?L"已确认工作区移除，但恢复目录和移动数量尚未确认。请检查所选父目录和原本地目录。不要重复移除或重新连接。":L"Workspace removal was confirmed, but recovery folder and moved counts are unconfirmed. Inspect the selected parent and original local folder. Do not retry removal or reconnect.");
                    try{co_await notice.ShowAsync();}catch(...){}
                }
                finish_workspace_retire_confirmed();co_return;
            }
            if(status!=WorkspaceRetireStatus::active||!workspaceRetirementTerminal){settings_message(ui::chinese()?L"仍无法确认移除状态，当前工作区保持停用。":L"Removal status remains uncertain; workspace stays inactive.",2);co_return;}
            try{if(!readbackGuard.handle||profile_retired_marker(id)||(profile_retirement_pending(id)&&!guarded_pending_value(id)))co_return;}catch(...){co_return;}
            bool failedPriorIpc=false;if(!desktop_ipc::resume_after_active_readback(&failedPriorIpc)){settings_message(ui::chinese()?L"工作区尚未移除，但原本地通信进程仍未确认结束。请等待后复核，不要重试移除。":L"Workspace is not removed, but the previous desktop IPC is not confirmed stopped. Wait and recheck; do not retry removal.",2);co_return;}
            auto clear=RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementPendingV1");
            if((clear!=ERROR_SUCCESS&&clear!=ERROR_FILE_NOT_FOUND)||!flush_direct_setup_settings()){settings_message(L"Cannot clear verified removal hold",2);co_return;}
            workspaceRetirementUncertain=false;workspaceRecoveryAttempt=false;RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementRecoveryV1");workspaceRetireButton.Content(box_value(hstring(ui::chinese()?L"移除工作区":L"Remove workspace")));Automation::AutomationProperties::SetName(workspaceRetireButton,hstring(ui::chinese()?L"移除工作区":L"Remove workspace"));if(connect)connect.IsEnabled(true);if(apply)apply.IsEnabled(true);if(failedPriorIpc)settings_message(ui::chinese()?L"原本地通信进程异常结束，但已确认工作区未移除。可以手动重新连接。":L"The previous desktop IPC ended with an error, but workspace removal is confirmed not committed. You may reconnect manually.",1);
        }
        workspaceRetireButton.Visibility(status==WorkspaceRetireStatus::active?Visibility::Visible:Visibility::Collapsed);
    }
    winrt::fire_and_forget confirm_workspace_retire(){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);co_return;}
        if(workspaceRetirementUncertain){refresh_workspace_retire_action(true);co_return;}
        if(workspaceRetireBusy||workspaceRetireProbeBusy||quitting||wizardActive||detaching||detachOnly||directSelectionBusy||manualExclusionEditorBusy||storageEditorOpen||storageTestBusy||mountBusy||mountStatusBusy||selected_workspace_id()!=profileId)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;auto id=profileId;
        auto content=settings.Content().as<FrameworkElement>();ContentDialog dialog;dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
        dialog.CloseButtonText(ui::htr(L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
        enum class Step{stop,keep,retire};auto step=Step::retire;bool recover=false,cloudPartial=false;auto storedConfig=load_setting(L"StorageConfig");
        auto savedRoot=load_setting(L"Root"),savedIndex=load_setting(L"State"),savedRegistration=registered_root();
        auto bindingUnchanged=[&]{
            return id==profileId&&selected_workspace_id()==id&&!quitting&&!wizardActive&&!workspaceRetireBusy&&
                !workspaceRetirementUncertain&&!workspaceRetiredConfirmed&&!freshRecoveryBusy&&!detaching&&!detachOnly&&!agentStopPending&&
                savedRoot==load_setting(L"Root")&&savedIndex==load_setting(L"State")&&savedRegistration==registered_root()&&
                storedConfig==load_setting(L"StorageConfig");
        };
        const bool missingRoot=missing_workspace_folder(savedRoot);
        if(child||cloudServer){
            if(!child){settings_message(ui::chinese()?L"请等待媒体服务停止，再移除工作区。":L"Wait for the media service to stop before removing this workspace.",2);co_return;}
            step=Step::stop;dialog.Title(box_value(hstring(ui::chinese()?L"先停止当前同步？":L"Stop the current synchronization first?")));
            dialog.Content(text(hstring(ui::chinese()?L"这只停止同步，不下载或删除文件。停止完成后可再次选择移除工作区。":L"This only stops syncing; it does not download or delete files. Choose Remove workspace again when the connection stops.")));
            dialog.PrimaryButtonText(hstring(ui::chinese()?L"停止连接":L"Stop connection"));
        }else if(missingRoot){
            dialog.Title(box_value(hstring(ui::chinese()?L"仅移除同步任务？":L"Remove sync task only?")));
            dialog.Content(text(hstring(ui::chinese()?L"原同步目录已不存在。仅停用这项任务，不创建目录、不删除索引或云端文件。按需同步注册如仍存在，将保留为待处理。":L"The original folder is missing. Disable this task without creating folders or deleting the index or cloud files. Any on-demand registration stays pending.")));
            dialog.PrimaryButtonText(hstring(ui::chinese()?L"仅移除任务":L"Remove task only"));
        }else if(!savedRegistration.empty()){
            step=Step::keep;dialog.Title(box_value(hstring(ui::chinese()?L"保留本地文件并断开？":L"Keep local files and disconnect?")));
            dialog.Content(text(hstring(ui::chinese()?L"当前工作区仍登记为文件按需。只有选择保留文件才会下载在线文件；目前尚无法安全执行仅移除本地的操作。如不希望下载，请取消，当前连接已停止，远端文件不删除。":L"This workspace is still registered for Files On-Demand. Only choosing Keep files downloads online-only files; local-only removal is not yet safely available here. Cancel if you do not want to download; the connection is stopped and remote files are not deleted.")));
            dialog.PrimaryButtonText(hstring(ui::chinese()?L"保留本地文件":L"Keep local files"));
            if(workspaceCloudRecoveryAvailable&&registered_wps_recovery_ready(storedConfig)){
                dialog.SecondaryButtonText(hstring(ui::chinese()?L"移出已核实普通文件（不下载）":L"Move verified ordinary files (no download)"));
                dialog.Content(text(hstring(ui::chinese()?L"保留本地文件会下载在线文件；另一选项仅将核实的普通本地文件移至恢复目录，不下载在线文件、不改远端、不释放磁盘空间。在线占位和不能核实的文件保留，工作区停止且显示为待处理，不会重新连接。":L"Keep local files downloads online-only files. The other option only moves verified ordinary local files to recovery, with no download, remote changes or disk space freed. Placeholders and unverified files remain; the workspace stops and stays pending, without reconnecting.")));
            }
        }else{
            dialog.Title(box_value(hstring(ui::chinese()?L"移除工作区同步任务？":L"Remove workspace synchronization?")));
            dialog.Content(text(hstring(ui::chinese()?L"移除当前同步任务并停止自动启动。保留本地文件（包括未同步或未跟踪文件）、远端文件和索引，不删除文件或凭据。移除完成后可用原显示名称新建独立工作区，旧配置不会转移。请先卸载该工作区的云盘。":L"Remove this synchronization task and disable its automatic startup. Keep local files, including unsynced or untracked files, remote files and the index. No files or credentials are deleted. After removal you can reuse the display name for a separate workspace. Settings do not transfer. Unmount its cloud drive first.")));
            dialog.PrimaryButtonText(hstring(ui::chinese()?L"移除工作区":L"Remove workspace"));
            if(ordinary_wps_recovery_ready(storedConfig)){
                dialog.PrimaryButtonText(hstring(ui::chinese()?L"保留本地文件":L"Keep local files"));
                dialog.SecondaryButtonText(hstring(ui::chinese()?L"移出同步目录（保留在恢复目录）":L"Move out of sync folder (keep in recovery)"));
                dialog.Content(text(hstring(ui::chinese()?L"两种方式均停止同步，保留远端文件和原工作区记录。保留本地文件不移动任何文件；移至恢复目录仅移动已核实的本地副本，未同步、未跟踪、已更改或无法核实的文件保留原处。移动前需联网核对远端元数据，不下载文件正文。移动不释放磁盘空间，不是永久删除，也不使用回收站。":L"Both choices stop synchronization, keep remote files and retain the original workspace record. Keep local files moves nothing. Move to recovery relocates only verified local copies; unsynced, untracked, changed or unverified files remain in place. The move requires network access to verify remote metadata, but does not download file contents. Moving does not free disk space, permanently delete files or use the Recycle Bin.")));
            }
        }
        if(smoke)smokeRetireDialog=dialog;
        try{auto choice=co_await dialog.ShowAsync();if(smoke)smokeRetireDialog=nullptr;
            if(choice==ContentDialogResult::Secondary&&step==Step::retire&&ordinary_wps_recovery_ready(storedConfig))recover=true;
            else if(choice==ContentDialogResult::Secondary&&step==Step::keep&&workspaceCloudRecoveryAvailable&&registered_wps_recovery_ready(storedConfig)){recover=true;cloudPartial=true;step=Step::retire;}
            else if(choice!=ContentDialogResult::Primary)co_return;}catch(...){if(smoke)smokeRetireDialog=nullptr;co_return;}
        if(!bindingUnchanged())co_return;
        if(step==Step::stop){safe([this]{stop_agent(false);});co_return;}
        if(step==Step::keep){safe([this]{start_detach();});co_return;}
        if(child||cloudServer||(!missingRoot&&!cloudPartial&&!registered_root().empty())||mountBusy||mountStatusBusy||storageTestBusy||storageEditorOpen||directSelectionBusy||manualExclusionEditorBusy){settings_message(ui::chinese()?L"工作区状态已变化，请等待停止并复核。":L"Workspace state changed. Wait for it to stop and review again.",2);co_return;}
        if(savedRoot.empty()||savedIndex.empty()){settings_message(ui::chinese()?L"无法确认已保存的工作区目录和索引。":L"Cannot confirm saved workspace and index folders.",2);co_return;}
        std::wstring recoveryParent,recoveryCredential;
        if(recover){
            if(!(cloudPartial?(workspaceCloudRecoveryAvailable&&registered_wps_recovery_ready(storedConfig)):ordinary_wps_recovery_ready(storedConfig))||storedConfig!=load_setting(L"StorageConfig"))co_return;
            try{auto selected=choose_recovery_parent(savedRoot,savedIndex);if(!selected){settings_message(ui::chinese()?L"未选择可用的同磁盘恢复父目录；未移除工作区。":L"No usable same-volume recovery parent was selected; workspace not removed.",2);co_return;}recoveryParent=*selected;}catch(...){settings_message(ui::chinese()?L"无法确认恢复目录；未移除工作区。":L"Cannot verify recovery directory; workspace not removed.",2);co_return;}
            auto confirmation=recovery_result_dialog((ui::chinese()?L"已核实的文件将移至此父目录内新建的专用恢复目录（不释放磁盘空间）：\n":L"Verified files will be moved into a new dedicated recovery folder below this parent (no disk space freed):\n")+recoveryParent);
            confirmation.PrimaryButtonText(hstring(ui::chinese()?L"确认移出同步目录":L"Confirm move out of sync folder"));confirmation.CloseButtonText(ui::htr(L"Cancel"));
            try{if(co_await confirmation.ShowAsync()!=ContentDialogResult::Primary)co_return;}catch(...){co_return;}
            if(id!=profileId||selected_workspace_id()!=id||child||cloudServer||quitting||workspaceRetireBusy||(!missingRoot&&!cloudPartial&&!registered_root().empty())||storedConfig!=load_setting(L"StorageConfig")||savedRoot!=load_setting(L"Root")||savedIndex!=load_setting(L"State")||!(cloudPartial?(workspaceCloudRecoveryAvailable&&registered_wps_recovery_ready(storedConfig)):ordinary_wps_recovery_ready(storedConfig)))co_return;
            try{auto c=read_storage_json(fs::path(storedConfig));auto refer=storage_map(c,L"credentials");if(c.GetNamedString(L"backend")!=L"wps"||refer.size()!=1||!refer.contains(L"cookie")||!managed_storage_secret(refer.at(L"cookie")))co_return;recoveryCredential=refer.at(L"cookie");}catch(...){co_return;}
        }
        auto canStartRemoval=[&]{
            return bindingUnchanged()&&!child&&!cloudServer&&!mountBusy&&!mountStatusBusy&&!storageTestBusy&&!storageEditorOpen&&
                !directSelectionBusy&&!manualExclusionEditorBusy&&!workspaceRetireProbeBusy&&!updateBusy;
        };
        if(!canStartRemoval())co_return;
        RetirementGuard retirementGuard;
        try{if(!retirementGuard.acquire(id)||profile_retirement_pending(id)||profile_retired_marker(id))throw std::runtime_error("Removal fenced");}
        catch(...){settings_message(ui::chinese()?L"无法独占此工作区，未启动移除。":L"Cannot reserve this workspace. Removal did not start.",2);co_return;}
        // Do not persist pending intent for a busy machine or a stale dialog.
        // Keep the reservation across the read-only probe. The agent repeats
        // admission under the workspace locks before committing any change.
        workspaceRetireProbeBusy=true;
        co_await winrt::resume_background();
        auto preflight=retirement_preflight(id);
        co_await ui;
        workspaceRetireProbeBusy=false;
        if(!canStartRemoval())co_return;
        if(smoke)smokeRetireBusyObserved=preflight==RetirementPreflight::busy;
        if(preflight==RetirementPreflight::busy||preflight==RetirementPreflight::unavailable){
            if(preflight==RetirementPreflight::busy)
                settings_message(ui::chinese()?L"尚未移除工作区。请先断开其他同步任务、卸载云盘并退出旧版 CloudSync，再重试。":L"Workspace not removed. Disconnect other sync tasks, unmount cloud drives and exit older CloudSync instances before retrying.",2);
            else
                settings_message(ui::chinese()?L"无法确认后台进程状态，未启动移除。请稍后重试。":L"Cannot verify background processes. Removal did not start. Try again later.",2);
            co_return;
        }
        if(preflight!=RetirementPreflight::ready||profile_retirement_pending(id)||profile_retired_marker(id)){
            settings_message(ui::chinese()?L"无法确认工作区仍处于活动状态，未启动移除。请重新检查工作区。":L"Cannot confirm this workspace is still active. Removal did not start. Check the workspace again.",2);
            co_return;
        }
        workspaceRecoveryAttempt=recover;
        try{save_setting(L"WorkspaceRetirementPendingV1",L"2");if(recover)save_setting(L"WorkspaceRetirementRecoveryV1",L"1");}
        catch(...){
            workspaceRetirementUncertain=true;workspaceRetirementTerminal=true;if(connect)connect.IsEnabled(false);if(apply)apply.IsEnabled(false);
            workspaceRetireButton.Content(box_value(hstring(ui::chinese()?L"复核移除状态":L"Recheck removal status")));
            settings_message(ui::chinese()?L"无法保存移除记录，未开始移除。请复核状态。":L"Could not save removal intent; no removal started. Recheck status.",2);co_return;
        }
        if(!flush_direct_setup_settings()){
            workspaceRetirementUncertain=true;workspaceRetirementTerminal=true;
            if(connect)connect.IsEnabled(false);if(apply)apply.IsEnabled(false);
            workspaceRetireButton.Content(box_value(hstring(ui::chinese()?L"复核移除状态":L"Recheck removal status")));
            Automation::AutomationProperties::SetName(workspaceRetireButton,hstring(ui::chinese()?L"复核移除状态":L"Recheck removal status"));
            settings_message(ui::chinese()?L"无法保存移除记录，未启动移除。请复核状态后再操作。":L"Could not persist the removal record; removal did not start. Recheck status before proceeding.",2);
            co_return;
        }
        workspaceRetireBusy=true;workspaceRetirementUncertain=true;workspaceRetirementTerminal=false;workspaceRetireButton.IsEnabled(false);if(connect)connect.IsEnabled(false);if(apply)apply.IsEnabled(false);bool confirmed=false,pendingConfirmed=false,terminal=true;std::wstring recoveryMessage;auto ordinaryFailure=workspace_retirement_failure::Kind::Unknown;if(recover)settings_message(ui::chinese()?L"正在核验远端元数据并处理本地恢复；请等待，不要重新连接。":L"Verifying remote metadata and preparing local recovery. Wait; do not reconnect.",0);
        co_await winrt::resume_background();
        auto ipcQuiesce=desktop_ipc::quiesce_for_retirement();auto preRetireStatus=WorkspaceRetireStatus::unknown;
        try{
            preRetireStatus=query_workspace_retirement(id);
            if(ipcQuiesce==desktop_ipc::retirement_quiesce_result::ready&&preRetireStatus==WorkspaceRetireStatus::active){
                auto arguments=L" --profile "+quote(id)+L" --root "+quote(savedRoot)+L" --state "+quote(savedIndex);
                if(recover&&query_workspace_recovery_capability()&&(!cloudPartial||query_workspace_capability(L"workspace_remove_local_cloud_partial_v1"))){
                    auto response=retirement_command(L"workspace-remove-local"+arguments+L" --storage "+quote(storedConfig)+L" --recovery-parent "+quote(recoveryParent),true,recoveryCredential,retirementGuard.handle);terminal=response.terminal;
                    auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(response.output));auto status=result.GetNamedString(L"status");
                    bool resultConfirmed=response.terminal&&result.Size()>=9&&result.Size()<=13&&result.GetNamedNumber(L"schema")==1&&std::wstring(result.GetNamedString(L"profile"))==id&&
                        ((!cloudPartial&&(status==L"retired_recovered"||status==L"retired_partial"||status==L"retired_cleanup_unverified"))||(cloudPartial&&status==L"retired_pending"&&result.GetNamedBoolean(L"remaining_cloud_registration")))&&!result.GetNamedBoolean(L"remote_mutations")&&!result.GetNamedBoolean(L"disk_space_freed")&&query_workspace_retirement(id)==(cloudPartial?WorkspaceRetireStatus::retired_pending:WorkspaceRetireStatus::retired);
                    if(resultConfirmed){
                        auto moved=recovery_count(result,L"moved_to_recovery"),retained=recovery_count(result,L"retained"),unknown=recovery_count(result,L"unknown");
                        recoveryMessage=(cloudPartial?(ui::chinese()?L"工作区已停止，按需注册待处理；未下载在线文件，远端未修改，未释放磁盘空间。\n已移动：":L"Workspace stopped; on-demand registration remains pending. No online files downloaded, remote unchanged, no disk space freed.\nMoved: "):(ui::chinese()?L"工作区已移除，远端未修改，未释放磁盘空间。\n已移动：":L"Workspace removed; remote unchanged; no disk space freed.\nMoved: "))+moved+(ui::chinese()?L"\n保留：":L"\nRetained: ")+retained+(ui::chinese()?L"\n待核实：":L"\nUnconfirmed: ")+unknown;
                        for(auto const& entry:result){auto key=entry.Key();if(key!=L"schema"&&key!=L"profile"&&key!=L"status"&&key!=L"moved_to_recovery"&&key!=L"retained"&&key!=L"unknown"&&key!=L"recovery_directory"&&key!=L"remote_mutations"&&key!=L"disk_space_freed"&&key!=L"remaining_observed"&&key!=L"unknown_remaining_observed"&&key!=L"proposed_recovery_directory"&&key!=L"remaining_cloud_registration")throw std::runtime_error("Unknown recovery result field");}
                        if(result.HasKey(L"remaining_observed"))recoveryMessage+=(ui::chinese()?L"\n原目录剩余观察数量：":L"\nOriginal folder remaining observed: ")+recovery_count(result,L"remaining_observed");
                        if(result.HasKey(L"unknown_remaining_observed"))recoveryMessage+=(ui::chinese()?L"\n剩余未核实：":L"\nRemaining unconfirmed: ")+recovery_count(result,L"unknown_remaining_observed");
                        auto directory=result.GetNamedValue(L"recovery_directory");if(directory.ValueType()==Windows::Data::Json::JsonValueType::String){
                            auto path=std::wstring(directory.GetString());if(path.empty()||path.size()>32767||!fs::path(path).is_absolute()||!setup_ui::path_within(path,recoveryParent)||setup_ui::normalized_path_key(path)==setup_ui::normalized_path_key(recoveryParent))throw std::runtime_error("Invalid recovery directory");
                            recoveryMessage+=(ui::chinese()?L"\n恢复目录：":L"\nRecovery folder: ")+path;
                        }else if(directory.ValueType()!=Windows::Data::Json::JsonValueType::Null)throw std::runtime_error("Invalid recovery path type");
                        if(result.HasKey(L"proposed_recovery_directory")){auto proposed=result.GetNamedValue(L"proposed_recovery_directory");if(proposed.ValueType()!=Windows::Data::Json::JsonValueType::String||directory.ValueType()!=Windows::Data::Json::JsonValueType::Null)throw std::runtime_error("Invalid proposed recovery path");auto path=std::wstring(proposed.GetString());if(path.empty()||path.size()>32767||!fs::path(path).is_absolute()||!setup_ui::path_within(path,recoveryParent)||setup_ui::normalized_path_key(path)==setup_ui::normalized_path_key(recoveryParent))throw std::runtime_error("Invalid proposed recovery directory");recoveryMessage+=(ui::chinese()?L"\n拟定目录（未确认存在）：":L"\nProposed folder (existence unverified): ")+path;}
                        pendingConfirmed=cloudPartial;confirmed=true;
                    }
                }else if(!recover&&missingRoot){
                    auto response=retirement_command(L"workspace-retire --missing-root"+arguments,true,{},retirementGuard.handle,true);
                    terminal=response.terminal;
                    auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(response.output));
                    auto status=result.GetNamedString(L"status");
                    pendingConfirmed=status==L"retired_pending";
                    confirmed=terminal&&result.Size()==5&&result.GetNamedNumber(L"schema")==1&&std::wstring(result.GetNamedString(L"profile"))==id&&
                        (pendingConfirmed||status==L"retired")&&result.GetNamedBoolean(L"root_missing")&&!result.GetNamedBoolean(L"remote_mutations")&&
                        query_workspace_retirement(id)==(pendingConfirmed?WorkspaceRetireStatus::retired_pending:WorkspaceRetireStatus::retired);
                }else if(!recover){
                    auto response=retirement_command(L"workspace-retire"+arguments,true,{},retirementGuard.handle,true);terminal=response.terminal;ordinaryFailure=response.failure;auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(response.output));
                confirmed=response.terminal&&result.Size()==5&&result.GetNamedNumber(L"schema")==1&&std::wstring(result.GetNamedString(L"profile"))==id&&result.GetNamedString(L"status")==L"retired"&&result.GetNamedBoolean(L"local_files_preserved")&&!result.GetNamedBoolean(L"remote_mutations")&&query_workspace_retirement(id)==WorkspaceRetireStatus::retired;}
            }
        }catch(...){}
        co_await ui;workspaceRetireBusy=false;workspaceRetirementTerminal=terminal;
        if(smoke&&!confirmed){
            trace(ordinaryFailure==workspace_retirement_failure::Kind::CfRegistrationUnavailable?
                "smoke: retirement CF registration query unavailable 0x80070001":
                ipcQuiesce!=desktop_ipc::retirement_quiesce_result::ready?"smoke: retirement IPC not quiescent":
                preRetireStatus!=WorkspaceRetireStatus::active?"smoke: retirement profile not active":
                !terminal?"smoke: retirement child not terminal":"smoke: retirement receipt not confirmed");
        }
        if(ipcQuiesce==desktop_ipc::retirement_quiesce_result::busy&&preRetireStatus==WorkspaceRetireStatus::active&&guarded_pending_value(id)){
            auto clear=RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementPendingV1");
            if((clear==ERROR_SUCCESS||clear==ERROR_FILE_NOT_FOUND)&&flush_direct_setup_settings()){
                workspaceRetirementUncertain=false;workspaceRecoveryAttempt=false;RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementRecoveryV1");workspaceRetireButton.IsEnabled(true);if(connect)connect.IsEnabled(true);if(apply)apply.IsEnabled(true);
                settings_message(ui::chinese()?L"本地状态查询仍在运行，未启动移除。等待查询结束后可手动重试。":L"A local status query is still running; removal did not start. Wait for it to finish before trying again.",2);co_return;
            }
        }
        if(!confirmed){workspaceRetireButton.IsEnabled(true);workspaceRetireButton.Content(box_value(hstring(ui::chinese()?L"复核移除状态":L"Recheck removal status")));Automation::AutomationProperties::SetName(workspaceRetireButton,hstring(ui::chinese()?L"复核移除状态":L"Recheck removal status"));settings_message(ipcQuiesce!=desktop_ipc::retirement_quiesce_result::ready?(ui::chinese()?L"未启动移除：本地通信尚未确认自然结束。工作区保持停用，请复核状态，不要重试。":L"Removal did not start: desktop IPC is not confirmed naturally stopped. Workspace stays inactive; recheck status without retrying."):(ordinaryFailure==workspace_retirement_failure::Kind::CfRegistrationUnavailable?workspace_retirement_failure::cf_message(ui::chinese()):(ui::chinese()?L"无法确认移除结果；工作区保持停用。请复核状态，不要直接重试。":L"Workspace removal is uncertain; workspace stays inactive. Recheck status rather than retrying.")),2);co_return;}
        if(recover){auto notice=recovery_result_dialog(recoveryMessage.empty()?(ui::chinese()?L"工作区已移除；恢复结果尚未确认，请检查所选父目录及原本地目录。":L"Workspace removed; recovery results unconfirmed. Inspect the selected parent and original local folder."):recoveryMessage);try{co_await notice.ShowAsync();}catch(...){}}
        if(pendingConfirmed)finish_workspace_retire_pending();else finish_workspace_retire_confirmed();
    }
    // Explicit Quit, Disconnect and Reconnect signal the same original child.
    // Reconnect intent is recorded by stop_agent only after this succeeds.
    void signal_agent_stop(){
        using wps_startup_stop_guard::SignalRoute;
        const bool writerPresent=wpsStartupStop.writer!=nullptr;
        const bool qualified=writerPresent&&wps_startup_stop_guard::matches(reinterpret_cast<std::uintptr_t>(wpsStartupStop.child),reinterpret_cast<std::uintptr_t>(child),
            wpsStartupStop.root.native(),wpsStartupStop.state.native(),activeRoot.native(),activeState.native(),
            connectedWorkspaceMode==3,WaitForSingleObject(child,0)==WAIT_TIMEOUT);
        const auto route=wps_startup_stop_guard::signal_route(writerPresent,qualified);
        if(route==SignalRoute::Refuse)throw std::runtime_error("Cannot signal the original WPS startup process");
        if(route==SignalRoute::Pipe){
            const unsigned char stop=1;DWORD written=0;if(!WriteFile(wpsStartupStop.writer,&stop,1,&written,nullptr)||written!=1)throw std::runtime_error("Cannot signal the original WPS startup process");
        }else{
            // Old CLI: no authority to create the internal index from the
            // desktop. If it is still absent, preserve existing preferences
            // and let the user retry once the original agent opens it.
            if(connectedWorkspaceMode==3&&activeState==activeRoot/L".cloudsync-work"/L"index"){
                const auto attrs=GetFileAttributesW(activeState.c_str());const auto error=attrs==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_SUCCESS;
                if(attrs==INVALID_FILE_ATTRIBUTES&&(error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND))
                    throw std::runtime_error(to_string(hstring(ui::chinese()?L"WPS 同步代理正在打开索引。此版本不能取消启动，请等待后重试。":L"The WPS agent is still opening its index. This agent cannot cancel startup; wait and try again.")));
            }
            request_agent_stop();
        }
    }
    void stop_agent(bool reconnect){
        if(agentStopPending){
            // Cancelling a wizard reconnect can still suppress the queued launch.
            if(!reconnect){restart=false;clear_connected_setup_success();}
            return;
        }
        if(connection_transition())throw std::runtime_error("Wait for the current connection change to finish.");
        if(!child){if(reconnect)safe([this]{launch();},true);return;}
        signal_agent_stop();
        agentStopPending=true;restart=reconnect;
        refresh_connected_actions();
        reset_capacity_connection({});
        request_cloud_media_stop();update_status(L"Disconnecting",L"Finishing the current synchronization pass.",true,1);
        if(!reconnect)clear_connected_setup_success();
    }
    void refresh_quit_instance() noexcept {
        // UI projection only. A disposed/rebuilding button cannot prevent normal Quit.
        try{if(quitInstance)quitInstance.IsEnabled(!quitting&&!wizardActive&&!freshRecoveryBusy
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
            &&!seed_only_ui_blocking()
#endif
            );}catch(...){}
    }
    void quit(){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);return;}
        if(workspaceRetireBusy||desktop_ipc::retirement_waiting()){settings_message(ui::chinese()?L"请等待移除状态或本地通信进程自然结束。":L"Wait for removal status or natural desktop IPC exit.",2);return;}
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        if(seed_only_ui_blocking()){settings_message(L"Dedicated WPS test is active or its cleanup is uncertain. Wait for terminal proof.",2);return;}
#endif
        if(child&&!connection_transition())signal_agent_stop();
        quitting=true;refresh_quit_instance();restart=false;hide_panel();settings.AppWindow().Hide();settingsVisible=false;
        cloudPreviewRequest++;
        if(cloudServer)request_cloud_media_stop();
        if(child)return;
        finish_quit();
    }
    void finish_quit(){
        if(cloudServer)stop_cloud_media_server_now();
        if(timer)timer.Stop();
        if(setupWizard)setupWizard->abandon();wizardActive=false;
        if(wpsLoginOpen||wpsLoginWindow||wpsLoginView)close_wps_login();
        release_taskbar_state();
        if(trayAdded){NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;Shell_NotifyIconW(NIM_DELETE,&n);trayAdded=false;}
        if(trayIcon){DestroyIcon(trayIcon);trayIcon=nullptr;}
        notices.stop();
        if(trayWindow){DestroyWindow(trayWindow);trayWindow=nullptr;}
        desktop_ipc::shutdown();
        nativeAdvisoryV2.retire();close_advisory_pipe();currentChildUsesAdvisoryV2=false;
        if(job){CloseHandle(job);job=nullptr;}
        if(settings){settings.Close();settings=nullptr;}
        if(panel){panel.Close();panel=nullptr;}
        Application::Current().Exit();
    }
    void render_recent(){
        auto children=recent.Children();
        if(events.empty()){
            renderedRecent.clear();children.Clear();
            auto blank=StackPanel();blank.Padding({14,7,14,8});blank.HorizontalAlignment(HorizontalAlignment::Stretch);
            auto title=subdued(L"No recent activity",12);title.TextWrapping(TextWrapping::Wrap);
            ToolTipService::SetToolTip(title,box_value(ui::htr(L"Your recently synchronized files will appear here.")));
            Automation::AutomationProperties::SetHelpText(title,ui::htr(L"Your recently synchronized files will appear here."));
            blank.Children().Append(title);recent.Children().Append(blank);return;
        }
        // Activity insertion is newest-first; keep surviving controls attached
        // instead of discarding their keyboard focus and toggle peer on every tick.
        size_t inserted=0;
        auto currentTheme=panel_theme();
        bool reuse=renderedRecentTheme&&*renderedRecentTheme==currentTheme&&!renderedRecent.empty()&&children.Size()==renderedRecent.size()*2;
        renderedRecentTheme=currentTheme;
        if(reuse){
            while(inserted<events.size()&&events[inserted].filenameExpanded!=renderedRecent.front())++inserted;
            auto retained=events.size()-inserted;
            reuse=retained>0&&retained<=renderedRecent.size();
            for(size_t i=0;reuse&&i<retained;++i)reuse=events[inserted+i].filenameExpanded==renderedRecent[i];
            if(reuse)while(renderedRecent.size()>retained){
                children.RemoveAt(children.Size()-1);children.RemoveAt(children.Size()-1);renderedRecent.pop_back();
            }
        }
        if(!reuse){children.Clear();renderedRecent.clear();inserted=events.size();}
        for(size_t i=inserted;i>0;--i){
            auto const& a=events[i-1];
            auto row=Grid();row.Padding({10,6,10,6});row.ColumnSpacing(8);col_def(row,GridUnitType::Auto);col_def(row,GridUnitType::Star);col_def(row,GridUnitType::Auto);
            auto tile=Border();tile.Width(30);tile.Height(34);tile.CornerRadius({5,5,5,5});tile.Background(brush(44,125,206,25));auto file=glyph(L"\uE7C3",23);file.Foreground(brush(33,120,205));tile.Child(file);row.Children().Append(tile);
            auto labels=StackPanel();labels.Spacing(3);
            auto p=fs::path(a.path);auto filename=hstring(p.filename().wstring());auto name=raw_text(filename,14,true);
            auto nameToggle=Primitives::ToggleButton();nameToggle.Content(name);nameToggle.HorizontalAlignment(HorizontalAlignment::Stretch);nameToggle.HorizontalContentAlignment(HorizontalAlignment::Stretch);
            nameToggle.Padding({0,0,0,0});nameToggle.MinWidth(0);nameToggle.Background(brush(0,0,0,0));nameToggle.IsTabStop(true);
            Automation::AutomationProperties::SetName(nameToggle,hstring(a.path));ToolTipService::SetToolTip(nameToggle,box_value(hstring(a.path)));
            auto showName=[expanded=a.filenameExpanded,path=a.path](Primitives::ToggleButton const& control){
                auto label=control.Content().as<TextBlock>();label.MaxLines(*expanded?0:3);label.TextTrimming(*expanded?TextTrimming::None:TextTrimming::CharacterEllipsis);
                auto help=std::wstring(ui::htr(*expanded?L"Show the first three lines of the file name":L"Show the full file name"))+L"\n"+path;
                Automation::AutomationProperties::SetHelpText(control,hstring(help));
            };
            nameToggle.IsChecked(*a.filenameExpanded);showName(nameToggle);
            auto changed=[expanded=a.filenameExpanded,showName](auto const& sender,auto&&){auto control=sender.template as<Primitives::ToggleButton>();*expanded=toggle_checked(control);showName(control);};
            nameToggle.Checked(changed);nameToggle.Unchecked(changed);
            labels.Children().Append(nameToggle);
            auto action=a.action==L"wps-pending-upload"?std::wstring(ui::chinese()?L"上传待核对":L"Upload unconfirmed"):std::wstring(ui::tr(std::wstring(a.action==L"uploaded"?L"Uploaded":a.action==L"downloaded"?L"Downloaded":a.action==L"removed"?L"Removed":a.action==L"conflict"?L"Conflict copy saved":L"File activity")));
            auto sub=raw_subdued(hstring(std::wstring(action)+(a.action==L"removed"?L"":L" · "+size_text(a.size))),12);ellipsis(sub);labels.Children().Append(sub);
            auto location=raw_subdued(hstring(p.parent_path().wstring()),11);ellipsis(location);if(!p.parent_path().empty())labels.Children().Append(location);
            Grid::SetColumn(labels,1);row.Children().Append(labels);
            auto right=StackPanel();right.Spacing(5);right.HorizontalAlignment(HorizontalAlignment::Right);auto knownSuccess=a.action==L"uploaded"||a.action==L"downloaded";auto mark=glyph(a.action==L"conflict"?L"\uE7BA":a.action==L"removed"?L"\uE74D":knownSuccess?L"\uE73E":L"\uE946",13);mark.Foreground(a.action==L"conflict"?warning_brush(panel_theme()):knownSuccess?brush(31,157,82):brush(128,128,128));mark.HorizontalAlignment(HorizontalAlignment::Right);right.Children().Append(mark);
            auto stamp=raw_subdued(hstring(time_text(a.time)),10);stamp.HorizontalAlignment(HorizontalAlignment::Right);right.Children().Append(stamp);Grid::SetColumn(right,2);row.Children().Append(right);
            ToolTipService::SetToolTip(row,box_value(hstring(a.path)));children.InsertAt(0,separator());children.InsertAt(0,row);renderedRecent.push_front(a.filenameExpanded);
        }
        update_cloud_preview_controls();
    }
    std::wstring tls_startup_detail() const{
        if(tlsStartupFailure==TlsStartupFailure::UntrustedRoot)return ui::chinese()?L"服务器证书链不受信任。请核对证书及当前配置的 CA。诊断代码：-2146762487":L"The server certificate chain is not trusted. Check the certificate and configured CA. Diagnostic code: -2146762487";
        if(tlsStartupFailure==TlsStartupFailure::HostMismatch)return ui::chinese()?L"服务器证书主机名与连接地址不匹配。请核对服务器名称和证书。诊断代码：-2146762481":L"The server certificate hostname does not match the connection address. Check the server name and certificate. Diagnostic code: -2146762481";
        return {};
    }
    void observe_tls_startup_failure(std::string const& line){
        // Schannel returns localized wording. Identify only the confirmed
        // certificate HRESULTs in an actual secure-error line; do not infer
        // trust failure from arbitrary network/FTP errors or requested CA.
        if(line.find("Secure error:")==std::string::npos)return;
        if(line.find("(os error -2146762487)")!=std::string::npos)tlsStartupFailure=TlsStartupFailure::UntrustedRoot;
        else if(line.find("(os error -2146762481)")!=std::string::npos)tlsStartupFailure=TlsStartupFailure::HostMismatch;
    }
    std::wstring native_cf_first_use_detail() const{
        if(nativeCfFirstUseStage==native_cf_first_use_notice::Stage::None)return {};
        std::wstring detail=ui::chinese()?L"按需文件初始化未完成。请保留原工作区和索引，查看活动中的诊断，确认设置后重试连接。诊断代码：":
            L"Files On-Demand initialization did not complete. Keep the original workspace and index, review the Activity diagnostic, and retry Connect after checking settings. Diagnostic code: ";
        detail+=native_cf_first_use_notice::code(nativeCfFirstUseStage);return detail;
    }
    std::wstring startup_detail() const{
        std::wstring detail;
        if(auto phase=wpsStartup.phase())detail=ui::tr(L"WPS 365 startup phase: ")+ui::tr(phase);
        if(auto reason=wpsStartup.reason()){
            if(!detail.empty())detail+=L"\n";
            if(auto message=wps_startup_ui::metadata_message(wpsStartup.metadata,ui::chinese()))detail+=message;
            else if(wpsStartup.code==L"reconciliation-required"&&wpsStartup.stage==L"synchronization"){auto copy=wps_watch_ui::attention_copy(wps_watch_ui::Attention::Reconcile);detail+=std::wstring(ui::chinese()?copy.detail.zh:copy.detail.en);}else detail+=ui::tr(reason);
            detail+=L" "+ui::tr(L"Diagnostic code: ")+wpsStartup.code;
        }
        auto tls=tls_startup_detail();if(!tls.empty()){if(!detail.empty())detail+=L"\n";detail+=tls;}
        auto cf=native_cf_first_use_detail();if(!cf.empty()){if(!detail.empty())detail+=L"\n";detail+=cf;}
        return detail;
    }
    struct WebdavObservation{std::wstring actual;bool fallback;};
    std::optional<WebdavObservation> parse_webdav_observation(std::string const& line) const{
        if(!line.starts_with("WEBDAV HTTP ")||line.size()>512)return {};
        try{
            auto event=Windows::Data::Json::JsonObject::Parse(to_hstring(line.substr(12)));
            (void)event.GetNamedBoolean(L"http2_enabled");(void)event.GetNamedBoolean(L"http3_enabled");
            auto actual=std::wstring(event.GetNamedString(L"actual"));auto fallback=event.GetNamedBoolean(L"fallback");
            if(actual!=L"http/1.0"&&actual!=L"http/1.1"&&actual!=L"h2"&&actual!=L"h3"&&actual!=L"unknown")return {};
            return WebdavObservation{std::move(actual),fallback};
        }catch(...){return {};}
    }
    std::wstring webdav_protocol_text(std::wstring const& actual,bool fallback) const{
        if(actual.empty())return {};
        auto version=actual==L"h2"?L"HTTP/2":actual==L"h3"?L"HTTP/3":
            actual==L"http/1.0"?L"HTTP/1.0":actual==L"http/1.1"?L"HTTP/1.1":L"";
        return ui::tr(L"WebDAV protocol: ")+(*version?std::wstring(version):ui::tr(L"Protocol undetermined"))+
            (fallback?ui::tr(L" (compatibility fallback)"):L"");
    }
    std::wstring webdav_protocol_text() const{return webdav_protocol_text(webdavActual,webdavFallback);}
    void render_webdav_protocol(){
        auto value=webdav_protocol_text();
        for(auto const& control:{panelWebdavProtocol,settingsWebdavProtocol})if(control){
            control.Text(hstring(value));control.Visibility(value.empty()?Visibility::Collapsed:Visibility::Visible);
        }
    }
    void render_sftp_capabilities(){
        auto value=sftpActual?sftp_status::text(*sftpActual,ui::chinese()):std::wstring{};
        for(auto const& control:{panelSftpCapabilities,settingsSftpCapabilities})if(control){
            control.Text(hstring(value));control.Visibility(value.empty()?Visibility::Collapsed:Visibility::Visible);
        }
    }
    void clear_sftp_volume_capacity(){
        sftpVolumeSnapshot.clear();
        if(capacityConnection.kind==CapacityConnection::Kind::SftpVolume&&capacityConnectionConfirmed){
            capacity=CapacityInfo{};capacity.state=L"unknown";capacity.backend=L"sftp";
            capacity.detail=ui::chinese()?L"未获得当前连接的卷容量报告；重新连接后再核对。":L"No current connection volume report. Reconnect to verify it.";
            nextCapacityPoll=0;try{apply_capacity();}catch(...){/* capacity display must not consume authoritative sync error */}
        }
    }
    void read_sftp_capabilities(std::string const& line){
        auto observation=sftp_status::parse(line);
        bool scope=child&&connectedWorkspaceMode==1&&capacityConnection.kind==CapacityConnection::Kind::SftpVolume&&
            WaitForSingleObject(child,0)==WAIT_TIMEOUT&&capacityConnection.stable();
        if(scope&&observation&&observation->volume){
            sftpVolumeSnapshot.record(observation->volume,capacityFence.generation,currentChildPid,unix_time());
            nextCapacityPoll=0;
        }else if(capacityConnection.kind==CapacityConnection::Kind::SftpVolume){clear_sftp_volume_capacity();}
        if(!observation)return;
        sftpActual=*observation;render_sftp_capabilities();
    }
    void clear_webdav_protocol(){
        webdavActual.clear();webdavFallback=false;render_webdav_protocol();sftpActual.reset();render_sftp_capabilities();
    }
    void clear_protected_missing_pass(){
        protectedMissingPassChild=nullptr;protectedMissingSummarySeen=false;protectedMissingSelectedEntries.reset();
    }
    bool begin_protected_missing_summary(){
        protectedMissingSelectedEntries.reset();
        if(!child||protectedMissingPassChild!=child||connectedWorkspaceMode!=1||protectedMissingSummarySeen)return false;
        protectedMissingSummarySeen=true;return true;
    }
    void read_protected_missing_summary(Windows::Data::Json::JsonObject const& value){
        // Missing, null, malformed or unrepresentable counts are unknown, never zero.
        try{
            if(value.GetNamedString(L"counts_basis")!=L"direct_index")return;
            auto count=value.GetNamedNumber(L"protected_missing_selected_entries");
            if(!std::isfinite(count)||count<0||count>9007199254740991.0||std::floor(count)!=count)return;
            protectedMissingSelectedEntries=static_cast<uint64_t>(count);
        }catch(...){}
    }
    void clear_retained_remote_directories(){
        retainedDirectoryNotice=false;retainedDirectoryNoticeReported=false;retainedRemoteDirectories.reset();
    }
    std::wstring retained_directory_detail() const{
        if(retainedRemoteDirectories&&*retainedRemoteDirectories>0)
            return ui::tr(L"Remote folders retained for safety: ")+std::to_wstring(*retainedRemoteDirectories)+L". "+
                ui::tr(L"The server cannot guarantee safe empty-folder deletion.");
        return ui::tr(L"Remote folder deletion protection was triggered. Check the destination for retained folders; the server cannot guarantee safe empty-folder deletion.");
    }
    void read_retained_remote_event(std::string const& line){
        if(line.size()>256)return;
        try{
            auto event=Windows::Data::Json::JsonObject::Parse(to_hstring(line.substr(14)));
            if(event.GetNamedString(L"reason")!=L"atomic-empty-collection-unavailable")return;
            if(!retainedDirectoryNotice)add_log(retained_directory_detail());
            retainedDirectoryNotice=true;retainedRemoteDirectories.reset();
        }catch(...){} // Only the fixed reason is accepted.
    }
    void read_retained_remote_summary(Windows::Data::Json::JsonObject const& value){
        // A missing count is an older agent's unknown state, never zero.
        if(!value.HasKey(L"retained_remote_directories"))return;
        try{
            auto count=value.GetNamedNumber(L"retained_remote_directories");
            if(!std::isfinite(count)||count<0||count>9007199254740991.0||std::floor(count)!=count)return;
            retainedRemoteDirectories=static_cast<uint64_t>(count);
            retainedDirectoryNotice=*retainedRemoteDirectories!=0;if(!retainedDirectoryNotice)retainedDirectoryNoticeReported=false;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
            ++testRetainedSummaryUpdates;
#endif
        }catch(...){} // Malformed counts do not clear a previous confirmed state.
    }
    void read_webdav_protocol(std::string const& line){
        auto observed=parse_webdav_observation(line);
        if(!observed||(observed->actual==webdavActual&&observed->fallback==webdavFallback))return;
        webdavActual=observed->actual;webdavFallback=observed->fallback;render_webdav_protocol();add_log(webdav_protocol_text());
    }
    void observe_direct_first_use_failure(std::string const& line){
        if(!child||connectedWorkspaceMode!=1||quitting||restart||detaching||panelStatusTitle==L"Disconnecting"||
           !directFirstUseFailure.empty())return;
        struct Message{std::string_view event;wchar_t const* en;wchar_t const* zh;};
        static constexpr Message messages[]={
            {"DIRECT-STARTUP 1 root ROOT_UNAVAILABLE",L"The local workspace could not be opened. Check that its original folder is available.",L"无法打开本地工作区。请确认原文件夹可用。"},
            {webdav_move_notice::startup_event,webdav_move_notice::detail.en,webdav_move_notice::detail.zh},
            {s3_publication_notice::startup_event,s3_publication_notice::detail.en,s3_publication_notice::detail.zh},
            {"DIRECT-STARTUP 1 index INDEX_REQUIRED",L"The selected index is missing. Reconnect using the original index, or explicitly initialize only a new empty destination.",L"找不到所选索引。请使用原索引重新连接；仅在目标全新且为空时明确选择初始化。"},
            {"DIRECT-STARTUP 1 index INDEX_UNVERIFIED",L"CloudSync could not verify the workspace and index. Check the selected folders and whether another instance has the index open.",L"无法验证工作区和索引。请检查所选目录，并确认其他实例未占用该索引。"},
            {"DIRECT-STARTUP 1 configuration CONFIG_UNREADABLE",L"The storage configuration could not be read. Check the configuration file in Settings.",L"无法读取存储配置。请在设置中检查配置文件。"},
            {"DIRECT-STARTUP 1 destination DESTINATION_OVERLAP",L"The storage destination overlaps the local workspace or index. Choose separate locations.",L"存储目标与本地工作区或索引重叠。请选择彼此独立的位置。"},
            {"DIRECT-STARTUP 1 destination DESTINATION_UNINITIALIZED",L"The destination is not initialized for this index. Reconnect with the original index, or initialize only a new empty destination.",L"目标未针对此索引初始化。请用原索引重新连接，或仅初始化全新的空目标。"},
            {"DIRECT-STARTUP 1 destination DESTINATION_NOT_EMPTY",L"The destination is not empty. Choose another empty location. Do not remove existing files to make this work.",L"目标不为空。请选择另一个空目录，不要为继续操作而删除现有文件。"},
            {"DIRECT-STARTUP 1 destination DESTINATION_OWNED_ELSEWHERE",L"The destination belongs to a different workspace. Use its original workspace and index, or choose another destination.",L"目标属于另一个工作区。请使用其原工作区和索引，或改用其他目标。"},
            {"DIRECT-STARTUP 1 destination SFTP_HOST_IDENTITY_REJECTED",sftp_identity_notice::startup.en,sftp_identity_notice::startup.zh},
            {"DIRECT-STARTUP 1 destination DESTINATION_UNVERIFIED",L"CloudSync could not verify the destination and its index. Check the storage configuration and the original index before retrying.",L"无法验证存储目标及索引。重试前请检查存储配置和原索引。"},
            {"DIRECT-STARTUP 1 registration REGISTRATION_REJECTED",L"The workspace could not be registered. Check the selected workspace and its original index before retrying.",L"工作区登记未完成。重试前请检查所选工作区及其原索引。"},
        };
        for(auto const& message:messages)if(message.event==line){
            directFirstUseFailure=ui::chinese()?message.zh:message.en;directMoveStartupHold=line==webdav_move_notice::startup_event;
            add_log(directFirstUseFailure); // Only the exact fixed CLI diagnostic above.
            return;
        }
    }
    bool current_wps_diagnostic_child()const noexcept{return child&&wpsDiagnosticChild==child;}
    void clear_wps_pass_message(){
        if(!wpsPassMessage.empty()&&settingsOperationMessage==wpsPassMessage)settings_message(L"",0);
        wpsPassMessage.clear();
    }
    void show_wps_pass_error(std::wstring const& message){
        clear_connected_setup_success();
        if(settingsOperationMessage.empty()||settingsOperationMessage==wpsPassMessage||settingsStatusKind==1){
            wpsPassMessage=message;
            settings_message(message,2);
        }
    }
    void log_wps_child_line(std::string const& line,bool detach=false){
        if(!current_wps_diagnostic_child()){add_log(to_hstring(line).c_str());return;}
        auto fault=wps_watch_ui::parse(line);
        if(fault&&((detach&&fault->operation==wps_watch_ui::Operation::detach)||(!detach&&fault->operation!=wps_watch_ui::Operation::detach))){
            auto phase=fault->stage==L"synchronization"&&fault->operation!=wps_watch_ui::Operation::startup?
                (ui::chinese()?L"同步周期":L"Synchronization pass"):wps_startup_ui::stage_text(fault->stage);
            auto reason=wps_startup_ui::code_text(fault->code);
            std::wstring message=ui::chinese()?L"WPS 诊断：":L"WPS diagnostic: ";
            message+=ui::tr(phase);message+=L" — ";
            if(fault->code==L"reconciliation-required"&&fault->stage==L"synchronization"){auto copy=wps_watch_ui::attention_copy(wps_watch_ui::Attention::Reconcile);message+=std::wstring(ui::chinese()?copy.detail.zh:copy.detail.en);}
            else message+=ui::tr(reason);
            message+=L" ["+fault->stage+L"/"+fault->code+L"]";
            if(!detach&&line.starts_with("SYNC ERROR"))show_wps_pass_error(message);
            add_log(message);return;
        }
        if(detach||line.starts_with("SYNC ERROR")){
            if(!detach)show_wps_pass_error(ui::chinese()?L"WPS 同步中断。请查看活动记录。":L"WPS sync interrupted. Check activity.");
            add_log(ui::chinese()?L"WPS 操作失败；配套程序未提供可核验的错误类别。原始请求细节不显示。":L"WPS operation failed; the companion did not provide a verified category. Raw request detail is not displayed.");return;
        }
        if(auto known=wps_watch_ui::auxiliary(line)){add_log(std::wstring(ui::chinese()?known->zh:known->en));return;}
        // Old companions may emit multiline provider error chains. Never copy
        // arbitrary continuation text, headers, URLs or response bodies.
        if(!wpsUnstructuredNotice){wpsUnstructuredNotice=true;add_log(ui::chinese()?L"WPS 提供了未分类诊断，原始细节不显示。":L"WPS supplied an unclassified diagnostic; raw details are not displayed.");}
    }
    void handle_line(std::string const& line,std::optional<transfer_advisory_v2_receiver::AuthorityStamp> const& advisoryAuthority={}){
        // An internal SFTP reconnect does not re-emit statvfs. Do not keep
        // presenting the previous connection's snapshot after a sync failure.
        if(child&&connectedWorkspaceMode==1&&capacityConnection.kind==CapacityConnection::Kind::SftpVolume&&line.starts_with("SYNC ERROR"))clear_sftp_volume_capacity();
        if(advisoryAuthority&&(line=="SYNC OK"||line.starts_with("SYNC ERROR")||line=="SYNC PAUSED"||
           line=="SYNC RESUMED"||line=="DETACH START"||line=="DETACH OK"||line.starts_with("DETACH ERROR"))){
            nativeAdvisoryV2.authoritative_end(*advisoryAuthority);
            sync_advisory_v2_transfers();
        }
        if(line=="SYNC OK"||line.starts_with("SYNC ERROR")||line=="SYNC PAUSED"||
           line=="SYNC RESUMED"||line=="DETACH START"||line=="DETACH OK"||line.starts_with("DETACH ERROR")){
            if(nativeSyncActivity.clear())
                try{request_transfer_render();}catch(...){/* advisory UI must not consume the authoritative terminal line */}
        }
        // The typed SYNC STATUS belongs only to the immediately adjacent SYNC ERROR.
        // Auxiliary lines have early returns below: invalidate before dispatch.
        if(!line.starts_with("SYNC STATUS ")&&!line.starts_with("SYNC ERROR")){pendingSyncErrorState=state_error;pendingMoveReason=false;pendingS3Reason=false;}
        if(sync_protectively_held()&&(line=="SYNC START"||line=="SYNC OK"||line=="SYNC PAUSED"||line=="SYNC RESUMED"||line.starts_with("SYNC ERROR")||line.starts_with("SYNC STATUS "))){
            if(line.starts_with("SYNC ERROR"))add_log(to_hstring(line).c_str());
            pendingSyncErrorState=state_error;pendingMoveReason=false;pendingS3Reason=false; // Discard any classification while this child is held.
            return; // The current Direct child has entered protective HOLD; disconnect/exit still handled normally.
        }
        // Only the exact guarded Native Files On-Demand child can contribute
        // a known CF startup stage. Unknown/raw stage text is not displayed.
        if(child&&firstWizardRetryHoldChild==child&&connectedWorkspaceMode==0&&activeCloud&&line.starts_with("Error: CF provider stage:")){
            auto stage=native_cf_first_use_notice::parse(line);
            if(stage!=native_cf_first_use_notice::Stage::None&&nativeCfFirstUseStage!=stage){
                nativeCfFirstUseStage=stage;add_log(native_cf_first_use_detail());
            }
            return;
        }
        if(!current_wps_diagnostic_child()&&line.starts_with("DIRECT-STARTUP ")){observe_direct_first_use_failure(line);return;}
        if(!current_wps_diagnostic_child())observe_tls_startup_failure(line);
        if(!current_wps_diagnostic_child()&&line.starts_with("WEBDAV HTTP ")){read_webdav_protocol(line);return;}
        if(!current_wps_diagnostic_child()&&line.starts_with("SYNC SFTP CAPABILITIES ")){read_sftp_capabilities(line);return;}
        if(!current_wps_diagnostic_child()&&line.starts_with("SYNC RETAINED ")){read_retained_remote_event(line);return;}
        if(line.starts_with("SYNC HYDRATION POLICY ")){read_pause_hydration_actual(line.substr(sizeof("SYNC HYDRATION POLICY ")-1));return;}
        using Windows::Data::Json::JsonObject;
        using StartupKind=wps_startup_ui::Kind;
        std::optional<StartupKind> startupKind;
        size_t prefix=0;
        if(line.starts_with("STARTUP STAGE ")){startupKind=StartupKind::Stage;prefix=14;}
        else if(line.starts_with("STARTUP ERROR ")){startupKind=StartupKind::Error;prefix=14;}
        else if(line.starts_with("STARTUP RETRY ")){startupKind=StartupKind::Retry;prefix=14;}
        else if(line.starts_with("STARTUP WARNING ")){startupKind=StartupKind::Warning;prefix=16;}
        if(startupKind){
            try{
                auto event=JsonObject::Parse(to_hstring(line.substr(prefix)));
                auto backend=event.GetNamedString(L"backend"),stage=event.GetNamedString(L"stage");
                auto code=event.GetNamedString(L"code",L"");
                std::wstring metadataType;
                if(*startupKind==StartupKind::Error){try{metadataType=event.GetNamedString(L"metadata_type",L"");}catch(...){}}
                if(wpsStartup.accept(*startupKind,std::wstring(backend),std::wstring(stage),std::wstring(code),metadataType)){
                    if(*startupKind==StartupKind::Warning){
                        add_log(ui::tr(L"Files On-Demand is unavailable; synchronizing regular local files."));
                    }else if(*startupKind==StartupKind::Stage){
                        if(child&&setupWizard&&setupWizard->waiting_for_reconnect())setupWizard->first_sync_phase(startup_detail());
                    }else add_log(startup_detail());
                }
            }catch(...){}
            // Never log arbitrary fields from a malformed or unknown event.
            return;
        }
        if(line.starts_with("SYNC STATUS ")){
            // Paired with the next SYNC ERROR; unknown/malformed values stay retry.
            pendingSyncErrorState=state_error;pendingMoveReason=false;pendingS3Reason=false;
            try{
                auto value=JsonObject::Parse(to_hstring(line.substr(12)));
                if(value.GetNamedString(L"state")==L"permanent-error"){pendingSyncErrorState=state_permanent_error;pendingMoveReason=value.GetNamedString(L"reason",L"")==webdav_move_notice::reason;pendingS3Reason=value.GetNamedString(L"reason",L"")==s3_publication_notice::reason;}
            }catch(...){}
            return;
        }
        if(line.starts_with("ACTIVITY ")){
            auto value=JsonObject::Parse(to_hstring(line.substr(9)));
            Activity a{std::wstring(value.GetNamedString(L"path")),std::wstring(value.GetNamedString(L"action")),static_cast<uint64_t>(value.GetNamedNumber(L"size")),static_cast<uint64_t>(value.GetNamedNumber(L"time"))};
            if(a.action==L"wps-pending-upload"){
                if(!current_wps_diagnostic_child())return;
                std::erase_if(events,[&](auto const& old){return old.action==a.action&&old.path==a.path;});
            }
            if(a.action==L"conflict")pendingConflictCopyNotice=true;
            events.push_front(std::move(a));if(events.size()>50)events.pop_back();recentDirty=true;return;
        }
        if(line.starts_with("ADVISORY V2 PASS ")){
            transfer_advisory_v2_fixture::Generation parsedGen{};std::uint64_t pass=0;
            if(advisoryAuthority&&parse_advisory_v2_pass_line(line,parsedGen,pass)&&advisoryAuthority->source.generation==parsedGen){
                nativeAdvisoryV2.announce(advisoryAuthority->source.child,parsedGen,pass);
            }
            return;
        }
        if(line.starts_with("TRANSFER ")){
            read_transfer_event(JsonObject::Parse(to_hstring(line.substr(9))));return;
        }
        if(line.starts_with("SYNC SUMMARY ")){
            bool protectedMissingSummary=begin_protected_missing_summary();
            auto value=JsonObject::Parse(to_hstring(line.substr(13)));
            syncSummaryFiles=static_cast<uint64_t>(value.GetNamedNumber(L"files"));syncSummaryBytes=static_cast<uint64_t>(value.GetNamedNumber(L"bytes"));syncSummaryKnown=true;
            read_retained_remote_summary(value);
            if(protectedMissingSummary)read_protected_missing_summary(value);
            render_sync_summary();
            return;
        }
        if(line=="DETACH START"){update_status(L"Keeping files on this device",L"Restoring online-only files.",true,1);return;}
        if(line=="DETACH OK"){
            // The worker still has to persist the detached registration before exiting.
            if(detaching||detachOnly)detachSucceeded=true;
            return;
        }
        if(line.starts_with("DETACH ERROR")){
            detachSucceeded=false;detaching=false;if(child)refresh_connected_actions();
            log_wps_child_line(line,true);
            if(line.starts_with("DETACH ERROR: Repository startup recovery is pending")||line.starts_with("DETACH ERROR: Pending repository recovery is paused")){
                update_status(L"Workspace is still connected",paused?
                    L"Resume syncing and wait for recovery to finish before disconnecting Files On-Demand.":
                    L"Wait for repository recovery to finish, then disconnect Files On-Demand again.",false,paused?state_paused:state_error);
            }else update_status(L"Could not restore all files",L"Check your connection and free disk space, then try again.",false,2);
            if(quitting&&child&&!detachOnly)request(L"stop.request");
            return;
        }
        if(line=="SYNC START"){wpsUnstructuredNotice=false;
            clear_protected_missing_pass();if(child&&connectedWorkspaceMode==1)protectedMissingPassChild=child;
            wpsStartup.next_attempt();tlsStartupFailure=TlsStartupFailure::None;
            if(pauseTransition!=PauseTransition::Idle&&!persisted_pause_requested()){pauseTransition=PauseTransition::Idle;paused=false;}
            if(!paused&&pauseTransition!=PauseTransition::Pausing&&!detaching&&panelStatusTitle!=L"Disconnecting"){
                if(advisoryAuthority)nativeAdvisoryV2.authoritative_start(*advisoryAuthority,
                    child&&connectedWorkspaceMode==0&&!connection_transition()&&!exitObserved&&
                    pauseTransition==PauseTransition::Idle&&WaitForSingleObject(child,0)==WAIT_TIMEOUT);
                nativeSyncActivity.begin(reinterpret_cast<std::uintptr_t>(child),connectedWorkspaceMode==0,
                    child&&!quitting&&!restart&&pauseTransition==PauseTransition::Idle,
                    child&&connectedWorkspaceMode==0&&!exitObserved&&WaitForSingleObject(child,0)==WAIT_TIMEOUT);
                update_status(L"Syncing files",L"Applying local and remote changes.",true,1);
                flush_transfer_render();
                emit_f1_metrics_trace("sync-start");
                if(child&&setupWizard&&setupWizard->waiting_for_reconnect())
                    setupWizard->first_sync_started(firstWizardRetryHoldChild==child&&connectedWorkspaceMode==0&&activeCloud&&
                        !quitting&&!restart&&!detaching);
            }
            return;
        }
        if(line=="SYNC OK"){
            auto protectedMissing=protectedMissingSelectedEntries;
            if(!child||protectedMissingPassChild!=child||connectedWorkspaceMode!=1)protectedMissing.reset();
            clear_protected_missing_pass();
            clear_current_transfers();
            if(pauseTransition!=PauseTransition::Idle&&!persisted_pause_requested()){pauseTransition=PauseTransition::Idle;paused=false;}
            if(paused||pauseTransition==PauseTransition::Pausing||detaching||panelStatusTitle==L"Disconnecting"){wasError=false;flush_transfer_render();emit_f1_metrics_trace("sync-ok-suppressed");return;}
            directFirstUseFailure.clear();
            if(child&&!capacityConnectionConfirmed){capacityConnectionConfirmed=true;nextCapacityPoll=0;}
            bool conflictCopy=pendingConflictCopyNotice;pendingConflictCopyNotice=false;
            auto completionTitle=conflictCopy?L"Synchronization complete with conflict copies":retainedDirectoryNotice?L"Synchronization complete with retained folders":L"Synchronization complete";
            std::wstring completionNotice;
            if(conflictCopy)completionNotice=ui::tr(L"Conflict copies were preserved. Review recent activity.");
            if(retainedDirectoryNotice){if(!completionNotice.empty())completionNotice+=L" ";completionNotice+=retained_directory_detail();}
            if(wpsStartup.cloudFallback){if(!completionNotice.empty())completionNotice+=L" ";completionNotice+=ui::tr(L"Files On-Demand is unavailable; synchronizing regular local files.");}
            if(connectedWorkspaceMode==1){if(!completionNotice.empty())completionNotice+=L" ";completionNotice+=ui::tr(L"Pass completed. Indexed statistics do not verify the complete remote inventory.");}
            if(protectedMissing&&*protectedMissing>0){
                if(!completionNotice.empty())completionNotice+=L" ";
                completionNotice+=ui::tr(L"Indexed entries protected pending local re-observation: ")+std::to_wstring(*protectedMissing)+L". "+ui::tr(L"A change to the selected sync scope alone is not treated as a deletion.");
            }
            bool newRetainedNotice=retainedDirectoryNotice&&!retainedDirectoryNoticeReported;
            if(retainedDirectoryNotice)retainedDirectoryNoticeReported=true;
            if(conflictCopy||newRetainedNotice){
                if(notifyError.IsOn())balloon(L"CloudSync needs attention",conflictCopy?L"Synchronization completed with conflict copies.":L"Synchronization completed with retained folders.",NIIF_WARNING,conflictCopy?cs_notice::Kind::conflict:cs_notice::Kind::retained);
            }else if(!retainedDirectoryNotice&&wasBusy&&notifyComplete.IsOn())balloon(L"CloudSync",L"Synchronization completed.",NIIF_INFO);
            if(std::erase_if(events,[](auto const& a){return a.action==L"wps-pending-upload";}))recentDirty=true;
            clear_wps_pass_message();wasError=false;paused=false;wpsStartup.success();tlsStartupFailure=TlsStartupFailure::None;
            nativeCfFirstUseStage=native_cf_first_use_notice::Stage::None;
            if(conflictCopy||retainedDirectoryNotice)update_status(completionTitle,hstring(completionNotice),false,state_conflict);
            else update_status(completionTitle,hstring(completionNotice.empty()?ui::tr(L"The selected sync scope is up to date."):completionNotice),false);
            flush_transfer_render();
            emit_f1_metrics_trace("sync-ok");
            if(child&&!activeConfig.empty()&&!cloudMediaAutoAttempted){
                cloudMediaAutoAttempted=true;
                try{start_cloud_media_server();}
                catch(hresult_error const& e){cloudServerError=std::wstring(e.message());add_log(L"WPS cloud media server could not start: "+cloudServerError);}
                catch(std::exception const& e){cloudServerError=widen_text(e.what());add_log(L"WPS cloud media server could not start: "+cloudServerError);}
                update_cloud_preview_controls();apply_cloud_preview_result();
            }
            if(child&&setupWizard&&setupWizard->waiting_for_reconnect()){
                bool matchingPending=directPendingFirstChild==child&&connectedWorkspaceMode==1&&
                    !quitting&&!restart&&!detaching&&!setupWizard->stopping_connection();
                const bool matchingFirstWizard=firstWizardRetryHoldChild==child&&
                    !quitting&&!restart&&!detaching&&!setupWizard->stopping_connection();
                if((!directPendingFirstChild||matchingPending)&&(!firstWizardRetryHoldChild||matchingFirstWizard)){
                    directPendingFullPass=matchingPending;
                    try{setupWizard->mark_connected(completionNotice);}
                    catch(...){directPendingFullPass=false;throw;}
                    directPendingFullPass=false;
                }
            }
            return;
        }
        if(line=="SYNC PAUSED"||line=="SYNC RESUMED"){
            clear_protected_missing_pass();
            // A detach may be rejected without terminating the provider.
            // Retain its pause acknowledgement while showing detach progress.
            if(detaching&&!detachOnly){paused=line=="SYNC PAUSED";pauseTransition=PauseTransition::Idle;return;}
        }
        if(line=="SYNC PAUSED"){if(quitting||restart||detaching||panelStatusTitle==L"Disconnecting")return;paused=true;pauseTransition=PauseTransition::Idle;clear_current_transfers();update_status(L"Syncing is paused",hstring(paused_hydration_detail()),false,4);flush_transfer_render();emit_f1_metrics_trace("sync-paused");if(child&&setupWizard&&setupWizard->waiting_for_reconnect())setupWizard->first_sync_paused();return;}
        if(line=="SYNC RESUMED"){if(quitting||restart||detaching||panelStatusTitle==L"Disconnecting")return;paused=false;pauseTransition=PauseTransition::Idle;clear_current_transfers();update_status(L"Syncing files",L"Checking for changes.",true,1);flush_transfer_render();emit_f1_metrics_trace("sync-resumed");if(child&&setupWizard&&setupWizard->waiting_for_reconnect())setupWizard->first_sync_resumed();return;}
        const bool moveHold=child&&connectedWorkspaceMode==1&&!quitting&&!restart&&!detaching&&panelStatusTitle!=L"Disconnecting"&&webdav_move_notice::watch_match(pendingMoveReason,line);
        if(moveHold){
            // The exact fixed agent error is safe to retain; never echo an arbitrary reason field.
            auto detail=std::wstring(ui::chinese()?webdav_move_notice::detail.zh:webdav_move_notice::detail.en);
            log_wps_child_line(line);add_log(detail);
            clear_protected_missing_pass();clear_current_transfers();
            pendingSyncErrorState=state_error;pendingMoveReason=false;pendingS3Reason=false;webdavMoveHoldChild=child;
            if(!wasError||panelStatusState!=state_permanent_error){if(notifyError.IsOn())balloon(L"CloudSync needs attention",detail,NIIF_WARNING);}
            wasError=true;update_status(L"Synchronization needs attention",hstring(detail),false,state_permanent_error);
            if(setupWizard&&setupWizard->waiting_for_reconnect())setupWizard->first_sync_protective_hold(detail);
            return;
        }
        log_wps_child_line(line);
        if(line.starts_with("SYNC ERROR")){
            // A timed pause can expire before this child ever observes it.
            // If the first admitted pass fails before SYNC START, no pause or
            // resume ACK will arrive. Clear only the obsolete unacknowledged
            // transition, never an acknowledged pause or pending resume.
            const bool stablePauseChild=child&&!connection_transition()&&panelStatusTitle!=L"Disconnecting"&&!activeState.empty();
            if(stablePauseChild&&pauseTransition==PauseTransition::Pausing&&!paused&&
               pause_marker::clear_unacknowledged_on_error(stablePauseChild,true,paused,persisted_pause_requested()))
                pauseTransition=PauseTransition::Idle;
            if(smoke&&smokeResumeDiagnosticArmed&&line.starts_with("SYNC ERROR:")){
                auto has=[&](std::string_view fixed){return line.find(fixed)!=std::string::npos;};
                unsigned kind=0;
                if(has("HTTP status client error (409 Conflict)"))kind|=1u;
                if(has("HTTP status client error (401 Unauthorized)")||has("HTTP status client error (403 Forbidden)"))kind|=2u;
                if(has("managed directory must be owned by current user"))kind|=4u;
                if(has("unsupported owner or ACL"))kind|=8u;
                if(has("(os error 32)")||has("(os error 33)"))kind|=16u;
                if(has("(os error 5)"))kind|=32u;
                if(has("error sending request for url"))kind|=64u;
                if(has("HTTP status server error (500 Internal Server Error)")||has("HTTP status server error (503 Service Unavailable)"))kind|=128u;
                smokeResumeErrorMask|=(kind?kind:256u);
                if(smokeResumeErrorLines<255u)++smokeResumeErrorLines;
            }
            clear_protected_missing_pass();
            clear_current_transfers();
            const bool s3Notice=child&&connectedWorkspaceMode==1&&!quitting&&!restart&&!detaching&&panelStatusTitle!=L"Disconnecting"&&s3_publication_notice::watch_match(pendingS3Reason,line);
            auto errorState=pendingSyncErrorState;pendingSyncErrorState=state_error;pendingMoveReason=false;pendingS3Reason=false; bool identityRejected=child&&connectedWorkspaceMode==1&&!quitting&&!restart&&!detaching&&panelStatusTitle!=L"Disconnecting"&&(line=="SYNC ERROR SFTP_HOST_IDENTITY_REJECTED: SSH host key verification failed"||line=="SYNC ERROR SFTP_HOST_IDENTITY_REJECTED: SFTP reconnect host identity changed; explicit revalidation is required"); if(identityRejected){sftpIdentityHoldChild=child;errorState=state_permanent_error;}
            const auto identityCopy=sftp_identity_notice::watch_copy(sftp_identity_notice::watch_kind(line,identityRejected));
            auto const* identityMessage=ui::chinese()?identityCopy.zh:identityCopy.en;
            auto const* s3Message=ui::chinese()?s3_publication_notice::detail.zh:s3_publication_notice::detail.en;
            if(s3Notice)add_log(s3Message);
            bool needsAttention=errorState==state_permanent_error;
            auto wpsAttention=wps_watch_ui::Attention::None;
            if(current_wps_diagnostic_child()&&errorState==state_error&&!quitting&&!restart&&!detaching&&panelStatusTitle!=L"Disconnecting"){
                if(auto fault=wps_watch_ui::parse(line))wpsAttention=wps_watch_ui::attention_kind(fault->operation,fault->stage,fault->code);
            }
            if(wpsAttention!=wps_watch_ui::Attention::None){
                auto copy=wps_watch_ui::attention_copy(wpsAttention);
                auto title=std::wstring(ui::chinese()?copy.title.zh:copy.title.en);
                auto detail=std::wstring(ui::chinese()?copy.detail.zh:copy.detail.en);
                if(wpsAttention==wps_watch_ui::Attention::Reconcile){
                    auto it=std::find_if(events.begin(),events.end(),[](auto const& a){return a.action==L"wps-pending-upload";});
                    if(it!=events.end()){
                        detail=(ui::chinese()?L"上传待核对：":L"Upload unconfirmed: ")+it->path;
                        show_wps_pass_error(detail);
                    }
                }
                if((!wasError||panelStatusTitle!=title)&&notifyError.IsOn())balloon(title,std::wstring(ui::chinese()?copy.detail.zh:copy.detail.en),NIIF_WARNING);
                wasError=true;update_status(hstring(title),hstring(detail),false,state_error);
                flush_transfer_render();
                emit_f1_metrics_trace("sync-error");
                if(child&&setupWizard&&setupWizard->waiting_for_reconnect())setupWizard->first_sync_retry(detail);
                return;
            }
            if((!wasError||panelStatusState!=errorState)&&notifyError.IsOn())
                balloon(L"CloudSync needs attention",identityRejected?identityMessage:s3Notice?s3Message:needsAttention?L"Open Activity in Settings for error details before retrying synchronization.":L"Synchronization will retry. Open activity in settings for details.",NIIF_WARNING);
            wasError=true;update_status(needsAttention?L"Synchronization needs attention":L"Syncing is interrupted",identityRejected?identityMessage:s3Notice?s3Message:needsAttention?L"Review the error details in Activity before retrying.":L"CloudSync will retry automatically.",false,errorState);
            flush_transfer_render();
            emit_f1_metrics_trace("sync-error");
            if(child&&setupWizard&&setupWizard->waiting_for_reconnect()){if(identityRejected)setupWizard->first_sync_identity_hold();else if(s3Notice)setupWizard->first_sync_protective_hold(s3Message);else setupWizard->first_sync_retry(wpsStartup.retrying?startup_detail():std::wstring{});}
        }
    }
    static std::string update_tool(bool download){
        auto exe=executable_dir()/L"cloudsync.exe";
        auto desktop=executable_dir()/L"CloudSyncDesktop.exe";
        std::wstring cmd=quote(exe.wstring())+L" check-update --desktop "+quote(desktop.wstring());
        if(download)cmd+=L" --download";
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE reader=nullptr,writer=nullptr;
        if(!CreatePipe(&reader,&writer,&sa,0))throw std::runtime_error("Cannot create update output pipe");
        SetHandleInformation(reader,HANDLE_FLAG_INHERIT,0);
        STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;
        PROCESS_INFORMATION pi{};
        auto env=child_environment(L"");
        BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),exe.parent_path().c_str(),&si,&pi);
        CloseHandle(writer);
        if(!ok){CloseHandle(reader);throw std::runtime_error("Cannot start update checker");}
        CloseHandle(pi.hThread);
        std::string out;char b[4096];DWORD n=0;
        while(ReadFile(reader,b,sizeof b,&n,nullptr)&&n){if(out.size()<65536)out.append(b,n);}
        CloseHandle(reader);WaitForSingleObject(pi.hProcess,INFINITE);DWORD code=1;GetExitCodeProcess(pi.hProcess,&code);CloseHandle(pi.hProcess);
        if(code)throw std::runtime_error(out.empty()?"Update check failed":out);
        return out;
    }
    winrt::fire_and_forget check_updates(bool download=false,bool automatic=false){
        if(freshRecoveryBusy||updateBusy||quitting||smoke)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        updateBusy=true;checkUpdateButton.IsEnabled(false);installUpdateButton.IsEnabled(false);
        updateStatus.Text(ui::htr(download?L"Downloading and verifying update…":L"Checking for updates…"));
        std::string result,error;
        co_await winrt::resume_background();
        try{result=update_tool(download);}catch(std::exception const& e){error=e.what();}
        co_await ui;
        if(quitting)co_return;
        updateBusy=false;checkUpdateButton.IsEnabled(true);
        nextUpdateCheck=unix_time()+86400;
        if(!error.empty()){
            try{updateStatus.Text(ui::htr(std::wstring(to_hstring(error))));}catch(...){updateStatus.Text(ui::htr(L"Update check failed. Try again later."));}
            co_return;
        }
        try{
            auto data=Windows::Data::Json::JsonObject::Parse(to_hstring(result));
            bool available=data.GetNamedBoolean(L"available"),trusted=data.GetNamedBoolean(L"can_install");
            if(!available){updateStatus.Text(ui::htr(L"CloudSync is up to date."));co_return;}
            auto version=std::wstring(data.GetNamedString(L"version"));
            if(!trusted){updateStatus.Text(hstring(ui::tr(L"Version ")+version+ui::tr(L" is available. Download it from GitHub Releases.")));co_return;}
            updateStatus.Text(hstring(ui::tr(L"Version ")+version+ui::tr(L" is available.")));
            installUpdateButton.IsEnabled(true);
            if(download){
                auto path=std::wstring(data.GetNamedString(L"installer"));
                if(path.empty()||!fs::is_regular_file(path))throw std::runtime_error("Verified installer missing");
                if(automatic&&(!automaticUpdates.IsOn()||wasBusy||detaching)){
                    updateStatus.Text(ui::htr(L"Update ready. Install it when synchronization has finished."));co_return;
                }
                auto checksum=to_string(data.GetNamedString(L"sha256"));
                if(checksum.size()!=64)throw std::runtime_error("Invalid verified installer checksum");
                HANDLE verified=nullptr;
                auto desktop=executable_dir()/L"CloudSyncDesktop.exe";
                auto hr=cs_lock_verified_update(desktop.c_str(),path.c_str(),reinterpret_cast<const uint8_t*>(checksum.data()),&verified);
                if(hr!=0||!verified)throw std::runtime_error("Installer changed or its publisher could not be verified");
                auto args=automatic?L"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /RESTARTAPP=1":L"";
                auto launched=reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",path.c_str(),args,nullptr,SW_SHOWNORMAL));
                CloseHandle(verified);
                if(launched<=32)throw std::runtime_error("Could not launch the verified installer");
                updateStatus.Text(ui::htr(L"Installer started. CloudSync will close safely during the upgrade."));
            }else if(automatic&&automaticUpdates.IsOn()){
                check_updates(true,true);
            }
        }catch(hresult_error const& e){updateStatus.Text(ui::htr(std::wstring(e.message())));}
        catch(std::exception const& e){updateStatus.Text(ui::htr(std::wstring(to_hstring(e.what()))));}
    }
    void poll(){
        if(settingsVisible)refresh_direct_selection_controls();
        poll_cloud_server();
        if(!smoke&&!quitting&&!workspaceRetireBusy&&!workspaceRetirementUncertain&&!workspaceRetiredConfirmed){
            // Keep the cached mount list fresh even when only the tray is
            // visible, so opening the tray menu never runs the CLI on the UI
            // thread. Capacity is only queried while a UI surface is visible.
            bool visible=settingsVisible||panelVisible;
            if(!mountBusy&&!mountStatusBusy&&unix_time()>=nextMountPoll){nextMountPoll=unix_time()+(visible?5:15);refresh_mount_status();}
            if(visible&&!capacityBusy&&unix_time()>=nextCapacityPoll){nextCapacityPoll=unix_time()+30;refresh_capacity();}
        }
        if(!smoke&&!quitting&&!freshRecoveryBusy&&automaticUpdates&&automaticUpdates.IsOn()&&!updateBusy&&unix_time()>=nextUpdateCheck&&!wasBusy&&!detaching){
            nextUpdateCheck=unix_time()+86400;check_updates(false,true);
        }
        if(!child)return;
        {
            struct PipeDrainRenderScope{
                App& app;
                explicit PipeDrainRenderScope(App& owner)noexcept:app(owner){app.drainingAgentPipes=true;app.transferRenderDirty=false;}
                ~PipeDrainRenderScope(){
                    app.drainingAgentPipes=false;
                    if(app.transferRenderDirty){
                        app.transferRenderDirty=false;
                        try{app.render_current_transfers();}catch(...){}
                    }
                }
            } drainRenderScope{*this};
            const auto advisorySource=nativeAdvisoryV2.capture_source(reinterpret_cast<std::uintptr_t>(child));
            const auto advisoryAuthority=advisorySource?nativeAdvisoryV2.stamp_line(*advisorySource):std::nullopt;
            if(advisoryAuthority&&(connection_transition()||paused||
                pauseTransition!=PauseTransition::Idle||WaitForSingleObject(child,0)!=WAIT_TIMEOUT)){
                nativeAdvisoryV2.authoritative_end(*advisoryAuthority);
                sync_advisory_v2_transfers();
            }
            // Never present an exited native child as live while its buffered output drains.
            if(connectedWorkspaceMode==0&&nativeSyncActivity.armed()&&WaitForSingleObject(child,0)==WAIT_OBJECT_0&&nativeSyncActivity.clear())
                request_transfer_render();
            DWORD avail=0;size_t total=0;
            while(total<131072&&PeekNamedPipe(pipe,nullptr,0,nullptr,&avail,nullptr)&&avail){
                char data[4096];DWORD n=0;if(!ReadFile(pipe,data,std::min<DWORD>(avail,sizeof data),&n,nullptr)||!n)break;total+=n;
                bool callbacksOk=pending.feed(std::string_view(data,n),[this,advisorySource](std::string const& line){
                    handle_line(line,advisorySource?nativeAdvisoryV2.stamp_line(*advisorySource):std::nullopt);
                },[this]{add_log(L"Unable to read an activity message.");});
                if(!callbacksOk){try{add_log(L"Unable to read an activity message.");}catch(...){/* diagnostic failure must not mutate stream state */}}
            }
            drain_advisory_v2_pipe();
        }
        if(recentDirty){recentDirty=false;render_recent();}
        if(WaitForSingleObject(child,0)==WAIT_OBJECT_0){
            auto now=std::chrono::steady_clock::now();
            if(!exitObserved)exitObserved=now;
            if(nativeSyncActivity.clear())
                try{render_current_transfers();}catch(...){/* advisory UI must not interrupt drain */}
            DWORD left=0;
            const auto pipeState=PeekNamedPipe(pipe,nullptr,0,nullptr,&left,nullptr)
                ?(left?AgentPipeObservation::Buffered:AgentPipeObservation::EmptyOpen)
                :(GetLastError()==ERROR_BROKEN_PIPE?AgentPipeObservation::ConfirmedEof:AgentPipeObservation::ReadError);
            auto evidence=pending.evidence();
            auto drain=decide_agent_exit_drain(true,pipeState,std::chrono::duration_cast<std::chrono::milliseconds>(now-*exitObserved),
                evidence.incomplete_row||evidence.discarding_record||evidence.dropped_record_seen,evidence.callback_failed_seen);
            if(drain==AgentDrainDecision::Await)return;
            exitObserved.reset();agentStopPending=false;
            DWORD code=1;
            if(!GetExitCodeProcess(child,&code)||(drain!=AgentDrainDecision::Drained&&(detaching||detachOnly||detachSucceeded)))code=1;
            if((detaching||detachOnly)&&!detachSucceeded)code=1;
            const bool guardedWizardExit=firstWizardRetryHoldChild==child;
            const DWORD exitedPid=currentChildPid;
            nativeAdvisoryV2.retire();close_advisory_pipe();currentChildUsesAdvisoryV2=false;
            wpsStartupStop.reset();CloseHandle(child);CloseHandle(pipe);child=pipe=nullptr;currentChildPid=0;pending.reset();sftpIdentityHoldChild=nullptr;webdavMoveHoldChild=nullptr;pendingMoveReason=false;pendingS3Reason=false;wpsDiagnosticChild=nullptr;wpsUnstructuredNotice=false;pendingSyncErrorState=state_error;syncSummaryKnown=false;render_sync_summary();clear_current_transfers();clear_webdav_protocol();clear_retained_remote_directories();
            clear_protected_missing_pass();
            directPendingFirstChild=nullptr;directPendingFullPass=false;directPendingFirstUseId.clear();
            firstWizardRetryHoldChild=nullptr;
            reset_capacity_connection({});
            if(cloudServer){request_cloud_media_stop();stop_cloud_media_server_now();}
            update_cloud_preview_controls();apply_cloud_preview_result();
            bool completedDetach=detachSucceeded&&!code;
            if(completedDetach){save_setting(L"RegisteredRoot",L"");save_setting(L"RegisteredState",L"");save_setting(L"RegisteredLabel",L"");save_setting(L"RegisteredEndpoint",L"");save_setting(L"RegisteredMode",L"0");save_setting(L"Cloud",L"0");cloud.IsOn(false);}
            detaching=false;detachOnly=false;detachSucceeded=false;activeCloud=false;connectedWorkspaceMode=-1;pauseHydrationActual.reset();render_pause_hydration();
            connect.IsEnabled(true);disconnect.IsEnabled(false);apply.IsEnabled(true);detachButton.IsEnabled(!registered_root().empty());update_mode_cards();refresh_wps_card();paused=false;pauseTransition=PauseTransition::Idle;
            auto exitDetail=startup_detail();
            nativeCfFirstUseStage=native_cf_first_use_notice::Stage::None;
            if(code&&!directFirstUseFailure.empty()){
                if(!exitDetail.empty())exitDetail+=L"\n";
                exitDetail+=directFirstUseFailure;
            }
            if(completedDetach){add_log(L"Files restored locally. CloudSync disconnected.");update_status(L"Files are available locally",L"Files On-Demand is disconnected.",false,3);}
            else update_status(code?L"CloudSync needs attention":L"Not connected",hstring(code?(exitDetail.empty()?ui::tr(L"Review the activity log in settings."):exitDetail):ui::tr(L"Connect to start synchronizing this workspace.")),false,code?(directMoveStartupHold?state_permanent_error:state_error):state_offline);
            flush_transfer_render();
            emit_f1_metrics_trace("agent-exit",exitedPid,code);
            add_log(L"Agent exited with code "+std::to_wstring(code));
            refresh_workspace_retire_action();
            clear_connected_setup_success();
            if(quitting){finish_quit();return;}
            directFirstUseFailure.clear();const bool moveStartupHold=directMoveStartupHold;directMoveStartupHold=false;
            if(!restart&&setupWizard&&setupWizard->waiting_for_reconnect()){
                auto detail=exitDetail;
                if(guardedWizardExit){
                    const std::wstring retry=ui::chinese()?L"首次同步尚未完成，重新打开应用不会自动连接。请检查活动中的错误，并手动选择连接重试。":
                        L"The first sync is incomplete. Reopening the app will not reconnect automatically. Review Activity and choose Connect to retry manually.";
                    detail=detail.empty()?retry:retry+L"\n"+detail;
                }
                setupWizard->connect_failed(ui::tr(L"Synchronization agent stopped before the first sync completed. Exit code: ")+std::to_wstring(code)+
                    (detail.empty()?ui::tr(L". Review the activity log."):L".\n"+detail),moveStartupHold);
            }
            if(restart){
                restart=false;safe([this]{launch();},true);
                if(!child&&setupWizard&&setupWizard->waiting_for_reconnect())
                    setupWizard->connect_failed(ui::tr(L"Could not start synchronization agent. Review the activity log."));
            }
        }
    }
    void hide_panel(){if(panel&&panelVisible){panel.AppWindow().Hide();panelVisible=false;}}
    void arrange_panel_actions(double width){
        if(!panelQuickActions)return;
        int columns=width>=350.0?4:width>=176.0?2:1;
        if(columns==panelActionColumns)return;
        panelActionColumns=columns;
        panelQuickActions.ColumnDefinitions().Clear();panelQuickActions.RowDefinitions().Clear();
        for(int i=0;i<columns;++i)col_def(panelQuickActions,GridUnitType::Star);
        for(int i=0;i<(4+columns-1)/columns;++i)row_def(panelQuickActions,GridUnitType::Auto);
        for(uint32_t i=0;i<panelQuickActions.Children().Size();++i){
            auto action=panelQuickActions.Children().GetAt(i).as<FrameworkElement>();
            Grid::SetColumn(action,static_cast<int>(i)%columns);Grid::SetRow(action,static_cast<int>(i)/columns);
        }
    }
    void fit_panel(){
        if(!panel||!panelBodyContent||!panelHeaderContent||!panelFooterContent||!panelFooterScroll)return;
        RECT iconRect{};NOTIFYICONIDENTIFIER n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;
        POINT anchor{};if(SUCCEEDED(Shell_NotifyIconGetRect(&n,&iconRect))){anchor={(iconRect.left+iconRect.right)/2,(iconRect.top+iconRect.bottom)/2};}else GetCursorPos(&anchor);
        HMONITOR monitor=MonitorFromPoint(anchor,MONITOR_DEFAULTTONEAREST);MONITORINFO mi{sizeof(mi)};if(!GetMonitorInfoW(monitor,&mi))throw std::runtime_error("cannot locate the taskbar monitor");
        if(MonitorFromWindow(hwnd(panel),MONITOR_DEFAULTTONEAREST)!=monitor)
            SetWindowPos(hwnd(panel),nullptr,mi.rcWork.left,mi.rcWork.top,0,0,SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE);
        UINT dpi=GetDpiForWindow(hwnd(panel));if(!dpi)dpi=96;
        const int left=static_cast<int>(mi.rcWork.left),top=static_cast<int>(mi.rcWork.top),right=static_cast<int>(mi.rcWork.right),bottom=static_cast<int>(mi.rcWork.bottom);
        if(right<=left||bottom<=top)return;
        const int width=std::min(MulDiv(360,dpi,96),right-left),maxHeight=std::min(MulDiv(540,dpi,96),bottom-top),gap=MulDiv(8,dpi,96);
        const double dipWidth=static_cast<double>(width)*96.0/dpi,dipLimit=static_cast<double>(maxHeight)*96.0/dpi;
        arrange_panel_actions(dipWidth);
        // Measure actual XAML content, not an estimated row count. The body scroll
        // accounts for any extra activities; the footer remains independently
        // reachable even on very short work areas or larger text.
        auto measure=[](UIElement const& element,double w){
            element.Measure({static_cast<float>(std::max(1.0,w)),10000.0f});
            auto h=static_cast<double>(element.DesiredSize().Height);
            return std::isfinite(h)&&h>=0.0?h:0.0;
        };
        const double headerHeight=measure(panelHeaderContent,dipWidth);
        const double fullFooterHeight=measure(panelFooterContent,dipWidth);
        const double footerLimit=std::max(1.0,dipLimit-headerHeight-28.0);
        panelFooterScroll.MaxHeight(footerLimit);
        const double bodyHeight=measure(panelBodyContent,dipWidth-12.0);
        const double natural=headerHeight+std::min(fullFooterHeight,footerLimit)+bodyHeight+3.0;
        const int height=std::clamp(static_cast<int>(std::ceil((natural>3.0?natural:260.0)*dpi/96.0)),1,maxHeight);
        const int x=std::clamp(static_cast<int>(anchor.x)-width/2,left,right-width);
        int y=static_cast<int>(anchor.y)-height-gap;
        if(y<top&&static_cast<int>(anchor.y)+gap+height<=bottom)y=static_cast<int>(anchor.y)+gap;
        y=std::clamp(y,top,bottom-height);
        auto aw=panel.AppWindow();auto currentSize=aw.Size();auto currentPosition=aw.Position();
        if(currentSize.Width!=width||currentSize.Height!=height||currentPosition.X!=x||currentPosition.Y!=y)
            aw.MoveAndResize({x,y,width,height});
    }
    void request_panel_fit(){
        if(!panelVisible||quitting||rebuilding||panelFitQueued||!panelBodyScroll)return;
        panelFitQueued=true;
        if(!panelBodyScroll.DispatcherQueue().TryEnqueue([this]{
            if(panelVisible&&!quitting&&!rebuilding&&!menuOpen){try{fit_panel();}catch(...){/* keep the existing safe window bounds */}}
            panelFitQueued=false;
        }))panelFitQueued=false;
    }
    void show_panel(){
        if(quitting)return;
        nextMountPoll=0;nextCapacityPoll=0;render_operation_message();
        bool reopening=!panelVisible;fit_panel();panelVisible=true;panel.Activate();request_panel_fit();
        if(reopening&&panelBodyScroll)panelBodyScroll.ChangeView(nullptr,box_value(0.0).as<Windows::Foundation::IReference<double>>(),nullptr,true);
    }
    void show_settings(int page=0){
        if(quitting)return;nextMountPoll=0;nextCapacityPoll=0;hide_panel();navigation.SelectedIndex(page);settingsVisible=true;settings.Activate();safe([this]{refresh_workspace_list();});refresh_direct_selection_controls(true);refresh_pause_hydration_capability();refresh_wps_startup_stop_pipe_capability();apply_taskbar_overlay(panelStatusState);render_current_transfers();
    }
    void show_drive_settings(){
        if(quitting)return;
        show_settings(0);
        if(mountAccessExpander)mountAccessExpander.IsExpanded(true);
        if(mountPoint){
            auto target=winrt::make_weak(mountPoint);
            settings.DispatcherQueue().TryEnqueue([target]{if(auto input=target.get()){input.StartBringIntoView();input.Focus(FocusState::Programmatic);}});
        }
    }
    void tray_context(){
        HMENU menu=CreatePopupMenu();if(!menu)return;
        // Use the cached mount list populated by the background poll; opening
        // the tray menu must not block the UI thread on a CLI call. Kick off a
        // refresh for the next open (and for the selected action).
        if(!mountBusy&&!mountStatusBusy){nextMountPoll=0;refresh_mount_status();}
        auto openLabel=ui::tr(L"Open CloudSync"),settingsLabel=ui::tr(L"Settings"),pauseLabel=ui::tr(pause_action_key()),folderLabel=ui::tr(L"Open folder"),quitLabel=ui::tr((activeCloud||!registered_root().empty())?L"Quit CloudSync (online-only files unavailable)":L"Quit CloudSync");
        AppendMenuW(menu,MF_STRING,1,openLabel.c_str());AppendMenuW(menu,MF_STRING,2,settingsLabel.c_str());
        AppendMenuW(menu,MF_SEPARATOR,0,nullptr);
        AppendMenuW(menu,MF_STRING,3,pauseLabel.c_str());if(!pause_action_enabled())EnableMenuItem(menu,3,MF_BYCOMMAND|MF_GRAYED);
        AppendMenuW(menu,MF_STRING,4,folderLabel.c_str());
        if(!mountList.empty()){
            auto driveLabel=ui::tr(L"Open Cloud drive")+L" ("+mountList.front().mountpoint+L")";
            AppendMenuW(menu,MF_STRING,6,driveLabel.c_str());
        }
        AppendMenuW(menu,MF_STRING,8,ui::tr(L"Mount or unmount Cloud drive…").c_str());
        AppendMenuW(menu,MF_STRING,5,quitLabel.c_str());
        POINT p{};GetCursorPos(&p);SetForegroundWindow(trayWindow);
        auto selected=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,p.x,p.y,0,trayWindow,nullptr);DestroyMenu(menu);PostMessageW(trayWindow,WM_NULL,0,0);
        safe([this,selected]{switch(selected){
            case 1:show_panel();break;case 2:show_settings();break;case 3:pause_or_resume();break;case 4:open_folder();break;case 5:quit();break;
            case 6:if(!mountList.empty()){auto point=mountList.front().mountpoint;if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",point.c_str(),nullptr,nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("cannot open Cloud drive");}break;
            case 8:show_drive_settings();break;
        }});
    }
    void tray_add(){
        if(!trayIcon)trayIcon=make_cloud_icon(3);
        NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP|NIF_SHOWTIP;n.uCallbackMessage=trayMessage;n.hIcon=trayIcon;
        wcscpy_s(n.szTip,L"CloudSync");trayAdded=Shell_NotifyIconW(NIM_ADD,&n)!=FALSE;
        if(trayAdded){n.uVersion=NOTIFYICON_VERSION_4;Shell_NotifyIconW(NIM_SETVERSION,&n);tray_update(panelStatusState,status.Text());}
    }
    static LRESULT CALLBACK tray_proc(HWND h,UINT msg,WPARAM w,LPARAM l){
        if(msg==WM_NCCREATE){SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));}
        auto self=reinterpret_cast<App*>(GetWindowLongPtrW(h,GWLP_USERDATA));
        if(self){
            if(msg==self->taskbarCreated){self->trayAdded=false;self->tray_add();self->apply_taskbar_overlay(self->panelStatusState);self->apply_taskbar_progress();return 0;}
            if(msg==cs_notice::action_message){
                if(l&&l==self->notices.token&&!self->quitting)self->safe([self,w]{
                    if(w==static_cast<WPARAM>(cs_notice::Action::activity))self->open_activity();
                    else if(w==static_cast<WPARAM>(cs_notice::Action::folder))self->open_folder();
                });
                return 0;
            }
            if(msg==activateMessage){self->safe([self]{self->show_panel();});return 0;}
            if(msg==shutdownMessage){self->safe([self]{self->quit();});return 0;}
            if(msg==WM_COPYDATA){
                auto data=reinterpret_cast<COPYDATASTRUCT*>(l);
                if(data&&data->dwData==0x43534834){self->safe([self]{self->show_settings(0);});return TRUE;}
                if(data&&(data->dwData==0x43534831||data->dwData==0x43534832)&&data->cbData>=sizeof(wchar_t)&&data->cbData<=65536&&data->cbData%sizeof(wchar_t)==0){
                    auto b=static_cast<const wchar_t*>(data->lpData);auto n=data->cbData/sizeof(wchar_t);
                    if(b&&b[n-1]==0){
                        if(data->dwData==0x43534831)self->show_history(std::wstring(b,n-1));
                        else{
                            self->mountPoint.Text(hstring(next_free_drive_letter()));self->show_settings(0);
                            self->safe([self]{self->mount_drive();});
                        }
                        return TRUE;
                    }
                }
                return FALSE;
            }
            if(msg==trayMessage){auto event=LOWORD(l);if(event==NIN_BALLOONUSERCLICK){self->safe([self]{self->open_activity();});return 0;}if(event==WM_CONTEXTMENU){self->tray_context();return 0;}if(event==NIN_SELECT||event==NIN_KEYSELECT){self->safe([self]{if(self->panelVisible)self->hide_panel();else self->show_panel();});return 0;}}
            if(msg==WM_QUERYENDSESSION){if(self->child)try{self->request(L"stop.request");}catch(...){}return TRUE;}
        }
        return DefWindowProcW(h,msg,w,l);
    }
    void create_tray(){
        taskbarCreated=RegisterWindowMessageW(L"TaskbarCreated");WNDCLASSW wc{};wc.lpfnWndProc=tray_proc;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=trayClass;
        if(!RegisterClassW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)throw std::runtime_error("cannot register notification host");
        trayWindow=CreateWindowExW(WS_EX_TOOLWINDOW,trayClass,profile_title().c_str(),WS_OVERLAPPED,0,0,0,0,nullptr,nullptr,wc.hInstance,this);
        if(!trayWindow)throw std::runtime_error("cannot create notification host");tray_add();
        job=CreateJobObjectW(nullptr,nullptr);if(job){JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits));}
        desktop_ipc::set_job(job);
    }
    void build_panel(){
        trace("panel: create window");panel=Window();panel.Title(L"CloudSync");
        trace("panel: apply backdrop");panel.SystemBackdrop(DesktopAcrylicBackdrop());
        trace("panel: configure presenter");auto aw=panel.AppWindow();aw.IsShownInSwitchers(false);
        if(auto p=aw.Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>()){p.SetBorderAndTitleBar(false,false);p.IsResizable(false);p.IsMaximizable(false);p.IsMinimizable(false);p.IsAlwaysOnTop(true);}
        trace("panel: build layout");auto layout=Grid();row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);
        // Keep actions visible at small work areas/DPI. All informational content shares one vertical scroll.
        auto panelBody=StackPanel();panelBodyContent=panelBody;panelBodyScroll=ScrollViewer();panelBodyScroll.Content(panelBody);panelBodyScroll.VerticalScrollMode(ScrollMode::Enabled);panelBodyScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);panelBodyScroll.HorizontalScrollMode(ScrollMode::Disabled);panelBodyScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);panelBodyScroll.IsTabStop(true);Automation::AutomationProperties::SetName(panelBodyScroll,ui::htr(L"Synchronization status and recent activity"));Automation::AutomationProperties::SetAutomationId(panelBodyScroll,L"PanelBodyScroll");Grid::SetRow(panelBodyScroll,1);
        auto header=Grid();panelHeaderContent=header;header.Padding({12,8,10,6});header.ColumnSpacing(8);col_def(header,GridUnitType::Auto);col_def(header,GridUnitType::Star);col_def(header,GridUnitType::Auto);
        auto logo=glyph(L"\uE753",24);logo.Foreground(brush(30,120,214));header.Children().Append(logo);
        auto title=StackPanel();title.Spacing(2);title.Children().Append(text(L"CloudSync",16,true));accountLabel=subdued(L"Personal workspace",12);ellipsis(accountLabel);title.Children().Append(accountLabel);Grid::SetColumn(title,1);header.Children().Append(title);
        auto gear=icon_button(L"Help & settings",L"\uE713");gearButton=gear;Grid::SetColumn(gear,2);header.Children().Append(gear);layout.Children().Append(header);layout.Children().Append(panelBodyScroll);
        auto menu=MenuFlyout();settingsMenu=menu;
        menu.Placement(Microsoft::UI::Xaml::Controls::Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        auto item=[this,&menu](hstring title,hstring symbol,std::function<void()> action){MenuFlyoutItem i;i.Text(hstring(ui::tr(std::wstring(title))));i.Icon(glyph(symbol));i.Click([this,action](auto&&,auto&&){safe(action);});menu.Items().Append(i);return i;};
        item(L"Setup wizard",L"\uE945",[this]{safe([this]{open_setup_wizard();});});
        item(L"Settings",L"\uE713",[this]{show_settings();});panelSyncCommand=item(L"Sync now",L"\uE895",[this]{sync_now();});
        pauseOptions=MenuFlyout();
        pauseOptions.Placement(Microsoft::UI::Xaml::Controls::Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        pauseOptions.Opened([this](auto&&,auto&&){menuOpen=true;});
        pauseOptions.Closed([this](auto&&,auto&&){menuOpen=false;request_panel_fit();});
        for(auto const& [label,seconds]:std::vector<std::pair<hstring,uint64_t>>{{L"Pause for 2 hours",7200},{L"Pause for 8 hours",28800},{L"Pause for 24 hours",86400},{L"Pause until resumed",0}}){
            MenuFlyoutItem i;i.Text(hstring(ui::tr(std::wstring(label))));i.Icon(glyph(L"\uE769"));
            i.Click([this,seconds](auto&&,auto&&){safe([this,seconds]{pause_for(seconds);});});
            pauseOptions.Items().Append(i);if(!firstPauseItem)firstPauseItem=i;
        }
        pauseCommand=item(L"Pause for…",L"\uE769",[this]{
            if(settingsMenu.IsOpen()){openingPause=true;settingsMenu.Hide();}
            else pauseOptions.ShowAt(gearButton);
        });
        resumeItem=item(L"Pause syncing",L"\uE769",[this]{pause_or_resume();});menu.Items().Append(MenuFlyoutSeparator());auto quitItem=item(L"Quit CloudSync",L"\uE8BB",[this]{quit();});
        menu.Opened([this,quitItem](auto&&,auto&&){menuOpen=true;bool onDemand=activeCloud||!registered_root().empty();quitItem.Text(ui::htr(onDemand?L"Quit CloudSync (online-only files unavailable)":L"Quit CloudSync"));if(onDemand)ToolTipService::SetToolTip(quitItem,box_value(ui::htr(L"Quit stops syncing without downloading any online-only files. Reconnect to access those files again.")));else ToolTipService::SetToolTip(quitItem,nullptr);});
        menu.Closed([this](auto&&,auto&&){
            if(openingPause){
                openingPause=false;
                if(!gearButton.DispatcherQueue().TryEnqueue([this]{safe([this]{if(panelVisible&&!quitting)pauseOptions.ShowAt(gearButton);});}))menuOpen=false;
            }else{menuOpen=false;request_panel_fit();}
        });
        gear.Click([gear,menu,this](auto&&,auto&&){refresh_pause_actions();menu.ShowAt(gear);});
        auto stateBox=Grid();stateBox.Padding({14,5,14,5});stateBox.ColumnSpacing(8);col_def(stateBox,GridUnitType::Auto);col_def(stateBox,GridUnitType::Star);
        auto symbol=Grid();symbol.Width(28);symbol.Height(28);statusIcon=glyph(L"\uE753",24);statusIcon.Foreground(brush(128,128,128));symbol.Children().Append(statusIcon);
        progress=ProgressRing();progress.Width(25);progress.Height(25);progress.IsActive(false);progress.Visibility(Visibility::Collapsed);symbol.Children().Append(progress);stateBox.Children().Append(symbol);
        auto labels=StackPanel();labels.Spacing(2);status=text(L"Not connected",15,true);detail=subdued(L"Connect to start syncing your files.",12);detail.TextWrapping(TextWrapping::Wrap);detail.TextTrimming(TextTrimming::CharacterEllipsis);detail.MaxLines(2);labels.Children().Append(status);labels.Children().Append(detail);panelWebdavProtocol=subdued(L"",12);panelWebdavProtocol.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(panelWebdavProtocol,L"PanelWebdavActualProtocol");labels.Children().Append(panelWebdavProtocol);render_webdav_protocol();panelSftpCapabilities=subdued(L"",12);panelSftpCapabilities.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(panelSftpCapabilities,L"PanelSftpCapabilities");labels.Children().Append(panelSftpCapabilities);render_sftp_capabilities();panelTransferBar=ProgressBar();panelTransferBar.Minimum(0);panelTransferBar.Maximum(100);panelTransferBar.Height(6);panelTransferBar.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(panelTransferBar,L"PanelTransferProgress");Automation::AutomationProperties::SetName(panelTransferBar,ui::htr(L"Active transfer progress"));labels.Children().Append(panelTransferBar);panelTransferDetail=subdued(L"",12);panelTransferDetail.TextWrapping(TextWrapping::Wrap);panelTransferDetail.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(panelTransferDetail,L"PanelTransferDetail");labels.Children().Append(panelTransferDetail);panelHydrationState=subdued(L"",12);panelHydrationState.TextWrapping(TextWrapping::Wrap);panelHydrationState.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(panelHydrationState,L"PanelPauseHydrationState");labels.Children().Append(panelHydrationState);render_pause_hydration();panelOperationStatus=subdued(L"",12);panelOperationStatus.TextWrapping(TextWrapping::Wrap);panelOperationStatus.TextTrimming(TextTrimming::CharacterEllipsis);panelOperationStatus.MaxLines(2);Automation::AutomationProperties::SetAutomationId(panelOperationStatus,L"PanelOperationError");labels.Children().Append(panelOperationStatus);render_operation_message();Grid::SetColumn(labels,1);stateBox.Children().Append(labels);panelBody.Children().Append(stateBox);
        auto capacityPanelCard=Border();capacityPanelCard.Padding({12,1,12,2});capacityPanelCard.Background(brush(128,128,128,10));capacityPanelCard.Child(make_capacity_view(capacityPanel,true));panelBody.Children().Append(capacityPanelCard);
        auto heading=Grid();heading.Padding({12,5,12,5});heading.Background(brush(128,128,128,16));heading.Children().Append(text(L"Recent activity",12,true));panelBody.Children().Append(heading);
        renderedRecent.clear();renderedRecentTheme.reset();recent=StackPanel();panelBody.Children().Append(recent);render_recent();
        auto footer=StackPanel();panelFooterContent=footer;footer.Spacing(4);footer.Padding({0,0,0,6});footer.Children().Append(separator());summary=subdued(L"No workspace connected",12);summary.TextAlignment(TextAlignment::Center);summary.TextWrapping(TextWrapping::Wrap);summary.Visibility(Visibility::Collapsed);footer.Children().Append(summary);
        auto buttons=Grid();panelQuickActions=buttons;panelActionColumns=4;buttons.Padding({6,0,6,0});buttons.ColumnSpacing(4);buttons.RowSpacing(4);for(int i=0;i<4;++i)col_def(buttons,GridUnitType::Star);
        auto action=[&](int col,hstring label,hstring symbol,std::function<void()> f){
            auto b=Button();b.HorizontalAlignment(HorizontalAlignment::Stretch);b.Background(brush(0,0,0,0));b.Padding({3,5,3,5});b.MinWidth(0);b.MinHeight(44);
            auto p=StackPanel();p.Spacing(3);p.HorizontalAlignment(HorizontalAlignment::Stretch);auto icon=glyph(symbol,18);icon.HorizontalAlignment(HorizontalAlignment::Center);p.Children().Append(icon);auto t=text(label,12);t.TextAlignment(TextAlignment::Center);t.TextWrapping(TextWrapping::Wrap);p.Children().Append(t);b.Content(p);Automation::AutomationProperties::SetName(b,hstring(ui::tr(std::wstring(label))));if(col==2){panelSyncButton=b;panelSyncLabel=t;}else if(col==3){panelPauseButton=b;panelPauseLabel=t;panelPauseIcon=icon;Automation::AutomationProperties::SetAutomationId(b,L"PanelPauseSync");}
            b.Click([this,f](auto&&,auto&&){safe(f);});Grid::SetColumn(b,col);buttons.Children().Append(b);
        };
        action(0,L"Open folder",L"\uE8B7",[this]{open_folder();});action(1,L"View online",L"\uE774",[this]{open_online();});action(2,L"Connect",L"\uE895",[this]{sync_now();});action(3,L"Pause syncing",L"\uE769",[this]{pause_or_resume();});refresh_panel_sync_action();
        footer.Children().Append(buttons);
        panelFooterScroll=ScrollViewer();panelFooterScroll.Content(footer);panelFooterScroll.VerticalScrollMode(ScrollMode::Enabled);panelFooterScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);panelFooterScroll.HorizontalScrollMode(ScrollMode::Disabled);panelFooterScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);panelFooterScroll.IsTabStop(false);
        Automation::AutomationProperties::SetName(panelFooterScroll,hstring(ui::chinese()?L"快捷操作":L"Quick actions"));Grid::SetRow(panelFooterScroll,2);layout.Children().Append(panelFooterScroll);
        panelBody.SizeChanged([this](auto&&,auto&&){request_panel_fit();});header.SizeChanged([this](auto&&,auto&&){request_panel_fit();});footer.SizeChanged([this](auto&&,auto&&){request_panel_fit();});
        trace("panel: set content");panel.Content(layout);
        aw.Closing([this](auto&&,auto const& args){if(!quitting&&!rebuilding){args.Cancel(true);hide_panel();}});
        panel.Activated([this](auto&&,WindowActivatedEventArgs const& e){if(e.WindowActivationState()==WindowActivationState::Deactivated&&!menuOpen&&!smoke)hide_panel();});
    }
    UIElement setting_card(hstring heading,hstring description,UIElement const& control){
        auto p=StackPanel();p.Spacing(9);p.Children().Append(text(hstring(ui::tr(std::wstring(heading))),16,true));if(!description.empty())p.Children().Append(subdued(hstring(ui::tr(std::wstring(description)))));p.Children().Append(control);return card(p);
    }
    StackPanel page(hstring const& title,hstring const& description){
        StackPanel p;p.Spacing(14);p.Padding({24,20,24,24});p.Children().Append(text(hstring(ui::tr(std::wstring(title))),27,true));p.Children().Append(subdued(hstring(ui::tr(std::wstring(description)))));return p;
    }
    ToggleSwitch toggle(hstring const& label,bool on){ToggleSwitch t;auto shown=ui::tr(std::wstring(label));t.Header(text(hstring(shown)));Automation::AutomationProperties::SetName(t,hstring(shown));t.IsOn(on);return t;}
    static bool folder_path_has_line_break(hstring const& value){
        return std::wstring(value).find_first_of(L"\r\n")!=std::wstring::npos;
    }
    static std::optional<std::wstring> normalized_folder_edit(std::wstring const& value){
        auto cleaned=value;
        while(!cleaned.empty()&&(cleaned.back()==L'\r'||cleaned.back()==L'\n'))cleaned.pop_back();
        if((!value.empty()&&cleaned.empty())||cleaned.find_first_of(L"\r\n")!=std::wstring::npos)return {};
        return folder_path_input::unwrap_explorer_copy(std::move(cleaned));
    }
    UIElement folder_field(TextBox const& box,wchar_t const* browseId,wchar_t const* browseName){
        box.AcceptsReturn(true);box.TextWrapping(TextWrapping::Wrap);
        box.MinHeight(64);box.MaxHeight(128);
        auto sanitizing=std::make_shared<bool>(false);
        auto lastPath=std::make_shared<std::wstring>(std::wstring(box.Text()));
        auto pathHint=subdued(L"",12);pathHint.TextWrapping(TextWrapping::Wrap);pathHint.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetLiveSetting(pathHint,Automation::Peers::AutomationLiveSetting::Assertive);
        ToolTipService::SetToolTip(box,box_value(box.Text()));
        // Reject an invalid proposed edit before Text changes, so dependent controls never see it.
        box.BeforeTextChanging([sanitizing,pathHint](TextBox const&,TextBoxBeforeTextChangingEventArgs const& args){
            if(*sanitizing)return;
            if(!normalized_folder_edit(std::wstring(args.NewText()))){
                args.Cancel(true);
                pathHint.Text(ui::htr(L"Enter one folder path only. The previous value was kept."));
                pathHint.Visibility(Visibility::Visible);
            }
        });
        // Normalize in the same edit, before the index and review observers.
        // TextChanged can be coalesced with a preceding programmatic edit.
        box.TextChanging([sanitizing,lastPath,pathHint](auto const& sender,auto&&){
            if(*sanitizing)return;
            auto field=sender.template as<TextBox>();auto value=std::wstring(field.Text());
            auto accepted=normalized_folder_edit(value);
            // Defensive fallback for programmatic changes; a normal rejected edit never reaches here.
            auto cleaned=accepted?*accepted:*lastPath;
            if(!accepted){
                pathHint.Text(ui::htr(L"Enter one folder path only. The previous value was kept."));
                pathHint.Visibility(Visibility::Visible);
            }else{
                *lastPath=cleaned;
                pathHint.Text(hstring{});pathHint.Visibility(Visibility::Collapsed);
            }
            if(cleaned!=value){
                *sanitizing=true;
                try{field.Text(hstring(cleaned));}catch(...){*sanitizing=false;throw;}
                *sanitizing=false;
            }
            ToolTipService::SetToolTip(field,box_value(hstring(cleaned)));
        });
        auto row=Grid();row.ColumnSpacing(8);row.RowSpacing(4);row_def(row,GridUnitType::Auto);row_def(row,GridUnitType::Auto);col_def(row,GridUnitType::Star);col_def(row,GridUnitType::Auto);row.Children().Append(box);auto select=button(L"Browse…");Automation::AutomationProperties::SetAutomationId(select,hstring(browseId));Automation::AutomationProperties::SetName(select,ui::htr(browseName));select.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(select,1);row.Children().Append(select);select.Click([this,box](auto&&,auto&&){safe([this,box]{browse(box);});});
        Grid::SetRow(pathHint,1);Grid::SetColumnSpan(pathHint,2);row.Children().Append(pathHint);return row;
    }
    static std::wstring friendly_storage_summary(StorageJson const& json){
        auto options=storage_map(json,L"options");auto backend=std::wstring(json.GetNamedString(L"backend"));
        if(backend==L"wps"){
        auto scope=options.contains(L"scope")?options.at(L"scope"):L"drive";
        auto cloud=setup_ui::wps_cloud_config(options).value_or(false)?ui::tr(L" · Files On-Demand"):L"";
        std::wstring extras=cloud;
        extras+=(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest")?ui::tr(L" · Conflicts: latest"):ui::tr(L" · Conflicts: copies");
        if(scope==L"folders"){
            auto count=wps_ui::split_folders(options.contains(L"folders")?options.at(L"folders"):L"").size();
            return ui::tr(L"WPS 365 · ")+std::to_wstring(count)+ui::tr(count==1?L" selected folder":L" selected folders")+extras;
        }
        return ui::tr(L"WPS 365 · Entire WPS drive")+extras;
        }
        std::wstring summary;
        if(backend==L"local")summary=ui::tr(L"Local folder");
        else if(backend==L"s3")summary=ui::tr(L"S3-compatible object storage");
        else if(backend==L"webdav")summary=L"WebDAV";
        else if(backend==L"sftp")summary=L"SFTP (SSH)";
        else if(backend==L"ftp")summary=L"FTP";
        else if(backend==L"ftps")summary=L"FTPS";
        else summary=backend.empty()?ui::tr(L"Storage"):backend;
        if(options.contains(L"endpoint"))summary+=L" · "+options.at(L"endpoint");
        if(options.contains(L"bucket"))summary+=L" / "+options.at(L"bucket");
        if(options.contains(L"root"))summary+=L" · "+options.at(L"root");
        return summary;
    }
    void refresh_provider_recycle_capability(){
        if(!providerRecycleContent)return;
        using namespace provider_recycle;
        Scope scope{Mode::unknown,Storage::unknown};
        switch(storageMode?storageMode.SelectedIndex():-1){
            case 0:scope={Mode::native,Storage::unknown};break;
            case 1:scope={Mode::direct,providerRecycleStorage};break;
            case 2:scope={Mode::restic,providerRecycleStorage};break;
            case 3:scope={Mode::wps,Storage::unknown};break;
        }
        // No active host recycle descriptor exists. Never infer from provider/config/Core5.
        providerRecycleContent.Content(provider_recycle_readonly_row(scope,ActiveEvidence{}));
    }
    void refresh_direct_delete_control(){
        if(!storageMode||!storageConfig||!deleteRemote||!directDeleteNote)return;
        if(mode()!=1){deleteRemote.IsEnabled(false);return;}
        auto backend=storage_backend_for_direct_deletion(std::wstring(storageConfig.Text()));
        bool available=direct_deletion_ui::can_request(backend);
        deleteRemote.IsEnabled(available);
        // Do not change IsOn or the saved legacy preference. The normal
        // launch path remains responsible for preserving its HOLD semantics.
        directDeleteNote.Text(available?ui::htr(direct_deletion_ui::settings):hstring(direct_deletion_ui::unavailable(backend,deleteRemote.IsOn(),ui::chinese())));
    }
    void refresh_storage_summary(){
        refresh_direct_delete_control();
        providerRecycleStorage=provider_recycle::Storage::unknown;
        if(!storageSummary)return;
        try{
            auto path=std::wstring(storageConfig.Text());
            if(path.empty()){storageSummary.Text(ui::htr(L"No storage configured"));refresh_provider_recycle_capability();return;}
            auto json=read_storage_json(fs::path(path));
            storageSummary.Text(hstring(friendly_storage_summary(json)));
            const auto backend=std::wstring(json.GetNamedString(L"backend"));
            using provider_recycle::Storage;
            if(backend==L"local")providerRecycleStorage=Storage::local;
            else if(backend==L"s3")providerRecycleStorage=Storage::s3;
            else if(backend==L"webdav")providerRecycleStorage=Storage::webdav;
            else if(backend==L"sftp")providerRecycleStorage=Storage::sftp;
            else if(backend==L"ftp")providerRecycleStorage=Storage::ftp;
            else if(backend==L"ftps")providerRecycleStorage=Storage::ftps;
        }catch(...){providerRecycleStorage=provider_recycle::Storage::unknown;storageSummary.Text(ui::htr(L"Configuration file is unavailable or invalid"));}
        refresh_provider_recycle_capability();
        update_mount_controls();
    }
    static bool load_wps_config(StorageJson& json,std::wstring const& path){
        if(path.empty())return false;
        try{
            auto candidate=read_storage_json(fs::path(path));
            if(std::wstring(candidate.GetNamedString(L"backend"))!=L"wps")return false;
            json=std::move(candidate);return true;
        }catch(...){return false;}
    }
    void refresh_wps_card(){
        if(!wpsCard)return;
        auto path=std::wstring(storageConfig.Text());StorageJson json;bool valid=load_wps_config(json,path);
        bool invalid=!path.empty()&&!valid&&fs::exists(fs::path(path));
        if(valid)wpsSummary.Text(hstring(friendly_storage_summary(json)));
        else wpsSummary.Text(ui::htr(invalid?L"WPS 365 configuration is unavailable or invalid":L"WPS 365 is not configured yet"));
        if(wpsConfigPath)wpsConfigPath.Text(hstring(path));
        if(wpsCloudSummary){
            auto options=valid?storage_map(json,L"options"):StorageMap{};
            bool cloudEnabled=valid&&setup_ui::wps_cloud_config(options).value_or(false);
            wpsCloudSummary.Text(hstring(cloud_files_state(cloudEnabled,wps_cloud_filter_supported())));
            wpsCloudSummary.Visibility(valid?Visibility::Visible:Visibility::Collapsed);
        }
        if(wpsDeletionSummary){
            if(valid){
                auto summary=wps_ui::saved_deletion_summary(wps_ui::LegacyDeletion::read(storage_map(json,L"options")));
                summary.text+=L"\n"+cloudsync::wps_deletion_display::recovery_limits(ui::chinese());
                wpsDeletionSummary.Text(hstring(summary.text));
                if(summary.warning)wpsDeletionSummary.Foreground(warning_brush(settings_theme()));
                else wpsDeletionSummary.ClearValue(TextBlock::ForegroundProperty());
            }else{
                wpsDeletionSummary.Text(hstring(path.empty()?(ui::chinese()?L"尚未配置删除方向。":L"Deletion directions are not configured."):(ui::chinese()?L"无法确认保存的删除方向。":L"Saved deletion directions cannot be verified.")));
                if(!path.empty())wpsDeletionSummary.Foreground(warning_brush(settings_theme()));
                else wpsDeletionSummary.ClearValue(TextBlock::ForegroundProperty());
            }
        }
        if(wpsConfigure){
            auto label=ui::tr(valid?L"Edit WPS 365 settings…":L"Set up WPS 365…");
            if(auto content=wpsConfigure.Content().try_as<TextBlock>())content.Text(hstring(label));
            Automation::AutomationProperties::SetName(wpsConfigure,hstring(label));
            wpsConfigure.IsEnabled(!child&&!storageTestBusy&&!wpsSetup);
        }
        if(wpsTestStorage)wpsTestStorage.IsEnabled(!storageTestBusy&&!wpsSetup);
        if(wpsConnectionHint){
            bool connected=child&&mode()==3;
            bool registered=mode()==3&&!registered_root().empty();
            wpsConnectionHint.Visibility((connected||registered)?Visibility::Visible:Visibility::Collapsed);
            if(connected)wpsConnectionHint.Text(ui::htr(L"WPS 365 is connected. Disconnect before changing WPS 365 settings. A normal disconnect keeps Files-On-Demand placeholders and registration; use Keep files locally and disconnect to detach them."));
            else if(registered)wpsConnectionHint.Text(ui::htr(L"Files-On-Demand placeholders are registered. Reconnect to resume syncing, or use Keep files locally and disconnect to detach them. Changing the local folder, index, scope or turning off Files On-Demand requires detaching first."));
        }
        update_mount_controls();
        update_cloud_preview_controls();
    }
    void set_storage_test_busy(bool busy){
        storageTestBusy=busy;
        if(testStorage)testStorage.IsEnabled(!busy);
        if(configureStorage)configureStorage.IsEnabled(!busy);
        if(importStorage)importStorage.IsEnabled(!busy);
        if(wpsTestStorage)wpsTestStorage.IsEnabled(!busy&&!wpsSetup);
        if(wpsConfigure)wpsConfigure.IsEnabled(!busy&&!child&&!wpsSetup);
        if(storageProgress){storageProgress.IsActive(busy);storageProgress.Visibility(busy?Visibility::Visible:Visibility::Collapsed);}
    }

    // ---- WPS cloud preview: loopback cloud media server and panel ----------
    std::wstring cloud_preview_root() const{
        if(child&&!activeRoot.empty())return activeRoot.wstring();
        try{auto value=root?trim_copy(std::wstring(root.Text())):std::wstring{};return value.empty()?std::wstring{}:fs::path(value).wstring();}catch(...){return {};}
    }
    std::wstring cloud_preview_config() const{
        if(!activeConfig.empty())return activeConfig;
        try{return storageConfig?trim_copy(std::wstring(storageConfig.Text())):std::wstring{};}catch(...){return {};}
    }
    std::wstring cloud_preview_policy() const{
        if(cloudServer&&!cloudServerStopping&&!cloudServerPolicy.empty())return cloudServerPolicy;
        return wps_thumbnail_policy(cloud_preview_config());
    }
    int latest_cloud_activity_index() const{
        for(size_t i=0;i<events.size();++i)if(events[i].action!=L"removed"&&!events[i].path.empty())return static_cast<int>(i);
        return -1;
    }
    // A child existing is not evidence that its index is ready. Use the
    // same first-SYNC-OK gate for manual retries, rebuild and automatic startup.
    static bool can_start_wps_media(bool wpsMode,bool currentChild,bool hasConfig,bool firstSuccessfulSync,bool stopping){
        return wpsMode&&currentChild&&hasConfig&&firstSuccessfulSync&&!stopping;
    }
    bool cloud_preview_session_ready() const{
        return can_start_wps_media(mode()==3,child!=nullptr,!activeConfig.empty(),cloudMediaAutoAttempted,detaching||quitting);
    }
    void update_cloud_preview_controls(){
        auto m=mode();
        if(previewCapabilityCard)previewCapabilityCard.Visibility(m==3?Visibility::Collapsed:Visibility::Visible);
        if(previewCapabilityNote)previewCapabilityNote.Text(ui::htr(m==0?L"CloudSync Server can provide local-indexed thumbnails through its optional media API. This desktop cloud preview and Explorer cloud-thumbnail connection are not wired for that mode yet.":m==1?L"Direct storage does not currently provide cloud thumbnails in this desktop app. Ordinary local files may still show Windows thumbnails.":L"Restic does not currently provide cloud thumbnails in this desktop app. Ordinary local files may still show Windows thumbnails. Self-hosted managed-preview integration is not enabled in this view."));
        if(!cloudPreview.card)return;
        cloudPreview.card.Visibility(m==3?Visibility::Visible:Visibility::Collapsed);
        if(!cloudPreview.server)return;
        std::wstring serverState;bool serverError=false;
        bool sessionReady=cloud_preview_session_ready();
        if(m==3&&child&&!cloudMediaAutoAttempted)serverState=ui::tr(L"The local cloud media server can start after the first successful synchronization.");
        else if(!sessionReady)serverState=ui::tr(L"Connect WPS 365 to start the local cloud media server.");
        else if(cloudServerReady&&!cloudServerEndpoint.empty())serverState=ui::tr(L"Cloud media server ready on loopback (authenticated).");
        else if(cloudServer&&!cloudServerStopping)serverState=ui::tr(L"Starting the local cloud media server…");
        else if(!cloudServerError.empty()){serverState=ui::tr(L"Cloud media server unavailable: ")+capped_text(cloudServerError,240);serverError=true;}
        else if(m!=3||!child)serverState=ui::tr(L"Connect WPS 365 to start the local cloud media server.");
        else serverState=ui::tr(L"The local cloud media server is not running. Choose Load preview to retry.");
        cloudPreview.server.Text(hstring(serverState));
        if(serverError)cloudPreview.server.Foreground(critical_brush(settings_theme()));else cloudPreview.server.ClearValue(TextBlock::ForegroundProperty());
        Automation::AutomationProperties::SetLiveSetting(cloudPreview.server,Automation::Peers::AutomationLiveSetting::Polite);
        bool active=sessionReady&&!cloudPreviewBusy;
        if(cloudPreview.load)cloudPreview.load.IsEnabled(active);
        if(cloudPreview.browseFile)cloudPreview.browseFile.IsEnabled(active);
        if(cloudPreview.useRecent)cloudPreview.useRecent.IsEnabled(active&&latest_cloud_activity_index()>=0);
        if(cloudPreview.path)cloudPreview.path.IsEnabled(active);
        bool spinning=cloudPreviewBusy||(m==3&&cloudServer&&!cloudServerReady&&!cloudServerStopping);
        if(cloudPreview.progress){cloudPreview.progress.IsActive(spinning);cloudPreview.progress.Visibility(spinning?Visibility::Visible:Visibility::Collapsed);}
    }
    void apply_cloud_preview_result(){
        if(!cloudPreview.status)return;
        auto clear_img=[this]{
            if(cloudPreview.imageFrame)cloudPreview.imageFrame.Visibility(Visibility::Collapsed);
            if(cloudPreview.image){cloudPreview.image.Source(nullptr);cloudPreview.image.Visibility(Visibility::Collapsed);}
        };
        auto clear_source=[this]{
            if(cloudPreview.source){cloudPreview.source.Text(L"");cloudPreview.source.Visibility(Visibility::Collapsed);cloudPreview.source.ClearValue(TextBlock::ForegroundProperty());}
            if(cloudPreview.note){cloudPreview.note.Text(L"");cloudPreview.note.Visibility(Visibility::Collapsed);}
            if(cloudPreview.propertiesTitle)cloudPreview.propertiesTitle.Visibility(Visibility::Collapsed);
            if(cloudPreview.details){cloudPreview.details.Text(L"");cloudPreview.details.Visibility(Visibility::Collapsed);cloudPreview.details.ClearValue(TextBlock::ForegroundProperty());}
        };
        auto policy=cloud_preview_policy();
        if(cloudPreviewBusy){
            cloudPreview.status.Text(ui::htr(L"Loading cloud preview…"));cloudPreview.status.ClearValue(TextBlock::ForegroundProperty());
            clear_source();clear_img();return;
        }
        if(!cloudPreviewResult.error.empty()){
            cloudPreview.status.Text(ui::htr(L"Cloud preview unavailable"));cloudPreview.status.Foreground(critical_brush(settings_theme()));
            clear_source();clear_img();
            cloudPreview.note.Text(hstring(cloudPreviewResult.error));cloudPreview.note.Visibility(Visibility::Visible);
            return;
        }
        if(cloudPreviewResult.path.empty()){
            cloudPreview.status.Text(ui::htr(L"Cloud preview"));cloudPreview.status.ClearValue(TextBlock::ForegroundProperty());
            clear_source();clear_img();
            cloudPreview.note.Text(hstring(ui::tr(L"Choose a file in your WPS 365 workspace, or use the latest recent file, to view its cloud thumbnail and cloud properties.")+L" "+ui::tr(L"Thumbnail policy: ")+wps_thumbnail_policy_label(policy)+L"."));
            cloudPreview.note.Visibility(Visibility::Visible);return;
        }
        auto shown=fs::path(cloudPreviewResult.path).filename().wstring();
        cloudPreview.status.Text(hstring(shown.empty()?cloudPreviewResult.path:shown));cloudPreview.status.ClearValue(TextBlock::ForegroundProperty());
        if(cloudPreviewResult.thumbnailDecodePending){
            clear_source();clear_img();
            cloudPreview.note.Text(ui::htr(L"Decoding thumbnail…"));cloudPreview.note.Visibility(Visibility::Visible);
        }else if(cloudPreviewResult.thumbnailOk){
            if(cloudPreviewResult.thumbnailSource==L"cloud"){
                cloudPreview.source.Text(ui::htr(L"Source: Cloud thumbnail"));cloudPreview.source.Foreground(success_brush(settings_theme()));
            }else{
                cloudPreview.source.Text(ui::htr(L"Source: Local fallback"));cloudPreview.source.Foreground(warning_brush(settings_theme()));
            }
            cloudPreview.source.Visibility(Visibility::Visible);
            cloudPreview.note.Text(hstring(cloudPreviewResult.thumbnailNote));cloudPreview.note.Visibility(cloudPreviewResult.thumbnailNote.empty()?Visibility::Collapsed:Visibility::Visible);
            if(cloudPreview.imageFrame)cloudPreview.imageFrame.Visibility(Visibility::Visible);
        }else{
            clear_img();
            cloudPreview.source.Text(ui::htr(L"Source: No thumbnail available"));cloudPreview.source.ClearValue(TextBlock::ForegroundProperty());cloudPreview.source.Visibility(Visibility::Visible);
            cloudPreview.note.Text(hstring(cloudPreviewResult.thumbnailNote));cloudPreview.note.Visibility(cloudPreviewResult.thumbnailNote.empty()?Visibility::Collapsed:Visibility::Visible);
        }
        if(cloudPreview.propertiesTitle)cloudPreview.propertiesTitle.Visibility(Visibility::Visible);
        if(cloudPreviewResult.propertiesOk){
            std::wstring text;
            for(auto const& row:cloudPreviewResult.properties){if(!text.empty())text+=L"\n";text+=row.first+L": "+row.second;}
            cloudPreview.details.Text(hstring(text));cloudPreview.details.Visibility(text.empty()?Visibility::Collapsed:Visibility::Visible);cloudPreview.details.ClearValue(TextBlock::ForegroundProperty());
        }else{
            cloudPreview.details.Text(hstring(cloudPreviewResult.propertiesError.empty()?ui::tr(L"Cloud properties are unavailable for this file."):cloudPreviewResult.propertiesError));
            cloudPreview.details.Visibility(Visibility::Visible);cloudPreview.details.Foreground(critical_brush(settings_theme()));
        }
    }
    UIElement make_cloud_preview_card(){
        auto content=StackPanel();content.Spacing(10);
        cloudPreview.server=subdued(L"Connect WPS 365 to start the local cloud media server.");cloudPreview.server.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(cloudPreview.server,hstring(L"WpsCloudPreviewServer"));content.Children().Append(cloudPreview.server);
        cloudPreview.path=TextBox();cloudPreview.path.Header(box_value(ui::htr(L"File in the WPS 365 workspace")));cloudPreview.path.PlaceholderText(ui::htr(L"Relative path, for example Documents/report.docx"));cloudPreview.path.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(cloudPreview.path,hstring(L"WpsCloudPreviewPath"));content.Children().Append(cloudPreview.path);
        auto actions=StackPanel();actions.Orientation(Orientation::Horizontal);actions.Spacing(8);
        cloudPreview.load=button(L"Load preview");Automation::AutomationProperties::SetAutomationId(cloudPreview.load,hstring(L"WpsCloudPreviewLoad"));
        cloudPreview.load.Click([this](auto&&,auto&&){safe([this]{load_wps_cloud_preview();});});actions.Children().Append(cloudPreview.load);
        cloudPreview.browseFile=button(L"Choose file…");Automation::AutomationProperties::SetAutomationId(cloudPreview.browseFile,hstring(L"WpsCloudPreviewBrowse"));
        cloudPreview.browseFile.Click([this](auto&&,auto&&){safe([this]{TextBox selected;browse(selected,false);if(!selected.Text().empty()){cloudPreview.path.Text(selected.Text());load_wps_cloud_preview();}});});actions.Children().Append(cloudPreview.browseFile);
        cloudPreview.useRecent=button(L"Use latest recent file");Automation::AutomationProperties::SetAutomationId(cloudPreview.useRecent,hstring(L"WpsCloudPreviewUseRecent"));
        cloudPreview.useRecent.Click([this](auto&&,auto&&){safe([this]{auto index=latest_cloud_activity_index();if(index<0)throw std::runtime_error("No recent file is available yet.");cloudPreview.path.Text(hstring(events[static_cast<size_t>(index)].path));load_wps_cloud_preview();});});actions.Children().Append(cloudPreview.useRecent);
        content.Children().Append(actions);
        cloudPreview.progress=ProgressRing();cloudPreview.progress.Width(18);cloudPreview.progress.Height(18);cloudPreview.progress.IsActive(false);cloudPreview.progress.Visibility(Visibility::Collapsed);content.Children().Append(cloudPreview.progress);
        cloudPreview.status=text(L"Cloud preview",16,true);Automation::AutomationProperties::SetAutomationId(cloudPreview.status,hstring(L"WpsCloudPreviewStatus"));content.Children().Append(cloudPreview.status);
        cloudPreview.imageFrame=Border();cloudPreview.imageFrame.CornerRadius({8,8,8,8});cloudPreview.imageFrame.Padding({6,6,6,6});cloudPreview.imageFrame.Background(brush(128,128,128,18));cloudPreview.imageFrame.HorizontalAlignment(HorizontalAlignment::Left);cloudPreview.imageFrame.Visibility(Visibility::Collapsed);
        cloudPreview.image=Image();cloudPreview.image.Width(240);cloudPreview.image.Height(160);cloudPreview.image.Stretch(Stretch::Uniform);Automation::AutomationProperties::SetAutomationId(cloudPreview.image,hstring(L"WpsCloudPreviewImage"));cloudPreview.imageFrame.Child(cloudPreview.image);content.Children().Append(cloudPreview.imageFrame);
        cloudPreview.source=subdued(L"");cloudPreview.source.TextWrapping(TextWrapping::Wrap);cloudPreview.source.Visibility(Visibility::Collapsed);cloudPreview.source.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());Automation::AutomationProperties::SetAutomationId(cloudPreview.source,hstring(L"WpsCloudPreviewSource"));content.Children().Append(cloudPreview.source);
        cloudPreview.note=subdued(L"");cloudPreview.note.TextWrapping(TextWrapping::Wrap);cloudPreview.note.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(cloudPreview.note,hstring(L"WpsCloudPreviewNote"));content.Children().Append(cloudPreview.note);
        cloudPreview.propertiesTitle=text(L"Cloud properties",14,true);cloudPreview.propertiesTitle.Visibility(Visibility::Collapsed);content.Children().Append(cloudPreview.propertiesTitle);
        cloudPreview.details=subdued(L"");cloudPreview.details.TextWrapping(TextWrapping::Wrap);cloudPreview.details.IsTextSelectionEnabled(true);cloudPreview.details.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(cloudPreview.details,hstring(L"WpsCloudPreviewProperties"));content.Children().Append(cloudPreview.details);
        cloudPreview.card=setting_card(L"WPS cloud preview",L"Preview supported WPS files after the first successful sync. Cloud thumbnails do not require downloading the original file; local fallback uses available local content. Cloud properties and thumbnails may be unavailable for some files.",content);
        Automation::AutomationProperties::SetAutomationId(cloudPreview.card,hstring(L"WpsCloudPreviewCard"));
        update_cloud_preview_controls();apply_cloud_preview_result();return cloudPreview.card;
    }
    // Publish the authenticated loopback cloud-media server endpoint so the
    // Explorer IThumbnailProvider (CloudSyncThumbnail.dll) can fetch cloud
    // thumbnails without the GUI being in the call path. The access token is
    // never written here: it stays DPAPI-protected under CloudMediaToken in
    // the profile's registry key. The file lives in the profile state folder
    // and is removed as soon as the server stops.
    void publish_cloud_media_endpoint(unsigned short port){
        try{
            if(activeState.empty()||port==0)return;
            std::string json="{\"version\":1,\"port\":"+std::to_string(port)+",\"pid\":"+std::to_string(GetCurrentProcessId())+",\"profile\":\""+json_escape_utf8(profileId)+"\",\"root\":\""+json_escape_utf8(activeRoot.wstring())+"\"}\n";
            auto target=activeState/L"cloud-media.endpoint.json",temp=activeState/L"cloud-media.endpoint.tmp";
            {std::ofstream out(temp,std::ios::binary|std::ios::trunc);out.write(json.data(),static_cast<std::streamsize>(json.size()));out.flush();if(!out)return;}
            MoveFileExW(temp.c_str(),target.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
        }catch(...){}
    }
    void withdraw_cloud_media_endpoint(){
        try{if(!activeState.empty()){std::error_code ec;fs::remove(activeState/L"cloud-media.endpoint.json",ec);fs::remove(activeState/L"cloud-media.endpoint.tmp",ec);}}catch(...){}
    }
    void start_cloud_media_server(){
        if(!cloud_preview_session_ready()||activeRoot.empty()||activeState.empty())throw std::runtime_error("The local cloud media server can start after the first successful synchronization.");
        auto config=cloud_preview_config();std::error_code ec;
        if(config.empty()||!fs::is_regular_file(fs::path(config),ec)||ec)throw std::runtime_error("The WPS 365 storage configuration is unavailable.");
        stop_cloud_media_server_now();
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe,ec)||ec)throw std::runtime_error("cloudsync.exe must be beside CloudSyncDesktop.exe");
        if(cloudMediaToken.empty())cloudMediaToken=load_or_create_cloud_media_token();
        fs::remove(activeState/L"cloud-media.stop.request",ec);withdraw_cloud_media_endpoint();
        auto cmd=quote(exe.wstring())+L" server --root "+quote(activeRoot.wstring())+L" --state "+quote(activeState.wstring())+L" --listen 127.0.0.1:0 --shared-workspace";
        auto env=child_environment(cloudMediaToken,L"",config,config);
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE writer=nullptr;
        if(!CreatePipe(&cloudServerPipe,&writer,&sa,0))throw std::runtime_error("Cannot create the cloud media server pipe.");
        SetHandleInformation(cloudServerPipe,HANDLE_FLAG_INHERIT,0);
        STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;si.hStdInput=nullptr;
        PROCESS_INFORMATION pi{};
        BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),executable_dir().c_str(),&si,&pi);
        SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));CloseHandle(writer);
        if(!ok){CloseHandle(cloudServerPipe);cloudServerPipe=nullptr;throw std::runtime_error("Cannot start the local cloud media server.");}
        cloudServer=pi.hProcess;CloseHandle(pi.hThread);if(job)AssignProcessToJobObject(job,cloudServer);
        cloudServerPending.clear();cloudServerEndpoint.clear();cloudServerPort=0;cloudServerError.clear();cloudServerPolicy.clear();cloudServerReady=false;cloudServerStopping=false;cloudServerStartedAt=unix_time();cloudServerStopAt=0;
        add_log(L"Starting the local WPS cloud media server.");
        update_cloud_preview_controls();
    }
    void request_cloud_media_stop(){
        if(!cloudServer){cloudServerReady=false;cloudServerEndpoint.clear();cloudServerPolicy.clear();cloudServerPort=0;return;}
        cloudServerStopping=true;cloudServerStopAt=unix_time();cloudServerReady=false;cloudServerEndpoint.clear();cloudServerPolicy.clear();cloudServerPort=0;withdraw_cloud_media_endpoint();
        try{std::ofstream out(activeState/L"cloud-media.stop.request",std::ios::trunc);out<<"stop\n";}catch(...){}
        update_cloud_preview_controls();
    }
    void stop_cloud_media_server_now(){
        if(cloudServer){
            cloudServerStopping=true;
            DWORD wait=WaitForSingleObject(cloudServer,1200);
            if(wait!=WAIT_OBJECT_0){TerminateProcess(cloudServer,0);WaitForSingleObject(cloudServer,2000);}
            CloseHandle(cloudServer);cloudServer=nullptr;
            if(cloudServerPipe){CloseHandle(cloudServerPipe);cloudServerPipe=nullptr;}
        }
        cloudServerReady=false;cloudServerStopping=false;cloudServerEndpoint.clear();cloudServerPolicy.clear();cloudServerPort=0;cloudServerPending.clear();cloudServerStopAt=0;withdraw_cloud_media_endpoint();
        if(!activeState.empty()){std::error_code ec;fs::remove(activeState/L"cloud-media.stop.request",ec);}
        update_cloud_preview_controls();
    }
    void poll_cloud_server(){
        if(!cloudServer)return;
        DWORD avail=0;size_t total=0;
        while(total<262144&&PeekNamedPipe(cloudServerPipe,nullptr,0,nullptr,&avail,nullptr)&&avail){
            char data[4096];DWORD n=0;if(!ReadFile(cloudServerPipe,data,std::min<DWORD>(avail,sizeof data),&n,nullptr)||!n)break;
            cloudServerPending.append(data,n);total+=n;
            size_t nl;
            while((nl=cloudServerPending.find('\n'))!=std::string::npos){
                auto line=cloudServerPending.substr(0,nl);cloudServerPending.erase(0,nl+1);if(!line.empty()&&line.back()=='\r')line.pop_back();if(line.empty())continue;
                auto reportedPolicy=wps_reported_thumbnail_policy(line);
                if(!reportedPolicy.empty()){cloudServerPolicy=std::move(reportedPolicy);apply_cloud_preview_result();continue;}
                if(!cloudServerReady){
                    std::wstring endpoint;unsigned short port=0;
                    if(parse_cloud_listening_endpoint(line,endpoint,port)){
                        cloudServerEndpoint=endpoint;cloudServerPort=port;cloudServerReady=true;cloudServerError.clear();publish_cloud_media_endpoint(port);
                        add_log(L"WPS cloud media server ready on 127.0.0.1:"+std::to_wstring(port));
                        update_cloud_preview_controls();
                        if(cloudPreviewAuto&&!cloudPreviewPath.empty()&&!cloudPreviewBusy){cloudPreviewAuto=false;load_wps_cloud_preview();}
                    }else if(line.starts_with("Error:")){cloudServerError=capped_text(widen_text(line),300);}
                    else if(cloudServerError.empty()&&!line.starts_with("INDEX ")&&!line.starts_with("USN JOURNAL")&&!line.starts_with("WPS cloud media enabled"))cloudServerError=capped_text(widen_text(line),300);
                }else if(line.starts_with("WPS cloud")){add_log(capped_text(widen_text(line),400));}
            }
            if(cloudServerPending.size()>1048576)cloudServerPending.clear();
        }
        if(!cloudServer)return;
        if(cloudServerStopping&&cloudServerStopAt&&unix_time()>=cloudServerStopAt+3){TerminateProcess(cloudServer,0);WaitForSingleObject(cloudServer,1000);}
        if(WaitForSingleObject(cloudServer,0)==WAIT_OBJECT_0){
            DWORD code=0;GetExitCodeProcess(cloudServer,&code);
            CloseHandle(cloudServer);CloseHandle(cloudServerPipe);cloudServer=nullptr;cloudServerPipe=nullptr;
            cloudServerReady=false;cloudServerEndpoint.clear();cloudServerPolicy.clear();cloudServerPort=0;withdraw_cloud_media_endpoint();
            bool expected=cloudServerStopping;cloudServerStopping=false;cloudServerStopAt=0;
            auto detail=cloudServerError;cloudServerError.clear();cloudServerPending.clear();
            if(!expected&&!quitting){
                if(detail.empty())detail=ui::tr(L"the local cloud media server stopped unexpectedly");
                cloudServerError=detail;add_log(L"WPS cloud media server exited: "+detail);
            }
            update_cloud_preview_controls();apply_cloud_preview_result();
        }
    }
    CloudPreviewResult fetch_cloud_preview(unsigned short port,std::wstring const& token,std::wstring const& relative,std::wstring const& policy) const{
        CloudPreviewResult result;result.path=relative;
        auto fail=[&](std::wstring message){result.error=std::move(message);return result;};
        auto snap=cloud_http_get(L"/v1/snapshot",port,token,64*1024*1024);
        if(snap.status==0)return fail(ui::tr(L"The local cloud media server did not respond."));
        if(snap.status==401)return fail(ui::tr(L"The local cloud media server rejected its access token. Reconnect WPS 365."));
        if(!snap.has_success_body())return fail(ui::tr(L"Could not read the WPS synchronized index.")+L" (HTTP "+std::to_wstring(snap.status)+L")");
        std::string entry;std::wstring actual=relative;
        if(!json_find_snapshot_entry(snap.body,relative,entry)){
            if(!snapshot_entry_name_ci(snap.body,relative,actual)||!json_find_snapshot_entry(snap.body,actual,entry))
                return fail(ui::tr(L"The file is not in the WPS synchronized index yet. Wait for synchronization to finish, or choose another file."));
        }
        result.path=actual;
        std::string kind,hash,sizeText,modifiedText;
        if(!json_raw_field(entry,"kind",kind)||kind!="file")return fail(ui::tr(L"Choose a file, not a folder."));
        if(!json_raw_field(entry,"hash",hash)||hash.size()!=64)return fail(ui::tr(L"The synchronized index entry is incomplete. Wait for synchronization to finish."));
        for(char c:hash)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return fail(ui::tr(L"The synchronized index entry is invalid."));
        if(!json_raw_field(entry,"modified",modifiedText)||modifiedText.empty())return fail(ui::tr(L"The synchronized index entry has no modification time."));
        for(char c:modifiedText)if(c<'0'||c>'9')return fail(ui::tr(L"The synchronized index entry has an invalid modification time."));
        if(!json_raw_field(entry,"size",sizeText)||sizeText.empty())return fail(ui::tr(L"The synchronized index entry has no size."));
        for(char c:sizeText)if(c<'0'||c>'9')return fail(ui::tr(L"The synchronized index entry has an invalid size."));
        auto query=L"path="+widen_text(url_encode(actual))+L"&modified="+widen_text(modifiedText)+L"&size="+widen_text(sizeText)+L"&hash="+widen_text(hash);
        auto thumb=cloud_http_get(L"/v1/thumbnail?"+query+L"&max_edge=256",port,token,8*1024*1024);
        if(thumb.has_success_body()){
            result.thumbnailOk=true;result.thumbnail=std::move(thumb.body);
            auto source=lower_copy(trim_copy(thumb.thumbnailSource));
            if(source==L"cloud"){
                result.thumbnailSource=L"cloud";
                result.thumbnailNote=ui::tr(L"Cloud thumbnail from WPS. The file content was not downloaded.");
            }else{
                result.thumbnailSource=L"local";
                if(policy==L"local")result.thumbnailNote=ui::tr(L"Local thumbnail only. WPS cloud thumbnails are not available under the current preview policy.");
                else result.thumbnailNote=ui::tr(L"Local fallback: the cloud thumbnail was unavailable or the current policy prefers local.");
            }
        }else if(thumb.status==401){
            result.thumbnailNote=ui::tr(L"The local cloud media server rejected its access token. Reconnect WPS 365.");
        }else if(thumb.status==409){
            result.thumbnailNote=ui::tr(L"The file changed while loading the preview. Load the preview again.");
        }else if(thumb.status==0){
            result.thumbnailNote=ui::tr(L"The local cloud media server did not respond.");
        }else if(thumb.status==404){
            result.thumbnailNote=policy==L"local"?ui::tr(L"No thumbnail available: the thumbnail policy is 'local' and no local index thumbnail was found."):ui::tr(L"No local or cloud thumbnail is available for this file. WPS may not support a thumbnail for this file type, or the file may not be fully synchronized.");
        }else{
            result.thumbnailNote=ui::tr(L"Thumbnail request failed.")+L" (HTTP "+std::to_wstring(thumb.status)+L") "+ui::tr(L"Thumbnail policy: ")+wps_thumbnail_policy_label(policy)+L".";
        }
        auto props=cloud_http_get(L"/v1/wps/properties?"+query,port,token,4*1024*1024);
        if(props.has_success_body()){
            try{
                auto root=Windows::Data::Json::JsonObject::Parse(to_hstring(props.body));
                result.properties=format_cloud_properties(root);result.propertiesOk=!result.properties.empty();
                if(!result.propertiesOk)result.propertiesError=ui::tr(L"Cloud properties were empty.");
            }catch(...){result.propertiesError=ui::tr(L"Cloud properties could not be parsed.");}
        }else if(props.status==401){
            result.propertiesError=ui::tr(L"The local cloud media server rejected its access token. Reconnect WPS 365.");
        }else if(props.status==503){
            result.propertiesError=ui::tr(L"Cloud properties are not configured on the local server. Reconnect WPS 365.");
        }else if(props.status==404){
            result.propertiesError=ui::tr(L"Cloud properties are unavailable: this file has no synced WPS cloud mapping yet. Wait for synchronization or choose a synced file.");
        }else if(props.status==409){
            result.propertiesError=ui::tr(L"The file changed while loading the preview. Load the preview again.");
        }else if(props.status==502){
            result.propertiesError=ui::tr(L"WPS cloud properties request failed. Check WPS sign-in and network access.");
        }else if(props.status==0){
            result.propertiesError=ui::tr(L"The local cloud media server did not respond.");
        }else{
            result.propertiesError=ui::tr(L"Cloud properties request failed.")+L" (HTTP "+std::to_wstring(props.status)+L")";
        }
        return result;
    }
    winrt::fire_and_forget load_wps_cloud_preview(){
        auto lifetime=get_strong();winrt::apartment_context ui;
        try{
            if(quitting||cloudPreviewBusy)co_return;
            if(!cloud_preview_session_ready()){cloudPreviewRequest++;cloudPreviewPath.clear();cloudPreviewAuto=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.error=ui::tr(child&&mode()==3?L"The local cloud media server can start after the first successful synchronization.":L"Connect WPS 365 before loading a cloud preview.");apply_cloud_preview_result();update_cloud_preview_controls();co_return;}
            auto raw=cloudPreview.path?trim_copy(std::wstring(cloudPreview.path.Text())):std::wstring{};
            std::wstring relative;
            try{relative=normalize_cloud_file_path(raw,fs::path(cloud_preview_root()));}
            catch(std::exception const& e){
                cloudPreviewRequest++;cloudPreviewPath.clear();cloudPreviewAuto=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.error=ui::tr(widen_text(e.what()));
                apply_cloud_preview_result();update_cloud_preview_controls();co_return;
            }
            if(relative.empty()){
                cloudPreviewRequest++;cloudPreviewPath.clear();cloudPreviewAuto=false;cloudPreviewResult=CloudPreviewResult{};
                apply_cloud_preview_result();update_cloud_preview_controls();co_return;
            }
            cloudPreviewPath=relative;cloudPreviewAuto=false;
            if(!cloudServerReady||cloudServerEndpoint.empty()||cloudServerPort==0||cloudMediaToken.empty()){
                if(child&&mode()==3&&!cloudServer){
                    try{start_cloud_media_server();}catch(std::exception const& e){cloudServerError=widen_text(e.what());add_log(L"WPS cloud media server could not start: "+cloudServerError);}
                }
                cloudPreviewAuto=cloudServer&&!cloudServerStopping;
                if(!cloudPreviewAuto&&!cloudServer){
                    cloudPreviewRequest++;cloudPreviewPath.clear();cloudPreviewResult=CloudPreviewResult{};
                    cloudPreviewResult.error=mode()==3&&!child?ui::tr(L"Connect WPS 365 before loading a cloud preview."):ui::tr(L"The local cloud media server is not running. Reconnect WPS 365 and try again.");
                    apply_cloud_preview_result();
                }
                update_cloud_preview_controls();co_return;
            }
            auto request=++cloudPreviewRequest;cloudPreviewBusy=true;cloudPreviewBusyRequest=request;
            auto configured=cloud_preview_policy();auto port=cloudServerPort;auto token=cloudMediaToken;
            cloudPreviewResult=CloudPreviewResult{};
            apply_cloud_preview_result();update_cloud_preview_controls();
            CloudPreviewResult result;
            co_await winrt::resume_background();
            result=fetch_cloud_preview(port,token,relative,configured);
            co_await ui;
            if(request!=cloudPreviewRequest||quitting){
                // A reconnect/quit invalidated this request. Clear the busy
                // state only if no newer request has already taken ownership.
                if(!quitting&&cloudPreviewBusy&&cloudPreviewBusyRequest==request){cloudPreviewBusy=false;update_cloud_preview_controls();}
                co_return;
            }
            cloudPreviewBusy=false;cloudPreviewResult=std::move(result);
            cloudPreviewResult.begin_thumbnail_decode();
            apply_cloud_preview_result();update_cloud_preview_controls();
            if(cloudPreviewResult.thumbnailDecodePending){
                auto bytes=cloudPreviewResult.thumbnail;
                try{
                    auto stream=Windows::Storage::Streams::InMemoryRandomAccessStream();
                    Windows::Storage::Streams::DataWriter writer(stream);
                    writer.WriteBytes(array_view<const uint8_t>(reinterpret_cast<const uint8_t*>(bytes.data()),reinterpret_cast<const uint8_t*>(bytes.data()+bytes.size())));
                    co_await writer.StoreAsync();co_await writer.FlushAsync();writer.DetachStream();
                    stream.Seek(0);
                    Microsoft::UI::Xaml::Media::Imaging::BitmapImage bitmap;
                    co_await bitmap.SetSourceAsync(stream);
                    if(request!=cloudPreviewRequest||quitting)co_return;
                    if(cloudPreview.image){cloudPreview.image.Source(bitmap);cloudPreview.image.Visibility(Visibility::Visible);}
                    cloudPreviewResult.thumbnail_decode_succeeded();
                    apply_cloud_preview_result();
                }catch(...){
                    if(request==cloudPreviewRequest&&!quitting){
                        cloudPreviewResult.thumbnail_decode_failed(ui::tr(L"The thumbnail image could not be decoded."));
                        apply_cloud_preview_result();
                    }
                }
            }
        }catch(hresult_error const& e){
            cloudPreviewBusy=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.error=std::wstring(e.message());
            if(!quitting){apply_cloud_preview_result();update_cloud_preview_controls();}
        }catch(std::exception const& e){
            cloudPreviewBusy=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.error=widen_text(e.what());
            if(!quitting){apply_cloud_preview_result();update_cloud_preview_controls();}
        }
    }

    // ---- OneDrive-style storage capacity (Settings + sync panel) ----------
    UIElement make_capacity_view(CapacityView& view,bool compact,bool sidebarView=false){
        view.compact=compact;
        auto content=StackPanel();content.Spacing(compact?2:6);
        auto top=Grid();top.ColumnSpacing(8);col_def(top,GridUnitType::Star);col_def(top,GridUnitType::Auto);col_def(top,GridUnitType::Auto);
        view.summary=text(L"Storage usage",compact?12:16,true);view.summary.TextWrapping(TextWrapping::Wrap);
        if(!compact)heading(view.summary);
        Automation::AutomationProperties::SetAutomationId(view.summary,hstring(compact&&!sidebarView?L"PanelStorageSummary":L"SettingsStorageSummary"));
        top.Children().Append(view.summary);
        view.progress=ProgressRing();view.progress.Width(16);view.progress.Height(16);view.progress.IsActive(false);view.progress.Visibility(Visibility::Collapsed);view.progress.VerticalAlignment(VerticalAlignment::Center);Grid::SetColumn(view.progress,1);top.Children().Append(view.progress);
        view.refresh=icon_button(L"Refresh storage usage",L"\uE72C");view.refresh.VerticalAlignment(VerticalAlignment::Center);Grid::SetColumn(view.refresh,2);top.Children().Append(view.refresh);
        Automation::AutomationProperties::SetAutomationId(view.refresh,hstring(compact&&!sidebarView?L"PanelStorageRefresh":L"SettingsStorageRefresh"));
        view.refresh.Click([this](auto&&,auto&&){refresh_capacity(true);});
        content.Children().Append(top);
        view.bar=ProgressBar();view.bar.Minimum(0);view.bar.Maximum(100);view.bar.Value(0);view.bar.Height(compact?4:8);view.bar.Foreground(brush(31,121,218));view.bar.Visibility(Visibility::Collapsed);view.bar.Margin(compact?Thickness{0,1,0,1}:Thickness{0,2,0,2});
        Automation::AutomationProperties::SetAutomationId(view.bar,hstring(compact&&!sidebarView?L"CapacityBarPanel":L"CapacityBarSettings"));
        Automation::AutomationProperties::SetName(view.bar,hstring(ui::tr(L"Storage used")));
        content.Children().Append(view.bar);
        auto detailHost=sidebarView?StackPanel():content;detailHost.Spacing(compact?2:6);
        view.detail=subdued(L"",compact?11:12);view.detail.TextWrapping(TextWrapping::Wrap);if(compact&&!sidebarView){view.detail.MaxLines(2);view.detail.TextTrimming(TextTrimming::CharacterEllipsis);}view.detail.Visibility(Visibility::Collapsed);detailHost.Children().Append(view.detail);
        view.source=subdued(L"",compact?11:12);view.source.TextWrapping(TextWrapping::Wrap);if(compact&&!sidebarView)ellipsis(view.source);view.source.Visibility(Visibility::Collapsed);detailHost.Children().Append(view.source);
        view.status=subdued(L"",12);view.status.TextWrapping(TextWrapping::Wrap);view.status.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetLiveSetting(view.status,Automation::Peers::AutomationLiveSetting::Polite);detailHost.Children().Append(view.status);
        if(sidebarView){auto more=Expander();auto header=TextBlock();header.Text(ui::htr(L"Storage details"));header.TextWrapping(TextWrapping::Wrap);header.TextTrimming(TextTrimming::None);more.Header(header);more.HorizontalAlignment(HorizontalAlignment::Stretch);more.HorizontalContentAlignment(HorizontalAlignment::Stretch);more.IsExpanded(false);Automation::AutomationProperties::SetAutomationId(more,L"SettingsStorageDetails");Automation::AutomationProperties::SetName(more,ui::htr(L"Storage details"));ToolTipService::SetToolTip(more,box_value(ui::htr(L"Storage details")));more.Content(detailHost);content.Children().Append(more);}
        return content;
    }
    void apply_capacity(){
        auto apply=[this](CapacityView& v,ElementTheme theme){
            if(!v.summary)return;
            std::wstring summary,detail,source,status;double percent=0;bool showBar=false,loading=capacityBusy,error=false;
            auto backendLabel=[&]() -> std::wstring {
                auto b=capacity.backend;
                if(b==L"local")return ui::tr(L"Local folder");
                if(b==L"wps")return L"WPS 365";
                if(b==L"s3")return ui::tr(L"S3-compatible object storage");
                if(b==L"webdav")return L"WebDAV";
                if(b==L"direct")return ui::tr(L"Direct storage");
                return b.empty()?ui::tr(L"Storage"):b;
            };
            auto sourceLabel=[&]() -> std::wstring {
                auto s=capacity.source;
                if(s==L"local-volume")return ui::tr(L"local disk volume");
                if(s==L"sftp-volume")return ui::chinese()?L"连接时报告的远端文件系统卷":L"remote filesystem volume reported at connection";
                if(s==L"provider-quota")return ui::tr(L"storage provider quota");
                if(s==L"workspace-usage")return ui::tr(L"workspace usage");
                return s.empty()?ui::tr(L"storage backend"):s;
            };
            if(loading){
                summary=ui::tr(L"Checking storage usage…");detail=ui::tr(L"Contacting the storage backend. This can take a moment.");
            }else if(capacity.state==L"disconnected"){
                summary=ui::chinese()?L"连接后查看存储用量":L"Connect to view storage usage";
                detail=ui::chinese()?L"当前未连接。请连接此工作区后查看用量。":L"This workspace is not connected. Connect it to view storage usage.";
            }else if(capacity.state==L"connecting"){
                summary=ui::chinese()?L"正在等待连接确认":L"Waiting for connection";
                detail=ui::chinese()?L"连接确认后将显示存储用量。":L"Storage usage will appear after the connection is confirmed.";
            }else if(capacity.state==L"ok"){
                auto total=capacity.total,used=capacity.used,free=capacity.free;
                bool haveUsed=capacity.hasUsed,haveTotal=capacity.hasTotal,haveFree=capacity.hasFree;
                if(capacity.source==L"sftp-volume"){
                    // Available blocks are not total minus used (reserved
                    // blocks may exist), and this is not an account quota.
                    const bool zh=ui::chinese();
                    summary=(zh?L"SFTP 卷：可用 ":L"SFTP volume: ")+size_text(free)+(zh?L" / 总 ":L" available / ")+size_text(total)+(zh?L"":L" total");
                    detail=zh?L"连接时的文件系统卷报告，不是账户配额；未报告已用容量。":L"Connection-time filesystem volume report, not account quota; used space not reported.";
                }else if(haveTotal&&haveUsed&&total>0){
                    auto reportedPercent=capacity.hasPercent?capacity.percent:static_cast<double>(used)*100.0/static_cast<double>(total);percent=reportedPercent;
                    percent=std::clamp(percent,0.0,100.0);showBar=true;
                    std::wostringstream pct;pct<<std::fixed<<std::setprecision(1)<<reportedPercent;
                    if(ui::chinese()){
                        summary=L"已使用 "+size_text(used)+L"，共 "+size_text(total);
                        detail=(haveFree?L"可用 "+size_text(free):ui::tr(L"Free space not reported"))+L" · 已使用 "+pct.str()+L"%";
                    }else{
                        summary=size_text(used)+L" of "+size_text(total)+L" used";
                        detail=(haveFree?size_text(free)+L" free":ui::tr(L"Free space not reported"))+L" · "+pct.str()+L"% used";
                    }
                    if(capacity.source==L"provider-quota"&&used>total)summary=ui::tr(L"Over quota by ")+size_text(used-total)+L" · "+summary;
                    if(capacity.source==L"local-volume"){
                        auto scopeLabel=confirmed_local_capacity_label(capacityConnection.kind,capacityConnectionConfirmed,ui::chinese());
                        summary=(scopeLabel?std::wstring(scopeLabel):ui::tr(L"Local disk"))+L" \u00b7 "+summary;
                        if(capacity.hasWorkspace)detail+=L" \u00b7 "+ui::tr(L"Workspace uses ")+size_text(capacity.workspace);
                    }
                }else if(haveTotal&&haveUsed&&total==0){
                    const bool zh=ui::chinese();
                    summary=zh?L"已使用 "+size_text(used)+L"，共 "+size_text(total):size_text(used)+L" of "+size_text(total)+L" used";
                    detail=haveFree?(zh?L"可用 "+size_text(free):size_text(free)+L" free"):ui::tr(L"Free space not reported");
                    detail+=zh?L" · 总容量为零，无法计算比例":L" · Percentage unavailable for zero total capacity";
                    if(capacity.source==L"provider-quota"&&used>total)summary=ui::tr(L"Over quota by ")+size_text(used-total)+L" · "+summary;
                    if(capacity.source==L"local-volume"){
                        auto scopeLabel=confirmed_local_capacity_label(capacityConnection.kind,capacityConnectionConfirmed,ui::chinese());
                        summary=(scopeLabel?std::wstring(scopeLabel):ui::tr(L"Local disk"))+L" · "+summary;
                        if(capacity.hasWorkspace)detail+=L" · "+ui::tr(L"Workspace uses ")+size_text(capacity.workspace);
                    }
                }else if(haveTotal&&!haveUsed){
                    const bool zh=ui::chinese();
                    summary=(zh?L"总容量：":L"Total capacity: ")+size_text(total);
                    detail=(haveFree?(zh?L"可用 ":L"Free: ")+size_text(free):ui::tr(L"Free space not reported"));
                    detail+=zh?L" · 未报告已用容量":L" · Used space not reported";
                    if(capacity.hasWorkspace)detail+=L" · "+ui::tr(L"Workspace uses ")+size_text(capacity.workspace);
                }else if(haveUsed||capacity.hasWorkspace){
                    auto amount=haveUsed?used:capacity.workspace;
                    summary=ui::tr(!haveUsed||capacity.source==L"workspace-usage"?L"Workspace uses ":L"Storage used: ")+size_text(amount);
                    detail=ui::tr(L"Total storage capacity isn't reported by this backend.");
                }else{
                    summary=ui::tr(L"Storage usage unavailable");
                    detail=ui::tr(L"Total storage capacity isn't reported by this backend.");
                }
                if(!capacity.backend.empty()||!capacity.source.empty())source=ui::tr(L"Source: ")+backendLabel()+L" · "+sourceLabel();
                if(!capacity.detail.empty())status=capped_text(capacity.detail,240);
            }else if(capacity.state==L"unknown"||capacity.state==L"unsupported"){
                summary=ui::tr(L"Storage usage unavailable");
                if(auto label=confirmed_unknown_capacity_label(capacityConnection.kind,capacityConnectionConfirmed,capacity.state,ui::chinese()))
                    summary=label;
                if(capacity.hasWorkspace){detail=ui::tr(L"Workspace uses ")+size_text(capacity.workspace);summary=detail+(ui::chinese()?L" · 配额未知":L" · Quota unavailable");}
                if(!capacity.detail.empty()){if(!detail.empty())detail+=L" · ";detail+=capped_text(capacity.detail,240);}
                if(detail.empty())detail=ui::tr(L"Total storage capacity isn't reported by this backend.");
                if(!capacity.backend.empty()||!capacity.source.empty())source=ui::tr(L"Source: ")+backendLabel()+L" · "+sourceLabel();
                status=capacityConnection.kind==CapacityConnection::Kind::SftpVolume?(ui::chinese()?L"重新连接可核对卷容量；不是账户配额。":L"Reconnect to verify volume capacity; not account quota."):
                    capacity.state==L"unsupported"?(ui::chinese()?L"此后端未提供可用配额能力。":L"This backend does not report quota."):ui::tr(L"Quota information is unavailable for this backend.");
            }else{
                error=true;summary=ui::tr(L"Couldn't load storage usage");
                if(!capacity.detail.empty())detail=capped_text(capacity.detail,240);
                if(!capacity.error.empty()){if(!detail.empty())detail+=L" · ";detail+=capped_text(capacity.error,300);}
                if(detail.empty())detail=ui::tr(L"Check your connection and try again.");
                if(!capacity.backend.empty()||!capacity.source.empty())source=ui::tr(L"Source: ")+backendLabel()+L" · "+sourceLabel();
                status=ui::tr(L"Refresh to check storage usage again.");
            }
            if(v.compact&&!error&&!status.empty()&&detail.empty()){detail=status;status.clear();}
            v.summary.Text(hstring(summary));
            v.bar.Visibility(showBar?Visibility::Visible:Visibility::Collapsed);
            v.bar.Value(showBar?percent:0.0);
            Automation::AutomationProperties::SetName(v.bar,hstring(ui::tr(L"Storage used")));
            Automation::AutomationProperties::SetHelpText(v.bar,hstring(summary));
            const bool trayCapacity=&v==&capacityPanel;
            v.detail.Text(hstring(detail));v.detail.Visibility(!trayCapacity&&!detail.empty()?Visibility::Visible:Visibility::Collapsed);
            v.source.Text(hstring(source));v.source.Visibility(!trayCapacity&&!source.empty()?Visibility::Visible:Visibility::Collapsed);
            v.status.Text(hstring(status));v.status.Visibility(!trayCapacity&&!status.empty()?Visibility::Visible:Visibility::Collapsed);
            if(trayCapacity){if(error)v.summary.Foreground(critical_brush(theme));else v.summary.ClearValue(TextBlock::ForegroundProperty());}
            if(v.compact||trayCapacity){
                std::wstring tip=summary;if(!detail.empty())tip+=L"\n"+detail;if(!source.empty())tip+=L"\n"+source;if(!status.empty())tip+=L"\n"+status;
                Automation::AutomationProperties::SetHelpText(v.summary,hstring(tip));
                ToolTipService::SetToolTip(v.summary,box_value(hstring(tip)));
                ToolTipService::SetToolTip(v.detail,box_value(hstring(tip)));ToolTipService::SetToolTip(v.source,box_value(hstring(tip)));
            }
            if(error)v.status.Foreground(critical_brush(theme));else v.status.ClearValue(TextBlock::ForegroundProperty());
            v.progress.IsActive(loading);v.progress.Visibility(loading?Visibility::Visible:Visibility::Collapsed);
            v.refresh.IsEnabled(!loading&&!(capacityConnectionConfirmed&&(capacityConnection.kind==CapacityConnection::Kind::WpsUnverified||capacityConnection.kind==CapacityConnection::Kind::Unsupported||capacityConnection.kind==CapacityConnection::Kind::SftpVolume))&&capacity.state!=L"disconnected"&&capacity.state!=L"connecting");
        };
        apply(capacitySettings,settings_theme());apply(capacityPanel,panel_theme());
    }
    void reset_capacity_connection(CapacityConnection next,bool awaitingConnection=false){
        capacityFence.invalidate();sftpVolumeSnapshot.clear();capacityConnection=std::move(next);capacityConnectionConfirmed=false;
        capacityBusy=false;nextCapacityPoll=0;capacity=CapacityInfo{};
        capacity.state=awaitingConnection?L"connecting":L"disconnected";
        apply_capacity();
    }
    winrt::fire_and_forget refresh_capacity(bool announce=false){
        if(capacityBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto pending=[this](std::wstring detail,std::wstring backend={},bool unsupported=false){
            capacity=CapacityInfo{};capacity.state=unsupported?L"unsupported":L"unknown";
            capacity.backend=std::move(backend);capacity.detail=std::move(detail);nextCapacityPoll=unix_time()+30;apply_capacity();
        };
        if(!child||capacity.state==L"disconnected"){
            capacity=CapacityInfo{};capacity.state=L"disconnected";nextCapacityPoll=unix_time()+30;apply_capacity();co_return;
        }
        if(auto phase=CapacityRequestFence::unavailable_child_phase(capacityConnectionConfirmed,WaitForSingleObject(child,0))){
            capacity=CapacityInfo{};capacity.state=phase;nextCapacityPoll=unix_time()+30;apply_capacity();co_return;
        }
        auto scope=capacityConnection;using Kind=CapacityConnection::Kind;
        if(scope.kind==Kind::WpsUnverified){
            pending(ui::chinese()?L"当前连接未提供可核实的 WPS 账户配额。":L"This connection does not provide verified WPS account quota.",L"wps");co_return;
        }
        if(scope.kind==Kind::SftpVolume){
            // Only consume the active child's existing connection-time event;
            // there is no remote request, background probe, or derived usage.
            auto sample=sftpVolumeSnapshot.current(capacityFence.generation,currentChildPid);
            if(!scope.stable()||!sample){sftpVolumeSnapshot.clear();pending(ui::chinese()?L"未获得当前连接的卷容量报告；重新连接后再核对。":L"No current connection volume report. Reconnect to verify it.",L"sftp");co_return;}
            CapacityInfo next;next.valid=true;next.state=L"ok";next.backend=L"sftp";next.source=L"sftp-volume";
            next.hasTotal=true;next.total=sample->volume.total;next.hasFree=true;next.free=sample->volume.available;next.collectedAt=sample->observedAt;
            if(!capacity_values_valid(next)){sftpVolumeSnapshot.clear();pending(ui::chinese()?L"卷容量报告不可核实。":L"Volume capacity report could not be verified.",L"sftp");co_return;}
            capacity=std::move(next);nextCapacityPoll=unix_time()+30;apply_capacity();co_return;
        }
        if(scope.kind==Kind::Unsupported){
            pending(ui::chinese()?L"此存储后端未提供可核实的远端配额。":L"No verified remote quota is reported by this backend.",scope.backend,true);co_return;
        }
        if(scope.kind!=Kind::WorkspaceVolume&&scope.kind!=Kind::DestinationVolume){
            pending(ui::chinese()?L"无法确认当前连接的本地卷。":L"The current connection's local volume could not be verified.");co_return;
        }
        auto ticket=capacityFence.begin();capacityBusy=true;apply_capacity();
        CapacityInfo next;bool stableBefore=false,stableAfter=false;
        co_await winrt::resume_background();
        try{
            stableBefore=scope.stable();
            if(stableBefore){
                bool ipc=desktop_ipc::storage_usage_root(scope.root,next);
                if(!ipc){desktop_ipc::record_fallback();next=parse_capacity(run_agent(L"storage-usage --root "+quote(scope.root)+L" --json"));}
                stableAfter=scope.stable();
            }
        }catch(...){}
        co_await ui;
        if(quitting||!capacityFence.accepts(ticket)||!child||!capacityConnectionConfirmed)co_return;
        capacityBusy=false;
        // The polling loop may not yet have observed the confirmed child exit.
        if(auto phase=CapacityRequestFence::unavailable_child_phase(capacityConnectionConfirmed,WaitForSingleObject(child,0))){
            capacity=CapacityInfo{};capacity.state=phase;nextCapacityPoll=unix_time()+30;apply_capacity();co_return;
        }
        if(!stableBefore||!stableAfter){
            pending(ui::chinese()?L"卷或配置身份已变化，等待重新连接后核对。":L"The volume or configuration has changed. Reconnect to verify storage usage.");co_return;
        }
        if(!capacity_values_valid(next)||next.backend!=L"local"||next.source!=L"local-volume"){
            next=CapacityInfo{};next.state=L"error";
            next.error=ui::chinese()?L"无法确认本机卷容量。":L"Could not verify the local volume usage.";
        }else if(scope.kind==Kind::DestinationVolume){
            next.hasWorkspace=false;
            next.detail=ui::chinese()?L"当前直连存储的目标本机卷（不是工作区用量）。":L"Destination volume for this Direct connection (not workspace usage).";
            next.error.clear();
        }else{
            next.detail=ui::chinese()?L"当前工作区的本机卷（不是远端配额）。":L"Local volume for the connected workspace (not remote quota).";
            next.error.clear();
        }
        capacity=std::move(next);nextCapacityPoll=unix_time()+30;apply_capacity();
        if(announce)trace("capacity: "+to_string(hstring(capacity.state)));
    }

    // ---- Cloud drive mount controls ---------------------------------------
    struct MountSource{
        bool ok=false,local=false;std::wstring reason,label,root,storage,state;
    };
    MountSource mount_source() const{
        MountSource src;auto m=mode();std::error_code ec;
        auto cfg=storageConfig?trim_copy(std::wstring(storageConfig.Text())):std::wstring{};
        auto folder=child&&!activeRoot.empty()?activeRoot.wstring():(root?trim_copy(std::wstring(root.Text())):std::wstring{});
        auto index=child&&!activeState.empty()?activeState.wstring():(state?trim_copy(std::wstring(state.Text())):std::wstring{});
        bool folderOk=!folder.empty()&&fs::is_directory(fs::path(folder),ec)&&!ec;
        if(m==1){
            if(cfg.empty()||!fs::is_regular_file(fs::path(cfg),ec)||ec){src.reason=L"Configure direct storage in Account before mounting a drive.";return src;}
            try{auto json=read_storage_json(fs::path(cfg));src.label=ui::tr(L"Direct storage")+L" · "+friendly_storage_summary(json);}catch(...){src.reason=L"The direct-storage configuration file is unavailable or invalid.";return src;}
            src.ok=true;src.storage=cfg;return src;
        }
        if(m==3){
            if(cfg.empty()||!fs::is_regular_file(fs::path(cfg),ec)||ec){src.reason=L"Set up WPS 365 in Account before mounting a drive.";return src;}
            if(!folderOk){src.reason=L"Choose an existing CloudSync folder in Account before mounting a drive.";return src;}
            src.ok=true;src.storage=cfg;src.root=folder;src.state=index;src.label=ui::tr(L"WPS 365 synced folder")+L" · "+folder;return src;
        }
        if(!folderOk){src.reason=L"Choose an existing CloudSync folder in Account before mounting a drive.";return src;}
        src.ok=true;src.local=true;src.root=folder;
        src.label=(m==2?ui::tr(L"Restic workspace folder (local files)"):ui::tr(L"Synced folder"))+L" · "+folder;
        return src;
    }
    std::wstring build_mount_arguments(std::wstring const& point,MountSource const& src,std::wstring const& cacheSize,std::wstring const& cacheDir) const{
        std::wstring args=L"mount --background --json";
        if(src.local)args+=L" "+quote(L"local:"+src.root);
        else{
            args+=L" --storage "+quote(src.storage);
            if(!src.root.empty())args+=L" --root "+quote(src.root);
            if(!src.state.empty())args+=L" --state "+quote(src.state);
        }
        args+=L" "+quote(point);
        args+=L" --volname CloudSync";
        // WinFsp network drives require a drive letter. Folder mount points
        // use a local junction instead (--network-mode=false).
        args+=L" --network-mode="+(effective_network_mode(point)?std::wstring(L"true"):std::wstring(L"false"));
        args+=L" --vfs-cache-mode ";args+=mount_cache_mode_key(mountCacheMode?mountCacheMode.SelectedIndex():0);
        if(!cacheSize.empty()&&!same_text_ci(cacheSize,L"auto"))args+=L" --vfs-cache-max-size "+quote(cacheSize);
        if(!cacheDir.empty())args+=L" --vfs-cache-dir "+quote(cacheDir);
        if(mountReadOnly&&mountReadOnly.IsOn())args+=L" --read-only";
        return args;
    }
    bool effective_network_mode(std::wstring const& point) const{
        return is_drive_root_point(normalize_mount_point(point))&&mountNetwork&&mountNetwork.IsOn();
    }
    std::optional<std::wstring> selected_unmount_point() const{
        if(!mountStatusAvailable||mountStatusBusy||!mountPoint)return {};
        auto wanted=normalize_mount_point(std::wstring(mountPoint.Text()));
        if(wanted.empty())return {};
        std::optional<std::wstring> resolved;
        for(auto const& mount:mountList){
            auto point=normalize_mount_point(mount.mountpoint);
            if(!point.empty()&&same_text_ci(point,wanted)){
                if(resolved)return {}; // Ambiguous snapshot: never choose the first item.
                resolved=std::move(point);
            }
        }
        return resolved;
    }
    void update_mount_controls(){
        if(!mountStatusText)return;
        auto src=mount_source();auto busy=mountBusy||mountStatusBusy;
        std::wstring status,detail;
        if(mountBusy){status=ui::tr(L"Mounting the Cloud drive…");detail=ui::tr(L"This can take a moment while the drive is prepared.");}
        else if(!mountStatusAvailable){
            if(mountStatusError.empty())status=ui::tr(L"Checking drive status…");
            else{status=ui::tr(L"Cloud drive status unavailable");detail=ui::tr(L"Check that the CloudSync core supports virtual drives, then refresh drive status.")+L" "+capped_text(mountStatusError,300);}
        }else if(mountList.empty()){
            status=ui::tr(L"Not mounted");
            detail=ui::tr(L"No CloudSync drive is mounted. Mount a drive to browse CloudSync storage in File Explorer.");
            if(!staleMountList.empty())detail+=L" "+ui::tr(L"A previous drive is no longer running and was ignored.");
        }else{
            status=ui::tr(L"Mounted")+L": ";
            for(size_t i=0;i<mountList.size();++i){if(i)status+=L" · ";status+=mountList[i].mountpoint+L" ("+mounted_drive_type_label(mountList[i])+L")";}
            for(auto const& mount:mountList){
                if(!detail.empty())detail+=L"\n";
                detail+=mount.mountpoint+L" · "+ui::tr(L"cache ")+(mount.cacheMode.empty()?L"auto":mount.cacheMode);
                if(!mount.cacheMaxSize.empty()&&mount.cacheMaxSize!=L"0")detail+=L" / "+mount.cacheMaxSize;
                if(mount.readOnly)detail+=L" · "+ui::tr(L"read-only");
                if(!mount.backend.empty())detail+=L" · "+mount.backend;
                if(!mount.error.empty())detail+=L" · "+capped_text(mount.error,160);
            }
        }
        mountStatusText.Text(hstring(status));
        bool statusError=mountStatusError.size()>0&&!mountStatusAvailable&&!mountBusy;
        if(statusError)mountStatusText.Foreground(critical_brush(settings_theme()));else mountStatusText.ClearValue(TextBlock::ForegroundProperty());
        Automation::AutomationProperties::SetLiveSetting(mountStatusText,Automation::Peers::AutomationLiveSetting::Polite);
        mountStatusDetail.Text(hstring(detail));mountStatusDetail.Visibility(detail.empty()?Visibility::Collapsed:Visibility::Visible);
        if(mountSourceText){
            mountSourceText.Text(hstring(ui::tr(L"Mount source: ")+(src.ok?src.label:ui::tr(src.reason))));
            mountSourceText.Opacity(src.ok?.72:.95);
        }
        mountProgress.IsActive(busy);mountProgress.Visibility(busy?Visibility::Visible:Visibility::Collapsed);
        if(mountButton)mountButton.IsEnabled(!busy&&src.ok);
        if(unmountButton)unmountButton.IsEnabled(!busy&&selected_unmount_point().has_value());
        if(mountRefreshButton)mountRefreshButton.IsEnabled(!busy);
        if(mountNextLetter)mountNextLetter.IsEnabled(!busy);
    }
    winrt::fire_and_forget refresh_mount_status(bool announce=false){
        if(freshRecoveryBusy||mountStatusBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        mountStatusBusy=true;update_mount_controls();
        MountSnapshot snapshot;std::string output;std::wstring error;
        co_await winrt::resume_background();
        bool ipc=desktop_ipc::mount_status(snapshot);
        if(!ipc){
            desktop_ipc::record_fallback();
            try{output=run_agent(L"mount-status --json");}catch(std::exception const& e){error=widen_text(e.what());}
        }
        co_await ui;mountStatusBusy=false;
        if(!ipc){
            if(error.empty()){
                snapshot=parse_mount_status(output);
            }else{
                snapshot=MountSnapshot{};std::wstring parsedError=error;
                try{auto parsed=Windows::Data::Json::JsonObject::Parse(hstring(error));auto field=json_string(parsed,L"error");if(!field.empty())parsedError=field;}catch(...){}
                snapshot.error=capped_text(parsedError,400);
            }
        }
        if(snapshot.available){mountStatusAvailable=true;mountStatusError.clear();mountList=std::move(snapshot.mounts);staleMountList=std::move(snapshot.stale);}
        else{mountStatusAvailable=false;mountList.clear();staleMountList.clear();mountStatusError=snapshot.error.empty()?ui::tr(L"The drive status response was not recognized."):capped_text(snapshot.error,400);}
        nextMountPoll=unix_time()+((settingsVisible||panelVisible)?(mountStatusAvailable?5:10):15);
        update_mount_controls();
        if(announce)trace(std::string("mount status: ")+(mountStatusAvailable?"available":"error")+" count="+std::to_string(mountList.size()));
    }
    winrt::fire_and_forget mount_drive(){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);co_return;}
        try{if(workspaceRetireBusy||workspaceRetirementUncertain||workspaceRetiredConfirmed||profile_retired_marker(profileId)||profile_retirement_pending(profileId))co_return;}catch(...){settings_message(L"Cannot confirm workspace retirement status",2);co_return;}
        if(!read_checked_profile_mode()){settings_message(unsupported_profile_mode_message(),2);co_return;}
        if(mountBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        std::wstring point,error,args;std::string output;bool ok=false;
        auto src=mount_source();
        try{
            if(!src.ok)throw std::runtime_error(narrow_text(src.reason));
            point=normalize_mount_point(std::wstring(mountPoint.Text()));mountPoint.Text(hstring(point));
            if(point.empty())throw std::runtime_error("Choose a drive letter or folder for the Cloud drive.");
            auto cacheSize=trim_copy(std::wstring(mountCacheSize.Text()));
            if(!valid_cache_size(cacheSize))throw std::runtime_error("Enter a cache size such as 10G, 500M or Auto.");
            auto cacheDir=trim_copy(std::wstring(mountCacheDir.Text()));
            if(!cacheDir.empty()&&!fs::path(cacheDir).is_absolute())throw std::runtime_error("Choose an absolute folder for the cache, or leave it empty for Automatic.");
            if(is_drive_root_point(point)){
                for(auto const& mount:mountList)if(same_text_ci(normalize_mount_point(mount.mountpoint),point))throw std::runtime_error(narrow_text(L"This drive letter already has a CloudSync drive. Choose another drive letter."));
                if(GetDriveTypeW((point+L"\\").c_str())!=DRIVE_NO_ROOT_DIR)throw std::runtime_error(narrow_text(L"Drive letter is already in use. Choose a free drive letter."));
            }else{
                std::error_code ec;
                auto parent=fs::path(point).parent_path();
                if(!fs::path(point).is_absolute()||fs::exists(fs::path(point),ec)||ec||parent.empty()||!fs::is_directory(parent,ec)||ec)
                    throw std::runtime_error("Choose a not-yet-existing folder for the mount point, or use a drive letter such as R:.");
            }
            args=build_mount_arguments(point,src,cacheSize,cacheDir);
        }catch(std::exception const& e){error=widen_text(e.what());}
        if(error.empty()){
            mountBusy=true;mountStatusError.clear();update_mount_controls();
            // Read XAML state on the UI thread; the coroutine resumes on a
            // thread-pool thread after resume_background.
            std::wstring environmentStorage=(mode()==1||mode()==3)?std::wstring(storageConfig.Text()):L"";
            settings_message(ui::tr(L"Mounting the Cloud drive at ")+point+L"…",0);trace("mount: start "+to_string(hstring(point)));
            co_await winrt::resume_background();
            try{require_known_profile_mode();output=run_agent(args,L"",environmentStorage);ok=true;}catch(hresult_error const& e){error=std::wstring(e.message());}catch(std::exception const& e){error=widen_text(e.what());}
            co_await ui;mountBusy=false;
        }
        if(error.empty()&&ok){
            try{auto parsed=Windows::Data::Json::JsonObject::Parse(to_hstring(output));if(parsed.HasKey(L"ok")&&!json_bool(parsed,L"ok",true)){error=json_string(parsed,L"error");if(error.empty())error=ui::tr(L"The mount helper reported a failure.");}}catch(...){}
        }
        if(!error.empty()){
            // run_agent reports a failed CLI as the captured stdout in
            // `error`; successful output is in `output`. Parse whichever holds
            // the mount helper's JSON so the real backend reason is shown.
            std::string raw=!error.empty()?narrow_text(error):output;
            try{auto parsed=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));auto field=json_string(parsed,L"error");if(!field.empty())error=field;}catch(...){}
            error=capped_text(error,500);mountStatusError=error;
            settings_message(ui::tr(L"Could not mount the Cloud drive: ")+error,2);trace("mount: failed "+to_string(hstring(error)));
        }else{
            save_setting(L"MountPoint",point);save_mount_owner(point,profileId);
            settings_message(ui::tr(L"Cloud drive mounted at ")+point+L" · "+(effective_network_mode(point)?ui::tr(L"Network drive"):ui::tr(L"Local disk")),1);
            trace("mount: ready "+to_string(hstring(point)));
        }
        nextMountPoll=0;refresh_mount_status();
    }
    winrt::fire_and_forget unmount_drive(){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);co_return;}
        if(mountBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        if(mountList.empty()){settings_message(L"No mounted CloudSync drive was found. Refresh the drive status and try again.",2);co_return;}
        auto selected=selected_unmount_point();
        if(!selected){settings_message(L"Enter the exact mounted CloudSync drive shown above, then refresh if needed. No drive was unmounted.",2);co_return;}
        auto point=*selected;
        mountBusy=true;update_mount_controls();settings_message(ui::tr(L"Unmounting ")+point+L"…",0);trace("unmount: start "+to_string(hstring(point)));
        std::string output,error;
        co_await winrt::resume_background();
        try{output=run_agent(L"unmount "+quote(point)+L" --json");}catch(std::exception const& e){error=e.what();}
        co_await ui;mountBusy=false;
        std::wstring detail=widen_text(error);
        if(detail.empty()){
            try{auto parsed=Windows::Data::Json::JsonObject::Parse(to_hstring(output));if(parsed.HasKey(L"ok")&&!json_bool(parsed,L"ok",true)){detail=json_string(parsed,L"error");if(detail.empty())detail=ui::tr(L"The unmount helper reported a failure.");}}catch(...){}
        }else{
            try{auto parsed=Windows::Data::Json::JsonObject::Parse(to_hstring(error));auto field=json_string(parsed,L"error");if(!field.empty())detail=field;}catch(...){}
        }
        if(!detail.empty()){detail=capped_text(detail,400);settings_message(ui::tr(L"Could not unmount the Cloud drive: ")+detail,2);trace("unmount: failed "+to_string(hstring(detail)));}
        else{clear_mount_owner(point);settings_message(ui::tr(L"Cloud drive unmounted")+L" · "+point,1);trace("unmount: done "+to_string(hstring(point)));}
        nextMountPoll=0;refresh_mount_status();
    }
    UIElement make_mount_card(){
        auto body=StackPanel();body.Spacing(10);
        auto top=Grid();top.ColumnSpacing(10);col_def(top,GridUnitType::Star);col_def(top,GridUnitType::Auto);
        auto labels=StackPanel();labels.Spacing(3);
        mountStatusText=text(L"Checking drive status…",15,true);labels.Children().Append(mountStatusText);
        mountStatusDetail=subdued(L"",12);mountStatusDetail.TextWrapping(TextWrapping::Wrap);labels.Children().Append(mountStatusDetail);
        top.Children().Append(labels);
        auto right=StackPanel();right.Orientation(Orientation::Horizontal);right.Spacing(4);right.VerticalAlignment(VerticalAlignment::Top);
        mountProgress=ProgressRing();mountProgress.Width(18);mountProgress.Height(18);mountProgress.IsActive(false);mountProgress.Visibility(Visibility::Collapsed);mountProgress.VerticalAlignment(VerticalAlignment::Center);right.Children().Append(mountProgress);
        mountRefreshButton=icon_button(L"Refresh drive status",L"\uE72C");Automation::AutomationProperties::SetAutomationId(mountRefreshButton,hstring(L"MountRefresh"));right.Children().Append(mountRefreshButton);Grid::SetColumn(right,1);top.Children().Append(right);
        mountRefreshButton.Click([this](auto&&,auto&&){nextMountPoll=0;refresh_mount_status(true);});
        body.Children().Append(top);
        mountSourceText=subdued(L"",12);mountSourceText.TextWrapping(TextWrapping::Wrap);body.Children().Append(mountSourceText);
        body.Children().Append(separator());
        mountPoint=TextBox();mountPoint.Header(box_value(ui::htr(L"Drive letter or mount folder")));mountPoint.PlaceholderText(ui::htr(L"R: or C:\\CloudSyncDrive"));
        Automation::AutomationProperties::SetAutomationId(mountPoint,hstring(L"MountPoint"));
        auto initialPoint=load_setting(L"MountPoint",next_free_drive_letter());if(initialPoint.empty())initialPoint=next_free_drive_letter();mountPoint.Text(hstring(initialPoint));
        mountPoint.TextChanged([this](auto&&,auto&&){update_mount_controls();});
        auto pointRow=Grid();pointRow.ColumnSpacing(8);col_def(pointRow,GridUnitType::Star);col_def(pointRow,GridUnitType::Auto);col_def(pointRow,GridUnitType::Auto);
        pointRow.Children().Append(mountPoint);
        mountNextLetter=button(L"Next free letter");mountNextLetter.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(mountNextLetter,1);pointRow.Children().Append(mountNextLetter);
        auto browsePoint=button(L"Choose parent folder…");browsePoint.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(browsePoint,2);pointRow.Children().Append(browsePoint);
        browsePoint.Click([this](auto&&,auto&&){safe([this]{browse(mountPoint);});});
        mountNextLetter.Click([this](auto&&,auto&&){safe([this]{auto next=next_free_drive_letter();if(next.empty())throw std::runtime_error("No free drive letter is available. Enter a not-yet-existing mount folder with an existing parent.");mountPoint.Text(hstring(next));});});
        body.Children().Append(pointRow);
        body.Children().Append(subdued(L"Use a free drive letter such as R: (recommended) for a network drive, or a not-yet-existing folder path for a local WinFsp junction. After choosing its parent folder, append the new folder name yourself. Network drives appear in File Explorer under This PC.",12));
        mountNetwork=toggle(L"Mount as a network drive (recommended)",load_setting(L"MountNetwork",L"1")==L"1");Automation::AutomationProperties::SetAutomationId(mountNetwork,hstring(L"MountNetworkMode"));mountNetwork.Toggled([this](auto&&,auto&&){update_mount_controls();});body.Children().Append(mountNetwork);
        mountCacheMode=ComboBox();mountCacheMode.Header(box_value(ui::htr(L"Cache mode")));mountCacheMode.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(mountCacheMode,hstring(L"MountCacheMode"));
        for(auto name:{L"Auto — tuned per backend (recommended)",L"Off",L"Minimal",L"Writes",L"Full"})mountCacheMode.Items().Append(box_value(ui::htr(name)));
        mountCacheMode.SelectedIndex(std::clamp(mount_cache_mode_index(load_setting(L"MountCacheMode",L"auto")),0,4));body.Children().Append(mountCacheMode);
        mountCacheSize=TextBox();mountCacheSize.Header(box_value(ui::htr(L"Cache size limit")));mountCacheSize.PlaceholderText(ui::htr(L"Auto (backend-tuned)"));mountCacheSize.Text(hstring(load_setting(L"MountCacheSize")));Automation::AutomationProperties::SetAutomationId(mountCacheSize,hstring(L"MountCacheSize"));body.Children().Append(mountCacheSize);
        mountCacheDir=TextBox();mountCacheDir.Header(box_value(ui::htr(L"Cache folder (optional)")));mountCacheDir.PlaceholderText(ui::htr(L"Automatic (%LOCALAPPDATA%\\CloudSync\\mount-cache)"));mountCacheDir.Text(hstring(load_setting(L"MountCacheDir")));Automation::AutomationProperties::SetAutomationId(mountCacheDir,hstring(L"MountCacheDir"));
        auto cacheFolderRow=Grid();cacheFolderRow.ColumnSpacing(8);col_def(cacheFolderRow,GridUnitType::Star);col_def(cacheFolderRow,GridUnitType::Auto);
        cacheFolderRow.Children().Append(mountCacheDir);
        auto cacheFolderBrowse=button(L"Browse…");cacheFolderBrowse.VerticalAlignment(VerticalAlignment::Bottom);
        Automation::AutomationProperties::SetName(cacheFolderBrowse,hstring(ui::tr(L"Browse ")+ui::tr(L"Cache folder (optional)")));
        Automation::AutomationProperties::SetAutomationId(cacheFolderBrowse,hstring(L"MountCacheBrowse"));
        cacheFolderBrowse.Click([this](auto&&,auto&&){safe([this]{browse(mountCacheDir);});});
        Grid::SetColumn(cacheFolderBrowse,1);cacheFolderRow.Children().Append(cacheFolderBrowse);body.Children().Append(cacheFolderRow);
        mountReadOnly=toggle(L"Mount as read-only",load_setting(L"MountReadOnly",L"0")==L"1");Automation::AutomationProperties::SetAutomationId(mountReadOnly,hstring(L"MountReadOnly"));body.Children().Append(mountReadOnly);
        auto actions=Grid();actions.ColumnSpacing(8);col_def(actions,GridUnitType::Star);col_def(actions,GridUnitType::Star);
        mountButton=button(L"Mount cloud drive");Automation::AutomationProperties::SetAutomationId(mountButton,hstring(L"MountDrive"));mountButton.Background(brush(23,110,199));mountButton.Foreground(brush(255,255,255));mountButton.HorizontalAlignment(HorizontalAlignment::Stretch);
        unmountButton=button(L"Unmount drive");Automation::AutomationProperties::SetAutomationId(unmountButton,hstring(L"UnmountDrive"));unmountButton.HorizontalAlignment(HorizontalAlignment::Stretch);Grid::SetColumn(unmountButton,1);
        mountButton.Click([this](auto&&,auto&&){mount_drive();});unmountButton.Click([this](auto&&,auto&&){unmount_drive();});
        actions.Children().Append(mountButton);actions.Children().Append(unmountButton);body.Children().Append(actions);
        body.Children().Append(subdued(L"Cloud drives use WinFsp. Mounting does not change synchronization settings. To unmount, enter an exact currently mounted CloudSync drive in the box above. No other drive is selected automatically.",12));
        mountCard=setting_card(L"Cloud drive",L"Mount CloudSync storage as a virtual drive in File Explorer. Network drive is the default; cache settings follow the backend automatically unless you override them.",body);
        update_mount_controls();
        return mountCard;
    }
    struct WpsFormData{
        std::wstring cookie;
        std::vector<std::wstring> folders;
        std::wstring root,state;
        unsigned interval=0;
        bool foldersScope=false,deleteBoth=true,cloudFiles=false,enableRapidUpload=true;
        std::wstring conflictPolicy=L"copy";
    };
    static bool wps_busy(std::shared_ptr<wps_ui::WpsSetup> const& s){
        return s&&(s->verifying||s->testing||s->saving||!s->expandingKey.empty());
    }
    // Depth of a loaded folder in the expanded tree (spaces are depth 0). A
    // scoped child listing reports a depth relative to the requested parent, so
    // indentation is always derived from the parent links instead of JSON depth.
    int wps_folder_depth(std::shared_ptr<wps_ui::WpsSetup> const& s,std::wstring const& key) const{
        if(!s)return 0;
        int depth=0;auto current=key;std::set<std::wstring> seen;
        while(seen.insert(current).second){
            auto found=s->nodes.find(current);if(found==s->nodes.end()||found->second.is_space())break;
            ++depth;
            if(found->second.parent_id==0)break;
            auto parent=wps_ui::folder_key(found->second.group_id,found->second.parent_id);
            if(parent==current)break;
            current=parent;
        }
        return depth;
    }
    // Recompute the effective WPS folders from every loaded node (not only the
    // currently visible rows), so collapsing a parent or leaving a saved child
    // unloaded never drops a saved selection. A selected ancestor covers all of
    // its descendants, loaded or not.
    std::vector<std::wstring> effective_wps_folders(std::shared_ptr<wps_ui::WpsSetup> const& s) const{
        std::vector<std::wstring> result;if(!s)return result;
        std::set<std::wstring> selected(s->selectedKeys.begin(),s->selectedKeys.end()),effective,loaded;
        std::function<void(std::wstring const&,bool)> visit=[&](std::wstring const& key,bool covered){
            auto found=s->nodes.find(key);if(found==s->nodes.end()||!loaded.insert(key).second)return;
            bool self=selected.contains(key);
            if(self&&!covered){effective.insert(key);result.push_back(key);}
            if(auto children=s->childKeys.find(key);children!=s->childKeys.end())
                for(auto const& child:children->second)visit(child,covered||self);
        };
        for(auto const& root:s->rootKeys)visit(root,false);
        // Keep a previously saved selection whose folder has not been loaded
        // yet, unless a selected space root already covers everything in its group.
        for(auto const& key:s->selectedKeys){
            if(loaded.contains(key))continue;
            bool covered=false;
            for(auto const& root:s->rootKeys){
                auto found=s->nodes.find(root);
                if(found!=s->nodes.end()&&found->second.is_space()&&effective.contains(root)&&
                    std::to_wstring(found->second.group_id)==key.substr(0,key.find(L':'))){covered=true;break;}
            }
            if(!covered)result.push_back(key);
        }
        return result;
    }
    std::wstring wps_form_problem(std::shared_ptr<wps_ui::WpsSetup> const& s,WpsFormData& data,bool for_save) const{
        try{data.cookie=wps_ui::normalize_cookie(std::wstring(s->cookie.Password()));}
        catch(std::exception const& e){return std::wstring(to_hstring(e.what()));}
        data.foldersScope=toggle_checked(s->scopeFolders);
        bool tree_current=s->treeLoaded&&!s->verifiedCookie.empty()&&s->verifiedCookie==data.cookie;
        if(for_save&&!tree_current)return L"Select Verify & load WPS folders to confirm your WPS sign-in before saving.";
        if(data.foldersScope){
            if(!tree_current)return L"Select Verify & load WPS folders to choose folders and teams.";
            data.folders=effective_wps_folders(s);
            if(data.folders.empty())return L"Choose at least one folder or team space, or switch to Entire WPS drive.";
        }
        data.root=wps_ui::trim_copy(std::wstring(s->root.Text()));
        data.state=wps_ui::trim_copy(std::wstring(s->state.Text()));
        if(s->savedDeletion&&s->savedDeletion->unsupported)return wps_ui::legacy_deletion_hold;
        if(s->rapidUploadUnsupported||!s->rapidUpload||!s->rapidUpload.IsChecked())return ui::chinese()?L"已保存的秒传设置无法识别，请保留原配置并复核。":L"The saved rapid-upload setting is unsupported. Review the original configuration without changing it.";
        data.enableRapidUpload=s->rapidUpload.IsChecked().Value();
        data.deleteBoth=s->deleteBoth.IsOn();
        data.cloudFiles=s->cloudFiles.IsOn()&&s->cloudAvailable;
        data.conflictPolicy=(s->conflictCopies&&s->conflictCopies.IsOn())?L"copy":L"latest";
        if(for_save){
            setup_ui::Values folderValues;folderValues.local_folder=data.root;folderValues.state_folder=data.state;
            if(auto problem=setup_ui::folder_problem(folderValues);!problem.empty())return problem;
            if(data.cloudFiles&&s->existingConfigPath.empty()){
                auto filesystem=volume_filesystem(data.root);
                data.cloudFiles=fresh_wps_local_ntfs(data.root,filesystem)&&wps_cloud_filter_supported();
            }
            data.interval=parse_interval(std::wstring(s->interval.Text()),10,3600,L"Enter a WPS 365 polling interval from 10 to 3600 seconds.");
        }
        return {};
    }
    std::optional<std::wstring> wps_write_test_target(std::shared_ptr<wps_ui::WpsSetup> const& s,WpsFormData const& data) const{
        if(!s||s->selectedKeys.size()!=1||data.folders.size()!=1)return std::nullopt;
        auto const& selected=s->selectedKeys.front();
        auto found=s->nodes.find(selected);
        if(found==s->nodes.end())return std::nullopt;
        auto const& node=found->second;
        if(!wps_test_target::qualified(data.foldersScope,s->treeLoaded&&!s->verifiedCookie.empty()&&s->verifiedCookie==data.cookie,
            s->inspect.truncated,s->missingSaved,s->selectedKeys.size(),data.folders.size(),
            selected==data.folders.front()&&selected==wps_ui::folder_key(node),
            node.kind==L"folder",node.group_id,node.file_id,node.path))return std::nullopt;
        return node.path+(ui::chinese()?L"（空间 ID ":L" (space ID ")+std::to_wstring(node.group_id)+
            (ui::chinese()?L"，文件夹 ID ":L", folder ID ")+std::to_wstring(node.file_id)+(ui::chinese()?L"）":L")");
    }
    void set_wps_status(std::shared_ptr<wps_ui::WpsSetup> const& s,std::wstring const& message,int kind=0){
        if(!s||!s->status)return;
        s->statusKind=kind;
        auto theme=s->dialog?s->dialog.RequestedTheme():settings_theme();
        auto shown=ui::tr(message);s->status.Text(hstring(kind==2?capped_text(shown):shown));
        s->status.Opacity(kind==0?.72:1.0);
        if(kind==2)s->status.Foreground(critical_brush(theme));
        else if(kind==1)s->status.Foreground(success_brush(theme));
        else s->status.ClearValue(TextBlock::ForegroundProperty());
        Automation::AutomationProperties::SetLiveSetting(s->status,kind==2?Automation::Peers::AutomationLiveSetting::Assertive:Automation::Peers::AutomationLiveSetting::Polite);
    }
    void refresh_wps_controls(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        bool busy=wps_busy(s),idle=!busy&&!s->closed;
        if(s->progress){s->progress.IsActive(busy);s->progress.Visibility(busy?Visibility::Visible:Visibility::Collapsed);}
        if(s->dialog){s->dialog.IsPrimaryButtonEnabled(idle);s->dialog.IsSecondaryButtonEnabled(idle);}
        for(auto button:{s->openSignIn,s->paste,s->webSignIn,s->verify,s->test,s->defaultIndex})if(button)button.IsEnabled(idle);
        if(s->webSignIn)s->webSignIn.IsEnabled(idle&&!wpsLoginOpen);
        if(s->cookie)s->cookie.IsEnabled(idle);
        if(s->scopeDrive)s->scopeDrive.IsEnabled(idle);
        if(s->scopeFolders)s->scopeFolders.IsEnabled(idle);
        if(s->root)s->root.IsEnabled(idle);
        if(s->state)s->state.IsEnabled(idle);
        if(s->interval)s->interval.IsEnabled(idle);
        if(s->deleteBoth)s->deleteBoth.IsEnabled(idle&&(!s->savedDeletion||!s->savedDeletion->unsupported));if(s->rapidUpload)s->rapidUpload.IsEnabled(idle&&!s->rapidUploadUnsupported);
        if(s->deleteBothOff){
            bool available=s->savedDeletion&&s->deleteBoth&&s->savedDeletion->explicit_off_available(s->deleteChanged,s->deleteBoth.IsOn());
            s->deleteBothOff.Visibility(available?Visibility::Visible:Visibility::Collapsed);
            s->deleteBothOff.IsEnabled(idle&&available);
        }
        if(s->cloudFiles)s->cloudFiles.IsEnabled(idle&&s->cloudAvailable);
        if(s->conflictCopies)s->conflictCopies.IsEnabled(idle);
        for(auto& row:s->rows){
            if(row.check)row.check.IsEnabled(idle&&s->scopeFolders&&toggle_checked(s->scopeFolders));
            if(row.expand)row.expand.IsEnabled(idle&&row.depth<static_cast<int>(wps_ui::max_inspect_depth));
        }
    }
    void update_wps_cloud_availability(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s||!s->cloudFiles||folder_path_has_line_break(s->root.Text()))return;
        bool supported=wps_cloud_filter_supported();
        auto filesystem=volume_filesystem(wps_ui::trim_copy(std::wstring(s->root.Text())));
        auto selected=wps_ui::trim_copy(std::wstring(s->root.Text()));
        bool unknownVolume=filesystem.empty();
        bool fresh=s->existingConfigPath.empty();
        bool ntfs=fresh?fresh_wps_local_ntfs(selected,filesystem):(unknownVolume||_wcsicmp(filesystem.c_str(),L"NTFS")==0);
        bool available=supported&&ntfs;
        s->cloudAvailable=available;
        s->suppressCloud=true;
        s->cloudFiles.IsOn(available?s->cloudPreferred:false);
        s->suppressCloud=false;
        s->cloudFiles.IsEnabled(!wps_busy(s)&&!s->closed&&available);
        if(s->cloudNote){
            auto theme=s->dialog?s->dialog.RequestedTheme():settings_theme();
            std::wstring note;
            if(!supported)note=ui::tr(L"Files On-Demand requires NTFS and the Windows Cloud Filter driver (cldflt), which is unavailable on this PC. Files will download normally; this option is disabled.");
            else if(unknownVolume&&!ntfs)note=ui::tr(L"Choose an existing local folder for your files.");
            else if(!ntfs&&_wcsicmp(filesystem.c_str(),L"NTFS")==0)note=ui::tr(L"Unavailable on this PC (requires NTFS and Windows Cloud Filter) — files download normally.");
            else if(!ntfs)note=ui::tr(L"Files On-Demand requires an NTFS local folder. The selected folder is on ")+filesystem+ui::tr(L"; files will download normally and this option is disabled for this folder.");
            else note=ui::tr(L"Files On-Demand requires an NTFS local folder and the Windows Cloud Filter driver (cldflt). Online-only files may hydrate when you open them; files you create or edit locally remain ordinary files unless WPS sync marks them as placeholders. If Cloud Filter cannot be used for this folder, CloudSync falls back to downloading files normally.");
            s->cloudNote.Text(hstring(note));s->cloudNote.Opacity(available?.72:1.0);
            if(available)s->cloudNote.ClearValue(TextBlock::ForegroundProperty());
            else s->cloudNote.Foreground(warning_brush(theme));
        }
    }
    void update_wps_scope(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        bool folders=s->scopeFolders&&toggle_checked(s->scopeFolders);
        if(s->folderScroll)s->folderScroll.Visibility(folders&&s->treeLoaded?Visibility::Visible:Visibility::Collapsed);
        if(s->folderHint){
            std::wstring hint;
            if(!folders)hint=ui::tr(L"All private and team spaces in your WPS 365 account are synchronized.");
            else if(!s->treeLoaded)hint=ui::tr(L"Select Verify & load WPS folders to choose teams and folders.");
            else if(s->inspect.truncated)hint=ui::tr(L"The folder list reached the 2,000-item limit. Do not broaden your sync scope. If you cannot verify it, cancel without saving.");
            else if(s->missingSaved==0)hint=ui::tr(L"Checkboxes show direct selections. A selected parent includes every descendant, even if a child is unchecked. Expand a folder to inspect its subfolders.");
            if(folders&&s->treeLoaded&&s->missingSaved>0){
                if(!hint.empty())hint+=L"\n";
                hint+=std::to_wstring(s->missingSaved)+ui::tr(L" previously saved selection(s) are not shown. Loading folders does not change your saved scope.");
            }
            s->folderHint.Text(hstring(hint));
        }
        refresh_wps_controls(s);
    }
    void reset_wps_tree(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        ++s->treeGeneration;
        s->nodes.clear();s->childKeys.clear();s->rootKeys.clear();
        s->expandedKeys.clear();s->loadedKeys.clear();s->loadErrors.clear();s->expandingKey.clear();
    }
    // Index a full or shallow `inspect` response into the lazy tree. Spaces and
    // any parent whose children are already present (a legacy full response)
    // count as loaded, so expanding them shows cached children without a fetch.
    void seed_wps_tree(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        s->nodes.clear();s->childKeys.clear();s->rootKeys.clear();
        for(auto const& folder:s->inspect.folders)s->nodes[wps_ui::folder_key(folder)]=folder;
        for(auto const& folder:s->inspect.folders){
            auto key=wps_ui::folder_key(folder);
            if(folder.is_space()){s->rootKeys.push_back(key);s->loadedKeys.insert(key);s->expandedKeys.insert(key);continue;}
            auto parent=wps_ui::folder_key(folder.group_id,folder.parent_id);
            if(parent==key||!s->nodes.contains(parent)){s->rootKeys.push_back(key);continue;}
            auto& children=s->childKeys[parent];
            if(std::find(children.begin(),children.end(),key)==children.end())children.push_back(key);
            s->loadedKeys.insert(parent);
        }
    }
    void clear_wps_rows(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        if(s->folderPanel)s->folderPanel.Children().Clear();
        s->rows.clear();
        reset_wps_tree(s);
    }
    void build_wps_rows(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        if(s->folderPanel)s->folderPanel.Children().Clear();
        s->rows.clear();
        if(s->nodes.empty()&&!s->inspect.folders.empty())seed_wps_tree(s);
        s->missingSaved=0;
        // A lazy tree only counts selections missing once they are absent from
        // every loaded node; expanding a folder lowers the count as saved rows
        // appear (including rows inside a collapsed subtree).
        for(auto const& key:s->selectedKeys)if(!s->nodes.contains(key))++s->missingSaved;
        auto theme=s->dialog?s->dialog.RequestedTheme():settings_theme();
        auto add_hint=[&](int depth,std::wstring const& message,bool warning,bool live){
            auto t=raw_text(hstring(message),12);t.Opacity(warning?1.0:.72);t.MaxWidth(480);t.TextWrapping(TextWrapping::Wrap);
            if(warning)t.Foreground(critical_brush(theme));
            if(live)Automation::AutomationProperties::SetLiveSetting(t,Automation::Peers::AutomationLiveSetting::Polite);
            t.Margin({std::min(120.0,static_cast<double>(depth)*18.0+34.0),0,0,2});
            s->folderPanel.Children().Append(t);
        };
        auto append=[&](std::wstring const& key,int parentIndex,int depth,auto&& append_ref)->void{
            auto found=s->nodes.find(key);if(found==s->nodes.end())return;
            auto const folder=found->second;
            bool expanded=s->expandedKeys.contains(key),loading=s->expandingKey==key,loaded=s->loadedKeys.contains(key);
            bool atLimit=depth>=static_cast<int>(wps_ui::max_inspect_depth);
            auto toggleLabel=loading?(ui::tr(L"Loading subfolders of ")+folder.path):((expanded?ui::tr(L"Collapse subfolders of "):ui::tr(L"Expand subfolders of "))+folder.path);
            auto toggle=icon_button(hstring(toggleLabel),hstring(expanded||loading?L"\uE70D":L"\uE76C"));
            toggle.Width(32);toggle.Height(30);toggle.MinWidth(0);toggle.Padding({0,0,0,0});
            toggle.HorizontalContentAlignment(HorizontalAlignment::Center);toggle.VerticalContentAlignment(VerticalAlignment::Center);
            toggle.IsEnabled(!wps_busy(s)&&!atLimit);
            Automation::AutomationProperties::SetAutomationId(toggle,hstring(L"WpsFolderExpand-"+key));
            ToolTipService::SetToolTip(toggle,box_value(hstring(atLimit?ui::tr(L"Subfolders beyond the depth limit are not shown. Do not broaden your sync scope."):toggleLabel)));
            auto keyCopy=key;
            toggle.Click([this,s,keyCopy](auto&&,auto&&){wps_toggle_folder(s,keyCopy);});
            auto box=CheckBox();box.MinHeight(30);
            auto label=raw_text(hstring(wps_ui::space_label(folder)),14);label.TextWrapping(TextWrapping::Wrap);label.MaxLines(2);label.TextTrimming(TextTrimming::CharacterEllipsis);label.MaxWidth(500);
            box.Content(label);box.IsChecked(std::find(s->selectedKeys.begin(),s->selectedKeys.end(),key)!=s->selectedKeys.end());
            Automation::AutomationProperties::SetName(box,hstring(ui::tr(L"Sync ")+folder.path));
            ToolTipService::SetToolTip(box,box_value(hstring(folder.path)));
            auto position=s->rows.size();
            auto toggled=[this,s,position](auto const& sender,auto&&){
                if(!s||s->closed||position>=s->rows.size())return;
                auto rowKey=wps_ui::folder_key(s->rows[position].folder);
                auto selected=std::find(s->selectedKeys.begin(),s->selectedKeys.end(),rowKey);
                bool checked=false;
                if(auto control=sender.template as<CheckBox>()){auto state=control.IsChecked();checked=state&&state.Value();}
                if(checked){if(selected==s->selectedKeys.end())s->selectedKeys.push_back(rowKey);}
                else if(selected!=s->selectedKeys.end())s->selectedKeys.erase(selected);
                update_wps_review(s);
            };
            box.Checked(toggled);box.Unchecked(toggled);
            auto line=Grid();line.Margin({std::min(90.0,static_cast<double>(depth)*18.0),0,0,2});line.ColumnSpacing(2);
            col_def(line,GridUnitType::Auto);col_def(line,GridUnitType::Star);
            line.Children().Append(toggle);Grid::SetColumn(box,1);line.Children().Append(box);
            s->folderPanel.Children().Append(line);
            s->rows.push_back({box,toggle,folder,parentIndex,depth,expanded,loaded,loading});
            auto rowIndex=static_cast<int>(s->rows.size())-1;
            if(loading){
                auto hint=Grid();hint.Margin({std::min(120.0,static_cast<double>(depth+1)*18.0+34.0),0,0,3});hint.ColumnSpacing(6);
                col_def(hint,GridUnitType::Auto);col_def(hint,GridUnitType::Star);
                auto spinner=ProgressRing();spinner.Width(14);spinner.Height(14);spinner.IsActive(true);hint.Children().Append(spinner);
                auto message=subdued(L"Loading folders…",12);message.TextWrapping(TextWrapping::Wrap);
                Automation::AutomationProperties::SetLiveSetting(message,Automation::Peers::AutomationLiveSetting::Polite);
                Grid::SetColumn(message,1);hint.Children().Append(message);s->folderPanel.Children().Append(hint);return;
            }
            if(!expanded)return;
            if(auto error=s->loadErrors.find(key);error!=s->loadErrors.end()){
                auto errorPanel=StackPanel();errorPanel.Margin({std::min(120.0,static_cast<double>(depth+1)*18.0+34.0),0,0,3});errorPanel.Spacing(4);
                auto message=raw_text(hstring(ui::tr(L"Could not load subfolders: ")+error->second),12);message.Foreground(critical_brush(theme));message.MaxWidth(480);message.TextWrapping(TextWrapping::Wrap);
                Automation::AutomationProperties::SetLiveSetting(message,Automation::Peers::AutomationLiveSetting::Assertive);errorPanel.Children().Append(message);
                auto retry=button(L"Retry");retry.HorizontalAlignment(HorizontalAlignment::Left);
                Automation::AutomationProperties::SetName(retry,hstring(ui::tr(L"Retry loading subfolders of ")+folder.path));
                auto retryKey=key;retry.Click([this,s,retryKey](auto&&,auto&&){wps_load_children(s,retryKey,true);});
                errorPanel.Children().Append(retry);s->folderPanel.Children().Append(errorPanel);return;
            }
            auto children=s->childKeys.find(key);
            if(children==s->childKeys.end()||children->second.empty()){add_hint(depth+1,ui::tr(L"No subfolders"),false,false);return;}
            for(auto const& child:children->second)append_ref(child,rowIndex,depth+1,append_ref);
        };
        for(auto const& root:s->rootKeys){
            if(!s->nodes.contains(root))continue;
            append(root,-1,wps_folder_depth(s,root),append);
        }
        update_wps_scope(s);
    }
    void update_wps_review(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s||!s->reviewPanel||folder_path_has_line_break(s->root.Text())||folder_path_has_line_break(s->state.Text()))return;
        s->reviewPanel.Children().Clear();
        auto theme=s->dialog?s->dialog.RequestedTheme():settings_theme();
        auto add_row=[&](hstring label,std::wstring value,Brush valueBrush=nullptr,bool translateValue=true){
            auto row=Grid();row.ColumnSpacing(12);row.Padding({0,3,0,3});col_def(row,GridUnitType::Pixel,148);col_def(row,GridUnitType::Star);
            auto left=text(hstring(ui::tr(std::wstring(label))),13,true);left.Opacity(.82);row.Children().Append(left);
            auto right=translateValue?text(hstring(ui::tr(value)),13):raw_text(hstring(value),13);Grid::SetColumn(right,1);if(valueBrush)right.Foreground(valueBrush);row.Children().Append(right);
            s->reviewPanel.Children().Append(row);
        };
        std::wstring cookieState=ui::tr(L"Not entered");
        try{
            auto cookie=wps_ui::normalize_cookie(std::wstring(s->cookie.Password()));
            if(!cookie.empty())cookieState=ui::tr((s->treeLoaded&&s->verifiedCookie==cookie)?L"Verified · saved encrypted with Windows DPAPI":L"Entered · select Verify & load WPS folders");
        }catch(std::exception const& e){cookieState=std::wstring(to_hstring(e.what()));}
        add_row(L"WPS 365 sign-in",cookieState);
        WpsFormData data;auto problem=wps_form_problem(s,data,true);
        // Review the user's visible choices even when validation stopped before
        // populating the form (for example, before sign-in). This is display
        // only: the actual save/test validation above remains authoritative.
        data.foldersScope=toggle_checked(s->scopeFolders);
        data.root=wps_ui::trim_copy(std::wstring(s->root.Text()));
        data.state=wps_ui::trim_copy(std::wstring(s->state.Text()));
        data.deleteBoth=s->deleteBoth.IsOn();
        if(data.foldersScope){
            std::wstring scope=ui::tr(L"Selected folders and teams");
            if(!data.folders.empty()){
                scope+=L" ("+std::to_wstring(data.folders.size())+L")";
                size_t shown=0;for(auto const& key:data.folders){if(shown>=6){scope+=L", …";break;}if(auto node=s->nodes.find(key);node!=s->nodes.end()){scope+=(shown?L"; ":(L" · "))+node->second.path;++shown;}}
            }
            if(data.folders.empty())scope+=ui::chinese()?L" · 尚无已验证的文件夹选择":L" · No verified folder selection yet";
            add_row(L"Scope",scope,data.folders.empty()?warning_brush(theme):nullptr,false);
            if(s->inspect.truncated)add_row(L"Some WPS folders are not shown. If you cannot verify the intended sync scope, cancel without saving.",L"Some folders are not shown due to the listing limit. A selected parent still includes all descendants, including unchecked or unseen folders. Do not broaden your sync scope to cover unseen folders.",warning_brush(theme));
            if(s->missingSaved>0)add_row(L"Saved selections",std::to_wstring(s->missingSaved)+ui::tr(L" selection(s) are not in the loaded folders yet and are kept unchanged."),warning_brush(theme),false);
        }else add_row(L"Scope",ui::tr(L"Entire WPS drive — all accessible private and team spaces"),nullptr,false);
        auto testTarget=wps_write_test_target(s,data);
        add_row(ui::chinese()?L"写入测试目标":L"Write-test target",
            testTarget?*testTarget:(ui::chinese()?L"请选择一个已验证的普通文件夹；全盘、空间根目录、多选或未完整确认的范围不执行写入测试。":L"Select one verified folder. Whole-drive, space roots, multiple or unconfirmed selections cannot be write-tested."),
            testTarget?nullptr:warning_brush(theme),false);
        add_row(L"Local folder",data.root.empty()?ui::tr(L"Not chosen"):data.root,nullptr,false);
        add_row(L"Index directory",data.state.empty()?ui::tr(L"Not chosen"):data.state,nullptr,false);
        add_row(L"Polling interval",wps_ui::trim_copy(std::wstring(s->interval.Text()))+ui::tr(L" seconds (minimum 10)"),nullptr,false);
        bool deletionUnknown=s->savedDeletion&&s->savedDeletion->unsupported;
        bool preserveMixed=s->savedDeletion&&!deletionUnknown&&!s->deleteChanged&&s->savedDeletion->asymmetrical();
        auto deletionReview=cloudsync::wps_deletion_display::review(!deletionUnknown,preserveMixed,
            preserveMixed?s->savedDeletion->remote_enabled().value_or(false):false,
            preserveMixed?s->savedDeletion->local_enabled().value_or(false):false,
            data.deleteBoth,ui::chinese());
        add_row(L"Propagate deletions",deletionReview.text,deletionReview.warning?warning_brush(theme):nullptr,false);
        // Report the visible preference and local eligibility, not an active
        // provider receipt; save validation still checks the actual capability.
        std::wstring cloudReview;
        if(!s->cloudAvailable)cloudReview=data.root.empty()?
            (ui::chinese()?L"尚未选择本地文件夹，无法确认按需文件可用性。":L"Choose a local folder to check Files On-Demand availability."):
            (ui::chinese()?L"当前文件夹的按需文件不可用或尚未确认；此选项已禁用。":L"Files On-Demand is unavailable or unconfirmed for this folder; the option is disabled.");
        else if(s->cloudFiles.IsOn())cloudReview=ui::chinese()?
            L"请求开启 — 实际按需文件提供程序仍需连接后确认。":L"On requested — verify the actual Files On-Demand provider after connection.";
        else cloudReview=ui::chinese()?L"请求关闭 — 正常下载文件。":L"Off requested — download files normally.";
        add_row(L"Files On-Demand",cloudReview,!s->cloudAvailable?warning_brush(theme):nullptr,false);
        auto rapidReview=s->rapidUploadUnsupported?(ui::chinese()?L"原设置无法识别":L"Saved setting unsupported"):(s->rapidUpload&&s->rapidUpload.IsChecked()&&s->rapidUpload.IsChecked().Value()?(ui::chinese()?L"开启":L"On"):(ui::chinese()?L"关闭":L"Off"));
        add_row(ui::chinese()?L"启用秒传":L"Enable rapid upload",rapidReview,s->rapidUploadUnsupported?warning_brush(theme):nullptr,false);
        auto preserveConflicts=!s->conflictCopies||s->conflictCopies.IsOn();
        add_row(L"Conflicts",preserveConflicts
            ?L"Copies — the WPS original stays canonical, and your local edit is saved as “name (conflict copy <unix time>).ext” and uploaded on the next pass"
            :L"Newest edit wins — ties go to local; the other side is replaced. Only file/file conflicts; file/folder type changes still keep a copy");
        if(s->reviewHint)s->reviewHint.Text(hstring(problem.empty()?ui::tr((wizardWpsDefaults?L"Ready to save and continue setup. Synchronization will not start until you finish the main wizard.":L"Ready to save. Save & connect stores this configuration and starts WPS 365 synchronization.")):ui::tr(L"Before saving: ")+ui::tr(problem)));
    }
    std::shared_ptr<wps_ui::WpsSetup> make_wps_setup(){
        auto s=std::make_shared<wps_ui::WpsSetup>();
        auto settingsRoot=settings.Content().as<FrameworkElement>();
        auto theme=settingsRoot.ActualTheme();
        StorageJson saved;bool hasSaved=load_wps_config(saved,std::wstring(storageConfig.Text()));
        // Prefer Files On-Demand for a new WPS setup only on a verified local
        // NTFS volume with Cloud Filter. Existing configs retain their saved preference.
        // Do not enable deletion here: the current route does not guarantee recycle.
        bool scopeFolders=false,deleteBoth=false,cloudPreferred=true,conflictCopies=true,rapidEnabled=true;
        if(hasSaved){
            s->existingConfigPath=std::wstring(storageConfig.Text());
            auto options=storage_map(saved,L"options");auto credentials=storage_map(saved,L"credentials");
            scopeFolders=(options.contains(L"scope")?options.at(L"scope"):L"drive")==L"folders";
            if(scopeFolders)s->selectedKeys=wps_ui::split_folders(options.contains(L"folders")?options.at(L"folders"):L"");
            s->savedDeletion=wps_ui::LegacyDeletion::read(options);
            deleteBoth=!s->savedDeletion->unsupported&&s->savedDeletion->both();
            cloudPreferred=setup_ui::wps_cloud_config(options).value_or(false);
            conflictCopies=!(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest");
            s->savedRapidUpload=wps_ui::rapid_upload_value(options);
            s->openedEditScope=cloudsync::wps_existing_edit::scope(options);
            s->openedCookieReference=cloudsync::wps_existing_edit::cookie_reference(credentials);
            s->openedCloudFiles=cloudsync::wps_existing_edit::option_value(options,L"cloud_files");
            s->openedConflictPolicy=cloudsync::wps_existing_edit::option_value(options,L"conflict_policy");
            auto rapid=wps_ui::rapid_upload_enabled(options);s->rapidUploadUnsupported=!rapid;rapidEnabled=rapid.value_or(false);
            if(auto it=credentials.find(L"cookie");it!=credentials.end()){
                if(managed_storage_secret(it->second)){
                    s->existingManagedCookie=it->second;auto value=load_secret(it->second.c_str());s->savedCookie=value;wps_ui::zero_string(value);
                }else if(!it->second.empty()&&it->second.size()<=256){
                    auto needed=GetEnvironmentVariableW(it->second.c_str(),nullptr,0);
                    if(needed&&needed<=131072){
                        std::vector<wchar_t> value(needed);
                        auto length=GetEnvironmentVariableW(it->second.c_str(),value.data(),needed);
                        if(length&&length<needed)s->savedCookie.assign(value.data(),length);
                        if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
                    }
                }
            }
            s->savedCookieFromReference=s->openedCookieReference.has_value()&&!s->savedCookie.empty();
            if(s->savedCookie.empty()&&options.contains(L"cookie"))s->savedCookie=options.at(L"cookie");
        }
        s->dialog=ContentDialog();s->dialog.XamlRoot(settingsRoot.XamlRoot());s->dialog.RequestedTheme(theme);
        s->dialog.Title(box_value(ui::htr(hasSaved?L"WPS 365 settings":L"Set up WPS 365")));
        s->dialog.PrimaryButtonText(ui::htr(wizardWpsDefaults?L"Save & continue setup":L"Save & connect"));
        s->dialog.SecondaryButtonText(wizardWpsDefaults?hstring{}:ui::htr(L"Save only"));s->dialog.CloseButtonText(ui::htr(L"Cancel"));
        s->dialog.DefaultButton(ContentDialogButton::Primary);
        s->dialog.MaxWidth(settings_window_layout::wps_dialog_max_width(settingsRoot.ActualWidth()));
        try{s->dialog.Resources().Insert(box_value(hstring(L"ContentDialogMaxWidth")),box_value(820.0));}catch(...){}
        // Let the actual ScrollViewer viewport constrain the form on resize.
        // A fixed width captured at dialog-open clipped content after narrowing.
        s->form=StackPanel();s->form.MaxWidth(720.0);s->form.HorizontalAlignment(HorizontalAlignment::Stretch);
        s->form.Spacing(12);s->form.Padding({0,0,4,4});
        auto step=[&](hstring title){
            auto headingText=text(title,18,true);heading(headingText);s->form.Children().Append(headingText);
            auto line=Border();line.Height(1);line.Background(brush(128,128,128,38));s->form.Children().Append(line);
        };
        auto note=[&](hstring value){s->form.Children().Append(subdued(value));};
        s->form.Children().Append(subdued(L"Sync a local folder with your WPS 365 drive. CloudSync signs in with your browser session cookie; it never asks for or stores your WPS password."));

        step(L"1 · Sign in to WPS 365");
        // The recommended path comes first. Keep alternate controls in the
        // same vertical reading and tab order, even at the minimum width.
        s->webSignIn=button(L"Sign in in CloudSync");s->webSignIn.HorizontalAlignment(HorizontalAlignment::Left);s->webSignIn.MinHeight(44.0);
        s->webSignIn.Background(brush(23,110,199));s->webSignIn.Foreground(brush(255,255,255));
        Automation::AutomationProperties::SetAutomationId(s->webSignIn,L"WpsSetupSignIn");
        s->form.Children().Append(s->webSignIn);
        note(L"Sign in directly in CloudSync (recommended), or open WPS in your default browser, copy the Cookie request header from browser developer tools, paste it below, and verify it. The cookie is masked and never written to logs or status text.");
        s->openSignIn=button(L"Open WPS sign-in");s->openSignIn.HorizontalAlignment(HorizontalAlignment::Left);s->openSignIn.MinHeight(44.0);
        Automation::AutomationProperties::SetAutomationId(s->openSignIn,L"WpsSetupBrowserSignIn");
        s->form.Children().Append(s->openSignIn);
        auto guide=Expander();guide.Header(box_value(ui::htr(L"How to copy your WPS cookie")));guide.HorizontalAlignment(HorizontalAlignment::Stretch);guide.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        guide.Content(text(L"1. Select Open WPS sign-in and sign in to your WPS 365 account in the browser.\n2. Press F12, open the Network tab, and refresh the kdocs.cn page.\n3. Select a request to kdocs.cn and copy the full value of its Cookie request header (not the Set-Cookie response header).\n4. Paste it above, select Verify & load WPS folders, then choose what to sync.",13));
        s->cookie=PasswordBox();s->cookie.Header(box_value(ui::htr(L"WPS Cookie header")));s->cookie.PlaceholderText(ui::htr(L"Paste the Cookie request header value"));s->cookie.PasswordRevealMode(PasswordRevealMode::Peek);s->cookie.MaxLength(65536);
        Automation::AutomationProperties::SetName(s->cookie,ui::htr(L"WPS Cookie header"));
        Automation::AutomationProperties::SetAutomationId(s->cookie,L"WpsSetupCookie");
        s->form.Children().Append(s->cookie);
        s->paste=button(L"Paste from clipboard");s->paste.HorizontalAlignment(HorizontalAlignment::Left);
        Automation::AutomationProperties::SetAutomationId(s->paste,L"WpsSetupPaste");
        s->form.Children().Append(s->paste);
        s->form.Children().Append(guide);
        s->verify=button(L"Verify & load WPS folders");s->verify.HorizontalAlignment(HorizontalAlignment::Left);
        Automation::AutomationProperties::SetAutomationId(s->verify,L"WpsSetupVerify");
        s->form.Children().Append(s->verify);
        s->accountStatus=text(L"",13);s->accountStatus.TextWrapping(TextWrapping::Wrap);s->accountStatus.Opacity(.84);s->accountStatus.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetLiveSetting(s->accountStatus,Automation::Peers::AutomationLiveSetting::Polite);
        s->form.Children().Append(s->accountStatus);

        step(L"2 · Choose what to sync");
        note(L"Sync every space in your WPS 365 account, or limit synchronization to the folders and team spaces you select. CloudSync checks changes periodically; supported change notifications may trigger an earlier check.");
        s->scopeDrive=RadioButton();s->scopeDrive.Content(box_value(ui::htr(L"Entire WPS drive")));s->scopeDrive.GroupName(L"WpsSetupScope");
        Automation::AutomationProperties::SetName(s->scopeDrive,ui::htr(L"Entire WPS drive — all accessible private and team spaces"));
        s->scopeFolders=RadioButton();s->scopeFolders.Content(box_value(ui::htr(L"Selected folders and teams")));s->scopeFolders.GroupName(L"WpsSetupScope");
        Automation::AutomationProperties::SetName(s->scopeFolders,ui::htr(L"Selected folders and teams"));
        Automation::AutomationProperties::SetAutomationId(s->scopeDrive,L"WpsSetupScopeDrive");
        Automation::AutomationProperties::SetAutomationId(s->scopeFolders,L"WpsSetupScopeFolders");
        s->form.Children().Append(s->scopeDrive);
        s->form.Children().Append(subdued(L"All accessible private and team spaces are synchronized."));
        s->form.Children().Append(s->scopeFolders);
        s->folderHint=subdued(L"Verify your sign-in to load folders and teams.");s->folderHint.TextWrapping(TextWrapping::Wrap);s->form.Children().Append(s->folderHint);
        s->folderPanel=StackPanel();s->folderPanel.Spacing(2);
        s->folderScroll=ScrollViewer();s->folderScroll.Content(s->folderPanel);s->folderScroll.MaxHeight(240);s->folderScroll.MinHeight(48);
        s->folderScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);s->folderScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        s->folderScroll.Visibility(Visibility::Collapsed);s->folderScroll.Padding({4,4,4,4});
        s->form.Children().Append(s->folderScroll);
        note(L"Folders load on demand: expand a folder or team space to fetch its subfolders. Selecting a parent covers everything inside it, including folders that have not been loaded yet.");

        step(L"3 · Local folder and options");
        s->root=TextBox();s->root.Header(box_value(ui::htr(L"Local folder")));s->root.PlaceholderText(L"C:\\Users\\You\\Documents\\WPS 365");s->root.Text(root.Text());
        Automation::AutomationProperties::SetAutomationId(s->root,L"WpsSetupLocalFolder");Automation::AutomationProperties::SetName(s->root,ui::htr(L"Local folder"));
        s->form.Children().Append(folder_field(s->root,L"WpsSetupBrowseLocalFolder",L"Browse for the local sync folder"));s->root.MinHeight(44);s->root.MaxHeight(96);
        s->state=TextBox();s->state.Header(box_value(ui::htr(L"Index directory (stores synchronization state)")));s->state.Text(state.Text());
        Automation::AutomationProperties::SetAutomationId(s->state,L"WpsSetupStateFolder");Automation::AutomationProperties::SetName(s->state,ui::htr(L"Index directory (stores synchronization state)"));
        s->form.Children().Append(folder_field(s->state,L"WpsSetupBrowseIndexFolder",L"Browse for the index directory"));s->state.MinHeight(44);s->state.MaxHeight(96);
        auto autoIndex=std::make_shared<bool>(setup_ui::default_index_selected(std::wstring(s->root.Text()),std::wstring(s->state.Text())));
        auto updatingIndex=std::make_shared<bool>(false);
        auto refreshIndex=[s,autoIndex,updatingIndex]{
            if(!*autoIndex||folder_path_has_line_break(s->root.Text()))return;
            *updatingIndex=true;s->state.Text(hstring(setup_ui::default_index_directory(std::wstring(s->root.Text()))));*updatingIndex=false;
        };
        refreshIndex();
        s->defaultIndex=button(L"Use recommended index directory");
        s->defaultIndex.Click([this,s,refreshIndex,autoIndex](auto&&,auto&&){if(wps_busy(s)||s->closed)return;*autoIndex=true;refreshIndex();});
        s->form.Children().Append(s->defaultIndex);
        note(L"CloudSync creates the recommended hidden index automatically. Only the reserved .cloudsync-work/index may be inside the sync folder; an external custom index is also supported.");
        s->interval=TextBox();s->interval.Header(box_value(ui::htr(L"Polling interval in seconds (minimum 10)")));s->interval.Text(hstring(wpsPolling));
        Automation::AutomationProperties::SetName(s->interval,ui::htr(L"WPS 365 polling interval in seconds, minimum 10"));s->form.Children().Append(s->interval);
        s->deleteBoth=toggle(L"Propagate deletions in both directions",deleteBoth);s->form.Children().Append(s->deleteBoth);
        if(s->savedDeletion&&s->savedDeletion->explicit_off_available(false,deleteBoth)){
            s->deleteBothOff=button(ui::chinese()?L"关闭两个方向的删除传播":L"Turn both deletion directions off");
            Automation::AutomationProperties::SetAutomationId(s->deleteBothOff,L"WpsDisableBothDeletion");
            s->deleteBothOff.HorizontalAlignment(HorizontalAlignment::Left);
            s->form.Children().Append(s->deleteBothOff);
            s->deleteBothOff.Click([this,s](auto const& sender,auto&&){
                if(s->closed||wps_busy(s)||!s->deleteBothOff||sender!=s->deleteBothOff||!s->savedDeletion||
                   !s->deleteBoth||!s->savedDeletion->explicit_off_available(s->deleteChanged,s->deleteBoth.IsOn()))return;
                // Toggle is already Off; only user intent changes. No programmatic
                // Toggled event or writes to the saved configuration here.
                s->deleteChanged=true;
                refresh_wps_controls(s);update_wps_review(s);
            });
        }
        note(L"Deletion propagation applies to unchanged counterparts.");
        note(hstring(cloudsync::wps_deletion_display::new_configuration_default_note(ui::chinese())));
        note(hstring(cloudsync::wps_deletion_display::recovery_limits(ui::chinese())));
        s->cloudFiles=toggle(L"Files On-Demand",cloudPreferred);s->form.Children().Append(s->cloudFiles);
        s->cloudNote=subdued(L"");s->cloudNote.TextWrapping(TextWrapping::Wrap);s->form.Children().Append(s->cloudNote);
        note(L"CloudSync checks changes on this interval; supported change notifications may trigger an earlier check. Dot-prefixed or hidden local files are skipped. File renames and moves may be optimized. Recursive folder removal or relocation may be retained pending safe verification; folder rename completion is not guaranteed.");
        s->conflictCopies=toggle(L"Preserve conflict copies",conflictCopies);s->form.Children().Append(s->conflictCopies);
        s->rapidUpload=CheckBox();s->rapidUpload.Content(box_value(hstring(ui::chinese()?L"启用秒传":L"Enable rapid upload")));
        s->rapidUpload.IsChecked(rapidEnabled);s->rapidUpload.IsEnabled(!s->rapidUploadUnsupported);
        Automation::AutomationProperties::SetAutomationId(s->rapidUpload,L"WpsSetupEnableRapidUpload");
        Automation::AutomationProperties::SetName(s->rapidUpload,hstring(ui::chinese()?L"启用秒传":L"Enable rapid upload"));
        s->form.Children().Append(s->rapidUpload);
        note(hstring(ui::chinese()?L"默认开启。取消勾选将跳过 CloudSync 主动的秒传查询，按正常上传流程发送文件；不影响 WPS 服务端自身可能采用的去重。":L"Enabled by default. Uncheck to skip CloudSync's rapid-upload lookup and use the normal upload flow. WPS server-side deduplication may still occur."));
        note(L"On, both edits are kept: the WPS original stays canonical and your local edit is saved as “name (conflict copy <unix time>).ext”, then uploaded on the next pass. Off, the newer edit wins (ties go to the local file) and the other side is replaced. This applies only to file/file conflicts; file/folder type changes still keep a copy.");

        step(L"4 · Review and connect");
        s->reviewPanel=StackPanel();s->reviewPanel.Spacing(2);s->form.Children().Append(s->reviewPanel);
        auto deletionWarning=text(L"Deletion warning: the current version does not use the Windows Recycle Bin for synchronized local deletions. Recovery depends on available remote history or backups.",13);
        deletionWarning.Foreground(warning_brush(theme));deletionWarning.TextWrapping(TextWrapping::Wrap);deletionWarning.Opacity(1.0);
        s->form.Children().Append(deletionWarning);
        s->reviewHint=subdued(L"Review the settings above before saving.");s->reviewHint.TextWrapping(TextWrapping::Wrap);s->form.Children().Append(s->reviewHint);
        s->test=button(L"Test access");s->test.HorizontalAlignment(HorizontalAlignment::Left);Automation::AutomationProperties::SetAutomationId(s->test,L"WpsSetupTest");s->form.Children().Append(s->test);
        note(ui::chinese()?L"仅对上方显示的单个已验证普通文件夹创建一个临时测试文件，读取校验后删除。若只需验证登录或列表，请使用“验证并加载 WPS 文件夹”。":L"Creates one temporary file only in the single verified folder shown above, reads it back and deletes it. For read-only sign-in and listing, use Verify & load WPS folders.");
        note(wizardWpsDefaults?L"Save & continue setup stores the WPS configuration and returns to the main wizard. Review the local folder and safety settings before connecting. Cancel leaves any existing configuration unchanged.":L"Save & connect stores this configuration, starts WPS 365 synchronization and enables the connection on Account. Cancel leaves any existing configuration unchanged.");

        s->scroll=ScrollViewer();s->scroll.Content(s->form);s->scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);s->scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);s->scroll.HorizontalScrollMode(ScrollMode::Disabled);s->scroll.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        s->scroll.MaxHeight(settings_window_layout::wps_setup_scroll_max_height(settingsRoot.ActualHeight()));
        auto live=Grid();live.ColumnSpacing(8);col_def(live,GridUnitType::Auto);col_def(live,GridUnitType::Star);
        s->progress=ProgressRing();s->progress.Width(18);s->progress.Height(18);s->progress.IsActive(false);s->progress.Visibility(Visibility::Collapsed);s->progress.VerticalAlignment(VerticalAlignment::Top);live.Children().Append(s->progress);
        s->status=text(L"",13);s->status.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(s->status,L"WpsSetupStatus");Automation::AutomationProperties::SetLiveSetting(s->status,Automation::Peers::AutomationLiveSetting::Polite);Grid::SetColumn(s->status,1);live.Children().Append(s->status);
        auto layout=Grid();row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);layout.Children().Append(s->scroll);Grid::SetRow(live,1);live.Margin({0,8,0,0});layout.Children().Append(live);
        s->dialog.Content(layout);
        Automation::AutomationProperties::SetAutomationId(s->scroll,L"WpsSetupScroll");
        s->dialog.Opened([weak=std::weak_ptr<wps_ui::WpsSetup>(s)](auto&&,auto&&){
            if(auto setup=weak.lock();setup&&!setup->closed){
                setup->scroll.UpdateLayout();
                setup->scroll.ChangeView(nullptr,box_value(0.0).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                // Do not reset scroll to the top after focusing the action:
                // a short viewport could hide the very control just focused.
                if(setup->webSignIn.IsEnabled()){
                    setup->webSignIn.Focus(FocusState::Programmatic);
                    setup->webSignIn.StartBringIntoView();
                }
            }
        });
        s->cookie.Password(hstring(s->savedCookie));
        s->cloudPreferred=cloudPreferred;
        s->scopeFolders.IsChecked(scopeFolders);s->scopeDrive.IsChecked(!scopeFolders);
        s->openSignIn.Click([this,s](auto&&,auto&&){
            if(wps_busy(s)||s->closed)return;
            if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",wps_ui::sign_in_url,nullptr,nullptr,SW_SHOWNORMAL))<=32)
                set_wps_status(s,L"Could not open the default browser. Open https://www.kdocs.cn/latest manually.",2);
        });
        s->webSignIn.Click([this,s](auto&&,auto&&){open_wps_web_login(s);});
        s->paste.Click([this,s](auto&&,auto&&){
            if(wps_busy(s)||s->closed)return;
            std::wstring text;
            try{
                text=read_clipboard_text();
                if(text.empty())throw std::runtime_error("The clipboard does not contain text. Copy the Cookie request header in your browser first.");
                auto cookie=wps_ui::normalize_cookie(text);wps_ui::zero_string(text);
                s->cookie.Password(hstring(cookie));wps_ui::zero_string(cookie);
                set_wps_status(s,L"Cookie pasted from the clipboard. Select Verify & load WPS folders to check it.",0);
            }catch(std::exception const& e){wps_ui::zero_string(text);set_wps_status(s,std::wstring(to_hstring(e.what())),2);}
            update_wps_review(s);
        });
        s->verify.Click([this,s](auto&&,auto&&){wps_verify(s,false);});
        s->test.Click([this,s](auto&&,auto&&){wps_test(s);});
        s->scopeDrive.Checked([this,s](auto&&,auto&&){update_wps_scope(s);update_wps_review(s);});
        s->scopeFolders.Checked([this,s](auto&&,auto&&){update_wps_scope(s);update_wps_review(s);});
        // Subscribe after initial IsOn. The account dialog has no later setter.
        s->deleteBoth.Toggled([this,s](auto const& sender,auto&&){
            if(s->closed||wps_busy(s)||!s->deleteBoth||sender!=s->deleteBoth)return;
            if(s->savedDeletion&&!s->savedDeletion->unsupported)s->deleteChanged=s->savedDeletion->edited_after_toggle(s->deleteBoth.IsOn());
            refresh_wps_controls(s);update_wps_review(s);
        });
        s->conflictCopies.Toggled([this,s](auto&&,auto&&){update_wps_review(s);});s->rapidUpload.Checked([this,s](auto&&,auto&&){update_wps_review(s);});s->rapidUpload.Unchecked([this,s](auto&&,auto&&){update_wps_review(s);});
        s->cloudFiles.Toggled([this,s](auto&&,auto&&){
            if(!s||s->suppressCloud||s->closed)return;
            s->cloudPreferred=s->cloudFiles.IsOn()&&s->cloudAvailable;update_wps_review(s);
        });
        s->cookie.PasswordChanged([this,s](auto&&,auto&&){update_wps_review(s);});
        s->root.TextChanging([refreshIndex](auto&&,auto&&){refreshIndex();});
        s->root.TextChanged([this,s](auto&&,auto&&){update_wps_cloud_availability(s);update_wps_review(s);});
        s->state.TextChanging([s,autoIndex,updatingIndex](auto&&,auto&&){
            if(!*updatingIndex&&!folder_path_has_line_break(s->root.Text())&&!folder_path_has_line_break(s->state.Text()))*autoIndex=setup_ui::default_index_selected(std::wstring(s->root.Text()),std::wstring(s->state.Text()));
        });
        s->state.TextChanged([this,s](auto&&,auto&&){update_wps_review(s);});
        s->interval.TextChanged([this,s](auto&&,auto&&){update_wps_review(s);});
        auto store=[this,s](ContentDialogButtonClickEventArgs const& args){
            if(wps_busy(s)){args.Cancel(true);return;}
            WpsFormData data;auto problem=wps_form_problem(s,data,true);
            if(!problem.empty()){args.Cancel(true);set_wps_status(s,problem,2);return;}
            s->saving=true;refresh_wps_controls(s);
            try{save_wps_setup(s,data);s->saved=true;}
            catch(hresult_error const& e){s->saving=false;refresh_wps_controls(s);args.Cancel(true);auto full=std::wstring(e.message());add_log(L"WPS 365 save failed: "+full);set_wps_status(s,full,2);}
            catch(std::exception const& e){s->saving=false;refresh_wps_controls(s);args.Cancel(true);auto full=std::wstring(to_hstring(e.what()));add_log(L"WPS 365 save failed: "+full);set_wps_status(s,full,2);}
            wps_ui::zero_string(data.cookie);
        };
        s->dialog.PrimaryButtonClick([store](auto const&,ContentDialogButtonClickEventArgs const& args){store(args);});
        s->dialog.SecondaryButtonClick([store](auto const&,ContentDialogButtonClickEventArgs const& args){store(args);});
        if(hasSaved&&s->savedCookie.empty())set_wps_status(s,L"Saved WPS 365 settings loaded, but the cookie is unavailable. Paste a new cookie and select Verify & load WPS folders.",2);
        else if(hasSaved)set_wps_status(s,L"Saved WPS 365 settings loaded. Verifying the saved sign-in and loading folders…",0);
        else set_wps_status(s,L"Paste a cookie from your WPS browser session, then select Verify & load WPS folders.",0);
        update_wps_cloud_availability(s);update_wps_review(s);update_wps_scope(s);refresh_wps_controls(s);
        return s;
    }
    void save_wps_setup(std::shared_ptr<wps_ui::WpsSetup> const& s,WpsFormData& data){
        if(workspaceRetireBusy||workspaceRetirementUncertain||workspaceRetiredConfirmed||profile_retired_marker(profileId)||profile_retirement_pending(profileId))throw std::runtime_error("Workspace removal is active, uncertain or complete");
        require_known_profile_mode();
        // HKCU registration metadata survives deletion of the AppData config/index.
        // Missing old configuration is not proof that the Cloud Files root is gone.
        // No registration, secret, path, or recovery metadata is changed here.
        if(!registered_root().empty()&&load_setting(L"RegisteredMode",L"0")==L"3"){
            auto prior=registered_endpoint();std::error_code oldEc,editorEc;
            const bool oldAvailable=!prior.empty()&&fs::is_regular_file(fs::path(prior),oldEc)&&!oldEc;
            const bool editorAvailable=!s->existingConfigPath.empty()&&fs::is_regular_file(fs::path(s->existingConfigPath),editorEc)&&!editorEc;
            if(!oldAvailable||!editorAvailable){
                throw hresult_error(E_FAIL,hstring(ui::chinese()?L"发现以前的 WPS 365 工作区注册，但原存储配置不可用，无法确认原文件按需工作区已断开。请勿复用原本地目录或索引。可取消向导，返回工作区页面新建不同名称的工作区，并选择完全独立的本地目录和索引；原工作区须恢复原配置后安全处理。":L"An earlier WPS 365 workspace registration remains, but its original storage configuration is unavailable. The former Files On-Demand root cannot be confirmed disconnected. Do not reuse its local or index folder. Cancel the wizard, create a differently named workspace with an entirely independent local and index folder, or recover the original configuration to handle the previous workspace safely."));
            }
        }
        check_new_workspace_disjoint(data.root,data.state);
        if(wizardActive)wizardReturnWorkspace.clear(); // A failed save can still follow publication.
        StorageJson existingDisk{nullptr};
        if(s->savedDeletion){
            existingDisk=read_storage_json(fs::path(s->existingConfigPath));
            auto const& disk=existingDisk;
            if(disk.GetNamedString(L"backend")!=L"wps"||
               wps_ui::LegacyDeletion::read(storage_map(disk,L"options"))!=*s->savedDeletion)
                throw hresult_error(E_FAIL,hstring(wps_ui::legacy_deletion_changed));
            if(s->savedDeletion->unsupported)throw hresult_error(E_FAIL,hstring(wps_ui::legacy_deletion_hold));
            if(wps_ui::rapid_upload_value(storage_map(disk,L"options"))!=s->savedRapidUpload||s->rapidUploadUnsupported)
                throw hresult_error(E_FAIL,hstring(ui::chinese()?L"秒传设置在打开后发生变化，请重新打开配置复核。":L"The rapid-upload setting changed after opening. Reopen the configuration and review it."));
        }
        std::wstring managed;StorageMap secrets;
        bool reuse=!s->existingManagedCookie.empty()&&data.cookie==s->savedCookie;
        if(reuse)managed=s->existingManagedCookie;
        else{managed=std::wstring(storage_secret_prefix)+storage_id();}
        auto json=wps_ui::make_config(data.cookie,data.foldersScope,wps_ui::join_folders(data.folders),data.deleteBoth,false,managed,data.cloudFiles,data.conflictPolicy,
            s->savedDeletion&&!s->deleteChanged?&*s->savedDeletion:nullptr,data.enableRapidUpload);
        if(existingDisk){
            for(auto const& item:existingDisk){
                auto key=std::wstring(item.Key());
                if(key!=L"backend"&&key!=L"options"&&key!=L"credentials")
                    throw std::runtime_error("Saved WPS configuration has unsupported top-level fields; original configuration retained");
            }
            auto oldOptions=storage_map(existingDisk,L"options");
            auto oldCredentials=storage_map(existingDisk,L"credentials");
            auto diskScope=cloudsync::wps_existing_edit::scope(oldOptions);
            auto diskReference=cloudsync::wps_existing_edit::cookie_reference(oldCredentials);
            if(!s->openedEditScope||*s->openedEditScope!=diskScope||s->openedCookieReference!=diskReference)
                throw std::runtime_error("Saved WPS scope or credential reference changed after opening; reopen the configuration");
            if(!setup_ui::wps_cloud_config(oldOptions))
                throw std::runtime_error("Unsupported saved WPS on-demand setting; original configuration retained");
            if(s->openedCloudFiles!=cloudsync::wps_existing_edit::option_value(oldOptions,L"cloud_files")||
               s->openedConflictPolicy!=cloudsync::wps_existing_edit::option_value(oldOptions,L"conflict_policy"))
                throw std::runtime_error("Saved WPS on-demand or conflict setting changed after opening; reopen the configuration");
            bool sameSignin=!s->savedCookie.empty()&&data.cookie==s->savedCookie&&data.cookie==s->verifiedCookie;
            if(sameSignin){
                // Re-resolve only the already-selected cookie source using
                // the existing local mechanism. A mutable reference name
                // alone does not prove the original sign-in is unchanged.
                std::wstring current;
                bool matches=false;
                try{
                    if(diskReference&&s->savedCookieFromReference){
                        if(managed_storage_secret(*diskReference))current=load_secret(diskReference->c_str());
                        else if(!diskReference->empty()&&diskReference->size()<=256){
                            auto needed=GetEnvironmentVariableW(diskReference->c_str(),nullptr,0);
                            if(needed&&needed<=131072){
                                std::vector<wchar_t> value(needed);
                                struct ZeroBuffer{std::vector<wchar_t>& data;~ZeroBuffer(){if(!data.empty())SecureZeroMemory(data.data(),data.size()*sizeof(wchar_t));}} zero{value};
                                auto length=GetEnvironmentVariableW(diskReference->c_str(),value.data(),needed);
                                if(length&&length<needed)current.assign(value.data(),length);
                            }
                        }
                    }else if(!diskReference){
                        auto inlineCookie=oldOptions.find(L"cookie");
                        if(inlineCookie!=oldOptions.end())current=inlineCookie->second;
                    }
                    matches=cloudsync::wps_existing_edit::unchanged_cookie_value(s->savedCookie,s->verifiedCookie,data.cookie,current);
                }catch(...){matches=false;}
                wps_ui::zero_string(current);
                if(!matches)throw std::runtime_error("The saved WPS sign-in changed or cannot be verified; reopen the original configuration");
            }
            auto nextCredentials=storage_map(json,L"credentials");
            // Advanced configurations keep their existing verified reference
            // (even an external environment name) rather than migrating it
            // as a side effect of changing the rapid toggle.
            if(cloudsync::wps_existing_edit::has_advanced(oldOptions,oldCredentials)&&sameSignin&&diskReference){
                managed=*diskReference;nextCredentials[L"cookie"]=managed;reuse=true;
            }
            auto merged=cloudsync::wps_existing_edit::preserve(oldOptions,oldCredentials,
                storage_map(json,L"options"),std::move(nextCredentials),sameSignin);
            json.Insert(L"options",storage_object(merged.options));
            json.Insert(L"credentials",storage_object(merged.credentials));
        }
        if(!reuse)secrets.emplace(managed,data.cookie);
        if(!registered_root().empty()){
            auto registeredMode=load_setting(L"RegisteredMode",L"0");
            std::error_code sameEc;
            bool sameRoot=!data.root.empty()&&fs::equivalent(fs::path(registered_root()),fs::path(data.root),sameEc)&&!sameEc;
            auto fail=[&](wchar_t const* message){
                for(auto& [name,value]:secrets)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
                throw std::runtime_error(to_string(hstring(message)));
            };
            if(!sameRoot||!workspace_reconnect_guard::same_existing_path(load_setting(L"RegisteredState",load_setting(L"State")),data.state,true))
                fail(L"Keep files locally and disconnect the existing Files On-Demand workspace before changing its local folder or index directory.");
            if(registeredMode==L"3"&&!data.cloudFiles)
                fail(L"Keep files locally and disconnect the Files On-Demand workspace before turning off Files On-Demand for WPS 365.");
            if(registeredMode!=L"3"||s->existingConfigPath.empty()||!workspace_reconnect_guard::same_existing_file_entry(registered_endpoint(),s->existingConfigPath)||!storage_configuration_can_update(s->existingConfigPath,json))
                fail(L"Keep files locally and disconnect the registered workspace before changing its WPS 365 scope or folder selection.");
        }
        std::wstring path;
        try{
            if(existingDisk){
                // Immediate ordinary file readback: compare the parsed full
                // maps and root shape, not merely the edited rapid option.
                // This is not an atomic compare-and-replace with an external writer.
                auto current=read_storage_json(fs::path(s->existingConfigPath));
                if(current.Size()!=existingDisk.Size()||current.GetNamedString(L"backend")!=existingDisk.GetNamedString(L"backend")||
                   current.HasKey(L"options")!=existingDisk.HasKey(L"options")||
                   current.HasKey(L"credentials")!=existingDisk.HasKey(L"credentials")||
                   storage_map(current,L"options")!=storage_map(existingDisk,L"options")||
                   storage_map(current,L"credentials")!=storage_map(existingDisk,L"credentials"))
                    throw std::runtime_error("Saved WPS configuration changed before publication; reopen it");
            }
            // On existing WPS edits retain obsolete reference slots as well:
            // they may be shared by another configuration. Explicit cleanup
            // with a complete owner census is separate from this editor.
            path=save_storage_configuration(json,secrets,s->existingConfigPath,static_cast<bool>(existingDisk));
        }catch(...){for(auto& [name,value]:secrets)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));throw;}
        storageConfig.Text(hstring(path));root.Text(hstring(data.root));state.Text(hstring(data.state));wpsPolling=std::to_wstring(data.interval);s->interval.Text(hstring(wpsPolling));
        s->existingConfigPath=path;s->existingManagedCookie=managed_storage_secret(managed)?managed:std::wstring{};
        wps_ui::zero_string(s->savedCookie);s->savedCookie=data.cookie;
        refresh_storage_summary();refresh_wps_card();update_mode_cards();
    }
    winrt::fire_and_forget wps_verify(std::shared_ptr<wps_ui::WpsSetup> s,bool automatic=false){
        if(!s||s->closed||wps_busy(s))co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        std::wstring cookie;
        try{cookie=wps_ui::normalize_cookie(std::wstring(s->cookie.Password()));}
        catch(std::exception const& e){set_wps_status(s,std::wstring(to_hstring(e.what())),2);update_wps_review(s);co_return;}
        s->verifying=true;refresh_wps_controls(s);update_wps_scope(s);
        set_wps_status(s,automatic?L"Verifying the saved WPS 365 sign-in and loading folders…":L"Verifying WPS sign-in and loading folders…",0);
        bool useSaved=!s->existingConfigPath.empty()&&cookie==s->savedCookie&&fs::is_regular_file(fs::path(s->existingConfigPath));
        std::string output,error;
        co_await winrt::resume_background();
        try{
            // Shallow root (spaces + first-level folders) so the wizard paints
            // quickly; deeper folders are fetched on demand when expanded.
            auto depth=std::to_wstring(1),limit=std::to_wstring(wps_ui::max_inspect_nodes);
            if(useSaved)output=run_agent(L"wps-inspect --storage "+quote(s->existingConfigPath)+L" --max-depth "+depth+L" --max-nodes "+limit,L"",s->existingConfigPath);
            else{
                wps_ui::TemporaryFile candidate;
                auto name=std::wstring(L"CLOUDSYNC_WPS_CANDIDATE_")+storage_id();
                WpsCandidateSecret ephemeral{name,cookie};
                auto json=wps_ui::make_config(cookie,true,L"",true,false,name);
                wps_ui::write_candidate(json,candidate);
                try{output=run_agent(L"wps-inspect --storage "+quote(candidate.path.wstring())+L" --max-depth "+depth+L" --max-nodes "+limit,L"",L"",&ephemeral);}
                catch(...){wps_ui::remove_candidate(candidate);throw;}
                wps_ui::remove_candidate(candidate);
            }
        }catch(hresult_error const& e){error=to_string(e.message());}
        catch(std::exception const& e){error=e.what();}
        co_await ui;
        s->verifying=false;
        if(s->closed||quitting){wps_ui::zero_string(cookie);co_return;}
        if(!error.empty()){
            clear_wps_rows(s);s->treeLoaded=false;wps_ui::zero_string(s->verifiedCookie);s->accountStatus.Visibility(Visibility::Collapsed);
            update_wps_scope(s);refresh_wps_controls(s);update_wps_review(s);
            auto full=std::wstring(to_hstring(error));add_log(L"WPS 365 verification failed: "+full);
            set_wps_status(s,std::wstring(L"Could not verify WPS sign-in: ")+capped_text(full),2);
            wps_ui::zero_string(cookie);co_return;
        }
        try{
            auto parsed=wps_ui::parse_inspect(std::wstring(to_hstring(output)));
            clear_wps_rows(s);
            s->inspect=std::move(parsed);s->treeLoaded=true;wps_ui::zero_string(s->verifiedCookie);s->verifiedCookie=cookie;
            build_wps_rows(s);
            auto accountSummaryText=wps_ui::account_summary(s->inspect);
            s->accountStatus.Text(hstring(accountSummaryText));s->accountStatus.Visibility(Visibility::Visible);s->accountStatus.Opacity(.84);
            update_wps_scope(s);refresh_wps_controls(s);update_wps_review(s);
            if(s->inspect.truncated)set_wps_status(s,L"Sign-in verified, but the folder list reached the 2,000-item limit. If you cannot verify the intended sync scope, cancel without saving.",0);
            else set_wps_status(s,L"WPS 365 sign-in verified. Choose a scope, then review before saving.",1);
            add_log(L"WPS 365 sign-in verified; "+accountSummaryText);
        }catch(std::exception const& e){
            auto full=std::wstring(to_hstring(e.what()));clear_wps_rows(s);s->treeLoaded=false;wps_ui::zero_string(s->verifiedCookie);
            update_wps_scope(s);refresh_wps_controls(s);update_wps_review(s);add_log(L"WPS 365 folder listing was invalid: "+full);
            set_wps_status(s,std::wstring(L"Could not read the WPS folder listing: ")+capped_text(full),2);
        }
        wps_ui::zero_string(cookie);
    }
    // Merge and cache a scoped child listing for one parent. Only children that
    // belong to the exact requested group/parent are accepted; ids already in
    // the loaded tree are skipped so repeated or overlapping responses never
    // duplicate rows. The 2,000-node budget is enforced across the whole loaded
    // tree and sets `truncated` when anything is dropped.
    size_t wps_apply_children(std::shared_ptr<wps_ui::WpsSetup> const& s,std::wstring const& parentKey,wps_ui::InspectResult&& parsed,size_t nodeLimit=wps_ui::max_inspect_nodes){
        if(!s)return 0;
        auto parentIt=s->nodes.find(parentKey);if(parentIt==s->nodes.end())return 0;
        auto const parent=parentIt->second;
        if(s->loadedKeys.contains(parentKey))return 0;
        size_t added=0;bool dropped=false;
        auto& list=s->childKeys[parentKey];
        for(auto& child:parsed.folders){
            if(child.kind!=L"folder"||child.group_id!=parent.group_id||child.parent_id!=parent.file_id)continue;
            auto key=wps_ui::folder_key(child);if(key==parentKey||s->nodes.contains(key))continue;
            if(s->nodes.size()>=nodeLimit){dropped=true;break;}
            child.parent_id=parent.file_id;child.depth=wps_folder_depth(s,parentKey)+1;
            s->nodes[key]=child;
            if(std::find(list.begin(),list.end(),key)==list.end())list.push_back(key);
            s->inspect.folders.push_back(child);
            ++added;
        }
        s->loadedKeys.insert(parentKey);s->expandedKeys.insert(parentKey);s->loadErrors.erase(parentKey);
        if(parsed.truncated||dropped)s->inspect.truncated=true;
        build_wps_rows(s);update_wps_scope(s);update_wps_review(s);
        if(s->accountStatus){auto summary=wps_ui::account_summary(s->inspect);s->accountStatus.Text(hstring(summary));s->accountStatus.Visibility(Visibility::Visible);s->accountStatus.Opacity(.84);}
        return added;
    }
    // Fetch one folder's children in the background. Only a single expansion
    // runs at a time (wps_busy includes `expandingKey`), so a rapid second click
    // cannot start overlapping fetches, and treeGeneration discards a result
    // when the user re-verified or refreshed the listing in the meantime.
    winrt::fire_and_forget wps_load_children(std::shared_ptr<wps_ui::WpsSetup> s,std::wstring key,bool retry=false){
        (void)retry;
        if(!s||s->closed||wps_busy(s))co_return;
        auto found=s->nodes.find(key);if(found==s->nodes.end())co_return;
        if(s->loadedKeys.contains(key)){s->expandedKeys.insert(key);s->loadErrors.erase(key);build_wps_rows(s);update_wps_review(s);co_return;}
        if(wps_folder_depth(s,key)>=static_cast<int>(wps_ui::max_inspect_depth)){build_wps_rows(s);co_return;}
        std::wstring cookie;
        try{cookie=wps_ui::normalize_cookie(std::wstring(s->cookie.Password()));}
        catch(std::exception const& e){set_wps_status(s,std::wstring(to_hstring(e.what())),2);co_return;}
        if(!s->treeLoaded||s->verifiedCookie.empty()||s->verifiedCookie!=cookie){set_wps_status(s,L"Select Verify & load WPS folders to load more folders.",2);co_return;}
        auto parent=found->second;
        bool useSaved=!s->existingConfigPath.empty()&&cookie==s->savedCookie&&fs::is_regular_file(fs::path(s->existingConfigPath));
        int generation=s->treeGeneration;
        s->expandingKey=key;s->expandedKeys.insert(key);s->loadErrors.erase(key);
        build_wps_rows(s);refresh_wps_controls(s);
        set_wps_status(s,L"Loading folders…",0);
        auto lifetime=get_strong();winrt::apartment_context ui;
        std::string output,error;
        co_await winrt::resume_background();
        try{
            // Scoped listing: only this parent is listed (max-depth 1 = direct
            // child folders), so deep trees cost one request per expansion.
            auto scope=L" --parent-group "+std::to_wstring(parent.group_id)+L" --parent-id "+std::to_wstring(parent.file_id)+L" --parent-path "+quote(parent.path)+L" --max-depth 1 --max-nodes "+std::to_wstring(wps_ui::max_inspect_nodes);
            if(useSaved)output=run_agent(L"wps-inspect --storage "+quote(s->existingConfigPath)+scope,L"",s->existingConfigPath);
            else{
                wps_ui::TemporaryFile candidate;
                auto name=std::wstring(L"CLOUDSYNC_WPS_CANDIDATE_")+storage_id();
                WpsCandidateSecret ephemeral{name,cookie};
                auto json=wps_ui::make_config(cookie,true,L"",true,false,name);
                wps_ui::write_candidate(json,candidate);
                try{output=run_agent(L"wps-inspect --storage "+quote(candidate.path.wstring())+scope,L"",L"",&ephemeral);}
                catch(...){wps_ui::remove_candidate(candidate);throw;}
                wps_ui::remove_candidate(candidate);
            }
        }catch(hresult_error const& e){error=to_string(e.message());}
        catch(std::exception const& e){error=e.what();}
        co_await ui;
        if(s->closed||quitting||generation!=s->treeGeneration){if(s->expandingKey==key)s->expandingKey.clear();wps_ui::zero_string(cookie);co_return;}
        s->expandingKey.clear();
        if(!error.empty()){
            auto full=std::wstring(to_hstring(error));s->loadErrors[key]=capped_text(full);
            build_wps_rows(s);update_wps_review(s);refresh_wps_controls(s);
            add_log(L"WPS 365 subfolder load failed: "+full);
            set_wps_status(s,L"Could not load WPS subfolders: "+capped_text(full),2);
            wps_ui::zero_string(cookie);co_return;
        }
        try{
            auto parsed=wps_ui::parse_inspect(std::wstring(to_hstring(output)));
            wps_apply_children(s,key,std::move(parsed));
            if(s->inspect.truncated)set_wps_status(s,L"The folder list reached the 2,000-item limit. Some WPS folders are not shown. If you cannot verify the intended sync scope, cancel without saving.",0);
            else set_wps_status(s,L"WPS 365 sign-in verified. Choose a scope, then review before saving.",1);
            add_log(L"WPS 365 subfolders loaded for "+parent.path);
        }catch(std::exception const& e){
            auto full=std::wstring(to_hstring(e.what()));s->loadErrors[key]=capped_text(full);
            build_wps_rows(s);update_wps_review(s);refresh_wps_controls(s);
            add_log(L"WPS 365 subfolder listing was invalid: "+full);
            set_wps_status(s,L"Could not load WPS subfolders: "+capped_text(full),2);
        }
        wps_ui::zero_string(cookie);
    }
    // Toggle a row: collapse an open folder, expand a cached one, or start the
    // background child fetch for a folder that has not been loaded yet.
    void wps_toggle_folder(std::shared_ptr<wps_ui::WpsSetup> s,std::wstring const& key){
        if(!s||s->closed||wps_busy(s))return;
        if(!s->nodes.contains(key))return;
        if(s->expandedKeys.contains(key)){s->expandedKeys.erase(key);build_wps_rows(s);update_wps_review(s);refresh_wps_controls(s);return;}
        if(s->loadedKeys.contains(key)){s->expandedKeys.insert(key);s->loadErrors.erase(key);build_wps_rows(s);update_wps_review(s);refresh_wps_controls(s);return;}
        if(wps_folder_depth(s,key)>=static_cast<int>(wps_ui::max_inspect_depth))return;
        wps_load_children(s,key);
    }
    static std::wstring wps_test_transfer_text(std::string const& output){
        std::istringstream lines(output);std::string line;unsigned count=0;enum class Kind{unknown,rapid,raw};auto kind=Kind::unknown;
        while(std::getline(lines,line)){
            if(!line.empty()&&line.back()=='\r')line.pop_back();
            if(!line.starts_with("WPS CONNECTION TEST TRANSFER "))continue;
            if(++count!=1)return ui::chinese()?L"上传方式未确认":L"Upload method not confirmed";
            if(line=="WPS CONNECTION TEST TRANSFER rapid-hit")kind=Kind::rapid;
            else if(line=="WPS CONNECTION TEST TRANSFER raw-put")kind=Kind::raw;
        }
        if(kind==Kind::rapid)return ui::chinese()?L"快速上传（秒传，未传输文件正文）":L"Rapid upload (no file body transferred)";
        if(kind==Kind::raw)return ui::chinese()?L"实际文件正文上传（PUT）":L"File body uploaded (PUT)";
        return ui::chinese()?L"上传方式未确认":L"Upload method not confirmed";
    }
    winrt::fire_and_forget wps_test(std::shared_ptr<wps_ui::WpsSetup> s){
        if(!read_checked_profile_mode()){if(s)set_wps_status(s,unsupported_profile_mode_message(),2);co_return;}
        if(!s||s->closed||wps_busy(s))co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        WpsFormData data;auto problem=wps_form_problem(s,data,false);
        if(!problem.empty()){set_wps_status(s,problem,2);update_wps_review(s);co_return;}
        auto testTarget=wps_write_test_target(s,data);
        if(!testTarget){
            wps_ui::zero_string(data.cookie);
            set_wps_status(s,ui::chinese()?L"写入测试需要一个已验证的普通文件夹。请选择且仅选择一个文件夹；也可使用“验证并加载 WPS 文件夹”进行只读检查。未执行写入。":L"Write test requires exactly one verified folder. Select just one folder, or use Verify & load WPS folders for a read-only check. Nothing was written.",2);
            update_wps_review(s);co_return;
        }
        s->testing=true;refresh_wps_controls(s);update_wps_scope(s);
        set_wps_status(s,(ui::chinese()?L"正在测试：":L"Testing: ")+*testTarget+(ui::chinese()?L"。创建一个临时文件，读取校验并尝试删除。清理失败时文件可能保留。":L". One temporary file is created, read back and cleanup attempted. It may remain if cleanup fails."),0);
        std::string error,testOutput;
        co_await winrt::resume_background();
        try{
            require_known_profile_mode();
            wps_ui::TemporaryFile candidate;
            auto name=std::wstring(L"CLOUDSYNC_WPS_CANDIDATE_")+storage_id();
            WpsCandidateSecret ephemeral{name,data.cookie};
            auto json=wps_ui::make_config(data.cookie,data.foldersScope,wps_ui::join_folders(data.folders),data.deleteBoth,false,name,data.cloudFiles,data.conflictPolicy,nullptr,data.enableRapidUpload);
            wps_ui::write_candidate(json,candidate);
            try{testOutput=run_agent(L"storage-test --storage "+quote(candidate.path.wstring())+L" --write",L"",L"",&ephemeral);}
            catch(...){wps_ui::remove_candidate(candidate);throw;}
            wps_ui::remove_candidate(candidate);
        }catch(hresult_error const& e){error=to_string(e.message());}
        catch(std::exception const& e){error=e.what();}
        co_await ui;
        wps_ui::zero_string(data.cookie);
        s->testing=false;
        if(s->closed||quitting)co_return;
        refresh_wps_controls(s);update_wps_scope(s);
        if(!error.empty()){
            auto full=std::wstring(to_hstring(error));add_log(L"WPS 365 access test failed: "+full);
            set_wps_status(s,std::wstring(L"WPS 365 test failed: ")+capped_text(full),2);
        }else{
            add_log(L"WPS 365 access test passed (one temporary test file was written, read back and removed).");
            set_wps_status(s,ui::tr(L"WPS 365 test passed: sign-in, listing, upload, read-back and deletion verified.")+L"\n"+wps_test_transfer_text(testOutput),1);
        }
    }
    static bool wps_cookie_header_signed_in(std::wstring const& header){
        bool hasKso=false,hasWps=false;size_t start=0;
        while(start<=header.size()){
            auto end=header.find(L';',start);if(end==std::wstring::npos)end=header.size();
            auto part=wps_ui::trim_copy(header.substr(start,end-start));
            if(part.starts_with(L"kso_sid=")&&part.size()>8)hasKso=true;
            if(part.starts_with(L"wps_sid=")&&part.size()>8)hasWps=true;
            if(end==header.size())break;start=end+1;
        }
        return hasKso&&hasWps;
    }
    Windows::Foundation::IAsyncOperation<hstring> collect_wps_cookie_header(WebView2 view){
        auto core=view.CoreWebView2();if(!core)co_return hstring{};
        auto manager=core.CookieManager();
        const wchar_t* uris[]={L"https://account.wps.cn/",L"https://account.wps.cn/passport/",L"https://account.wps.cn/passport/secure/",L"https://drive.wps.cn/",L"https://www.kdocs.cn/"};
        std::vector<std::pair<std::wstring,std::wstring>> ordered;std::set<std::wstring> seen;
        for(auto uri:uris){
            auto cookies=co_await manager.GetCookiesAsync(hstring(uri));
            for(auto const& cookie:cookies){
                auto name=std::wstring(cookie.Name());auto value=std::wstring(cookie.Value());
                auto domain=std::wstring(cookie.Domain()),path=std::wstring(cookie.Path());
                if(name.empty())continue;
                auto key=name+L"\n"+domain+L"\n"+path;
                if(!seen.insert(key).second||value.empty())continue;
                if(!value.empty())ordered.emplace_back(std::move(name),std::move(value));
            }
        }
        std::wstring header;
        for(auto& [name,value]:ordered){
            if(!header.empty())header+=L"; ";
            header+=name;header.push_back(L'=');header+=value;
            if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
        }
        co_return hstring(header);
    }
    Windows::Foundation::IAsyncOperation<bool> detect_wps_session_names(WebView2 view){
        // Read only names before an explicit Use click. This is a local hint,
        // not authentication; the original value and provider checks still run.
        auto core=view.CoreWebView2();if(!core)co_return false;
        auto manager=core.CookieManager();bool hasKso=false,hasWps=false;
        const wchar_t* uris[]={L"https://account.wps.cn/",L"https://account.wps.cn/passport/",L"https://account.wps.cn/passport/secure/",L"https://drive.wps.cn/",L"https://www.kdocs.cn/"};
        for(auto uri:uris){
            auto cookies=co_await manager.GetCookiesAsync(hstring(uri));
            for(auto const& cookie:cookies){
                auto name=cookie.Name();
                if(name==L"kso_sid")hasKso=true;
                if(name==L"wps_sid")hasWps=true;
            }
            if(hasKso&&hasWps)co_return true;
        }
        co_return false;
    }
    void wps_login_progress(bool active){
        if(wpsLoginProgress){wpsLoginProgress.IsActive(active);wpsLoginProgress.Visibility(active?Visibility::Visible:Visibility::Collapsed);}
    }
    void wps_login_status(wchar_t const* en,wchar_t const* zh,bool error=false){
        if(wpsLoginStatus){
            wpsLoginStatus.Text(hstring(ui::chinese()?zh:en));wpsLoginStatus.Opacity(error?1.0:.72);
            wpsLoginStatus.Foreground(error?critical_brush(settings_theme()):brush(128,128,128));
        }
    }
    void wps_login_waiting(){
        wps_login_status(L"Complete sign-in on the WPS web page. Scroll down or maximize this window if the page's sign-in button is not visible.",
            L"请在 WPS 网页内完成登录。如未看到网页的登录按钮，请向下滚动或最大化窗口。");
    }
    void wps_login_begin_activity(){
        wpsLoginActivityStarted=std::chrono::steady_clock::now();wpsLoginTimedOut=false;
    }
    bool close_wps_login(){
        if(!wpsLoginOpen&&!wpsLoginWindow&&!wpsLoginView)return false;
        bool closedNormally=bool(wpsLoginView)&&bool(wpsLoginWindow);
        wpsLoginOpen=false;++wpsLoginGeneration;
        if(wpsLoginTimer){try{wpsLoginTimer.Stop();}catch(...){closedNormally=false;}wpsLoginTimer=nullptr;}
        auto view=wpsLoginView;auto window=wpsLoginWindow;
        wpsLoginView=nullptr;wpsLoginStatus=nullptr;wpsLoginUse=nullptr;wpsLoginCancel=nullptr;wpsLoginProgress=nullptr;wpsLoginWindow=nullptr;
        if(view){try{view.Close();}catch(...){closedNormally=false;}}
        if(window){try{window.Close();}catch(...){closedNormally=false;}}
        if(settings)EnableWindow(hwnd(settings),TRUE);
        wpsLoginSessionDetected=false;wpsLoginChecking=false;wpsLoginCapturing=false;wpsLoginCoreReady=false;wpsLoginTimedOut=false;
        return closedNormally;
    }
    winrt::fire_and_forget wps_login_probe(){
        if(!wpsLoginOpen||!wpsLoginCoreReady||wpsLoginChecking||wpsLoginCapturing||!wpsLoginView)co_return;
        auto lifetime=get_strong();auto generation=wpsLoginGeneration;auto view=wpsLoginView;
        wpsLoginChecking=true;wps_login_begin_activity();
        if(wpsLoginUse)wpsLoginUse.IsEnabled(false);
        bool detected=false,failed=false;
        try{detected=co_await detect_wps_session_names(view);}catch(...){failed=true;}
        if(!wpsLoginOpen||generation!=wpsLoginGeneration)co_return;
        wpsLoginChecking=false;wpsLoginTimedOut=false;
        if(wpsLoginCapturing)co_return;
        wps_login_progress(false);
        wpsLoginSessionDetected=!failed&&detected;
        if(wpsLoginUse)wpsLoginUse.IsEnabled(wpsLoginSessionDetected);
        if(failed){
            wps_login_status(L"Could not check local session readiness. The next check will retry; you may cancel and reopen sign-in.",
                L"暂时无法检查本地会话状态。下一次检查会重试；也可以取消并重新打开登录。",true);
        }else if(detected){
            wps_login_status(L"Possible WPS session detected — choose Use this session to verify it.",
                L"检测到可能的 WPS 会话，请点击“使用此会话”进行验证。");
        }else wps_login_waiting();
    }
    void wps_login_tick(){
        if(!wpsLoginOpen)return;
        if(!wpsLoginCoreReady||wpsLoginChecking||wpsLoginCapturing){
            if(std::chrono::steady_clock::now()-wpsLoginActivityStarted>=std::chrono::seconds(15)){
                if(!wpsLoginTimedOut){
                    wpsLoginTimedOut=true;wpsLoginSessionDetected=false;
                    wps_login_progress(false);if(wpsLoginUse)wpsLoginUse.IsEnabled(false);
                    if(wpsLoginCancel)wpsLoginCancel.IsEnabled(true);
                    wps_login_status(L"The local WPS session check is taking longer than expected. You may wait or cancel and reopen sign-in. No sign-in is submitted by CloudSync.",
                        L"本地 WPS 会话检查时间过长。可以等待，或取消后重新打开登录；CloudSync 不会自动提交登录。",true);
                }
            }else if(!wpsLoginTimedOut)wps_login_progress(true);
            return; // Never start a competing asynchronous check.
        }
        // A possible-session hint stays stable until the explicit Use action or Cancel.
        // Use still checks the current nonempty session values and performs provider verification.
        if(wpsLoginSessionDetected)return;
        wps_login_probe();
    }
    winrt::fire_and_forget wps_login_use(std::shared_ptr<wps_ui::WpsSetup> s){
        if(!s||s->closed||wpsLoginChecking||wpsLoginCapturing||!wpsLoginOpen||!wpsLoginSessionDetected||!wpsLoginView||!wpsLoginUse||!wpsLoginCancel||!wpsLoginStatus)co_return;
        auto lifetime=get_strong();auto generation=wpsLoginGeneration;auto view=wpsLoginView;
        // No competing passive check after the user has selected Use.
        wpsLoginCapturing=true;wps_login_begin_activity();wpsLoginUse.IsEnabled(false);
        wps_login_status(L"Capturing WPS session for verification…",L"正在读取 WPS 会话以进行验证…");
        wps_login_progress(true);
        std::wstring cookie;bool failed=false;
        try{auto raw=co_await collect_wps_cookie_header(view);cookie=std::wstring(raw);}catch(...){failed=true;}
        if(!wpsLoginOpen||generation!=wpsLoginGeneration||s->closed){wps_ui::zero_string(cookie);co_return;}
        if(!failed&&wps_cookie_header_signed_in(cookie)&&!cookie.empty()){
            try{cookie=wps_ui::normalize_cookie(cookie);}catch(...){failed=true;}
        }
        if(!failed&&!wps_cookie_header_signed_in(cookie))wps_ui::zero_string(cookie);
        bool timedOut=wpsLoginTimedOut;wpsLoginCapturing=false;wpsLoginTimedOut=false;
        if(!timedOut&&!failed&&!cookie.empty()){
            // Close the WebView only in a later UI dispatcher turn, after the
            // asynchronous session completion and its native callback unwind.
            // The queued action holds no session header; it uses the existing
            // application control and the unchanged normal verification path.
            bool queued=false;
            try{
                auto armed=std::make_shared<bool>(false);
                wpsLoginCapturing=true;
                queued=settings.DispatcherQueue().TryEnqueue([this,lifetime,s,generation,armed]{
                    if(!*armed||!wpsLoginOpen||generation!=wpsLoginGeneration||s->closed)return;
                    try{
                        bool closedNormally=close_wps_login();
                        if(s->closed||wpsLoginOpen||wpsLoginGeneration!=generation+1)return;
                        if(!closedNormally){
                            set_wps_status(s,L"WPS sign-in could not close normally. Session verification was not started.",2);
                            return;
                        }
                        set_wps_status(s,L"WPS session captured. Verifying…",0);
                        wps_verify(s,false);
                    }catch(...){
                        try{if(!s->closed&&!wpsLoginOpen&&wpsLoginGeneration==generation+1)
                            set_wps_status(s,L"WPS session handoff did not complete.",2);}catch(...){}
                    }
                });
                if(queued&&s->cookie){
                    s->cookie.Password(hstring(cookie));
                    *armed=true;
                    wps_ui::zero_string(cookie);
                    co_return;
                }
            }catch(...){}
            // No accepted handoff: leave the login window open and do not verify.
            // The queued action (if any) remains unarmed.
            wpsLoginCapturing=false;wpsLoginSessionDetected=false;
            wps_ui::zero_string(cookie);wps_login_progress(false);
            if(wpsLoginUse)wpsLoginUse.IsEnabled(false);
            if(wpsLoginCancel)wpsLoginCancel.IsEnabled(true);
            wps_login_status(L"Could not queue the session handoff. Please wait for readiness or cancel sign-in.",
                L"暂时无法安排会话交接。请等待会话状态恢复，或取消登录。",true);
            co_return;
        }
        wps_ui::zero_string(cookie);wps_login_progress(false);
        wpsLoginSessionDetected=false;if(wpsLoginUse)wpsLoginUse.IsEnabled(false);
        if(wpsLoginCancel)wpsLoginCancel.IsEnabled(true);
        wps_login_status(timedOut?L"Session capture timed out. Finish sign-in and choose Use this session again after readiness returns.":
            L"Could not verify the local session yet. Finish signing in on the WPS page, then choose Use this session again.",
            timedOut?L"读取会话超时。请完成登录，并在会话状态恢复后再次点击“使用此会话”。":
            L"暂时无法确认本地会话。请在 WPS 网页完成登录，然后再次点击“使用此会话”。",true);
    }
    winrt::fire_and_forget open_wps_web_login(std::shared_ptr<wps_ui::WpsSetup> s){
        if(!s||s->closed||wps_busy(s)||wpsLoginOpen)co_return;
        auto lifetime=get_strong();
        try{
            auto folder=(fs::path(local_app_data())/L"CloudSync"/L"WpsLogin");
            fs::create_directories(folder);
            SetEnvironmentVariableW(L"WEBVIEW2_USER_DATA_FOLDER",folder.c_str());
            wpsLoginWindow=Window();wpsLoginWindow.Title(ui::htr(L"Sign in to WPS 365"));
            auto rootGrid=Grid();row_def(rootGrid,GridUnitType::Auto);row_def(rootGrid,GridUnitType::Star);row_def(rootGrid,GridUnitType::Auto);
            auto header=StackPanel();header.Padding({20,16,20,8});header.Spacing(6);
            header.Children().Append(text(ui::htr(L"Sign in to WPS 365"),20,true));
            header.Children().Append(subdued(ui::chinese()?
                L"请直接在官方 WPS 网页提交登录（必要时滚动或最大化窗口）。CloudSync 本地检查会话 Cookie 的名称，仅在你选择“使用此会话”后读取其值并验证；不会代你提交登录。":
                L"Submit sign-in on the official WPS page (scroll or maximize if needed). CloudSync checks session cookie names locally; it reads their values and verifies only after you choose Use this session. It does not submit sign-in for you."));
            wpsLoginStatus=subdued(L"Opening WPS sign-in…");wpsLoginStatus.TextWrapping(TextWrapping::Wrap);
            Automation::AutomationProperties::SetLiveSetting(wpsLoginStatus,Automation::Peers::AutomationLiveSetting::Polite);header.Children().Append(wpsLoginStatus);
            rootGrid.Children().Append(header);
            wpsLoginView=WebView2();wpsLoginView.Margin({20,0,20,0});Grid::SetRow(wpsLoginView,1);rootGrid.Children().Append(wpsLoginView);
            auto footer=Grid();footer.Padding({20,12,20,16});footer.ColumnSpacing(8);
            col_def(footer,GridUnitType::Auto);col_def(footer,GridUnitType::Star);
            wpsLoginProgress=ProgressRing();wpsLoginProgress.Width(18);wpsLoginProgress.Height(18);wpsLoginProgress.IsActive(true);
            wpsLoginProgress.VerticalAlignment(VerticalAlignment::Center);footer.Children().Append(wpsLoginProgress);
            wpsLoginUse=button(L"Use this session");wpsLoginUse.IsEnabled(false);
            wpsLoginCancel=button(L"Cancel sign-in");
            Automation::AutomationProperties::SetAutomationId(wpsLoginUse,L"WpsLoginUseSession");
            Automation::AutomationProperties::SetAutomationId(wpsLoginCancel,L"WpsLoginCancel");
            auto actions=make_wps_login_action_grid(wpsLoginUse,wpsLoginCancel);
            Grid::SetColumn(actions,1);footer.Children().Append(actions);
            Grid::SetRow(footer,2);rootGrid.Children().Append(footer);
            wpsLoginWindow.Content(rootGrid);
            auto generation=++wpsLoginGeneration;
            wpsLoginWindow.Closed([this,generation](auto&&,auto&&){if(wpsLoginOpen&&generation==wpsLoginGeneration)close_wps_login();});
            wpsLoginUse.Click([this,s,generation](auto&&,auto&&){if(generation==wpsLoginGeneration)wps_login_use(s);});
            wpsLoginCancel.Click([this,generation](auto&&,auto&&){if(generation==wpsLoginGeneration)close_wps_login();});
            auto owner=hwnd(settings);MONITORINFO mi{sizeof(mi)};
            if(!GetMonitorInfoW(MonitorFromWindow(owner,MONITOR_DEFAULTTONEAREST),&mi))throw std::runtime_error("Cannot obtain WPS sign-in work area");
            UINT dpi=GetDpiForWindow(owner);if(!dpi)dpi=96;
            int workWidth=mi.rcWork.right-mi.rcWork.left,workHeight=mi.rcWork.bottom-mi.rcWork.top;
            if(workWidth<=0||workHeight<=0)throw std::runtime_error("Invalid WPS sign-in work area");
            int marginX=std::min(MulDiv(24,dpi,96),workWidth-1),marginY=std::min(MulDiv(24,dpi,96),workHeight-1);
            int width=std::min(MulDiv(1000,dpi,96),workWidth-marginX);
            int height=std::min(std::max(MulDiv(900,dpi,96),workHeight-workHeight/10),workHeight-marginY);
            auto aw=wpsLoginWindow.AppWindow();
            if(auto presenter=aw.Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>()){
                presenter.IsResizable(true);presenter.IsMaximizable(true);
                presenter.PreferredMinimumWidth(box_value(std::min(MulDiv(700,dpi,96),workWidth-marginX)).as<Windows::Foundation::IReference<int32_t>>());
                presenter.PreferredMinimumHeight(box_value(std::min(MulDiv(700,dpi,96),workHeight-marginY)).as<Windows::Foundation::IReference<int32_t>>());
            }
            aw.MoveAndResize({int(mi.rcWork.left)+(workWidth-width)/2,int(mi.rcWork.top)+(workHeight-height)/2,width,height});
            SetWindowLongPtrW(hwnd(wpsLoginWindow),GWLP_HWNDPARENT,reinterpret_cast<LONG_PTR>(hwnd(settings)));
            wpsLoginOpen=true;wpsLoginSessionDetected=false;wpsLoginChecking=false;wpsLoginCapturing=false;wpsLoginCoreReady=false;wps_login_begin_activity();
            EnableWindow(hwnd(settings),FALSE);wpsLoginWindow.Activate();
            try{
                auto view=wpsLoginView;
                wpsLoginTimer=settings.DispatcherQueue().CreateTimer();wpsLoginTimer.Interval(std::chrono::milliseconds(1000));
                wpsLoginTimer.Tick([this,generation](auto&&,auto&&){if(generation==wpsLoginGeneration)wps_login_tick();});wpsLoginTimer.Start();
                co_await view.EnsureCoreWebView2Async();
                if(!wpsLoginOpen||generation!=wpsLoginGeneration)co_return;
                view.Source(Windows::Foundation::Uri(hstring(wps_ui::login_url)));
                wpsLoginCoreReady=true;wpsLoginTimedOut=false;wps_login_progress(false);wps_login_waiting();
            }catch(...){
                if(!wpsLoginOpen||generation!=wpsLoginGeneration)co_return;
                if(wpsLoginTimer){try{wpsLoginTimer.Stop();}catch(...){}wpsLoginTimer=nullptr;}
                wps_login_progress(false);
                wps_login_status(L"The embedded WPS sign-in could not start. Cancel and reopen sign-in.",
                    L"无法启动内嵌 WPS 登录。请取消并重新打开登录。",true);
            }
        }catch(...){close_wps_login();set_wps_status(s,L"Could not open WPS sign-in.",2);}
    }
    // ---- General setup wizard: App glue. The UI lives in setup_wizard.h. ----
    bool workspace_configured(){
        auto savedMode=load_setting(L"Mode");if(savedMode.empty())return false;
        auto savedRoot=load_setting(L"Root");if(savedRoot.empty()&&load_setting(L"RegisteredRoot").empty())return false;
        if(savedMode==L"0"){
            auto secret=load_secret();bool ok=!load_setting(L"Server").empty()&&secret.size()>=16;
            if(!secret.empty()){SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));secret.clear();}return ok;
        }
        auto storage=load_setting(L"StorageConfig");std::error_code ec;
        if(storage.empty()||!fs::is_regular_file(fs::path(storage),ec)||ec)return false;
        if(savedMode==L"2"){
            auto pass=load_secret(L"RepositoryPassword");bool ok=!pass.empty();
            if(!pass.empty()){SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));pass.clear();}return ok;
        }
        if(savedMode==L"3"){try{return std::wstring(read_storage_json(fs::path(storage)).GetNamedString(L"backend"))==L"wps";}catch(...){return false;}}
        return savedMode==L"1";
    }
    bool wizard_should_auto_open(){
        try{
            auto completed=load_setting(L"SetupWizardCompleted"),skipped=load_setting(L"SetupWizardSkipped");
            if(completed.empty()&&skipped.empty()&&!load_setting(L"SetupWizardPendingWps").empty())return true;
            return setup_ui::should_auto_open(completed,skipped,workspace_configured());
        }
        catch(...){return false;}
    }
    setup_ui::Initial wizard_snapshot(){
        setup_ui::Initial value;
        value.mode_index=mode();value.connected=child!=nullptr;
        value.server_url=std::wstring(server.Text());value.token=std::wstring(token.Password());
        value.storage_config=std::wstring(storageConfig.Text());
        value.restic_password=std::wstring(repositoryPassword.Password());value.restic_label=std::wstring(repositoryLabel.Text());
        value.root=std::wstring(root.Text());value.state=std::wstring(state.Text());
        value.remember_token=remember.IsOn();value.cloud_on=cloud.IsOn();value.direct_delete=deleteRemote.IsOn();value.direct_initialize=initializeDirect.IsOn();
        value.native_cloud=nativeCloudPreference;
        try{
            auto json=read_storage_json(fs::path(value.storage_config));
            if(std::wstring(json.GetNamedString(L"backend"))==L"wps"){
                auto options=storage_map(json,L"options");
                value.wps_conflict_keep_both=!(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest");
                value.wps_delete=wps_ui::LegacyDeletion::read(options).both();
                value.wps_cloud_on=setup_ui::wps_cloud_config(options).value_or(false);
            }
        }catch(...){}
        value.configured=workspace_configured();
        return value;
    }
    void wizard_restore(setup_ui::Initial const& value){
        storageMode.SelectedIndex(std::clamp(value.mode_index,0,3));
        server.Text(hstring(value.server_url));token.Password(hstring(value.token));
        storageConfig.Text(hstring(value.storage_config));repositoryPassword.Password(hstring(value.restic_password));
        repositoryLabel.Text(hstring(value.restic_label));root.Text(hstring(value.root));state.Text(hstring(value.state));
        remember.IsOn(value.remember_token);cloud.IsOn(value.cloud_on);deleteRemote.IsOn(value.direct_delete);initializeDirect.IsOn(value.direct_initialize);
        nativeCloudPreference=value.native_cloud;
        refresh_storage_summary();refresh_wps_card();update_mode_cards();
    }
    // Persist a non-secret resume point only for a first-run WPS wizard.
    // The credential itself remains in the existing DPAPI-managed storage
    // configuration. This key is not Mode/Root/StorageConfig and cannot make
    // an unfinished wizard auto-connect.
    bool remember_pending_wps_setup(std::wstring const& config,std::wstring const& local,std::wstring const& index) noexcept{
        if(!read_checked_profile_mode())return false;
        if(wizardActive)wizardReturnWorkspace.clear(); // Do not label an attempted resume-point write pristine.
        try{
            if(child||!load_setting(L"SetupWizardCompleted").empty()||(wizardOriginal.configured&&load_setting(L"SetupWizardPendingWps").empty()))return true;
            auto path=fs::path(config);
            if(path.extension()!=L".json"||!fs::is_regular_file(path)||
                !fs::equivalent(path.parent_path(),managed_storage_directory()))return false;
            StorageJson pending;
            pending.Insert(L"config",StorageValue::CreateStringValue(hstring(path.wstring())));
            pending.Insert(L"root",StorageValue::CreateStringValue(hstring(local)));
            pending.Insert(L"state",StorageValue::CreateStringValue(hstring(index)));
            pending.Insert(L"polling",StorageValue::CreateStringValue(hstring(wpsPolling)));
            save_setting(L"SetupWizardPendingWps",std::wstring(pending.Stringify()));
            return flush_direct_setup_settings();
        }catch(...){return false;}
    }
    void restore_pending_wps_setup(setup_ui::Initial& value){
        if(value.connected)return;
        try{
            if(!load_setting(L"SetupWizardCompleted").empty())return;
            auto raw=load_setting(L"SetupWizardPendingWps");if(raw.empty())return;
            auto pending=StorageJson::Parse(hstring(raw));
            auto path=fs::path(std::wstring(pending.GetNamedString(L"config")));
            if(path.extension()!=L".json"||!fs::is_regular_file(path)||
                !fs::equivalent(path.parent_path(),managed_storage_directory()))return;
            auto json=read_storage_json(path);
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")return;
            auto options=storage_map(json,L"options");
            auto pendingRoot=std::wstring(pending.GetNamedString(L"root"));
            auto pendingState=std::wstring(pending.GetNamedString(L"state"));
            auto polling=std::wstring(pending.GetNamedString(L"polling",L"60"));
            if(!polling.empty()&&polling.size()<=4&&polling.find_first_not_of(L"0123456789")==std::wstring::npos){
                auto seconds=std::stoul(polling);if(seconds>=10&&seconds<=3600)wpsPolling=polling;
            }
            value.mode_index=3;value.resume_wps=true;value.storage_config=path.wstring();
            value.root=std::move(pendingRoot);value.state=std::move(pendingState);
            value.wps_conflict_keep_both=!(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest");
            value.wps_delete=wps_ui::LegacyDeletion::read(options).both();
            value.wps_cloud_on=setup_ui::wps_cloud_config(options).value_or(false);
        }catch(...){}
    }
    void open_setup_wizard(bool returnToWorkspaceOnCancel=false,bool preselectExplicitFreshWps=false){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);return;}
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        if(seed_only_ui_blocking()){settings_message(L"Wait for the dedicated WPS test outcome and cleanup.",2);return;}
#endif
        require_known_profile_mode();
        if(quitting||wizardActive||!setupWizard)return;
        try{
            wizardOriginal=wizard_snapshot();
            wizardReturnWorkspace=returnToWorkspaceOnCancel?profileId:std::wstring{};
            wizardActive=true;refresh_quit_instance();
            show_settings(0);
            auto initial=wizardOriginal;
            restore_pending_wps_setup(initial);
            if(preselectExplicitFreshWps){
                // Only the explicit independently-qualified fresh workspace launch may choose WPS.
                // Do not manufacture a completed/resumed configuration to set the radio state.
                if(!freshWorkspaceSetupRequested||initial.mode_index!=3||initial.configured||initial.connected||initial.resume_wps||!initial.storage_config.empty()||
                   initial.root!=freshWorkspaceRoot||initial.state!=freshWorkspaceIndex)throw std::runtime_error("Fresh WPS initial choice no longer qualifies");
                initial.preselect_explicit_fresh_wps=true;
            }
            setupWizard->open(initial);
            trace("wizard: opened");
        }catch(...){wizardActive=false;refresh_quit_instance();wizardReturnWorkspace.clear();throw;}
    }
    void wizard_open_wps(){
        if(!setupWizard||!setupWizard->active()||child||wpsSetup||storageEditorOpen)return;
        root.Text(hstring(setupWizard->local_folder()));state.Text(hstring(setupWizard->state_folder()));
        storageMode.SelectedIndex(3);
        storageConfig.Text(hstring(setupWizard->storage_config()));
        edit_wps_setup(true);
    }
    void wizard_edit_storage(){
        if(!setupWizard||!setupWizard->active()||storageEditorOpen||storageTestBusy||quitting)return;
        auto value=trim_copy(setupWizard->storage_config());
        bool usable=false;
        if(!value.empty()){
            try{auto backend=lower_copy(std::wstring(read_storage_json(fs::path(value)).GetNamedString(L"backend")));usable=backend!=L"wps";}catch(...){}
        }
        storageConfig.Text(hstring(usable?value:L""));
        edit_storage();
    }
    enum class DirectPendingState{Missing,Pending,AccessDenied,WrongType,Unsupported,Unreadable};
    struct DirectPendingRecord{DirectPendingState state;std::wstring id;};
    static constexpr wchar_t directPendingValueName[]=L"SetupWizardPendingDirect";
    static constexpr wchar_t directCompletionValueName[]=L"SetupWizardDirectFirstPass";
    static DirectPendingRecord direct_setup_record(wchar_t const* name){
        // Strict REG_SZ bytes and terminator; no expansion or fallback from denied to absent.
        HKEY key{};
        auto result=RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_QUERY_VALUE,&key);
        if(result==ERROR_FILE_NOT_FOUND)return {DirectPendingState::Missing,{}};
        if(result==ERROR_ACCESS_DENIED)return {DirectPendingState::AccessDenied,{}};
        if(result!=ERROR_SUCCESS)return {DirectPendingState::Unreadable,{}};
        wchar_t value[42]{};DWORD type=REG_NONE,bytes=sizeof(value);
        result=RegQueryValueExW(key,name,nullptr,&type,reinterpret_cast<BYTE*>(value),&bytes);
        RegCloseKey(key);
        if(result==ERROR_FILE_NOT_FOUND)return {DirectPendingState::Missing,{}};
        if(result==ERROR_ACCESS_DENIED)return {DirectPendingState::AccessDenied,{}};
        if(result!=ERROR_SUCCESS&&result!=ERROR_MORE_DATA)return {DirectPendingState::Unreadable,{}};
        if(type!=REG_SZ)return {DirectPendingState::WrongType,{}};
        if(result==ERROR_MORE_DATA||bytes!=sizeof(value)||value[41]!=L'\0'||
           std::wstring_view(value,4)!=L"v2:{"||value[40]!=L'}')return {DirectPendingState::Unsupported,{}};
        for(size_t i=4;i<40;++i){
            auto ch=value[i];
            if(i==12||i==17||i==22||i==27){if(ch!=L'-')return {DirectPendingState::Unsupported,{}};}
            else if(!(ch>=L'0'&&ch<=L'9')&&!(ch>=L'A'&&ch<=L'F')&&!(ch>=L'a'&&ch<=L'f'))
                return {DirectPendingState::Unsupported,{}};
        }
        return {DirectPendingState::Pending,std::wstring(value,41)};
    }
    static std::wstring new_direct_setup_id(){
        GUID guid{};check_hresult(CoCreateGuid(&guid));wchar_t value[39]{};
        if(StringFromGUID2(guid,value,39)!=39)throw std::runtime_error("Could not identify this Direct setup attempt");
        return L"v2:"+std::wstring(value);
    }
    static bool pristine_direct_first_use_profile(){
        // An unconfigured-looking form is not enough. Any existing setup or
        // binding record means this is not a provably fresh profile.
        HKEY key{};auto open=RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_QUERY_VALUE,&key);
        if(open==ERROR_FILE_NOT_FOUND)return true;
        if(open!=ERROR_SUCCESS)throw std::runtime_error("CloudSync could not verify this setup. Review workspace settings.");
        bool pristine=true,readable=true;
        for(auto name:{L"SetupWizardCompleted",L"Mode",L"Root",L"State",L"StorageConfig",L"RegisteredRoot",L"RegisteredState",L"RegisteredEndpoint",L"ShellRoot"}){
            DWORD size=0;
            auto result=RegQueryValueExW(key,name,nullptr,nullptr,nullptr,&size);
            if(result==ERROR_SUCCESS){pristine=false;continue;}
            if(result!=ERROR_FILE_NOT_FOUND){readable=false;break;}
        }
        RegCloseKey(key);
        if(!readable)throw std::runtime_error("CloudSync could not verify this setup. Review workspace settings.");
        return pristine;
    }
    static bool flush_direct_setup_settings() noexcept{
        HKEY key{};
        if(RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_QUERY_VALUE,&key)!=ERROR_SUCCESS)return false;
        auto result=RegFlushKey(key);RegCloseKey(key);
        return result==ERROR_SUCCESS;
    }
    enum class DirectPendingStartup{Legacy,Review,ConfirmedCleaned,ConfirmedNeedsReview};
    static bool direct_setup_has_matching_completion_proof(){
        auto pending=direct_setup_record(directPendingValueName);
        auto proof=direct_setup_record(directCompletionValueName);
        return pending.state==DirectPendingState::Pending&&proof.state==DirectPendingState::Pending&&
            pending.id==proof.id;
    }
    static bool recorded_direct_first_pass(std::wstring const& id){
        auto wanted=direct_setup_record(directPendingValueName);
        auto proof=direct_setup_record(directCompletionValueName);
        return wanted.state==DirectPendingState::Pending&&wanted.id==id&&
            proof.state==DirectPendingState::Pending&&proof.id==id&&
            load_setting(L"SetupWizardCompleted")==L"1"&&load_setting(L"Mode")==L"1"&&load_setting(L"DirectInitialize")==L"0";
    }
    DirectPendingStartup review_unfinished_direct_startup(){
        auto pending=direct_setup_record(directPendingValueName);
        if(pending.state==DirectPendingState::Missing)return DirectPendingStartup::Legacy;
        if(pending.state!=DirectPendingState::Pending)return DirectPendingStartup::Review;
        auto savedMode=load_setting(L"Mode");
        bool completedOtherMode=(savedMode==L"0"||savedMode==L"2"||savedMode==L"3")&&load_setting(L"SetupWizardCompleted")==L"1";
        if(completedOtherMode)return DirectPendingStartup::Legacy;
        if(!recorded_direct_first_pass(pending.id))return DirectPendingStartup::Review;
        // Re-flush and recheck proof for this exact first-use attempt in this profile.
        if(!flush_direct_setup_settings()||!recorded_direct_first_pass(pending.id)||
           RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,directPendingValueName)!=ERROR_SUCCESS)
            return DirectPendingStartup::ConfirmedNeedsReview;
        return DirectPendingStartup::ConfirmedCleaned;
    }
    setup_ui::ConnectResult wizard_connect(setup_ui::Final const& final,std::wstring& error){
        wizardReturnWorkspace.clear(); // Only a pre-Connect Cancel returns to the workspace CTA.
        try{
            if(connection_transition())throw std::runtime_error("Wait for the current connection change to finish.");
            require_known_profile_mode();
            if(final.mode_index<0||final.mode_index>3||setup_ui::settings_mode_index(final.mode)!=final.mode_index)throw hresult_error(E_FAIL,hstring(unsupported_profile_mode_message()));
            trace("wizard_connect: begin");
            std::wstring trackedDirectId;
            if(final.mode==setup_ui::Mode::Direct){
                if(direct_setup_has_matching_completion_proof())
                    throw std::runtime_error("A previous Direct setup completed. Restart to review its remaining setup marker before changing Direct settings.");
                auto pending=direct_setup_record(directPendingValueName);
                if(pending.state!=DirectPendingState::Missing&&pending.state!=DirectPendingState::Pending)
                    throw std::runtime_error("CloudSync could not verify this setup. Review workspace settings.");
                bool fresh=pending.state==DirectPendingState::Missing&&!child&&!wizardOriginal.configured&&pristine_direct_first_use_profile();
                if(fresh||pending.state==DirectPendingState::Pending){
                    if(child)throw std::runtime_error("Disconnect before continuing this Direct setup.");
                    trackedDirectId=fresh?new_direct_setup_id():pending.id;
                    if(fresh)save_setting(directPendingValueName,trackedDirectId);
                    auto written=direct_setup_record(directPendingValueName);
                    if(written.state!=DirectPendingState::Pending||written.id!=trackedDirectId||
                       !flush_direct_setup_settings())
                        throw std::runtime_error("CloudSync could not save the pending Direct setup. Nothing was started.");
                }
            }
            // Do not start a first-run WPS agent if its non-secret resume point could not be saved.
            if(final.mode==setup_ui::Mode::Wps&&!remember_pending_wps_setup(final.storage_config,final.root,final.state))
                throw std::runtime_error(to_string(hstring(ui::chinese()?L"无法保存首次 WPS 设置。尚未开始同步，请检查设置后重试。":L"Could not save the initial WPS setup. Synchronization has not started. Review settings and retry.")));
            const bool preserveFirstWizardHold=first_wizard_retry_hold::arm(!load_setting(L"SetupWizardCompleted").empty(),child!=nullptr,
                final.mode==setup_ui::Mode::Wps,final.mode==setup_ui::Mode::Server&&final.on_demand);
            // Durable existing manual-connect marker covers process exit or restart before the first pass.
            // It is not permission to remove or rebind any Cloud Filter registration.
            if(preserveFirstWizardHold){
                try{hold_automatic_connection();}
                catch(...){throw std::runtime_error(to_string(hstring(ui::chinese()?L"无法保存首次同步进度。尚未开始同步，请检查设置后重试。":
                    L"Could not save the initial synchronization progress. Synchronization has not started. Review settings and retry.")));}
            }
            storageMode.SelectedIndex(std::clamp(final.mode_index,0,3));
            server.Text(hstring(final.server_url));token.Password(hstring(final.token));remember.IsOn(final.remember_token);
            storageConfig.Text(hstring(final.storage_config));repositoryPassword.Password(hstring(final.restic_password));repositoryLabel.Text(hstring(final.restic_label));
            root.Text(hstring(final.root));state.Text(hstring(final.state));
            if(final.mode==setup_ui::Mode::Direct){
                deleteRemote.IsOn(final.delete_propagation);
                initializeDirect.IsOn(final.direct_initialize);
            }
            if(final.mode==setup_ui::Mode::Server){
                nativeCloudPreference=final.on_demand;
                cloud.IsOn(final.on_demand);
            }
            update_mode_cards();refresh_storage_summary();refresh_wps_card();
            if(child){stop_agent(true);return setup_ui::ConnectResult::Reconnecting;}
            trace("wizard_connect: launching");launch(preserveFirstWizardHold);trace("wizard_connect: launch returned");
            if(!trackedDirectId.empty()){
                if(!child||connectedWorkspaceMode!=1)throw std::runtime_error("Could not start synchronization agent. Review the activity log.");
                directPendingFirstUseId=std::move(trackedDirectId);directPendingFirstChild=child;
            }
            return setup_ui::ConnectResult::Starting;
        }catch(hresult_error const& e){error=std::wstring(e.message());return setup_ui::ConnectResult::Failed;}
        catch(std::exception const& e){error=std::wstring(to_hstring(e.what()));return setup_ui::ConnectResult::Failed;}
    }
    void wizard_mount(){
        try{
            if(trim_copy(std::wstring(mountPoint.Text())).empty()){
                auto point=next_free_drive_letter();
                if(point.empty())throw std::runtime_error("No free drive letter is available. Choose a folder in the Cloud drive card of Help & settings.");
                mountPoint.Text(hstring(point));
            }
            mount_drive();
        }catch(hresult_error const& e){settings_failure(L"Could not mount the Cloud drive: ",std::wstring(e.message()));}
        catch(std::exception const& e){settings_failure(L"Could not mount the Cloud drive: ",std::wstring(to_hstring(e.what())));}
    }
    void wizard_after_connected(bool mount_after){
        if(!read_checked_profile_mode()){settings_message(unsupported_profile_mode_message(),2);return;}
        // Save success before clearing the pending marker. If interrupted
        // between these writes, a completed flag already prevents draft resume.
        bool recorded=false,durableDirect=false,guardedRetryUnconfirmed=false;
        if(directPendingFirstChild){
            if(directPendingFullPass&&child==directPendingFirstChild&&connectedWorkspaceMode==1&&!directPendingFirstUseId.empty()){
                try{
                    auto pending=direct_setup_record(directPendingValueName);
                    if(pending.state!=DirectPendingState::Pending||pending.id!=directPendingFirstUseId)
                        throw std::runtime_error("Direct setup marker changed");
                    // A completed first initialization is explicit and one-shot. Do not carry it into startup.
                    save_setting(L"DirectInitialize",L"0");
                    save_setting(L"SetupWizardCompleted",L"1");
                    // Write distinct proof only after the tracked child's real first full pass.
                    save_setting(directCompletionValueName,directPendingFirstUseId);
                    if(!flush_direct_setup_settings()||!recorded_direct_first_pass(directPendingFirstUseId))
                        throw std::runtime_error("Direct setup completion could not be verified");
                    durableDirect=true;initializeDirect.IsOn(false);
                    recorded=RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,directPendingValueName)==ERROR_SUCCESS;
                    if(recorded)RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"SetupWizardSkipped");
                }catch(...){}
            }
        }else if(firstWizardRetryHoldChild){
            // The guarded child must be the live, non-transitioning first-pass child.
            // Persist completion before removing the resumable WPS draft, and only
            // release the manual-connect hold after readback and durable flush.
            const bool matchingChild=child==firstWizardRetryHoldChild&&!quitting&&!restart&&!detaching;
            bool flushed=false;
            if(matchingChild){
                try{
                    save_setting(L"SetupWizardCompleted",L"1");
                    recorded=true;
                    flushed=flush_direct_setup_settings()&&load_setting(L"SetupWizardCompleted")==L"1";
                    if(flushed){
                        const auto skip=RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"SetupWizardSkipped");
                        const auto pending=RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"SetupWizardPendingWps");
                        flushed=(skip==ERROR_SUCCESS||skip==ERROR_FILE_NOT_FOUND)&&
                            (pending==ERROR_SUCCESS||pending==ERROR_FILE_NOT_FOUND)&&flush_direct_setup_settings();
                    }
                }catch(...){flushed=false;}
            }
            if(first_wizard_retry_hold::release(true,matchingChild,recorded,flushed)){
                try{
                    save_setting(L"ManualDisconnectV1",L"0");
                    if(!flush_direct_setup_settings()||load_setting(L"ManualDisconnectV1")!=L"0")
                        throw std::runtime_error("Automatic reconnect setting could not be confirmed");
                }catch(...){
                    // A failed durable clear may already have changed the in-memory
                    // registry view. Re-arm conservatively, and report uncertainty.
                    try{hold_automatic_connection();}catch(...){}
                    guardedRetryUnconfirmed=true;
                    add_log(ui::chinese()?L"无法确认自动重连设置。":L"Automatic reconnect setting could not be confirmed.");
                }
            }else{recorded=false;guardedRetryUnconfirmed=true;}
            firstWizardRetryHoldChild=nullptr;
        }else{
            try{save_setting(L"SetupWizardCompleted",L"1");recorded=true;RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"SetupWizardSkipped");RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"SetupWizardPendingWps");}catch(...){}
        }
        refresh_storage_summary();refresh_wps_card();update_mode_cards();
        if(guardedRetryUnconfirmed){
            const std::wstring warning=ui::chinese()?L"首轮同步已完成，但无法确认设置记录或自动重连。重启前请检查设置，如有需要请手动连接。":
                L"The first sync completed, but setup recording or automatic reconnect could not be confirmed. Review settings before restarting and reconnect manually if needed.";
            if(setupWizard)setupWizard->set_completion_recording_warning(warning);
            settings_message(warning,2);
        }else if(durableDirect&&!recorded){
            settings_message(ui::chinese()?L"首轮同步已完成，但待办标记暂未清除。重开后仅复核该标记，不会自动开始连接。":
                L"The first sync completed, but its setup marker was not cleared. Restart to review the marker without starting a connection.",2);
        }else if(!wasError||!recorded)settings_message(recorded?L"Setup complete. CloudSync is connected.":L"First synchronization completed, but setup completion could not be saved. Review settings before restarting.",recorded?1:2);
        if(mount_after&&(!directPendingFirstChild||recorded))wizard_mount();
    }
    void wizard_closed(bool skipped,bool connected){
        std::wstring returnWorkspace;returnWorkspace.swap(wizardReturnWorkspace);
        directPendingFirstChild=nullptr;directPendingFullPass=false;directPendingFirstUseId.clear();
        wizardActive=false;refresh_quit_instance();
        if(!connected){
            try{wizard_restore(wizardOriginal);}catch(...){}
            if(skipped){
                try{require_known_profile_mode();save_setting(L"SetupWizardSkipped",L"1");RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"SetupWizardCompleted");}catch(...){}
                if(read_checked_profile_mode())settings_message(L"You can run the Setup wizard anytime from Help & settings.",0);else settings_message(unsupported_profile_mode_message(),2);
            }
        }else{
            refresh_storage_summary();refresh_wps_card();update_mode_cards();
        }
        if(!wizardOriginal.token.empty()){SecureZeroMemory(wizardOriginal.token.data(),wizardOriginal.token.size()*sizeof(wchar_t));wizardOriginal.token.clear();}
        if(!wizardOriginal.restic_password.empty()){SecureZeroMemory(wizardOriginal.restic_password.data(),wizardOriginal.restic_password.size()*sizeof(wchar_t));wizardOriginal.restic_password.clear();}
        trace("wizard: closed");
        if(skipped||connected||quitting||rebuilding||child||returnWorkspace.empty()||returnWorkspace!=profileId||
           !settingsVisible||!settings||!navigation||navigation.SelectedIndex()!=0||selected_workspace_id()!=returnWorkspace||!connect)return;
        try{
            if(!use_workspace_setup_action())return;
            navigation.SelectedIndex(1);
            auto weak=get_weak();auto button=winrt::make_weak(connect);
            settings.DispatcherQueue().TryEnqueue([weak,button,returnWorkspace]{
                auto owner=weak.get();auto target=button.get();
                if(!owner||!target||owner->quitting||owner->rebuilding||owner->wizardActive||owner->child||
                   !owner->settingsVisible||!owner->navigation||owner->navigation.SelectedIndex()!=1||
                   profileId!=returnWorkspace||owner->selected_workspace_id()!=returnWorkspace||
                   target!=owner->connect||!owner->workspaceConnectGuided||!target.IsEnabled())return;
                try{if(!owner->use_workspace_setup_action())return;target.StartBringIntoView();target.Focus(FocusState::Programmatic);}catch(...){}
            });
        }catch(...){/* Cancel already completed; do not change the result if focus could not be restored. */}
    }
    setup_ui::Host wizard_host(){
        setup_ui::Host host;
        host.theme=[this]{return settings_theme();};
        host.admit_profile=[](){require_known_profile_mode();};
        host.snapshot=[this]{return wizard_snapshot();};
        host.browse=[this](TextBox const& target,bool directory){browse(target,directory);};
        host.open_wps=[this]{wizard_open_wps();};
        host.remember_wps_selection=[this](std::wstring const& config,std::wstring const& local,std::wstring const& index){return remember_pending_wps_setup(config,local,index);};
        host.edit_storage=[this]{wizard_edit_storage();};
        host.connect=[this](setup_ui::Final const& final,std::wstring& error){return wizard_connect(final,error);};
        host.stop_connecting=[this]{stop_agent(false);};
        host.can_resume_first_sync=[this]{return paused&&pause_action_enabled();};
        host.resume_first_sync=[this]{resume();};
        host.connected=[this](bool mount_after){wizard_after_connected(mount_after);};
        host.mount=[this]{wizard_mount();};
        host.open_folder=[this]{safe([this]{open_folder();});};
        host.closed=[this](bool skipped,bool connected){wizard_closed(skipped,connected);};
        return host;
    }
    winrt::fire_and_forget edit_wps_setup(bool fromWizard=false){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);co_return;}
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        if(seed_only_ui_blocking()){settings_message(L"Wait for the dedicated WPS test outcome and cleanup.",2);co_return;}
#endif
        if(!read_checked_profile_mode()){settings_message(unsupported_profile_mode_message(),2);if(fromWizard&&setupWizard)setupWizard->external_error(unsupported_profile_mode_message());co_return;}
        if(wpsSetup||storageEditorOpen||storageTestBusy||quitting)co_return;
        auto lifetime=get_strong();
        if(child){settings_message(L"Disconnect before changing WPS 365 settings.",0);co_return;}
        if(stale_wps_registered_configuration()){offer_fresh_workspace_recovery();co_return;}
        wizardWpsDefaults=fromWizard;
        try{
            auto s=make_wps_setup();wpsSetup=s;
            // A dialog can remain open while its owner is resized. Recompute
            // only its caps, never scroll position, focus, selection or state.
            // The revoker also disconnects on exception/coroutine unwind.
            auto themeRoot=settings.Content().as<FrameworkElement>();
            auto sizeHook=themeRoot.SizeChanged(winrt::auto_revoke,[weak=std::weak_ptr<wps_ui::WpsSetup>(s)](auto const&,SizeChangedEventArgs const& e){
                if(auto setup=weak.lock();setup&&!setup->closed){
                    const auto width=settings_window_layout::wps_dialog_max_width(e.NewSize().Width);
                    const auto height=settings_window_layout::wps_setup_scroll_max_height(e.NewSize().Height);
                    if(setup->dialog.MaxWidth()!=width)setup->dialog.MaxWidth(width);
                    if(setup->scroll.MaxHeight()!=height)setup->scroll.MaxHeight(height);
                }
            });
            s->themeHooked=true;
            s->themeToken=themeRoot.ActualThemeChanged([this,s](FrameworkElement const&,auto&&){
                if(!s||s->closed)return;
                s->dialog.RequestedTheme(settings_theme());update_wps_review(s);update_wps_scope(s);
                set_wps_status(s,std::wstring(s->status.Text()),s->statusKind);
            });
            auto operation=s->dialog.ShowAsync();
            if(!s->savedCookie.empty())wps_verify(s,true);
            auto result=co_await operation;
            s->closed=true;
            sizeHook.revoke();
            if(wpsLoginOpen||wpsLoginWindow||wpsLoginView)close_wps_login();
            if(s->themeHooked){themeRoot.ActualThemeChanged(s->themeToken);s->themeHooked=false;}
            wpsSetup.reset();
            if(s->saved){
                if(fromWizard){
                    refresh_storage_summary();refresh_wps_card();update_mode_cards();
                    auto pendingSaved=remember_pending_wps_setup(std::wstring(storageConfig.Text()),std::wstring(root.Text()),std::wstring(state.Text()));
                    if(setupWizard){setupWizard->after_wps_result(true,std::wstring(storageConfig.Text()),std::wstring(root.Text()),std::wstring(state.Text()));
                        if(!pendingSaved)setupWizard->external_error(ui::chinese()?L"WPS 配置已保存，但无法保存向导进度。请保持向导打开，检查设置后重试连接；进度保存成功前不会开始同步。":
                            L"WPS configuration was saved, but setup progress could not be saved. Keep this wizard open and review settings before choosing Connect; sync will not start until progress is saved.");}
                }else{
                    bool applied=true;
                    try{persist();}catch(hresult_error const& e){applied=false;settings_failure(L"WPS 365 settings were saved, but could not be applied: ",std::wstring(e.message()));}
                    catch(std::exception const& e){applied=false;settings_failure(L"WPS 365 settings were saved, but could not be applied: ",std::wstring(to_hstring(e.what())));}
                    refresh_storage_summary();refresh_wps_card();
                    if(applied){
                        if(result==ContentDialogResult::Primary){
                            try{launch();}catch(hresult_error const& e){settings_failure(L"WPS 365 settings were saved, but connecting failed: ",std::wstring(e.message()));}
                            catch(std::exception const& e){settings_failure(L"WPS 365 settings were saved, but connecting failed: ",std::wstring(to_hstring(e.what())));}
                            if(!child){connect.IsEnabled(true);disconnect.IsEnabled(false);}
                        }else{
                            connect.IsEnabled(true);settings_message(L"WPS 365 configuration saved. Select Connect to start synchronizing.",1);
                        }
                    }
                }
            }else if(fromWizard&&setupWizard){
                setupWizard->after_wps_result(false,L"",L"",L"");
            }
        }catch(hresult_error const& e){wpsSetup.reset();if(!quitting){settings_failure(L"WPS 365 setup failed: ",std::wstring(e.message()));if(fromWizard&&setupWizard)setupWizard->external_error(ui::tr(L"WPS 365 setup failed: ")+std::wstring(e.message()));}}
        catch(std::exception const& e){wpsSetup.reset();if(!quitting){settings_failure(L"WPS 365 setup failed: ",std::wstring(to_hstring(e.what())));if(fromWizard&&setupWizard)setupWizard->external_error(ui::tr(L"WPS 365 setup failed: ")+std::wstring(to_hstring(e.what())));}}
        wizardWpsDefaults=false;
    }
    winrt::fire_and_forget edit_storage(bool import=false){
        if(freshRecoveryBusy){settings_message(fresh_recovery_wait_message(),2);co_return;}
        if(!read_checked_profile_mode()){settings_message(unsupported_profile_mode_message(),2);co_return;}
        if(storageEditorOpen||storageTestBusy||quitting)co_return;
        auto lifetime=get_strong();storageEditorOpen=true;
        try{
            if(child)throw std::runtime_error("Disconnect before editing storage configuration");
            std::wstring current(storageConfig.Text()),source=current;
            auto owner=settings;auto selectedMode=mode();
            if(import){
                ContentDialog picker;auto root=owner.Content().as<FrameworkElement>();
                picker.XamlRoot(root.XamlRoot());picker.RequestedTheme(root.ActualTheme());
                picker.Title(box_value(ui::htr(L"Import JSON configuration…")));
                picker.PrimaryButtonText(ui::htr(L"Next"));picker.CloseButtonText(ui::htr(L"Cancel"));
                picker.DefaultButton(ContentDialogButton::Close);
                StackPanel form;form.Spacing(8);
                TextBox selected;selected.Header(box_value(ui::htr(L"Configuration file")));
                Automation::AutomationProperties::SetAutomationId(selected,L"StorageImportPath");
                Automation::AutomationProperties::SetName(selected,ui::htr(L"Configuration file"));
                form.Children().Append(selected);
                auto choose=button(L"Choose configuration file…");
                Automation::AutomationProperties::SetAutomationId(choose,L"StorageImportBrowse");
                Automation::AutomationProperties::SetName(choose,ui::htr(L"Choose configuration file…"));
                form.Children().Append(choose);
                TextBlock invalid;invalid.TextWrapping(TextWrapping::Wrap);
                invalid.Foreground(critical_brush(root.ActualTheme()));
                Automation::AutomationProperties::SetLiveSetting(invalid,Automation::Peers::AutomationLiveSetting::Assertive);
                form.Children().Append(invalid);picker.Content(form);
                auto showInvalid=[invalid]{invalid.Text(ui::htr(L"Configuration file is unavailable or invalid"));};
                selected.TextChanged([invalid](auto&&,auto&&){invalid.Text(hstring{});});
                choose.Click([this,selected,showInvalid](auto&&,auto&&){
                    try{browse(selected,false);}catch(...){showInvalid();}
                });
                picker.PrimaryButtonClick([selected,&source,showInvalid](auto const&,ContentDialogButtonClickEventArgs const& args){
                    try{
                        auto value=trim_copy(std::wstring(selected.Text()));
                        // Resolve explicit filesystem paths as Shell files, like Browse; never resolve relative names.
                        std::replace(value.begin(),value.end(),L'/',L'\\');
                        if(value.find(L'\0')!=std::wstring::npos||!fs::path(value).is_absolute()||
                            value.starts_with(L"\\\\?\\")||value.starts_with(L"\\\\.\\"))
                            throw std::runtime_error("Invalid import path");
                        com_ptr<IShellItem> item;
                        check_hresult(SHCreateItemFromParsingName(value.c_str(),nullptr,IID_PPV_ARGS(item.put())));
                        SFGAOF attributes{};check_hresult(item->GetAttributes(SFGAO_FILESYSTEM|SFGAO_FOLDER,&attributes));
                        if(!(attributes&SFGAO_FILESYSTEM)||(attributes&SFGAO_FOLDER))
                            throw std::runtime_error("Import path is not a filesystem file");
                        PWSTR path=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&path));
                        try{source.assign(path);}catch(...){CoTaskMemFree(path);throw;}
                        CoTaskMemFree(path);
                    }catch(...){args.Cancel(true);showInvalid();}
                });
                if(co_await picker.ShowAsync()!=ContentDialogResult::Primary){storageEditorOpen=false;co_return;}
                if(quitting){storageEditorOpen=false;co_return;}
                if(child||settings!=owner||mode()!=selectedMode||std::wstring(storageConfig.Text())!=current)
                    throw std::runtime_error("Storage selection changed. Reopen Configure storage.");
            }
            winrt::apartment_context editorUi;
            co_await winrt::resume_background();
            auto capabilitiesRaw=probe_transport_capabilities();
            co_await editorUi;
            if(quitting){storageEditorOpen=false;co_return;}
            if(child||(import&&(settings!=owner||mode()!=selectedMode))||std::wstring(storageConfig.Text())!=current)
                throw std::runtime_error("Storage selection changed. Reopen Configure storage.");
            StorageEditor editor(settings,source,parse_transport_capabilities(capabilitiesRaw));
            TextBlock error;error.TextWrapping(TextWrapping::Wrap);error.Foreground(critical_brush(settings_theme()));
            Automation::AutomationProperties::SetLiveSetting(error,Automation::Peers::AutomationLiveSetting::Assertive);
            editor.dialog.ActualThemeChanged([error](FrameworkElement const& sender,auto&&){error.Foreground(critical_brush(sender.ActualTheme()));});
            editor.form.Children().Append(error);
            editor.dialog.PrimaryButtonClick([this,&editor,&current,&error,import,owner,selectedMode](auto const&,ContentDialogButtonClickEventArgs const& args){
                try{
                    require_known_profile_mode();
                    if(import&&(quitting||child||settings!=owner||mode()!=selectedMode||std::wstring(storageConfig.Text())!=current))
                        throw std::runtime_error("Storage selection changed. Reopen Configure storage.");
                    auto [json,secrets]=editor.configuration();
                    auto boundMode=load_setting(L"Mode"),boundConfig=load_setting(L"StorageConfig");
                    bool boundWorkspace=(boundMode==L"1"||boundMode==L"2")&&
                        (!load_setting(L"Root").empty()||!load_setting(L"RegisteredRoot").empty())&&
                        (!load_setting(L"State").empty()||!load_setting(L"RegisteredState").empty());
                    if(boundWorkspace&&storage_ca_change_requires_reverification(boundConfig,json)){
                        for(auto& [name,value]:secrets)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
                        throw std::runtime_error("Changing the CA of an existing workspace requires controlled trust re-verification. The current configuration and index were not modified.");
                    }
                    if(!registered_root().empty()){
                        if(current.empty()||registered_endpoint()!=current||!storage_configuration_can_update(current,json)){
                            for(auto& [name,value]:secrets)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
                            throw std::runtime_error("Keep files locally and disconnect the registered workspace before changing its storage destination.");
                        }
                        save_storage_configuration(json,secrets,current);
                    }else storageConfig.Text(hstring(save_storage_configuration(json,secrets)));
                    refresh_storage_summary();refresh_wps_card();settings_message(L"Storage configuration saved. Apply settings or connect to use it.",1);
                }catch(hresult_error const& e){args.Cancel(true);error.Text(ui::htr(std::wstring(e.message())));}
                catch(std::exception const& e){args.Cancel(true);error.Text(ui::htr(std::wstring(to_hstring(e.what()))));}
            });
            co_await editor.dialog.ShowAsync();
        }catch(hresult_error const& e){if(!quitting){auto message=std::wstring(e.message());add_log(message);settings_message(message,2);}}
        catch(std::exception const& e){if(!quitting){auto message=to_hstring(e.what());add_log(message.c_str());settings_message(std::wstring(message),2);}}
        storageEditorOpen=false;
        if(setupWizard&&setupWizard->active())setupWizard->on_external_storage_config(trim_copy(std::wstring(storageConfig.Text())));
    }
    winrt::fire_and_forget test_storage(){
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        if(seed_only_ui_blocking()){settings_message(L"Wait for the dedicated WPS test outcome and cleanup.",2);co_return;}
#endif
        if(!read_checked_profile_mode()){settings_message(unsupported_profile_mode_message(),2);co_return;}
        if(storageTestBusy||storageEditorOpen||wpsSetup||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto config=std::wstring(storageConfig.Text());
        auto selectedMode=mode();
        if(config.empty()){settings_message(selectedMode==3?L"Set up WPS 365 and save the configuration before testing.":L"Configure a storage destination first.",2);co_return;}
        set_storage_test_busy(true);
        settings_message(selectedMode==3?(ui::chinese()?L"正在验证 WPS 登录和空间列表，不写入文件。":L"Verifying WPS sign-in and space listing without writing files."):L"Testing storage access — creates one temporary test object, reads it back for verification and attempts cleanup. If cleanup fails, the object may remain.",0);
        std::string error,testOutput;
        co_await winrt::resume_background();
        try{require_known_profile_mode();testOutput=run_agent(L"storage-test --storage "+quote(config)+(selectedMode==3?L" --saved-card-mode wps":L" --write --saved-card-mode other"),L"",config);}
        catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
        co_await ui;set_storage_test_busy(false);
        if(!quitting){
            refresh_wps_card();
            if(error.empty()){
                std::wstring message=selectedMode==3?(ui::chinese()?L"WPS 登录和空间列表验证通过。未写入任何文件。如需写入测试，请打开 WPS 设置并明确选择单个已验证文件夹。":L"WPS sign-in and space listing verified. No files were written. For a write test, open WPS setup and select exactly one verified folder."):ui::tr(L"Storage test passed: connection, listing, write, read-back and deletion verified.");
                // Connection testing reports its own actual response protocol,
                // without changing any concurrently active sync-agent state.
                std::istringstream stream(testOutput);std::string line;std::optional<WebdavObservation> last;
                while(std::getline(stream,line)){if(!line.empty()&&line.back()=='\r')line.pop_back();if(auto observed=parse_webdav_observation(line))last=std::move(observed);}
                if(last&&selectedMode!=3)message+=L"\n"+webdav_protocol_text(last->actual,last->fallback);
                settings_message(message,1);
            }
            else{
                auto full=std::wstring(to_hstring(error));add_log(L"Storage access test failed: "+full);
                settings_message(std::wstring(L"Storage access test failed: ")+capped_text(full),2);
            }
        }
    }
    winrt::fire_and_forget initialize_repository(){
        if(!read_checked_profile_mode()){settings_message(unsupported_profile_mode_message(),2);co_return;}
        auto lifetime=get_strong();winrt::apartment_context ui;
        if(child){settings_message(L"Disconnect before initializing a repository",2);co_return;}
        std::wstring config(storageConfig.Text()),password(repositoryPassword.Password());
        if(config.empty()||password.empty()){settings_message(L"Select a configuration and enter the repository password",2);co_return;}
        auto dialog=ContentDialog();dialog.XamlRoot(settings.Content().as<FrameworkElement>().XamlRoot());dialog.Title(box_value(ui::htr(L"Initialize an empty repository?")));dialog.Content(box_value(ui::htr(L"An encrypted Restic repository will be created only if the destination is empty.")));dialog.PrimaryButtonText(ui::htr(L"Initialize"));dialog.CloseButtonText(ui::htr(L"Cancel"));
        if(co_await dialog.ShowAsync()!=ContentDialogResult::Primary){SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));co_return;}
        settings_message(L"Initializing repository…",0);std::string error;
        co_await winrt::resume_background();try{require_known_profile_mode();run_agent(L"restic --storage "+quote(config)+L" init",std::move(password),config);}catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}if(!password.empty())SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));
        co_await ui;if(!quitting){if(error.empty())settings_message(L"Repository initialized",1);else settings_failure(L"",std::wstring(to_hstring(error)));}
    }
    static constexpr wchar_t historyBusyMessage[]=L"A file history operation is already open. Finish or close it before opening another file.";
    bool historyBusyRequested=false;TextBlock historyBusyNotice{nullptr};
    void begin_history(){historyBusyRequested=false;historyBusyNotice=nullptr;historyOpen=true;}
    void end_history(){historyBusyNotice=nullptr;historyBusyRequested=false;historyOpen=false;}
    void render_history_busy_notice(){
        if(!historyBusyNotice||!historyBusyRequested)return;
        historyBusyNotice.Text(ui::htr(historyBusyMessage));
        historyBusyNotice.Visibility(Visibility::Visible);
    }
    void history_busy_feedback() noexcept {
        historyBusyRequested=true;
        try{
            if(historyBusyNotice)render_history_busy_notice();
            else settings_message(historyBusyMessage,0);
        }catch(...){} // Presentation cannot interrupt the original operation.
    }
    TextBlock make_history_busy_notice(){
        auto notice=text(L"");notice.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(notice,L"HistoryBusyNotice");
        Automation::AutomationProperties::SetLiveSetting(notice,Automation::Peers::AutomationLiveSetting::Polite);
        return notice;
    }
    void attach_history_busy_notice(TextBlock const& notice) noexcept {
        historyBusyNotice=notice;try{render_history_busy_notice();}catch(...){}
    }
    struct HistoryPresentation{ContentDialog dialog;ListView list;std::vector<std::wstring> ids;TextBlock notice;};
    HistoryPresentation make_history_dialog(std::wstring const& selected,Windows::Data::Json::JsonArray const& versions){
        auto list=ListView();list.MaxHeight(380);list.SelectionMode(ListViewSelectionMode::Single);
        std::vector<std::wstring> ids;
        for(auto const& value:versions){auto v=value.GetObject();if(v.GetNamedString(L"kind")!=L"file")continue;auto id=std::wstring(v.GetNamedString(L"snapshot"));ids.push_back(id);auto row=StackPanel();row.Spacing(4);row.Padding({6,8,6,8});row.Children().Append(raw_text(v.GetNamedString(L"time"),14,true));row.Children().Append(raw_subdued(hstring(size_text(static_cast<uint64_t>(v.GetNamedNumber(L"size")))+L" · "+id.substr(0,12))));list.Items().Append(row);}
        auto body=StackPanel();body.Spacing(12);body.Children().Append(raw_text(hstring(fs::path(selected).filename().wstring()),16,true));body.Children().Append(subdued(L"Save a separate copy from this workspace's Restic snapshots. This does not replace the current file."));
        if(ids.empty())body.Children().Append(text(L"No file versions were found in this workspace's Restic snapshots."));else{list.SelectedIndex(0);body.Children().Append(list);}
        auto dialog=ContentDialog();auto content=settings.Content().as<FrameworkElement>();dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());dialog.Title(box_value(ui::htr(L"File history")));dialog.Content(body);dialog.PrimaryButtonText(ui::htr(L"Save historical copy"));dialog.IsPrimaryButtonEnabled(!ids.empty());dialog.CloseButtonText(ui::htr(L"Close"));
        auto notice=make_history_busy_notice();body.Children().InsertAt(1,notice);
        return {dialog,list,std::move(ids),notice};
    }

    HistoryPresentation make_wps_history_dialog(std::wstring const& selected,Windows::Data::Json::JsonArray const& versions){
        auto list=ListView();list.MaxHeight(380);list.SelectionMode(ListViewSelectionMode::Single);
        std::vector<std::wstring> ids;std::wstring current;
        for(auto const& value:versions){
            auto v=value.GetObject();auto id=std::wstring(v.GetNamedString(L"id"));
            auto version=static_cast<int64_t>(v.GetNamedNumber(L"version"));auto stamp=static_cast<uint64_t>(v.GetNamedNumber(L"time"));auto bytes=static_cast<uint64_t>(v.GetNamedNumber(L"size"));
            if(v.GetNamedBoolean(L"current")){current=ui::tr(L"Current version: ")+std::to_wstring(version);continue;}
            if(id.empty()||id==L"0"||id.find_first_not_of(L"0123456789")!=std::wstring::npos)continue;
            ids.push_back(id);auto row=StackPanel();row.Spacing(4);row.Padding({6,8,6,8});
            row.Children().Append(raw_text(hstring(time_text(stamp)),14,true));
            row.Children().Append(raw_subdued(hstring(ui::tr(L"Version ")+std::to_wstring(version)+L" · "+ui::tr(L"Stored size: ")+size_text(bytes))));list.Items().Append(row);
        }
        auto body=StackPanel();body.Spacing(12);body.Children().Append(raw_text(hstring(fs::path(selected).filename().wstring()),16,true));
        if(!current.empty())body.Children().Append(raw_subdued(hstring(current)));
        body.Children().Append(subdued(L"Save a copy from WPS 365 outside synchronized folders. This does not replace the current file."));
        if(ids.empty())body.Children().Append(text(L"WPS 365 did not return any historical copies for this file."));else{list.SelectedIndex(0);body.Children().Append(list);}
        auto dialog=ContentDialog();auto content=settings.Content().as<FrameworkElement>();dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());dialog.Title(box_value(ui::htr(L"File history")));dialog.Content(body);dialog.PrimaryButtonText(ui::htr(L"Download copy"));dialog.IsPrimaryButtonEnabled(!ids.empty());dialog.CloseButtonText(ui::htr(L"Close"));dialog.DefaultButton(ContentDialogButton::Close);
        auto notice=make_history_busy_notice();body.Children().InsertAt(1,notice);
        return {dialog,list,std::move(ids),notice};
    }
    static std::wstring history_error_display(std::wstring const& raw){
        // Rust CLI may decorate a single known internal validation message with
        // 'Error: ' and a final newline. Never truncate or reinterpret its details.
        if(!ui::chinese())return raw;
        auto known=trim_copy(raw);if(known.starts_with(L"Error: "))known=known.substr(7);
        if(known.find_first_of(L"\r\n")!=std::wstring::npos)return raw;
        auto const& translated=ui::lookup(known);return translated.empty()?raw:translated;
    }
    winrt::fire_and_forget show_wps_history(std::wstring selected){
        if(quitting)co_return;if(historyOpen){history_busy_feedback();co_return;}auto lifetime=get_strong();winrt::apartment_context ui;begin_history();
        show_settings(1);settings_message(L"Loading file history…",0);
        auto config=std::wstring(storageConfig.Text()),profile=profileId;std::string response,error;
        try{
            if(!child||mode()!=3||detaching)throw std::runtime_error("Connect WPS 365 before opening file history.");
            co_await winrt::resume_background();
            try{response=run_agent(L"wps-path-history --storage "+quote(config)+L" --profile "+quote(profile)+L" --path "+quote(selected)+L" list",L"",config);}
            catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
            co_await ui;if(quitting){end_history();co_return;}if(!error.empty())throw std::runtime_error(error);
            auto data=Windows::Data::Json::JsonObject::Parse(to_hstring(response));auto binding=std::wstring(data.GetNamedString(L"selection"));
            auto history=make_wps_history_dialog(selected,data.GetNamedArray(L"versions"));attach_history_busy_notice(history.notice);
            auto choice=co_await history.dialog.ShowAsync();historyBusyNotice=nullptr;
            if(choice==ContentDialogResult::Primary&&history.list.SelectedIndex()>=0&&static_cast<size_t>(history.list.SelectedIndex())<history.ids.size()){
                if(!child||mode()!=3||detaching||std::wstring(storageConfig.Text())!=config)throw std::runtime_error("The selected WPS file or version changed; open its history again");
                auto id=history.ids[history.list.SelectedIndex()];auto source=fs::path(selected);auto save=create_instance<IFileSaveDialog>(CLSID_FileSaveDialog);
                auto name=source.stem().wstring()+L" (history "+id.substr(0,8)+L")"+source.extension().wstring();check_hresult(save->SetFileName(name.c_str()));
                auto hr=save->Show(hwnd(settings));if(hr!=HRESULT_FROM_WIN32(ERROR_CANCELLED)){
                    check_hresult(hr);com_ptr<IShellItem> item;check_hresult(save->GetResult(item.put()));PWSTR raw=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&raw));std::wstring output(raw);CoTaskMemFree(raw);
                    if(fs::exists(output))throw std::runtime_error("Choose a new filename to preserve existing data.");
                    settings_message(L"Downloading historical copy…",0);error.clear();
                    co_await winrt::resume_background();
                    try{run_agent(L"wps-path-history --storage "+quote(config)+L" --profile "+quote(profile)+L" --path "+quote(selected)+L" download-copy --selection "+quote(binding)+L" --version "+quote(id)+L" --output "+quote(output),L"",config);}
                    catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
                    co_await ui;if(!error.empty())throw std::runtime_error(error);if(!quitting)settings_message(L"Historical copy downloaded",1);
                }else if(!quitting)settings_message(L"File history",0);
            }else if(!quitting)settings_message(L"File history",0);
        }catch(hresult_error const& e){if(!quitting)settings_message(std::wstring(e.message()),2);}
        catch(std::exception const& e){if(!quitting)settings_message(history_error_display(std::wstring(to_hstring(e.what()))),2);}
        end_history();
    }

    winrt::fire_and_forget choose_history_source(int expectedMode){
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        if(seed_only_ui_blocking()){settings_message(L"Wait for the dedicated WPS test outcome and cleanup.",2);co_return;}
#endif
        if(quitting)co_return;
        if(historyOpen){history_busy_feedback();co_return;}
        if((expectedMode!=2&&expectedMode!=3)||mode()!=expectedMode)co_return;
        auto lifetime=get_strong();begin_history();
        try{
            auto owner=settings;auto profile=profileId;auto config=std::wstring(storageConfig.Text());
            auto content=owner.Content().as<FrameworkElement>();
            ContentDialog picker;picker.XamlRoot(content.XamlRoot());picker.RequestedTheme(content.ActualTheme());
            picker.Title(box_value(ui::htr(L"File version history")));
            picker.PrimaryButtonText(ui::htr(L"Next"));picker.CloseButtonText(ui::htr(L"Cancel"));
            picker.DefaultButton(ContentDialogButton::Close);
            StackPanel form;form.Spacing(8);
            TextBox selected;selected.Header(box_value(ui::htr(L"File")));
            Automation::AutomationProperties::SetAutomationId(selected,L"HistorySourcePath");
            Automation::AutomationProperties::SetName(selected,ui::htr(L"File"));
            form.Children().Append(selected);
            auto choose=button(L"Choose file to view history…");
            Automation::AutomationProperties::SetAutomationId(choose,L"HistorySourceBrowse");
            Automation::AutomationProperties::SetName(choose,ui::htr(L"Choose file to view history…"));
            form.Children().Append(choose);
            TextBlock invalid;invalid.TextWrapping(TextWrapping::Wrap);invalid.Foreground(critical_brush(content.ActualTheme()));
            Automation::AutomationProperties::SetLiveSetting(invalid,Automation::Peers::AutomationLiveSetting::Assertive);
            form.Children().Append(invalid);auto notice=make_history_busy_notice();form.Children().Append(notice);picker.Content(form);
            auto showInvalid=[invalid]{invalid.Text(ui::htr(L"Choose an absolute local file path"));};
            selected.TextChanged([invalid](auto&&,auto&&){invalid.Text(hstring{});});
            choose.Click([this,selected,showInvalid](auto&&,auto&&){
                try{browse(selected,false);}catch(...){showInvalid();}
            });
            std::wstring source;
            picker.PrimaryButtonClick([selected,&source,showInvalid](auto const&,ContentDialogButtonClickEventArgs const& args){
                try{
                    auto value=trim_copy(std::wstring(selected.Text()));
                    std::replace(value.begin(),value.end(),L'/',L'\\');
                    // Lexical only; the existing history entry points resolve the registered workspace.
                    if(value.find(L'\0')!=std::wstring::npos||!fs::path(value).is_absolute()||
                        value.starts_with(L"\\\\?\\")||value.starts_with(L"\\\\.\\"))
                        throw std::runtime_error("Choose an absolute local file path");
                    source=std::move(value);
                }catch(...){args.Cancel(true);showInvalid();}
            });
            attach_history_busy_notice(notice);auto result=co_await picker.ShowAsync();historyBusyNotice=nullptr;
            if(result!=ContentDialogResult::Primary||quitting){end_history();co_return;}
            if(settings!=owner||profileId!=profile||mode()!=expectedMode||std::wstring(storageConfig.Text())!=config)
                throw std::runtime_error("File history is available in Restic and WPS 365 workspaces");
            end_history();
            show_history(std::move(source),true);
            co_return; // The history reader now owns historyOpen until it ends.
        }catch(hresult_error const& e){if(!quitting)settings_message(std::wstring(e.message()),2);}
        catch(std::exception const& e){if(!quitting)settings_message(history_error_display(std::wstring(to_hstring(e.what()))),2);}
        end_history();
    }

    winrt::fire_and_forget show_history(std::wstring selected,bool fromSettingsPicker=false){
        if(quitting)co_return;if(historyOpen){history_busy_feedback();co_return;}
        if(mode()==3){show_wps_history(std::move(selected));co_return;}
        auto lifetime=get_strong();winrt::apartment_context ui;begin_history();
        show_settings(1);settings_message(L"Loading file history…",0);auto config=std::wstring(storageConfig.Text()),password=std::wstring(repositoryPassword.Password()),label=std::wstring(repositoryLabel.Text());std::string result,error;std::wstring relative;
        try{
            co_await winrt::resume_background();
            try{
                auto selection=lookup_shell_selection(selected);
                if(selection.profile!=profileId||selection.mode!=L"restic")throw std::runtime_error("Select a file in this repository workspace");
                if(fromSettingsPicker&&!fs::is_regular_file(fs::path(selected)))
                    throw std::runtime_error("Select a file in this repository workspace");
                relative=selection.repositoryPath;if(password.empty())throw std::runtime_error("Enter the repository password in Settings");
                result=run_agent(L"restic --storage "+quote(config)+L" history --path "+quote(relative)+L" --label "+quote(label),password,config);
            }catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
            co_await ui;if(quitting){end_history();co_return;}if(!error.empty())throw std::runtime_error(error);
            auto history=make_history_dialog(selected,Windows::Data::Json::JsonArray::Parse(to_hstring(result)));
            auto dialog=history.dialog;auto list=history.list;auto& ids=history.ids;attach_history_busy_notice(history.notice);
            auto choice=co_await dialog.ShowAsync();historyBusyNotice=nullptr;if(choice==ContentDialogResult::Primary&&list.SelectedIndex()>=0&&static_cast<size_t>(list.SelectedIndex())<ids.size()){
                auto id=ids[list.SelectedIndex()];auto source=fs::path(selected);auto save=create_instance<IFileSaveDialog>(CLSID_FileSaveDialog);auto name=source.stem().wstring()+L" (version "+id.substr(0,8)+L")"+source.extension().wstring();check_hresult(save->SetFileName(name.c_str()));
                auto hr=save->Show(hwnd(settings));if(hr!=HRESULT_FROM_WIN32(ERROR_CANCELLED)){
                    check_hresult(hr);com_ptr<IShellItem> item;check_hresult(save->GetResult(item.put()));PWSTR raw=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&raw));std::wstring output(raw);CoTaskMemFree(raw);
                    if(fs::exists(output))throw std::runtime_error("Choose a new filename to preserve existing data.");
                    settings_message(L"Restoring file version…",0);
                    co_await winrt::resume_background();try{run_agent(L"restic --storage "+quote(config)+L" export --snapshot "+quote(id)+L" --path "+quote(relative)+L" --output "+quote(output),password,config);}catch(std::exception const& e){error=e.what();}
                    co_await ui;if(!error.empty())throw std::runtime_error(error);if(!quitting)settings_message(L"Historical copy saved as a new file",1);
                }else if(!quitting)settings_message(L"File history",0);
            }else if(!quitting)settings_message(L"File history",0);
        }catch(hresult_error const& e){if(!quitting)settings_message(std::wstring(e.message()),2);}catch(std::exception const& e){if(!quitting)settings_message(history_error_display(std::wstring(to_hstring(e.what()))),2);}
        SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));end_history();
    }
    void rebuild_ui_for_language(int pageIndex){
        if(rebuilding||quitting)return;
        rebuilding=true;
        if(setupWizard)setupWizard->abandon();wizardActive=false;
        auto oldAccount=accountLabel?std::wstring(accountLabel.Text()):L"";
        auto pendingCloudPath=cloudPreviewPath;
        cloudPreviewRequest++;cloudPreviewAuto=false;cloudPreviewBusy=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewPath.clear();
        if(timer){timer.Stop();timer=nullptr;}
        auto oldSettings=settings;auto oldPanel=panel;
        settings=nullptr;panel=nullptr;panelVisible=false;settingsVisible=false;
        build_panel();build_settings();
        try{if(oldPanel)oldPanel.Close();if(oldSettings)oldSettings.Close();}catch(...){}
        rebuilding=false;
        timer=settings.DispatcherQueue().CreateTimer();timer.Interval(std::chrono::milliseconds(250));timer.Tick([this](auto&&,auto&&){poll();});timer.Start();
        if(child){
            render_sync_summary();if(!oldAccount.empty())accountLabel.Text(hstring(oldAccount));
            refresh_connected_actions();
            update_mode_cards();refresh_wps_card();
            update_status(hstring(panelStatusTitle),hstring(panelStatusDetail),wasBusy,panelStatusState);
        }else{
            connect.IsEnabled(true);disconnect.IsEnabled(false);apply.IsEnabled(true);update_mode_cards();refresh_wps_card();
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
        }
        show_settings(pageIndex);
        update_cloud_preview_controls();apply_cloud_preview_result();
        if(!pendingCloudPath.empty()&&mode()==3){if(cloudPreview.path)cloudPreview.path.Text(hstring(pendingCloudPath));load_wps_cloud_preview();}
    }
    void build_settings(){
        workspaceConnectReady=false;
        trace("settings: create window");settings=Window();settings.Title(hstring((smoke?std::wstring(ui::chinese()?L"【自动测试，请勿操作】":L"[Automated test - no action needed] "):std::wstring{})+workspace_caption()+ui::tr(L" Settings")));settings.SystemBackdrop(MicaBackdrop());fit_settings(settings,940,740);
        try{wpsPolling=std::to_wstring(parse_interval(load_setting(L"WpsInterval",L"60"),10,3600,L""));}catch(...){wpsPolling=L"60";}
        auto layout=Grid();row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);col_def(layout,GridUnitType::Pixel,222);col_def(layout,GridUnitType::Star);
        // A stale WPS recovery action must not sit inside either scroll viewport.
        // A collapsed/nonexistent banner leaves ordinary settings with no new visible row.
        if(stale_wps_registered_configuration()){
            auto recoveryBanner=StackPanel();recoveryBanner.Padding({18,12,18,12});recoveryBanner.Spacing(6);
            auto warning=raw_text(hstring(ui::chinese()?L"原 WPS 存储配置不可用，原注册目录仍保留。请选择新名称和独立空目录。":L"The previous WPS configuration is unavailable; its registered folders remain reserved. Choose a new name and independent empty folders."));
            warning.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(warning,L"StaleWorkspaceRecoveryStatus");Automation::AutomationProperties::SetName(warning,warning.Text());recoveryBanner.Children().Append(warning);
            auto freshEntry=button(hstring(ui::chinese()?L"开始独立的新工作区设置":L"Start independent workspace setup"));
            freshEntry.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(freshEntry,L"OpenFreshWorkspaceRecovery");
            freshEntry.Click([this](auto&&,auto&&){offer_fresh_workspace_recovery();});recoveryBanner.Children().Append(freshEntry);
            Grid::SetRow(recoveryBanner,0);Grid::SetColumnSpan(recoveryBanner,2);layout.Children().Append(recoveryBanner);
        }
        auto navColumn=layout.ColumnDefinitions().GetAt(0);
        layout.SizeChanged([navColumn](auto&&,SizeChangedEventArgs const& e){
            double width=e.NewSize().Width<820?180:222;
            if(navColumn.Width().Value!=width)navColumn.Width({width,GridUnitType::Pixel});
        });
        auto sidebar=StackPanel();sidebar.Padding({16,22,10,14});sidebar.Spacing(17);
        auto heading=StackPanel();heading.Orientation(Orientation::Horizontal);heading.Spacing(10);auto logo=glyph(L"\uE753",27);logo.Foreground(brush(31,121,218));heading.Children().Append(logo);heading.Children().Append(text(L"CloudSync",21,true));sidebar.Children().Append(heading);
        navigation=ListBox();navigation.Background(brush(0,0,0,0));navigation.BorderThickness({0,0,0,0});
        auto nav=[&](hstring const& name,hstring const& symbol){
            ListBoxItem i;auto row=Grid();row.ColumnSpacing(10);col_def(row,GridUnitType::Auto);col_def(row,GridUnitType::Star);
            row.Children().Append(glyph(symbol,17));auto label=text(name,14);Grid::SetColumn(label,1);row.Children().Append(label);
            i.HorizontalContentAlignment(HorizontalAlignment::Stretch);i.Content(row);i.Padding({10,12,10,12});
            Automation::AutomationProperties::SetName(i,hstring(ui::tr(std::wstring(name))));navigation.Items().Append(i);
        };
        nav(L"Sync and backup",L"\uE895");nav(L"Workspaces",L"\uE77B");nav(L"Notifications",L"\uEA8F");nav(L"About and updates",L"\uE946");sidebar.Children().Append(navigation);
        auto setupButton=button(L"Setup wizard");setupButton.HorizontalAlignment(HorizontalAlignment::Stretch);setupButton.Background(brush(23,110,199));setupButton.Foreground(brush(255,255,255));setupButton.Padding({10,10,10,10});
        Automation::AutomationProperties::SetAutomationId(setupButton,hstring(L"SetupWizardButton"));
        ToolTipService::SetToolTip(setupButton,box_value(ui::htr(L"Set up CloudSync in a few steps")));
        setupButton.Click([this](auto&&,auto&&){safe([this]{open_setup_wizard();});});sidebar.Children().Append(setupButton);
        auto sidebarLayout=Grid();row_def(sidebarLayout,GridUnitType::Star);row_def(sidebarLayout,GridUnitType::Auto);sidebarLayout.Children().Append(sidebar);
        auto capacityFooter=Border();capacityFooter.Padding({10,4,10,6});capacityFooter.Margin({8,0,6,4});capacityFooter.Background(brush(128,128,128,10));capacityFooter.Child(make_capacity_view(capacitySettings,true,true));Automation::AutomationProperties::SetAutomationId(capacityFooter,L"WorkspaceCapacityFooter");Grid::SetRow(capacityFooter,1);sidebarLayout.Children().Append(capacityFooter);
        // One bounded, keyboard-reachable scroll surface. Fill the viewport when content fits
        // so capacity stays at the bottom; overflow (including enlarged text/details) scrolls
        // both navigation and capacity instead of hiding the only capacity controls.
        auto sidebarScroll=ScrollViewer();sidebarScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);sidebarScroll.VerticalScrollMode(ScrollMode::Enabled);sidebarScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);sidebarScroll.HorizontalScrollMode(ScrollMode::Disabled);sidebarScroll.HorizontalContentAlignment(HorizontalAlignment::Stretch);sidebarScroll.IsTabStop(true);Automation::AutomationProperties::SetAutomationId(sidebarScroll,L"SettingsSidebarScroll");Automation::AutomationProperties::SetName(sidebarScroll,ui::htr(L"Settings"));sidebarScroll.Content(sidebarLayout);
        sidebarScroll.SizeChanged([sidebarLayout](auto&&,SizeChangedEventArgs const& e){auto h=static_cast<double>(e.NewSize().Height);if(std::isfinite(h)&&h>=0.0&&sidebarLayout.MinHeight()!=h)sidebarLayout.MinHeight(h);});Grid::SetRow(sidebarScroll,1);layout.Children().Append(sidebarScroll);apply_capacity();
        pageHost=ContentControl();pageHost.HorizontalContentAlignment(HorizontalAlignment::Stretch);pageHost.VerticalContentAlignment(VerticalAlignment::Stretch);Grid::SetRow(pageHost,1);Grid::SetColumn(pageHost,1);layout.Children().Append(pageHost);
        trace("settings: sync page");auto syncPage=page(L"Sync and backup",L"Check the current workspace and choose what CloudSync keeps synchronized.");
        auto syncOverview=StackPanel();syncOverview.Spacing(8);syncPageState=raw_text(L"",15,true);syncPageState.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(syncPageState,L"SyncPageCurrentStatus");syncOverview.Children().Append(syncPageState);syncPageDetail=subdued(L"",12);syncPageDetail.TextWrapping(TextWrapping::Wrap);syncOverview.Children().Append(syncPageDetail);
        settingsTransferBar=ProgressBar();settingsTransferBar.Minimum(0);settingsTransferBar.Maximum(100);settingsTransferBar.Height(6);settingsTransferBar.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(settingsTransferBar,L"SettingsTransferProgress");Automation::AutomationProperties::SetName(settingsTransferBar,ui::htr(L"Active transfer progress"));syncOverview.Children().Append(settingsTransferBar);
        settingsTransferDetail=subdued(L"",12);settingsTransferDetail.TextWrapping(TextWrapping::Wrap);settingsTransferDetail.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(settingsTransferDetail,L"SettingsTransferDetail");syncOverview.Children().Append(settingsTransferDetail);render_settings_transfer();
        syncPageNow=button(L"Open connection settings");Automation::AutomationProperties::SetAutomationId(syncPageNow,L"SyncPageSyncNow");syncPageNow.HorizontalAlignment(HorizontalAlignment::Stretch);syncPageNow.Click([this](auto&&,auto&&){safe([this]{if(child)sync_now();else open_current_connection_settings();});});syncOverview.Children().Append(syncPageNow);
        syncPagePause=button(L"Pause syncing");Automation::AutomationProperties::SetAutomationId(syncPagePause,L"SyncPagePauseSync");syncPagePause.HorizontalAlignment(HorizontalAlignment::Stretch);syncPagePause.Click([this](auto&&,auto&&){safe([this]{pause_or_resume();});});syncOverview.Children().Append(syncPagePause);
        syncPageFolder=button(L"Open folder");Automation::AutomationProperties::SetAutomationId(syncPageFolder,L"SyncPageOpenFolder");syncPageFolder.HorizontalAlignment(HorizontalAlignment::Stretch);syncPageFolder.Click([this](auto&&,auto&&){safe([this]{open_folder();});});syncOverview.Children().Append(syncPageFolder);syncOverviewCard=setting_card(L"Current workspace status",L"",syncOverview);syncOverviewCard.Visibility(Visibility::Collapsed);syncPage.Children().Append(syncOverviewCard);
        auto wizardCallout=StackPanel();wizardCallout.Spacing(8);
        wizardCallout.Children().Append(text(L"Set up CloudSync in a few steps",16,true));
        wizardCallout.Children().Append(subdued(L"Not sure which option fits? The Setup wizard explains your choices and lets you review settings before connecting. Access testing is optional."));
        auto getStarted=button(L"Get started");getStarted.HorizontalAlignment(HorizontalAlignment::Left);Automation::AutomationProperties::SetAutomationId(getStarted,hstring(L"GetStartedButton"));
        getStarted.Click([this](auto&&,auto&&){safe([this]{open_setup_wizard();});});wizardCallout.Children().Append(getStarted);
        syncWelcomeCard=card(wizardCallout);syncPage.Children().Append(syncWelcomeCard);syncConfiguredContent=StackPanel();syncConfiguredContent.Spacing(12);syncConfiguredContent.Visibility(Visibility::Collapsed);syncPage.Children().Append(syncConfiguredContent);
        auto prefs=StackPanel();prefs.Spacing(14);autostart=toggle(L"Start CloudSync when I sign in to Windows",load_setting(L"Autostart",L"0")==L"1");prefs.Children().Append(autostart);
        interval=TextBox();interval.Header(box_value(ui::htr(L"Check for changes every (seconds)")));interval.Text(hstring(load_setting(L"Interval",L"5")));prefs.Children().Append(interval);auto backendPreferences=setting_card(L"Background behavior",L"Synchronization also responds to local file changes and server notifications.",prefs);
        nativeCloudPreference=load_setting(L"NativeCloud",load_setting(L"Mode",L"0")==L"0"?load_setting(L"Cloud",L"1"):L"1")==L"1";
        auto onDemand=StackPanel();onDemand.Spacing(10);cloud=toggle(L"Files On-Demand",nativeCloudPreference);cloud.Toggled([this](auto&&,auto&&){if(mode()==0)nativeCloudPreference=cloud.IsOn();render_pause_hydration();});onDemand.Children().Append(cloud);onDemand.Children().Append(subdued(L"Open online-only files in File Explorer to download them. Keep the synchronization agent connected while using placeholders."));
        savedPauseHydration=pause_hydration_preference();pauseHydrationRow=StackPanel();pauseHydrationRow.Spacing(8);pauseHydrationRow.Visibility(Visibility::Collapsed);
        pauseHydrationPicker=ComboBox();pauseHydrationPicker.Header(box_value(ui::htr(L"On-demand files while syncing is paused")));pauseHydrationPicker.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(pauseHydrationPicker,L"PauseHydrationPolicy");
        pauseHydrationPicker.Items().Append(box_value(ui::htr(L"Allow on-demand downloads (recommended)")));pauseHydrationPicker.Items().Append(box_value(ui::htr(L"Reject on-demand downloads")));pauseHydrationPicker.SelectedIndex(savedPauseHydration==L"allow"?0:savedPauseHydration==L"reject"?1:-1);
        pauseHydrationHint=subdued(L"",12);pauseHydrationHint.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(pauseHydrationHint,L"PauseHydrationHint");
        pauseHydrationSave=button(L"Save for next connection");pauseHydrationSave.HorizontalAlignment(HorizontalAlignment::Left);Automation::AutomationProperties::SetAutomationId(pauseHydrationSave,L"SavePauseHydrationPolicy");pauseHydrationSave.Click([this](auto&&,auto&&){safe([this]{save_pause_hydration();});});pauseHydrationPicker.SelectionChanged([this](auto&&,auto&&){render_pause_hydration();});
        pauseHydrationRow.Children().Append(pauseHydrationPicker);auto hydrationDescription=subdued(L"While background synchronization is paused, this policy controls new on-demand downloads requested by applications. Allow permits requests on a supported active connection; downloads still depend on storage availability. Reject refuses new requests rather than waiting for synchronization to resume. Already accepted downloads may finish. Downloaded and ordinary local files are not blocked.");hydrationDescription.TextWrapping(TextWrapping::Wrap);pauseHydrationRow.Children().Append(hydrationDescription);pauseHydrationRow.Children().Append(pauseHydrationSave);pauseHydrationRow.Children().Append(pauseHydrationHint);onDemand.Children().Append(pauseHydrationRow);
        onDemandCard=setting_card(L"Files On-Demand",L"Save space by keeping remote files online until you need them.",onDemand);// File availability follows the selection controls below.
        auto virtualDrive=make_mount_card();
        auto editExclusions=button(L"Edit synchronization exclusions");
        Automation::AutomationProperties::SetAutomationId(editExclusions,L"EditManualExclusionRules");
        editExclusions.Click([this](auto&&,auto&&){open_manual_exclusion_editor();});
        StackPanel selectionActions;selectionActions.Spacing(8);directSelectionButton=button(hstring(ui::chinese()?L"选择本地工作区文件夹":L"Choose local workspace folders"));directSelectionButton.IsEnabled(false);Automation::AutomationProperties::SetAutomationId(directSelectionButton,L"DirectSelectFolders");
        directSelectionHint=raw_text(hstring(ui::chinese()?L"请选择已配置的工作区。":L"Choose a configured workspace."),12);selectionActions.Children().Append(directSelectionButton);selectionActions.Children().Append(directSelectionHint);auto rules=Expander();rules.Header(box_value(ui::htr(L"Advanced exclusion rules")));rules.HorizontalAlignment(HorizontalAlignment::Stretch);rules.HorizontalContentAlignment(HorizontalAlignment::Stretch);rules.IsExpanded(false);rules.Content(editExclusions);selectionActions.Children().Append(rules);
        directSelectionButton.Click([this](auto&&,auto&&){open_direct_selection();});
        syncConfiguredContent.Children().Append(setting_card(L"Selective synchronization",L"Choose scope where supported, or edit the manual exclusion list (one relative file or folder path per line). Exclusion is not a download or deletion action. Remove an exclusion to allow that path to sync again, subject to the selected workspace scope.",selectionActions));
        transport=ComboBox();transport.Header(box_value(ui::htr(L"Server change notifications")));transport.HorizontalAlignment(HorizontalAlignment::Stretch);for(auto v:{L"Server-Sent Events",L"WebSocket",L"HTTP polling"})transport.Items().Append(box_value(ui::htr(v)));int selected=0;try{selected=std::stoi(load_setting(L"Transport",L"0"));}catch(...){}transport.SelectedIndex(std::clamp(selected,0,2));
        auto advanced=StackPanel();advanced.Spacing(12);advanced.Children().Append(transport);
        parallelism=TextBox();parallelism.Header(box_value(ui::htr(L"Simultaneous data transfers (1–32)")));parallelism.Text(hstring(load_setting(L"Parallelism",L"8")));
        advanced.Children().Append(parallelism);
        advanced.Children().Append(subdued(L"Increase concurrency on fast or high-latency networks. Reduce it on slower connections."));
        advancedCard=setting_card(L"Advanced settings",L"All notification methods use the same HTTP synchronization protocol.",advanced);
        syncConfiguredContent.Children().Append(onDemandCard);auto behaviorBody=StackPanel();behaviorBody.Spacing(8);behaviorBody.Children().Append(backendPreferences);behaviorBody.Children().Append(advancedCard);auto behavior=Expander();behavior.Header(box_value(ui::htr(L"Background and advanced settings")));behavior.HorizontalAlignment(HorizontalAlignment::Stretch);behavior.HorizontalContentAlignment(HorizontalAlignment::Stretch);behavior.IsExpanded(false);behavior.Content(behaviorBody);syncConfiguredContent.Children().Append(behavior);
        mountAccessExpander=Expander();auto driveAccess=mountAccessExpander;driveAccess.Header(box_value(ui::htr(L"Access storage as a drive")));driveAccess.HorizontalAlignment(HorizontalAlignment::Stretch);driveAccess.HorizontalContentAlignment(HorizontalAlignment::Stretch);driveAccess.IsExpanded(false);driveAccess.Content(virtualDrive);syncPage.Children().Append(driveAccess);
        pages.push_back(syncPage);
        trace("settings: account page");auto accountPage=page(L"Workspaces",L"Open a separate workspace or manage the current connection.");
        auto detailsHost=StackPanel();detailsHost.Spacing(12);
        // Current workspace capacity appears in the persistent settings sidebar instead.
        auto profiles=StackPanel();profiles.Spacing(10);auto currentHeading=raw_text(hstring(ui::tr(L"Current workspace")+L": "+(profileId==L"default"?ui::tr(L"Default workspace"):workspace_label(profileId))),16);currentHeading.TextWrapping(TextWrapping::Wrap);profiles.Children().Append(currentHeading);
        workspaceCurrentStatus=subdued(L"Not connected");workspaceCurrentStatus.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(workspaceCurrentStatus,L"CurrentWorkspaceStatus");profiles.Children().Append(workspaceCurrentStatus);
        workspaceCurrentMode=subdued(L"");workspaceCurrentMode.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(workspaceCurrentMode,L"CurrentWorkspaceMode");profiles.Children().Append(workspaceCurrentMode);
        workspaceList=ListBox();workspaceList.MaxHeight(220);workspaceList.HorizontalContentAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(workspaceList,L"WorkspaceList");Automation::AutomationProperties::SetName(workspaceList,ui::htr(L"Workspaces"));profiles.Children().Append(workspaceList);
        auto chooserEntry=button(hstring(ui::chinese()?L"工作区选择器 / 待处理工作区":L"Workspace chooser / pending workspaces"));
        Automation::AutomationProperties::SetAutomationId(chooserEntry,L"OpenWorkspaceChooser");
        chooserEntry.Click([this](auto&&,auto&&){if(!quitting&&!wizardActive&&!workspaceRetireBusy)safe([this]{open_workspace_chooser_process();});});profiles.Children().Append(chooserEntry);
        refresh_workspace_list();
        auto switchProfile=button(L"Open selected workspace");switchProfile.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetAutomationId(switchProfile,L"OpenSelectedWorkspace");switchProfile.Click([this](auto&&,auto&&){safe([this]{auto id=selected_workspace_id();if(!id.empty()&&id!=profileId)open_workspace_ui(id,false);});});profiles.Children().Append(switchProfile);auto selectionHint=subdued(L"",12);selectionHint.TextWrapping(TextWrapping::Wrap);profiles.Children().Append(selectionHint);
        workspaceAddExpander=Expander();workspaceAddExpander.Header(box_value(ui::htr(L"Add workspace")));workspaceAddExpander.HorizontalAlignment(HorizontalAlignment::Stretch);workspaceAddExpander.HorizontalContentAlignment(HorizontalAlignment::Stretch);workspaceAddExpander.IsExpanded(false);Automation::AutomationProperties::SetAutomationId(workspaceAddExpander,L"AddWorkspaceEntry");
        auto addBody=StackPanel();addBody.Spacing(8);addBody.Children().Append(subdued(L"A new workspace opens its own setup wizard and does not change the current workspace."));auto newProfile=TextBox();newProfile.Header(box_value(ui::htr(L"Workspace name")));newProfile.PlaceholderText(ui::htr(L"work, photos, backup"));Automation::AutomationProperties::SetAutomationId(newProfile,L"NewWorkspaceName");addBody.Children().Append(newProfile);
        auto addProfile=button(L"Continue setup");Automation::AutomationProperties::SetAutomationId(addProfile,L"ContinueWorkspaceSetup");addProfile.Click([this,newProfile](auto&&,auto&&){safe([this,newProfile]{open_workspace_ui(std::wstring(newProfile.Text()),true);});});addBody.Children().Append(addProfile);
        // Keep exact typed input; do not silently shorten or case-fold a workspace name.
        // Syntax feedback is local only; collision checks remain in the existing action.
        auto nameFormat=raw_text(hstring(ui::chinese()?L"名称使用 1–64 个小写英文字母、数字或短横线。":L"Use 1–64 lowercase English letters, digits or hyphens."),12);
        nameFormat.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(nameFormat,L"NewWorkspaceNameFormat");
        Automation::AutomationProperties::SetHelpText(newProfile,nameFormat.Text());addBody.Children().Append(nameFormat);
        auto weakAdd=winrt::make_weak(addProfile);
        newProfile.TextChanged([weakAdd](auto const& sender,auto&&){
            if(auto action=weakAdd.get())action.IsEnabled(workspace_name_ui::valid_syntax(std::wstring(sender.template as<TextBox>().Text())));
        });
        addProfile.IsEnabled(workspace_name_ui::valid_syntax(std::wstring(newProfile.Text())));
        managedNewProfileName=newProfile;managedEntryChecking=false;managedEntryChecked=false;managedAddButton=button(hstring(ui::chinese()?L"添加受管理本地仓库（手动）":L"Add managed Local repository (manual)"));Automation::AutomationProperties::SetAutomationId(managedAddButton,L"AddManagedLocalProfile");managedAddButton.IsEnabled(false);managedAddButton.Visibility(Visibility::Collapsed);managedEntryHint=raw_text(hstring(ui::chinese()?L"进入此页面时检查配套能力。":L"Companion support is checked when this page opens."),12);
        managedAddButton.Click([this,newProfile,action=managedAddButton](auto&&,auto&&){open_new_managed_profile(std::wstring(newProfile.Text()),action);});addBody.Children().Append(managedAddButton);managedEntryHint.TextWrapping(TextWrapping::Wrap);addBody.Children().Append(managedEntryHint);workspaceAddExpander.Content(addBody);profiles.Children().Append(workspaceAddExpander);
        accountPage.Children().Append(setting_card(L"Workspaces",L"Each workspace has its own connection and settings.",profiles));
        auto connection=StackPanel();connection.Spacing(12);
        storageMode=ComboBox();storageMode.Header(box_value(ui::htr(L"Synchronization mode")));storageMode.HorizontalAlignment(HorizontalAlignment::Stretch);
        for(auto name:{L"CloudSync server",L"Standard storage (one-way)",L"Restic repository",L"WPS 365"})storageMode.Items().Append(box_value(ui::htr(name)));
        int configuredMode=require_known_profile_mode();savedWorkspaceMode=configuredMode;savedWorkspaceConfigured=!load_setting(L"Root").empty();storageMode.SelectedIndex(savedWorkspaceMode);connection.Children().Append(storageMode);render_workspace_overview();
        server=TextBox();server.Header(box_value(ui::htr(L"Server URL")));server.PlaceholderText(L"https://sync.example.com");server.Text(hstring(load_setting(L"Server")));connection.Children().Append(server);
        token=PasswordBox();token.Header(box_value(ui::htr(L"Access token")));token.PlaceholderText(ui::htr(L"Server access token"));auto saved=load_secret();token.Password(hstring(saved));connection.Children().Append(token);
        remember=toggle(L"Remember credentials on this device",!saved.empty());connection.Children().Append(remember);SecureZeroMemory(saved.data(),saved.size()*sizeof(wchar_t));
        workspaceConnectGuided=false;connect=button(L"Connect");connect.Background(brush(23,110,199));connect.Foreground(brush(255,255,255));connect.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(connect,L"CurrentWorkspaceConnect");
        disconnect=button(L"Disconnect");disconnect.IsEnabled(false);disconnect.HorizontalAlignment(HorizontalAlignment::Stretch);
        auto buttons=make_responsive_two_action_grid(connect,disconnect);auto workspaceActions=StackPanel();workspaceActions.Spacing(8);Automation::AutomationProperties::SetAutomationId(workspaceActions,L"WorkspaceConnectionActions");workspaceActions.Children().Append(buttons);
        settingsPauseButton=button(L"Pause syncing");settingsPauseButton.HorizontalAlignment(HorizontalAlignment::Stretch);settingsPauseButton.IsEnabled(false);
        Automation::AutomationProperties::SetAutomationId(settingsPauseButton,L"SettingsPauseSync");workspaceActions.Children().Append(settingsPauseButton);
        auto pauseHint=subdued(L"Pausing does not disconnect the workspace. The pause is saved across exits and restarts until resumed or the selected duration ends.",13);
        pauseHint.TextWrapping(TextWrapping::Wrap);workspaceActions.Children().Append(pauseHint);
        quitInstance=button(hstring(ui::chinese()?L"退出当前 CloudSync 实例":L"Quit this CloudSync instance"));quitInstance.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(quitInstance,L"QuitCurrentWorkspaceInstance");
        ToolTipService::SetToolTip(quitInstance,box_value(ui::htr(L"Quit stops syncing without downloading any online-only files. Reconnect to access those files again.")));
        quitInstance.Click([this](auto&&,auto&&){safe([this]{if(!quitting&&!wizardActive)quit();});});workspaceActions.Children().Append(quitInstance);refresh_quit_instance();
        workspaceRetireButton=button(hstring(ui::chinese()?L"移除工作区":L"Remove workspace"));Automation::AutomationProperties::SetAutomationId(workspaceRetireButton,L"RemoveCurrentWorkspace");workspaceRetireButton.Visibility(Visibility::Collapsed);workspaceRetireButton.Click([this](auto&&,auto&&){confirm_workspace_retire();});workspaceActions.Children().Append(workspaceRetireButton);refresh_workspace_retire_action();
        auto rebuildButton=button(hstring(ui::chinese()?L"重建工作区":L"Rebuild workspace"));
        Automation::AutomationProperties::SetAutomationId(rebuildButton,L"RebuildMissingWorkspace");
        rebuildButton.Click([this](auto&&,auto&&){safe([this]{
            if(!workspace_layout_missing()){settings_message(ui::chinese()?L"目录和索引均存在，未执行重建。":L"Both folders exist. Nothing was rebuilt.",1);return;}
            offer_fresh_workspace_recovery(true);
        });});workspaceActions.Children().Append(rebuildButton);
        auto workspaceActionCard=setting_card(L"Current connection",L"These actions affect only the current workspace.",workspaceActions);profiles.Children().InsertAt(3,workspaceActionCard);
        detailsHost.Children().Append(setting_card(L"Connection details",L"Choose a synchronization mode and enter only its required credentials.",connection));
        auto storage=StackPanel();storage.Spacing(10);
        storageSummary=text(L"No storage configured",15,true);storage.Children().Append(storageSummary);
        storageConfig=TextBox();storageConfig.Header(box_value(ui::htr(L"Configuration file")));storageConfig.IsReadOnly(true);storageConfig.Text(hstring(load_setting(L"StorageConfig")));storage.Children().Append(storageConfig);
        storageConfig.TextChanged([this](auto&&,auto&&){providerRecycleStorage=provider_recycle::Storage::unknown;refresh_provider_recycle_capability();refresh_direct_delete_control();});
        refresh_storage_summary();
        auto storageActions=StackPanel();storageActions.Spacing(8);
        configureStorage=button(L"Configure storage…");configureStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        configureStorage.Click([this](auto&&,auto&&){edit_storage();});storageActions.Children().Append(configureStorage);
        importStorage=button(L"Import JSON configuration…");importStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        importStorage.Click([this](auto&&,auto&&){edit_storage(true);});storageActions.Children().Append(importStorage);
        testStorage=button(L"Test storage access");testStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        testStorage.Click([this](auto&&,auto&&){test_storage();});storageActions.Children().Append(testStorage);
        storage.Children().Append(storageActions);
        storageTestNote=subdued(L"Tests storage access by listing the destination, creating one temporary test object, reading it back for verification, and attempting cleanup. If cleanup fails, the object may remain.");storage.Children().Append(storageTestNote);
        auto directRememberNote=subdued(L"Direct storage credentials are always saved encrypted with Windows DPAPI for this Windows account, even though the Remember credentials toggle is hidden for Direct storage.");storage.Children().Append(directRememberNote);
        auto directHistoryNote=subdued(L"Direct storage does not provide file version history in the desktop app. The activity log cannot restore files.");directHistoryNote.TextWrapping(TextWrapping::Wrap);storage.Children().Append(directHistoryNote);
        initializeDirect=toggle(L"Initialize an empty direct-storage destination",load_setting(L"DirectInitialize",L"0")==L"1");storage.Children().Append(initializeDirect);
        checkMtime=toggle(L"Check remote modification times",load_setting(L"DirectMtime",L"0")==L"1");storage.Children().Append(checkMtime);
        deleteRemote=toggle(L"Propagate local file deletions",load_setting(L"DirectDelete",L"0")==L"1");storage.Children().Append(deleteRemote);
        directDeleteNote=subdued(direct_deletion_ui::settings);directDeleteNote.TextWrapping(TextWrapping::Wrap);storage.Children().Append(directDeleteNote);
        deleteRemote.Toggled([this](auto&&,auto&&){refresh_direct_delete_control();});
        repositoryLabel=TextBox();repositoryLabel.Header(box_value(ui::htr(L"Repository workspace label")));repositoryLabel.Text(hstring(load_setting(L"RepositoryLabel",profileId)));storage.Children().Append(repositoryLabel);
        repositoryPassword=PasswordBox();repositoryPassword.Header(box_value(ui::htr(L"Restic repository password")));auto pass=load_secret(L"RepositoryPassword");repositoryPassword.Password(hstring(pass));if(!pass.empty())remember.IsOn(true);SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));storage.Children().Append(repositoryPassword);
        remoteCheck=TextBox();remoteCheck.Header(box_value(ui::htr(L"Remote snapshot check interval (seconds, 0 = disable automatic checks)")));remoteCheck.Text(hstring(load_setting(L"RemoteCheck",L"60")));storage.Children().Append(remoteCheck);
        auto remoteCheckNote=subdued(L"With automatic checks disabled, changes from other writers may not be noticed before saving. This does not enforce a single writer.");remoteCheckNote.TextWrapping(TextWrapping::Wrap);storage.Children().Append(remoteCheckNote);
        auto initRepo=button(L"Initialize Restic repository");initRepo.Click([this](auto&&,auto&&){initialize_repository();});storage.Children().Append(initRepo);
        auto historyButton=button(L"File version history");historyButton.Click([this](auto&&,auto&&){choose_history_source(2);});storage.Children().Append(historyButton);
        storageCard=setting_card(L"Storage and repository",L"Configure direct transfers or a snapshot-backed workspace.",storage);
        auto wps=StackPanel();wps.Spacing(10);
        wpsSummary=text(L"WPS 365 is not configured yet",15,true);wpsSummary.TextWrapping(TextWrapping::Wrap);wps.Children().Append(wpsSummary);
        wpsCloudSummary=subdued(L"");wpsCloudSummary.TextWrapping(TextWrapping::Wrap);wpsCloudSummary.Visibility(Visibility::Collapsed);wps.Children().Append(wpsCloudSummary);
        wpsDeletionSummary=subdued(L"");wpsDeletionSummary.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(wpsDeletionSummary,L"WpsDeletionDirectionsSummary");wps.Children().Append(wpsDeletionSummary);
        wps.Children().Append(subdued(L"Guided setup signs in with a browser session cookie, loads your spaces and folders, and stores the cookie encrypted with Windows DPAPI. CloudSync checks WPS changes periodically and may check sooner when change notifications are available."));
        wpsConfigPath=TextBox();wpsConfigPath.Header(box_value(ui::htr(L"Configuration file")));wpsConfigPath.IsReadOnly(true);wpsConfigPath.Text(hstring(load_setting(L"StorageConfig")));wps.Children().Append(wpsConfigPath);
        auto wpsActions=StackPanel();wpsActions.Spacing(8);
        wpsConfigure=button(L"Set up WPS 365…");wpsConfigure.HorizontalAlignment(HorizontalAlignment::Stretch);
        wpsConfigure.Click([this](auto&&,auto&&){edit_wps_setup();});wpsActions.Children().Append(wpsConfigure);
        wpsTestStorage=button(L"Test storage access");wpsTestStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        wpsTestStorage.Click([this](auto&&,auto&&){test_storage();});wpsActions.Children().Append(wpsTestStorage);
#ifdef CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA
        auto seedOnly=button(hstring(ui::chinese()?L"专用 WPS 一次性测试…":L"Dedicated WPS one-shot test…"));Automation::AutomationProperties::SetAutomationId(seedOnly,L"WpsSeedOnlyOneShot");seedOnly.Click([this](auto&&,auto&&){seed_only_test_dialog();});wpsActions.Children().Append(seedOnly);
        auto cleanupCheck=button(hstring(ui::chinese()?L"检查专用测试进程是否已退出":L"Check dedicated test child cleanup"));Automation::AutomationProperties::SetAutomationId(cleanupCheck,L"WpsSeedOnlyCleanupCheck");cleanupCheck.Click([this](auto&&,auto&&){safe([this]{seed_only_check_retained_cleanup();});});wpsActions.Children().Append(cleanupCheck);
#endif
        auto wpsHistoryButton=button(L"File version history");wpsHistoryButton.HorizontalAlignment(HorizontalAlignment::Stretch);wpsHistoryButton.Click([this](auto&&,auto&&){choose_history_source(3);});wpsActions.Children().Append(wpsHistoryButton);wps.Children().Append(wpsActions);
        wpsTestNote=subdued(ui::chinese()?L"仅验证 WPS 登录和空间列表权限，不写入文件。如需写入测试，请进入 WPS 设置并明确选择单个已验证文件夹。":L"Verifies WPS sign-in and space listing without writing files. For a write test, open WPS setup and select exactly one verified folder.");wps.Children().Append(wpsTestNote);
        wps.Children().Append(subdued(L"Dot-prefixed or hidden local files are skipped. Files On-Demand requires an NTFS local folder and Windows Cloud Filter; online-only files may download when opened, while files you create or edit locally remain ordinary files. File renames and moves may be optimized. Recursive folder removal or relocation may be retained pending safe verification; folder rename completion is not guaranteed."));
        wpsConnectionHint=subdued(L"WPS 365 is connected. Disconnect before changing WPS 365 settings.");wpsConnectionHint.TextWrapping(TextWrapping::Wrap);wpsConnectionHint.Visibility(Visibility::Collapsed);wps.Children().Append(wpsConnectionHint);
        wpsCard=setting_card(L"WPS 365",L"Choose a scope, local folder and check interval.",wps);
        cloudPreview.card=make_cloud_preview_card();
        previewCapabilityNote=subdued(L"");previewCapabilityNote.TextWrapping(TextWrapping::Wrap);previewCapabilityCard=setting_card(L"Cloud thumbnails",L"",previewCapabilityNote);
        Automation::AutomationProperties::SetAutomationId(previewCapabilityCard,L"CloudThumbnailCapabilityNote");
        providerRecycleContent=ContentControl();providerRecycleContent.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(providerRecycleContent,L"ProviderRecycleCapabilityReadOnly");
        auto providerRecycleCard=setting_card(ui::chinese()?L"回收与恢复能力":L"Recycle and restore capability",L"",providerRecycleContent);
        auto visibility=[this,initRepo,historyButton,directRememberNote,directHistoryNote,remoteCheckNote]{
            auto m=mode();auto native=m==0?Visibility::Visible:Visibility::Collapsed;auto direct=m==1?Visibility::Visible:Visibility::Collapsed;auto restic=m==2?Visibility::Visible:Visibility::Collapsed;auto wpsVisible=m==3?Visibility::Visible:Visibility::Collapsed;
            server.Visibility(native);token.Visibility(native);storageCard.Visibility((m==1||m==2)?Visibility::Visible:Visibility::Collapsed);wpsCard.Visibility(wpsVisible);if(cloudPreview.card)cloudPreview.card.Visibility(wpsVisible);remember.Visibility((m==1||m==3)?Visibility::Collapsed:Visibility::Visible);
            interval.Visibility(m==3?Visibility::Collapsed:Visibility::Visible);directRememberNote.Visibility(direct);directHistoryNote.Visibility(direct);
            initializeDirect.Visibility(direct);checkMtime.Visibility(direct);deleteRemote.Visibility(direct);directDeleteNote.Visibility(direct);refresh_direct_delete_control();
            repositoryLabel.Visibility(restic);repositoryPassword.Visibility(restic);remoteCheck.Visibility(restic);remoteCheckNote.Visibility(restic);initRepo.Visibility(restic);historyButton.Visibility(restic);
            auto wpsCloud=m==3&&wps_config_cloud_files();
            cloud.IsEnabled(m==0);cloud.IsOn(m==2||(m==0&&nativeCloudPreference)||wpsCloud);update_mode_cards();refresh_wps_card();update_mount_controls();update_cloud_preview_controls();refresh_provider_recycle_capability();
            if(storageTestNote)storageTestNote.Text(ui::htr(m==2?L"Tests storage access by listing the destination, creating one temporary object, reading it back for verification, and attempting cleanup. If cleanup fails, the object may remain. It does not verify the Restic repository password.":L"Tests storage access by listing the destination, creating one temporary object, reading it back for verification, and attempting cleanup. If cleanup fails, the object may remain."));
        };
        storageMode.SelectionChanged([visibility](auto&&,auto&&){visibility();});visibility();
        detailsHost.Children().Append(storageCard);
        detailsHost.Children().Append(wpsCard);
        detailsHost.Children().Append(providerRecycleCard);
        if(cloudPreview.card)detailsHost.Children().Append(cloudPreview.card);
        if(previewCapabilityCard)detailsHost.Children().Append(previewCapabilityCard);
        // Read-only legend; never a capability toggle or assertion about this workspace.
        auto explorerLegend=StackPanel();explorerLegend.Spacing(6);
        explorerLegend.Children().Append(raw_subdued(hstring(explorer_processing_notice::scope_and_status(ui::chinese()))));
        explorerLegend.Children().Append(raw_subdued(hstring(explorer_processing_notice::policy_and_split(ui::chinese()))));
        auto explorerLegendCard=setting_card(hstring(explorer_processing_notice::title(ui::chinese())),L"",explorerLegend);
        Automation::AutomationProperties::SetAutomationId(explorerLegendCard,L"ExplorerStatusLegendReadOnly");
        detailsHost.Children().Append(explorerLegendCard);
        auto folders=StackPanel();folders.Spacing(12);root=TextBox();root.Header(box_value(ui::htr(L"CloudSync folder")));root.Text(hstring(load_setting(L"Root")));Automation::AutomationProperties::SetAutomationId(root,L"SettingsLocalFolder");Automation::AutomationProperties::SetName(root,ui::htr(L"CloudSync folder"));folders.Children().Append(folder_field(root,L"SettingsBrowseLocalFolder",L"Browse for the local sync folder"));root.MinHeight(44);
        state=TextBox();state.Header(box_value(ui::htr(L"Index directory")));
        auto savedIndex=load_setting(L"State");
        auto autoAccountIndex=std::make_shared<bool>(setup_ui::default_index_selected(std::wstring(root.Text()),savedIndex));
        auto updatingAccountIndex=std::make_shared<bool>(false);
        state.Text(hstring(*autoAccountIndex?setup_ui::default_index_directory(std::wstring(root.Text())):savedIndex));
        Automation::AutomationProperties::SetAutomationId(state,L"SettingsIndexFolder");Automation::AutomationProperties::SetName(state,ui::htr(L"Index directory"));folders.Children().Append(folder_field(state,L"SettingsBrowseIndexFolder",L"Browse for the index directory"));state.MinHeight(44);
        auto refreshAccountIndex=[this,autoAccountIndex,updatingAccountIndex]{
            if(!*autoAccountIndex||folder_path_has_line_break(root.Text()))return;
            *updatingAccountIndex=true;state.Text(hstring(setup_ui::default_index_directory(std::wstring(root.Text()))));*updatingAccountIndex=false;
        };
        root.TextChanging([refreshAccountIndex](auto&&,auto&&){refreshAccountIndex();});
        state.TextChanging([this,autoAccountIndex,updatingAccountIndex](auto&&,auto&&){
            if(!*updatingAccountIndex&&!folder_path_has_line_break(root.Text())&&!folder_path_has_line_break(state.Text()))*autoAccountIndex=setup_ui::default_index_selected(std::wstring(root.Text()),std::wstring(state.Text()));
        });
        auto recommendedAccountIndex=button(L"Use recommended index directory");
        recommendedAccountIndex.Click([autoAccountIndex,refreshAccountIndex](auto&&,auto&&){*autoAccountIndex=true;refreshAccountIndex();});
        folders.Children().Append(recommendedAccountIndex);
        detailsHost.Children().Append(setting_card(L"Your folders",L"Choose any existing directory. The recommended index is hidden and excluded from synchronization; an external custom index remains supported.",folders));
        detachButton=button(L"Keep files locally and disconnect");detachButton.IsEnabled(!registered_root().empty());
        detachButton.Click([this](auto&&,auto&&){confirm_detach();});
        detachCard=setting_card(L"Disconnect Files On-Demand",L"Quitting or disconnecting stops syncing without downloading online-only files. Reconnect to access them. Use this action to restore every placeholder before moving the workspace, switching servers or uninstalling CloudSync.",detachButton);detailsHost.Children().Append(detachCard);update_mode_cards();
        auto saveNote=subdued(L"Save settings when disconnected. If connected, Save and reconnect restarts this workspace connection; the saved pause remains in effect.");saveNote.TextWrapping(TextWrapping::Wrap);detailsHost.Children().Append(saveNote);
        workspaceDetailsExpander=Expander();workspaceDetailsExpander.Header(box_value(ui::htr(L"Edit current workspace connection")));workspaceDetailsExpander.HorizontalAlignment(HorizontalAlignment::Stretch);workspaceDetailsExpander.HorizontalContentAlignment(HorizontalAlignment::Stretch);workspaceDetailsExpander.IsExpanded(false);workspaceDetailsExpander.Content(detailsHost);Automation::AutomationProperties::SetAutomationId(workspaceDetailsExpander,L"WorkspaceConnectionDetails");accountPage.Children().Append(workspaceDetailsExpander);
        auto showSelected=[this,switchProfile,selectionHint,workspaceActionCard]{bool current=selected_workspace_id()==profileId;switchProfile.Visibility(current?Visibility::Collapsed:Visibility::Visible);switchProfile.IsEnabled(!current&&!selected_workspace_id().empty());workspaceActionCard.Visibility(current?Visibility::Visible:Visibility::Collapsed);workspaceDetailsExpander.Visibility(current?Visibility::Visible:Visibility::Collapsed);if(!current)workspaceDetailsExpander.IsExpanded(false);selectionHint.Text(ui::htr(current?L"These actions affect only the current workspace.":L"Open the selected workspace in its own window. This workspace remains unchanged."));if(apply&&navigation.SelectedIndex()==1)apply.Visibility(current?Visibility::Visible:Visibility::Collapsed);refresh_workspace_connect_action();};
        workspaceList.SelectionChanged([showSelected](auto&&,auto&&){showSelected();});showSelected();pages.push_back(accountPage);
        trace("settings: notifications page");auto notificationsPage=page(L"Notifications",L"Choose which CloudSync notifications appear in Windows.");
        auto options=StackPanel();options.Spacing(12);notifyErrorSaved=load_setting(L"NotifyError",L"1")==L"1";notifyCompleteSaved=load_setting(L"NotifyComplete",L"0")==L"1";notifyError=toggle(L"Notify me when synchronization needs attention",notifyErrorSaved);notifyComplete=toggle(L"Notify me when synchronization completes",notifyCompleteSaved);notifyError.Toggled([this](auto&&,auto&&){save_notification_preference(notifyError,notifyErrorSaved,L"NotifyError");});notifyComplete.Toggled([this](auto&&,auto&&){save_notification_preference(notifyComplete,notifyCompleteSaved,L"NotifyComplete");});options.Children().Append(notifyError);options.Children().Append(notifyComplete);
        notificationsPage.Children().Append(setting_card(L"Notification preferences",L"Changes are saved immediately for this workspace without reconnecting. Turning off Windows notifications does not hide synchronization status or activity.",options));pages.push_back(notificationsPage);
        trace("settings: about page");auto aboutPage=page(L"About and updates",L"CloudSync for Windows");
        auto version=StackPanel();version.Spacing(8);version.Children().Append(text(L"Version " CLOUDSYNC_VERSION,15,true));
        const auto buildId=local_build_identity::displayable(CLOUDSYNC_LOCAL_BUILD_ID);
        auto localBuildText=buildId.empty()?std::wstring(ui::chinese()?L"构建标识不可用":L"Build identity unavailable"):
            std::wstring(ui::chinese()?L"本地构建标识：":L"Local build identity: ")+std::wstring(buildId);
        auto localBuildLabel=subdued(hstring(localBuildText));localBuildLabel.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(localBuildLabel,L"AboutLocalBuildIdentity");version.Children().Append(localBuildLabel);
        version.Children().Append(subdued(L"Native Rust synchronization engine · WinUI 3"));auto repo=button(L"Project on GitHub");repo.Click([](auto&&,auto&&){ShellExecuteW(nullptr,L"open",L"https://github.com/HSOS6Miyabi/CloudSync",nullptr,nullptr,SW_SHOWNORMAL);});version.Children().Append(repo);
        aboutPage.Children().Append(setting_card(L"Application information",L"",version));
        auto languagePanel=StackPanel();languagePanel.Spacing(8);
        languagePicker=ComboBox();languagePicker.Header(box_value(ui::htr(L"Display language")));languagePicker.HorizontalAlignment(HorizontalAlignment::Stretch);
        languagePicker.Items().Append(box_value(hstring(L"English")));languagePicker.Items().Append(box_value(hstring(L"简体中文")));
        languagePicker.SelectedIndex(ui::chinese()?1:0);
        Automation::AutomationProperties::SetName(languagePicker,ui::htr(L"Display language"));
        languagePanel.Children().Append(languagePicker);
        languagePanel.Children().Append(subdued(L"Changes apply immediately and are saved for this workspace."));
        languagePicker.SelectionChanged([this](auto&&,auto&&){
            if(rebuilding||!languagePicker)return;
            auto code=languagePicker.SelectedIndex()==1?L"zh-CN":L"en-US";
            if(ui::language_code()==code)return;
            try{auto pageIndex=navigation?navigation.SelectedIndex():3;save_setting(L"UiLanguage",code);ui::set_language(code);rebuild_ui_for_language(pageIndex);}
            catch(hresult_error const& e){safe([&]{throw e;});}
            catch(std::exception const& e){safe([&]{throw e;});}
        });
        auto languageCard=setting_card(L"Language",L"",languagePanel);
        auto updates=StackPanel();updates.Spacing(12);
        automaticUpdates=toggle(L"Automatically install trusted updates",load_setting(L"AutomaticUpdates",L"0")==L"1");
        automaticUpdates.Toggled([this](auto&&,auto&&){safe([this]{save_setting(L"AutomaticUpdates",automaticUpdates.IsOn()?L"1":L"0");if(automaticUpdates.IsOn())nextUpdateCheck=unix_time()+5;});});
        updates.Children().Append(automaticUpdates);
        updateStatus=subdued(L"Check for a newer CloudSync release.");updates.Children().Append(updateStatus);
        auto updateActions=StackPanel();updateActions.Spacing(8);
        checkUpdateButton=button(L"Check for updates");installUpdateButton=button(L"Install update");installUpdateButton.IsEnabled(false);
        checkUpdateButton.Click([this](auto&&,auto&&){check_updates();});installUpdateButton.Click([this](auto&&,auto&&){check_updates(true,false);});
        checkUpdateButton.HorizontalAlignment(HorizontalAlignment::Stretch);installUpdateButton.HorizontalAlignment(HorizontalAlignment::Stretch);
        checkUpdateButton.VerticalAlignment(VerticalAlignment::Stretch);installUpdateButton.VerticalAlignment(VerticalAlignment::Stretch);
        updateActions.Children().Append(checkUpdateButton);updateActions.Children().Append(installUpdateButton);
        auto releases=button(L"Release notes");releases.Click([](auto&&,auto&&){ShellExecuteW(nullptr,L"open",L"https://github.com/HSOS6Miyabi/CloudSync/releases",nullptr,nullptr,SW_SHOWNORMAL);});
        releases.HorizontalAlignment(HorizontalAlignment::Stretch);releases.VerticalAlignment(VerticalAlignment::Stretch);updateActions.Children().Append(releases);updates.Children().Append(updateActions);
        aboutPage.Children().Append(setting_card(L"Updates",L"Automatic installation is available for signed releases from the current trusted publisher.",updates));aboutPage.Children().Append(languageCard);
        activity=TextBox();activity.IsReadOnly(true);activity.AcceptsReturn(true);activity.TextWrapping(TextWrapping::Wrap);activity.Height(220);activity.PlaceholderText(ui::htr(L"Synchronization messages appear here."));activity.Text(hstring(ui::tr_multiline(log)));
        auto diagnostics=Expander();activityExpander=diagnostics;diagnostics.Header(box_value(ui::htr(L"Diagnostics and activity log")));diagnostics.HorizontalAlignment(HorizontalAlignment::Stretch);diagnostics.HorizontalContentAlignment(HorizontalAlignment::Stretch);diagnostics.IsExpanded(false);diagnostics.Content(setting_card(L"Activity log",L"Details about synchronization, connection and recovery.",activity));syncPage.Children().Append(diagnostics);pages.push_back(aboutPage);
        navigation.SelectionChanged([this](auto&&,auto&&){int i=navigation.SelectedIndex();if(apply)apply.Visibility(i==0||(i==1&&selected_workspace_id()==profileId)?Visibility::Visible:Visibility::Collapsed);if(i==1){refresh_managed_entry();refresh_workspace_retire_action();}if(i==0){refresh_direct_selection_controls();refresh_sync_page_controls();}if(i>=0&&static_cast<size_t>(i)<pages.size()){auto scroll=ScrollViewer();scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);if(auto old=pageHost.Content().try_as<ScrollViewer>())old.Content(nullptr);scroll.Content(pages[i]);pageHost.Content(scroll);}});
        auto bottom=Grid();bottom.Padding({18,12,18,12});bottom.ColumnSpacing(12);bottom.Background(brush(128,128,128,10));col_def(bottom,GridUnitType::Star);col_def(bottom,GridUnitType::Auto);col_def(bottom,GridUnitType::Auto);
        auto statusArea=Grid();statusArea.ColumnSpacing(8);col_def(statusArea,GridUnitType::Auto);col_def(statusArea,GridUnitType::Star);statusArea.VerticalAlignment(VerticalAlignment::Center);
        storageProgress=ProgressRing();storageProgress.Width(16);storageProgress.Height(16);storageProgress.IsActive(false);storageProgress.Visibility(Visibility::Collapsed);storageProgress.VerticalAlignment(VerticalAlignment::Center);statusArea.Children().Append(storageProgress);
        settingsSyncStatus=subdued(L"Not connected");settingsSyncStatus.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(settingsSyncStatus,L"SettingsSynchronizationStatus");Automation::AutomationProperties::SetName(settingsSyncStatus,ui::htr(L"Synchronization status"));
        settingsStatus=subdued(L"");settingsStatus.VerticalAlignment(VerticalAlignment::Center);settingsStatus.TextWrapping(TextWrapping::Wrap);settingsStatus.TextTrimming(TextTrimming::CharacterEllipsis);settingsStatus.MaxLines(2);Automation::AutomationProperties::SetAutomationId(settingsStatus,L"SettingsOperationMessage");
        auto statusText=StackPanel();statusText.Spacing(2);statusText.Children().Append(settingsSyncStatus);statusText.Children().Append(settingsStatus);
        settingsErrorDetails=button(hstring(ui::chinese()?L"查看错误详情":L"View error details"));
        settingsErrorDetails.HorizontalAlignment(HorizontalAlignment::Left);settingsErrorDetails.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(settingsErrorDetails,L"SettingsOperationErrorDetails");
        settingsErrorDetails.Click([this](auto&&,auto&&){if(settingsStatusKind!=2||settingsOperationMessage.empty())return;safe([this]{
            ContentDialog dialog;dialog.XamlRoot(settings.Content().as<FrameworkElement>().XamlRoot());dialog.RequestedTheme(settings.Content().as<FrameworkElement>().ActualTheme());
            dialog.Title(box_value(hstring(ui::chinese()?L"操作失败":L"Operation failed")));
            TextBlock message;message.Text(hstring(capped_text(ui::tr(settingsOperationMessage))));message.TextWrapping(TextWrapping::Wrap);
            Automation::AutomationProperties::SetAutomationId(message,L"SettingsOperationErrorDetailText");
            Automation::AutomationProperties::SetName(message,message.Text());
            ScrollViewer scroll;scroll.MaxHeight(320);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);scroll.Content(message);dialog.Content(scroll);
            dialog.CloseButtonText(ui::htr(L"Close"));dialog.DefaultButton(ContentDialogButton::Close);dialog.ShowAsync();
        });});
        statusText.Children().Append(settingsErrorDetails);render_settings_sync_status();render_operation_message();
        settingsWebdavProtocol=subdued(L"",12);settingsWebdavProtocol.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(settingsWebdavProtocol,L"SettingsWebdavActualProtocol");
        statusText.Children().Append(settingsWebdavProtocol);render_webdav_protocol();
        settingsSftpCapabilities=subdued(L"",12);settingsSftpCapabilities.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(settingsSftpCapabilities,L"SettingsSftpCapabilities");statusText.Children().Append(settingsSftpCapabilities);render_sftp_capabilities();Grid::SetColumn(statusText,1);statusArea.Children().Append(statusText);bottom.Children().Append(statusArea);
        apply=button(child?L"Save and reconnect":L"Save settings");apply.Background(brush(23,110,199));apply.Foreground(brush(255,255,255));Grid::SetColumn(apply,1);bottom.Children().Append(apply);auto close=button(L"Close");Grid::SetColumn(close,2);bottom.Children().Append(close);Grid::SetRow(bottom,2);Grid::SetColumnSpan(bottom,2);layout.Children().Append(bottom);
        connect.Click([this](auto&&,auto&&){
            if(quitting||wizardActive||selected_workspace_id()!=profileId)return;
            const auto shownGuided=workspaceConnectGuided;refresh_workspace_connect_action();
            if(shownGuided!=workspaceConnectGuided)return; // Never perform the other action from a stale label.
            if(shownGuided)safe([this]{open_setup_wizard(true);});
            else safe([this]{launch();},true);
        });disconnect.Click([this](auto&&,auto&&){safe([this]{if(child&&!connection_transition()){hold_automatic_connection();stop_agent(false);}});});settingsPauseButton.Click([this](auto&&,auto&&){safe([this]{pause_or_resume();});});refresh_pause_actions();
        apply.Click([this](auto&&,auto&&){
            if(connection_transition())return;
            try{if(navigation.SelectedIndex()==1&&selected_workspace_id()!=profileId)throw std::runtime_error("Select the current workspace before saving its settings.");persist();if(child)stop_agent(true);else settings_message(L"Settings saved",1);}
            catch(hresult_error const& e){auto message=std::wstring(e.message());add_log(message);settings_message(message,2);}
            catch(std::exception const& e){auto message=to_hstring(e.what());add_log(message.c_str());settings_message(std::wstring(message),2);}
        });close.Click([this](auto&&,auto&&){settings.AppWindow().Hide();settingsVisible=false;apply_taskbar_progress();});
        auto wizardRoot=Grid();wizardRoot.Background(brush(243,243,243));wizardRoot.Children().Append(layout);
        setupWizard=std::make_shared<setup_ui::WizardUi>(wizard_host());setupWizard->build(wizardRoot);
        auto refreshConnect=[this](auto&&,auto&&){refresh_workspace_connect_action();};
        for(auto const& field:{root,state,server,storageConfig,repositoryLabel,interval,parallelism,remoteCheck})field.TextChanged(refreshConnect);
        for(auto const& field:{token,repositoryPassword})field.PasswordChanged(refreshConnect);
        for(auto const& choice:{storageMode,transport})choice.SelectionChanged(refreshConnect);
        for(auto const& toggle:{remember,initializeDirect,checkMtime,deleteRemote,cloud})toggle.Toggled(refreshConnect);
        workspaceConnectReady=true;refresh_workspace_connect_action();
        trace("settings: set content");settings.Content(wizardRoot);navigation.SelectedIndex(0);
        auto icon=LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101));
        if(icon){SendMessageW(hwnd(settings),WM_SETICON,ICON_SMALL,reinterpret_cast<LPARAM>(icon));SendMessageW(hwnd(settings),WM_SETICON,ICON_BIG,reinterpret_cast<LPARAM>(icon));}
        apply_title_theme(settings,layout.ActualTheme());
        layout.ActualThemeChanged([this](FrameworkElement const& element,auto&&){apply_title_theme(settings,element.ActualTheme());render_settings_sync_status();render_operation_message();if(setupWizard)setupWizard->apply_theme(element.ActualTheme());});
        refresh_sync_page_controls();trace("settings: content set");
        settings.AppWindow().Closing([this](auto&&,auto const& args){if(freshRecoveryBusy&&!quitting){args.Cancel(true);settings_message(fresh_recovery_wait_message(),2);return;}if(!quitting&&!rebuilding){args.Cancel(true);settings.AppWindow().Hide();settingsVisible=false;apply_taskbar_progress();}});
    }
    Windows::Foundation::IAsyncAction visual_test(fs::path directory){
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto settingsRoot=settings.Content().as<FrameworkElement>();
        auto panelRoot=panel.Content().as<FrameworkElement>();
        SetupWindowGuard setup;
        if(auto visualCap=parse_capacity(R"({"version":1,"state":"ok","backend":"local","source":"local-volume","total_bytes":100000000000,"used_bytes":12500000000,"free_bytes":87500000000,"percent_used":12.5,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})");visualCap.valid){capacity=visualCap;apply_capacity();}
        if(auto visualMounts=parse_mount_status(R"({"version":1,"mounts":[{"mountpoint":"R:","remote":"local:C:\\CloudSync","backend":"local","state":"mounted","pid":4242,"network_mode":true,"drive_type":4,"volname":"CloudSync","read_only":false,"cache_mode":"auto","cache_dir":"","cache_max_size":"10Gi","read_ahead":"16Mi","dir_cache_time":"1m","started_at":1700000000,"error":null}],"stale":[]})");visualMounts.available){mountList=visualMounts.mounts;mountStatusAvailable=true;mountStatusError.clear();update_mount_controls();}
        const wchar_t* names[]={L"sync",L"account",L"notifications",L"about"};
        server.Text(L"https://sync.example.com");root.Text(L"C:\\Users\\Example\\Documents\\CloudSync");
        state.Text(L"C:\\Users\\Example\\AppData\\Local\\CloudSync\\Workspace");
        token.Password(L"visual-test-placeholder");remember.IsOn(true);notifyComplete.IsOn(false);notifyError.IsOn(false);
        storageConfig.Text(L"C:\\Users\\Example\\Documents\\storage.json");storageSummary.Text(ui::htr(L"s3 · https://s3.example.com / documents"));repositoryLabel.Text(L"Documents");repositoryPassword.Password(L"visual-test-repository-password");
        detachButton.IsEnabled(true);activity.Text(hstring(ui::tr_multiline(L"Synchronization agent started.\r\nConnected to server.\r\nAll changes are up to date.")));
        for(auto const& theme:std::vector<std::pair<ElementTheme,std::wstring>>{{ElementTheme::Light,L"light"},{ElementTheme::Dark,L"dark"}}){
            settingsRoot.RequestedTheme(theme.first);panelRoot.RequestedTheme(theme.first);
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
            activity.Text(hstring(ui::tr_multiline(L"Synchronization agent started.\r\nConnected to server.\r\nAll changes are up to date.")));
            apply_title_theme(settings,theme.first);
            for(auto const& viewport:std::vector<std::pair<int,std::wstring>>{{940,L"regular"},{700,L"compact"}}){
                show_settings(0);fit_settings(settings,viewport.first,viewport.first==940?740:540);
                co_await winrt::resume_after(std::chrono::milliseconds(450));co_await ui;
                for(int i=0;i<4;++i){
                    navigation.SelectedIndex(i);
                    auto scroll=pageHost.Content().as<ScrollViewer>();auto page=pages[i].as<FrameworkElement>();
                    for(int attempt=0;attempt<30&&(page.ActualWidth()<=0||page.ActualHeight()<=0||scroll.ViewportWidth()<=0||scroll.ViewportHeight()<=0);++attempt){
                        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                    }
                    if(page.ActualWidth()<=0||page.ActualHeight()<=0||scroll.ViewportWidth()<=0||scroll.ViewportHeight()<=0)
                        throw std::runtime_error("Settings page has no usable viewport");
                    auto prefix=theme.second+L"-"+viewport.second+L"-"+names[i];
                    capture_visual(settings,directory,prefix+L"-top",false,&setup);
                    if(i==0&&viewport.first==940){
                        auto control=transport.TransformToVisual(page).TransformPoint({0,0});
                        auto offset=std::min(static_cast<double>(control.Y),scroll.ScrollableHeight());
                        scroll.ChangeView(nullptr,box_value(offset).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                        co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                        transport.IsDropDownOpen(true);co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                        if(!transport.IsDropDownOpen())throw std::runtime_error("Notification transport dropdown did not open");
                        capture_visual(settings,directory,theme.second+L"-transport-dropdown",true,&setup);
                        transport.IsDropDownOpen(false);
                    }
                    if(scroll.ScrollableHeight()>2){
                        auto bottom=scroll.ScrollableHeight();
                        auto step=std::max(100.0,scroll.ViewportHeight()*.8);
                        unsigned middle=0;
                        for(double at=step;at<bottom-2;at+=step){
                            scroll.ChangeView(nullptr,box_value(at).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                            co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                            capture_visual(settings,directory,prefix+L"-middle-"+std::to_wstring(++middle),false,&setup);
                        }
                        scroll.ChangeView(nullptr,box_value(bottom).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                        co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                        if(scroll.VerticalOffset()+2<scroll.ScrollableHeight())throw std::runtime_error("Settings page could not scroll to the final control");
                        capture_visual(settings,directory,prefix+L"-bottom",false,&setup);
                    }
                    if(i==1&&viewport.first==940){
                        auto dialog=make_detach_dialog();auto result=dialog.ShowAsync();
                        co_await winrt::resume_after(std::chrono::milliseconds(500));co_await ui;
                        capture_visual(settings,directory,theme.second+L"-detach-dialog",true,&setup);
                        dialog.Hide();co_await result;
                    }
                }
            }
            // Capture every storage mode in both viewport sizes using the
            // actual account settings page and production history dialog.
            for(auto const& viewport:std::vector<std::pair<int,std::wstring>>{{940,L"regular"},{700,L"compact"}}){
                show_settings(1);fit_settings(settings,viewport.first,viewport.first==940?740:540);
                storageMode.SelectedIndex(0);cloud.IsOn(false);
                for(int selected:{1,2}){
                    storageMode.SelectedIndex(selected);
                    co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                    if(server.Visibility()!=Visibility::Collapsed||token.Visibility()!=Visibility::Collapsed||cloud.IsEnabled()||cloud.IsOn()!=(selected==2)||
                        initializeDirect.Visibility()!=(selected==1?Visibility::Visible:Visibility::Collapsed)||
                        repositoryPassword.Visibility()!=(selected==2?Visibility::Visible:Visibility::Collapsed)||
                        advancedCard.Visibility()!=Visibility::Collapsed||onDemandCard.Visibility()!=(selected==1?Visibility::Collapsed:Visibility::Visible)||
                        detachCard.Visibility()!=((registered_root().empty()&&!activeCloud)?Visibility::Collapsed:Visibility::Visible))
                        throw std::runtime_error("Storage mode controls have incorrect visibility or availability");
                    auto scroll=pageHost.Content().as<ScrollViewer>();auto page=pages[1].as<FrameworkElement>();
                    auto target=storageConfig.TransformToVisual(page).TransformPoint({0,0});
                    auto offset=std::min(std::max(0.0,static_cast<double>(target.Y)-65.0),scroll.ScrollableHeight());
                    scroll.ChangeView(nullptr,box_value(offset).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                    co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                    auto prefix=theme.second+L"-"+viewport.second+(selected==1?L"-direct":L"-restic");
                    capture_visual(settings,directory,prefix+L"-storage",false,&setup);
                    auto bottom=scroll.ScrollableHeight();auto step=std::max(100.0,scroll.ViewportHeight()*.8);unsigned part=0;
                    for(double at=offset+step;at<bottom-2;at+=step){
                        scroll.ChangeView(nullptr,box_value(at).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                        co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                        capture_visual(settings,directory,prefix+L"-middle-"+std::to_wstring(++part),false,&setup);
                    }
                    scroll.ChangeView(nullptr,box_value(bottom).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                    co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                    capture_visual(settings,directory,prefix+L"-bottom",false,&setup);
                    if(selected==1){
                        auto editTarget=configureStorage.TransformToVisual(page).TransformPoint({0,0});
                        scroll.ChangeView(nullptr,box_value(std::min(std::max(0.0,static_cast<double>(editTarget.Y)-50.0),scroll.ScrollableHeight())).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                        co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                        StorageEditor editor(settings,L"");
                        auto result=editor.dialog.ShowAsync();
                        co_await winrt::resume_after(std::chrono::milliseconds(500));co_await ui;
                        for(int backend=0;backend<static_cast<int>(std::size(StorageEditor::keys));++backend){
                            editor.sample(backend);
                            auto& pane=editor.panes[backend];
                            if(pane.environment)pane.environment.IsExpanded(false);
                            auto [json,secrets]=editor.configuration();
                            if(json.GetNamedString(L"backend")!=StorageEditor::keys[backend])throw std::runtime_error("Storage editor selected incorrect backend");
                            auto options=storage_map(json,L"options");
                            for(auto& [name,secret]:secrets)SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));
                            for(auto const& field:pane.credentials)if(options.contains(field.key))throw std::runtime_error("Storage credentials were serialized as plaintext");
                            if(backend==1){
                                if(options.at(L"multipart_part_mib")!=L"16"||options.at(L"multipart_concurrency")!=L"4"||options.contains(L"region"))
                                    throw std::runtime_error("S3 multipart defaults or optional region are incorrect");
                                for(auto& field:pane.fields)if(field.key==L"enable_virtual_host_style")field.set(L"true");
                                auto [virtualConfig,virtualSecrets]=editor.configuration();
                                for(auto& [name,secret]:virtualSecrets)SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));
                                if(storage_map(virtualConfig,L"options").at(L"enable_virtual_host_style")!=L"true")throw std::runtime_error("Virtual-host addressing was not serialized");
                                for(auto& field:pane.fields)if(field.key==L"enable_virtual_host_style")field.set(L"false");
                            }
                            auto base=theme.second+L"-"+viewport.second+L"-storage-editor-"+StorageEditor::keys[backend];
                            for(int category:editor.available_categories(backend)){
                                editor.select_category(category);
                                for(int attempt=0;attempt<30&&(editor.dialog.ActualWidth()<=0||editor.scroll.ViewportHeight()<=0);++attempt){
                                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                                }
                                if(editor.dialog.ActualWidth()<=0||editor.scroll.ViewportHeight()<=0||editor.activeCategory!=category)
                                    throw std::runtime_error("Storage editor has no usable viewport");
                                auto name=base+(category==0?std::wstring{}:std::wstring(L"-")+StorageEditor::categoryKeys[category]);
                                capture_visual(settings,directory,name+L"-top",true,&setup);
                                if(backend==1&&category==0){
                                    editor.backend.IsDropDownOpen(true);
                                    co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                                    if(!editor.backend.IsDropDownOpen())throw std::runtime_error("Storage backend dropdown did not open");
                                    capture_visual(settings,directory,base+L"-backend-dropdown",true,&setup);editor.backend.IsDropDownOpen(false);
                                }
                                if(category==1&&pane.environment)pane.environment.IsExpanded(true);
                                co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                                auto finalOffset=editor.scroll.ScrollableHeight();auto step=std::max(60.0,editor.scroll.ViewportHeight()*.75);unsigned section=0;
                                for(double at=step;at<finalOffset-2;at+=step){
                                    editor.scroll.ChangeView(nullptr,box_value(at).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                                    co_await winrt::resume_after(std::chrono::milliseconds(250));co_await ui;
                                    capture_visual(settings,directory,name+L"-section-"+std::to_wstring(++section),true,&setup);
                                }
                                editor.scroll.ChangeView(nullptr,box_value(finalOffset).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                                for(int attempt=0;attempt<20&&editor.scroll.VerticalOffset()+2<editor.scroll.ScrollableHeight();++attempt){
                                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                                    if(editor.scroll.VerticalOffset()+2<editor.scroll.ScrollableHeight())
                                        editor.scroll.ChangeView(nullptr,box_value(editor.scroll.ScrollableHeight()).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                                }
                                if(editor.scroll.VerticalOffset()+2<editor.scroll.ScrollableHeight())throw std::runtime_error("Storage editor final setting is not reachable");
                                capture_visual(settings,directory,name+L"-bottom",true,&setup);
                            }
                        }
                        editor.dialog.Hide();co_await result;
                    }
                    if(selected==2){
                        auto versions=Windows::Data::Json::JsonArray::Parse(LR"([{"kind":"file","snapshot":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","time":"2026-11-29 10:00:00","size":10240},{"kind":"file","snapshot":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","time":"2026-11-28 10:00:00","size":8192}])");
                        auto history=make_history_dialog(L"Quarterly report.docx",versions);
                        auto result=history.dialog.ShowAsync();
                        co_await winrt::resume_after(std::chrono::milliseconds(500));co_await ui;
                        if(history.dialog.ActualTheme()!=settingsRoot.ActualTheme())throw std::runtime_error("Version history theme differs from settings");
                        if(history.ids.size()!=2||history.list.SelectedIndex()!=0||!history.dialog.IsPrimaryButtonEnabled())
                            throw std::runtime_error("Version history selection is unavailable");
                        capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-history-dialog",true,&setup);
                        history.dialog.Hide();co_await result;
                    }
                }
                // WPS 365 is a dedicated guided setup, not the generic storage editor.
                storageMode.SelectedIndex(3);
                co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                if(storageMode.SelectedIndex()!=3||wpsCard.Visibility()!=Visibility::Visible||storageCard.Visibility()!=Visibility::Collapsed||
                    onDemandCard.Visibility()!=Visibility::Collapsed||initializeDirect.Visibility()!=Visibility::Collapsed||
                    checkMtime.Visibility()!=Visibility::Collapsed||deleteRemote.Visibility()!=Visibility::Collapsed||!wpsConfigure.IsEnabled()||
                    wpsTestStorage.Visibility()!=Visibility::Visible||wpsConfigPath.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("WPS 365 mode controls have incorrect visibility or availability");
                wpsSummary.Text(ui::htr(L"WPS 365 · Entire WPS drive"));wpsCloudSummary.Text(hstring(cloud_files_state(true,wps_cloud_filter_supported())));wpsCloudSummary.Visibility(Visibility::Visible);
                auto wpsScroll=pageHost.Content().as<ScrollViewer>();auto wpsPage=pages[1].as<FrameworkElement>();
                auto wpsTarget=wpsCard.as<FrameworkElement>().TransformToVisual(wpsPage).TransformPoint({0,0});
                wpsScroll.ChangeView(nullptr,box_value(std::min(std::max(0.0,static_cast<double>(wpsTarget.Y)-65.0),wpsScroll.ScrollableHeight())).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-wps-storage",false,&setup);
                wpsScroll.ChangeView(nullptr,box_value(wpsScroll.ScrollableHeight()).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-wps-storage-bottom",false,&setup);
                auto wps=make_wps_setup();wpsSetup=wps;
                auto wpsOperation=wps->dialog.ShowAsync();
                for(int attempt=0;attempt<30&&(wps->dialog.ActualWidth()<=0||wps->scroll.ViewportHeight()<=0);++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                }
                if(wps->dialog.ActualWidth()<=0||wps->scroll.ViewportHeight()<=0||wps->cookie.ActualWidth()<=0||wps->verify.ActualWidth()<=0||wps->test.ActualWidth()<=0)
                    throw std::runtime_error("WPS 365 setup dialog has no usable viewport");
                // Exercise the actual WinUI controls in the existing visual
                // fixture before synthetic account/tree setup. No login click.
                auto signInFits=[&]{
                    auto width=wps->scroll.ViewportWidth(),height=wps->scroll.ViewportHeight();
                    if(width<=0||height<=0||wps->form.ActualWidth()>width+1.0||
                       wps->webSignIn.ActualHeight()<43.9||wps->openSignIn.ActualHeight()<43.9)return false;
                    auto primary=wps->webSignIn.TransformToVisual(wps->scroll).TransformPoint({0,0});
                    auto alternate=wps->openSignIn.TransformToVisual(wps->form).TransformPoint({0,0});
                    auto primaryForm=wps->webSignIn.TransformToVisual(wps->form).TransformPoint({0,0});
                    return primary.X>=-1&&primary.Y>=-1&&primary.X+wps->webSignIn.ActualWidth()<=width+1&&
                        primary.Y+wps->webSignIn.ActualHeight()<=height+1&&primaryForm.Y<alternate.Y;
                };
                for(int attempt=0;attempt<30&&!signInFits();++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                }
                if(!signInFits())throw std::runtime_error("WPS primary sign-in action clipped or too short");
                if(viewport.first==940){
                    fit_settings(settings,700,540);
                    wps->webSignIn.StartBringIntoView();
                    for(int attempt=0;attempt<30&&!signInFits();++attempt){
                        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                    }
                    if(!signInFits())throw std::runtime_error("WPS setup did not reflow after narrowing");
                    capture_visual(settings,directory,theme.second+L"-wps-wizard-reflow-compact",true,&setup);
                    fit_settings(settings,940,740);
                    wps->webSignIn.StartBringIntoView();
                    for(int attempt=0;attempt<30&&!signInFits();++attempt){
                        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                    }
                    if(!signInFits())throw std::runtime_error("WPS setup did not reflow after widening");
                }
                capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-wps-wizard-top",true,&setup);
                auto fixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"account":{"userid":100001,"companyid":200002,"is_company_account":true,"is_plus":false,"loginmode":"visual"},"spaces":[{"kind":"team","group_id":2438391622,"company_id":200002,"name":"Design team"},{"kind":"private","group_id":2438391623,"company_id":200002,"name":"My files"}],"folders":[{"kind":"space","root_kind":"team","group_id":2438391622,"file_id":0,"parent_id":0,"depth":0,"name":"Design team","path":"Design team"},{"kind":"folder","root_kind":"team","group_id":2438391622,"file_id":401509158112,"parent_id":0,"depth":1,"name":"Contracts","path":"Design team/Contracts"},{"kind":"folder","root_kind":"team","group_id":2438391622,"file_id":401509158113,"parent_id":401509158112,"depth":2,"name":"2026","path":"Design team/Contracts/2026"},{"kind":"space","root_kind":"private","group_id":2438391623,"file_id":0,"parent_id":0,"depth":0,"name":"My files","path":"My files"},{"kind":"folder","root_kind":"private","group_id":2438391623,"file_id":888,"parent_id":0,"depth":1,"name":"Writing","path":"My files/Writing"}],"truncated":false})WPS"));
                auto sampleCookie=std::wstring(L"sid=visual-test-session; csrf=visual-test-token");
                wps->cookie.Password(hstring(sampleCookie));wps->inspect=std::move(fixture);wps->treeLoaded=true;wps->verifiedCookie=sampleCookie;
                wps->selectedKeys={L"2438391622:401509158112",L"2438391622:401509158113",L"2438391623:889"};wps->root.Text(L"C:\\Users\\Example\\Documents\\WPS 365");wps->state.Text(L"C:\\Users\\Example\\AppData\\Local\\CloudSync\\Workspace-WPS");wps->interval.Text(L"60");
                build_wps_rows(wps);wps->scopeFolders.IsChecked(true);
                wps->accountStatus.Text(hstring(wps_ui::account_summary(wps->inspect)));wps->accountStatus.Visibility(Visibility::Visible);wps->accountStatus.Opacity(.84);
                set_wps_status(wps,L"WPS 365 sign-in verified. Choose a scope, then review before saving.",1);
                update_wps_scope(wps);update_wps_review(wps);
                // Lazy root: the nested 2026 row is cached but hidden until Contracts is expanded,
                // and the unloaded saved selection (Drafts) is still reported as missing.
                if(wps->rows.size()!=4||wps->missingSaved!=1||wps->reviewPanel.Children().Size()<5||effective_wps_folders(wps).size()!=2||wps->rows[1].folder.name!=L"Contracts"||!wps->rows[1].expand||
                    std::wstring(Automation::AutomationProperties::GetName(wps->rows[1].expand))!=ui::tr(L"Expand subfolders of ")+L"Design team/Contracts")
                    throw std::runtime_error("WPS 365 lazy root or expander accessibility is incorrect");
                wps_toggle_folder(wps,L"2438391622:401509158112");
                if(wps->rows.size()!=5||wps->rows[2].folder.name!=L"2026"||wps->rows[2].depth!=2||wps->rows[2].parent!=1||
                    std::wstring(Automation::AutomationProperties::GetName(wps->rows[1].expand))!=ui::tr(L"Collapse subfolders of ")+L"Design team/Contracts")
                    throw std::runtime_error("WPS 365 cached subfolder expansion was not rendered after its parent");
                // A scoped child response for an unloaded folder is inserted after its parent,
                // clears the missing saved-selection count and is idempotent when replayed.
                auto childrenFixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"account":{"userid":100001,"companyid":200002,"is_company_account":true,"is_plus":false,"loginmode":"visual"},"spaces":[{"kind":"private","group_id":2438391623,"company_id":200002,"name":"My files"}],"folders":[{"kind":"folder","root_kind":"private","group_id":2438391623,"file_id":889,"parent_id":888,"depth":1,"name":"Drafts","path":"My files/Writing/Drafts"}],"truncated":false})WPS"));
                if(wps_apply_children(wps,L"2438391623:888",std::move(childrenFixture))!=1||wps->rows.size()!=6||wps->missingSaved!=0||wps->rows[5].folder.name!=L"Drafts"||wps->rows[5].depth!=2||wps->rows[5].parent!=4)
                    throw std::runtime_error("WPS 365 lazy child insertion or missing-selection update is incorrect");
                auto duplicateFixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"folders":[{"kind":"folder","root_kind":"private","group_id":2438391623,"file_id":889,"parent_id":888,"depth":1,"name":"Drafts","path":"My files/Writing/Drafts"}],"truncated":false})WPS"));
                if(wps_apply_children(wps,L"2438391623:888",std::move(duplicateFixture))!=0||wps->rows.size()!=6)
                    throw std::runtime_error("WPS 365 duplicate child response was not idempotent");
                auto expandedEffective=effective_wps_folders(wps);
                if(expandedEffective.size()!=2||expandedEffective[0]!=L"2438391622:401509158112"||expandedEffective[1]!=L"2438391623:889")
                    throw std::runtime_error("WPS 365 selected parent did not cover its child or lost a saved selection");
                // Collapsing removes the subtree rows but keeps cached children and saved selections.
                wps_toggle_folder(wps,L"2438391622:401509158112");
                if(wps->rows.size()!=5||effective_wps_folders(wps).size()!=2)throw std::runtime_error("WPS 365 collapse dropped rows or saved selections");
                wps_toggle_folder(wps,L"2438391622:401509158112");
                if(wps->rows.size()!=6)throw std::runtime_error("WPS 365 cached re-expansion did not restore the subtree");
                update_wps_scope(wps);update_wps_review(wps);
                auto foldersOffset=wps->scopeFolders.TransformToVisual(wps->form).TransformPoint({0,0});
                wps->scroll.ChangeView(nullptr,box_value(std::max(0.0,static_cast<double>(foldersOffset.Y)-10.0)).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-wps-wizard-folders",true,&setup);
                wps->scroll.ChangeView(nullptr,box_value(wps->scroll.ScrollableHeight()).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-wps-wizard-review",true,&setup);
                wps->dialog.Hide();co_await wpsOperation;wps->closed=true;wpsSetup.reset();wps_ui::zero_string(sampleCookie);
                storageMode.SelectedIndex(0);
                if(!cloud.IsEnabled()||cloud.IsOn())throw std::runtime_error("Native Files On-Demand preference changed while switching modes");
                cloud.IsOn(true);
            }
            settings.AppWindow().Hide();settingsVisible=false;paused=false;events.clear();render_recent();
            accountLabel.Text(ui::htr(L"Personal workspace"));summary.Text(ui::htr(L"No workspace connected"));
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);show_panel();
            co_await winrt::resume_after(std::chrono::milliseconds(500));co_await ui;
            capture_visual(panel,directory,theme.second+L"-activity-disconnected",false,&setup);
            handle_line(R"(ACTIVITY {"path":"Documents/Quarterly planning report with a deliberately long filename.docx","action":"uploaded","size":16384,"time":1700000000})");
            handle_line(R"(ACTIVITY {"path":"Projects/design.png","action":"downloaded","size":4096,"time":1700000000})");
            handle_line(R"(ACTIVITY {"path":"Documents/report.conflict.txt","action":"conflict","size":2048,"time":1700000000})");
            handle_line(R"(SYNC SUMMARY {"files":1250,"bytes":10485760})");render_recent();
            for(auto const& state:std::vector<std::pair<std::string,std::wstring>>{{"SYNC START",L"syncing"},{"SYNC OK",L"synced"},{"SYNC PAUSED",L"paused"},{"SYNC ERROR connection timed out",L"error"}}){
                handle_line(state.first);co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                capture_visual(panel,directory,theme.second+L"-activity-"+state.second,false,&setup);
            }
            pauseCommand.IsEnabled(true);resumeItem.IsEnabled(false);settingsMenu.ShowAt(gearButton);
            co_await winrt::resume_after(std::chrono::milliseconds(450));co_await ui;
            capture_visual(panel,directory,theme.second+L"-activity-menu",true,&setup);
            using namespace Microsoft::UI::Xaml::Automation;
            auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(pauseCommand);
            if(!peer)throw std::runtime_error("Pause command is inaccessible");
            auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
            if(!invoke)throw std::runtime_error("Pause command does not support invocation");
            invoke.Invoke();
            for(int attempt=0;attempt<20&&!pauseOptions.IsOpen();++attempt){
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            }
            co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
            if(!pauseOptions.IsOpen()||firstPauseItem.ActualWidth()<=0||firstPauseItem.ActualHeight()<=0)throw std::runtime_error("Pause options were not rendered");
            capture_visual(panel,directory,theme.second+L"-activity-pause-options",true,&setup);
            pauseOptions.Hide();
            hide_panel();
        }
        events.clear();paused=false;syncSummaryKnown=false;recentDirty=false;render_recent();
        settingsRoot.RequestedTheme(ElementTheme::Default);panelRoot.RequestedTheme(ElementTheme::Default);
        capacity=CapacityInfo{};capacity.state=L"unknown";capacity.detail=ui::tr(L"Refresh to check the available storage.");apply_capacity();
        mountList.clear();staleMountList.clear();mountStatusAvailable=true;mountStatusError.clear();update_mount_controls();
        show_settings(0);fit_settings(settings,940,740);
    }
#include "managed_local_app.h"
    // Common manual rule editor (all backends). This does not replace the
    // Direct scope picker or WPS cloud selection, and never creates a draft path.
    bool manualExclusionEditorBusy=false;
    winrt::fire_and_forget open_manual_exclusion_editor(){
        auto lifetime=get_strong();
        if(manualExclusionEditorBusy||quitting||wizardActive||detaching||detachOnly||directSelectionBusy||!settingsVisible||!state)co_return;
        manualExclusionEditorBusy=true;struct Finish{bool& busy;~Finish(){busy=false;}} finish{manualExclusionEditorBusy};
        try{
            auto id=profileId;auto modeBefore=child?connectedWorkspaceMode:savedWorkspaceMode;bool connected=child!=nullptr;
            auto saved=load_setting(L"State"),typed=std::wstring(state.Text());auto active=activeState.wstring();
            auto bound=manual_exclusions_ui::bound_index_text(connected,saved,typed,active);
            if(!bound||(!connected&&(!savedWorkspaceConfigured||load_setting(L"Root").empty()))){
                settings_message(ui::chinese()?L"请先保存工作区设置并建立索引，再编辑排除规则。未保存的路径不会被使用。":L"Save the workspace setup and establish its index before editing rules. Unsaved paths are not used.",2);co_return;
            }
            DWORD childPid=0;FILETIME birth{},exit{},kernel{},user{};
            if(connected&&(WaitForSingleObject(child,0)!=WAIT_TIMEOUT||!(childPid=GetProcessId(child))||!GetProcessTimes(child,&birth,&exit,&kernel,&user)))
                throw std::runtime_error("Active connection changed");
            manual_exclusions_ui::Draft draft{fs::path(*bound)};
            auto original=draft.original_bytes();bool bom=original.starts_with("\xEF\xBB\xBF");
            std::string_view visible=original;if(bom)visible.remove_prefix(3);
            if(visible.find('\0')!=std::string_view::npos)throw std::runtime_error("Rule file contains unsupported embedded NUL");
            auto content=settings.Content().as<FrameworkElement>();ContentDialog dialog;dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
            dialog.Title(box_value(hstring(ui::chinese()?L"编辑手工排除规则":L"Edit manual exclusion rules")));
            dialog.PrimaryButtonText(hstring(ui::chinese()?L"保存规则":L"Save rules"));dialog.CloseButtonText(ui::htr(L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
            auto body=StackPanel();body.Spacing(8);
            auto explanation=raw_text(hstring(ui::chinese()?L"使用当前已保存或正在同步的索引。每行一个相对路径；保留 path:、glob:、# 注释及 @no-defaults 语法。规则最多 1 MiB UTF-8，超过限制不保存。未点击保存前取消不写入。":L"Uses the current saved or active index. One relative path per line; path:, glob:, # comments and @no-defaults remain supported. Rules are limited to 1 MiB UTF-8; larger drafts are not saved. Cancel before Save writes nothing."),12);explanation.TextWrapping(TextWrapping::Wrap);body.Children().Append(explanation);
            auto boundPath=raw_text(hstring(draft.directory().wstring()),12);boundPath.TextWrapping(TextWrapping::Wrap);body.Children().Append(boundPath);
            auto editor=TextBox();editor.AcceptsReturn(true);editor.TextWrapping(TextWrapping::Wrap);editor.MinHeight(160);editor.MaxHeight(320); // No silently truncated paste; validate exact UTF-8 draft before Save.
            Automation::AutomationProperties::SetAutomationId(editor,L"ManualExclusionRulesDraft");
            editor.Text(to_hstring(std::string(visible)));auto initialEditor=std::wstring(editor.Text());
            body.Children().Append(editor);
            auto draftStatus=raw_text(L"",12);draftStatus.TextWrapping(TextWrapping::Wrap);draftStatus.Visibility(Visibility::Collapsed);
            Automation::AutomationProperties::SetAutomationId(draftStatus,L"ManualExclusionRulesStatus");body.Children().Append(draftStatus);
            dialog.Content(body);
            bool saveAttempted=false;
            auto showDraftStatus=[&](std::wstring const& text){
                draftStatus.Text(hstring(text));draftStatus.Visibility(Visibility::Visible);
            };
            auto freezeDraft=[&](ContentDialogButtonClickEventArgs const& args,std::wstring const& text){
                args.Cancel(true);dialog.IsPrimaryButtonEnabled(false);dialog.CloseButtonText(ui::htr(L"Close"));
                editor.IsReadOnly(true);showDraftStatus(text);
            };
            auto saveToken=dialog.PrimaryButtonClick(winrt::auto_revoke,[&](auto const&,ContentDialogButtonClickEventArgs const& args){
                if(saveAttempted||quitting){args.Cancel(true);return;}
                try{
                    if(id!=profileId||wizardActive||detaching||detachOnly||!settingsVisible||connected!=(child!=nullptr)||
                       modeBefore!=(child?connectedWorkspaceMode:savedWorkspaceMode))throw std::runtime_error("Workspace changed");
                    if(connected){FILETIME b{},e{},k{},u{};if(WaitForSingleObject(child,0)!=WAIT_TIMEOUT||GetProcessId(child)!=childPid||
                        !GetProcessTimes(child,&b,&e,&k,&u)||CompareFileTime(&birth,&b)!=0)throw std::runtime_error("Active connection changed");}
                    auto again=manual_exclusions_ui::bound_index_text(connected,load_setting(L"State"),std::wstring(state.Text()),activeState.wstring());
                    if(!again||*again!=*bound||(!connected&&(!savedWorkspaceConfigured||load_setting(L"Root").empty())))throw std::runtime_error("Index binding changed");
                    auto edited=std::wstring(editor.Text());std::string bytes=original;
                    if(edited!=initialEditor){
                        // Bound exact text before UTF-8 conversion; keep an oversized draft
                        // editable, not silently truncated. This is read-only validation.
                        if(edited.size()>manual_exclusions_ui::max_bytes){
                            args.Cancel(true);showDraftStatus(ui::chinese()?L"规则超过 1 MiB UTF-8 上限，请缩短后保存。":L"Rules exceed 1 MiB UTF-8. Shorten the draft before saving.");return;
                        }
                        std::wstring normalized;normalized.reserve(edited.size());
                        for(size_t i=0;i<edited.size();++i){if(edited[i]==L'\r'){normalized+=L'\n';if(i+1<edited.size()&&edited[i+1]==L'\n')++i;}else normalized+=edited[i];}
                        if(normalized.find(L'\0')!=std::wstring::npos){
                            args.Cancel(true);showDraftStatus(ui::chinese()?L"规则不能包含 NUL 字符。":L"Rules cannot contain a NUL character.");return;
                        }
                        bytes=(bom?std::string("\xEF\xBB\xBF"):std::string{})+to_string(hstring(normalized));
                        if(!manual_exclusions_ui::valid_utf8(bytes)){
                            args.Cancel(true);showDraftStatus(ui::chinese()?L"规则必须是最多 1 MiB 的有效 UTF-8。":L"Rules must be valid UTF-8, at most 1 MiB.");return;
                        }
                    }
                    // Single publication attempt. No reattempt after ambiguous evidence.
                    saveAttempted=true;
                    manual_exclusions_ui::SaveDiagnostics diagnostic{};
                    auto outcome=draft.save(bytes,&diagnostic);
                    using manual_exclusions_ui::SaveResult;
                    if(outcome==SaveResult::Unchanged)
                        settings_message(ui::chinese()?L"排除规则未更改。":L"Exclusion rules unchanged.",0);
                    else if(outcome==SaveResult::Committed){
                        // Rule is committed. Refresh is separately requested only
                        // for the same live, permitted connection; no duplicate Save.
                        bool requested=false;
                        if(connected&&child&&!paused&&pauseTransition==PauseTransition::Idle&&!sync_protectively_held()&&
                           !quitting&&!detaching&&!detachOnly&&activeState.wstring()==*bound){
                            FILETIME freshBirth{},e{},k{},u{};
                            if(WaitForSingleObject(child,0)==WAIT_TIMEOUT&&GetProcessId(child)==childPid&&
                               GetProcessTimes(child,&freshBirth,&e,&k,&u)&&CompareFileTime(&birth,&freshBirth)==0)
                                requested=draft.request_refresh();
                        }
                        auto message=std::wstring(ui::chinese()?L"排除规则已保存；若原有文件，已保留备份。":L"Exclusion rules were saved; if a previous file existed, its backup was retained.");
                        if(requested)message+=ui::chinese()?L"已请求更新，等待同步程序处理。":L" Refresh requested; waiting for the synchronization agent.";
                        else if(!connected)message+=ui::chinese()?L"下次同步时应用。":L" Changes take effect on the next sync.";
                        else message+=ui::chinese()?L"更新尚未请求；规则不需重复保存。请在准备好时恢复同步或手动同步。":L" Refresh is pending; do not save the rules again. Resume or request synchronization when ready.";
                        settings_message(message,0);
                    }
                    else if(outcome==SaveResult::Conflict)
                        freezeDraft(args,ui::chinese()?L"排除规则已被其他编辑修改，未覆盖目标。可复制下方草稿，关闭后重新打开核对。":L"Rules changed since opening; the target was not overwritten. Copy your draft if needed, then close and reopen to review.");
                    else {
                        auto message=std::wstring(ui::chinese()?L"无法确认规则保存结果，不会自动重试、回滚或删除证据。复制草稿后关闭，检查上方索引中的规则及可能的暂存/备份文件。":L"Save could not be confirmed. No automatic retry, rollback or evidence deletion. Copy the draft if needed, close and review the rules and any staged or backup files in the index shown above.");
                        if(diagnostic.win32_error!=0)message+=(ui::chinese()?L" Win32 错误：":L" Win32 error: ")+std::to_wstring(diagnostic.win32_error);
                        freezeDraft(args,message);
                    }
                }catch(...){
                    saveAttempted=true;
                    freezeDraft(args,ui::chinese()?L"无法安全确认索引或规则状态。草稿保留在此，请复制后关闭核对；不会自动重试或清理。":L"Could not safely confirm index or rule state. Your draft remains here to copy; close and review. No automatic retry or cleanup.");
                }
            });
            auto result=co_await dialog.ShowAsync();(void)result;
        }catch(...){if(!quitting)settings_message(ui::chinese()?L"无法安全编辑当前索引的排除规则。请检查已保存的索引和规则文件。":L"Could not safely edit rules for the current index. Check the saved index and rule file.",2);}
    }
#include "direct_selection_app.h"
#ifdef CLOUDSYNC_FIRST_USE_TESTS
#include "first_use_local_test.h"
#include "ordinary_local_ui_fixture.h"
#include "managed_local_native_test.h"
#include "managed_product_native_test.h"
#endif
    // Narrow UI-only smoke: the normal Desktop builds the real WizardUi in
    // its existing fresh SmokeIsolation namespace. No actual sync agent,
    // provider, credentials, registration, screenshots or broad smoke cases.
    winrt::fire_and_forget smoke_retry_notice_only(){
        using namespace Microsoft::UI::Xaml::Automation;
        auto lifetime=get_strong();winrt::apartment_context ui;
        bool passed=false;
        try{
            if(!smoke||!smokeRetryNoticeOnly||smokeDirectory.empty()||!profileId.starts_with(L"smoke-")||
               !smokeRetiredName.empty()||smokeCleanup||child||
               !load_setting(L"Root").empty()||!load_setting(L"State").empty()||
               !load_setting(L"SetupWizardCompleted").empty())
                throw std::runtime_error("retry notice smoke isolation missing");
            smokeRetainDirectory=true;
            auto rootPath=smokeDirectory/L"retry-notice-root",statePath=smokeDirectory/L"retry-notice-index";
            if(!fs::create_directory(rootPath)||!fs::create_directory(statePath))
                throw std::runtime_error("retry notice fixture directories occupied");
            auto owner=settings.Content().as<Grid>();auto fixture=Grid();
            fixture.Width(420);fixture.MaxWidth(420);fixture.MaxHeight(540);
            owner.Children().Append(fixture);
            struct RemoveFixture{Grid owner,fixture;~RemoveFixture(){uint32_t i{};if(owner.Children().IndexOf(fixture,i))owner.Children().RemoveAt(i);}} removeFixture{owner,fixture};
            setup_ui::Host localHost;localHost.theme=[&]{return owner.ActualTheme();};
            localHost.connect=[](setup_ui::Final const&,std::wstring&){return setup_ui::ConnectResult::Starting;};
            localHost.stop_connecting=[]{};
            auto wizard=std::make_shared<setup_ui::WizardUi>(std::move(localHost));wizard->build(fixture);
            setup_ui::Initial initial;initial.configured=true;initial.server_url=L"http://127.0.0.1:1";
            initial.token=L"0123456789abcdef";initial.root=rootPath.wstring();initial.state=statePath.wstring(); // fixed synthetic value, never sent
            wizard->open(initial);for(int i=0;i<5;++i)wizard->next();
            if(!wizard->waiting_for_reconnect()||wizard->step()!=setup_ui::Step::Review||child)
                throw std::runtime_error("retry notice fixture did not reach isolated connecting Review");
            auto countId=[](auto&& self,DependencyObject const& node,std::wstring_view id)->int{
                if(!node)return 0;int count=0;
                if(auto element=node.try_as<FrameworkElement>())count=std::wstring_view(AutomationProperties::GetAutomationId(element))==id?1:0;
                for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)count+=self(self,VisualTreeHelper::GetChild(node,i),id);
                return count;
            };
            auto findId=[](auto&& self,DependencyObject const& node,std::wstring_view id)->FrameworkElement{
                if(!node)return nullptr;
                if(auto element=node.try_as<FrameworkElement>();element&&std::wstring_view(AutomationProperties::GetAutomationId(element))==id)return element;
                for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)if(auto found=self(self,VisualTreeHelper::GetChild(node,i),id))return found;
                return nullptr;
            };
            auto verifyNotice=[&]{
                fixture.UpdateLayout();auto error=wizard->error_block();auto cancel=wizard->cancel_button();
                auto body=findId(findId,fixture,L"WizardBodyScroll").try_as<ScrollViewer>();
                if(!body||!error||!cancel||countId(countId,fixture,L"WizardError")!=1||
                   error.Visibility()!=Visibility::Visible||error.Text().empty()||!cancel.IsEnabled()||
                   !Peers::FrameworkElementAutomationPeer::CreatePeerForElement(error))
                    throw std::runtime_error("retry notice or Cancel peer unavailable");
                auto ep=error.TransformToVisual(fixture).TransformPoint({0,0});
                auto bp=body.TransformToVisual(fixture).TransformPoint({0,0});
                auto cp=cancel.TransformToVisual(fixture).TransformPoint({0,0});
                if(error.ActualHeight()<=0||cancel.ActualHeight()<=0||ep.Y+1<bp.Y+body.ActualHeight()||
                   ep.Y>=cp.Y||cp.Y+cancel.ActualHeight()>fixture.ActualHeight()+1)
                    throw std::runtime_error("retry notice geometry or Cancel unavailable");
            };
            co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
            wizard->first_sync_retry();verifyNotice();
            auto prior=wizard->error_block();auto text=prior.Text();
            wizard->first_sync_started(true);verifyNotice();
            if(wizard->error_block()!=prior||prior.Text()!=text)throw std::runtime_error("automatic retry lost the same error peer");
            wizard->first_sync_retry();verifyNotice();
            if(wizard->error_block()!=prior)throw std::runtime_error("automatic retry recreated the error peer");
            wizard->first_sync_resume_requested();fixture.UpdateLayout();
            if(wizard->error_block().Visibility()!=Visibility::Collapsed)throw std::runtime_error("explicit resume kept the obsolete notice");
            wizard->first_sync_retry();verifyNotice();wizard->first_sync_started(true);verifyNotice();
            wizard->mark_connected();fixture.UpdateLayout();
            if(countId(countId,fixture,L"WizardError")!=0||wizard->step()!=setup_ui::Step::Result||child)
                throw std::runtime_error("success did not clear retry notice or launched an agent");
            // A real WinUI visual-tree/layout/peer observation, not a live
            // provider first-use result and not a screenshot/pixel witness.
            passed=true;
        }catch(...){trace("retry notice smoke: fixed failure");}
        // Fixed own smoke-directory leaf, CreateNew only. Retain evidence
        // even on failure; caller must independently bind the fresh fixture.
        if(!smokeDirectory.empty()&&profileId.starts_with(L"smoke-")){
            smokeRetainDirectory=true;
            auto path=smokeDirectory/L"retry-notice-result.json";
            auto file=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
            if(file!=INVALID_HANDLE_VALUE){
                std::string_view data=passed?
                    R"({"scope":"owned_retry_notice_ui_fixture","passed":true,"real_winui_layout_peer":true,"actual_sync_agent":false,"provider_tested":false,"pixel_tested":false})":
                    R"({"scope":"owned_retry_notice_ui_fixture","passed":false,"actual_sync_agent":null,"provider_tested":false,"pixel_tested":false})";
                DWORD written{};auto saved=WriteFile(file,data.data(),static_cast<DWORD>(data.size()),&written,nullptr)&&written==data.size()&&FlushFileBuffers(file);
                CloseHandle(file);passed=passed&&saved;
            }else passed=false;
        }else passed=false;
        smokePassed=passed;trace(passed?"retry notice smoke: PASS":"retry notice smoke: HOLD/RED");
        // Dedicated window only: no normal tray/agent/timer teardown path.
        try{settings.Close();}catch(...){smokePassed=false;}
        Application::Current().Exit();
    }
    winrt::fire_and_forget smoke_test(){
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto report=[](std::string const& value){
            wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
            if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
        };
        try{
            if(!smokeRetiredName.empty()){
                for(int i=0;i<100&&(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0);++i){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                if(!smoke||!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0||
                   setupWizard->step()!=setup_ui::Step::Welcome||setupWizard->mode_chosen()||child||workspace_configured()||
                   !root.Text().empty()||!state.Text().empty()||!storageConfig.Text().empty()||!token.Password().empty()||
                   !repositoryPassword.Password().empty()||!load_setting(L"SetupWizardCompleted").empty()||
                   !load_setting(L"SetupWizardPendingWps").empty()||profile_autostart(profileId)||profile_autostart(smokeRetiredName))
                    throw std::runtime_error("Replacement wizard inherited prior settings or did not render Welcome");
                auto ids=profile_ids();
                if(profileId==smokeRetiredName||workspace_label(profileId)!=smokeRetiredName||
                   selected_workspace_id()!=profileId||std::find(ids.begin(),ids.end(),profileId)==ids.end()||
                   std::find(ids.begin(),ids.end(),smokeRetiredName)!=ids.end()||
                   query_workspace_retirement(profileId)!=WorkspaceRetireStatus::unregistered||
                   query_workspace_retirement(smokeRetiredName)!=WorkspaceRetireStatus::retired)
                    throw std::runtime_error("Replacement identity was not isolated");
                wchar_t caption[256]{};
                if(!GetWindowTextW(trayWindow,caption,256)||std::wstring(caption)!=L"CloudSync "+profileId||
                   workspace_caption()!=L"CloudSync "+smokeRetiredName||
                   !pending_window_title().starts_with(workspace_caption())||!managed_window_title().starts_with(workspace_caption())||
                   pending_window_title().find(profileId)==std::wstring::npos||managed_window_title().find(profileId)==std::wstring::npos)
                    throw std::runtime_error("Display name leaked into activation routing");
                trace("smoke: replacement wizard opened with independent identity");
                report("PASS: replacement wizard opened with independent identity");
                smokePassed=true;quit();co_return;
            }
            auto directory=screenshot_directory();
            if(!directory.empty())co_await visual_test(directory);
            for(int i=0;i<4;++i){
                navigation.SelectedIndex(i);
                auto page=pages[i].as<FrameworkElement>();
                for(int attempt=0;attempt<25&&(page.ActualWidth()<=0||page.ActualHeight()<=0);++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                }
                if(page.ActualWidth()<=0||page.ActualHeight()<=0)throw std::runtime_error("settings page not laid out");
            }
            // In a sterile smoke profile, no process state can authorize removal.
            {
                auto result=retirement_preflight(L"smoke-unregistered");
                if(result==RetirementPreflight::ready)throw std::runtime_error("Unregistered workspace admitted");
                // The owned loopback server is launched later in the wizard.
                // A busy expectation is meaningful only with its live witness.
                trace(result==RetirementPreflight::busy?"smoke: retirement busy before pending":"smoke: retirement unavailable");
            }
            // Exercise the real notification host without registering for or sending OS notifications.
            notices.token=0x1234;
            if(!SetPropW(trayWindow,cs_notice::owner_property,reinterpret_cast<HANDLE>(notices.token)))throw std::runtime_error("notification host unavailable");
            cs_notice::dispatch(L"0000000000001235.activity");
            cs_notice::dispatch(L"0000000000001234.invalid");
            co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            if(activityExpander.IsExpanded()||navigation.SelectedIndex()!=3)throw std::runtime_error("notification routed to wrong workspace");
            cs_notice::dispatch(L"0000000000001234.activity");
            for(int i=0;i<25&&!activityExpander.IsExpanded();++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            RemovePropW(trayWindow,cs_notice::owner_property);notices.token=0;
            if(!activityExpander.IsExpanded()||navigation.SelectedIndex()!=0||notices.attempted)throw std::runtime_error("notification failed to open activity");
            activityExpander.IsExpanded(false);
            settings.AppWindow().Hide();settingsVisible=false;
            show_panel();
            co_await winrt::resume_after(std::chrono::milliseconds(500));co_await ui;
            auto layout=panel.Content().as<FrameworkElement>();
            if(layout.ActualWidth()<=0||layout.ActualHeight()<=0)throw std::runtime_error("activity center not laid out");
            auto panelGrid=layout.as<Grid>();auto panelColumn=panelBodyScroll.Content().as<StackPanel>();if(panelGrid.RowDefinitions().Size()!=3||panelGrid.RowDefinitions().GetAt(1).Height().GridUnitType!=GridUnitType::Star||Grid::GetRow(panelBodyScroll)!=1||panelColumn.Children().Size()!=4||!panelBodyScroll.IsTabStop()||panelBodyScroll.HorizontalScrollMode()!=ScrollMode::Disabled||panelColumn.Children().GetAt(3)!=recent)throw std::runtime_error("activity/status body is not one accessible scroll");
            {
                // MoveAndResize and XAML layout complete on different dispatch turns.
                // Recheck the same bounds without forcing a resize or relaxing limits.
                for(int attempt=0;;++attempt){
                    UINT dpi=GetDpiForWindow(hwnd(panel));if(!dpi)dpi=96;
                    RECT bounds{},work{};MONITORINFO monitor{sizeof(monitor)};
                    if(!GetWindowRect(hwnd(panel),&bounds)||!GetMonitorInfoW(MonitorFromWindow(hwnd(panel),MONITOR_DEFAULTTONEAREST),&monitor))
                        throw std::runtime_error("tray panel bounds are unavailable");
                    work=monitor.rcWork;auto workWidth=static_cast<int>(work.right-work.left),workHeight=static_cast<int>(work.bottom-work.top);
                    const int expectedWidth=std::min(MulDiv(360,dpi,96),workWidth);
                    const int heightLimit=std::min(MulDiv(540,dpi,96),workHeight);
                    const auto actualHeight=bounds.bottom-bounds.top;
                    const auto visibleDip=panelHeaderContent.ActualHeight()+panelBodyScroll.ActualHeight()+panelFooterScroll.ActualHeight();
                    bool outsideBounds=bounds.right-bounds.left!=expectedWidth||actualHeight<=0||actualHeight>heightLimit||
                       bounds.left<work.left||bounds.right>work.right||bounds.top<work.top||bounds.bottom>work.bottom||
                       panelBodyScroll.ActualHeight()<=0||panelFooterScroll.ActualHeight()<=0||
                       visibleDip*dpi/96.0>actualHeight+3;
                    if(!outsideBounds)break;
                    if(attempt==0||attempt==30){
                        trace("smoke: tray attempt="+std::to_string(attempt)+" dpi="+std::to_string(dpi)+
                              " width="+std::to_string(bounds.right-bounds.left)+"/"+std::to_string(expectedWidth)+
                              " height="+std::to_string(actualHeight)+"/"+std::to_string(heightLimit)+
                              " contentDip="+std::to_string(visibleDip)+" bodyDip="+std::to_string(panelBodyScroll.ActualHeight())+
                              " footerDip="+std::to_string(panelFooterScroll.ActualHeight()));
                    }
                    if(attempt==30)throw std::runtime_error("measured tray panel content is outside compact work-area bounds");
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                if(status.FontSize()>15.1||detail.FontSize()<11.9||detail.MaxLines()!=2||detail.TextWrapping()!=TextWrapping::Wrap)
                    throw std::runtime_error("tray panel status block is not compact");
                auto statusTip=ToolTipService::GetToolTip(detail);
                {
                    hold_automatic_connection();
                    if(load_setting(L"ManualDisconnectV1")!=L"1")throw std::runtime_error("manual disconnect did not persist");
                    save_setting(L"ManualDisconnectV1",L"0");
                    auto prior=load_setting(L"RegisteredRoot");
                    save_setting(L"RegisteredRoot",L"pending-detach-fixture");
                    detaching=true;pauseTransition=PauseTransition::Pausing;
                    handle_line("SYNC PAUSED");
                    if(!paused||pauseTransition!=PauseTransition::Idle||!detaching)
                        throw std::runtime_error("detach lost pause acknowledgement");
                    handle_line("DETACH ERROR: Repository startup recovery is pending; resume syncing and retry after recovery");
                    if(detaching||!paused||pauseTransition!=PauseTransition::Idle||panelStatusState!=state_paused||panelStatusTitle!=L"Workspace is still connected")
                        throw std::runtime_error("rejected detach left pause pending");
                    detaching=true;pauseTransition=PauseTransition::Resuming;
                    handle_line("SYNC RESUMED");
                    if(paused||pauseTransition!=PauseTransition::Idle||!detaching)
                        throw std::runtime_error("detach lost resume acknowledgement");
                    trace("smoke: detach preserved pause and resume acknowledgements");
                    detaching=true;handle_line("DETACH OK");
                    if(!detachSucceeded||!detaching||load_setting(L"RegisteredRoot")!=L"pending-detach-fixture")
                        throw std::runtime_error("premature detach confirmation");
                    detachSucceeded=detaching=false;save_setting(L"RegisteredRoot",prior);
                    const bool wasCloud=activeCloud,canDetach=detachButton.IsEnabled();
                    activeCloud=true;agentStopPending=true;
                    refresh_connected_actions();
                    stop_agent(true);
                    if(restart||disconnect.IsEnabled()||apply.IsEnabled()||detachButton.IsEnabled())
                        throw std::runtime_error("pending disconnect allowed reconnect or detach");
                    agentStopPending=false;activeCloud=wasCloud;
                    connect.IsEnabled(true);disconnect.IsEnabled(false);apply.IsEnabled(true);detachButton.IsEnabled(canDetach);
                }
                if(!statusTip||unbox_value<hstring>(statusTip).empty())throw std::runtime_error("tray panel status detail has no full-text tooltip"); if(!panelSyncButton||!panelSyncLabel||std::wstring(panelSyncLabel.Text())!=ui::tr(L"Connect"))throw std::runtime_error("disconnected tray action must say Connect");
            }
#ifdef CLOUDSYNC_FIRST_USE_TESTS
            {
                // Synthetic UI controls only; no workspace, file I/O, or Shell registration.
                events.clear();render_recent();
                constexpr wchar_t sharedName[]=L"long-file-name-with-very-many-characters-for-the-three-line-expansion-regression-and-measured-compact-panel-layout-with-independent-toggle-controls-and-retained-keyboard-focus-geometry.txt";
                auto firstPath=std::wstring(L"AreaA/")+sharedName;
                auto secondPath=std::wstring(L"AreaB/")+sharedName;
                handle_line(R"(ACTIVITY {"path":"AreaA/long-file-name-with-very-many-characters-for-the-three-line-expansion-regression-and-measured-compact-panel-layout-with-independent-toggle-controls-and-retained-keyboard-focus-geometry.txt","action":"downloaded","size":1,"time":1700000000})");
                handle_line(R"(ACTIVITY {"path":"AreaB/long-file-name-with-very-many-characters-for-the-three-line-expansion-regression-and-measured-compact-panel-layout-with-independent-toggle-controls-and-retained-keyboard-focus-geometry.txt","action":"uploaded","size":2,"time":1700000001})");
                render_recent();
                auto filenameAt=[this](uint32_t index){
                    auto row=recent.Children().GetAt(index*2).as<Grid>();
                    auto labels=row.Children().GetAt(1).as<StackPanel>();
                    return labels.Children().GetAt(0).as<Primitives::ToggleButton>();
                };
                auto newer=filenameAt(0),older=filenameAt(1);
                auto newerLabel=newer.Content().as<TextBlock>(),olderLabel=older.Content().as<TextBlock>();
                auto accessible=[&](Primitives::ToggleButton const& toggle,std::wstring const& path){
                    auto tip=ToolTipService::GetToolTip(toggle);
                    return toggle.IsTabStop()&&std::wstring(Automation::AutomationProperties::GetName(toggle))==path&&tip&&std::wstring(unbox_value<hstring>(tip))==path;
                };
                if(events.size()!=2||newer==older||newerLabel.Text()!=sharedName||olderLabel.Text()!=sharedName||
                    !accessible(newer,secondPath)||!accessible(older,firstPath)||
                    newerLabel.MaxLines()!=3||olderLabel.MaxLines()!=3||
                    newerLabel.TextTrimming()!=TextTrimming::CharacterEllipsis||olderLabel.TextTrimming()!=TextTrimming::CharacterEllipsis||
                    newerLabel.TextWrapping()!=TextWrapping::Wrap||olderLabel.TextWrapping()!=TextWrapping::Wrap)
                    throw std::runtime_error("recent file name defaults or same-name path accessibility differ");
                // Existing property assertions alone could pass if the name
                // already fits three lines. Require measured laid-out growth.
                for(int attempt=0;attempt<20&&(!older.XamlRoot()||olderLabel.ActualWidth()<=0||olderLabel.ActualHeight()<=0);++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                auto collapsedLabelHeight=olderLabel.ActualHeight();
                if(!older.XamlRoot()||olderLabel.ActualWidth()<=0||collapsedLabelHeight<=0)
                    throw std::runtime_error("recent collapsed file label did not lay out");
                older.IsChecked(true);
                if(olderLabel.MaxLines()!=0||olderLabel.TextTrimming()!=TextTrimming::None||
                    newerLabel.MaxLines()!=3||toggle_checked(newer)||!toggle_checked(older))
                    throw std::runtime_error("recent file name expansion is not independent");
                for(int attempt=0;attempt<20&&(!older.XamlRoot()||older.ActualWidth()<=0||olderLabel.ActualHeight()<=collapsedLabelHeight+1.0);++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                auto expandedLabelHeight=olderLabel.ActualHeight();
                if(!older.XamlRoot()||older.ActualWidth()<=0||expandedLabelHeight<=collapsedLabelHeight+1.0)
                    throw std::runtime_error("recent file name did not measurably expand beyond its three-line cap");
                if(!older.Focus(FocusState::Programmatic))
                    throw std::runtime_error("recent file name focus could not be acquired");
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                using RecentFocusManager=Microsoft::UI::Xaml::Input::FocusManager;
                if(RecentFocusManager::GetFocusedElement(older.XamlRoot())!=older)
                    throw std::runtime_error("recent file name keyboard focus unavailable");
                handle_line(R"(ACTIVITY {"path":"AreaC/new.txt","action":"downloaded","size":3,"time":1700000002})");
                render_recent();
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(filenameAt(1)!=newer||filenameAt(2)!=older||olderLabel.MaxLines()!=0||olderLabel.ActualHeight()<=collapsedLabelHeight+1.0||
                    RecentFocusManager::GetFocusedElement(older.XamlRoot())!=older)
                    throw std::runtime_error("recent file controls or focus lost on insertion");
                older.IsChecked(false);
                for(int attempt=0;attempt<20&&olderLabel.ActualHeight()>=expandedLabelHeight-1.0;++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                if(olderLabel.MaxLines()!=3||olderLabel.TextTrimming()!=TextTrimming::CharacterEllipsis||
                    toggle_checked(older)||newerLabel.MaxLines()!=3||olderLabel.ActualHeight()<=0||
                    olderLabel.ActualHeight()>=expandedLabelHeight-1.0)
                    throw std::runtime_error("recent file name did not collapse measurably to three lines");
                events.clear();recentDirty=false;render_recent();
            }
#endif
            handle_line(R"(ACTIVITY {"path":"Projects/example.txt","action":"downloaded","size":1024,"time":1700000000})");
            handle_line(R"(SYNC SUMMARY {"files":1,"bytes":1024})");
            render_recent();handle_line("SYNC OK");
            if(events.size()!=1||std::wstring(summary.Text())!=std::to_wstring(1)+ui::tr(L" file · ")+L"1.0 KB")throw std::runtime_error("activity message not displayed"); handle_line("SYNC PAUSED");handle_line("SYNC OK");if(!paused||panelStatusState!=state_paused)throw std::runtime_error("late completion falsely cleared pause");handle_line("SYNC RESUMED");update_status(L"Syncing files",L"Checking for changes.",false,state_syncing);if(statusIcon.Glyph()!=L"\uE895")throw std::runtime_error("non-busy sync state displayed success icon");syncSummaryKnown=false;render_sync_summary();if(std::wstring(summary.Text())!=ui::tr(L"No workspace connected"))throw std::runtime_error("disconnected summary was stale");handle_line(R"(TRANSFER {"path":"a.txt","phase":"progress","completed_bytes":25,"total_bytes":100})");if(panelTransferBar.Visibility()!=Visibility::Visible||panelTransferBar.IsIndeterminate()||std::abs(panelTransferBar.Value()-25.0)>0.001)throw std::runtime_error("tray did not display actual active transfer bytes");handle_line(R"(TRANSFER {"path":"b.txt","phase":"progress","completed_bytes":10,"total_bytes":null})");if(!panelTransferBar.IsIndeterminate())throw std::runtime_error("tray invented a percentage for an unknown total");handle_line(R"(TRANSFER {"path":"a.txt","phase":"complete","completed_bytes":100,"total_bytes":100})");handle_line(R"(TRANSFER {"path":"b.txt","phase":"complete","completed_bytes":10,"total_bytes":null})");if(panelTransferBar.Visibility()!=Visibility::Collapsed)throw std::runtime_error("tray retained stale transfer bar after all transfers ended");handle_line(R"(TRANSFER {"path":"up","phase":"progress","direction":"upload","completed_bytes":30,"total_bytes":100})");handle_line(R"(TRANSFER {"path":"down","phase":"progress","direction":"download","completed_bytes":50,"total_bytes":200})");auto up=current_transfer_progress(TransferDirection::Upload),down=current_transfer_progress(TransferDirection::Download),all=current_transfer_progress();if(!up.known||up.done!=30||up.total!=100||!down.known||down.done!=50||down.total!=200||!all.known||all.done!=80||all.total!=300)throw std::runtime_error("direction progress differs from measured aggregate");handle_line(R"(TRANSFER {"path":"old","phase":"start","completed_bytes":0,"total_bytes":null})");if(!current_transfer_progress(TransferDirection::Unknown).active||current_transfer_progress().known)throw std::runtime_error("legacy unknown transfer was misclassified");handle_line(R"(TRANSFER {"path":"up","phase":"error"})");if(current_transfer_progress(TransferDirection::Upload).active)throw std::runtime_error("failed upload stale");clear_current_transfers();if(current_transfer_progress().active)throw std::runtime_error("direction reset stale");
            {
                // Verify Settings page & Status panel stay 100% consistent across known %, unknown total, and coalesced drain.
                handle_line(R"(TRANSFER {"path":"sync-ui.bin","direction":"upload","phase":"progress","completed_bytes":40,"total_bytes":160,"reused_bytes":16})");
                if(settingsTransferBar.Visibility()!=Visibility::Visible||panelTransferBar.Visibility()!=Visibility::Visible||
                   settingsTransferBar.IsIndeterminate()||panelTransferBar.IsIndeterminate()||
                   std::abs(settingsTransferBar.Value()-25.0)>0.001||std::abs(panelTransferBar.Value()-25.0)>0.001||
                   settingsTransferDetail.Text()!=panelTransferDetail.Text())
                    throw std::runtime_error("Settings page transfer progress differed from Status panel");
                handle_line(R"(TRANSFER {"path":"unknown-ui.bin","direction":"download","phase":"progress","completed_bytes":32,"total_bytes":null})");
                if(!settingsTransferBar.IsIndeterminate()||!panelTransferBar.IsIndeterminate()||
                   settingsTransferDetail.Text()!=panelTransferDetail.Text())
                    throw std::runtime_error("Settings page invented a percentage for unknown total");
                clear_current_transfers();
                if(settingsTransferBar.Visibility()!=Visibility::Collapsed||panelTransferBar.Visibility()!=Visibility::Collapsed)
                    throw std::runtime_error("Settings page retained stale transfer bar after clear");
                const auto eventsBefore=uiTransferEventCount,rendersBefore=uiTransferRenderCount;
                {
                    drainingAgentPipes=true;transferRenderDirty=false;
                    for(int tick=1;tick<=50;++tick){
                        handle_line("TRANSFER {\"path\":\"burst.bin\",\"direction\":\"upload\",\"phase\":\"progress\",\"completed_bytes\":"+std::to_string(tick*10)+",\"total_bytes\":1000}");
                    }
                    drainingAgentPipes=false;
                    if(transferRenderDirty){transferRenderDirty=false;render_current_transfers();}
                }
                if(uiTransferEventCount-eventsBefore!=50||uiTransferRenderCount-rendersBefore!=1||
                   std::abs(settingsTransferBar.Value()-50.0)>0.001||std::abs(panelTransferBar.Value()-50.0)>0.001)
                    throw std::runtime_error("Pipe drain coalescing did not batch intermediate UI/Taskbar refreshes into a single render");
                clear_current_transfers();
            }
            hide_panel();show_settings(1);
            co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;
            if(navigation.SelectedIndex()!=1)throw std::runtime_error("account navigation failed"); {auto wpsVersions=Windows::Data::Json::JsonArray::Parse(LR"([{"id":"0","version":3,"size":12,"time":1700000000,"current":true},{"id":"9007199254740993","version":2,"size":10,"time":1699000000,"current":false}])");auto wpsHistory=make_wps_history_dialog(L"C:\\Test\\history.txt",wpsVersions);if(wpsHistory.ids.size()!=1||wpsHistory.ids.front()!=L"9007199254740993"||!wpsHistory.dialog.IsPrimaryButtonEnabled())throw std::runtime_error("WPS history dialog lost an opaque ID, exposed current version as downloadable, or did not enable a historical copy");}
            {
                auto verify_busy=[this](HistoryPresentation const& history){
                    if(historyOpen||history.notice.Visibility()!=Visibility::Collapsed)throw std::runtime_error("History busy notice initial state changed");
                    auto ids=history.ids;auto selected=history.list.SelectedIndex();auto primary=history.dialog.IsPrimaryButtonEnabled();
                    begin_history();attach_history_busy_notice(history.notice);
                    show_history(L"synthetic second selection");
                    if(!historyOpen||!historyBusyRequested||history.notice.Visibility()!=Visibility::Visible||
                        history.notice.Text()!=ui::htr(historyBusyMessage)||history.ids!=ids||
                        history.list.SelectedIndex()!=selected||history.dialog.IsPrimaryButtonEnabled()!=primary)
                        throw std::runtime_error("Busy history request replaced the existing presentation");
                    end_history();
                    auto next=make_history_busy_notice();
                    if(historyOpen||historyBusyRequested||historyBusyNotice||next.Visibility()!=Visibility::Collapsed)
                        throw std::runtime_error("History busy notice leaked into the next operation");
                };
                if(ui::lookup(historyBusyMessage)!=L"已有文件历史操作正在进行。请完成或关闭后再打开其他文件。")
                    throw std::runtime_error("History busy notice translation missing");
                auto versions=Windows::Data::Json::JsonArray::Parse(LR"([{"kind":"file","snapshot":"0123456789abcdef","time":"2026-11-29","size":10}])");
                verify_busy(make_history_dialog(L"synthetic first.txt",versions));
                auto wpsVersions=Windows::Data::Json::JsonArray::Parse(LR"([{"id":"123","version":2,"size":10,"time":1699000000,"current":false}])");
                verify_busy(make_wps_history_dialog(L"synthetic first.txt",wpsVersions));
            }
            auto check_numeric=[&](TextBox const& control,std::function<uint64_t()> read,wchar_t const* message){auto before=control.Text();for(auto const& invalid:{L"",L"abc",L"-1",L"99999999999999999999999999999"}){control.Text(invalid);bool correct=false;try{(void)read();}catch(std::exception const& e){correct=to_hstring(e.what())==hstring(message);}if(!correct){control.Text(before);throw std::runtime_error("numeric input did not show its field-specific message");}}control.Text(before);};check_numeric(interval,[this]{return scan_interval();},L"Enter a synchronization interval from 1 to 3600 seconds.");check_numeric(parallelism,[this]{return transfer_parallelism();},L"Enter a transfer concurrency from 1 to 32.");check_numeric(remoteCheck,[this]{return remote_check();},L"Remote checking interval must be 0 to 86400 seconds");
            // WPS 365 onboarding invariants and a real layout/selection pass.
            auto normalized=wps_ui::normalize_cookie(L"  Cookie: sid=smoke; csrf=smoke-token\r\n");
            if(normalized!=L"sid=smoke; csrf=smoke-token")throw std::runtime_error("WPS cookie normalization is incorrect");
            bool rejected=false;try{wps_ui::normalize_cookie(L" \r\n\t ");}catch(std::exception const&){rejected=true;}
            if(!rejected)throw std::runtime_error("Empty WPS cookie was accepted");
            rejected=false;try{wps_ui::normalize_cookie(L"sid=smoke\x01");}catch(std::exception const&){rejected=true;}
            if(!rejected)throw std::runtime_error("WPS cookie with a control character was accepted");
            rejected=false;try{wps_ui::normalize_cookie(std::wstring(65537,L'a'));}catch(std::exception const&){rejected=true;}
            if(!rejected)throw std::runtime_error("Oversized WPS cookie was accepted");
            // WPS cloud preview helpers: strong token, loopback listener, URL/snapshot parsing, path safety.
            {
                auto tokenA=generate_cloud_media_token(),tokenB=generate_cloud_media_token();
                auto strong=[](std::wstring const& v){if(v.size()!=64)return false;for(wchar_t c:v)if(!iswxdigit(c))return false;return true;};
                if(!strong(tokenA)||!strong(tokenB)||tokenA==tokenB)throw std::runtime_error("WPS cloud media token generation is not strong or unique");
                if(widen_text(url_encode(L"Docs/图 片?.jpg"))!=L"Docs%2F%E5%9B%BE%20%E7%89%87%3F.jpg")throw std::runtime_error("WPS cloud media URL encoding is incorrect");
                std::wstring endpoint;unsigned short port=0;
                if(!parse_cloud_listening_endpoint("CloudSync listening on 127.0.0.1:54321",endpoint,port)||endpoint!=L"http://127.0.0.1:54321"||port!=54321||
                    parse_cloud_listening_endpoint("CloudSync listening on 0.0.0.0:54321",endpoint,port)||parse_cloud_listening_endpoint("CloudSync listening on 127.0.0.1:0",endpoint,port))
                    throw std::runtime_error("WPS cloud media loopback listener parsing is incorrect");
                if(normalize_cloud_file_path(L" Projects\\photo.jpg ",{})!=L"Projects/photo.jpg"||normalize_cloud_file_path(L"Projects/./a.jpg",{})!=L"Projects/a.jpg")
                    throw std::runtime_error("WPS cloud file path normalization is incorrect");
                bool unsafe=false;try{normalize_cloud_file_path(L"../outside.jpg",{});}catch(std::exception const&){unsafe=true;}
                if(!unsafe)throw std::runtime_error("WPS cloud file traversal path was accepted");
                auto tempRoot=smokeDirectory/L"cloudsync-wps-preview-smoke-root";
                fs::create_directories(tempRoot);auto tempFile=tempRoot/L"inside.jpg";{std::ofstream out(tempFile,std::ios::binary|std::ios::trunc);out<<"x";}
                if(normalize_cloud_file_path(tempFile.wstring(),tempRoot)!=L"inside.jpg")throw std::runtime_error("WPS cloud absolute file path was not mapped into the workspace");
                bool outside=false;try{normalize_cloud_file_path((smokeDirectory/L"cloudsync-outside-smoke.jpg").wstring(),tempRoot);}catch(std::exception const&){outside=true;}
                if(!outside)throw std::runtime_error("WPS cloud file outside the workspace was accepted");
                std::error_code tempEc;fs::remove(tempFile,tempEc);fs::remove(tempRoot,tempEc);
                auto hash=std::string(64,'a');
                auto snapshot="{\"epoch\":\"e\",\"seq\":1,\"entries\":{\"docs/图 片.jpg\":{\"kind\":\"file\",\"hash\":\""+hash+"\",\"size\":2048,\"revision\":1,\"modified\":1700000000123456789}}}";
                std::string entry;if(!json_find_snapshot_entry(snapshot,L"docs/图 片.jpg",entry))throw std::runtime_error("WPS cloud snapshot entry lookup failed");
                std::string field;if(!json_raw_field(entry,"modified",field)||field!="1700000000123456789"||!json_raw_field(entry,"size",field)||field!="2048"||!json_raw_field(entry,"hash",field)||field!=hash)
                    throw std::runtime_error("WPS cloud snapshot exact version parsing failed");
                std::wstring actual;if(!snapshot_entry_name_ci(snapshot,L"DOCS/图 片.JPG",actual)||actual!=L"docs/图 片.jpg")throw std::runtime_error("WPS cloud snapshot case-insensitive lookup failed");
                auto propsJson=Windows::Data::Json::JsonObject::Parse(to_hstring(R"({"name":"photo.jpg","kind":"file","size":2048,"version":3,"modified_at":1700000000,"owner":"Test Owner","link_url":"https://example.test/link","group":{"name":"Test Space"},"storage":{"vendor":"obscn","region":"beijing","bucket":"wps-file"},"user_acl":{"download":true,"print":false},"attributes":{"fileinfo.name":"photo.jpg"}})"));
                auto rows=format_cloud_properties(propsJson);std::wstring formatted;for(auto const& row:rows)formatted+=row.first+L"="+row.second+L"\n";
                if(formatted.find(ui::tr(L"Owner"))==std::wstring::npos||formatted.find(L"Test Owner")==std::wstring::npos||formatted.find(L"obscn")==std::wstring::npos||formatted.find(L"Test Space")==std::wstring::npos||formatted.find(L"2.0 KB")==std::wstring::npos)
                    throw std::runtime_error("WPS cloud properties formatting is incomplete");
            }
            auto managedName=std::wstring(L"CLOUDSYNC_UI_STORAGE_")+std::wstring(32,L'a');
            auto savedWps=wps_ui::make_config(normalized,false,L"",true,false,managedName,true);
            auto savedOptions=storage_map(savedWps,L"options");
            if(savedOptions.at(L"enable_rapid_upload")!=L"true"||wps_ui::rapid_upload_enabled(StorageMap{})!=std::optional<bool>(true))throw std::runtime_error("Legacy/new rapid-upload default changed");
            auto rapidOff=wps_ui::make_config(normalized,false,L"",true,false,managedName,true,L"copy",nullptr,false);
            auto offOptions=storage_map(rapidOff,L"options");if(offOptions.at(L"enable_rapid_upload")!=L"false"||wps_ui::rapid_upload_enabled(offOptions)!=std::optional<bool>(false))throw std::runtime_error("Disabled rapid-upload round trip failed");
            offOptions[L"enable_rapid_upload"]=L"invalid";if(wps_ui::rapid_upload_enabled(offOptions))throw std::runtime_error("Malformed rapid-upload setting accepted");
            if(savedOptions.contains(L"cookie")||!savedWps.HasKey(L"credentials")||storage_map(savedWps,L"credentials").at(L"cookie")!=managedName||
                savedOptions.at(L"cloud_files")!=L"true"||savedOptions.at(L"conflict_policy")!=L"copy")
                throw std::runtime_error("Saved WPS configuration does not keep the cookie as a managed credential");
            auto ephemeralName=std::wstring(L"CLOUDSYNC_WPS_CANDIDATE_")+std::wstring(32,L'b');
            {
                auto testOff=wps_ui::make_config(normalized,true,L"10:5",true,false,ephemeralName,false,L"copy",nullptr,false);
                auto tOptions=storage_map(testOff,L"options");
                if(tOptions.at(L"enable_rapid_upload")!=L"false"||wps_ui::rapid_upload_enabled(tOptions)!=std::optional<bool>(false)||tOptions.contains(L"cookie")||storage_map(testOff,L"credentials").at(L"cookie")!=ephemeralName||std::wstring(testOff.Stringify()).find(normalized)!=std::wstring::npos)
                    throw std::runtime_error("Disabled rapid-upload candidate serialization failed");
                auto expectedRapid=ui::chinese()?L"快速上传（秒传，未传输文件正文）":L"Rapid upload (no file body transferred)";
                auto expectedRaw=ui::chinese()?L"实际文件正文上传（PUT）":L"File body uploaded (PUT)";
                auto unknown=ui::chinese()?L"上传方式未确认":L"Upload method not confirmed";
                if(wps_test_transfer_text("notice\nWPS CONNECTION TEST TRANSFER rapid-hit\r\n")!=expectedRapid||
                   wps_test_transfer_text("WPS CONNECTION TEST TRANSFER raw-put\n")!=expectedRaw||
                   wps_test_transfer_text("")!=unknown||
                   wps_test_transfer_text("WPS CONNECTION TEST TRANSFER raw-put extra\n")!=unknown||
                   wps_test_transfer_text("WPS CONNECTION TEST TRANSFER rapid-hit\nWPS CONNECTION TEST TRANSFER rapid-hit\n")!=unknown||
                   wps_test_transfer_text("WPS CONNECTION TEST TRANSFER rapid-hit\nWPS CONNECTION TEST TRANSFER raw-put\n")!=unknown)
                    throw std::runtime_error("WPS transfer label parser contract failed");
            }
            auto candidateWps=wps_ui::make_config(normalized,true,L"10:5",true,false,ephemeralName);
            auto candidateOptions=storage_map(candidateWps,L"options");
            if(candidateOptions.contains(L"cookie")||!candidateWps.HasKey(L"credentials")||
                storage_map(candidateWps,L"credentials").at(L"cookie")!=ephemeralName||
                std::wstring(candidateWps.Stringify()).find(normalized)!=std::wstring::npos||
                candidateOptions.at(L"cloud_files")!=L"false"||candidateOptions.at(L"conflict_policy")!=L"copy")
                throw std::runtime_error("Temporary WPS candidate configuration is incorrect");
            {
                // Pure synthetic check: only a dedicated child entry is
                // replaced, no registry lookup or process-environment mutation.
                auto lower=ephemeralName;for(auto& c:lower)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';
                std::vector<std::wstring> entries{lower+L"=synthetic-stale",L"UNRELATED=sentinel"};
                WpsCandidateSecret ephemeral{ephemeralName,normalized};
                append_wps_candidate_environment(entries,ephemeral);
                if(entries.size()!=2||entries[0]!=L"UNRELATED=sentinel"||entries[1]!=ephemeralName+L"="+normalized)
                    throw std::runtime_error("WPS candidate child credential projection is incorrect");
                for(auto& entry:entries)SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));
            }
            {
                auto envPath=smokeDirectory/L"cloudsync-wps-env-smoke.json";
                {std::ofstream out(envPath,std::ios::binary|std::ios::trunc);auto data=to_string(candidateWps.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));}
                auto block=child_environment(L"smoke-cloud-media-token",L"",envPath.wstring(),envPath.wstring());
                bool hasToken=false,hasStorage=false;std::wstring wantStorage=L"CLOUDSYNC_WPS_STORAGE="+envPath.wstring();
                for(auto p=block.data();*p;p+=wcslen(p)+1){std::wstring s(p);if(s==L"CLOUDSYNC_TOKEN=smoke-cloud-media-token")hasToken=true;if(s==wantStorage)hasStorage=true;}
                std::error_code envEc;fs::remove(envPath,envEc);
                if(!hasToken||!hasStorage)throw std::runtime_error("WPS cloud media child environment is missing the token or storage path");
            }
            auto latestWps=wps_ui::make_config(normalized,false,L"",true,false,managedName,true,L"latest");
            if(storage_map(latestWps,L"options").at(L"conflict_policy")!=L"latest"||
                friendly_storage_summary(latestWps).find(ui::tr(L"Conflicts: latest"))==std::wstring::npos||
                friendly_storage_summary(savedWps).find(ui::tr(L"Conflicts: copies"))==std::wstring::npos)
                throw std::runtime_error("WPS conflict policy serialization or summary is incorrect");
            auto guardDir=managed_storage_directory();fs::create_directories(guardDir);
            auto guardPath=guardDir/(L"smoke-"+storage_id()+L".json");
            {std::ofstream out(guardPath,std::ios::binary|std::ios::trunc);auto data=to_string(savedWps.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));}
            auto scopedWps=wps_ui::make_config(normalized,true,L"10:5",true,false,managedName,true);
            bool guardSame=storage_configuration_can_update(guardPath.wstring(),savedWps),guardChanged=!storage_configuration_can_update(guardPath.wstring(),scopedWps);
            std::error_code guardEc;fs::remove(guardPath,guardEc);
            if(!guardSame||!guardChanged)throw std::runtime_error("WPS configuration scope guard is incorrect");
            auto latestPath=guardDir/(L"smoke-latest-"+storage_id()+L".json");
            {std::ofstream out(latestPath,std::ios::binary|std::ios::trunc);auto data=to_string(latestWps.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));}
            auto previousConfig=std::wstring(storageConfig.Text());
            storageConfig.Text(hstring(latestPath.wstring()));
            auto loadedSetup=make_wps_setup();
            storageConfig.Text(hstring(previousConfig));
            bool loadedConflict=false;
            if(loadedSetup->conflictCopies)loadedConflict=!loadedSetup->conflictCopies.IsOn();
            loadedSetup->closed=true;
            std::error_code latestEc;fs::remove(latestPath,latestEc);
            if(!loadedConflict)throw std::runtime_error("Saved WPS conflict_policy=latest was not loaded on edit");
            storageMode.SelectedIndex(3);
            co_await winrt::resume_after(std::chrono::milliseconds(300));co_await ui;
            auto wpsCloudState=wps_config_cloud_files();
            if(storageMode.SelectedIndex()!=3||wpsCard.Visibility()!=Visibility::Visible||storageCard.Visibility()!=Visibility::Collapsed||
                onDemandCard.Visibility()!=(wpsCloudState?Visibility::Visible:Visibility::Collapsed)||cloud.IsOn()!=wpsCloudState||initializeDirect.Visibility()!=Visibility::Collapsed||
                checkMtime.Visibility()!=Visibility::Collapsed||deleteRemote.Visibility()!=Visibility::Collapsed||!wpsConfigure.IsEnabled()||
                std::wstring(wpsSummary.Text()).find(L"WPS 365")==std::wstring::npos)
                throw std::runtime_error("WPS 365 mode did not show the dedicated setup panel");
            if(!cloudPreview.card||cloudPreview.card.Visibility()!=Visibility::Visible||!cloudPreview.path||!cloudPreview.load||!cloudPreview.server||
                std::wstring(Automation::AutomationProperties::GetAutomationId(cloudPreview.path))!=L"WpsCloudPreviewPath")
                throw std::runtime_error("WPS cloud preview panel is missing in WPS 365 mode");
            if(!previewCapabilityCard||previewCapabilityCard.Visibility()!=Visibility::Collapsed||!can_start_wps_media(true,true,true,true,false)||can_start_wps_media(true,true,true,false,false)||can_start_wps_media(false,true,true,true,false)||can_start_wps_media(true,false,true,true,false)||can_start_wps_media(true,true,false,true,false)||can_start_wps_media(true,true,true,true,true))throw std::runtime_error("WPS preview readiness or mode availability gate incorrect");
            if(!cloud_preview_session_ready()&&(cloudPreview.load.IsEnabled()||cloudPreview.browseFile.IsEnabled()||cloudPreview.useRecent.IsEnabled()))throw std::runtime_error("preview action available before genuine first synchronization");
            {
                auto savedPath=cloudPreviewPath;auto savedResult=cloudPreviewResult;auto savedBusy=cloudPreviewBusy;
                cloudPreviewBusy=false;cloudPreviewPath=L"Projects/photo.jpg";cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.path=cloudPreviewPath;
                cloudPreviewResult.thumbnailOk=true;cloudPreviewResult.thumbnailSource=L"cloud";cloudPreviewResult.thumbnailNote=ui::tr(L"Cloud thumbnail from WPS. The file content was not downloaded.");
                cloudPreviewResult.properties={{ui::tr(L"Name"),L"photo.jpg"},{ui::tr(L"Owner"),L"Test Owner"}};cloudPreviewResult.propertiesOk=true;apply_cloud_preview_result();
                if(std::wstring(cloudPreview.status.Text())!=L"photo.jpg"||std::wstring(cloudPreview.source.Text())!=ui::tr(L"Source: Cloud thumbnail")||
                    std::wstring(cloudPreview.details.Text()).find(L"Test Owner")==std::wstring::npos||cloudPreview.source.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("WPS cloud thumbnail source or cloud properties were not displayed");
                cloudPreviewResult.thumbnailSource=L"local";cloudPreviewResult.thumbnailNote=ui::tr(L"Local fallback: the cloud thumbnail was unavailable or the current policy prefers local.");apply_cloud_preview_result();
                if(std::wstring(cloudPreview.source.Text())!=ui::tr(L"Source: Local fallback")||std::wstring(cloudPreview.note.Text())!=ui::tr(L"Local fallback: the cloud thumbnail was unavailable or the current policy prefers local."))
                    throw std::runtime_error("WPS local thumbnail fallback was not labelled clearly");
                // State-only simulation of the pending, decoded and failed
                // presentation branches; no network or actual decoder here.
                for(auto source:{L"cloud",L"local"}){
                    cloudPreviewResult.thumbnailOk=true;cloudPreviewResult.thumbnailSource=source;cloudPreviewResult.thumbnail="synthetic thumbnail bytes";
                    cloudPreviewResult.thumbnailNote=ui::tr(std::wstring_view(source)==L"cloud"?L"Cloud thumbnail from WPS. The file content was not downloaded.":L"Local fallback: the cloud thumbnail was unavailable or the current policy prefers local.");
                    const auto savedProperties=cloudPreviewResult.properties;
                    cloudPreviewResult.begin_thumbnail_decode();apply_cloud_preview_result();
                    if(!cloudPreviewResult.thumbnailDecodePending||!cloudPreviewResult.thumbnailOk||cloudPreview.source.Visibility()!=Visibility::Collapsed||
                        cloudPreview.imageFrame.Visibility()!=Visibility::Collapsed||std::wstring(cloudPreview.note.Text())!=ui::tr(L"Decoding thumbnail…")||
                        std::wstring(cloudPreview.status.Text())!=L"photo.jpg"||std::wstring(cloudPreview.details.Text()).find(L"Test Owner")==std::wstring::npos)
                        throw std::runtime_error("Pending thumbnail decode displayed a successful source or lost properties");
                    cloudPreviewResult.thumbnail_decode_succeeded();apply_cloud_preview_result();
                    if(cloudPreviewResult.thumbnailDecodePending||!cloudPreviewResult.thumbnailOk||cloudPreview.source.Visibility()!=Visibility::Visible||
                        std::wstring(cloudPreview.source.Text())!=ui::tr(std::wstring_view(source)==L"cloud"?L"Source: Cloud thumbnail":L"Source: Local fallback")||
                        std::wstring(cloudPreview.status.Text())!=L"photo.jpg"||std::wstring(cloudPreview.details.Text()).find(L"Test Owner")==std::wstring::npos)
                        throw std::runtime_error("Decoded thumbnail success state was not restored");
                    cloudPreviewResult.begin_thumbnail_decode();apply_cloud_preview_result();
                    cloudPreviewResult.thumbnail_decode_failed(ui::tr(L"The thumbnail image could not be decoded."));
                    if(cloudPreviewResult.thumbnailDecodePending||cloudPreviewResult.thumbnailOk||!cloudPreviewResult.thumbnailSource.empty()||!cloudPreviewResult.thumbnail.empty()||
                        cloudPreviewResult.path!=L"Projects/photo.jpg"||!cloudPreviewResult.error.empty()||!cloudPreviewResult.propertiesOk||cloudPreviewResult.properties!=savedProperties)
                        throw std::runtime_error("Thumbnail decode failure did not clear only thumbnail success state");
                    apply_cloud_preview_result();
                    if(std::wstring(cloudPreview.status.Text())!=L"photo.jpg"||std::wstring(cloudPreview.source.Text())!=ui::tr(L"Source: No thumbnail available")||
                        std::wstring(cloudPreview.note.Text())!=ui::tr(L"The thumbnail image could not be decoded.")||cloudPreview.imageFrame.Visibility()!=Visibility::Collapsed||
                        std::wstring(cloudPreview.details.Text()).find(L"Test Owner")==std::wstring::npos)
                        throw std::runtime_error("Thumbnail decode failure presentation retained a success source or lost properties");
                }
                trace("smoke: thumbnail decode pending/success/failure states cloud/local passed");
                cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.error=ui::tr(L"The file is not in the WPS synchronized index yet. Wait for synchronization to finish, or choose another file.");cloudPreviewPath.clear();apply_cloud_preview_result();
                if(std::wstring(cloudPreview.status.Text())!=ui::tr(L"Cloud preview unavailable")||cloudPreview.source.Visibility()!=Visibility::Collapsed)
                    throw std::runtime_error("WPS cloud preview error state is not displayed");
                cloudPreviewPath=savedPath;cloudPreviewResult=savedResult;cloudPreviewBusy=savedBusy;apply_cloud_preview_result();
            }
            if(ui::chinese()&&(ui::tr(L"WPS cloud preview")==L"WPS cloud preview"||ui::tr(L"Source: Local fallback")==L"Source: Local fallback"||ui::tr(L"Cloud properties")==L"Cloud properties"||ui::tr(L"Thumbnail policy: ")==L"Thumbnail policy: "||ui::tr(L"Decoding thumbnail…")==L"Decoding thumbnail…"))
                throw std::runtime_error("WPS cloud preview Chinese localization is missing");
            auto setup=make_wps_setup();wpsSetup=setup;
            auto operation=setup->dialog.ShowAsync();
            for(int attempt=0;attempt<40&&(setup->dialog.ActualWidth()<=0||setup->scroll.ViewportHeight()<=0||setup->cookie.ActualWidth()<=0||setup->verify.ActualWidth()<=0||setup->test.ActualWidth()<=0);++attempt){
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            }
            if(setup->dialog.ActualWidth()<=0||setup->scroll.ViewportHeight()<=0||setup->cookie.ActualWidth()<=0||setup->verify.ActualWidth()<=0||setup->test.ActualWidth()<=0)
                throw std::runtime_error("WPS 365 setup dialog did not lay out");
            // Real layout bounds, not just existence: the first-run WPS
            // form must read from sign-in through scope, folder and review.
            auto wpsY=[&](FrameworkElement const& element){return element.TransformToVisual(setup->form).TransformPoint({0,0}).Y;};
            if(!(wpsY(setup->webSignIn)<wpsY(setup->openSignIn)&&wpsY(setup->openSignIn)<wpsY(setup->cookie)&&
                wpsY(setup->cookie)<wpsY(setup->paste)&&wpsY(setup->paste)<wpsY(setup->verify)&&
                wpsY(setup->verify)<wpsY(setup->scopeDrive)&&wpsY(setup->scopeDrive)<wpsY(setup->root)&&
                wpsY(setup->root)<wpsY(setup->test)))
                throw std::runtime_error("WPS 365 setup controls are not in top-to-bottom workflow order");
            if(!setup->conflictCopies||setup->conflictCopies.ActualWidth()<=0||!setup->conflictCopies.IsOn()||!setup->conflictCopies.IsEnabled())
                throw std::runtime_error("WPS 365 conflict-copy toggle does not default to on and enabled");
            if(!setup->webSignIn||setup->webSignIn.ActualWidth()<=0||!setup->webSignIn.IsEnabled()||
                std::wstring(setup->webSignIn.Content().as<TextBlock>().Text())!=ui::tr(L"Sign in in CloudSync"))
                throw std::runtime_error("WPS 365 in-app sign-in button is missing or incorrectly labelled");
            wchar_t webTest[8]{};auto webTestLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_WEBVIEW",webTest,8);
            if(webTestLength&&webTestLength<8&&webTest[0]==L'1'){
                open_wps_web_login(setup);
                for(int attempt=0;attempt<160&&wpsLoginOpen&&!wpsLoginCoreReady;++attempt){
                    if(wpsLoginStatus&&std::wstring(wpsLoginStatus.Text()).find(L"could not start")!=std::wstring::npos)break;
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                }
                if(!wpsLoginOpen||!wpsLoginCoreReady)throw std::runtime_error("WebView2 WPS sign-in window did not initialize");
                co_await winrt::resume_after(std::chrono::milliseconds(1200));co_await ui;
                close_wps_login();
                co_await winrt::resume_after(std::chrono::milliseconds(250));co_await ui;
            }
            bool cloudSupported=wps_cloud_filter_supported();
            StorageJson smokeSavedWps;bool smokeHasSavedWps=load_wps_config(smokeSavedWps,std::wstring(storageConfig.Text()));
            auto smokeRoot=wps_ui::trim_copy(std::wstring(setup->root.Text()));
            auto smokeFilesystem=volume_filesystem(smokeRoot);
            bool eligible=cloudSupported&&(smokeHasSavedWps?(smokeFilesystem.empty()||_wcsicmp(smokeFilesystem.c_str(),L"NTFS")==0):fresh_wps_local_ntfs(smokeRoot,smokeFilesystem));
            bool expectedCloud=!smokeHasSavedWps&&eligible;
            if(smokeHasSavedWps){auto savedOptions=storage_map(smokeSavedWps,L"options");expectedCloud=eligible&&savedOptions.contains(L"cloud_files")&&savedOptions.at(L"cloud_files")==L"true";}
            if(!setup->cloudFiles||setup->cloudFiles.ActualWidth()<=0||setup->cloudFiles.IsOn()!=expectedCloud||setup->cloudFiles.IsEnabled()!=eligible||
                setup->cloudNote.ActualHeight()<=0)
                throw std::runtime_error("WPS 365 Files-On-Demand availability toggle is incorrect");
            if(!smokeHasSavedWps&&!setup->treeLoaded){
                // Actual unverified review must follow the visible controls,
                // not the partially filled save-validation data or legacy defaults.
                auto findReviewValue=[&](wchar_t const* key){
                    for(auto const& child:setup->reviewPanel.Children()){
                        if(auto row=child.try_as<Grid>();row&&row.Children().Size()==2){
                            auto label=row.Children().GetAt(0).try_as<TextBlock>();
                            auto value=row.Children().GetAt(1).try_as<TextBlock>();
                            if(label&&value&&std::wstring(label.Text())==ui::tr(key))return std::wstring(value.Text());
                        }
                    }
                    return std::wstring{};
                };
                bool wasFolders=toggle_checked(setup->scopeFolders);
                {
                    auto readDeletion=[](StorageMap const& values){return wps_ui::LegacyDeletion::read(values);};
                    auto offModes=readDeletion({{L"delete_local_mode",L"off"},{L"delete_remote_mode",L"off"}});
                    if(offModes.unsupported||offModes.both()||offModes.asymmetrical()||offModes.local_enabled()!=std::optional<bool>(false)||offModes.remote_enabled()!=std::optional<bool>(false))
                        throw std::runtime_error("Exact WPS deletion off modes were not accepted");
                    StorageMap mixedValues{{L"delete_remote_mode",L"off"},{L"delete_local",L"false"},{L"keep",L"sentinel"}};
                    auto mixed=readDeletion(mixedValues);
                    if(mixed.unsupported||mixed.both()||mixed.asymmetrical()||mixed.local_enabled()!=std::optional<bool>(false)||mixed.remote_enabled()!=std::optional<bool>(false))
                        throw std::runtime_error("Exact WPS mode plus legacy off was not accepted");
                    StorageJson copied=storage_object({{L"keep",L"sentinel"}});mixed.copy_to(copied);
                    StorageJson copiedConfig;copiedConfig.Insert(L"options",copied);
                    if(storage_map(copiedConfig,L"options")!=mixedValues)
                        throw std::runtime_error("WPS deletion copy did not preserve original policy keys");
                    for(bool on:{true,false}){
                        auto changed=mixedValues;
                        wps_ui::LegacyDeletion::replace_both(changed,on);
                        auto result=readDeletion(changed);
                        if(result.unsupported||result.both()!=on||result.asymmetrical()||changed.size()!=3||changed.at(L"keep")!=L"sentinel")
                            throw std::runtime_error("WPS deletion edit left stale modes");
                    }
                    trace("smoke: WPS deletion modes preserved and replaced");
                    auto asymmetric=readDeletion({{L"delete_remote_mode",L"off"},{L"delete_local",L"true"}});
                    if(asymmetric.unsupported||asymmetric.both()||!asymmetric.asymmetrical())
                        throw std::runtime_error("WPS mode and legacy on direction did not remain asymmetrical");
                    auto rejected=[&](StorageMap const& values){return readDeletion(values).unsupported;};
                    if(!rejected({{L"delete_local_mode",L"off"}})||
                       !rejected({{L"delete_local_mode",L"off"},{L"delete_local",L"false"},{L"delete_remote",L"false"}})||
                       !rejected({{L"delete_local_mode",L"on"},{L"delete_remote_mode",L"off"}})||
                       !rejected({{L"delete_local_mode",L" off"},{L"delete_remote_mode",L"off"}})||
                       !rejected({{L"delete_local_mode",L"OFF"},{L"delete_remote_mode",L"off"}}))
                        throw std::runtime_error("Unsupported, duplicate, active, or non-exact WPS deletion mode was accepted");
                    auto legacyDefault=readDeletion(StorageMap{});
                    auto legacyFalse=readDeletion({{L"delete_remote",L"false"},{L"delete_local",L"0"}});
                    auto legacyNo=readDeletion({{L"delete_remote",L"no"},{L"delete_local",L"\u3000off\u00a0"}});
                    if(legacyDefault.unsupported||!legacyDefault.both()||legacyDefault.asymmetrical()||
                       legacyFalse.unsupported||legacyFalse.both()||legacyFalse.asymmetrical()||
                       legacyNo.unsupported||legacyNo.both()||legacyNo.asymmetrical())
                        throw std::runtime_error("Legacy WPS deletion defaults or values changed");
                }
                if(setup->deleteBoth.IsOn())throw std::runtime_error("Fresh WPS deletion toggle is not off");
                setup->scopeFolders.IsChecked(true);update_wps_review(setup);
                auto selectedScope=findReviewValue(L"Scope");
                if(selectedScope.find(ui::tr(L"Selected folders and teams"))==std::wstring::npos||
                   selectedScope.find(ui::chinese()?L"尚无已验证的文件夹选择":L"No verified folder selection yet")==std::wstring::npos||
                   findReviewValue(L"Propagate deletions")!=(ui::chinese()?
                       L"本地删除 → WPS 删除：关闭；WPS 删除 → 本地删除：关闭。另一端的文件将保留；已删除项目可能重新出现。":
                       L"Local deletion → WPS deletion: Off; WPS deletion → local deletion: Off. Counterparts are kept; deleted items may reappear."))
                    throw std::runtime_error("Unverified WPS review does not reflect selected scope and deletion off");
                auto cloudRow=findReviewValue(L"Files On-Demand");
                std::wstring expectedCloudRow;
                if(!setup->cloudAvailable)expectedCloudRow=smokeRoot.empty()?
                    (ui::chinese()?L"尚未选择本地文件夹，无法确认按需文件可用性。":L"Choose a local folder to check Files On-Demand availability."):
                    (ui::chinese()?L"当前文件夹的按需文件不可用或尚未确认；此选项已禁用。":L"Files On-Demand is unavailable or unconfirmed for this folder; the option is disabled.");
                else if(setup->cloudFiles.IsOn())expectedCloudRow=ui::chinese()?
                    L"请求开启 — 实际按需文件提供程序仍需连接后确认。":L"On requested — verify the actual Files On-Demand provider after connection.";
                else expectedCloudRow=ui::chinese()?L"请求关闭 — 正常下载文件。":L"Off requested — download files normally.";
                if(cloudRow!=expectedCloudRow)throw std::runtime_error("Unverified WPS review does not reflect Files-On-Demand preference and eligibility");
                if(!wasFolders)setup->scopeDrive.IsChecked(true);
                update_wps_review(setup);
            }
            auto fixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"account":{"userid":7,"companyid":9,"is_company_account":true,"is_plus":false,"loginmode":"smoke"},"spaces":[{"kind":"team","group_id":10,"company_id":9,"name":"Team"}],"folders":[{"kind":"space","root_kind":"team","group_id":10,"file_id":0,"parent_id":0,"depth":0,"name":"Team","path":"Team"},{"kind":"folder","root_kind":"team","group_id":10,"file_id":5,"parent_id":0,"depth":1,"name":"Parent","path":"Team/Parent"}],"truncated":false})WPS"));
            setup->cookie.Password(hstring(normalized));setup->inspect=std::move(fixture);setup->treeLoaded=true;setup->verifiedCookie=normalized;
            setup->selectedKeys={L"10:5",L"10:6"};
            build_wps_rows(setup);setup->scopeFolders.IsChecked(true);update_wps_scope(setup);update_wps_review(setup);
            auto effective=effective_wps_folders(setup);
            // The parent comes from the lazy root listing; the saved child has not loaded yet.
            if(setup->rows.size()!=2||setup->missingSaved!=1||effective.size()!=2||effective[0]!=L"10:5"||effective[1]!=L"10:6"||setup->reviewPanel.Children().Size()<5)
                throw std::runtime_error("WPS 365 lazy parent selection or missing-selection accounting did not render");
            if(!setup->rows[1].expand||std::wstring(Automation::AutomationProperties::GetName(setup->rows[1].expand))!=ui::tr(L"Expand subfolders of ")+L"Team/Parent")
                throw std::runtime_error("WPS 365 folder expander is missing or incorrectly labelled");
            auto childFixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"account":{"userid":7,"companyid":9,"is_company_account":true,"is_plus":false,"loginmode":"smoke"},"spaces":[{"kind":"team","group_id":10,"company_id":9,"name":"Team"}],"folders":[{"kind":"folder","root_kind":"team","group_id":10,"file_id":6,"parent_id":5,"depth":1,"name":"Child","path":"Team/Parent/Child"}],"truncated":false})WPS"));
            if(wps_apply_children(setup,L"10:5",std::move(childFixture))!=1||setup->rows.size()!=3||setup->missingSaved!=0||setup->rows[2].depth!=2||setup->rows[2].parent!=1)
                throw std::runtime_error("WPS 365 lazy child loading did not append after its parent or update missing selections");
            auto effectiveAfterChild=effective_wps_folders(setup);
            if(effectiveAfterChild.size()!=1||effectiveAfterChild[0]!=L"10:5")
                throw std::runtime_error("WPS 365 selected parent did not cover its loaded child");
            auto duplicateChild=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"folders":[{"kind":"folder","root_kind":"team","group_id":10,"file_id":6,"parent_id":5,"depth":1,"name":"Child","path":"Team/Parent/Child"}],"truncated":false})WPS"));
            if(wps_apply_children(setup,L"10:5",std::move(duplicateChild))!=0||setup->rows.size()!=3)
                throw std::runtime_error("WPS 365 duplicate lazy child response was not idempotent");
            wps_toggle_folder(setup,L"10:5");
            if(setup->rows.size()!=2||effective_wps_folders(setup).size()!=1)throw std::runtime_error("WPS 365 collapsing a lazy parent dropped its saved selection");
            wps_toggle_folder(setup,L"10:5");
            if(setup->rows.size()!=3)throw std::runtime_error("WPS 365 cached lazy re-expansion did not restore the child row");
            auto reviewHas=[&](std::wstring const& needle){
                for(auto const& child:setup->reviewPanel.Children()){
                    if(auto grid=child.try_as<Grid>()){
                        for(auto const& element:grid.Children()){
                            if(auto label=element.try_as<TextBlock>())if(std::wstring(label.Text()).find(needle)!=std::wstring::npos)return true;
                        }
                    }
                }
                return false;
            };
            if(!reviewHas(ui::tr(L"conflict copy")))throw std::runtime_error("WPS conflict-copy review text is missing");
            setup->conflictCopies.IsOn(false);update_wps_review(setup);
            WpsFormData conflictData;wps_form_problem(setup,conflictData,true);
            if(conflictData.conflictPolicy!=L"latest"||!reviewHas(ui::tr(L"Newest edit wins"))||!reviewHas(ui::tr(L"type changes still keep a copy")))
                throw std::runtime_error("WPS latest-wins conflict policy was not reflected in review or form data");
            setup->conflictCopies.IsOn(true);update_wps_review(setup);
            if(!reviewHas(ui::tr(L"Copies —")))throw std::runtime_error("WPS conflict-copy review did not restore");
            setup->root.Text(L"C:\\Temp\\WPS 365\r\n");
            if(std::wstring(setup->root.Text())!=L"C:\\Temp\\WPS 365")throw std::runtime_error("Folder field did not sanitize a trailing newline");
            setup->dialog.Hide();co_await operation;setup->closed=true;wpsSetup.reset();wps_ui::zero_string(normalized);
            storageMode.SelectedIndex(0);
            // Lazy WPS tree limits: total loaded-node cap, depth 8, and inline error state.
            {
                if(wps_ui::max_inspect_nodes!=2000||wps_ui::max_inspect_depth!=8)
                    throw std::runtime_error("WPS lazy tree limits changed unexpectedly");
                wps_ui::InspectResult capRoot;capRoot.version=1;
                wps_ui::InspectFolder capSpace;capSpace.kind=L"space";capSpace.root_kind=L"team";capSpace.group_id=20;capSpace.file_id=0;capSpace.name=L"Cap team";capSpace.path=L"Cap team";capRoot.folders.push_back(capSpace);
                wps_ui::InspectFolder capParent;capParent.kind=L"folder";capParent.root_kind=L"team";capParent.group_id=20;capParent.file_id=21;capParent.parent_id=0;capParent.depth=1;capParent.name=L"Parent";capParent.path=L"Cap team/Parent";capRoot.folders.push_back(capParent);
                auto capped=std::make_shared<wps_ui::WpsSetup>();capped->folderPanel=StackPanel();capped->inspect=capRoot;
                capped->scopeFolders=RadioButton();capped->scopeFolders.IsChecked(true);
                capped->folderHint=TextBlock();capped->treeLoaded=true;
                capped->selectedKeys={L"20:24"};
                build_wps_rows(capped);
                auto cappedSaved=capped->selectedKeys;
                auto cappedScope=effective_wps_folders(capped);
                if(capped->rows.size()!=2||!capped->rows[1].expand||!capped->rows[1].expand.IsEnabled())
                    throw std::runtime_error("WPS lazy tree did not render an expandable folder");
                wps_ui::InspectResult capChildren;capChildren.version=1;
                for(int i=0;i<4;++i){wps_ui::InspectFolder child;child.kind=L"folder";child.root_kind=L"team";child.group_id=20;child.file_id=22+i;child.parent_id=21;child.depth=1;child.name=L"Child "+std::to_wstring(i);child.path=L"Cap team/Parent/Child "+std::to_wstring(i);capChildren.folders.push_back(child);}
                // Two root nodes plus a three-node budget admits exactly one child and truncates the rest.
                if(wps_apply_children(capped,L"20:21",std::move(capChildren),3)!=1||capped->rows.size()!=3||!capped->inspect.truncated||capped->rows[2].depth!=2||capped->rows[2].parent!=1||capped->inspect.folders.size()!=3)
                    throw std::runtime_error("WPS lazy tree node cap, truncation flag or parent indentation is incorrect");
                auto cappedHint=std::wstring(capped->folderHint.Text());
                auto missingHint=L"1"+ui::tr(L" previously saved selection(s) are not shown. Loading folders does not change your saved scope.");
                if(capped->missingSaved!=1||cappedHint.find(ui::tr(L"The folder list reached the 2,000-item limit. Do not broaden your sync scope. If you cannot verify it, cancel without saving."))==std::wstring::npos||
                    cappedHint.find(missingHint)==std::wstring::npos||!toggle_checked(capped->scopeFolders)||
                    capped->selectedKeys!=cappedSaved||effective_wps_folders(capped)!=cappedScope)
                    throw std::runtime_error("WPS truncated and saved-unloaded notices must coexist without changing selected scope");
                capped->treeLoaded=false;update_wps_scope(capped);
                if(std::wstring(capped->folderHint.Text()).find(missingHint)!=std::wstring::npos||
                    !toggle_checked(capped->scopeFolders)||capped->selectedKeys!=cappedSaved||effective_wps_folders(capped)!=cappedScope)
                    throw std::runtime_error("WPS unverified listing showed previous saved count or changed selected scope");
                // A failed child fetch is reported inline with a Retry button under its parent.
                auto errored=std::make_shared<wps_ui::WpsSetup>();errored->folderPanel=StackPanel();errored->inspect=capRoot;errored->expandedKeys.insert(L"20:21");errored->loadErrors[L"20:21"]=L"simulated network failure";
                build_wps_rows(errored);
                bool errorShown=false,retryShown=false;
                for(auto const& child:errored->folderPanel.Children()){
                    if(auto panel=child.try_as<StackPanel>();panel&&panel.Children().Size()==2){
                        auto first=panel.Children().GetAt(0);auto second=panel.Children().GetAt(1);
                        if(auto label=first.try_as<TextBlock>();label&&std::wstring(label.Text()).find(L"simulated network failure")!=std::wstring::npos)errorShown=true;
                        if(auto retry=second.try_as<Button>();retry&&std::wstring(Automation::AutomationProperties::GetName(retry))==ui::tr(L"Retry loading subfolders of ")+L"Cap team/Parent")retryShown=true;
                    }
                }
                if(!errorShown||!retryShown||errored->rows.size()!=2)throw std::runtime_error("WPS lazy tree inline child-load error or Retry is missing");
                auto deep=std::make_shared<wps_ui::WpsSetup>();deep->folderPanel=StackPanel();
                wps_ui::InspectResult chain;chain.version=1;
                wps_ui::InspectFolder deepSpace;deepSpace.kind=L"space";deepSpace.root_kind=L"team";deepSpace.group_id=30;deepSpace.file_id=0;deepSpace.name=L"Deep";deepSpace.path=L"Deep";chain.folders.push_back(deepSpace);
                std::wstring deepPath=L"Deep";
                for(int i=1;i<=8;++i){wps_ui::InspectFolder level;level.kind=L"folder";level.root_kind=L"team";level.group_id=30;level.file_id=100+i;level.parent_id=i==1?0:100+i-1;level.depth=i;level.name=L"Level "+std::to_wstring(i);deepPath+=L"/Level "+std::to_wstring(i);level.path=deepPath;chain.folders.push_back(level);}
                deep->inspect=chain;deep->selectedKeys={L"30:101",L"30:105"};
                build_wps_rows(deep);
                if(deep->rows.size()!=2)throw std::runtime_error("WPS lazy depth fixture did not start collapsed");
                for(int i=1;i<=7;++i)wps_toggle_folder(deep,L"30:"+std::to_wstring(100+i));
                refresh_wps_controls(deep);
                if(deep->rows.size()!=9||deep->rows[8].depth!=8||deep->rows[8].expand.IsEnabled()||!deep->rows[7].expand.IsEnabled())
                    throw std::runtime_error("WPS lazy tree maximum depth rendering or expander state is incorrect");
                wps_toggle_folder(deep,L"30:108");
                if(deep->rows.size()!=9||!deep->expandingKey.empty())throw std::runtime_error("WPS lazy tree attempted a fetch beyond maximum depth");
                auto deepEffective=effective_wps_folders(deep);
                if(deepEffective.size()!=1||deepEffective[0]!=L"30:101")throw std::runtime_error("WPS selected parent does not cover a loaded descendant");
                // A selected space root covers saved keys that have not been loaded yet.
                deep->selectedKeys={L"30:0",L"30:999"};auto coveredEffective=effective_wps_folders(deep);
                if(coveredEffective.size()!=1||coveredEffective[0]!=L"30:0")throw std::runtime_error("WPS selected space root did not cover an unloaded saved selection");
            }
            // WPS Files-On-Demand registration state and the native detached-workspace guard.
            {
                struct RegistryBackup{
                    wchar_t const* name;bool existed=false;std::wstring value;
                    explicit RegistryBackup(wchar_t const* n):name(n){
                        DWORD bytes=0;
                        if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,n,RRF_RT_REG_SZ,nullptr,nullptr,&bytes)==ERROR_SUCCESS&&bytes>=sizeof(wchar_t)&&bytes<=131072){
                            std::vector<wchar_t> buffer(bytes/sizeof(wchar_t)+1);
                            if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,n,RRF_RT_REG_SZ,nullptr,buffer.data(),&bytes)==ERROR_SUCCESS){existed=true;value.assign(buffer.data());}
                        }
                    }
                    ~RegistryBackup(){try{if(existed)save_setting(name,value);else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,name);}catch(...){}}
                };
                RegistryBackup backupRoot(L"RegisteredRoot"),backupEndpoint(L"RegisteredEndpoint"),backupMode(L"RegisteredMode"),
                    backupLabel(L"RegisteredLabel"),backupState(L"RegisteredState"),backupCloud(L"Cloud"),backupLanguage(L"UiLanguage");
                auto oldStorage=std::wstring(storageConfig.Text()),oldRootText=std::wstring(root.Text()),oldStateText=std::wstring(state.Text());
                auto cloudPath=managed_storage_directory()/(L"smoke-cloud-"+storage_id()+L".json");
                auto cloudOffPath=managed_storage_directory()/(L"smoke-cloud-off-"+storage_id()+L".json");
                std::error_code smokeEc;
                auto smokeRoot=smokeDirectory/L"cloudsync-wps-smoke-root";
                auto smokeState=smokeDirectory/L"cloudsync-wps-smoke-state";
                fs::create_directories(smokeRoot,smokeEc);fs::create_directories(smokeState,smokeEc);
                {std::ofstream out(cloudPath,std::ios::binary|std::ios::trunc);auto data=to_string(savedWps.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));}
                auto cloudOff=wps_ui::make_config(normalized,false,L"",true,false,managedName,false);
                {std::ofstream out(cloudOffPath,std::ios::binary|std::ios::trunc);auto data=to_string(cloudOff.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));}
                auto canonicalRoot=fs::canonical(smokeRoot,smokeEc).wstring(),canonicalState=fs::canonical(smokeState,smokeEc).wstring();
                storageConfig.Text(hstring(cloudPath.wstring()));root.Text(hstring(canonicalRoot));state.Text(hstring(canonicalState));
                storageMode.SelectedIndex(3);
                co_await winrt::resume_after(std::chrono::milliseconds(250));co_await ui;
                if(!wps_config_cloud_files()||!cloud.IsOn()||onDemandCard.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("WPS cloud_files did not enable Files-On-Demand state");
                save_setting(L"RegisteredRoot",canonicalRoot);save_setting(L"RegisteredEndpoint",cloudPath.wstring());save_setting(L"RegisteredMode",L"3");
                save_setting(L"RegisteredState",canonicalState);save_setting(L"Cloud",L"1");save_setting(L"RegisteredLabel",L"");
                activeCloud=false;update_mode_cards();
                if(detachCard.Visibility()!=Visibility::Visible)throw std::runtime_error("WPS cloud registration did not expose Detach");
                try{check_workspace_settings();}catch(std::exception const& e){throw std::runtime_error(std::string("WPS cloud registration guard rejected unchanged settings: ")+e.what());}
                storageConfig.Text(hstring(cloudOffPath.wstring()));update_mode_cards();
                bool cloudOffRejected=false;
                try{check_workspace_settings();}
                catch(hresult_error const& error){
                    const auto category=ui::chinese()?L"文件按需设置":L"Files On-Demand setting";
                    cloudOffRejected=error.code()==E_FAIL && std::wstring_view(error.message()).ends_with(category);
                }
                if(!cloudOffRejected||onDemandCard.Visibility()!=Visibility::Collapsed||cloud.IsOn())
                    throw std::runtime_error("WPS Files-On-Demand disable was not guarded by the registered workspace");
                fs::remove(cloudPath,smokeEc);fs::remove(cloudOffPath,smokeEc);fs::remove_all(smokeRoot,smokeEc);fs::remove_all(smokeState,smokeEc);
                storageConfig.Text(hstring(oldStorage));root.Text(hstring(oldRootText));state.Text(hstring(oldStateText));storageMode.SelectedIndex(0);
                auto languageApplied=[&](bool chinese,const wchar_t* titlePart){
                    if(ui::chinese()!=chinese||!languagePicker||languagePicker.SelectedIndex()!=(chinese?1:0))return false;
                    if(std::wstring(unbox_value<hstring>(languagePicker.Header())).find(chinese?L"显示语言":L"Display language")==std::wstring::npos)return false;
                    return std::wstring(settings.Title()).find(titlePart)!=std::wstring::npos;
                };
                if(ui::chinese()){
                    languagePicker.SelectedIndex(0);co_await winrt::resume_after(std::chrono::milliseconds(700));co_await ui;
                    if(!languageApplied(false,L"Settings"))throw std::runtime_error("Switching to English did not rebuild the UI");
                    languagePicker.SelectedIndex(1);co_await winrt::resume_after(std::chrono::milliseconds(700));co_await ui;
                    if(!languageApplied(true,L"设置"))throw std::runtime_error("Switching back to Simplified Chinese did not rebuild the UI");
                }else{
                    languagePicker.SelectedIndex(1);co_await winrt::resume_after(std::chrono::milliseconds(700));co_await ui;
                    if(!languageApplied(true,L"设置"))throw std::runtime_error("Switching to Simplified Chinese did not rebuild the UI");
                    languagePicker.SelectedIndex(0);co_await winrt::resume_after(std::chrono::milliseconds(700));co_await ui;
                    if(!languageApplied(false,L"Settings"))throw std::runtime_error("Switching back to English did not rebuild the UI");
            }
            }
            // OneDrive-style storage capacity + Cloud drive (WinFsp mount) state.
            {
                CapacityRequestFence fence;auto old=fence.begin();fence.invalidate();auto fresh=fence.begin();
                if(fence.accepts(old)||!fence.accepts(fresh))throw std::runtime_error("stale capacity response accepted");
                auto later=fence.begin();if(fence.accepts(fresh)||!fence.accepts(later))throw std::runtime_error("stale capacity request accepted");
                if(!CapacityRequestFence::child_running(WAIT_TIMEOUT)||CapacityRequestFence::child_running(WAIT_OBJECT_0)||CapacityRequestFence::child_running(WAIT_FAILED))throw std::runtime_error("capacity accepted an exited or unverified child");
                if(parse_capacity(R"({"version":1,"state":"ok"})").valid||
                   parse_capacity(R"({"version":1,"state":"unknown","backend":"s3","source":"none","total_bytes":1,"used_bytes":null,"free_bytes":null,"percent_used":null,"workspace_bytes":0,"detail":"","error":null,"collected_at":1700000000})").valid||
                   parse_capacity(R"({"version":1,"state":"ok","backend":"local","source":"local-volume","total_bytes":100,"used_bytes":12.5,"free_bytes":87,"percent_used":12.5,"workspace_bytes":0,"detail":"","error":null,"collected_at":1700000000})").valid)
                    throw std::runtime_error("invalid capacity payload accepted");
                auto emptyCap=parse_capacity(R"({"version":1,"state":"unsupported","backend":"s3","source":"none","total_bytes":null,"used_bytes":null,"free_bytes":null,"percent_used":null,"workspace_bytes":0,"detail":"","error":null,"collected_at":1700000000})");
                if(!emptyCap.valid||!emptyCap.hasWorkspace||emptyCap.workspace!=0)throw std::runtime_error("valid empty workspace capacity lost");
                auto overCap=parse_capacity(R"({"version":1,"state":"ok","backend":"wps","source":"provider-quota","total_bytes":100,"used_bytes":150,"free_bytes":0,"percent_used":150,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})");
                if(!overCap.valid||overCap.used!=150||overCap.percent!=150)throw std::runtime_error("over-quota capacity lost");
                auto okCap=parse_capacity(R"({"version":1,"state":"ok","backend":"local","source":"local-volume","total_bytes":100000000000,"used_bytes":12500000000,"free_bytes":87500000000,"percent_used":12.5,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})");
                if(!okCap.valid||okCap.state!=L"ok"||!okCap.hasTotal||okCap.total!=100000000000ULL||okCap.used!=12500000000ULL||okCap.free!=87500000000ULL||!okCap.hasPercent||std::abs(okCap.percent-12.5)>0.001)
                    throw std::runtime_error("storage capacity ok response was not parsed");
                capacity=okCap;capacityBusy=false;apply_capacity();
                auto settingsSummary=std::wstring(capacitySettings.summary.Text()),panelSummary=std::wstring(capacityPanel.summary.Text());
                if(settingsSummary!=panelSummary||settingsSummary.find(size_text(okCap.used))==std::wstring::npos||settingsSummary.find(size_text(okCap.total))==std::wstring::npos)
                    throw std::runtime_error("storage capacity summary is not shown consistently in Settings and the sync panel");
                if(capacitySettings.bar.Visibility()!=Visibility::Visible||capacityPanel.bar.Visibility()!=Visibility::Visible||std::abs(capacitySettings.bar.Value()-12.5)>0.01||std::abs(capacityPanel.bar.Value()-12.5)>0.01)
                    throw std::runtime_error("storage capacity usage bar is missing or has the wrong value");
                if(std::wstring(capacitySettings.detail.Text()).find(L"12.5%")==std::wstring::npos||std::wstring(capacityPanel.detail.Text()).find(L"12.5%")==std::wstring::npos||
                    std::wstring(capacitySettings.detail.Text()).find(size_text(okCap.free))==std::wstring::npos)
                    throw std::runtime_error("storage capacity free space or percentage is missing");
                if(capacityPanel.summary.FontSize()>12.1||capacityPanel.bar.Height()>4.1||capacityPanel.detail.FontSize()>11.1||
                    capacityPanel.detail.MaxLines()<1||capacityPanel.detail.MaxLines()>2||
                    capacityPanel.source.FontSize()>11.1||capacityPanel.source.MaxLines()!=1||
                    capacityPanel.detail.Visibility()!=Visibility::Collapsed||capacityPanel.source.Visibility()!=Visibility::Collapsed||capacityPanel.status.Visibility()!=Visibility::Collapsed||
                    capacitySettings.summary.FontSize()>12.1||capacitySettings.detail.MaxLines()==1||capacitySettings.detail.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("tray storage capacity block is not compact or the settings view was changed");
                auto capacityTip=ToolTipService::GetToolTip(capacityPanel.summary);
                if(!capacityTip)throw std::runtime_error("compact storage summary has no tooltip");
                auto fullCapacityTip=std::wstring(unbox_value<hstring>(capacityTip));
                if(fullCapacityTip!=std::wstring(Automation::AutomationProperties::GetHelpText(capacityPanel.summary))||
                    fullCapacityTip.find(size_text(okCap.used))==std::wstring::npos||fullCapacityTip.find(size_text(okCap.free))==std::wstring::npos||
                    fullCapacityTip.find(L"12.5%")==std::wstring::npos||fullCapacityTip.find(ui::tr(L"local disk volume"))==std::wstring::npos)
                    throw std::runtime_error("compact storage tooltip and accessible help lost usage detail");
                if(std::wstring(Automation::AutomationProperties::GetName(capacitySettings.bar))!=ui::tr(L"Storage used")||
                    std::wstring(Automation::AutomationProperties::GetAutomationId(capacitySettings.bar))!=L"CapacityBarSettings"||
                    std::wstring(Automation::AutomationProperties::GetAutomationId(capacityPanel.bar))!=L"CapacityBarPanel")
                    throw std::runtime_error("storage capacity accessibility metadata is missing");
                auto overagePrefix=ui::tr(L"Over quota by ");
                auto overCapMissingFree=parse_capacity(R"({"version":1,"state":"ok","backend":"wps","source":"provider-quota","total_bytes":100,"used_bytes":150,"free_bytes":null,"percent_used":null,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})");capacity=overCapMissingFree;apply_capacity();if(!overCapMissingFree.valid||capacityPanel.bar.Value()!=100.0||std::wstring(capacityPanel.detail.Text()).find(ui::tr(L"Free space not reported"))==std::wstring::npos||std::wstring(capacityPanel.detail.Text()).find(L"150.0%")==std::wstring::npos||capacityPanel.source.Visibility()!=Visibility::Collapsed||capacitySettings.source.Visibility()!=Visibility::Visible)throw std::runtime_error("over-quota panel fabricated free space or lost source");
                auto largeQuotaTip=ToolTipService::GetToolTip(capacityPanel.summary);
                if(!largeQuotaTip||std::wstring(unbox_value<hstring>(largeQuotaTip)).find(ui::tr(L"storage provider quota"))==std::wstring::npos||
                    std::wstring(capacityPanel.summary.Text()).find(overagePrefix+size_text(50))!=0||
                    std::wstring(capacitySettings.summary.Text()).find(overagePrefix+size_text(50))!=0)
                    throw std::runtime_error("the explicit over-quota amount or provider source is missing");
                auto usedOnly=parse_capacity(R"({"version":1,"state":"ok","backend":"wps","source":"provider-quota","total_bytes":null,"used_bytes":150,"free_bytes":null,"percent_used":null,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})");capacity=usedOnly;apply_capacity();if(!usedOnly.valid||capacityPanel.bar.Visibility()!=Visibility::Collapsed||std::wstring(capacityPanel.summary.Text()).find(ui::tr(L"Storage used: "))==std::wstring::npos)throw std::runtime_error("provider usage mislabeled as workspace usage");
                CapacityInfo sftpVolume;sftpVolume.valid=true;sftpVolume.state=L"ok";sftpVolume.backend=L"sftp";sftpVolume.source=L"sftp-volume";sftpVolume.hasTotal=true;sftpVolume.total=4096000;sftpVolume.hasFree=true;sftpVolume.free=2048000;sftpVolume.collectedAt=1700000000;
                auto invalidSftpUsed=sftpVolume;invalidSftpUsed.hasUsed=true;invalidSftpUsed.used=2048000;
                if(!capacity_values_valid(sftpVolume)||capacity_values_valid(invalidSftpUsed))throw std::runtime_error("SFTP volume must not infer used capacity");
                capacity=sftpVolume;apply_capacity();
                if(capacityPanel.bar.Visibility()!=Visibility::Collapsed||capacitySettings.bar.Visibility()!=Visibility::Collapsed||
                   capacityPanel.summary.Text()!=capacitySettings.summary.Text()||std::wstring(capacityPanel.summary.Text()).find(size_text(sftpVolume.total))==std::wstring::npos||
                   std::wstring(capacityPanel.summary.Text()).find(size_text(sftpVolume.free))==std::wstring::npos||
                   std::wstring(capacitySettings.detail.Text()).find(ui::chinese()?L"不是账户配额":L"not account quota")==std::wstring::npos)
                    throw std::runtime_error("SFTP volume display guessed usage or lost its source distinction");
                capacity=usedOnly;apply_capacity();
                auto checkQuotaBoundary=[&](std::string const& payload,uint64_t excess){
                    capacity=parse_capacity(payload);apply_capacity();
                    auto label=std::wstring(capacityPanel.summary.Text());auto settingsLabel=std::wstring(capacitySettings.summary.Text());
                    auto currentTip=ToolTipService::GetToolTip(capacityPanel.summary);
                    if(!capacity.valid||capacityPanel.bar.Value()!=100.0||label!=settingsLabel||
                        std::wstring(capacitySettings.detail.Text()).find(L"100.0%")==std::wstring::npos||
                        !currentTip||std::wstring(unbox_value<hstring>(currentTip))!=std::wstring(Automation::AutomationProperties::GetHelpText(capacityPanel.summary))||
                        std::wstring(unbox_value<hstring>(currentTip)).find(label)!=0||
                        (excess?label.find(overagePrefix+size_text(excess))!=0:label.find(overagePrefix)!=std::wstring::npos))
                        throw std::runtime_error("exact full and slightly over quota are not distinguished in accessible displays");
                };
                checkQuotaBoundary(R"({"version":1,"state":"ok","backend":"wps","source":"provider-quota","total_bytes":10000,"used_bytes":10001,"free_bytes":0,"percent_used":100.01,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})",1);
                checkQuotaBoundary(R"({"version":1,"state":"ok","backend":"wps","source":"provider-quota","total_bytes":10000,"used_bytes":10000,"free_bytes":0,"percent_used":100,"workspace_bytes":null,"detail":"","error":null,"collected_at":1700000000})",0);
                auto unknownCap=parse_capacity(R"({"version":1,"state":"unknown","backend":"s3","source":"none","total_bytes":null,"used_bytes":null,"free_bytes":null,"percent_used":null,"workspace_bytes":null,"detail":"provider quota unavailable","error":null,"collected_at":1700000000})");
                if(!unknownCap.valid||unknownCap.state!=L"unknown"||unknownCap.hasTotal||unknownCap.hasUsed||unknownCap.hasFree)
                    throw std::runtime_error("unknown storage capacity response was not parsed");
                capacity=unknownCap;apply_capacity();
                if(capacitySettings.bar.Visibility()!=Visibility::Collapsed||capacityPanel.bar.Visibility()!=Visibility::Collapsed||
                    std::wstring(capacitySettings.summary.Text())!=ui::tr(L"Storage usage unavailable")||std::wstring(capacityPanel.summary.Text())!=ui::tr(L"Storage usage unavailable")||
                    std::wstring(capacitySettings.detail.Text()).find(L"provider quota unavailable")==std::wstring::npos||
                    std::wstring(capacitySettings.source.Text()).find(ui::tr(L"S3-compatible object storage"))==std::wstring::npos)
                    throw std::runtime_error("unknown storage capacity is not shown gracefully without a fake bar");
                auto workspaceUsagePrefix=ui::tr(L"Workspace uses ");
                if(unknownCap.hasWorkspace||std::wstring(capacitySettings.detail.Text()).find(workspaceUsagePrefix)!=std::wstring::npos||
                    std::wstring(capacityPanel.detail.Text()).find(workspaceUsagePrefix)!=std::wstring::npos)
                    throw std::runtime_error("missing workspace usage must not be displayed as zero");
                auto zeroWorkspace=parse_capacity(R"({"version":1,"state":"unknown","backend":"s3","source":"none","total_bytes":null,"used_bytes":null,"free_bytes":null,"percent_used":null,"workspace_bytes":0,"detail":"provider quota unavailable","error":null,"collected_at":1700000000})");
                if(!zeroWorkspace.valid||!zeroWorkspace.hasWorkspace||zeroWorkspace.workspace!=0||zeroWorkspace.hasTotal||zeroWorkspace.hasUsed||zeroWorkspace.hasFree)
                    throw std::runtime_error("known zero workspace usage was not distinguished from unavailable quota");
                capacity=zeroWorkspace;apply_capacity();
                auto zeroWorkspaceDetail=workspaceUsagePrefix+size_text(0);
                if(capacitySettings.bar.Visibility()!=Visibility::Collapsed||capacityPanel.bar.Visibility()!=Visibility::Collapsed||
                    std::wstring(capacitySettings.detail.Text()).find(zeroWorkspaceDetail)!=0||
                    std::wstring(capacityPanel.detail.Text()).find(zeroWorkspaceDetail)!=0||
                    std::wstring(capacitySettings.summary.Text())!=zeroWorkspaceDetail+(ui::chinese()?L" · 配额未知":L" · Quota unavailable")||
                    capacityPanel.summary.Text()!=capacitySettings.summary.Text())
                    throw std::runtime_error("known zero workspace usage is hidden or fabricated a quota bar");
                auto errorCap=parse_capacity(R"({"version":1,"state":"error","backend":"wps","source":"provider-quota","total_bytes":null,"used_bytes":null,"free_bytes":null,"percent_used":null,"workspace_bytes":null,"detail":"","error":"quota request timed out","collected_at":1700000000})");
                if(!errorCap.valid||errorCap.state!=L"error"||errorCap.error!=L"quota request timed out")throw std::runtime_error("storage capacity error response was not parsed");
                capacity=errorCap;apply_capacity();
                if(capacitySettings.bar.Visibility()!=Visibility::Collapsed||std::wstring(capacitySettings.summary.Text())!=ui::tr(L"Couldn't load storage usage")||
                    std::wstring(capacitySettings.detail.Text()).find(L"quota request timed out")==std::wstring::npos||capacityPanel.bar.Visibility()!=Visibility::Collapsed)
                    throw std::runtime_error("storage capacity failure state is not shown gracefully");
                capacityBusy=true;apply_capacity();
                if(capacitySettings.progress.Visibility()!=Visibility::Visible||capacitySettings.refresh.IsEnabled()||capacityPanel.progress.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("storage capacity loading state is not shown");
                capacityBusy=false;
                for(auto phase:{L"disconnected",L"connecting"}){
                    capacity=CapacityInfo{};capacity.state=phase;apply_capacity();
                    if(capacitySettings.refresh.IsEnabled()||capacityPanel.refresh.IsEnabled()||capacitySettings.bar.Visibility()!=Visibility::Collapsed||capacityPanel.bar.Visibility()!=Visibility::Collapsed)throw std::runtime_error("unconfirmed capacity must not offer an unavailable refresh or show a quota bar");
                    const auto wanted=std::wstring(phase)==L"disconnected"?(ui::chinese()?L"连接后查看存储用量":L"Connect to view storage usage"):(ui::chinese()?L"正在等待连接确认":L"Waiting for connection");
                    if(capacitySettings.summary.Text()!=wanted||capacityPanel.summary.Text()!=wanted)throw std::runtime_error("unconfirmed capacity status is not actionable");
                }
                capacity=CapacityInfo{};capacity.state=L"unknown";capacity.detail=ui::tr(L"Refresh to check the available storage.");apply_capacity();

                auto snapshot=parse_mount_status(R"({"version":1,"mounts":[{"mountpoint":"R:","remote":"local:C:\\CloudSync","backend":"local","state":"mounted","pid":4242,"network_mode":true,"drive_type":4,"volname":"CloudSync","read_only":false,"cache_mode":"auto","cache_dir":"","cache_max_size":"10Gi","read_ahead":"16Mi","dir_cache_time":"1m","started_at":1700000000,"error":null}],"stale":[]})");
                if(!snapshot.available||snapshot.mounts.size()!=1||snapshot.mounts[0].mountpoint!=L"R:"||!snapshot.mounts[0].networkMode||snapshot.mounts[0].driveType!=4||snapshot.mounts[0].cacheMode!=L"auto")
                    throw std::runtime_error("mount status mounted response was not parsed");
                if(!path_within_point(L"R:\\",L"R:")||!path_within_point(L"r:\\folder\\file.txt",L"R:")||path_within_point(L"R2:\\x",L"R:")||
                    path_within_point(L"C:\\Data",L"C:\\Data\\Cloud")||!path_within_point(L"C:\\Data\\Cloud",L"C:\\Data\\Cloud")||path_within_point(L"C:\\Data\\Cloud2",L"C:\\Data\\Cloud"))
                    throw std::runtime_error("mount point containment matching is incorrect");
                if(next_free_drive_letter().empty()||normalize_mount_point(L" r:\\ ").size()!=2)
                    throw std::runtime_error("drive letter helpers are incorrect");
                auto oldPoint=std::wstring(mountPoint.Text());
                mountPoint.Text(L"Q:");
                mountList=snapshot.mounts;staleMountList=snapshot.stale;mountStatusAvailable=true;mountStatusError.clear();update_mount_controls();
                if(unmountButton.IsEnabled())throw std::runtime_error("unrelated drive must not permit unmount");
                mountPoint.Text(L"R:");update_mount_controls();
                auto mountedText=std::wstring(mountStatusText.Text());
                if(mountedText.find(L"R:")==std::wstring::npos||mountedText.find(ui::tr(L"Network drive"))==std::wstring::npos||
                    std::wstring(mountStatusDetail.Text()).find(ui::tr(L"cache ")+L"auto")==std::wstring::npos||!unmountButton.IsEnabled()||mountStatusDetail.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("mounted network-drive status and unmount action are not shown correctly");
                MountSource localSource;localSource.ok=true;localSource.local=true;localSource.root=L"C:\\Sync Data";
                auto oldCacheSize=std::wstring(mountCacheSize.Text()),oldCacheDir=std::wstring(mountCacheDir.Text());
                auto oldCacheMode=mountCacheMode.SelectedIndex();auto oldNetwork=mountNetwork.IsOn();auto oldReadOnly=mountReadOnly.IsOn();
                mountPoint.Text(L"R:");mountCacheMode.SelectedIndex(0);mountNetwork.IsOn(true);mountReadOnly.IsOn(false);mountCacheSize.Text(L"20G");mountCacheDir.Text(L"");
                auto mountArgs=build_mount_arguments(L"R:",localSource,L"20G",L"");
                if(mountArgs.find(L"mount --background --json")!=0||mountArgs.find(L"local:C:\\Sync Data")==std::wstring::npos||
                    mountArgs.find(L"--network-mode=true")==std::wstring::npos||mountArgs.find(L"--vfs-cache-mode auto")==std::wstring::npos||
                    mountArgs.find(L"--vfs-cache-max-size \"20G\"")==std::wstring::npos||mountArgs.find(L"--volname CloudSync")==std::wstring::npos||
                    mountArgs.find(L"--read-only")!=std::wstring::npos)
                    throw std::runtime_error("default network-drive mount arguments are incorrect");
                mountCacheMode.SelectedIndex(4);mountNetwork.IsOn(false);mountReadOnly.IsOn(true);
                auto customArgs=build_mount_arguments(L"C:\\Mount",localSource,L"auto",L"C:\\Cache");
                if(customArgs.find(L"--network-mode=false")==std::wstring::npos||customArgs.find(L"--vfs-cache-mode full")==std::wstring::npos||
                    customArgs.find(L"--read-only")==std::wstring::npos||customArgs.find(L"--vfs-cache-max-size")!=std::wstring::npos||
                    customArgs.find(L"--vfs-cache-dir \"C:\\Cache\"")==std::wstring::npos)
                    throw std::runtime_error("manual cache, read-only and local-disk mount overrides are incorrect");
                MountSource directSource;directSource.ok=true;directSource.storage=L"C:\\storage.json";directSource.root=L"C:\\Work";directSource.state=L"C:\\State";directSource.label=L"Direct storage";
                auto directArgs=build_mount_arguments(L"R:",directSource,L"",L"");
                if(directArgs.find(L"--storage \"C:\\storage.json\"")==std::wstring::npos||directArgs.find(L"--root \"C:\\Work\"")==std::wstring::npos||
                    directArgs.find(L"--state \"C:\\State\"")==std::wstring::npos||directArgs.find(L"--remote-path")!=std::wstring::npos)
                    throw std::runtime_error("storage-backed mount arguments are incorrect");
                if(!valid_cache_size(L"10G")||!valid_cache_size(L"10Gi")||!valid_cache_size(L"Auto")||valid_cache_size(L"ten")||valid_cache_size(L"10XB"))
                    throw std::runtime_error("cache size validation is incorrect");
                auto ownerValue=[&](){wchar_t buf[128]{};DWORD bytes=sizeof(buf);if(RegGetValueW(HKEY_CURRENT_USER,(baseSettings+L"\\MountOwners").c_str(),L"SmokeTest:",RRF_RT_REG_SZ,nullptr,buf,&bytes)!=ERROR_SUCCESS)return std::wstring{};return std::wstring(buf);};
                save_mount_owner(L"SmokeTest:",L"smoke-owner");if(ownerValue()!=L"smoke-owner")throw std::runtime_error("mount owner profile was not recorded for Shell Open CloudSync");
                clear_mount_owner(L"SmokeTest:");if(!ownerValue().empty())throw std::runtime_error("mount owner profile was not cleared after unmount");
                mountPoint.Text(hstring(oldPoint));mountCacheMode.SelectedIndex(oldCacheMode);mountNetwork.IsOn(oldNetwork);mountReadOnly.IsOn(oldReadOnly);mountCacheSize.Text(hstring(oldCacheSize));mountCacheDir.Text(hstring(oldCacheDir));
                mountList.clear();staleMountList.clear();mountStatusAvailable=true;mountStatusError.clear();update_mount_controls();
                if(std::wstring(mountStatusText.Text())!=ui::tr(L"Not mounted")||unmountButton.IsEnabled()||mountStatusText.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("unmounted Cloud drive state is not shown correctly");
                mountStatusAvailable=false;mountStatusError=L"mount-status is not supported";update_mount_controls();
                if(std::wstring(mountStatusText.Text())!=ui::tr(L"Cloud drive status unavailable"))
                    throw std::runtime_error("unavailable mount status is not shown correctly");
                mountStatusAvailable=true;mountStatusError.clear();mountList.clear();update_mount_controls();
                if(ui::chinese()&&(ui::tr(L"Storage usage")==L"Storage usage"||ui::tr(L"Cloud drive")==L"Cloud drive"||ui::tr(L"Mount cloud drive")==L"Mount cloud drive"||ui::tr(L"Network drive")==L"Network drive"))
                    throw std::runtime_error("storage capacity or Cloud drive Chinese localization is missing");
            }
            for(int iconIndex=0;iconIndex<state_icon_count;++iconIndex){
                for(int dim:{16,20,24,32}){
                    auto tray=make_state_icon(iconIndex,dim,false);if(!tray)throw std::runtime_error("state icon generation failed");
                    auto overlay=make_state_icon(iconIndex,dim,true);if(!overlay)throw std::runtime_error("overlay icon generation failed");
                    DestroyIcon(tray);DestroyIcon(overlay);
                }
                if(ui::tr(std::wstring(taskbar_overlay_description(iconIndex))).empty())throw std::runtime_error("taskbar overlay description missing");
            }
            handle_line(R"(SYNC STATUS {"state":"permanent-error"})");
            handle_line("SYNC ERROR access denied");
            if(panelStatusState!=state_permanent_error)throw std::runtime_error("typed permission error is not permanent");
            handle_line("SYNC ERROR timeout");
            if(panelStatusState!=state_error)throw std::runtime_error("previous permanent status leaked to unknown error");
            handle_line("SYNC STATUS malformed");handle_line("SYNC ERROR unknown");
            if(panelStatusState!=state_error)throw std::runtime_error("malformed error status was not safely retry");
            handle_line(R"(SYNC STATUS {"state":"permanent-error"})");
            handle_line("STARTUP ERROR malformed"); // This branch returns early.
            handle_line("SYNC ERROR timeout");
            if(panelStatusState!=state_error)throw std::runtime_error("auxiliary startup line leaked permanent status");
            handle_line(R"(SYNC STATUS {"state":"permanent-error"})");
            handle_line("DIRECT-STARTUP synthetic-unknown"); // Also returns early.
            handle_line("SYNC ERROR temporary");
            if(panelStatusState!=state_error)throw std::runtime_error("auxiliary direct line leaked permanent status");
            pendingConflictCopyNotice=false;retainedDirectoryNotice=false;paused=false;pauseTransition=PauseTransition::Idle;
            handle_line("SYNC START");handle_line(R"(ACTIVITY {"path":"synthetic report.txt","action":"conflict","size":8,"time":1700000000})");
            handle_line("SYNC PAUSED");handle_line("SYNC OK");if(panelStatusState!=state_paused||!pendingConflictCopyNotice)throw std::runtime_error("pause hid conflict notice");
            handle_line("SYNC RESUMED");handle_line("SYNC ERROR temporary");if(panelStatusState!=state_error||!pendingConflictCopyNotice)throw std::runtime_error("conflict hid failure or lost preserved copy");
            handle_line("SYNC START");handle_line("SYNC OK");if(panelStatusState!=state_conflict||pendingConflictCopyNotice)throw std::runtime_error("verified preserved conflict not shown on completion");
            handle_line("SYNC START");handle_line(R"(ACTIVITY {"path":"not-a-conflict.txt","action":"uploaded","size":8,"time":1700000000})");handle_line("SYNC OK");if(panelStatusState!=state_synced)throw std::runtime_error("filename guessed conflict or stale warning not cleared");
            handle_line("SYNC START");
            handle_line(R"(TRANSFER {"path":"reuse.bin","direction":"download","phase":"progress","completed_bytes":75,"total_bytes":100,"reused_bytes":50})");
            auto measuredReuse=current_transfer_progress(TransferDirection::Download);
            if(!measuredReuse.known||!measuredReuse.reuseKnown||measuredReuse.reused!=50||measuredReuse.done!=75)
                throw std::runtime_error("native reuse counted as new transfer");
            handle_line(R"(TRANSFER {"path":"reuse.bin","direction":"download","phase":"progress","completed_bytes":75,"total_bytes":100,"reused_bytes":99})");
            if(current_transfer_progress().reuseKnown)throw std::runtime_error("invalid reuse accepted");
            handle_line(R"(TRANSFER {"path":"reuse.bin","phase":"error"})");
            if(current_transfer_progress().active)throw std::runtime_error("failed native transfer retained");
            handle_line("SYNC START");handle_line(R"(TRANSFER {"path":"synthetic.bin","phase":"progress","completed_bytes":25,"total_bytes":100})");
            safe([]{throw std::runtime_error("Synthetic local operation error");});
            if(panelStatusState!=state_syncing||current_transfer_progress().done!=25||panelTransferBar.Value()!=25||settingsStatusKind!=2||std::wstring(settingsSyncStatus.Text())!=ui::tr(L"Syncing files")||panelOperationStatus.Visibility()!=Visibility::Visible)throw std::runtime_error("local operation failure changed real synchronization status");
            handle_line("SYNC OK");if(panelStatusState!=state_synced||settingsStatusKind!=2||panelOperationStatus.Visibility()!=Visibility::Visible)throw std::runtime_error("agent event discarded independent operation failure");
            settings_message(L"Synthetic operation success",1);if(panelStatusState!=state_synced||panelOperationStatus.Visibility()!=Visibility::Collapsed)throw std::runtime_error("operation success changed synchronization state");
            handle_line("SYNC ERROR temporary");if(panelStatusState!=state_error)throw std::runtime_error("genuine synchronization error not reported");
            if(settingsOperationMessage!=L"Synthetic operation success")throw std::runtime_error("sync interruption discarded unrelated feedback");
            settings_message(L"Setup complete. CloudSync is connected.",1);
            handle_line("SYNC ERROR temporary");if(!settingsOperationMessage.empty()||settingsStatusKind!=0)throw std::runtime_error("sync interruption retained stale setup success");
            record_taskbar_overlay_result(state_paused,E_FAIL);if(overlayIconState!=-1)throw std::runtime_error("failed overlay HRESULT was treated as applied");
            record_taskbar_overlay_result(state_paused,S_OK);if(overlayIconState!=state_paused)throw std::runtime_error("successful overlay HRESULT was not recorded");
            settings_message(L"",0);handle_line("SYNC START");handle_line("SYNC OK");
            apply_taskbar_overlay(state_paused);
            if(!taskbarList||overlayIconState!=state_paused)throw std::runtime_error("taskbar overlay helper is unavailable");
            apply_taskbar_overlay(state_offline);
            // ---- General Setup Wizard: first-run, validation, review, cancel/skip and a real connect ----
            {
                struct RegistrySnapshot{
                    std::vector<std::pair<std::wstring,std::pair<DWORD,std::vector<BYTE>>>> values;
                    bool runExisted=false;DWORD runType=0;std::vector<BYTE> runData;
                    RegistrySnapshot(){
                        HKEY key{};
                        if(RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_READ,&key)==ERROR_SUCCESS){
                            for(DWORD index=0;;++index){
                                wchar_t name[1024]{};DWORD nameLength=1024,type=0,bytes=0;
                                auto result=RegEnumValueW(key,index,name,&nameLength,nullptr,&type,nullptr,&bytes);
                                if(result==ERROR_NO_MORE_ITEMS)break;
                                if(result!=ERROR_SUCCESS||bytes>1024*1024)continue;
                                std::vector<BYTE> data(bytes);
                                if(bytes&&RegQueryValueExW(key,name,nullptr,nullptr,data.data(),&bytes)!=ERROR_SUCCESS)continue;
                                data.resize(bytes);values.emplace_back(std::wstring(name,nameLength),std::make_pair(type,std::move(data)));
                            }
                            RegCloseKey(key);
                        }
                        HKEY run{};
                        if(RegOpenKeyExW(HKEY_CURRENT_USER,startupKey.c_str(),0,KEY_READ,&run)==ERROR_SUCCESS){
                            DWORD bytes=0;
                            if(RegQueryValueExW(run,L"CloudSync",nullptr,&runType,nullptr,&bytes)==ERROR_SUCCESS&&bytes<=131072){
                                runData.resize(bytes);
                                if(RegQueryValueExW(run,L"CloudSync",nullptr,&runType,runData.data(),&bytes)==ERROR_SUCCESS){runExisted=true;runData.resize(bytes);}
                            }
                            RegCloseKey(run);
                        }
                    }
                    ~RegistrySnapshot(){
                        HKEY key{};
                        if(RegCreateKeyExW(HKEY_CURRENT_USER,settingsKey,0,nullptr,0,KEY_READ|KEY_SET_VALUE|KEY_WRITE,nullptr,&key,nullptr)==ERROR_SUCCESS){
                            std::set<std::wstring> keep;for(auto const& item:values)keep.insert(item.first);
                            for(DWORD index=0;;){
                                wchar_t name[1024]{};DWORD length=1024;
                                auto result=RegEnumValueW(key,index,name,&length,nullptr,nullptr,nullptr,nullptr);
                                if(result==ERROR_NO_MORE_ITEMS)break;
                                if(result==ERROR_SUCCESS&&!keep.contains(std::wstring(name,length))&&RegDeleteValueW(key,name)==ERROR_SUCCESS)continue;
                                ++index;
                            }
                            for(auto const& item:values)RegSetValueExW(key,item.first.c_str(),0,item.second.first,item.second.second.empty()?nullptr:item.second.second.data(),static_cast<DWORD>(item.second.second.size()));
                            RegCloseKey(key);
                        }
                        HKEY run{};
                        if(RegCreateKeyExW(HKEY_CURRENT_USER,startupKey.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&run,nullptr)==ERROR_SUCCESS){
                            if(runExisted)RegSetValueExW(run,L"CloudSync",0,runType,runData.empty()?nullptr:runData.data(),static_cast<DWORD>(runData.size()));
                            else RegDeleteValueW(run,L"CloudSync");
                            RegCloseKey(run);
                        }
                    }
                } registry;
                struct TempCleanup{std::vector<fs::path> paths;bool retain=false;~TempCleanup(){if(!retain)for(auto const& path:paths){std::error_code ec;fs::remove_all(path,ec);}}} temp;
                // Release only the process created by this smoke. If its
                // terminal state cannot be confirmed, retain the test tree.
                struct ServerProcess{
                    TempCleanup& temp;HANDLE process=nullptr;DWORD pid=0;
                    bool stop() noexcept {
                        if(!process)return true;
                        if(WaitForSingleObject(process,0)==WAIT_TIMEOUT)TerminateProcess(process,0);
                        bool stopped=WaitForSingleObject(process,3000)==WAIT_OBJECT_0;
                        if(!stopped){temp.retain=true;smokeRetainDirectory.store(true);}
                        CloseHandle(process);process=nullptr;pid=0;return stopped;
                    }
                    ~ServerProcess(){stop();}
                } smokeServer{temp};
                auto tempRoot=smokeDirectory/(L"cloudsync-wizard-smoke-"+std::to_wstring(GetCurrentProcessId()));
                std::error_code tempEc;fs::create_directories(tempRoot);
                temp.paths.push_back(tempRoot);
                auto directRoot=tempRoot/L"direct-root",directState=tempRoot/L"direct-state";
                auto serverRoot=tempRoot/L"server-root",serverState=tempRoot/L"server-state";
                auto clientRoot=tempRoot/L"client-root",clientState=tempRoot/L"client-state";
                fs::create_directories(directRoot,tempEc);fs::create_directories(directState,tempEc);
                fs::create_directories(serverRoot,tempEc);fs::create_directories(serverState,tempEc);
                fs::create_directories(clientRoot,tempEc);fs::create_directories(clientState,tempEc);
                auto directConfig=tempRoot/L"wizard-direct-s3.json";
                {std::ofstream out(directConfig,std::ios::binary|std::ios::trunc);out<<R"({"backend":"s3","options":{"endpoint":"https://s3.example.com","bucket":"wizard-smoke","root":"/docs"}})";}
                auto removeValue=[&](wchar_t const* name){RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,name);};
                for(auto name:{L"SetupWizardCompleted",L"SetupWizardSkipped",L"Mode",L"Root",L"Server",L"StorageConfig",L"Cloud",L"NativeCloud",L"RegisteredRoot",L"RegisteredEndpoint",L"RegisteredMode",L"RegisteredState",L"RegisteredLabel",L"Token",L"RepositoryPassword",L"ShellRoot",L"DirectDelete",L"DirectInitialize",L"DirectMtime",L"Interval",L"WpsInterval",L"Autostart",L"NotifyError",L"NotifyComplete",L"AutomaticUpdates",L"MountPoint"})removeValue(name);
                storageMode.SelectedIndex(0);this->server.Text(L"");token.Password(L"");storageConfig.Text(L"");repositoryPassword.Password(L"");repositoryLabel.Text(L"");
                root.Text(L"");state.Text(L"");remember.IsOn(false);cloud.IsOn(false);deleteRemote.IsOn(false);initializeDirect.IsOn(false);checkMtime.IsOn(false);
                autostart.IsOn(false);notifyError.IsOn(true);notifyComplete.IsOn(false);automaticUpdates.IsOn(false);transport.SelectedIndex(0);interval.Text(L"5");nativeCloudPreference=false;update_mode_cards();
                // Pure rules first.
                if(!setup_ui::should_auto_open(L"",L"",false)||setup_ui::should_auto_open(L"1",L"",false)||
                    setup_ui::should_auto_open(L"",L"1",false)||setup_ui::should_auto_open(L"",L"",true))
                    throw std::runtime_error("wizard first-run decision rule is incorrect");
                if(setup_ui::server_url_problem(L"").empty()||setup_ui::server_url_problem(L"ftp://sync.example.com").empty()||
                    setup_ui::server_url_problem(L"https://user:pass@sync.example.com").empty()||
                    setup_ui::server_url_problem(L"https://sync.example.com:99999").empty()||
                    !setup_ui::server_url_problem(L"https://sync.example.com").empty()||
                    !setup_ui::server_url_problem(L"http://127.0.0.1:8080/").empty()||
                    !setup_ui::server_url_problem(L"https://[::1]:8443/sync").empty())
                    throw std::runtime_error("wizard server URL validation is incorrect");
                auto parsed=setup_ui::parse_server_url(L"https://sync.example.com/base/");
                if(!parsed.valid||!parsed.https||parsed.host!=L"sync.example.com"||parsed.port!=443||parsed.basePath!=L"/base")
                    throw std::runtime_error("wizard server URL parser is incorrect");
                auto localParsed=setup_ui::parse_server_url(L"http://127.0.0.1:8080");
                if(!localParsed.valid||localParsed.https||localParsed.host!=L"127.0.0.1"||localParsed.port!=8080||!localParsed.basePath.empty())
                    throw std::runtime_error("wizard loopback URL parser is incorrect");
                if(setup_ui::token_problem(L"short").empty()||!setup_ui::token_problem(L"0123456789abcdef").empty()||
                    setup_ui::restic_password_problem(L"").empty()||setup_ui::restic_label_problem(L"   ").empty()||
                    setup_ui::folder_problem(setup_ui::Values{}).empty())
                    throw std::runtime_error("wizard field validation is incorrect");
                {
                    setup_ui::Values values;values.local_folder=directRoot.wstring();values.state_folder=(directRoot/L"inside-state").wstring();
                    if(setup_ui::folder_problem(values).find(L"outside the local sync folder")==std::wstring::npos)
                        throw std::runtime_error("wizard index-containment validation is incorrect");
                    values.state_folder=(directState/L"nested").wstring();
                    if(!setup_ui::folder_problem(values).empty())throw std::runtime_error("wizard valid folder pair was rejected");
                    values.mode=setup_ui::Mode::Wps;values.mode_chosen=true;
                    if(setup_ui::conflict_effect(setup_ui::Mode::Direct,false).find(L"One-way mirror")==std::wstring::npos||
                        setup_ui::conflict_effect(setup_ui::Mode::Wps,false).find(L"Newest edit wins")==std::wstring::npos||
                        setup_ui::deletion_effect(setup_ui::Mode::Direct,false).find(L"Off")==std::wstring::npos||
                        setup_ui::deletion_effect(setup_ui::Mode::Wps,true).find(L"On")==std::wstring::npos||
                        setup_ui::on_demand_effect(setup_ui::Mode::Direct,false,false).find(L"unavailable for one-way direct storage")==std::wstring::npos)
                        throw std::runtime_error("wizard safety explanations are incorrect");
                }
                if(!wizard_should_auto_open())throw std::runtime_error("wizard did not detect a first run with no configured mode");
                if(ui::chinese()&&(ui::tr(L"Setup wizard")!=L"设置向导"||ui::tr(L"Keep both copies (recommended)")==L"Keep both copies (recommended)"||
                    ui::tr(L"Skip setup")==L"Skip setup"||ui::tr(L"Choose how CloudSync should sync your files.")==L"Choose how CloudSync should sync your files."))
                    throw std::runtime_error("setup wizard Chinese localization is missing");
                using namespace Microsoft::UI::Xaml::Automation;
                auto findById=[](auto&& self,DependencyObject const& node,std::wstring const& id)->FrameworkElement{
                    if(!node)return nullptr;
                    if(auto element=node.try_as<FrameworkElement>())if(std::wstring(AutomationProperties::GetAutomationId(element))==id)return element;
                    int count=VisualTreeHelper::GetChildrenCount(node);
                    for(int i=0;i<count;++i){auto found=self(self,VisualTreeHelper::GetChild(node,i),id);if(found)return found;}
                    return nullptr;
                };
                auto invoke=[&](FrameworkElement const& control){
                    auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(control);
                    if(!peer)throw std::runtime_error("wizard smoke: control has no automation peer");
                    auto pattern=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
                    if(!pattern)throw std::runtime_error("wizard smoke: control does not support Invoke");
                    pattern.Invoke();
                };
                auto checked=[](RadioButton const& control){auto value=control.IsChecked();return value&&value.Value();};
                auto toggleOn=[](ToggleSwitch const& control){return control.IsOn();};
                auto buttonText=[](Button const& target){if(auto label=target.Content().try_as<TextBlock>())return std::wstring(label.Text());return std::wstring{};};
                show_settings(0);co_await winrt::resume_after(std::chrono::milliseconds(300));co_await ui;
                auto rootElement=settings.Content().as<DependencyObject>();
                // The navigation frame may still be swapping its page after a language rebuild.
                for(int i=0;i<40&&(!findById(findById,rootElement,L"GetStartedButton").try_as<Button>()||
                    !findById(findById,rootElement,L"SetupWizardButton").try_as<Button>());++i){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                    rootElement=settings.Content().as<DependencyObject>();
                }
                auto wizardEntry=findById(findById,rootElement,L"SetupWizardButton").try_as<Button>();
                if(!wizardEntry)throw std::runtime_error("Help & settings has no Setup wizard button");
                if(!findById(findById,rootElement,L"GetStartedButton").try_as<Button>())throw std::runtime_error("Sync and backup page has no Get started entry");
                bool menuHasWizard=false;
                for(auto const& item:settingsMenu.Items())if(auto menuItem=item.try_as<MenuFlyoutItem>())if(std::wstring(menuItem.Text())==ui::tr(L"Setup wizard"))menuHasWizard=true;
                if(!menuHasWizard)throw std::runtime_error("Help & settings menu has no Setup wizard command");
                // Account fields live under the current workspace expander, not the
                // Sync page checked above. Select the exact current owned workspace
                // before waiting for the account page and its realized controls.
                show_settings(1);
                if(!workspaceList||!workspaceDetailsExpander||pages.size()<=1)throw std::runtime_error("SMOKE_ACCOUNT_CONTROLS_MISSING");
                int currentIndex=-1;
                for(uint32_t i=0;i<workspaceList.Items().Size();++i){
                    auto item=workspaceList.Items().GetAt(i).try_as<ListBoxItem>();
                    if(item&&item.Tag()&&std::wstring(unbox_value<hstring>(item.Tag()))==profileId){
                        if(currentIndex>=0)throw std::runtime_error("SMOKE_ACCOUNT_CURRENT_DUPLICATE");
                        currentIndex=static_cast<int>(i);
                    }
                }
                if(currentIndex<0)throw std::runtime_error("SMOKE_ACCOUNT_CURRENT_MISSING");
                workspaceList.SelectedIndex(currentIndex);
                auto accountReady=[&]{
                    auto scroll=pageHost.Content().try_as<ScrollViewer>();
                    return workspaceDetailsExpander&&navigation.SelectedIndex()==1&&selected_workspace_id()==profileId&&scroll&&scroll.Content().try_as<FrameworkElement>()==pages[1].try_as<FrameworkElement>()&&
                        findById(findById,settings.Content().as<DependencyObject>(),L"WorkspaceConnectionDetails").try_as<Expander>()==workspaceDetailsExpander&&
                        workspaceDetailsExpander.Visibility()==Visibility::Visible;
                };
                for(int i=0;i<40&&!accountReady();++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!accountReady())throw std::runtime_error("SMOKE_ACCOUNT_DETAILS_NOT_LIVE");
                workspaceDetailsExpander.IsExpanded(true);
                auto liveFolder=[&](TextBox const& field,wchar_t const* id){
                    return accountReady()&&workspaceDetailsExpander.IsExpanded()&&field&&field.ActualWidth()>0&&
                        findById(findById,settings.Content().as<DependencyObject>(),id).try_as<TextBox>()==field;
                };
                for(int i=0;i<40&&(!liveFolder(root,L"SettingsLocalFolder")||!liveFolder(state,L"SettingsIndexFolder"));++i){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                if(!liveFolder(root,L"SettingsLocalFolder"))throw std::runtime_error("SMOKE_ACCOUNT_LOCAL_NOT_LIVE");
                if(!liveFolder(state,L"SettingsIndexFolder"))throw std::runtime_error("SMOKE_ACCOUNT_INDEX_NOT_LIVE");
                // The two folder fields must expose distinct semantic Browse
                // actions, without changing the visible button text or path value.
                auto verifyFolderBrowse=[&](Grid const& row,TextBox const& field,wchar_t const* fieldId,wchar_t const* browseId,wchar_t const* browseName){
                    auto tag=std::wstring_view(fieldId)==L"SettingsLocalFolder"?"ACCOUNT_LOCAL":
                        std::wstring_view(fieldId)==L"SettingsIndexFolder"?"ACCOUNT_INDEX":
                        std::wstring_view(fieldId)==L"WpsSetupLocalFolder"?"WPS_LOCAL":"WPS_INDEX";
                    auto fail=[&](char const* check){throw std::runtime_error(std::string("SMOKE_FOLDER_")+tag+"_"+check);};
                    if(!row)fail("PARENT");
                    if(row.Children().Size()!=3)fail("ROW_SIZE");
                    if(row.Children().GetAt(0).try_as<TextBox>()!=field)fail("ROW_FIELD");
                    if(field.TextWrapping()!=TextWrapping::Wrap)fail("WRAP");
                    if(AutomationProperties::GetAutomationId(field)!=hstring(fieldId))fail("FIELD_ID");
                    auto browse=row.Children().GetAt(1).try_as<Button>();
                    if(!browse)fail("BROWSE_CONTROL");
                    if(buttonText(browse)!=ui::tr(L"Browse…"))fail("BROWSE_LABEL");
                    if(AutomationProperties::GetAutomationId(browse)!=hstring(browseId))fail("BROWSE_ID");
                    if(AutomationProperties::GetName(browse)!=ui::htr(browseName))fail("BROWSE_NAME");
                };
                verifyFolderBrowse(root.Parent().try_as<Grid>(),root,L"SettingsLocalFolder",L"SettingsBrowseLocalFolder",L"Browse for the local sync folder");
                verifyFolderBrowse(state.Parent().try_as<Grid>(),state,L"SettingsIndexFolder",L"SettingsBrowseIndexFolder",L"Browse for the index directory");
                // Exercise the same WPS folder-field controls without opening a
                // login window or reading any saved WPS configuration/session.
                for(bool index:{false,true}){
                    auto field=TextBox();field.Text(L"C:\\synthetic-folder");auto before=field.Text();
                    auto fieldId=index?L"WpsSetupStateFolder":L"WpsSetupLocalFolder";
                    auto browseId=index?L"WpsSetupBrowseIndexFolder":L"WpsSetupBrowseLocalFolder";
                    auto browseName=index?L"Browse for the index directory":L"Browse for the local sync folder";
                    AutomationProperties::SetAutomationId(field,fieldId);
                    auto row=folder_field(field,browseId,browseName).as<Grid>();verifyFolderBrowse(row,field,fieldId,browseId,browseName);
                    if(field.Text()!=before)throw std::runtime_error("folder semantic identity changed synthetic path data");
                }
                // Return to the original Sync page before the existing wizard checks.
                workspaceDetailsExpander.IsExpanded(false);
                show_settings(0);
                wizardEntry=nullptr;
                for(int i=0;i<40;++i){
                    auto live=settings.Content().as<DependencyObject>();
                    wizardEntry=findById(findById,live,L"SetupWizardButton").try_as<Button>();
                    if(navigation.SelectedIndex()==0&&wizardEntry&&wizardEntry.ActualWidth()>0&&
                        findById(findById,live,L"GetStartedButton").try_as<Button>())break;
                    wizardEntry=nullptr;
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                }
                if(!wizardEntry)throw std::runtime_error("SMOKE_SYNC_ENTRY_AFTER_ACCOUNT");
                // Layout-only regression on a separate wizard in the existing smoke
                // window. The synthetic host cannot start an agent or write a profile.
                {
                    auto owner=settings.Content().as<Grid>();
                    auto fixture=Grid();fixture.MaxWidth(620);fixture.MaxHeight(540);
                    owner.Children().Append(fixture);
                    struct RemoveFixture{Grid owner,fixture;~RemoveFixture(){uint32_t i{};if(owner.Children().IndexOf(fixture,i))owner.Children().RemoveAt(i);}} removeFixture{owner,fixture};
                    setup_ui::Host localHost;
                    localHost.theme=[&]{return owner.ActualTheme();};
                    localHost.connect=[](setup_ui::Final const&,std::wstring&){return setup_ui::ConnectResult::Starting;};
                    localHost.stop_connecting=[]{};
                    auto layoutWizard=std::make_shared<setup_ui::WizardUi>(std::move(localHost));
                    layoutWizard->build(fixture);
                    setup_ui::Initial initial;initial.configured=true;initial.server_url=L"http://127.0.0.1:8080";
                    initial.token=L"0123456789abcdef";initial.root=clientRoot.wstring();initial.state=clientState.wstring();
                    layoutWizard->open(initial);
                    for(int i=0;i<5;++i)layoutWizard->next();
                    if(!layoutWizard->waiting_for_reconnect()||layoutWizard->step()!=setup_ui::Step::Review)
                        throw std::runtime_error("wizard notice layout fixture did not reach connecting Review");
                    auto countId=[](auto&& self,DependencyObject const& node,std::wstring_view id)->int{
                        if(!node)return 0;
                        int count=0;if(auto element=node.try_as<FrameworkElement>())count=std::wstring_view(AutomationProperties::GetAutomationId(element))==id?1:0;
                        for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)count+=self(self,VisualTreeHelper::GetChild(node,i),id);
                        return count;
                    };
                    auto findSummaryRow=[](auto&& self,DependencyObject const& node)->Grid{
                        if(!node)return nullptr;
                        if(auto grid=node.try_as<Grid>();grid&&grid.Children().Size()==2){
                            auto label=grid.Children().GetAt(0).try_as<TextBlock>();auto value=grid.Children().GetAt(1).try_as<TextBlock>();
                            if(label&&value&&std::wstring(label.Text())==ui::tr(L"Local folder"))return grid;
                        }
                        for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)if(auto found=self(self,VisualTreeHelper::GetChild(node,i)))return found;
                        return nullptr;
                    };
                    auto verifySummaryRow=[&](Grid const& row,bool stacked){
                        if(!row||wizard_footer_layout::stack_review_row(row.ActualWidth())!=stacked||row.Children().Size()!=2)
                            throw std::runtime_error("wizard summary row width/layout is unavailable");
                        auto label=row.Children().GetAt(0).as<TextBlock>();auto value=row.Children().GetAt(1).as<TextBlock>();
                        auto l=label.TransformToVisual(row).TransformPoint({0,0});auto v=value.TransformToVisual(row).TransformPoint({0,0});
                        if(!value.IsTextSelectionEnabled()||value.TextWrapping()!=TextWrapping::Wrap||label.ActualWidth()<=0||value.ActualWidth()<=0||
                            l.X<0||v.X<0||v.X+value.ActualWidth()>row.ActualWidth()+1||
                            (stacked?(std::abs(l.X-v.X)>1||v.X+value.ActualWidth()+1<row.ActualWidth()||v.Y+1<l.Y+label.ActualHeight()||Grid::GetRow(value)!=1):
                                (v.X+1<l.X+label.ActualWidth()||std::abs(l.Y-v.Y)>1||Grid::GetColumn(value)!=1)))
                            throw std::runtime_error("wizard summary label/value overlap or lose readable width");
                    };
                    auto verifyNotice=[&]{
                        fixture.UpdateLayout();auto error=layoutWizard->error_block();auto cancel=layoutWizard->cancel_button();
                        auto body=findById(findById,fixture,L"WizardBodyScroll").try_as<ScrollViewer>();
                        if(!body||!error||!cancel||countId(countId,fixture,L"WizardError")!=1||
                            error.Visibility()!=Visibility::Visible||error.Text().empty()||!cancel.IsEnabled()||
                            !Peers::FrameworkElementAutomationPeer::CreatePeerForElement(error))
                            throw std::runtime_error("wizard fixed error or cancellation peer unavailable");
                        auto errorPos=error.TransformToVisual(fixture).TransformPoint({0,0});
                        auto bodyPos=body.TransformToVisual(fixture).TransformPoint({0,0});
                        auto cancelPos=cancel.TransformToVisual(fixture).TransformPoint({0,0});
                        if(error.ActualHeight()<=0||cancel.ActualHeight()<=0||errorPos.Y+1<bodyPos.Y+body.ActualHeight()||
                            errorPos.Y>=cancelPos.Y||cancelPos.Y+cancel.ActualHeight()>fixture.ActualHeight()+1)
                            throw std::runtime_error("wizard fixed error is not outside the review scroll above a visible Cancel");
                    };
                    co_await winrt::resume_after(std::chrono::milliseconds(90));co_await ui;
                    fixture.Width(620);fixture.UpdateLayout();co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    auto reviewPair=findSummaryRow(findSummaryRow,fixture);verifySummaryRow(reviewPair,false);
                    auto reviewValue=reviewPair.Children().GetAt(1).as<TextBlock>();auto reviewMirror=layoutWizard->review_block();auto mirrorText=reviewMirror.Text();
                    if(std::wstring(mirrorText).find(initial.token)!=std::wstring::npos)throw std::runtime_error("wizard review mirror exposes token");
                    fixture.MaxWidth(420);fixture.Width(420);fixture.UpdateLayout();co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    verifySummaryRow(reviewPair,true);
                    if(findSummaryRow(findSummaryRow,fixture)!=reviewPair||reviewPair.Children().GetAt(1).as<TextBlock>()!=reviewValue||layoutWizard->review_block()!=reviewMirror||reviewMirror.Text()!=mirrorText)
                        throw std::runtime_error("wizard review resize recreated summary peers or changed the masked mirror");
                    fixture.MaxWidth(620);fixture.Width(620);fixture.UpdateLayout();co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    verifySummaryRow(reviewPair,false);
                    layoutWizard->first_sync_retry();verifyNotice();
                    auto previous=layoutWizard->error_block();layoutWizard->first_sync_retry();
                    if(layoutWizard->error_block()!=previous)throw std::runtime_error("identical first sync retry notice recreated the peer");
                    auto previousError=previous.Text();
                    layoutWizard->first_sync_started(true);verifyNotice();
                    if(layoutWizard->error_block()!=previous||previous.Text()!=previousError)
                        throw std::runtime_error("guarded first sync retry start cleared or recreated the error before success");
                    layoutWizard->first_sync_retry();verifyNotice();
                    if(layoutWizard->error_block()!=previous)throw std::runtime_error("automatic retry recreated the retained error peer");
                    layoutWizard->mark_connected();fixture.UpdateLayout();
                    if(countId(countId,fixture,L"WizardError")!=0||layoutWizard->step()!=setup_ui::Step::Result)
                        throw std::runtime_error("wizard fixed error did not clear on completion");
                    co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    auto resultPair=findSummaryRow(findSummaryRow,fixture);verifySummaryRow(resultPair,false);
                    auto resultValue=resultPair.Children().GetAt(1).as<TextBlock>();auto resultMirror=layoutWizard->review_block();auto resultText=resultMirror.Text();
                    fixture.MaxWidth(420);fixture.Width(420);fixture.UpdateLayout();co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    verifySummaryRow(resultPair,true);
                    if(findSummaryRow(findSummaryRow,fixture)!=resultPair||resultPair.Children().GetAt(1).as<TextBlock>()!=resultValue||layoutWizard->review_block()!=resultMirror||resultMirror.Text()!=resultText)
                        throw std::runtime_error("wizard result resize recreated summary peers or changed the mirror");
                    // Protective holds intentionally forbid completion. Reopen the
                    // local fixture for that separate presentation-only assertion.
                    fixture.ClearValue(FrameworkElement::WidthProperty());
                    layoutWizard->abandon();fixture.MaxWidth(880);fixture.MaxHeight(720);
                    layoutWizard->open(initial);
                    for(int i=0;i<5;++i)layoutWizard->next();
                    if(!layoutWizard->waiting_for_reconnect()||layoutWizard->step()!=setup_ui::Step::Review)
                        throw std::runtime_error("wizard notice layout fixture did not reopen connecting Review");
                    fixture.UpdateLayout();auto body=findById(findById,fixture,L"WizardBodyScroll").try_as<ScrollViewer>();
                    if(!body)throw std::runtime_error("wizard notice fixture missing review body");
                    body.ChangeView(nullptr,box_value(body.ScrollableHeight()).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                    layoutWizard->first_sync_protective_hold(std::wstring(450,L'a'));verifyNotice();
                    auto heldCancel=layoutWizard->cancel_button();auto heldNotice=layoutWizard->error_block();
                    fixture.MaxWidth(420);fixture.MaxHeight(520);
                    co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    verifyNotice();
                    if(layoutWizard->cancel_button()!=heldCancel||layoutWizard->error_block()!=heldNotice)
                        throw std::runtime_error("wizard narrow footer rebuilt the active controls");
                    auto detail=findById(findById,fixture,L"WizardErrorDetailScroll").try_as<ScrollViewer>();
                    if(!detail||!detail.IsTabStop()||detail.ScrollableHeight()<=0)
                        throw std::runtime_error("wizard long error detail is not keyboard-scrollable in narrow layout");
                    detail.ChangeView(nullptr,box_value(detail.ScrollableHeight()).as<Windows::Foundation::IReference<double>>(),nullptr,true);
                    co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                    auto cancelAt=heldCancel.TransformToVisual(fixture).TransformPoint({0,0});
                    if(detail.VerticalOffset()+1<detail.ScrollableHeight()||cancelAt.Y<0||cancelAt.Y+heldCancel.ActualHeight()>fixture.ActualHeight()+1||!heldCancel.IsEnabled())
                        throw std::runtime_error("wizard long error scroll obscured cancellation");
                    // All four actual action instances must fit the narrow
                    // layout without overlapping one another.
                    struct ActionBounds{double x,y,w,h;};std::vector<ActionBounds> actionBounds;
                    for(auto const& action:{layoutWizard->skip_button(),heldCancel,layoutWizard->back_button(),layoutWizard->next_button()}){
                        auto pt=action.TransformToVisual(fixture).TransformPoint({0,0});ActionBounds b{pt.X,pt.Y,action.ActualWidth(),action.ActualHeight()};
                        if(b.w<=0||b.h<=0||b.x<0||b.y<0||b.x+b.w>fixture.ActualWidth()+1||b.y+b.h>fixture.ActualHeight()+1)
                            throw std::runtime_error("wizard narrow action lies outside the viewport");
                        for(auto const& a:actionBounds)if(b.x<a.x+a.w-1&&a.x<b.x+b.w-1&&b.y<a.y+a.h-1&&a.y<b.y+b.h-1)
                            throw std::runtime_error("wizard narrow footer actions overlap");
                        actionBounds.push_back(b);
                    }
                    layoutWizard->mark_connected();
                    if(!layoutWizard->waiting_for_reconnect()||layoutWizard->step()!=setup_ui::Step::Review)
                        throw std::runtime_error("wizard notice layout fixture released protective hold");
                    layoutWizard->abandon();
                    // The same local layout-only host never connects to a provider.
                    // Verify a saved On preference is editable for Local and
                    // retained (but unavailable) for a network configuration.
                    auto localConfig=tempRoot/L"wizard-local-deletion-layout.json";
                    auto localDestination=tempRoot/L"local-layout-destination";if(!fs::create_directory(localDestination))throw std::runtime_error("wizard local layout destination not fresh");
                    {std::ofstream out(localConfig,std::ios::binary|std::ios::trunc);out<<R"({"backend":"local","options":{"root":")"<<json_escape_utf8(localDestination.wstring())<<R"("}})";out.close();if(!out)throw std::runtime_error("wizard local layout config write failed");}
                    setup_ui::Initial directInitial;directInitial.configured=true;directInitial.mode_index=1;directInitial.direct_delete=true;
                    directInitial.root=directRoot.wstring();directInitial.state=directState.wstring();
                    for(auto const& config:{localConfig,directConfig}){
                        directInitial.storage_config=config.wstring();layoutWizard->open(directInitial);
                        for(int i=0;i<3;++i)layoutWizard->next();
                        if(layoutWizard->step()!=setup_ui::Step::Safety||!layoutWizard->delete_toggle()||
                            !layoutWizard->delete_toggle().IsOn()||!layoutWizard->delete_propagation()||
                            layoutWizard->delete_toggle().IsEnabled()!=(config==localConfig))
                            throw std::runtime_error("wizard deletion availability changed or discarded saved preference");
                        layoutWizard->abandon();
                    }
                }
                invoke(wizardEntry);
                for(int i=0;i<80&&(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0)throw std::runtime_error("wizard did not open from the Help & settings button");
                if(setupWizard->step()!=setup_ui::Step::Welcome||setupWizard->mode_chosen())throw std::runtime_error("wizard did not start as a fresh Welcome step");
                if(std::wstring(setupWizard->title_block().Text())!=ui::tr(L"Setup wizard")||std::wstring(setupWizard->step_block().Text())!=ui::tr(L"Step 1 of 5")||
                    buttonText(setupWizard->next_button())!=ui::tr(L"Next")||buttonText(setupWizard->skip_button())!=ui::tr(L"Skip for now")||setupWizard->back_button().IsEnabled())
                    throw std::runtime_error("wizard Welcome labels, step indicator or navigation are incorrect");
                for(int i=0;i<setup_ui::mode_count;++i){
                    auto radio=setupWizard->mode_button(i);auto card=setupWizard->mode_card(i);
                    if(!radio||!card||radio.ActualWidth()<=0||radio.ActualHeight()<=0||card.ActualWidth()<=0)throw std::runtime_error("wizard mode card is not laid out");
                    auto name=std::wstring(AutomationProperties::GetName(radio));
                    if(name.empty()||(ui::chinese()&&i==0&&name.find(L"CloudSync 服务器")==std::wstring::npos))throw std::runtime_error("wizard mode card has no localized accessible name");
                }
                auto origin=[&](int i){return setupWizard->mode_card(i).TransformToVisual(setupWizard->root()).TransformPoint({0,0});};
                const auto p0=origin(0),p1=origin(1),p2=origin(2),p3=origin(3);
                const auto cardsGrid=setupWizard->mode_card(0).Parent().as<Grid>();
                if(cardsGrid.ActualWidth()<560){
                    for(int i=1;i<setup_ui::mode_count;++i)
                        if(std::abs(origin(i).X-p0.X)>=1||origin(i).Y<origin(i-1).Y+setupWizard->mode_card(i-1).ActualHeight())
                            throw std::runtime_error("wizard narrow mode cards overlap or use an incorrect row order");
                }else if(!(p1.X>=p0.X+setupWizard->mode_card(0).ActualWidth()&&
                    p2.Y>=p0.Y+setupWizard->mode_card(0).ActualHeight()&&
                    p3.Y>=p1.Y+setupWizard->mode_card(1).ActualHeight()&&
                    p3.X>=p2.X+setupWizard->mode_card(2).ActualWidth()&&
                    std::abs(p0.Y-p1.Y)<1&&std::abs(p2.Y-p3.Y)<1))
                    throw std::runtime_error("wizard Welcome mode cards overlap or use an incorrect row order");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Welcome||setupWizard->error()!=ui::tr(L"Choose how CloudSync should sync your files.")||
                    !setupWizard->error_block()||setupWizard->error_block().Visibility()!=Visibility::Visible)
                    throw std::runtime_error("wizard accepted Next without a mode choice or showed no inline validation");
                setupWizard->mode_button(1).IsChecked(true);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(!setupWizard->mode_chosen()||setupWizard->mode()!=setup_ui::Mode::Direct||!setupWizard->error().empty())throw std::runtime_error("wizard mode card selection did not apply Direct storage");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Configure||std::wstring(setupWizard->title_block().Text())!=ui::tr(L"Connect")||!setupWizard->choose_config_button()||!setupWizard->edit_config_button())
                    throw std::runtime_error("wizard Direct storage Connect step is missing its controls");
                invoke(setupWizard->back_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Welcome||!setupWizard->mode_chosen()||setupWizard->mode()!=setup_ui::Mode::Direct)throw std::runtime_error("wizard Back did not preserve the selected mode");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Configure||setupWizard->error()!=ui::tr(L"Choose an existing storage configuration, or select Configure storage to create one."))
                    throw std::runtime_error("wizard Direct storage validation did not block an empty configuration");
                setupWizard->on_external_storage_config(directConfig.wstring());
                co_await winrt::resume_after(std::chrono::milliseconds(60));co_await ui;
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Folder||!setupWizard->root_box()||!setupWizard->state_box())throw std::runtime_error("wizard did not reach the Folder step");
                setupWizard->root_box().Text(hstring(directRoot.wstring()));setupWizard->state_box().Text(hstring((directRoot/L"inside-state").wstring()));
                co_await winrt::resume_after(std::chrono::milliseconds(60));co_await ui;
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Folder||setupWizard->error()!=ui::tr(L"Choose an index directory outside the local sync folder so the index is not synchronized."))
                    throw std::runtime_error("wizard folder validation did not reject an index inside the sync folder");
                setupWizard->state_box().Text(hstring(directState.wstring()));co_await winrt::resume_after(std::chrono::milliseconds(60));co_await ui;
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Safety||!setupWizard->conflict_keep_button()||!setupWizard->delete_toggle()||!setupWizard->on_demand_toggle()||!setupWizard->mount_toggle())
                    throw std::runtime_error("wizard did not reach the Safety step with its controls");
                if(!checked(setupWizard->conflict_keep_button())||checked(setupWizard->conflict_latest_button())||setupWizard->conflict_latest_button().IsEnabled()||setupWizard->conflict_keep_button().IsEnabled()||setupWizard->conflict_keep_button().Visibility()!=Visibility::Collapsed||setupWizard->conflict_latest_button().Visibility()!=Visibility::Collapsed||
                    !setupWizard->conflict_keep_both()||toggleOn(setupWizard->delete_toggle())||setupWizard->delete_toggle().IsEnabled()||setupWizard->delete_propagation()||
                    setupWizard->on_demand_toggle().IsEnabled()||toggleOn(setupWizard->on_demand_toggle())||setupWizard->on_demand()||toggleOn(setupWizard->mount_toggle())||setupWizard->mount_after())
                    throw std::runtime_error("wizard Direct Safety exposed an unavailable two-way conflict choice or wrong defaults");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Safety||setupWizard->direct_start_choice()!=setup_ui::DirectStartChoice::Unchosen||!setupWizard->direct_initialize_button())
                    throw std::runtime_error("Direct setup must require an explicit initialization choice");
                setupWizard->direct_initialize_button().IsChecked(true);
                if(setupWizard->direct_start_choice()!=setup_ui::DirectStartChoice::InitializeEmpty)throw std::runtime_error("Direct explicit setup choice missing");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Review||!setupWizard->test_button()||buttonText(setupWizard->next_button())!=ui::tr(L"Connect & start syncing"))
                    throw std::runtime_error("wizard Review lacks Test access or the expected Connect action");
                auto review=std::wstring(setupWizard->review_block().Text());
                if(review.find(ui::tr(L"Direct storage"))==std::wstring::npos||review.find(ui::tr(setup_ui::conflict_effect(setup_ui::Mode::Direct,true)))==std::wstring::npos||
                    review.find(direct_deletion_ui::unavailable(L"s3",false,ui::chinese()))==std::wstring::npos||review.find(directRoot.wstring())==std::wstring::npos||
                    review.find(directState.wstring())==std::wstring::npos||review.find(ui::tr(L"Do not mount automatically"))==std::wstring::npos)
                    throw std::runtime_error("wizard Review summary is incomplete or missing the safety defaults");
                invoke(setupWizard->cancel_button());co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                if(setupWizard->active()||!load_setting(L"SetupWizardCompleted").empty()||!load_setting(L"SetupWizardSkipped").empty()||!wizard_should_auto_open()||
                    !storageConfig.Text().empty()||!root.Text().empty()||storageMode.SelectedIndex()!=0||initializeDirect.IsOn())
                    throw std::runtime_error("wizard Cancel did not close cleanly, leave flags untouched or restore the settings snapshot");
                // Skip records dismissal so configured/first-run users are not nagged.
                invoke(findById(findById,settings.Content().as<DependencyObject>(),L"SetupWizardButton").try_as<Button>());
                for(int i=0;i<80&&(!setupWizard||!setupWizard->active());++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!setupWizard||!setupWizard->active())throw std::runtime_error("wizard did not reopen for Skip");
                invoke(setupWizard->skip_button());co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                if(setupWizard->active()||load_setting(L"SetupWizardSkipped")!=L"1"||!load_setting(L"SetupWizardCompleted").empty()||wizard_should_auto_open())
                    throw std::runtime_error("wizard Skip did not persist SetupWizardSkipped or still auto-opens");
                // Real local server: rejected token -> success -> connect -> Result -> Done.
                wchar_t census[16]{};
                auto censusLength=GetEnvironmentVariableW(L"CS_EXPECT_RETIRE_CENSUS",census,16);
                bool testBusy=censusLength==4&&std::wstring_view(census)==L"busy";
                bool testIdle=censusLength==4&&std::wstring_view(census)==L"idle";
                if(testBusy){
                    // The isolated runner must be idle immediately before our
                    // own server starts. Never stop an unrelated process.
                    if(workspace_retirement::check_idle()!=S_OK)
                        throw std::runtime_error("Busy fixture requires an initially idle machine census");
                    trace("smoke: busy witness admission initially idle");
                }
                auto port=setup_ui::pick_free_loopback_port();if(!port)throw std::runtime_error("wizard smoke could not reserve a loopback port");
                auto serverExe=(executable_dir()/L"cloudsync.exe").wstring();
                if(!fs::is_regular_file(fs::path(serverExe)))throw std::runtime_error("wizard smoke requires cloudsync.exe beside the desktop executable");
                std::wstring testToken=L"wizard-smoke-token-0123456789abcdef";
                auto serverUrl=L"http://127.0.0.1:"+std::to_wstring(port);
                {
                    auto env=child_environment(testToken);
                    STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION info{};
                    auto command=quote(serverExe)+L" server --root "+quote(serverRoot.wstring())+L" --state "+quote(serverState.wstring())+L" --listen 127.0.0.1:"+std::to_wstring(port);
                    if(!CreateProcessW(serverExe.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),executable_dir().c_str(),&startup,&info))
                        throw std::runtime_error("wizard smoke could not start the local CloudSync server");
                    if(!env.empty())SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));
                    smokeServer.process=info.hProcess;smokeServer.pid=info.dwProcessId;CloseHandle(info.hThread);
                }
                bool serverReady=false;
                for(int i=0;i<150&&!serverReady;++i){
                    auto probe=setup_ui::probe_cloudsync_server(serverUrl,testToken);
                    if(probe.ok){serverReady=true;break;}
                    if(smokeServer.process&&WaitForSingleObject(smokeServer.process,0)==WAIT_OBJECT_0)break;
                    co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                }
                if(!serverReady)throw std::runtime_error("wizard smoke local CloudSync server did not become ready");
                invoke(findById(findById,settings.Content().as<DependencyObject>(),L"SetupWizardButton").try_as<Button>());
                for(int i=0;i<80&&(!setupWizard||!setupWizard->active()||setupWizard->mode_button(0).ActualWidth()<=0);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!setupWizard||!setupWizard->active()||setupWizard->mode_chosen())throw std::runtime_error("wizard did not reopen unconfigured for the server flow");
                setupWizard->mode_button(0).IsChecked(true);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(!setupWizard->mode_chosen()||setupWizard->mode()!=setup_ui::Mode::Server)throw std::runtime_error("wizard Server card did not select CloudSync Server");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Configure||!setupWizard->server_url_box()||!setupWizard->token_box())throw std::runtime_error("wizard Server Connect step is missing URL/token fields");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Configure||setupWizard->error()!=ui::tr(L"Enter the address of your CloudSync server, for example https://sync.example.com."))
                    throw std::runtime_error("wizard Server URL validation did not show the inline error");
                setupWizard->server_url_box().Text(hstring(serverUrl));setupWizard->token_box().Password(L"wrong-token-0123456789");
                co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                auto staleUrl=setupWizard->server_url_box();
                auto staleToken=setupWizard->token_box();
                trace("wizard smoke: bad-token test start");
                setupWizard->test_access();
                for(int i=0;i<300&&setupWizard->testing();++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(setupWizard->testing()||setupWizard->test_passed()||setupWizard->test_message()!=ui::tr(L"The server rejected the access token. Check that you copied the full token."))
                    throw std::runtime_error(std::string("wizard Test connection did not report a rejected access token")+(setupWizard->testing()?" (timeout)":setupWizard->test_message().empty()?" (empty result)":" (unexpected result)"));
                trace("wizard smoke: bad-token test passed");
                setupWizard->token_box().Password(hstring(testToken));co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                setupWizard->test_access();
                for(int i=0;i<300&&setupWizard->testing();++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(setupWizard->testing()||!setupWizard->test_passed()||setupWizard->test_message()!=ui::tr(L"Connection test passed: the server accepted your access token.")||!setupWizard->error().empty())
                    throw std::runtime_error(std::string("wizard Test connection did not pass against the real loopback server")+(setupWizard->testing()?" (timeout)":setupWizard->test_message().empty()?" (empty result)":" (unexpected result)"));
                staleUrl.Text(L"http://127.0.0.1:1");
                staleToken.Password(L"obsolete-test-token");
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(!setupWizard->test_passed()||setupWizard->test_message().empty())
                    throw std::runtime_error("obsolete wizard fields invalidated the active connection test");
                trace("wizard smoke: good-token test passed");
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Folder)throw std::runtime_error("wizard Server flow did not reach Folder");
                setupWizard->root_box().Text(hstring(clientRoot.wstring()));setupWizard->state_box().Text(hstring(clientState.wstring()));
                co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Safety||!toggleOn(setupWizard->delete_toggle())||setupWizard->delete_toggle().IsEnabled()||!setupWizard->conflict_keep_both())
                    throw std::runtime_error("wizard Server Safety step did not show fixed mirror deletion plus keep-both");
                if(testBusy||testIdle)setupWizard->on_demand_toggle().IsOn(false);
                invoke(setupWizard->next_button());co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                if(setupWizard->step()!=setup_ui::Step::Review)throw std::runtime_error("wizard Server flow did not reach Review");
                if(std::wstring(setupWizard->review_block().Text()).find(ui::tr(L"On (fixed for CloudSync Server) — deleting a tracked file on one side propagates to an unchanged counterpart. If the other side changed, CloudSync reconciles the conflict and may preserve a conflicting file copy instead. Windows Recycle Bin recovery is not guaranteed; keep backups before the first sync."))==std::wstring::npos||
                    buttonText(setupWizard->next_button())!=ui::tr(L"Connect & start syncing"))
                    throw std::runtime_error("wizard Server Review is missing the deletion warning or Connect label");
                setupWizard->next();
                trace("wizard smoke: connect invoked");
                for(int i=0;i<400&&setupWizard->connecting()&&!setupWizard->connected();++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!setupWizard->connected()){
                    auto why=setupWizard->error();if(why.empty())why=L"connection did not complete";
                    throw std::runtime_error("wizard Connect did not reach the Result page: "+to_string(hstring(why)));
                }
                if(!child||setupWizard->step()!=setup_ui::Step::Result||load_setting(L"SetupWizardCompleted")!=L"1"||!load_setting(L"SetupWizardSkipped").empty()||
                    std::wstring(setupWizard->title_block().Text())!=ui::tr(L"You're all set")||!setupWizard->done_button()||!setupWizard->mount_button()||!setupWizard->mount_button().IsEnabled())
                    throw std::runtime_error("wizard connection result, completion flag or Result controls are incorrect");
                if(std::wstring(setupWizard->review_block().Text()).find(testToken)!=std::wstring::npos||std::wstring(settings.Title()).find(testToken)!=std::wstring::npos||
                    std::wstring(setupWizard->title_block().Text()).find(testToken)!=std::wstring::npos||log.find(testToken)!=std::wstring::npos)
                    throw std::runtime_error("wizard exposed the server token in the review, title or log");
                if(std::wstring(setupWizard->review_block().Text()).find(ui::tr(L"CloudSync Server"))==std::wstring::npos||std::wstring(setupWizard->review_block().Text()).find(clientRoot.wstring())==std::wstring::npos)
                    throw std::runtime_error("wizard Result summary is incomplete");
                invoke(setupWizard->done_button());co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;
                if(setupWizard->active()||wizard_should_auto_open()||!workspace_configured())throw std::runtime_error("wizard Done did not close or auto-open was not suppressed after completion");
                // Re-running is still available and preselects the existing mode.
                invoke(findById(findById,settings.Content().as<DependencyObject>(),L"SetupWizardButton").try_as<Button>());
                for(int i=0;i<80&&(!setupWizard||!setupWizard->active()||setupWizard->mode_button(0).ActualWidth()<=0);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!setupWizard||!setupWizard->active()||!setupWizard->mode_chosen()||setupWizard->mode()!=setup_ui::Mode::Server)
                    throw std::runtime_error("wizard re-run did not open or preselect the configured mode");
                invoke(setupWizard->cancel_button());co_await winrt::resume_after(std::chrono::milliseconds(120));co_await ui;
                if(setupWizard->active()||load_setting(L"SetupWizardCompleted")!=L"1")throw std::runtime_error("wizard re-run Cancel did not keep the completion flag");
                if(testBusy||testIdle){
                    if(!child||!smoke||!profileId.starts_with(L"smoke-")||!fs::equivalent(clientState,activeState)||
                       !fs::equivalent(clientRoot,activeRoot)||activeCloud)throw std::runtime_error("Expected isolated ordinary client");
                    pause_for(0);
                    for(int i=0;i<200&&(!paused||!pause_action_enabled());++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                    if(!paused||!pause_action_enabled())throw std::runtime_error("Missing pause acknowledgement");
                    auto localProof=clientRoot/L"paused-reconnect.txt",remoteProof=serverRoot/L"paused-reconnect.txt";
                    if(fs::exists(localProof)||fs::exists(remoteProof))throw std::runtime_error("Unexpected pause fixture");
                    {std::ofstream out(localProof,std::ios::binary);out<<"queued";out.close();if(!out)throw std::runtime_error("Cannot write pause fixture");}
                    request(L"sync.request",37);
                    stop_agent(false);
                    for(int i=0;i<200&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                    if(child||fs::exists(remoteProof)||!fs::is_regular_file(clientState/L"pause.request"))throw std::runtime_error("Paused disconnect lost state");
                    launch();
                    for(int i=0;i<200&&(!paused||!pause_action_enabled());++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                    co_await winrt::resume_after(std::chrono::milliseconds(600));co_await ui;
                    {std::ifstream input(clientState/L"sync.request");int pending=0;input>>pending;
                    if(!child)throw std::runtime_error("Reconnected agent exited before pause verification");
                    if(!paused)throw std::runtime_error("Reconnected agent did not acknowledge persisted pause");
                    if(!pause_action_enabled())throw std::runtime_error("Resume disabled after paused reconnect");
                    if(pending!=37)throw std::runtime_error("Queued refresh changed during paused reconnect");
                    if(fs::exists(remoteProof))throw std::runtime_error("Paused reconnect published the local edit");}
                    smokeResumeErrorMask=0;smokeResumeErrorLines=0;smokeResumeDiagnosticArmed=true;
                    resume();
                    for(int i=0;i<300&&(paused||!fs::is_regular_file(remoteProof)||fs::exists(clientState/L"sync.request"));++i){
                        co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                    }
                    smokeResumeDiagnosticArmed=false;
                    {std::ifstream input(remoteProof,std::ios::binary);std::string proof;input>>proof;
                    const bool childAlive=bool(child),pausedAck=paused,queuedBytes=proof=="queued";
                    const bool syncMarker=fs::exists(clientState/L"sync.request"),pauseMarker=fs::exists(clientState/L"pause.request");
                    if(!childAlive||pausedAck||!queuedBytes||syncMarker||pauseMarker){
                        // Only fixed state labels and booleans from this synthetic
                        // smoke scope. Never include raw agent output, paths or tokens.
                        auto status=[&]()->char const*{
                            switch(panelStatusState){
                                case state_synced:return "synced";case state_syncing:return "syncing";
                                case state_error:return "error";case state_offline:return "offline";
                                case state_paused:return "paused";case state_permanent_error:return "permanent-error";
                                case state_conflict:return "conflict";default:return "unknown";
                            }
                        };
                        auto transition=pauseTransition==PauseTransition::Idle?"idle":
                            pauseTransition==PauseTransition::Pausing?"pausing":"resuming";
                        auto bit=[](bool v){return v?"1":"0";};
                        throw std::runtime_error(std::string("Resume failed to publish queued change")+
                            " child="+bit(childAlive)+" paused="+bit(pausedAck)+" queued_bytes="+bit(queuedBytes)+
                            " sync_marker="+bit(syncMarker)+" pause_marker="+bit(pauseMarker)+
                            " status="+status()+" transition="+transition+
                            " sync_error_lines="+std::to_string(smokeResumeErrorLines)+
                            " http_conflict="+bit((smokeResumeErrorMask&1u)!=0)+
                            " auth="+bit((smokeResumeErrorMask&2u)!=0)+
                            " owner="+bit((smokeResumeErrorMask&4u)!=0)+
                            " acl="+bit((smokeResumeErrorMask&8u)!=0)+
                            " share_lock="+bit((smokeResumeErrorMask&16u)!=0)+
                            " access_denied="+bit((smokeResumeErrorMask&32u)!=0)+
                            " transport="+bit((smokeResumeErrorMask&64u)!=0)+
                            " http_server="+bit((smokeResumeErrorMask&128u)!=0)+
                            " unclassified="+bit((smokeResumeErrorMask&256u)!=0));
                    }}
                    trace("smoke: paused reconnect kept pending refresh until verified resume");
                }
                if(child){stop_agent(false);for(int i=0;i<160&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}}
                if(child)throw std::runtime_error("wizard smoke synchronization agent did not stop");
                if(!testBusy&&!smokeServer.stop())throw std::runtime_error("Owned loopback server stop unconfirmed; fixture retained");
                if(testBusy||testIdle){
                    auto require_busy_witness=[&](){
                        if(!testBusy)return;
                        if(!smokeServer.process||!smokeServer.pid||GetProcessId(smokeServer.process)!=smokeServer.pid||WaitForSingleObject(smokeServer.process,0)!=WAIT_TIMEOUT)
                            throw std::runtime_error("Owned loopback busy witness unavailable");
                        if(retirement_preflight(L"smoke-unregistered")!=RetirementPreflight::busy)
                            throw std::runtime_error("Busy retirement check missed the live owned loopback server");
                    };
                    require_busy_witness();
                    if(testBusy)trace("smoke: owned loopback server held for busy retirement");
                    trace("smoke: verify active workspace before removal");
                    if(!smoke||smokeDirectory.empty()||!profileId.starts_with(L"smoke-")||
                       !registered_root().empty()||!fs::equivalent(clientRoot,fs::path(load_setting(L"Root")))||
                       !fs::equivalent(clientState,fs::path(load_setting(L"State")))||
                       query_workspace_retirement(profileId)!=WorkspaceRetireStatus::active)
                        throw std::runtime_error("Expected isolated active ordinary wizard workspace");
                    auto readProof=[](fs::path const& path){
                        auto size=fs::file_size(path);
                        if(!size||size>16*1024*1024)throw std::runtime_error("Unexpected retirement proof size");
                        std::string bytes(static_cast<size_t>(size),'\0');
                        std::ifstream input(path,std::ios::binary);
                        if(!input.read(bytes.data(),static_cast<std::streamsize>(size))||input.peek()!=std::char_traits<char>::eof())
                            throw std::runtime_error("Cannot read retirement proof");
                        return bytes;
                    };
                    auto indexFile=clientState/L"index.db";
                    auto indexBefore=readProof(indexFile);
                    auto alternate=tempRoot/L"replacement-root";
                    auto marker=clientState/L"stop.request";
                    if(!fs::create_directory(alternate)||fs::exists(marker))throw std::runtime_error("Unexpected reconnect fixture");
                    {std::ofstream proof(marker,std::ios::binary);proof<<"keep";if(!proof)throw std::runtime_error("Cannot create reconnect marker");}
                    auto markerBefore=readProof(marker);
                    root.Text(hstring(alternate.wstring()));state.Text(hstring(clientState.wstring()));
                    bool blocked=false;
                    try{launch();}catch(ReconnectBindingError const&){blocked=true;}
                    root.Text(hstring(clientRoot.wstring()));state.Text(hstring(clientState.wstring()));
                    if(!blocked||child||!fs::is_empty(alternate)||readProof(marker)!=markerBefore||
                       readProof(indexFile)!=indexBefore||!fs::equivalent(clientRoot,fs::path(load_setting(L"Root"))))
                        throw std::runtime_error("Unsafe replacement root was admitted or saved");
                    fs::remove(marker);
                    trace("smoke: reconnect rejected replacement before saving settings or clearing stop marker");
                    auto sentinel=clientRoot/L"retirement-unsynced.txt";
                    if(fs::exists(sentinel))throw std::runtime_error("Unexpected retirement fixture");
                    {std::ofstream out(sentinel,std::ios::binary);out<<"kept";if(!out)throw std::runtime_error("Cannot create retirement proof");}
                    navigation.SelectedIndex(1);
                    for(int i=0;i<120&&(workspaceRetireProbeBusy||workspaceRetireButton.Visibility()!=Visibility::Visible||
                        workspaceRetireButton.ActualWidth()<=0);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                    if(workspaceRetireProbeBusy||selected_workspace_id()!=profileId||!workspaceRetireButton.IsEnabled()||
                        workspaceRetireButton.Visibility()!=Visibility::Visible)throw std::runtime_error("Active workspace cannot open removal");
                    auto findNamed=[](auto&& self,DependencyObject const& node,std::wstring_view name)->Button{
                        if(auto b=node.try_as<Button>();b&&std::wstring_view(b.Name())==name)return b;
                        for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i){
                            auto match=self(self,VisualTreeHelper::GetChild(node,i),name);if(match)return match;
                        }
                        return nullptr;
                    };
                    const bool captureRemoval=retirement_capture_enabled();
                    for(int attempt=0;attempt<2;++attempt){
                        require_busy_witness();
                        trace(attempt?"smoke: confirm workspace removal":"smoke: cancel workspace removal");
                        invoke(workspaceRetireButton);
                        Button action{nullptr};
                        for(int i=0;i<100&&!action;++i){
                            co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                            if(smokeRetireDialog&&smokeRetireDialog.ActualWidth()>0)
                                action=findNamed(findNamed,smokeRetireDialog,attempt?L"PrimaryButton":L"CloseButton");
                        }
                        if(!action||!action.IsEnabled()||action.Visibility()!=Visibility::Visible)
                            throw std::runtime_error("Workspace removal dialog button absent");
                        if(captureRemoval){
                            co_await winrt::resume_after(std::chrono::milliseconds(450));co_await ui;
                            require_busy_witness();
                            if(!smokeRetireDialog||!action.IsEnabled())throw std::runtime_error("Removal dialog changed");
                            capture_retirement(settings,attempt?L"03-before-confirm":L"01-before-cancel");
                        }
                        invoke(action);
                        for(int i=0;i<300&&(smokeRetireDialog||workspaceRetireProbeBusy||workspaceRetireBusy);++i){
                            co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                        }
                        require_busy_witness();
                        bool retired=attempt&&testIdle;
                        // Ordered short-circuit smoke assertion: label the first
                        // failed existing check without any extra read or action.
                        const char* failed=readProof(sentinel)!="kept"?"sentinel_bytes":
                            readProof(indexFile)!=indexBefore?"index_bytes":
                            smokeRetireDialog?"dialog_open":
                            workspaceRetireProbeBusy?"probe_busy":
                            workspaceRetireBusy?"retire_busy":
                            workspaceRetirementUncertain?"uncertain":
                            workspaceRetiredConfirmed!=retired?"confirmed_state":
                            smokeRetireBusyObserved!=(attempt&&testBusy)?"preflight_busy_state":
                            profile_retirement_pending(profileId)?"pending_marker":
                            profile_retired_marker(profileId)!=retired?"retired_marker":
                            query_workspace_retirement(profileId)!=(retired?WorkspaceRetireStatus::retired:WorkspaceRetireStatus::active)?
                                "backend_state":nullptr;
                        if(failed)throw std::runtime_error(std::string("Workspace removal state or file preservation failed")+
                            " phase="+(attempt?"confirm":"cancel")+" mode="+(testIdle?"idle":"busy")+" first_failure="+failed);
                        if(captureRemoval){
                            co_await winrt::resume_after(std::chrono::milliseconds(450));co_await ui;
                            require_busy_witness();
                            capture_retirement(settings,!attempt?L"02-after-cancel":testBusy?L"04-busy-blocked":L"04-idle-retired");
                        }
                    }
                    // Stay inside the synthetic registry. Never open a second desktop.
                    std::wstring replacement;
                    try{replacement=reserve_replacement_workspace(profileId);}catch(...){}
                    if(testIdle){
                        if(replacement.empty()||replacement==profileId||workspace_label(replacement)!=profileId||
                           profile_retired_marker(replacement)||profile_retirement_pending(replacement)||
                           query_workspace_retirement(replacement)!=WorkspaceRetireStatus::unregistered||
                           query_workspace_retirement(profileId)!=WorkspaceRetireStatus::retired)
                            throw std::runtime_error("Workspace display name replacement failed");
                        bool duplicate=false;
                        try{reserve_replacement_workspace(profileId);duplicate=true;}catch(...){}
                        if(duplicate)throw std::runtime_error("Duplicate workspace name accepted");
                    }else if(!replacement.empty())throw std::runtime_error("Busy workspace name reused");
                    trace(testBusy?"smoke: busy workspace name retained":"smoke: name reused with separate identity");
                    trace(testBusy?"smoke: removal cancelled then blocked, files kept, index unchanged":"smoke: removal cancelled then retired, files kept, index unchanged");
                }
                if(testBusy){
                    if(!smokeServer.stop())throw std::runtime_error("Owned loopback server stop unconfirmed; fixture retained");
                    trace("smoke: owned busy witness terminal confirmed");
                }
                trace("wizard smoke: completed");
            }
            report("PASS: settings navigation, disconnect persistence, pending detach, notification activation, activity center, real layout, event rendering, WPS 365 panel, wizard layout, cookie hygiene, scope guard, Files-On-Demand option, FOD registration guard, conflict policy, taskbar overlay, compact tray panel, general setup wizard (all modes, first-run, validation, cancel/skip, wrap/complete, real local server connect, zh/en)");
            smokePassed=true;
        }catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));}
        catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
        quit();
    }
    enum class ChooserAction{open,review,create};
    struct ChooserState{
        std::atomic<bool> closed{false};
        bool busy=false;
        winrt::weak_ref<ListBox> list,pending;
        winrt::weak_ref<TextBox> name;
        winrt::weak_ref<Button> open,review,add;
        winrt::weak_ref<TextBlock> status;
    };
    static void refresh_chooser_actions(std::shared_ptr<ChooserState> const& state){
        auto list=state->list.get();auto pending=state->pending.get();auto name=state->name.get();
        auto item=pending?pending.SelectedItem().try_as<ListBoxItem>():ListBoxItem{nullptr};
        if(auto b=state->open.get())b.IsEnabled(!state->busy&&list&&list.SelectedItem()!=nullptr);
        if(auto b=state->review.get())b.IsEnabled(!state->busy&&item&&item.Tag()!=nullptr);
        if(auto b=state->add.get())b.IsEnabled(!state->busy&&name&&workspace_name_ui::valid_syntax(std::wstring(name.Text()))&&name.Text()!=L"default");
    }
    winrt::fire_and_forget perform_chooser_action(ChooserAction action,std::wstring id,std::shared_ptr<ChooserState> state){
        if(state->busy||state->closed.load()||quitting||!workspace_name_ui::valid_syntax(id))co_return;
        if(action==ChooserAction::create&&id==L"default")co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;state->busy=true;refresh_chooser_actions(state);
        bool done=false,restored=false;auto result=WorkspaceRetireStatus::unknown;
        co_await winrt::resume_background();
        try{
            result=query_workspace_retirement(id); if(state->closed.load())throw std::runtime_error("Workspace chooser closed");
            if(action==ChooserAction::create){
                if(result==WorkspaceRetireStatus::unregistered&&strictly_absent_workspace_name(id)){open_new_named_workspace(id);done=true;}
                else if(result==WorkspaceRetireStatus::retired){open_replacement_workspace(id);done=true;}
            }else if(action==ChooserAction::review){
                if(result==WorkspaceRetireStatus::retired_pending){open_pending_workspace_profile(id);done=true;}
                else if(result==WorkspaceRetireStatus::active)restored=review_interrupted_removal(id);
            }else if(result==WorkspaceRetireStatus::retired_pending){open_pending_workspace_profile(id);done=true;}
            else if(result==WorkspaceRetireStatus::active||result==WorkspaceRetireStatus::unregistered){open_profile(id);done=true;}
        }catch(...){}
        co_await ui;if(state->closed.load()||quitting)co_return;state->busy=false;
        if(restored){
            if(auto pending=state->pending.get()){
                auto items=pending.Items();
                for(uint32_t i=0;i<items.Size();++i){
                    auto item=items.GetAt(i).try_as<ListBoxItem>();
                    if(item&&item.Tag()&&std::wstring(unbox_value<hstring>(item.Tag()))==id){items.RemoveAt(i);break;}
                }
            }
            if(auto list=state->list.get()){
                ListBoxItem item;item.Content(box_value(hstring(workspace_label(id))));item.Tag(box_value(hstring(id)));item.MinHeight(44);list.Items().Append(item);
            }
            if(auto status=state->status.get())status.Text(hstring(ui::chinese()?L"已确认工作区未移除。自动启动已关闭，可手动打开。":L"Removal did not commit. Automatic startup is off. You can open the workspace manually."));
        }else if(auto status=state->status.get())if(!done){
            if(action==ChooserAction::create)status.Text(hstring(ui::chinese()?L"名称不可用或尚未确认注册状态，请选择不同名称。":L"Name unavailable or registration state unconfirmed; choose a different name."));
            else if(result==WorkspaceRetireStatus::retired)status.Text(hstring(ui::chinese()?L"该工作区已移除，不会重新打开。":L"This workspace was removed and will not reopen."));
            else status.Text(hstring(ui::chinese()?L"无法确认工作区操作；保持停用，不会自动连接。":L"Workspace action could not be confirmed; it stays inactive without automatic connection."));
        }
        refresh_chooser_actions(state);
    }
    static void clear_retired_settings(std::wstring const& id){
        workspace_cleanup::check(id!=L"default"&&workspace_name_ui::valid_syntax(id));
        RetirementGuard guard;
        workspace_cleanup::check(guard.acquire(id));
        // The old window may still be finishing its shutdown after removal.
        // Do not race any writes from that instance.
        struct ProfileInstance{
            HANDLE handle;
            ~ProfileInstance(){if(handle)CloseHandle(handle);}
        } instance{CreateMutexW(nullptr,FALSE,(L"Local\\CloudSync.Desktop.Profile."+id).c_str())};
        workspace_cleanup::check(instance.handle&&GetLastError()!=ERROR_ALREADY_EXISTS);
        workspace_reuse::Key profiles;
        workspace_cleanup::check(RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),
            0,KEY_READ,&profiles.handle)==ERROR_SUCCESS);
        workspace_cleanup::clear_settings(profiles.handle,id,[](std::wstring const& target){
            return query_workspace_retirement(target)==WorkspaceRetireStatus::retired?
                workspace_reuse::State::retired:workspace_reuse::State::unknown;
        });
    }
    winrt::fire_and_forget confirm_retired_settings(std::wstring id,Button action,TextBlock feedback,std::shared_ptr<ChooserState> chooser){
        if(chooser->busy||chooser->closed.load()||quitting||!action.IsEnabled())co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        chooser->busy=true;refresh_chooser_actions(chooser);action.IsEnabled(false);
        bool approved=false,completed=false;
        try{
            auto content=settings.Content().as<FrameworkElement>();ContentDialog dialog;
            dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
            dialog.Title(box_value(hstring(ui::chinese()?L"清除已移除工作区的设置？":L"Clear settings for this removed workspace?")));
            auto heading=workspace_label(id)+L"\nID: "+id+L"\n\n";
            dialog.Content(text(hstring(heading+(ui::chinese()?
                L"永久清除这份旧配置的连接参数、存储配置路径、向导和通知偏好。保留登录凭据、存储配置文件、本地与云端文件、索引和目录绑定。不会影响同名的新工作区。":
                L"Permanently clear this old profile’s connection settings, storage configuration path, setup and notification preferences. Credentials, storage configuration files, local and remote files, the index and folder bindings stay intact. New workspaces with the same name are unaffected."))));
            dialog.PrimaryButtonText(hstring(ui::chinese()?L"清除设置":L"Clear settings"));
            dialog.CloseButtonText(ui::htr(L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
            if(smokeCleanup)smokeRetireDialog=dialog;
            approved=co_await dialog.ShowAsync()==ContentDialogResult::Primary;
        }catch(...){}
        if(smokeCleanup)smokeRetireDialog=nullptr;
        if(approved&&!chooser->closed.load()&&!quitting){
            co_await winrt::resume_background();
            try{clear_retired_settings(id);completed=true;}catch(...){}
            co_await ui;
        }
        chooser->busy=false;
        if(chooser->closed.load()||quitting)co_return;
        action.IsEnabled(!completed);refresh_chooser_actions(chooser);
        if(completed){
            action.Visibility(Visibility::Collapsed);
            feedback.Text(hstring(ui::chinese()?L"已清除旧工作区设置。登录凭据和文件已保留。":L"Old settings cleared. Credentials and files were kept."));
        }else if(approved){
            feedback.Text(hstring(ui::chinese()?L"清理未完成。请确认原窗口已关闭且没有待处理的恢复任务，再重试。":L"Cleanup incomplete. Check that the old window is closed and no recovery is pending, then retry."));
        }else feedback.Text(hstring(ui::chinese()?L"已取消，设置未更改。":L"Cancelled. Settings were kept."));
    }
    winrt::fire_and_forget smoke_cleanup_chooser(Expander section,StackPanel retired,std::shared_ptr<ChooserState> chooser){
        auto lifetime=get_strong();winrt::apartment_context ui;
        bool passed=false;
        try{
            if(smokeDirectory.empty()||!smokeRetiredName.starts_with(L"smoke-")||!profileId.starts_with(L"ws-"))
                throw std::runtime_error("Cleanup test not isolated");
            using namespace Microsoft::UI::Xaml::Automation;
            auto invoke=[](Button const& control){
                auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(control);
                if(!peer)throw std::runtime_error("Missing control peer");
                peer.GetPattern(Peers::PatternInterface::Invoke).as<Provider::IInvokeProvider>().Invoke();
            };
            auto find=[](auto&& self,DependencyObject const& node,std::wstring_view name)->Button{
                if(auto b=node.try_as<Button>();b&&std::wstring_view(b.Name())==name)return b;
                for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i){
                    auto found=self(self,VisualTreeHelper::GetChild(node,i),name);if(found)return found;
                }
                return nullptr;
            };
            for(int i=0;i<100&&retired.Children().Size()<2;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            if(retired.Children().Size()!=2)throw std::runtime_error("Expected one retired profile");
            section.IsExpanded(true);
            auto action=retired.Children().GetAt(1).as<Button>();
            workspace_reuse::Key profiles;
            workspace_cleanup::check(RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,KEY_READ,&profiles.handle)==ERROR_SUCCESS);
            for(int attempt=0;attempt<2;++attempt){
                co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                if(!action.IsEnabled()||action.ActualWidth()<=0)throw std::runtime_error("Cleanup action unavailable");
                invoke(action);
                Button confirm{nullptr};
                for(int i=0;i<100&&!confirm;++i){
                    co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                    if(smokeRetireDialog&&smokeRetireDialog.ActualWidth()>0)
                        confirm=find(find,smokeRetireDialog,attempt?L"PrimaryButton":L"CloseButton");
                }
                if(!confirm||!confirm.IsEnabled())throw std::runtime_error("Missing cleanup confirmation");
                invoke(confirm);
                for(int i=0;i<200&&chooser->busy;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(chooser->busy||workspace_cleanup::has_settings(profiles.handle,smokeRetiredName)!=(attempt==0)||
                   !profile_retired_marker(smokeRetiredName)||workspace_label(profileId)!=smokeRetiredName||
                   load_setting(L"Server")!=L"replacement.invalid"||query_workspace_retirement(profileId)!=WorkspaceRetireStatus::unregistered||
                   query_workspace_retirement(smokeRetiredName)!=WorkspaceRetireStatus::retired||
                   !fs::is_regular_file(smokeDirectory/L"original-index"/L"fixture.json"))
                    throw std::runtime_error("Cleanup outcome or isolation failed");
            }
            trace("smoke: cancelled then cleared retired settings without changing replacement");
            passed=true;
        }catch(std::exception const& e){trace(std::string("cleanup smoke: ")+e.what());}
        catch(...){trace("cleanup smoke: UI error");}
        wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",path,32768);
        if(n&&n<32768){std::ofstream out(fs::path(path),std::ios::trunc);out<<(passed?"PASS: retired settings cleanup":"FAIL: retired settings cleanup")<<"\n";}
        smokePassed=passed;settings.Close();
    }
    winrt::fire_and_forget populate_workspace_chooser(ListBox list,ListBox pending,TextBlock status,Expander cleanup,
            StackPanel retired,TextBlock feedback,std::shared_ptr<ChooserState> chooser){
        auto lifetime=get_strong();winrt::apartment_context ui;std::vector<std::wstring> candidates,marked,removed;bool incomplete=false;
        co_await winrt::resume_background();
        try{
            workspace_reuse::Key profiles;
            auto canRead=RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,KEY_READ,&profiles.handle)==ERROR_SUCCESS;
            for(auto const& id:registered_profile_names_for_preflight()){
                try{
                    if(profile_retirement_pending(id))marked.push_back(id);
                    else if(!profile_retired_marker(id))candidates.push_back(id);
                    else if(canRead&&workspace_cleanup::has_settings(profiles.handle,id))removed.push_back(id);
                }
                catch(...){incomplete=true;}
            }
        }catch(...){incomplete=true;}
        co_await ui;if(quitting)co_return;
        for(auto const& id:candidates){ListBoxItem item;item.Content(box_value(hstring(workspace_label(id))));item.Tag(box_value(hstring(id)));item.MinHeight(44);list.Items().Append(item);}
        for(auto const& id:removed){
            auto caption=workspace_label(id);
            if(caption!=id)caption+=L" ["+id+L"]";
            auto action=button(hstring((ui::chinese()?L"清除设置 · ":L"Clear settings · ")+caption));
            Automation::AutomationProperties::SetAutomationId(action,hstring(L"ClearRemovedSettings-"+id));
            auto weakApp=get_weak();
            action.Click([weakApp,id,feedback,chooser](auto const& sender,auto&&){
                if(auto self=weakApp.get())self->confirm_retired_settings(id,sender.template as<Button>(),feedback,chooser);
            });
            retired.Children().Append(action);
        }
        if(!removed.empty())cleanup.Visibility(Visibility::Visible);
        // Normal names are displayed from local metadata only. Exact paired CLI
        // status is checked lazily on selection; a backend-only tombstone still
        // blocks open_profile and is routed to pending review, never ordinary startup.
        status.Text(hstring(incomplete?(ui::chinese()?L"部分工作区登记无法读取；已显示可读取的名称，打开前会核对状态。":L"Some workspace metadata was unreadable. Available names are shown; status is checked before opening."):(ui::chinese()?L"选择已保存工作区，打开时核对实际状态；或创建独立的新工作区。":L"Select a saved workspace; its actual status is checked on open, or create an independent new one.")));
        // Only durable pending markers need background status probes. Render
        // each result incrementally; ordinary profiles do not spawn CLI probes.
        for(auto const& id:marked){
            co_await winrt::resume_background();auto state=query_workspace_retirement(id);bool reviewable=state==WorkspaceRetireStatus::active&&guarded_pending_value(id);co_await ui;if(quitting)co_return;
            if(state==WorkspaceRetireStatus::retired_pending){
                ListBoxItem item;item.Content(box_value(hstring(workspace_label(id)+(ui::chinese()?L" · 仍有按需文件待处理":L" · remaining on-demand files pending"))));item.Tag(box_value(hstring(id)));item.MinHeight(44);pending.Items().Append(item);
             }else if(reviewable){
                ListBoxItem item;item.Content(box_value(hstring(workspace_label(id)+(ui::chinese()?L" · 复核未完成的移除（不连接）":L" · recheck interrupted removal without connecting"))));item.Tag(box_value(hstring(id)));item.MinHeight(44);pending.Items().Append(item);
            }else if(state!=WorkspaceRetireStatus::retired){
                ListBoxItem item;item.Content(box_value(hstring(workspace_label(id)+(ui::chinese()?L" · 移除状态待复核，不连接":L" · removal status unconfirmed; inactive"))));item.IsEnabled(false);item.MinHeight(44);pending.Items().Append(item);
            }
        }
    }
    void open_workspace_chooser(){
        settings=Window();settings.Title(hstring(ui::chinese()?L"CloudSync 工作区":L"CloudSync workspaces"));fit_settings(settings,620,560);auto chooser=std::make_shared<ChooserState>();auto weakApp=get_weak();settings.AppWindow().Closing([chooser](auto&&,auto const& e){if(chooser->busy)e.Cancel(true);});settings.Closed([weakApp,chooser](auto&&,auto&&){chooser->closed.store(true);if(auto self=weakApp.get())self->quitting=true;Application::Current().Exit();});
        auto body=StackPanel();body.Padding({24,20,24,20});body.Spacing(12);
        body.Children().Append(text(hstring(ui::chinese()?L"工作区":L"Workspaces"),24,true));
        auto status=raw_text(hstring(ui::chinese()?L"正在读取工作区状态…":L"Reading workspace status…"));status.TextWrapping(TextWrapping::Wrap);body.Children().Append(status);
        ListBox list;list.MaxHeight(180);Automation::AutomationProperties::SetAutomationId(list,L"WorkspaceChooserList");body.Children().Append(list);
        auto open=button(hstring(ui::chinese()?L"打开选中工作区":L"Open selected workspace"));Automation::AutomationProperties::SetAutomationId(open,L"WorkspaceChooserOpen");open.IsEnabled(false);
        chooser->list=winrt::make_weak(list);chooser->open=winrt::make_weak(open);chooser->status=winrt::make_weak(status);list.SelectionChanged([chooser](auto&&,auto&&){refresh_chooser_actions(chooser);});
        open.Click([weakApp,chooser](auto&&,auto&&){try{if(auto self=weakApp.get())if(auto list=chooser->list.get())if(auto item=list.SelectedItem().try_as<ListBoxItem>())self->perform_chooser_action(ChooserAction::open,std::wstring(unbox_value<hstring>(item.Tag())),chooser);}catch(...){}});body.Children().Append(open);
        body.Children().Append(text(hstring(ui::chinese()?L"待处理工作区（不连接）":L"Pending workspaces (not connected)"),16,true));
        ListBox pending;pending.MaxHeight(140);Automation::AutomationProperties::SetAutomationId(pending,L"WorkspaceChooserPendingList");body.Children().Append(pending);
        auto review=button(hstring(ui::chinese()?L"复核待处理工作区":L"Recheck pending workspace"));Automation::AutomationProperties::SetAutomationId(review,L"WorkspaceChooserPendingReview");review.IsEnabled(false);
        chooser->pending=winrt::make_weak(pending);chooser->review=winrt::make_weak(review);pending.SelectionChanged([chooser](auto&&,auto&&){refresh_chooser_actions(chooser);});
        review.Click([weakApp,chooser](auto&&,auto&&){try{if(auto self=weakApp.get())if(auto pending=chooser->pending.get())if(auto item=pending.SelectedItem().try_as<ListBoxItem>();item&&item.Tag())self->perform_chooser_action(ChooserAction::review,std::wstring(unbox_value<hstring>(item.Tag())),chooser);}catch(...){}});body.Children().Append(review);
        TextBox name;name.Header(box_value(ui::htr(L"Workspace name")));Automation::AutomationProperties::SetAutomationId(name,L"WorkspaceChooserNewName");body.Children().Append(name);
        auto add=button(hstring(ui::chinese()?L"创建新工作区":L"Create new workspace"));Automation::AutomationProperties::SetAutomationId(add,L"WorkspaceChooserCreate");add.IsEnabled(false);
        chooser->name=winrt::make_weak(name);chooser->add=winrt::make_weak(add);name.TextChanged([chooser](auto&&,auto&&){refresh_chooser_actions(chooser);});
        add.Click([weakApp,chooser](auto&&,auto&&){try{if(auto self=weakApp.get())if(auto name=chooser->name.get())self->perform_chooser_action(ChooserAction::create,std::wstring(name.Text()),chooser);}catch(...){}});body.Children().Append(add);
        Expander cleanup;cleanup.Header(box_value(hstring(ui::chinese()?L"已移除工作区的设置":L"Removed workspace settings")));
        cleanup.HorizontalAlignment(HorizontalAlignment::Stretch);cleanup.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        StackPanel retired;retired.Spacing(8);
        auto feedback=raw_text(hstring(ui::chinese()?L"仅列出仍有设置的已移除命名工作区。清除前会再次核对状态。":L"Only removed named workspaces with saved settings are listed. Status is checked before clearing."));
        feedback.TextWrapping(TextWrapping::Wrap);retired.Children().Append(feedback);
        cleanup.Content(retired);cleanup.Visibility(Visibility::Collapsed);body.Children().Append(cleanup);
        auto scroll=ScrollViewer();scroll.Content(body);settings.Content(scroll);settings.Activate();
        populate_workspace_chooser(list,pending,status,cleanup,retired,feedback,chooser);
        if(smokeCleanup)smoke_cleanup_chooser(cleanup,retired,chooser);
    }
    winrt::fire_and_forget finish_pending_keep_local(Button finish,Button back,TextBlock status){
        if(workspaceRetireBusy||workspaceRetireProbeBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto r=load_setting(L"Root"),s=load_setting(L"State"),config=load_setting(L"StorageConfig"),id=profileId;
        if(!registered_wps_recovery_ready(config)){status.Text(hstring(ui::chinese()?L"无法确认原 WPS 配置或绑定目录。可恢复原配置后再处理，或创建独立的新工作区；旧路径继续保留，不自动连接。":L"Original WPS configuration or bound folders cannot be verified. Recover the original configuration, or create an independent new workspace. Previous paths remain reserved; no automatic connection."));co_return;}
        auto dialog=recovery_result_dialog(ui::chinese()?L"此操作明确要求保留剩余文件，会下载在线文件正文，并需联网及足够磁盘空间；远端文件不删除。取消将继续保持待处理且不下载。":L"This explicitly keeps remaining files and downloads online-only file contents, requiring network access and disk space. No remote files are deleted. Cancel keeps the workspace pending without downloading.");
        dialog.PrimaryButtonText(hstring(ui::chinese()?L"确认下载并保留":L"Confirm download and keep"));dialog.CloseButtonText(ui::htr(L"Cancel"));
        workspaceRetireProbeBusy=true;finish.IsEnabled(false);try{if(co_await dialog.ShowAsync()!=ContentDialogResult::Primary){workspaceRetireProbeBusy=false;finish.IsEnabled(true);co_return;}}catch(...){workspaceRetireProbeBusy=false;finish.IsEnabled(true);co_return;}workspaceRetireProbeBusy=false;
        if(id!=profileId||r!=load_setting(L"Root")||s!=load_setting(L"State")||config!=load_setting(L"StorageConfig")||!registered_wps_recovery_ready(config)){status.Text(hstring(ui::chinese()?L"原配置或目录发生变化，未开始下载。请返回重新核对。":L"Original configuration or paths changed; no download started. Return and review again."));co_return;}
        RetirementGuard retirementGuard;if(!retirementGuard.acquire(id)){status.Text(hstring(ui::chinese()?L"工作区正忙。":L"Workspace busy."));co_return;}
        std::wstring reference;try{auto c=read_storage_json(fs::path(config));auto refs=storage_map(c,L"credentials");if(refs.size()!=1||!refs.contains(L"cookie")||!managed_storage_secret(refs.at(L"cookie")))co_return;reference=refs.at(L"cookie");save_setting(L"Autostart",L"0");save_setting(L"WorkspaceRetirementPendingV1",L"1");if(!flush_direct_setup_settings()){status.Text(hstring(ui::chinese()?L"无法保存待处理记录，未开始下载。":L"Could not persist pending intent; no download started."));co_return;}}catch(...){status.Text(hstring(ui::chinese()?L"原配置或待处理记录无法确认，未开始下载。":L"Original configuration or pending intent could not be verified; no download started."));co_return;}
        workspaceRetireBusy=true;finish.IsEnabled(false);back.IsEnabled(false);status.Text(hstring(ui::chinese()?L"正在处理剩余文件，请等待自然结束。":L"Processing remaining files; wait for natural completion."));
        bool terminal=true,confirmed=false;auto finalState=WorkspaceRetireStatus::unknown;
        co_await winrt::resume_background();
        auto ipcQuiesce=desktop_ipc::quiesce_for_retirement();try{if(ipcQuiesce==desktop_ipc::retirement_quiesce_result::ready&&query_workspace_retirement(id)==WorkspaceRetireStatus::retired_pending&&query_workspace_capability(L"workspace_finish_retired_keep_local_v1")){
            auto response=retirement_command(L"workspace-finish-retired-keep-local --profile "+quote(id)+L" --root "+quote(r)+L" --state "+quote(s)+L" --storage "+quote(config),true,reference,retirementGuard.handle);terminal=response.terminal;
            if(terminal){finalState=query_workspace_retirement(id);try{auto out=Windows::Data::Json::JsonObject::Parse(to_hstring(response.output));confirmed=out.Size()==5&&out.GetNamedNumber(L"schema")==1&&std::wstring(out.GetNamedString(L"profile"))==id&&out.GetNamedString(L"status")==L"retired"&&out.GetNamedBoolean(L"local_files_preserved")&&!out.GetNamedBoolean(L"remote_mutations")&&finalState==WorkspaceRetireStatus::retired;}catch(...){}}
        }}catch(...){}
        co_await ui;
        workspaceRetireBusy=!terminal;back.IsEnabled(terminal);if(ipcQuiesce!=desktop_ipc::retirement_quiesce_result::ready){status.Text(hstring(ui::chinese()?L"未开始下载或完成移除：本地通信未确认停止。工作区保持待处理。":L"No download or finish started: desktop IPC is not confirmed stopped. Workspace remains pending."));co_return;}
        if(confirmed||finalState==WorkspaceRetireStatus::retired){
            try{save_setting(L"Autostart",L"0");save_setting(L"WorkspaceRetiredV1",L"1");RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementPendingV1");RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"WorkspaceRetirementRecoveryV1");flush_direct_setup_settings();}catch(...){}
            status.Text(hstring(confirmed?(ui::chinese()?L"剩余文件保留并完成移除，远端未修改。":L"Remaining files kept and removal completed; remote unchanged."):(ui::chinese()?L"已确认完成移除，详细结果未确认。请检查本地文件。":L"Removal completed; detailed result unconfirmed. Inspect local files.")));
        }else status.Text(hstring(ui::chinese()?L"未确认完成，工作区继续停用。不自动重试；请确认原配置和剩余文件。":L"Completion unconfirmed; workspace stays inactive. No automatic retry. Review original configuration and remaining files."));
    }
    winrt::fire_and_forget load_pending_recovery_action(Button finish,TextBlock status){
        auto lifetime=get_strong();winrt::apartment_context ui;auto id=profileId;workspaceRetireProbeBusy=true;
        co_await winrt::resume_background();bool available=query_workspace_retirement(id)==WorkspaceRetireStatus::retired_pending&&query_workspace_capability(L"workspace_finish_retired_keep_local_v1");co_await ui;
        workspaceRetireProbeBusy=false;if(id!=profileId||quitting)co_return;
        if(available&&registered_wps_recovery_ready(load_setting(L"StorageConfig"))){finish.Visibility(Visibility::Visible);finish.IsEnabled(true);}
        else status.Text(hstring(ui::chinese()?L"剩余按需文件仍保留。原配置或完成能力无法确认；不会下载或重新连接。":L"Remaining on-demand files are preserved. Original configuration or finish capability is unconfirmed; no download or reconnect."));
    }
    void open_pending_recovery_window(){
        settings=Window();settings.Title(hstring(pending_window_title()));fit_settings(settings,580,460);
        settings.AppWindow().Closing([this](auto&&,auto const& e){if(workspaceRetireBusy||workspaceRetireProbeBusy||desktop_ipc::retirement_waiting())e.Cancel(true);});settings.Closed([this](auto&&,auto&&){quitting=true;if(!workspaceRetireBusy)Application::Current().Exit();});
        auto body=StackPanel();body.Padding({24,20,24,20});body.Spacing(12);
        body.Children().Append(text(hstring(ui::chinese()?L"剩余按需文件待处理":L"Remaining on-demand files pending"),22,true));
        body.Children().Append(text(hstring(ui::chinese()?L"同步已停止，不会自动重新连接。未下载的在线文件和不能核实的本地文件仍在原作用域。此前移动数量如果未保存在本次结果中，须查看原目录和恢复目录，不能假定已删除或释放空间。":L"Synchronization is stopped and cannot reconnect automatically. Online-only and unverified local files remain in the original scope. If previous move counts were not confirmed in this result, inspect the original and recovery folders; do not assume deletion or freed space.")));
        auto status=raw_text(hstring(ui::chinese()?L"正在核对待处理状态…":L"Checking pending status…"));Automation::AutomationProperties::SetAutomationId(status,L"PendingWorkspaceStatus");body.Children().Append(status);
        auto finish=button(hstring(ui::chinese()?L"保留剩余文件并完成移除":L"Keep remaining files and finish removal"));Automation::AutomationProperties::SetAutomationId(finish,L"PendingWorkspaceKeepLocalFinish");finish.IsEnabled(false);finish.Visibility(Visibility::Collapsed);
        auto back=button(hstring(ui::chinese()?L"返回工作区选择器":L"Back to workspace chooser"));Automation::AutomationProperties::SetAutomationId(back,L"PendingWorkspaceBack");
        auto weakApp=get_weak();auto weakFinish=winrt::make_weak(finish),weakBack=winrt::make_weak(back);auto weakStatus=winrt::make_weak(status);finish.Click([weakApp,weakFinish,weakBack,weakStatus](auto&&,auto&&){if(auto self=weakApp.get())if(auto f=weakFinish.get())if(auto b=weakBack.get())if(auto s=weakStatus.get())self->finish_pending_keep_local(f,b,s);});
        back.Click([weakApp,weakStatus](auto&&,auto&&){if(auto self=weakApp.get()){if(self->workspaceRetireBusy||self->workspaceRetireProbeBusy||desktop_ipc::retirement_waiting()){if(auto s=weakStatus.get())s.Text(hstring(ui::chinese()?L"请等待本地通信自然结束，未启动其他操作。":L"Wait for natural desktop IPC exit; no further action started."));return;}try{open_workspace_chooser_process();self->settings.Close();}catch(...){if(auto s=weakStatus.get())s.Text(hstring(ui::chinese()?L"无法打开选择器，请关闭后重试。":L"Cannot open chooser; close and try again."));}}});
        body.Children().Append(finish);body.Children().Append(back);auto scroll=ScrollViewer();scroll.Content(body);settings.Content(scroll);settings.Activate();load_pending_recovery_action(finish,status);
    }
    void OnLaunched(LaunchActivatedEventArgs const&){
      try{
        trace("OnLaunched: initialize resources");
        UnhandledException([](auto&&,UnhandledExceptionEventArgs const& e){trace("Unhandled XAML: "+to_string(e.Message()));});
        Resources().MergedDictionaries().Append(XamlControlsResources());trace("OnLaunched: resources ready");
        if(smokeRetryNoticeOnly){
            // No settings/panel/tray/periodic update or companion CLI startup.
            // Build only a real test-owned WinUI window and the actual WizardUi.
            smoke=!smokeDirectory.empty();
            if(!smoke||!profileId.starts_with(L"smoke-"))throw std::runtime_error("retry notice smoke admission missing");
            settings=Window();settings.Title(L"CloudSync retry notice fixture");fit_settings(settings,620,650);
            settings.Content(Grid());settings.Closed([](auto&&,auto&&){Application::Current().Exit();});
            settings.Activate();smoke_retry_notice_only();return;
        }
        if(workspacePendingRecoveryRequested){open_pending_recovery_window();return;}if(workspaceChooserRequested){open_workspace_chooser();return;}
        if(managedLocalSetupRequested||profile_is_managed_manual(profileId)){open_managed_window();return;}
        require_known_profile_mode();
        smoke=!smokeDirectory.empty();
        bool pauseRestartRequested=false;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        auto command=std::wstring(GetCommandLineW());
        bool firstUseDirectSelection=command.find(L"--first-use-direct-selection-test")!=std::wstring::npos;
        bool firstUseTest=firstUseDirectSelection||command.find(L"--first-use-local-test")!=std::wstring::npos;
        bool managedLocalFixture=command.find(L"--first-use-managed-local-native-test")!=std::wstring::npos;
        bool ordinaryLocalFixture=command.find(L"--first-use-ordinary-local-fixture-test")!=std::wstring::npos;
        bool ordinaryPreviewTest=command.find(L"--first-use-ordinary-preview-test")!=std::wstring::npos;
        bool webdavCaStorageTest=command.find(L"--first-use-webdav-ca-storage-test")!=std::wstring::npos;
        bool firstUseSftp=command.find(L"--first-use-sftp-capabilities-test")!=std::wstring::npos;
        bool firstUseFtpsFailure=command.find(L"--first-use-ftps-ca-failure-test")!=std::wstring::npos;
        bool firstUseFtps=firstUseFtpsFailure||command.find(L"--first-use-ftps-ca-test")!=std::wstring::npos;
        bool firstUseFailure=firstUseFtpsFailure||command.find(L"--first-use-failure-test")!=std::wstring::npos;
        bool firstUseResume=command.find(L"--first-use-resume-test")!=std::wstring::npos;
        bool firstUseWps=command.find(L"--first-use-wps-loopback-test")!=std::wstring::npos;
        bool firstUseWpsDiagnostic=command.find(L"--first-use-wps-diagnostic-test")!=std::wstring::npos;
        bool firstUseRetained=command.find(L"--first-use-webdav-retained-test")!=std::wstring::npos;
        bool firstUseCapability=command.find(L"--first-use-webdav-capability-test")!=std::wstring::npos;
        bool firstUseWebdav=firstUseRetained||firstUseCapability||command.find(L"--first-use-webdav-ui-test")!=std::wstring::npos;
        bool firstUsePause=command.find(L"--first-use-pause-test")!=std::wstring::npos;
        pauseRestartRequested=command.find(L"--first-use-pause-restart-test")!=std::wstring::npos;
        smoke=smoke||firstUseTest||firstUseFailure||firstUseResume||firstUseWps||firstUseWpsDiagnostic||firstUsePause||firstUseWebdav||firstUseFtps||firstUseSftp||ordinaryPreviewTest||ordinaryLocalFixture||managedLocalFixture||managedLauncherTestRequested||webdavCaStorageTest||pauseRestartRequested;
#endif
        capacity.state=L"disconnected";
        build_panel();trace("panel built");build_settings();trace("settings built");create_tray();trace("tray ready");update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
        timer=settings.DispatcherQueue().CreateTimer();timer.Interval(std::chrono::milliseconds(250));timer.Tick([this](auto&&,auto&&){poll();});timer.Start();nextUpdateCheck=unix_time()+10;
        if(freshWorkspaceSetupRequested){
            try{
                auto layout=workspace_fresh_layout::qualify(freshWorkspaceRoot,freshWorkspaceIndex);if(!layout)throw std::runtime_error("Fresh folders changed");
                check_workspace_disjoint_for_profile(layout->root,layout->index,profileId,true);
                root.Text(hstring(layout->root));state.Text(hstring(layout->index));storageMode.SelectedIndex(3);storageConfig.Text(L"");
                open_setup_wizard(false,true);return;
            }catch(...){show_settings(1);settings_message(ui::chinese()?L"新目录或旧工作区保留状态发生变化。未开始同步，请重新选择独立目录。":L"New folders or retained workspace metadata changed. Synchronization did not start; choose independent folders again.",2);return;}
        }
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        if(managedLauncherTestRequested){show_settings(1);managed_product_launcher_test();return;}
        if(managedLocalFixture){show_settings(0);first_use_managed_local_native_test();return;}
        if(ordinaryLocalFixture){show_settings(0);first_use_ordinary_local_fixture_test();return;}
        if(ordinaryPreviewTest){show_settings(0);first_use_ordinary_preview_test();return;}
        if(webdavCaStorageTest){show_settings(0);first_use_webdav_ca_storage_test();return;}
        if(firstUseTest||firstUseFailure||firstUseResume||firstUseWps||firstUseWpsDiagnostic||firstUsePause||firstUseWebdav||firstUseFtps||firstUseSftp){show_settings(0);first_use_local_test(firstUseFailure,firstUseResume,firstUseWps,firstUseWpsDiagnostic,firstUsePause,firstUseWebdav,firstUseRetained,firstUseCapability,firstUseFtps,firstUseSftp,firstUseDirectSelection);return;}
        if(pauseRestartRequested){fs::path local,index,remote;if(!pause_restart_fixture(local,index,remote)){first_use_pause_restart_test();return;}}
#endif
        // Retry-notice-only is handled before ordinary startup.
        if(!smokeDirectory.empty()&&smokeRetiredName.empty()&&!pauseRestartRequested){trace("smoke: activate settings");show_settings(0);trace("smoke: settings active");smoke_test();return;}
        auto directStartup=review_unfinished_direct_startup();
        if(directStartup!=DirectPendingStartup::Legacy){
            show_settings(1);
            if(directStartup==DirectPendingStartup::ConfirmedCleaned){
                settings_message(ui::chinese()?L"首轮同步已确认，上次待办标记已清除。请在准备好时手动连接。":
                    L"The first sync was confirmed and the old setup marker was cleared. Connect manually when ready.",1);
            }else if(directStartup==DirectPendingStartup::ConfirmedNeedsReview){
                settings_message(ui::chinese()?L"首轮同步已确认，但本次无法清除该待办标记。请复核后重试，未自动连接。":
                    L"The first sync was confirmed, but its setup marker could not be cleared. Review and retry; no connection was started.",2);
            }else{
                settings_message(ui::chinese()?L"上次直接存储设置尚未确认。不自动连接，请打开设置向导核对后重试。":
                    L"Direct storage setup is not confirmed. Open the Setup wizard to review and retry; no connection was started.",2);
            }
            return;
        }
        // A retained WPS registration with missing storage is not an ordinary
        // first run. Show a persistent recovery entry before any setup wizard
        // or automatic connection, and attempt the modal only after activation.
        if(stale_wps_registered_configuration()){
            // Show the fixed, keyboard-accessible recovery banner. User chooses once;
            // no startup ContentDialog race or automatic action.
            trace_startup_gate(StartupGateTrace::WpsRecovery);
            show_settings(1);
            return;
        }
        if(wizard_should_auto_open()){
            trace_startup_gate(StartupGateTrace::FirstWizard);
            trace("wizard: first run");open_setup_wizard();
            if(!smokeRetiredName.empty())smoke_test();
            return;
        }
        if(!smokeRetiredName.empty()){trace("smoke: replacement did not open wizard");quit();return;}
        if(!shellMountPath.empty()){
            auto point=next_free_drive_letter();if(!point.empty())mountPoint.Text(hstring(point));
            show_settings(0);trace("shell: mount requested");safe([this]{mount_drive();});return;
        }
        if(shellOpenRequested){show_settings(0);trace("shell: settings requested");return;}
        // An explicitly skipped or still unfinished setup must never silently
        // connect merely because the first attempt persisted its form fields.
        if(load_setting(L"SetupWizardCompleted").empty()&&!load_setting(L"SetupWizardPendingWps").empty()){trace_startup_gate(StartupGateTrace::PendingWps);show_settings(1);return;}
        if(load_setting(L"ManualDisconnectV1")==L"1"){trace_startup_gate(StartupGateTrace::ManualDisconnect);if(!workspaceBackgroundRequested)show_settings(0);if(!historySelection.empty())show_history(historySelection);return;}
        bool wpsAuto=false;
        if(mode()==3){std::error_code ec;wpsAuto=fs::is_regular_file(fs::path(std::wstring(storageConfig.Text())),ec)&&!ec;}
        if(!root.Text().empty()&&((mode()==0&&!server.Text().empty()&&token.Password().size()>=16)||(mode()==1&&!storageConfig.Text().empty())||(mode()==2&&!storageConfig.Text().empty()&&!repositoryPassword.Password().empty())||(mode()==3&&wpsAuto))){trace_startup_gate(StartupGateTrace::AutomaticConnect);safe([this]{launch();},true);}
        else{trace_startup_gate(StartupGateTrace::NoConfiguredWorkspace);show_settings(1);}
        if(child&&std::wstring(GetCommandLineW()).find(L"--background")==std::wstring::npos)show_panel();
        if(!trayAdded&&!settingsVisible)show_settings();
        if(!historySelection.empty())show_history(historySelection);
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        if(pauseRestartRequested){first_use_pause_restart_test();return;}
#endif
      }catch(hresult_error const& e){trace("OnLaunched HRESULT: "+to_string(e.message()));throw;}
      catch(std::exception const& e){trace(std::string("OnLaunched error: ")+e.what());throw;}
    }
};
// Keep the test namespace alive through application shutdown. Only clean up
// objects created by this invocation, even if initialization fails partway.
struct SmokeIsolation {
    bool ownsKey=false,ownsDirectory=false;
    void initialize(){
        auto id=L"smoke-"+lower_copy(storage_id());
        baseSettings=L"Software\\CloudSyncDesktop-"+id;
        startupKey=baseSettings+L"\\Run";
        choose_profile(id);
        auto create=[](std::wstring const& path){
            HKEY key{};DWORD disposition{};
            if(RegCreateKeyExW(HKEY_CURRENT_USER,path.c_str(),0,nullptr,REG_OPTION_VOLATILE,KEY_READ|KEY_WRITE,nullptr,&key,&disposition)!=ERROR_SUCCESS)
                throw std::runtime_error("Cannot isolate smoke registry");
            RegCloseKey(key);
            if(disposition!=REG_CREATED_NEW_KEY)throw std::runtime_error("Smoke registry already exists");
        };
        create(baseSettings);ownsKey=true;
        create(baseSettings+L"\\Profiles");
        create(settingsPath);
        create(baseSettings+L"\\MountOwners");
        create(startupKey);
        smokeDirectory=fs::absolute(fs::temp_directory_path()/(L"cloudsync-"+id));
        if(!fs::create_directory(smokeDirectory))throw std::runtime_error("Smoke directory already exists");
        ownsDirectory=true;
        if(!SetEnvironmentVariableW(L"LOCALAPPDATA",smokeDirectory.c_str()))
            throw std::runtime_error("Cannot isolate smoke storage");
    }
    // Simulate a previous run's completed retirement in the private smoke
    // namespace. This exercises real CLI status reads, never retirement itself.
    void seed_retired_workspace(){
        if(!ownsDirectory||!ownsKey||!profileId.starts_with(L"smoke-"))throw std::runtime_error("Smoke isolation missing");
        auto records=smokeDirectory/L"CloudSync"/L"Workspaces";
        auto oldRoot=smokeDirectory/L"original",oldState=smokeDirectory/L"original-index";
        if(!fs::create_directories(records)||!fs::create_directory(oldRoot)||!fs::create_directory(oldState))
            throw std::runtime_error("Cannot create synthetic retired workspace");
        std::ofstream(records/L"registry.lock",std::ios::binary).close();
        std::ofstream record(records/(profileId+L".json"),std::ios::binary);
        record<<"{\"profile\":\""<<json_escape_utf8(profileId)<<"\",\"root\":\""<<json_escape_utf8(oldRoot.wstring())
              <<"\",\"state\":\""<<json_escape_utf8(oldState.wstring())
              <<"\",\"mode\":\"wps\",\"cloud\":false,\"root_id\":\"fixture-root\",\"state_id\":\"fixture-index\",\"retired\":true}";
        record.close();if(!record)throw std::runtime_error("Cannot persist retired fixture");
        save_setting(L"WorkspaceRetiredV1",L"1");save_setting(L"Autostart",L"1");
        save_setting(L"SetupWizardCompleted",L"1");save_setting(L"Mode",L"3");
        save_setting(L"Root",oldRoot.wstring());save_setting(L"State",oldState.wstring());
        save_setting(L"StorageConfig",(oldState/L"fixture.json").wstring());
        smokeRetiredName=profileId;
        choose_profile(reserve_replacement_workspace(smokeRetiredName));
        if(smokeCleanup){
            std::ofstream(oldState/L"fixture.json")<<"{}";
            save_setting(L"Server",L"replacement.invalid");
        }
        trace("smoke: seeded retired workspace and reserved independent replacement");
    }
    ~SmokeIsolation(){
        if(ownsKey)RegDeleteTreeW(HKEY_CURRENT_USER,baseSettings.c_str());
        if(ownsDirectory&&!smokeRetainDirectory.load()){std::error_code ec;fs::remove_all(smokeDirectory,ec);}
    }
};
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
    machine_install_admission::lease machineAdmission;
    auto machineState=machineAdmission.acquire(machine_install_admission::role::desktop);
    if(machineState!=machine_install_admission::outcome::portable&&machineState!=machine_install_admission::outcome::admitted){
        machineAdmission.release();machine_install_admission::explain(machineState);return 79;
    }
    SmokeIsolation isolation;bool smoke=false;
    try{
        winrt::init_apartment(winrt::apartment_type::single_threaded);
        int argc=0;auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);if(!argv)return 1;
        std::vector<std::wstring> args;for(int i=1;i<argc;++i)args.emplace_back(argv[i]);LocalFree(argv);
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
        // Before production profile loading, trace, shell actions or global registry handling.
        if(!isolated_first_use::authorize(args))return 78;
#endif
        auto has=[&](std::wstring const& v){return std::find(args.begin(),args.end(),v)!=args.end();};
        auto value=[&](std::wstring const& v){auto i=std::find(args.begin(),args.end(),v);return i!=args.end()&&++i!=args.end()?*i:std::wstring{};};
        // Validate before profile access, shell dispatch, single-instance forwarding
        // or any other switch. A diagnostic must never launch the normal UI.
        const bool spaceProbe=has(L"--wps-probe-space"); const bool probe=spaceProbe||has(L"--wps-probe-folder");
        const bool statusTest=has(L"--wps-test-status");
        const bool readonly=has(L"--wps-readonly-test");
        if(probe||statusTest||readonly){
            if(args.size()<3||args[0]!=L"--profile"||args[1].starts_with(L"--")||!workspace_name_ui::valid_syntax(args[1]))return 64;
            if(probe){
#ifndef CLOUDSYNC_DEBUG_WPS_PROBE
                return 64;
#else
                if(args.size()!=5||args[2]!=(spaceProbe?L"--wps-probe-space":L"--wps-probe-folder"))return 64;
                auto const& folder=args[3];auto const& mode=args[4];
                if(!folder.starts_with(L"CloudSync-")||folder.size()>80||
                   folder.find_first_not_of(L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")!=std::wstring::npos||
                   (mode!=L"check"&&mode!=L"write-direct"&&mode!=L"write-rapid"&&mode!=L"sync-pair"&&mode!=L"sync-large"&&mode!=L"sync-revision"&&mode!=L"sync-placeholder"))return 64;
                if(spaceProbe||mode.starts_with(L"sync-")){
                    constexpr std::wstring_view prefix=L"CloudSync-Acceptance-";
                    if(!folder.starts_with(prefix)||folder.size()!=prefix.size()+32||
                       folder.find_first_not_of(L"0123456789abcdefABCDEF",prefix.size())!=std::wstring::npos)return 64;
                }
#endif
            }else if(statusTest){
                constexpr std::wstring_view prefix=L"cloudsync-connection-test-";
                if(args.size()!=4||args[2]!=L"--wps-test-status"||args[3].size()!=prefix.size()+16+4||
                   !args[3].starts_with(prefix)||!args[3].ends_with(L".txt")||
                   args[3].substr(prefix.size(),16).find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)return 64;
            }else if(args.size()!=3||args[2]!=L"--wps-readonly-test")return 64;
        }
        if(std::any_of(args.begin(),args.end(),[](auto const& arg){return arg.starts_with(cs_notice::activation_switch);})){
            // Notification activation is a short-lived relay, before any
            // profile choice, instance forwarding or automatic connection.
            if(!cs_notice::is_activation_launch(args))return 1;
            try{
                check_hresult(MddBootstrapInitialize2(0x00010008,L"",PACKAGE_VERSION{},0x0010));
                struct Runtime{~Runtime(){MddBootstrapShutdown();}} runtime;
                return cs_notice::handle_activation_launch()?0:1;
            }catch(...){return 1;}
        }
        smokeRetryNoticeOnly=has(L"--smoke-wizard-retry-notice");
        smoke=has(L"--smoke-test")||smokeRetryNoticeOnly;
        if(smoke){
            if(args.size()!=1)return 64;
            isolation.initialize();
            wchar_t census[16]{};
            auto length=GetEnvironmentVariableW(L"CS_EXPECT_RETIRE_CENSUS",census,16);
            if(smokeRetryNoticeOnly){
                if(length||smokeDirectory.empty()||!profileId.starts_with(L"smoke-"))return 64;
                // No profile loading, retirement query, global presence mutex,
                // shell forwarding, ordinary agent, tray or network setup.
                // Requires only ordinary Desktop and the standard WinApp runtime.
                try{
                    check_hresult(MddBootstrapInitialize2(0x00010008,L"",PACKAGE_VERSION{},0x0010));
                    struct Runtime{~Runtime(){MddBootstrapShutdown();}} runtime;
                    Application::Start([](auto&&){make<App>();});
                    return smokePassed?0:1;
                }catch(...){trace("retry notice smoke: startup failed");return 1;}
            }
            smokeCleanup=length==7&&std::wstring_view(census)==L"cleanup";
            if(smokeCleanup||(length==5&&std::wstring_view(census)==L"reuse")){
                try{isolation.seed_retired_workspace();}catch(...){trace("smoke: replacement fixture failed");return 1;}
            }
        }
        workspaceChooserRequested=smokeCleanup||has(L"--workspace-chooser");workspaceBackgroundRequested=has(L"--background");workspacePendingRecoveryRequested=has(L"--workspace-retired-recovery");if(workspacePendingRecoveryRequested&&(args.size()!=3||args[0]!=L"--profile"||!workspace_name_ui::valid_syntax(args[1])||args[2]!=L"--workspace-retired-recovery"))return 1;
        newWorkspaceNameRequested=has(L"--fresh-workspace-name");if(newWorkspaceNameRequested&&(args.size()!=3||args[0]!=L"--profile"||args[1]==L"default"||!workspace_name_ui::valid_syntax(args[1])||args[2]!=L"--fresh-workspace-name"))return 1;
        freshWorkspaceSetupRequested=has(L"--fresh-workspace-root")||has(L"--fresh-workspace-index");
        if(freshWorkspaceSetupRequested&&(args.size()!=6||args[0]!=L"--profile"||args[1]==L"default"||!workspace_name_ui::valid_syntax(args[1])||args[2]!=L"--fresh-workspace-root"||args[4]!=L"--fresh-workspace-index"))return 1;
        shellMountPath=value(L"--shell-mount");shellPinPath=value(L"--shell-pin");shellOpenRequested=has(L"--shell-open");
        auto shellUnmountPoint=value(L"--shell-unmount");
        if(has(L"--shutdown")){EnumWindows([](HWND h,LPARAM)->BOOL{wchar_t cls[128]{};if(GetClassNameW(h,cls,128)&&wcscmp(cls,L"CloudSync.NotificationHost")==0)PostMessageW(h,WM_APP+44,0,0);return TRUE;},0);return 0;}
        if(has(L"--cleanup-storage-secrets")){
            auto registryValue=[&](wchar_t const* name){
                wchar_t buffer[32768]{};DWORD bytes=sizeof(buffer);
                if(RegGetValueW(HKEY_CURRENT_USER,baseSettings.c_str(),name,RRF_RT_REG_SZ,nullptr,buffer,&bytes)!=ERROR_SUCCESS)return std::wstring{};
                return std::wstring(buffer);
            };
            auto registeredMode=registryValue(L"RegisteredMode"),registeredRoot=registryValue(L"RegisteredRoot");
            auto registeredStorage=registryValue(L"RegisteredEndpoint"),registeredState=registryValue(L"RegisteredState");
            if(registeredState.empty())registeredState=registryValue(L"State");
            std::error_code storageEc;bool storagePresent=!registeredStorage.empty()&&fs::is_regular_file(fs::path(registeredStorage),storageEc)&&!storageEc;
            if(registeredMode==L"3"&&!registeredRoot.empty()&&!registeredState.empty()&&storagePresent){
                // The uninstaller calls prepare-uninstall first; if a WPS
                // Files-On-Demand registration is still present, detach it
                // through the agent while the DPAPI cookie and binaries exist.
                try{run_agent(L"wps-detach --root "+quote(registeredRoot)+L" --state "+quote(registeredState)+L" --storage "+quote(registeredStorage),L"",registeredStorage);}catch(...){}
            }
            auto cleanup=[&](std::wstring const& keyPath){
                HKEY key{};
                if(RegOpenKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,KEY_READ|KEY_SET_VALUE,&key)!=ERROR_SUCCESS)return;
                for(DWORD index=0;;){
                    wchar_t name[1024]{};DWORD length=1024;
                    auto result=RegEnumValueW(key,index,name,&length,nullptr,nullptr,nullptr,nullptr);
                    if(result==ERROR_NO_MORE_ITEMS)break;
                    if(result==ERROR_SUCCESS&&managed_storage_secret(name)){
                        if(RegDeleteValueW(key,name)==ERROR_SUCCESS)continue;
                    }
                    ++index;
                }
                RegCloseKey(key);
            };
            cleanup(baseSettings);
            HKEY profiles{};
            if(RegOpenKeyExW(HKEY_CURRENT_USER,(baseSettings+L"\\Profiles").c_str(),0,KEY_READ,&profiles)==ERROR_SUCCESS){
                for(DWORD index=0;;++index){
                    wchar_t name[256]{};DWORD length=256;auto result=RegEnumKeyExW(profiles,index,name,&length,nullptr,nullptr,nullptr,nullptr);
                    if(result==ERROR_NO_MORE_ITEMS)break;
                    if(result==ERROR_SUCCESS)cleanup(baseSettings+L"\\Profiles\\"+name);
                }
                RegCloseKey(profiles);
            }
            return 0;
        }
        if(has(L"--all-profiles")||has(L"--restart-profiles")){
            bool restartProfiles=has(L"--restart-profiles");
            for(auto const& id:profile_ids())if(!profile_is_managed_manual(id)&&(restartProfiles||profile_autostart(id))){try{open_profile(id,true);}catch(...){/* One uncertain workspace must not start or prevent unrelated profiles. */}}
            return 0;
        }
        auto id=value(L"--profile");
        if(newWorkspaceNameRequested&&(!strictly_absent_workspace_name(id)||query_workspace_retirement(id)!=WorkspaceRetireStatus::unregistered))return 1;
        if(freshWorkspaceSetupRequested){
            if(!strictly_absent_workspace_name(id)||query_workspace_retirement(id)!=WorkspaceRetireStatus::unregistered)return 1;
            auto layout=workspace_fresh_layout::qualify(args[3],args[5]);if(!layout)return 1;freshWorkspaceRoot=layout->root;freshWorkspaceIndex=layout->index;
        }
        if(!id.empty())choose_profile(id);
        if(probe||statusTest||readonly){
            auto name=readonly?std::wstring{}:args[3];
            try{
                auto config=load_setting(L"StorageConfig");
                if(config.empty()&&load_setting(L"SetupWizardCompleted").empty()){
                    auto raw=load_setting(L"SetupWizardPendingWps");
                    if(!raw.empty())config=std::wstring(StorageJson::Parse(hstring(raw)).GetNamedString(L"config"));
                }
                auto path=fs::path(config);
                if(config.empty()||path.extension()!=L".json"||!fs::is_regular_file(path)||
                   !fs::equivalent(path.parent_path(),managed_storage_directory()))return 65;
                if(read_storage_json(path).GetNamedString(L"backend")!=L"wps")return 65;
#ifdef CLOUDSYNC_DEBUG_WPS_PROBE
                if(probe){
                    auto report=[](std::string const& text){
                        DWORD written{};
                        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),text.data(),static_cast<DWORD>(text.size()),&written,nullptr);
                    };
                    try{
                        const bool placeholder=args[4]==L"sync-placeholder";
                        // This debug-only invocation exits immediately after the child. Do not
                        // let an inherited opt-in alter an ordinary pair or revision probe.
                        if(!SetEnvironmentVariableW(L"CS_OWNED_WPS_PAIR_FOD",placeholder?L"verify-placeholder-detach-v1":nullptr)
                            &&(placeholder||GetLastError()!=ERROR_ENVVAR_NOT_FOUND))return 66;
                        auto output=run_agent(std::wstring(spaceProbe?L"wps-probe-folder --personal-space --storage ":L"wps-probe-folder --storage ")+quote(config)+L" --folder "+quote(name)+L" --mode "+(placeholder?std::wstring(L"sync-pair"):args[4]),L"",config);
                        auto verified=[&](std::string_view expected){
                            std::istringstream stream(output);std::string line;
                            while(std::getline(stream,line)){
                                if(!line.empty()&&line.back()=='\r')line.pop_back();
                                if(line==expected)return true;
                            }
                            return false;
                        };
                        if(placeholder){
                            if(!verified("WPS OVERLAPPING RANGES VERIFIED")||!verified("WPS PLACEHOLDER DETACH VERIFIED")||
                               !verified("WPS STANDALONE AND REPEAT DETACH VERIFIED")||!verified("WPS PAIR VERIFIED"))return 66;
                            report("sync-placeholder verified");return 0;
                        }
                        if(args[4]==L"check"&&verified("WPS PROBE EMPTY"))report("empty");
                        else if(args[4]==L"sync-revision"&&verified("WPS REVISION VERIFIED"))report("sync-revision verified");
                        else if(args[4]==L"sync-pair"&&verified("WPS PAIR VERIFIED"))report("sync-pair verified");
                        else if(args[4]==L"sync-large"&&verified("WPS LARGE MULTIPART DOWNLOAD CLEANUP VERIFIED"))report("sync-large verified");
                        else if(args[4].starts_with(L"write-")&&verified("WPS CONNECTION TEST TRANSFER rapid-hit"))report("rapid-hit verified");
                        else if(args[4].starts_with(L"write-")&&verified("WPS CONNECTION TEST TRANSFER raw-put"))report("raw-put verified");
                        else return 66;
                        return 0;
                    }catch(std::exception const& e){
                        std::string line=e.what();
                        if(args[4]==L"sync-pair"||args[4]==L"sync-large"||args[4]==L"sync-revision"||args[4]==L"sync-placeholder"){
                            auto pos=line.find("stage=pair-");
                            if(pos!=std::string::npos){
                                auto stage=line.substr(pos+6,48);
                                stage.resize(std::min(stage.size(),stage.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-")));
                                report(stage);
                                return 68;
                            }
                        }
                        for(auto label:{"scope","setup","listing","folder-create","folder-missing","not-empty","upload-or-commit","pre-upload","committed-listing-identity","committed-listing","committed-metadata","readback","predelete-recheck","delete-ack","cleanup-listing"}){
                            if(line.find(std::string("stage=")+label)!=std::string::npos){report(label);break;}
                        }
                        return 68;
                    }
                }
#endif
                if(readonly){
                    run_agent(L"storage-test --storage "+quote(config)+L" --saved-card-mode wps",L"",config);
                    return 0;
                }
                auto result=run_agent(L"wps-test-status --storage "+quote(config)+L" --name "+quote(name),L"",config);
                while(!result.empty()&&(result.back()=='\r'||result.back()=='\n'))result.pop_back();
                if(result=="WPS test status absent")return 0;
                if(result=="WPS test status present")return 10;
                if(result=="WPS test status conflict")return 11;
                return 66;
            }catch(...){return 67;}
        }
        managedLocalSetupRequested=has(L"--managed-local-setup");
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        managedProductTestRequested=has(L"--first-use-managed-product-test");managedLauncherTestRequested=has(L"--first-use-managed-launcher-test");if(managedProductTestRequested)managedLocalSetupRequested=true;
#endif
        if(profile_is_managed_manual(profileId)&&has(L"--background"))return 0;
        auto language=load_setting(L"UiLanguage");
        wchar_t forcedLanguage[32]{};auto forcedLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_LANGUAGE",forcedLanguage,32);
        if(forcedLength&&forcedLength<32&&forcedLanguage[0])language=forcedLanguage;
        ui::set_language(language.empty()?ui::system_language_code():language);
        if(!shellUnmountPoint.empty()){
            try{run_agent(L"unmount "+quote(shellUnmountPoint)+L" --json");return 0;}
            catch(std::exception const& e){auto message=ui::tr(L"Could not unmount the Cloud drive: ")+widen_text(e.what());MessageBoxW(nullptr,message.c_str(),L"CloudSync",MB_ICONERROR);return 1;}
        }
        if(!shellPinPath.empty()){
            SHELLEXECUTEINFOW info{sizeof(info)};info.fMask=SEE_MASK_INVOKEIDLIST|SEE_MASK_FLAG_NO_UI;info.lpVerb=L"pintohome";info.lpFile=shellPinPath.c_str();info.nShow=SW_SHOWNORMAL;
            if(!ShellExecuteExW(&info)){MessageBoxW(nullptr,ui::tr(L"Windows could not pin this folder to Quick Access. Try again from File Explorer.").c_str(),L"CloudSync",MB_ICONERROR);return 1;}
            return 0;
        }
        for(auto const& action:{L"--shell-exclude",L"--shell-include",L"--shell-history"}){
            auto path=value(action);if(path.empty())continue;
            if(wcscmp(action,L"--shell-history")==0){auto selection=lookup_shell_selection(path);if(selection.mode!=L"restic"&&selection.mode!=L"wps")throw std::runtime_error("File history is available in Restic and WPS 365 workspaces");choose_profile(selection.profile);historySelection=path;}
            else{
                const bool include=wcscmp(action,L"--shell-include")==0;
                try{
                    auto result=run_agent(L"shell-exclude --report-refresh --path "+quote(path)+(include?L" --include":L""));
                    auto report=Windows::Data::Json::JsonObject::Parse(to_hstring(result));
                    using Windows::Data::Json::JsonValueType;
                    if(report.Size()!=4||report.GetNamedNumber(L"schema")!=1||!report.GetNamedBoolean(L"rule_committed"))
                        throw std::runtime_error("Exclusion report unavailable");
                    auto effective=report.GetNamedValue(L"effective_excluded").ValueType();
                    if(effective!=JsonValueType::Boolean&&effective!=JsonValueType::Null)throw std::runtime_error("Exclusion report unavailable");
                    auto message=std::wstring(ui::chinese()?L"手工排除规则已保存。":L"Manual exclusion rule saved.");
                    if(effective==JsonValueType::Null)message+=ui::chinese()?L"尚无法确认当前有效排除状态，请先复核。":L" Effective exclusion is not confirmed; review before another edit.";
                    else if(include&&report.GetNamedBoolean(L"effective_excluded"))message+=L" "+ui::tr(L"The file is still excluded by a custom or parent-directory rule.");
                    else if(!include&&!report.GetNamedBoolean(L"effective_excluded"))message+=ui::chinese()?L"当前仍未核实有效排除，请复核。":L" The file is not currently reported excluded; review the effective rule.";
                    if(!report.GetNamedBoolean(L"refresh_requested"))
                        message+=ui::chinese()?L"更新尚未请求，请在工作区准备好时手动同步，不需重复修改排除规则。":L" Refresh is pending. Request synchronization from the workspace when ready; do not repeat the rule edit.";
                    else message+=ui::chinese()?L"已请求同步更新，未确认同步完成。":L" Refresh requested; synchronization is not confirmed.";
                    MessageBoxW(nullptr,message.c_str(),L"CloudSync",MB_ICONINFORMATION);
                }catch(...){
                    // A report/transport failure can follow a committed rule.
                    // Never retry the modifying CLI command or expose its raw error.
                    MessageBoxW(nullptr,ui::chinese()?L"无法确认排除规则操作结果，请先复核当前规则；不要直接重复修改。":L" Could not confirm the exclusion edit result. Review the current rules before another edit.",L"CloudSync",MB_ICONWARNING);return 1;
                }
                return 0;
            }
        }
    }catch(hresult_error const& e){MessageBoxW(nullptr,e.message().c_str(),L"CloudSync",MB_ICONERROR);return 1;}
    catch(std::exception const& e){MessageBoxA(nullptr,e.what(),"CloudSync",MB_ICONERROR);return 1;}
    // Explicit shell actions above use their own path/registry binding; do not
    // reinterpret a normal profile into a different synchronizer on startup.
#ifndef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
    if(workspacePendingRecoveryRequested){
        try{if(workspaceBackgroundRequested||workspaceChooserRequested||query_workspace_retirement(profileId)!=WorkspaceRetireStatus::retired_pending)return 1;}catch(...){return 1;}
    }else if(!workspaceChooserRequested){
        try{
            auto state=query_workspace_retirement(profileId);
            if(profile_retired_marker(profileId)||profile_retirement_pending(profileId)||state==WorkspaceRetireStatus::retired||state==WorkspaceRetireStatus::retired_pending){if(workspaceBackgroundRequested)return 0;workspaceChooserRequested=true;}
            else if(state==WorkspaceRetireStatus::unknown){trace("startup: paired retirement status unknown");if(smoke)return 1;MessageBoxW(nullptr,ui::chinese()?L"无法确认工作区退役状态，请确认配套 CLI。":L"Cannot confirm workspace retirement status with the paired CLI.",L"CloudSync",MB_ICONWARNING);return 1;}
        }catch(...){return 1;}
    }
#endif
    if(!workspaceChooserRequested&&!workspacePendingRecoveryRequested&&!managedLocalSetupRequested&&!profile_is_managed_manual(profileId)&&!read_checked_profile_mode()){
        auto message=unsupported_profile_mode_message();
        MessageBoxW(nullptr,message.c_str(),L"CloudSync",MB_ICONERROR);
        return 1;
    }
    HANDLE presence=CreateMutexW(nullptr,FALSE,L"Local\\CloudSync.Desktop");
    auto mutexName=smokeCleanup?L"Local\\CloudSync.Desktop.SmokeChooser."+profileId:workspaceChooserRequested?std::wstring(L"Local\\CloudSync.Desktop.WorkspaceChooser"):workspacePendingRecoveryRequested?L"Local\\CloudSync.Desktop.PendingRecovery."+profileId:L"Local\\CloudSync.Desktop.Profile."+profileId;HANDLE instance=CreateMutexW(nullptr,TRUE,mutexName.c_str());
    if(!instance){if(presence)CloseHandle(presence);return 1;}
    if(GetLastError()==ERROR_ALREADY_EXISTS){
        if(workspacePendingRecoveryRequested){auto title=pending_window_title();if(auto window=FindWindowW(nullptr,title.c_str())){ShowWindow(window,SW_RESTORE);SetForegroundWindow(window);}}else if(workspaceChooserRequested){auto window=FindWindowW(nullptr,L"CloudSync 工作区");if(!window)window=FindWindowW(nullptr,L"CloudSync workspaces");if(window){ShowWindow(window,SW_RESTORE);SetForegroundWindow(window);}}
        else if(managedLocalSetupRequested||profile_is_managed_manual(profileId)){if(auto window=FindWindowW(nullptr,managed_window_title().c_str())){ShowWindow(window,SW_RESTORE);SetForegroundWindow(window);}}
        else if(auto h=FindWindowW(L"CloudSync.NotificationHost",profile_title().c_str())){
            if(!historySelection.empty()){COPYDATASTRUCT data{0x43534831,static_cast<DWORD>((historySelection.size()+1)*sizeof(wchar_t)),historySelection.data()};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
            else if(!shellMountPath.empty()){COPYDATASTRUCT data{0x43534832,static_cast<DWORD>((shellMountPath.size()+1)*sizeof(wchar_t)),shellMountPath.data()};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
            else if(shellOpenRequested){COPYDATASTRUCT data{0x43534834,0,nullptr};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
            else PostMessageW(h,WM_APP+43,0,0);
        }CloseHandle(instance);if(presence)CloseHandle(presence);return smoke?1:0;
    }
    if((freshWorkspaceSetupRequested||newWorkspaceNameRequested)&&(!strictly_absent_workspace_name(profileId)||query_workspace_retirement(profileId)!=WorkspaceRetireStatus::unregistered)){CloseHandle(instance);if(presence)CloseHandle(presence);MessageBoxW(nullptr,ui::chinese()?L"新工作区名称已变化，未开始设置。请选择其他名称。":L"The new workspace name changed; setup did not start. Choose a different name.",L"CloudSync",MB_ICONWARNING);return 1;}
    int result=0;
    try{
        trace("main: initialize apartment");
        PACKAGE_VERSION minVersion{};
        check_hresult(MddBootstrapInitialize2(0x00010008,L"",minVersion,0x0010));
        trace("main: runtime initialized");Application::Start([](auto&&){trace("main: application start");make<App>();});trace("main: application stopped");
        MddBootstrapShutdown();
    }catch(hresult_error const& e){trace("main HRESULT: "+to_string(e.message()));if(!smoke)MessageBoxW(nullptr,e.message().c_str(),L"CloudSync Desktop",MB_ICONERROR);result=1;}
    catch(std::exception const& e){trace(std::string("main error: ")+e.what());if(!smoke)MessageBoxA(nullptr,e.what(),"CloudSync Desktop",MB_ICONERROR);result=1;}
    ReleaseMutex(instance);CloseHandle(instance);if(presence)CloseHandle(presence);return smoke&&!smokePassed?1:result;
}
