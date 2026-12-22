#include <windows.h>
#include <dwmapi.h>
#include <set>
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
    try{
        wchar_t p[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRACE",p,32768);
        if(n&&n<32768){std::ofstream out(fs::path(p),std::ios::app);out<<stage<<"\n";out.flush();}
    }catch(...){}
}
constexpr wchar_t baseSettings[]=L"Software\\CloudSync\\Desktop";
std::wstring profileId=L"default",settingsPath=baseSettings,historySelection;
std::wstring shellMountPath,shellPinPath;
bool shellOpenRequested=false;
const wchar_t* settingsKey=settingsPath.c_str();
std::wstring profile_key(std::wstring const& id){return id==L"default"?std::wstring(baseSettings):std::wstring(baseSettings)+L"\\Profiles\\"+id;}
void choose_profile(std::wstring const& id){
    if(id.empty()||id.size()>64||id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")!=std::wstring::npos)throw std::runtime_error("Invalid workspace profile");
    profileId=id;settingsPath=profile_key(id);settingsKey=settingsPath.c_str();
}
std::wstring profile_title(){return profileId==L"default"?L"CloudSync":L"CloudSync "+profileId;}
std::vector<std::wstring> profile_ids(){
    std::vector<std::wstring> ids{L"default"};HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,(std::wstring(baseSettings)+L"\\Profiles").c_str(),0,KEY_READ,&key)==ERROR_SUCCESS){
        for(DWORD i=0;;++i){wchar_t b[256]{};DWORD n=256;auto r=RegEnumKeyExW(key,i,b,&n,nullptr,nullptr,nullptr,nullptr);if(r==ERROR_NO_MORE_ITEMS)break;if(r!=ERROR_SUCCESS){RegCloseKey(key);throw std::runtime_error("Cannot enumerate profiles");}
            std::wstring id(b,n);if(!id.empty()&&id.size()<=64&&id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")==std::wstring::npos)ids.push_back(id);}
        RegCloseKey(key);
    }return ids;
}
bool profile_autostart(std::wstring const& id){
    wchar_t b[8]{};DWORD bytes=sizeof b;return RegGetValueW(HKEY_CURRENT_USER,profile_key(id).c_str(),L"Autostart",RRF_RT_REG_SZ,nullptr,b,&bytes)==ERROR_SUCCESS&&wcscmp(b,L"1")==0;
}
void open_profile(std::wstring const& id,bool background=false){
    auto exe=executable_dir()/L"CloudSyncDesktop.exe";auto args=L"--profile "+quote(id)+(background?L" --background":L"");
    if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",exe.c_str(),args.c_str(),nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("Cannot open workspace profile");
}
std::wstring load_setting(wchar_t const* name,std::wstring fallback={}){
    DWORD bytes=0;
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,name,RRF_RT_REG_SZ,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||bytes>131072)return fallback;
    std::vector<wchar_t> b(bytes/sizeof(wchar_t)+1);
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,name,RRF_RT_REG_SZ,nullptr,b.data(),&bytes)!=ERROR_SUCCESS)return fallback;
    return std::wstring(b.data());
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
std::vector<wchar_t> child_environment(std::wstring const& token,std::wstring const& password={},std::wstring const& storage={},std::wstring const& wpsStorage={}){
    auto credentials=storage_environment(storage);
    LPWCH block=GetEnvironmentStringsW();if(!block)throw std::runtime_error("cannot read environment");
    std::vector<std::wstring> entries;
    for(auto p=block;*p;p+=wcslen(p)+1){std::wstring s(p);if(!s.starts_with(L"=")&&(_wcsnicmp(s.c_str(),L"CLOUDSYNC_TOKEN=",16)==0||_wcsnicmp(s.c_str(),L"RESTIC_PASSWORD=",16)==0||_wcsnicmp(s.c_str(),L"CLOUDSYNC_DESKTOP_PROFILE=",26)==0||_wcsnicmp(s.c_str(),L"CLOUDSYNC_WPS_STORAGE=",23)==0))continue;entries.push_back(std::move(s));}
    FreeEnvironmentStringsW(block);
    for(auto& [name,value]:credentials){
        auto prefix=name+L"=";
        std::erase_if(entries,[&](auto const& item){return _wcsnicmp(item.c_str(),prefix.c_str(),prefix.size())==0;});
        entries.push_back(prefix+value);SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
    }
    entries.push_back(L"CLOUDSYNC_TOKEN="+token);entries.push_back(L"RESTIC_PASSWORD="+password);entries.push_back(L"CLOUDSYNC_DESKTOP_PROFILE="+profileId);
    if(!wpsStorage.empty()){entries.push_back(L"CLOUDSYNC_WPS_STORAGE="+wpsStorage);entries.push_back(L"CLOUDSYNC_WPS_THUMBNAIL_POLICY=cloud_first");}
    std::sort(entries.begin(),entries.end(),[](auto const& a,auto const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    std::vector<wchar_t> out;for(auto const& s:entries){out.insert(out.end(),s.begin(),s.end());out.push_back(0);}out.push_back(0);
    for(auto& entry:entries)SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));
    return out;
}
std::string run_agent(std::wstring arguments,std::wstring password={},std::wstring const& storage={}){
    auto exe=executable_dir()/L"cloudsync.exe";auto cmd=quote(exe.wstring())+L" "+arguments;
    auto env=child_environment(L"",password,storage);SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE reader=nullptr,writer=nullptr;
    if(!CreatePipe(&reader,&writer,&sa,0))throw std::runtime_error("Cannot create command output pipe");SetHandleInformation(reader,HANDLE_FLAG_INHERIT,0);
    STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;
    PROCESS_INFORMATION pi{};
    BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),exe.parent_path().c_str(),&si,&pi);
    SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));CloseHandle(writer);if(!ok){CloseHandle(reader);throw std::runtime_error("Cannot start CloudSync command");}
    CloseHandle(pi.hThread);std::string out;char b[8192];DWORD n=0;bool truncated=false;while(ReadFile(reader,b,sizeof b,&n,nullptr)&&n){if(out.size()+n<=16*1024*1024)out.append(b,n);else truncated=true;}
    CloseHandle(reader);WaitForSingleObject(pi.hProcess,INFINITE);DWORD code=1;GetExitCodeProcess(pi.hProcess,&code);CloseHandle(pi.hProcess);
    if(code)throw std::runtime_error(out.empty()?"CloudSync command failed":out);if(truncated)throw std::runtime_error("Command result exceeds the display limit");return out;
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
    try{number=std::stoul(value,&end);}catch(...){fail();}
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
std::wstring cloud_files_state(bool enabled,bool available){
    if(enabled&&available)return ui::tr(L"On — online-only files may hydrate when opened; files created or edited locally remain ordinary files unless WPS sync marks them as placeholders.");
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
#include "wps_setup.h"
std::vector<std::pair<std::wstring,std::wstring>> storage_environment(std::wstring const& path){
    std::vector<std::pair<std::wstring,std::wstring>> result;
    if(path.empty())return result;
    auto credentials=storage_map(read_storage_json(fs::path(path)),L"credentials");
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
    int width=std::min(MulDiv(widthDip,dpi,96),availableWidth),height=std::min(MulDiv(heightDip,dpi,96),availableHeight);
    auto aw=w.AppWindow();
    if(auto p=aw.Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>()){
        p.PreferredMinimumWidth(box_value(std::min(MulDiv(700,dpi,96),availableWidth)).as<Windows::Foundation::IReference<int32_t>>());
        p.PreferredMinimumHeight(box_value(std::min(MulDiv(480,dpi,96),availableHeight)).as<Windows::Foundation::IReference<int32_t>>());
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
    constexpr wchar_t run[]=L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    HKEY key{};if(RegCreateKeyExW(HKEY_CURRENT_USER,run,0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)!=ERROR_SUCCESS)throw std::runtime_error("cannot update Windows startup");
    LONG result=ERROR_SUCCESS;
    if(enabled){auto value=quote((executable_dir()/L"CloudSyncDesktop.exe").wstring())+L" --all-profiles --background";result=RegSetValueExW(key,L"CloudSync",0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)));}
    else {result=RegDeleteValueW(key,L"CloudSync");if(result==ERROR_FILE_NOT_FOUND)result=ERROR_SUCCESS;}
    RegCloseKey(key);if(result!=ERROR_SUCCESS)throw std::runtime_error("cannot update Windows startup");
}
constexpr int state_icon_count=5;
constexpr int state_synced=0,state_syncing=1,state_error=2,state_offline=3,state_paused=4;
bool state_inside_circle(double x,double y,double cx,double cy,double r){double dx=x-cx,dy=y-cy;return dx*dx+dy*dy<=r*r;}
bool state_inside_round_rect(double x,double y,double x0,double y0,double x1,double y1,double r){
    if(x<x0||x>x1||y<y0||y>y1)return false;
    double cx=std::clamp(x,x0+r,x1-r),cy=std::clamp(y,y0+r,y1-r);
    return (x-cx)*(x-cx)+(y-cy)*(y-cy)<=r*r;
}
bool state_inside_cloud(double x,double y){
    return state_inside_circle(x,y,0.30,0.59,0.16)||state_inside_circle(x,y,0.49,0.42,0.20)||
        state_inside_circle(x,y,0.67,0.58,0.17)||state_inside_round_rect(x,y,0.20,0.52,0.73,0.76,0.11);
}
double state_segment_distance(double px,double py,double ax,double ay,double bx,double by){
    double vx=bx-ax,vy=by-ay,len=vx*vx+vy*vy;double t=len>0?std::clamp(((px-ax)*vx+(py-ay)*vy)/len,0.0,1.0):0;
    double dx=px-(ax+vx*t),dy=py-(ay+vy*t);return std::sqrt(dx*dx+dy*dy);
}
bool state_inside_triangle(double px,double py,double ax,double ay,double bx,double by,double cx,double cy){
    auto edge=[](double x,double y,double ax,double ay,double bx,double by){return (x-ax)*(by-ay)-(y-ay)*(bx-ax);};
    double d1=edge(px,py,ax,ay,bx,by),d2=edge(px,py,bx,by,cx,cy),d3=edge(px,py,cx,cy,ax,ay);
    bool neg=d1<0||d2<0||d3<0,pos=d1>0||d2>0||d3>0;return !(neg&&pos);
}
bool state_icon_glyph(int state,double x,double y){
    // (x,y) are normalized around the badge centre.
    if(state==state_synced)return state_segment_distance(x,y,-0.42,0.03,-0.11,0.34)<=0.23||state_segment_distance(x,y,-0.11,0.34,0.47,-0.34)<=0.23;
    if(state==state_paused)return (x>=-0.40&&x<=-0.11&&y>=-0.45&&y<=0.45)||(x>=0.11&&x<=0.40&&y>=-0.45&&y<=0.45);
    if(state==state_error)return (std::fabs(x)<=0.15&&y>=-0.54&&y<=0.10)||state_inside_circle(x,y,0,0.42,0.12);
    if(state==state_offline)return state_segment_distance(x,y,-0.48,0.48,0.48,-0.48)<=0.20;
    if(state==state_syncing){
        double ang=std::atan2(y,x)*180.0/3.14159265358979323846;if(ang<0)ang+=360.0;double rad=std::sqrt(x*x+y*y);
        auto arc=[&](double a0,double a1){return std::fabs(rad-0.58)<=0.14&&ang>=a0&&ang<=a1;};
        if(arc(198,326)||arc(18,146))return true;
        auto arrow=[&](double deg){
            double a=deg*3.14159265358979323846/180.0,tx=-std::sin(a),ty=std::cos(a),rx=std::cos(a),ry=std::sin(a);
            double bx=0.58*rx,by=0.58*ry,base=0.26,tip=0.68;
            return state_inside_triangle(x,y,bx+rx*base-0.02*tx,by+ry*base-0.02*ty,bx-rx*base-0.02*tx,by-ry*base-0.02*ty,bx+tx*tip,by+ty*tip);
        };
        return arrow(326)||arrow(146);
    }
    return false;
}
HICON make_state_icon(int state,int dim,bool overlay=false){
    if(dim<8||dim>64||state<0||state>=state_icon_count)return nullptr;
    BITMAPV5HEADER h{};h.bV5Size=sizeof(h);h.bV5Width=dim;h.bV5Height=-dim;h.bV5Planes=1;h.bV5BitCount=32;h.bV5Compression=BI_BITFIELDS;
    h.bV5RedMask=0x00ff0000;h.bV5GreenMask=0x0000ff00;h.bV5BlueMask=0x000000ff;h.bV5AlphaMask=0xff000000;
    void* raw=nullptr;auto bitmap=CreateDIBSection(nullptr,reinterpret_cast<BITMAPINFO*>(&h),DIB_RGB_COLORS,&raw,nullptr,0);
    if(!bitmap)return nullptr;
    auto* pixels=static_cast<uint32_t*>(raw);
    const double cx=overlay?0.5:0.735,cy=overlay?0.5:0.735,ring=overlay?0.49:0.335,fill=overlay?0.44:0.292;
    const double cloud_top[3]={102,196,255},cloud_bottom[3]={14,101,192};
    const double offline_top[3]={166,174,184},offline_bottom[3]={98,106,118};
    const double badge_top[5][3]={{52,190,108},{48,150,246},{238,92,72},{156,164,174},{250,190,60}};
    const double badge_bottom[5][3]={{12,116,62},{10,92,188},{186,36,28},{94,102,114},{198,120,12}};
    constexpr int samples=6;
    for(int y=0;y<dim;++y)for(int x=0;x<dim;++x){
        double alpha=0,red=0,green=0,blue=0;
        for(int sy=0;sy<samples;++sy)for(int sx=0;sx<samples;++sx){
            double px=(x+(sx+.5)/samples)/dim,py=(y+(sy+.5)/samples)/dim;
            bool has=false;double r=0,g=0,b=0;
            if(overlay){
                if(state_inside_circle(px,py,cx,cy,ring)){has=true;r=g=b=255;}
                if(state_inside_circle(px,py,cx,cy,fill)){
                    double t=std::clamp((py-(cy-fill))/(2*fill),0.0,1.0);has=true;
                    r=badge_top[state][0]+(badge_bottom[state][0]-badge_top[state][0])*t;
                    g=badge_top[state][1]+(badge_bottom[state][1]-badge_top[state][1])*t;
                    b=badge_top[state][2]+(badge_bottom[state][2]-badge_top[state][2])*t;
                }
                if(state_inside_circle(px,py,cx,cy,fill)&&state_icon_glyph(state,(px-cx)/fill,(py-cy)/fill)){has=true;r=g=b=255;}
            }else{
                if(state_inside_cloud(px,py)){
                    double t=std::clamp((py-0.28)/0.48,0.0,1.0);has=true;
                    auto top=state==state_offline?offline_top:cloud_top;auto bottom=state==state_offline?offline_bottom:cloud_bottom;
                    r=top[0]+(bottom[0]-top[0])*t;g=top[1]+(bottom[1]-top[1])*t;b=top[2]+(bottom[2]-top[2])*t;
                }
                if(state_inside_circle(px,py,cx,cy,ring)){has=true;r=g=b=255;}
                if(state_inside_circle(px,py,cx,cy,fill)){
                    double t=std::clamp((py-(cy-fill))/(2*fill),0.0,1.0);has=true;
                    r=badge_top[state][0]+(badge_bottom[state][0]-badge_top[state][0])*t;
                    g=badge_top[state][1]+(badge_bottom[state][1]-badge_top[state][1])*t;
                    b=badge_top[state][2]+(badge_bottom[state][2]-badge_top[state][2])*t;
                }
                if(state_inside_circle(px,py,cx,cy,fill)&&state_icon_glyph(state,(px-cx)/fill,(py-cy)/fill)){has=true;r=g=b=255;}
            }
            if(has){alpha+=1;red+=r;green+=g;blue+=b;}
        }
        double total=samples*samples;double a=alpha/total;
        uint32_t A=static_cast<uint32_t>(std::lround(a*255.0));
        uint32_t R=alpha>0?static_cast<uint32_t>(std::lround(red/alpha)):0;
        uint32_t G=alpha>0?static_cast<uint32_t>(std::lround(green/alpha)):0;
        uint32_t B=alpha>0?static_cast<uint32_t>(std::lround(blue/alpha)):0;
        pixels[y*dim+x]=(A<<24)|(R<<16)|(G<<8)|B;
    }
    uint8_t maskBits[64*64/8]{};auto mask=CreateBitmap(dim,dim,1,1,maskBits);
    ICONINFO i{};i.fIcon=TRUE;i.hbmColor=bitmap;i.hbmMask=mask;auto icon=CreateIconIndirect(&i);DeleteObject(bitmap);DeleteObject(mask);return icon;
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
struct MountInfo{
    std::wstring mountpoint,remote,backend,state,cacheMode,cacheDir,cacheMaxSize,readAhead,dirCacheTime,volname,error;
    uint64_t pid=0,startedAt=0;bool networkMode=false,readOnly=false;int driveType=0;
};
struct MountSnapshot{
    bool available=false;std::vector<MountInfo> mounts,stale;std::wstring error;
};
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
MountInfo mount_info_from_json(Windows::Data::Json::JsonObject const& o){
    MountInfo m;
    m.mountpoint=json_string(o,L"mountpoint");m.remote=json_string(o,L"remote");m.backend=json_string(o,L"backend");
    m.state=json_string(o,L"state");m.cacheMode=json_string(o,L"cache_mode");m.cacheDir=json_string(o,L"cache_dir");
    m.cacheMaxSize=json_string(o,L"cache_max_size");m.readAhead=json_string(o,L"read_ahead");m.dirCacheTime=json_string(o,L"dir_cache_time");
    m.volname=json_string(o,L"volname");m.error=json_string(o,L"error");
    json_uint(o,L"pid",m.pid);json_uint(o,L"started_at",m.startedAt);
    m.networkMode=json_bool(o,L"network_mode",true);m.readOnly=json_bool(o,L"read_only",false);
    uint64_t driveType=0;if(json_uint(o,L"drive_type",driveType))m.driveType=static_cast<int>(driveType);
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
struct CapacityInfo{
    std::wstring state=L"unknown",backend,source,detail,error;
    bool valid=false,hasTotal=false,hasUsed=false,hasFree=false,hasPercent=false,hasWorkspace=false;
    uint64_t total=0,used=0,free=0,workspace=0,collectedAt=0;double percent=0;
};
CapacityInfo parse_capacity(std::string const& raw){
    CapacityInfo info;
    try{
        auto root=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));
        info.valid=true;
        auto state=json_string(root,L"state");if(!state.empty())info.state=state;
        info.backend=json_string(root,L"backend");info.source=json_string(root,L"source");
        info.detail=json_string(root,L"detail");info.error=json_string(root,L"error");
        info.hasTotal=json_uint(root,L"total_bytes",info.total);info.hasUsed=json_uint(root,L"used_bytes",info.used);
        info.hasFree=json_uint(root,L"free_bytes",info.free);info.hasWorkspace=json_uint(root,L"workspace_bytes",info.workspace);
        info.hasPercent=json_double(root,L"percent_used",info.percent);
        json_uint(root,L"collected_at",info.collectedAt);
    }catch(std::exception const& e){info.valid=false;info.state=L"error";info.error=widen_text(e.what());}
    catch(hresult_error const& e){info.valid=false;info.state=L"error";info.error=std::wstring(e.message());}
    return info;
}
// ---- WPS cloud media preview helpers (loopback HTTP, no file content) -----
struct CloudHttpResponse{DWORD status=0;std::string body;std::wstring contentType,thumbnailSource,error;};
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
std::wstring wps_thumbnail_policy(std::wstring const& config){
    try{
        auto json=read_storage_json(fs::path(config));auto options=storage_map(json,L"options");
        std::wstring policy=lower_copy(options.contains(L"thumbnail_policy")?options.at(L"thumbnail_policy"):L"");
        if(policy.empty())policy=(options.contains(L"cloud_thumbnail_preferred")&&options.at(L"cloud_thumbnail_preferred")==L"true")?L"cloud_first":L"local";
        if(policy==L"cloud")policy=L"cloud_first";
        return policy;
    }catch(...){return L"local";}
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
CloudHttpResponse cloud_http_get(std::wstring const& pathAndQuery,unsigned short port,std::wstring const& token,size_t maxBytes){
    CloudHttpResponse out;
    HINTERNET session=WinHttpOpen(L"CloudSyncDesktop/1.0",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session){out.error=L"cannot initialize the local HTTP client";return out;}
    WinHttpSetTimeouts(session,5000,5000,20000,20000);
    HINTERNET connection=nullptr,request=nullptr;
    auto close=[&](){if(request)WinHttpCloseHandle(request);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);};
    connection=WinHttpConnect(session,L"127.0.0.1",port,0);
    if(!connection){out.error=L"cannot connect to the local cloud media server";close();return out;}
    request=WinHttpOpenRequest(connection,L"GET",pathAndQuery.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,0);
    if(!request){out.error=L"cannot create the local cloud media request";close();return out;}
    std::wstring headers=L"Authorization: Bearer "+token+L"\r\nAccept: application/json, image/*\r\nCache-Control: no-store\r\n";
    if(!WinHttpSendRequest(request,headers.c_str(),static_cast<DWORD>(headers.size()),WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request,nullptr)){
        out.error=L"the local cloud media server did not respond";close();return out;
    }
    DWORD status=0,statusSize=sizeof(status);
    if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&statusSize,WINHTTP_NO_HEADER_INDEX)){
        out.error=L"the local cloud media server returned an invalid response";close();return out;
    }
    out.status=status;
    auto read_header=[&](wchar_t const* name,std::wstring& target){
        DWORD size=0;WinHttpQueryHeaders(request,WINHTTP_QUERY_CUSTOM,name,nullptr,&size,WINHTTP_NO_HEADER_INDEX);
        if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!size)return;
        std::wstring value(size/sizeof(wchar_t)+1,L'\0');
        if(WinHttpQueryHeaders(request,WINHTTP_QUERY_CUSTOM,name,value.data(),&size,WINHTTP_NO_HEADER_INDEX)){
            while(!value.empty()&&value.back()==L'\0')value.pop_back();target=value;
        }
    };
    read_header(L"Content-Type",out.contentType);read_header(L"x-cloudsync-thumbnail-source",out.thumbnailSource);
    for(;;){
        DWORD available=0;
        if(!WinHttpQueryDataAvailable(request,&available)){out.error=L"the local cloud media response was interrupted";close();return out;}
        if(!available)break;
        if(out.body.size()+available>maxBytes){out.error=L"the response is too large to display";close();return out;}
        std::string chunk(available,'\0');DWORD read=0;
        if(!WinHttpReadData(request,chunk.data(),available,&read)){out.error=L"the local cloud media response was interrupted";close();return out;}
        if(!read)break;out.body.append(chunk.data(),read);
    }
    close();return out;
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
    auto keyPath=std::wstring(baseSettings)+L"\\MountOwners";
    HKEY key{};
    if(RegCreateKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)==ERROR_SUCCESS){
        RegSetValueExW(key,point.c_str(),0,REG_SZ,reinterpret_cast<const BYTE*>(profile.c_str()),static_cast<DWORD>((profile.size()+1)*sizeof(wchar_t)));
        RegCloseKey(key);
    }
}
void clear_mount_owner(std::wstring const& point){
    auto keyPath=std::wstring(baseSettings)+L"\\MountOwners";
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
    UIElement storageCard{nullptr},wpsCard{nullptr};Button wpsConfigure{nullptr},wpsTestStorage{nullptr};TextBlock wpsSummary{nullptr},wpsCloudSummary{nullptr},wpsTestNote{nullptr},wpsConnectionHint{nullptr};
    TextBox wpsConfigPath{nullptr};
    std::shared_ptr<wps_ui::WpsSetup> wpsSetup;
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
    UIElement mountCard{nullptr};
    std::vector<MountInfo> mountList,staleMountList;
    bool mountStatusAvailable=false,mountBusy=false,mountStatusBusy=false,capacityBusy=false;
    uint64_t nextMountPoll=0,nextCapacityPoll=0;
    std::wstring mountStatusError;
    CapacityInfo capacity;
    // WPS cloud preview: authenticated loopback cloud-media server + panel.
    struct CloudPreviewView{
        UIElement card{nullptr};TextBox path{nullptr};TextBlock server{nullptr},status{nullptr},source{nullptr},note{nullptr},propertiesTitle{nullptr},details{nullptr};
        Image image{nullptr};Border imageFrame{nullptr};ProgressRing progress{nullptr};Button browseFile{nullptr},useRecent{nullptr},load{nullptr};
    };
    CloudPreviewView cloudPreview;
    struct CloudPreviewResult{
        std::wstring path,error,thumbnailSource,thumbnailNote,propertiesError;
        bool thumbnailOk=false,propertiesOk=false;
        std::string thumbnail;
        std::vector<std::pair<std::wstring,std::wstring>> properties;
    };
    CloudPreviewResult cloudPreviewResult;
    std::wstring cloudPreviewPath;
    int cloudPreviewRequest=0,cloudPreviewBusyRequest=0;
    bool cloudPreviewBusy=false,cloudPreviewAuto=false;
    HANDLE cloudServer=nullptr,cloudServerPipe=nullptr;
    std::string cloudServerPending;
    std::wstring cloudServerEndpoint,cloudServerError,cloudMediaToken,activeConfig;
    unsigned short cloudServerPort=0;
    bool cloudServerReady=false,cloudServerStopping=false;
    uint64_t cloudServerStartedAt=0,cloudServerStopAt=0;
    int settingsStatusKind=0;
    bool storageEditorOpen=false,storageTestBusy=false;
    ToggleSwitch initializeDirect{nullptr},checkMtime{nullptr},deleteRemote{nullptr};bool historyOpen=false,nativeCloudPreference=true;
    ToggleSwitch cloud{nullptr},remember{nullptr},autostart{nullptr},notifyError{nullptr},notifyComplete{nullptr},automaticUpdates{nullptr};
    ComboBox transport{nullptr};
    ComboBox languagePicker{nullptr};
    bool rebuilding=false;
    Window wpsLoginWindow{nullptr};
    WebView2 wpsLoginView{nullptr};
    TextBlock wpsLoginStatus{nullptr};
    Button wpsLoginUse{nullptr},wpsLoginCancel{nullptr};
    ProgressRing wpsLoginProgress{nullptr};
    Microsoft::UI::Dispatching::DispatcherQueueTimer wpsLoginTimer{nullptr};
    bool wpsLoginOpen=false,wpsLoginSignedIn=false,wpsLoginChecking=false,wpsLoginCapturing=false;
    Button gearButton{nullptr};MenuFlyout settingsMenu{nullptr},pauseOptions{nullptr};
    MenuFlyoutItem pauseCommand{nullptr},resumeItem{nullptr},firstPauseItem{nullptr};
    bool openingPause=false;
    Button connect{nullptr},disconnect{nullptr},apply{nullptr},detachButton{nullptr},checkUpdateButton{nullptr},installUpdateButton{nullptr};
    UIElement onDemandCard{nullptr},advancedCard{nullptr},detachCard{nullptr};
    TextBlock status{nullptr},detail{nullptr},accountLabel{nullptr},summary{nullptr},settingsStatus{nullptr},empty{nullptr},updateStatus{nullptr};
    FontIcon statusIcon{nullptr};
    ProgressRing progress{nullptr};
    StackPanel recent{nullptr};
    ListBox navigation{nullptr};
    ContentControl pageHost{nullptr};
    std::vector<UIElement> pages;
    Microsoft::UI::Dispatching::DispatcherQueueTimer timer{nullptr};
    HANDLE child=nullptr,pipe=nullptr,job=nullptr;
    HWND trayWindow=nullptr;
    HICON trayIcon=nullptr;
    com_ptr<ITaskbarList3> taskbarList;
    HICON overlayIcons[state_icon_count]{};
    int overlayIconState=-1;
    UINT taskbarCreated=0;
    bool trayAdded=false,panelVisible=false,settingsVisible=false,quitting=false,restart=false,menuOpen=false,paused=false,wasError=false,wasBusy=false,smoke=false;
    int iconState=-1;
    bool updateBusy=false;
    uint64_t nextUpdateCheck=0;
    bool recentDirty=false,activeCloud=false,detaching=false,detachOnly=false,detachSucceeded=false;
    fs::path activeState,activeRoot;
    std::wstring activeEndpoint;
    std::string pending;
    std::wstring log;
    struct Activity{std::wstring path,action;uint64_t size,time;};
    std::deque<Activity> events;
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
        else settingsStatus.ClearValue(TextBlock::ForegroundProperty());
        Automation::AutomationProperties::SetLiveSetting(settingsStatus,settingsStatusKind==2?Automation::Peers::AutomationLiveSetting::Assertive:Automation::Peers::AutomationLiveSetting::Polite);
    }
    void settings_message(std::wstring const& message,int kind=0){
        if(!settingsStatus)return;
        auto shown=ui::tr(message);settingsStatusKind=kind;settingsStatus.Text(hstring(kind==2?capped_text(shown):shown));apply_settings_status_style();
    }
    void settings_failure(std::wstring const& prefix,std::wstring const& detail){
        add_log(prefix+detail);settings_message(ui::tr(prefix)+ui::tr(detail),2);
    }
    void balloon(std::wstring const& title,std::wstring const& message,DWORD flags){
        if(!trayAdded)return;NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_INFO;n.dwInfoFlags=flags;
        auto shownTitle=ui::tr(title),shownMessage=ui::tr(message);
        wcsncpy_s(n.szInfoTitle,shownTitle.c_str(),_TRUNCATE);wcsncpy_s(n.szInfo,shownMessage.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&n);
    }
    static wchar_t const* taskbar_overlay_description(int icon){
        switch(icon){
            case state_synced:return L"CloudSync: Synced";
            case state_syncing:return L"CloudSync: Syncing";
            case state_error:return L"CloudSync: Error";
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
    void apply_taskbar_overlay(int icon){
        if(icon<0||icon>=state_icon_count)icon=state_offline;
        if(!settings)return;
        try{
            ensure_taskbar_list();
            if(!taskbarList)return;
            if(!overlayIcons[icon])overlayIcons[icon]=make_overlay_icon(icon);
            if(overlayIcons[icon]){
                auto description=ui::tr(std::wstring(taskbar_overlay_description(icon)));
                taskbarList->SetOverlayIcon(hwnd(settings),overlayIcons[icon],description.c_str());
                overlayIconState=icon;
            }
        }catch(...){}
    }
    void release_taskbar_state(){
        try{if(taskbarList&&settings)taskbarList->SetOverlayIcon(hwnd(settings),nullptr,nullptr);}catch(...){}
        for(auto& icon:overlayIcons){if(icon){DestroyIcon(icon);icon=nullptr;}}
        overlayIconState=-1;taskbarList=nullptr;
    }
    void tray_update(int icon,hstring const& title){
        if(!trayAdded)return;
        if(icon<0||icon>=state_icon_count)icon=state_offline;
        if(iconState!=icon){auto next=make_cloud_icon(icon);if(next){if(trayIcon)DestroyIcon(trayIcon);trayIcon=next;}iconState=icon;}
        NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_TIP|NIF_SHOWTIP|NIF_ICON;n.hIcon=trayIcon;
        std::wstring tip=profile_title()+L" — "+ui::tr(std::wstring(title));wcsncpy_s(n.szTip,tip.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&n);
    }
    void update_status(hstring const& title,hstring const& description,bool busy,int icon=0){
        if(icon<0||icon>=state_icon_count)icon=state_offline;
        auto rawTitle=std::wstring(title),shownTitle=ui::tr(rawTitle),shownDescription=ui::tr(std::wstring(description));
        status.Text(hstring(shownTitle));detail.Text(hstring(capped_text(shownDescription)));settingsStatus.Text(hstring(shownTitle));settingsStatusKind=icon==2?2:0;apply_settings_status_style();
        Automation::AutomationProperties::SetLiveSetting(detail,icon==2?Automation::Peers::AutomationLiveSetting::Assertive:Automation::Peers::AutomationLiveSetting::Polite);
        progress.IsActive(busy);
        progress.Visibility(busy?Visibility::Visible:Visibility::Collapsed);statusIcon.Visibility(busy?Visibility::Collapsed:Visibility::Visible);
        statusIcon.Glyph(icon==state_error?L"\uEA39":icon==state_paused?L"\uE769":icon==state_offline?L"\uE753":L"\uE73E");
        statusIcon.Foreground(icon==state_error?critical_brush(panel_theme()):icon==state_paused?warning_brush(panel_theme()):icon==state_offline?brush(128,128,128):success_brush(panel_theme()));
        wasBusy=busy;tray_update(icon,hstring(shownTitle));apply_taskbar_overlay(icon);
    }
    void safe(std::function<void()> f){
        try{f();}catch(hresult_error const& e){auto message=std::wstring(e.message());add_log(message);update_status(L"Attention required",hstring(message),false,2);settings_message(message,2);}
        catch(std::exception const& e){auto message=to_hstring(e.what());add_log(message.c_str());update_status(L"Attention required",message,false,2);settings_message(std::wstring(message),2);}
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
    void pause_for(uint64_t seconds){
        if(!child)return;request(L"pause.request",seconds?unix_time()+seconds:0);
        paused=true;update_status(L"Pausing synchronization",L"Finishing the current file. On-demand files remain available.",true,4);
    }
    void resume(){
        if(!child){show_settings(1);return;}
        std::error_code ec;fs::remove(activeState/L"pause.request",ec);if(ec)throw std::runtime_error("cannot resume synchronization");
        paused=false;request(L"sync.request");update_status(L"Synchronizing",L"Checking for changes.",true,1);
    }
    void sync_now(){if(child){if(paused)resume();else{request(L"sync.request");update_status(L"Synchronizing",L"Checking for changes.",true,1);}}else show_settings(1);}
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
        auto v=std::wstring(interval.Text());size_t end=0;unsigned long n=std::stoul(v,&end);
        if(end!=v.size()||n<1||n>3600)throw std::runtime_error("Enter a synchronization interval from 1 to 3600 seconds.");
        return static_cast<unsigned>(n);
    }
    unsigned wps_polling_interval()const{
        return parse_interval(wpsPolling,10,3600,L"Enter a WPS 365 polling interval from 10 to 3600 seconds.");
    }
    std::wstring registered_root(){
        auto p=load_setting(L"RegisteredRoot");
        if(p.empty()&&load_setting(L"Cloud",L"0")==L"1")p=load_setting(L"Root");
        return p;
    }
    std::wstring registered_endpoint(){
        return load_setting(L"RegisteredEndpoint",load_setting(L"Server"));
    }
    bool wps_config_cloud_files() const{
        try{
            auto json=read_storage_json(fs::path(std::wstring(storageConfig.Text())));
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")return false;
            auto options=storage_map(json,L"options");
            return options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true";
        }catch(...){return false;}
    }
    int mode() const{return storageMode?std::clamp(storageMode.SelectedIndex(),0,3):0;}
    void update_mode_cards(){
        auto m=mode();
        auto wpsCloud=m==3&&wps_config_cloud_files();
        if(onDemandCard)onDemandCard.Visibility((m==0||m==2||wpsCloud)?Visibility::Visible:Visibility::Collapsed);
        if(m==3&&cloud)cloud.IsOn(wpsCloud);
        if(advancedCard)advancedCard.Visibility(m==0?Visibility::Visible:Visibility::Collapsed);
        // Files On-Demand detachment applies to registered cloud-backed
        // workspaces (native, Restic, and WPS 365 with cloud_files enabled).
        if(detachCard)detachCard.Visibility((!registered_root().empty()||activeCloud)?Visibility::Visible:Visibility::Collapsed);
    }
    uint64_t remote_check(){
        std::wstring v(remoteCheck.Text());size_t end=0;auto n=std::stoull(v,&end);
        if(end!=v.size()||n>86400)throw std::runtime_error("Remote checking interval must be 0 to 86400 seconds");return n;
    }
    void check_workspace_settings(){
        auto previous=registered_root();if(previous.empty())return;
        auto next=std::wstring(root.Text());std::error_code ec;
        bool same=!next.empty()&&fs::equivalent(fs::path(previous),fs::path(next),ec)&&!ec;
        auto endpoint=mode()==0?std::wstring(server.Text()):std::wstring(storageConfig.Text());
        auto wpsCloud=mode()==3&&wps_config_cloud_files();
        if(!same||!(mode()==2||(mode()==0&&cloud.IsOn())||wpsCloud)||load_setting(L"RegisteredMode",L"0")!=std::to_wstring(mode())||registered_endpoint()!=endpoint||
            (mode()==2&&load_setting(L"RegisteredLabel",std::wstring(repositoryLabel.Text()))!=std::wstring(repositoryLabel.Text()))||
            load_setting(L"RegisteredState",load_setting(L"State"))!=std::wstring(state.Text()))
            throw std::runtime_error("Keep files locally and disconnect the existing Files On-Demand workspace before changing its folder, server or Files On-Demand setting.");
    }
    unsigned transfer_parallelism(){
        auto v=std::wstring(parallelism.Text());size_t end=0;unsigned long n=std::stoul(v,&end);
        if(end!=v.size()||n<1||n>32)throw std::runtime_error("Enter a transfer concurrency from 1 to 32.");
        return static_cast<unsigned>(n);
    }
    void persist(){
        check_workspace_settings();
        save_setting(L"Mode",std::to_wstring(mode()));save_setting(L"StorageConfig",std::wstring(storageConfig.Text()));save_setting(L"NativeCloud",nativeCloudPreference?L"1":L"0");
        save_setting(L"RepositoryLabel",std::wstring(repositoryLabel.Text()));save_setting(L"RemoteCheck",std::to_wstring(remote_check()));
        save_setting(L"DirectInitialize",initializeDirect.IsOn()?L"1":L"0");save_setting(L"DirectMtime",checkMtime.IsOn()?L"1":L"0");save_setting(L"DirectDelete",deleteRemote.IsOn()?L"1":L"0");
        save_setting(L"Server",std::wstring(server.Text()));save_setting(L"Root",std::wstring(root.Text()));save_setting(L"State",std::wstring(state.Text()));
        auto wpsCloud=mode()==3&&wps_config_cloud_files();
        save_setting(L"Cloud",(mode()==2||(mode()==0&&cloud.IsOn())||wpsCloud)?L"1":L"0");save_setting(L"Transport",std::to_wstring(transport.SelectedIndex()));save_setting(L"Parallelism",std::to_wstring(transfer_parallelism()));
        if(mode()==3)save_setting(L"WpsInterval",std::to_wstring(wps_polling_interval()));
        else save_setting(L"Interval",std::to_wstring(scan_interval()));
        save_setting(L"Autostart",autostart.IsOn()?L"1":L"0");save_setting(L"NotifyError",notifyError.IsOn()?L"1":L"0");save_setting(L"NotifyComplete",notifyComplete.IsOn()?L"1":L"0");
        if(remember.IsOn()){auto secret=std::wstring(token.Password());if(secret.size()>=16)save_secret(secret);else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));}
        else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");
        if(remember.IsOn()){auto pass=std::wstring(repositoryPassword.Password());if(!pass.empty())save_secret(pass,L"RepositoryPassword");else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"RepositoryPassword");SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));}
        else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"RepositoryPassword");
        if(mountPoint){
            try{save_setting(L"MountPoint",normalize_mount_point(std::wstring(mountPoint.Text())));}catch(...){}
            save_setting(L"MountCacheMode",mount_cache_mode_key(mountCacheMode?mountCacheMode.SelectedIndex():0));
            save_setting(L"MountCacheSize",trim_copy(std::wstring(mountCacheSize.Text())));
            save_setting(L"MountCacheDir",trim_copy(std::wstring(mountCacheDir.Text())));
            save_setting(L"MountReadOnly",mountReadOnly&&mountReadOnly.IsOn()?L"1":L"0");
            save_setting(L"MountNetwork",mountNetwork&&mountNetwork.IsOn()?L"1":L"0");
        }
        startup_setting(autostart.IsOn());
    }
    void spawn_agent(fs::path const& exe,std::wstring cmd,std::wstring& secret,std::wstring password={},std::wstring const& storage={}){
        auto env=child_environment(secret,password,storage);SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE writer=nullptr;
        if(!CreatePipe(&pipe,&writer,&sa,0))throw std::runtime_error("cannot create activity pipe");
        SetHandleInformation(pipe,HANDLE_FLAG_INHERIT,0);
        STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;si.hStdInput=nullptr;
        PROCESS_INFORMATION pi{};
        BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),executable_dir().c_str(),&si,&pi);
        SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));CloseHandle(writer);
        if(!ok){CloseHandle(pipe);pipe=nullptr;throw std::runtime_error("cannot start synchronization agent");}
        child=pi.hProcess;CloseHandle(pi.hThread);
        if(job)AssignProcessToJobObject(job,child);
    }
    void launch(){
        if(child)return;
        auto selectedMode=mode();
        std::wstring endpoint(server.Text()),folder(root.Text()),db(state.Text()),secret(token.Password());
        std::wstring config(storageConfig.Text()),password(selectedMode==2?std::wstring(repositoryPassword.Password()):L""),label(repositoryLabel.Text());
        if(!fs::is_directory(folder)||db.empty())throw std::runtime_error("Choose an existing local folder and a separate index directory.");
        if(selectedMode==0&&((!endpoint.starts_with(L"http://")&&!endpoint.starts_with(L"https://"))||secret.size()<16))throw std::runtime_error("Enter a server URL and an access token of at least 16 characters.");
        if(selectedMode!=0&&!fs::is_regular_file(config))throw std::runtime_error("Select a storage configuration JSON file.");
        if(selectedMode==2&&(password.empty()||label.empty()))throw std::runtime_error("Enter the repository password and workspace label.");
        bool wpsCloud=false;
        if(selectedMode==3){
            auto json=read_storage_json(fs::path(config));
            if(std::wstring(json.GetNamedString(L"backend"))!=L"wps")throw std::runtime_error("Choose a WPS 365 storage configuration, or finish WPS 365 setup first.");
            auto options=storage_map(json,L"options");wpsCloud=options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true";
        }
        auto secs=selectedMode==3?std::max(10u,wps_polling_interval()):scan_interval();
        fs::create_directories(db);activeState=fs::canonical(db);activeRoot=fs::canonical(folder);activeEndpoint=selectedMode==3?std::wstring(wps_ui::sign_in_url):endpoint;
        persist();
        activeCloud=selectedMode==2||(selectedMode==0&&cloud.IsOn())||(selectedMode==3&&wpsCloud);detaching=false;detachOnly=false;detachSucceeded=false;
        if(activeCloud){save_setting(L"RegisteredRoot",activeRoot.wstring());save_setting(L"RegisteredEndpoint",selectedMode==0?endpoint:config);save_setting(L"RegisteredMode",std::to_wstring(selectedMode));save_setting(L"RegisteredLabel",label);save_setting(L"RegisteredState",db);}
        std::error_code ec;fs::remove(activeState/L"stop.request",ec);fs::remove(activeState/L"sync.request",ec);fs::remove(activeState/L"detach.request",ec);
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe))throw std::runtime_error("cloudsync.exe must be beside CloudSyncDesktop.exe");
        const wchar_t* modes[]={L"sse",L"websocket",L"poll"};
        int mode=std::clamp(transport.SelectedIndex(),0,2);
        auto locations=L" --root "+quote(activeRoot.wstring())+L" --state "+quote(activeState.wstring());std::wstring cmd=quote(exe.wstring());
        if(selectedMode==0){cmd+=L" client"+locations+L" --server "+quote(endpoint)+L" --notify "+modes[mode]+L" --interval "+std::to_wstring(secs)+L" --parallelism "+std::to_wstring(transfer_parallelism());if(cloud.IsOn())cmd+=L" --cloud-files";}
        else if(selectedMode==1){cmd+=L" direct"+locations+L" --storage "+quote(config)+L" --interval "+std::to_wstring(secs);if(initializeDirect.IsOn())cmd+=L" --initialize";if(checkMtime.IsOn())cmd+=L" --check-remote-mtime";if(deleteRemote.IsOn())cmd+=L" --delete-remote";}
        else if(selectedMode==2){cmd+=L" restic --storage "+quote(config)+L" mount"+locations+L" --label "+quote(label)+L" --remote-check-seconds "+std::to_wstring(remote_check());}
        else{cmd+=L" wps"+locations+L" --storage "+quote(config)+L" --interval "+std::to_wstring(secs);}
        spawn_agent(exe,cmd,secret,std::move(password),selectedMode==0?L"":config);
        activeConfig=selectedMode==3?config:std::wstring{};
        cloudPreviewRequest++;cloudPreviewBusy=false;cloudPreviewBusyRequest=0;cloudPreviewAuto=false;cloudPreviewResult=CloudPreviewResult{};cloudPreviewPath.clear();
        if(selectedMode==3){
            try{start_cloud_media_server();}
            catch(hresult_error const& e){cloudServerError=std::wstring(e.message());add_log(L"WPS cloud media server could not start: "+cloudServerError);}
            catch(std::exception const& e){cloudServerError=widen_text(e.what());add_log(L"WPS cloud media server could not start: "+cloudServerError);}
            update_cloud_preview_controls();apply_cloud_preview_result();
        }else stop_cloud_media_server_now();
        save_setting(L"ShellRoot",activeRoot.wstring());
        detachButton.IsEnabled(activeCloud);update_mode_cards();refresh_wps_card();
        connect.IsEnabled(false);disconnect.IsEnabled(true);accountLabel.Text(hstring(activeRoot.filename().wstring().empty()?activeRoot.wstring():activeRoot.filename().wstring()));
        events.clear();render_recent();summary.Text(ui::htr(L"Checking files…"));pending.clear();paused=false;wasError=false;
        update_status(L"Connecting",L"Checking local and remote files.",true,1);add_log(L"Synchronization agent started.");
    }
    void start_detach(){
        if(detaching)return;
        if(child){
            if(!activeCloud)throw std::runtime_error("Disconnect the current connection before detaching the previous Files On-Demand workspace.");
            request(L"detach.request");detaching=true;detachOnly=false;
        }else{
            auto previous=registered_root();
            if(previous.empty()){settings_message(L"No Files On-Demand workspace to detach",0);return;}
            auto exe=executable_dir()/L"cloudsync.exe";
            std::wstring secret(token.Password());
            auto endpoint=registered_endpoint();
            std::wstring cmd=quote(exe.wstring());
            auto registeredMode=load_setting(L"RegisteredMode",L"0");
            if(registeredMode==L"2"){
                cmd+=L" restic --storage "+quote(endpoint)+L" detach-workspace --root "+quote(previous)+L" --state "+quote(load_setting(L"RegisteredState",load_setting(L"State")))+L" --label "+quote(load_setting(L"RegisteredLabel",load_setting(L"RepositoryLabel")));
                auto pass=std::wstring(repositoryPassword.Password());if(pass.empty())throw std::runtime_error("Enter the repository password to disconnect");
                spawn_agent(exe,cmd,secret,std::move(pass),endpoint);
            }else if(registeredMode==L"3"){
                cmd+=L" wps-detach --root "+quote(previous)+L" --state "+quote(load_setting(L"RegisteredState",load_setting(L"State")))+L" --storage "+quote(endpoint);
                SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));secret.clear();
                spawn_agent(exe,cmd,secret,L"",endpoint);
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
    void stop_agent(bool reconnect){
        if(detaching)throw std::runtime_error("Wait for local file restoration to finish.");
        if(!child){if(reconnect)launch();return;}
        restart=reconnect;request_cloud_media_stop();request(L"stop.request");disconnect.IsEnabled(false);apply.IsEnabled(false);update_status(L"Disconnecting",L"Finishing the current synchronization pass.",true,1);
    }
    void quit(){
        quitting=true;restart=false;hide_panel();settings.AppWindow().Hide();settingsVisible=false;
        cloudPreviewRequest++;
        if(cloudServer)request_cloud_media_stop();
        if(child){if(!detaching)request(L"stop.request");return;}
        finish_quit();
    }
    void finish_quit(){
        if(cloudServer)stop_cloud_media_server_now();
        if(timer)timer.Stop();
        if(wpsLoginOpen||wpsLoginWindow||wpsLoginView)close_wps_login();
        release_taskbar_state();
        if(trayAdded){NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;Shell_NotifyIconW(NIM_DELETE,&n);trayAdded=false;}
        if(trayIcon){DestroyIcon(trayIcon);trayIcon=nullptr;}
        if(trayWindow){DestroyWindow(trayWindow);trayWindow=nullptr;}
        if(job){CloseHandle(job);job=nullptr;}
        if(settings){settings.Close();settings=nullptr;}
        if(panel){panel.Close();panel=nullptr;}
        Application::Current().Exit();
    }
    void render_recent(){
        recent.Children().Clear();
        if(events.empty()){
            auto blank=StackPanel();blank.Spacing(8);blank.Padding({18,36,18,36});blank.HorizontalAlignment(HorizontalAlignment::Stretch);
            auto img=glyph(L"\uE8B7",35);img.Foreground(brush(82,143,204));img.HorizontalAlignment(HorizontalAlignment::Center);blank.Children().Append(img);
            auto title=text(L"No recent activity",15,true);title.TextAlignment(TextAlignment::Center);blank.Children().Append(title);
            auto message=subdued(L"Your recently synchronized files will appear here.");message.TextAlignment(TextAlignment::Center);blank.Children().Append(message);
            recent.Children().Append(blank);return;
        }
        for(auto const& a:events){
            auto row=Grid();row.Padding({12,10,12,10});row.ColumnSpacing(12);col_def(row,GridUnitType::Auto);col_def(row,GridUnitType::Star);col_def(row,GridUnitType::Auto);
            auto tile=Border();tile.Width(36);tile.Height(40);tile.CornerRadius({5,5,5,5});tile.Background(brush(44,125,206,25));auto file=glyph(L"\uE7C3",23);file.Foreground(brush(33,120,205));tile.Child(file);row.Children().Append(tile);
            auto labels=StackPanel();labels.Spacing(3);
            auto p=fs::path(a.path);auto name=raw_text(hstring(p.filename().wstring()),14,true);ellipsis(name);labels.Children().Append(name);
            auto action=ui::tr(std::wstring(a.action==L"uploaded"?L"Uploaded":a.action==L"downloaded"?L"Synced":a.action==L"removed"?L"Removed":L"Conflict copy saved"));
            auto sub=raw_subdued(hstring(std::wstring(action)+(a.action==L"removed"?L"":L" · "+size_text(a.size))),12);ellipsis(sub);labels.Children().Append(sub);
            auto location=raw_subdued(hstring(p.parent_path().wstring()),11);ellipsis(location);if(!p.parent_path().empty())labels.Children().Append(location);
            Grid::SetColumn(labels,1);row.Children().Append(labels);
            auto right=StackPanel();right.Spacing(5);right.HorizontalAlignment(HorizontalAlignment::Right);auto mark=glyph(a.action==L"conflict"?L"\uEA39":L"\uE73E",13);mark.Foreground(a.action==L"conflict"?brush(205,94,30):brush(31,157,82));mark.HorizontalAlignment(HorizontalAlignment::Right);right.Children().Append(mark);
            auto stamp=raw_subdued(hstring(time_text(a.time)),10);stamp.HorizontalAlignment(HorizontalAlignment::Right);right.Children().Append(stamp);Grid::SetColumn(right,2);row.Children().Append(right);
            ToolTipService::SetToolTip(row,box_value(hstring(a.path)));recent.Children().Append(row);recent.Children().Append(separator());
        }
        update_cloud_preview_controls();
    }
    void handle_line(std::string const& line){
        using Windows::Data::Json::JsonObject;
        if(line.starts_with("ACTIVITY ")){
            auto value=JsonObject::Parse(to_hstring(line.substr(9)));
            Activity a{std::wstring(value.GetNamedString(L"path")),std::wstring(value.GetNamedString(L"action")),static_cast<uint64_t>(value.GetNamedNumber(L"size")),static_cast<uint64_t>(value.GetNamedNumber(L"time"))};
            events.push_front(std::move(a));if(events.size()>50)events.pop_back();recentDirty=true;return;
        }
        if(line.starts_with("SYNC SUMMARY ")){
            auto value=JsonObject::Parse(to_hstring(line.substr(13)));
            auto count=static_cast<uint64_t>(value.GetNamedNumber(L"files"));
            summary.Text(hstring(std::to_wstring(count)+ui::tr(std::wstring(count==1?L" file · ":L" files · "))+size_text(static_cast<uint64_t>(value.GetNamedNumber(L"bytes")))));
            return;
        }
        if(line=="DETACH START"){update_status(L"Keeping files on this device",L"Restoring online-only files.",true,1);return;}
        if(line=="DETACH OK"){
            detachSucceeded=true;detaching=false;activeCloud=false;
            save_setting(L"RegisteredRoot",L"");save_setting(L"RegisteredEndpoint",L"");save_setting(L"RegisteredMode",L"0");save_setting(L"Cloud",L"0");cloud.IsOn(false);
            add_log(L"Files restored locally. CloudSync disconnected.");
            update_status(L"Files are available locally",L"Files On-Demand is disconnected.",false,3);return;
        }
        if(line.starts_with("DETACH ERROR")){
            detaching=false;apply.IsEnabled(true);detachButton.IsEnabled(true);disconnect.IsEnabled(child&&!detachOnly);
            add_log(to_hstring(line).c_str());update_status(L"Could not restore all files",L"Check your connection and free disk space, then try again.",false,2);
            if(quitting&&child&&!detachOnly)request(L"stop.request");
            return;
        }
        if(line=="SYNC START"){update_status(L"Syncing files",L"Applying local and remote changes.",true,1);return;}
        if(line=="SYNC OK"){
            if(wasBusy&&notifyComplete.IsOn())balloon(L"CloudSync",L"Your files are backed up and synced.",NIIF_INFO);
            wasError=false;paused=false;update_status(L"Your files are synced",L"All changes are up to date.",false);return;
        }
        if(line=="SYNC PAUSED"){paused=true;update_status(L"Syncing is paused",L"Your local and on-demand files remain available.",false,4);return;}
        if(line=="SYNC RESUMED"){paused=false;update_status(L"Syncing files",L"Checking for changes.",true,1);return;}
        add_log(to_hstring(line).c_str());
        if(line.starts_with("SYNC ERROR")){
            if(!wasError&&notifyError.IsOn())balloon(L"CloudSync needs attention",L"Synchronization will retry. Open activity in settings for details.",NIIF_WARNING);
            wasError=true;update_status(L"Syncing is interrupted",L"CloudSync will retry automatically.",false,2);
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
        if(updateBusy||quitting||smoke)co_return;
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
        poll_cloud_server();
        if(!smoke&&!quitting){
            // Keep the cached mount list fresh even when only the tray is
            // visible, so opening the tray menu never runs the CLI on the UI
            // thread. Capacity is only queried while a UI surface is visible.
            bool visible=settingsVisible||panelVisible;
            if(!mountBusy&&!mountStatusBusy&&unix_time()>=nextMountPoll){nextMountPoll=unix_time()+(visible?5:15);refresh_mount_status();}
            if(visible&&!capacityBusy&&unix_time()>=nextCapacityPoll){nextCapacityPoll=unix_time()+30;refresh_capacity();}
        }
        if(!smoke&&!quitting&&automaticUpdates&&automaticUpdates.IsOn()&&!updateBusy&&unix_time()>=nextUpdateCheck&&!wasBusy&&!detaching){
            nextUpdateCheck=unix_time()+86400;check_updates(false,true);
        }
        if(!child)return;
        DWORD avail=0;size_t total=0;
        while(total<131072&&PeekNamedPipe(pipe,nullptr,0,nullptr,&avail,nullptr)&&avail){
            char data[4096];DWORD n=0;if(!ReadFile(pipe,data,std::min<DWORD>(avail,sizeof data),&n,nullptr)||!n)break;pending.append(data,n);total+=n;
            size_t nl;while((nl=pending.find('\n'))!=std::string::npos){
                auto line=pending.substr(0,nl);pending.erase(0,nl+1);if(!line.empty()&&line.back()=='\r')line.pop_back();
                try{handle_line(line);}catch(...){add_log(L"Unable to read an activity message.");}
            }
            if(pending.size()>1048576)pending.clear();
        }
        if(recentDirty){recentDirty=false;render_recent();}
        if(WaitForSingleObject(child,0)==WAIT_OBJECT_0){
            DWORD code=0;GetExitCodeProcess(child,&code);CloseHandle(child);CloseHandle(pipe);child=pipe=nullptr;
            if(cloudServer){request_cloud_media_stop();stop_cloud_media_server_now();}
            update_cloud_preview_controls();apply_cloud_preview_result();
            bool completedDetach=detachSucceeded||(!code&&detachOnly);
            if(completedDetach){save_setting(L"RegisteredRoot",L"");save_setting(L"RegisteredEndpoint",L"");save_setting(L"RegisteredMode",L"0");save_setting(L"Cloud",L"0");cloud.IsOn(false);}
            detaching=false;detachOnly=false;detachSucceeded=false;activeCloud=false;
            connect.IsEnabled(true);disconnect.IsEnabled(false);apply.IsEnabled(true);detachButton.IsEnabled(!registered_root().empty());update_mode_cards();refresh_wps_card();paused=false;
            if(completedDetach)update_status(L"Files are available locally",L"Files On-Demand is disconnected.",false,3);
            else update_status(code?L"CloudSync needs attention":L"Not connected",code?L"Review the activity log in settings.":L"Connect to start synchronizing this workspace.",false,code?2:3);
            add_log(L"Agent exited with code "+std::to_wstring(code));
            if(quitting){finish_quit();return;}
            if(restart){restart=false;safe([this]{launch();});}
        }
    }
    void hide_panel(){if(panel&&panelVisible){panel.AppWindow().Hide();panelVisible=false;}}
    void show_panel(){
        if(quitting)return;
        nextMountPoll=0;nextCapacityPoll=0;
        RECT iconRect{};NOTIFYICONIDENTIFIER n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;
        POINT anchor{};if(SUCCEEDED(Shell_NotifyIconGetRect(&n,&iconRect))){anchor={(iconRect.left+iconRect.right)/2,(iconRect.top+iconRect.bottom)/2};}else GetCursorPos(&anchor);
        HMONITOR monitor=MonitorFromPoint(anchor,MONITOR_DEFAULTTONEAREST);MONITORINFO mi{sizeof(mi)};if(!GetMonitorInfoW(monitor,&mi))throw std::runtime_error("cannot locate the taskbar monitor");
        if(MonitorFromWindow(hwnd(panel),MONITOR_DEFAULTTONEAREST)!=monitor)
            SetWindowPos(hwnd(panel),nullptr,mi.rcWork.left,mi.rcWork.top,0,0,SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE);
        UINT dpi=GetDpiForWindow(hwnd(panel));if(!dpi)dpi=96;
        int width=MulDiv(400,dpi,96),height=MulDiv(550,dpi,96),gap=MulDiv(10,dpi,96);
        const int left=static_cast<int>(mi.rcWork.left),top=static_cast<int>(mi.rcWork.top),right=static_cast<int>(mi.rcWork.right),bottom=static_cast<int>(mi.rcWork.bottom);
        width=std::min(width,right-left);height=std::min(height,bottom-top);
        int x=std::clamp(static_cast<int>(anchor.x)-width/2,left,right-width);
        int y=anchor.y>=bottom?bottom-height-gap:std::clamp(static_cast<int>(anchor.y)-height-gap,top,bottom-height);
        y=std::clamp(y,top,bottom-height);
        panel.AppWindow().MoveAndResize({x,y,width,height});panelVisible=true;panel.Activate();
    }
    void show_settings(int page=0){
        if(quitting)return;nextMountPoll=0;nextCapacityPoll=0;hide_panel();navigation.SelectedIndex(page);settingsVisible=true;settings.Activate();if(iconState>=0)apply_taskbar_overlay(iconState);
    }
    void tray_context(){
        HMENU menu=CreatePopupMenu();if(!menu)return;
        // Use the cached mount list populated by the background poll; opening
        // the tray menu must not block the UI thread on a CLI call. Kick off a
        // refresh for the next open (and for the selected action).
        if(!mountBusy&&!mountStatusBusy){nextMountPoll=0;refresh_mount_status();}
        auto openLabel=ui::tr(L"Open CloudSync"),settingsLabel=ui::tr(L"Settings"),pauseLabel=ui::tr(paused?L"Resume syncing":L"Pause syncing"),folderLabel=ui::tr(L"Open folder"),quitLabel=ui::tr(L"Quit CloudSync");
        AppendMenuW(menu,MF_STRING,1,openLabel.c_str());AppendMenuW(menu,MF_STRING,2,settingsLabel.c_str());
        AppendMenuW(menu,MF_SEPARATOR,0,nullptr);
        AppendMenuW(menu,MF_STRING,3,pauseLabel.c_str());if(!child)EnableMenuItem(menu,3,MF_BYCOMMAND|MF_GRAYED);
        AppendMenuW(menu,MF_STRING,4,folderLabel.c_str());
        if(!mountList.empty()){
            auto driveLabel=ui::tr(L"Open Cloud drive")+L" ("+mountList.front().mountpoint+L")";auto unmountLabel=ui::tr(L"Unmount Cloud drive");
            AppendMenuW(menu,MF_STRING,6,driveLabel.c_str());AppendMenuW(menu,MF_STRING,7,unmountLabel.c_str());
        }
        AppendMenuW(menu,MF_STRING,8,ui::tr(L"Mount or unmount Cloud drive…").c_str());
        AppendMenuW(menu,MF_STRING,5,quitLabel.c_str());
        POINT p{};GetCursorPos(&p);SetForegroundWindow(trayWindow);
        auto selected=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,p.x,p.y,0,trayWindow,nullptr);DestroyMenu(menu);PostMessageW(trayWindow,WM_NULL,0,0);
        safe([this,selected]{switch(selected){
            case 1:show_panel();break;case 2:show_settings();break;case 3:if(paused)resume();else pause_for(7200);break;case 4:open_folder();break;case 5:quit();break;
            case 6:if(!mountList.empty()){auto point=mountList.front().mountpoint;if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",point.c_str(),nullptr,nullptr,SW_SHOWNORMAL))<=32)throw std::runtime_error("cannot open Cloud drive");}break;
            case 7:unmount_drive();break;case 8:show_settings(0);break;
        }});
    }
    void tray_add(){
        if(!trayIcon)trayIcon=make_cloud_icon(3);
        NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP|NIF_SHOWTIP;n.uCallbackMessage=trayMessage;n.hIcon=trayIcon;
        wcscpy_s(n.szTip,L"CloudSync");trayAdded=Shell_NotifyIconW(NIM_ADD,&n)!=FALSE;
        if(trayAdded){n.uVersion=NOTIFYICON_VERSION_4;Shell_NotifyIconW(NIM_SETVERSION,&n);tray_update(iconState<0?3:iconState,status.Text());}
    }
    static LRESULT CALLBACK tray_proc(HWND h,UINT msg,WPARAM w,LPARAM l){
        if(msg==WM_NCCREATE){SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));}
        auto self=reinterpret_cast<App*>(GetWindowLongPtrW(h,GWLP_USERDATA));
        if(self){
            if(msg==self->taskbarCreated){self->trayAdded=false;self->tray_add();return 0;}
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
            if(msg==trayMessage){auto event=LOWORD(l);if(event==WM_CONTEXTMENU){self->tray_context();return 0;}if(event==NIN_SELECT||event==NIN_KEYSELECT){self->safe([self]{if(self->panelVisible)self->hide_panel();else self->show_panel();});return 0;}}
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
    }
    void build_panel(){
        trace("panel: create window");panel=Window();panel.Title(L"CloudSync");
        trace("panel: apply backdrop");panel.SystemBackdrop(DesktopAcrylicBackdrop());
        trace("panel: configure presenter");auto aw=panel.AppWindow();aw.IsShownInSwitchers(false);
        if(auto p=aw.Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>()){p.SetBorderAndTitleBar(false,false);p.IsResizable(false);p.IsMaximizable(false);p.IsMinimizable(false);p.IsAlwaysOnTop(true);}
        trace("panel: build layout");auto layout=Grid();row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);
        auto header=Grid();header.Padding({16,12,12,10});header.ColumnSpacing(10);col_def(header,GridUnitType::Auto);col_def(header,GridUnitType::Star);col_def(header,GridUnitType::Auto);
        auto logo=glyph(L"\uE753",24);logo.Foreground(brush(30,120,214));header.Children().Append(logo);
        auto title=StackPanel();title.Spacing(2);title.Children().Append(text(L"CloudSync",16,true));accountLabel=subdued(L"Personal workspace",12);ellipsis(accountLabel);title.Children().Append(accountLabel);Grid::SetColumn(title,1);header.Children().Append(title);
        auto gear=icon_button(L"Help & settings",L"\uE713");gearButton=gear;Grid::SetColumn(gear,2);header.Children().Append(gear);layout.Children().Append(header);
        auto menu=MenuFlyout();settingsMenu=menu;
        menu.Placement(Microsoft::UI::Xaml::Controls::Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        auto item=[this,&menu](hstring title,hstring symbol,std::function<void()> action){MenuFlyoutItem i;i.Text(hstring(ui::tr(std::wstring(title))));i.Icon(glyph(symbol));i.Click([this,action](auto&&,auto&&){safe(action);});menu.Items().Append(i);return i;};
        item(L"Settings",L"\uE713",[this]{show_settings();});item(L"Sync now",L"\uE895",[this]{sync_now();});
        pauseOptions=MenuFlyout();
        pauseOptions.Placement(Microsoft::UI::Xaml::Controls::Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        pauseOptions.Opened([this](auto&&,auto&&){menuOpen=true;});
        pauseOptions.Closed([this](auto&&,auto&&){menuOpen=false;});
        for(auto const& [label,seconds]:std::vector<std::pair<hstring,uint64_t>>{{L"Pause for 2 hours",7200},{L"Pause for 8 hours",28800},{L"Pause for 24 hours",86400},{L"Pause until resumed",0}}){
            MenuFlyoutItem i;i.Text(hstring(ui::tr(std::wstring(label))));i.Icon(glyph(L"\uE769"));
            i.Click([this,seconds](auto&&,auto&&){safe([this,seconds]{pause_for(seconds);});});
            pauseOptions.Items().Append(i);if(!firstPauseItem)firstPauseItem=i;
        }
        pauseCommand=item(L"Pause syncing…",L"\uE769",[this]{
            if(settingsMenu.IsOpen()){openingPause=true;settingsMenu.Hide();}
            else pauseOptions.ShowAt(gearButton);
        });
        resumeItem=item(L"Resume syncing",L"\uE768",[this]{resume();});menu.Items().Append(MenuFlyoutSeparator());item(L"Quit CloudSync",L"\uE8BB",[this]{quit();});
        menu.Opened([this](auto&&,auto&&){menuOpen=true;});
        menu.Closed([this](auto&&,auto&&){
            if(openingPause){
                openingPause=false;
                if(!gearButton.DispatcherQueue().TryEnqueue([this]{safe([this]{if(panelVisible&&!quitting)pauseOptions.ShowAt(gearButton);});}))menuOpen=false;
            }else menuOpen=false;
        });
        gear.Click([gear,menu,this](auto&&,auto&&){pauseCommand.IsEnabled(child&&!paused);resumeItem.IsEnabled(child&&paused);menu.ShowAt(gear);});
        auto stateBox=Grid();stateBox.Padding({16,12,16,15});stateBox.ColumnSpacing(10);col_def(stateBox,GridUnitType::Auto);col_def(stateBox,GridUnitType::Star);
        auto symbol=Grid();symbol.Width(28);symbol.Height(28);statusIcon=glyph(L"\uE73E",24);symbol.Children().Append(statusIcon);
        progress=ProgressRing();progress.Width(25);progress.Height(25);progress.IsActive(false);progress.Visibility(Visibility::Collapsed);symbol.Children().Append(progress);stateBox.Children().Append(symbol);
        auto labels=StackPanel();labels.Spacing(4);status=text(L"Not connected",17,true);detail=subdued(L"Connect to a server to start syncing.",12);labels.Children().Append(status);labels.Children().Append(detail);Grid::SetColumn(labels,1);stateBox.Children().Append(labels);Grid::SetRow(stateBox,1);layout.Children().Append(stateBox);
        auto capacityPanelCard=Border();capacityPanelCard.Padding({16,8,16,10});capacityPanelCard.Background(brush(128,128,128,10));capacityPanelCard.Child(make_capacity_view(capacityPanel,true));Grid::SetRow(capacityPanelCard,2);layout.Children().Append(capacityPanelCard);
        auto activityGrid=Grid();row_def(activityGrid,GridUnitType::Auto);row_def(activityGrid,GridUnitType::Star);
        auto heading=Grid();heading.Padding({16,8,16,8});heading.Background(brush(128,128,128,16));heading.Children().Append(text(L"Recent activity",12,true));activityGrid.Children().Append(heading);
        recent=StackPanel();auto scroll=ScrollViewer();scroll.Content(recent);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);Grid::SetRow(scroll,1);activityGrid.Children().Append(scroll);Grid::SetRow(activityGrid,3);layout.Children().Append(activityGrid);render_recent();
        auto footer=StackPanel();footer.Spacing(8);footer.Padding({0,0,0,10});footer.Children().Append(separator());summary=subdued(L"No workspace connected",12);summary.TextAlignment(TextAlignment::Center);footer.Children().Append(summary);
        auto buttons=Grid();buttons.Padding({8,0,8,0});buttons.ColumnSpacing(6);for(int i=0;i<3;++i)col_def(buttons,GridUnitType::Star);
        auto action=[&](int col,hstring label,hstring symbol,std::function<void()> f){
            auto b=Button();b.HorizontalAlignment(HorizontalAlignment::Stretch);b.Background(brush(0,0,0,0));b.Padding({4,8,4,8});
            auto p=StackPanel();p.Spacing(6);p.HorizontalAlignment(HorizontalAlignment::Center);auto icon=glyph(symbol,20);icon.HorizontalAlignment(HorizontalAlignment::Center);p.Children().Append(icon);auto t=text(label,12);t.TextAlignment(TextAlignment::Center);p.Children().Append(t);b.Content(p);Automation::AutomationProperties::SetName(b,hstring(ui::tr(std::wstring(label))));
            b.Click([this,f](auto&&,auto&&){safe(f);});Grid::SetColumn(b,col);buttons.Children().Append(b);
        };
        action(0,L"Open folder",L"\uE8B7",[this]{open_folder();});action(1,L"View online",L"\uE774",[this]{open_online();});action(2,L"Sync now",L"\uE895",[this]{sync_now();});
        footer.Children().Append(buttons);Grid::SetRow(footer,4);layout.Children().Append(footer);trace("panel: set content");panel.Content(layout);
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
    UIElement folder_field(TextBox const& box){
        box.AcceptsReturn(true);box.TextWrapping(TextWrapping::Wrap);
        box.MinHeight(64);box.MaxHeight(128);
        auto sanitizing=std::make_shared<bool>(false);
        ToolTipService::SetToolTip(box,box_value(box.Text()));
        box.TextChanged([box,sanitizing](auto const& sender,auto&&){
            auto field=sender.template as<TextBox>();auto value=std::wstring(field.Text());
            std::wstring cleaned;cleaned.reserve(value.size());bool hadBreak=false;
            for(wchar_t ch:value){
                if(ch==L'\r'||ch==L'\n'){hadBreak=true;continue;}
                cleaned.push_back(ch);
            }
            if(hadBreak)while(!cleaned.empty()&&(cleaned.back()==L' '||cleaned.back()==L'\t'))cleaned.pop_back();
            if(cleaned!=value){
                if(*sanitizing)return;
                *sanitizing=true;field.Text(hstring(cleaned));*sanitizing=false;
                ToolTipService::SetToolTip(field,box_value(hstring(cleaned)));return;
            }
            ToolTipService::SetToolTip(field,box_value(hstring(value)));
        });
        auto row=Grid();row.ColumnSpacing(8);col_def(row,GridUnitType::Star);col_def(row,GridUnitType::Auto);row.Children().Append(box);auto select=button(L"Browse…");select.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(select,1);row.Children().Append(select);select.Click([this,box](auto&&,auto&&){safe([this,box]{browse(box);});});return row;
    }
    static std::wstring friendly_storage_summary(StorageJson const& json){
        auto options=storage_map(json,L"options");auto backend=std::wstring(json.GetNamedString(L"backend"));
        if(backend==L"wps"){
        auto scope=options.contains(L"scope")?options.at(L"scope"):L"drive";
        auto cloud=options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true"?ui::tr(L" · Files On-Demand"):L"";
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
    void refresh_storage_summary(){
        if(!storageSummary)return;
        try{
            auto path=std::wstring(storageConfig.Text());
            if(path.empty()){storageSummary.Text(ui::htr(L"No storage configured"));return;}
            auto json=read_storage_json(fs::path(path));
            storageSummary.Text(hstring(friendly_storage_summary(json)));
        }catch(...){storageSummary.Text(ui::htr(L"Configuration file is unavailable or invalid"));}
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
            bool cloudEnabled=valid&&options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true";
            wpsCloudSummary.Text(hstring(cloud_files_state(cloudEnabled,wps_cloud_filter_supported())));
            wpsCloudSummary.Visibility(valid?Visibility::Visible:Visibility::Collapsed);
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
        auto policy=wps_thumbnail_policy(cloud_preview_config());
        if(policy==L"cloud_first"||policy==L"local_first")return policy;
        return L"local";
    }
    int latest_cloud_activity_index() const{
        for(size_t i=0;i<events.size();++i)if(events[i].action!=L"removed"&&!events[i].path.empty())return static_cast<int>(i);
        return -1;
    }
    void update_cloud_preview_controls(){
        if(!cloudPreview.card)return;
        auto m=mode();
        cloudPreview.card.Visibility(m==3?Visibility::Visible:Visibility::Collapsed);
        if(!cloudPreview.server)return;
        std::wstring serverState;bool serverError=false;
        if(cloudServerReady&&!cloudServerEndpoint.empty())serverState=ui::tr(L"Cloud media server ready on loopback (authenticated).");
        else if(cloudServer&&!cloudServerStopping)serverState=ui::tr(L"Starting the local cloud media server…");
        else if(!cloudServerError.empty()){serverState=ui::tr(L"Cloud media server unavailable: ")+capped_text(cloudServerError,240);serverError=true;}
        else if(m!=3||!child)serverState=ui::tr(L"Connect WPS 365 to start the local cloud media server.");
        else serverState=ui::tr(L"The local cloud media server is not running. Choose Load preview to retry.");
        cloudPreview.server.Text(hstring(serverState));
        if(serverError)cloudPreview.server.Foreground(critical_brush(settings_theme()));else cloudPreview.server.ClearValue(TextBlock::ForegroundProperty());
        Automation::AutomationProperties::SetLiveSetting(cloudPreview.server,Automation::Peers::AutomationLiveSetting::Polite);
        bool active=m==3&&!cloudPreviewBusy&&!quitting;
        if(cloudPreview.load)cloudPreview.load.IsEnabled(active&&(child||cloudServer));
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
            cloudPreview.note.Text(hstring(ui::tr(L"Choose a file in your WPS 365 workspace, or use the latest recent file, to view its cloud thumbnail and cloud properties.")+L" "+ui::tr(L"Thumbnail policy: ")+policy+L"."));
            cloudPreview.note.Visibility(Visibility::Visible);return;
        }
        auto shown=fs::path(cloudPreviewResult.path).filename().wstring();
        cloudPreview.status.Text(hstring(shown.empty()?cloudPreviewResult.path:shown));cloudPreview.status.ClearValue(TextBlock::ForegroundProperty());
        if(cloudPreviewResult.thumbnailOk){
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
        cloudPreview.card=setting_card(L"WPS cloud preview",L"View a synced file's WPS cloud thumbnail and cloud properties without downloading its content. The preview uses an authenticated loopback-only local server managed with WPS 365.",content);
        Automation::AutomationProperties::SetAutomationId(cloudPreview.card,hstring(L"WpsCloudPreviewCard"));
        update_cloud_preview_controls();apply_cloud_preview_result();return cloudPreview.card;
    }
    void start_cloud_media_server(){
        if(mode()!=3||!child||activeRoot.empty()||activeState.empty())throw std::runtime_error("Connect WPS 365 before starting the cloud media server.");
        auto config=cloud_preview_config();std::error_code ec;
        if(config.empty()||!fs::is_regular_file(fs::path(config),ec)||ec)throw std::runtime_error("The WPS 365 storage configuration is unavailable.");
        stop_cloud_media_server_now();
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe,ec)||ec)throw std::runtime_error("cloudsync.exe must be beside CloudSyncDesktop.exe");
        if(cloudMediaToken.empty())cloudMediaToken=load_or_create_cloud_media_token();
        fs::remove(activeState/L"cloud-media.stop.request",ec);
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
        cloudServerPending.clear();cloudServerEndpoint.clear();cloudServerPort=0;cloudServerError.clear();cloudServerReady=false;cloudServerStopping=false;cloudServerStartedAt=unix_time();cloudServerStopAt=0;
        add_log(L"Starting the local WPS cloud media server.");
        update_cloud_preview_controls();
    }
    void request_cloud_media_stop(){
        if(!cloudServer){cloudServerReady=false;cloudServerEndpoint.clear();cloudServerPort=0;return;}
        cloudServerStopping=true;cloudServerStopAt=unix_time();cloudServerReady=false;cloudServerEndpoint.clear();cloudServerPort=0;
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
        cloudServerReady=false;cloudServerStopping=false;cloudServerEndpoint.clear();cloudServerPort=0;cloudServerPending.clear();cloudServerStopAt=0;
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
                if(!cloudServerReady){
                    std::wstring endpoint;unsigned short port=0;
                    if(parse_cloud_listening_endpoint(line,endpoint,port)){
                        cloudServerEndpoint=endpoint;cloudServerPort=port;cloudServerReady=true;cloudServerError.clear();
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
            cloudServerReady=false;cloudServerEndpoint.clear();cloudServerPort=0;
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
        if(snap.status!=200)return fail(ui::tr(L"Could not read the WPS synchronized index.")+L" (HTTP "+std::to_wstring(snap.status)+L")");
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
        if(thumb.status==200&&!thumb.body.empty()){
            result.thumbnailOk=true;result.thumbnail=std::move(thumb.body);
            auto source=lower_copy(trim_copy(thumb.thumbnailSource));
            if(source==L"cloud"){
                result.thumbnailSource=L"cloud";
                result.thumbnailNote=ui::tr(L"Cloud thumbnail from WPS. The file content was not downloaded.");
            }else{
                result.thumbnailSource=L"local";
                if(policy==L"local")result.thumbnailNote=ui::tr(L"Local thumbnail only: the thumbnail policy is 'local'. Set options.thumbnail_policy to 'cloud_first' to try WPS cloud thumbnails.");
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
            result.thumbnailNote=ui::tr(L"Thumbnail request failed.")+L" (HTTP "+std::to_wstring(thumb.status)+L") "+ui::tr(L"Thumbnail policy: ")+policy+L".";
        }
        auto props=cloud_http_get(L"/v1/wps/properties?"+query,port,token,4*1024*1024);
        if(props.status==200&&!props.body.empty()){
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
            apply_cloud_preview_result();update_cloud_preview_controls();
            if(cloudPreviewResult.thumbnailOk&&!cloudPreviewResult.thumbnail.empty()){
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
                    if(cloudPreview.imageFrame)cloudPreview.imageFrame.Visibility(Visibility::Visible);
                }catch(...){
                    if(request==cloudPreviewRequest&&!quitting){
                        if(cloudPreview.imageFrame)cloudPreview.imageFrame.Visibility(Visibility::Collapsed);
                        if(cloudPreview.note){cloudPreview.note.Text(ui::htr(L"The thumbnail image could not be decoded."));cloudPreview.note.Visibility(Visibility::Visible);}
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
    UIElement make_capacity_view(CapacityView& view,bool compact){
        view.compact=compact;
        auto content=StackPanel();content.Spacing(6);
        auto top=Grid();top.ColumnSpacing(8);col_def(top,GridUnitType::Star);col_def(top,GridUnitType::Auto);col_def(top,GridUnitType::Auto);
        view.summary=text(L"Storage usage",compact?14:16,true);view.summary.TextWrapping(TextWrapping::Wrap);
        if(!compact)heading(view.summary);
        Automation::AutomationProperties::SetAutomationId(view.summary,hstring(compact?L"PanelStorageSummary":L"SettingsStorageSummary"));
        top.Children().Append(view.summary);
        view.progress=ProgressRing();view.progress.Width(16);view.progress.Height(16);view.progress.IsActive(false);view.progress.Visibility(Visibility::Collapsed);view.progress.VerticalAlignment(VerticalAlignment::Center);Grid::SetColumn(view.progress,1);top.Children().Append(view.progress);
        view.refresh=icon_button(L"Refresh storage usage",L"\uE72C");view.refresh.VerticalAlignment(VerticalAlignment::Center);Grid::SetColumn(view.refresh,2);top.Children().Append(view.refresh);
        Automation::AutomationProperties::SetAutomationId(view.refresh,hstring(compact?L"PanelStorageRefresh":L"SettingsStorageRefresh"));
        view.refresh.Click([this](auto&&,auto&&){refresh_capacity(true);});
        content.Children().Append(top);
        view.bar=ProgressBar();view.bar.Minimum(0);view.bar.Maximum(100);view.bar.Value(0);view.bar.Height(8);view.bar.Foreground(brush(31,121,218));view.bar.Visibility(Visibility::Collapsed);view.bar.Margin({0,2,0,2});
        Automation::AutomationProperties::SetAutomationId(view.bar,hstring(compact?L"CapacityBarPanel":L"CapacityBarSettings"));
        Automation::AutomationProperties::SetName(view.bar,hstring(ui::tr(L"Storage used")));
        content.Children().Append(view.bar);
        view.detail=subdued(L"",12);view.detail.TextWrapping(TextWrapping::Wrap);view.detail.Visibility(Visibility::Collapsed);content.Children().Append(view.detail);
        view.source=subdued(L"",12);view.source.TextWrapping(TextWrapping::Wrap);view.source.Visibility(Visibility::Collapsed);content.Children().Append(view.source);
        view.status=subdued(L"",12);view.status.TextWrapping(TextWrapping::Wrap);view.status.Visibility(Visibility::Collapsed);Automation::AutomationProperties::SetLiveSetting(view.status,Automation::Peers::AutomationLiveSetting::Polite);content.Children().Append(view.status);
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
                if(s==L"provider-quota")return ui::tr(L"storage provider quota");
                if(s==L"workspace-usage")return ui::tr(L"workspace usage");
                return s.empty()?ui::tr(L"storage backend"):s;
            };
            if(loading){
                summary=ui::tr(L"Checking storage usage…");detail=ui::tr(L"Contacting the storage backend. This can take a moment.");
            }else if(capacity.state==L"ok"){
                auto total=capacity.total,used=capacity.used,free=capacity.free;
                bool haveUsed=capacity.hasUsed,haveTotal=capacity.hasTotal,haveFree=capacity.hasFree;
                if(haveTotal&&!haveUsed&&haveFree&&total>=free){used=total-free;haveUsed=true;}
                if(haveTotal&&haveUsed&&!haveFree&&total>=used){free=total-used;haveFree=true;}
                if(haveTotal&&haveUsed&&total>0){
                    percent=capacity.hasPercent?capacity.percent:static_cast<double>(used)*100.0/static_cast<double>(total);
                    percent=std::clamp(percent,0.0,100.0);showBar=true;
                    std::wostringstream pct;pct<<std::fixed<<std::setprecision(1)<<percent;
                    if(ui::chinese()){
                        summary=L"已使用 "+size_text(used)+L"，共 "+size_text(total);
                        detail=L"可用 "+size_text(haveFree?free:0)+L" · 已使用 "+pct.str()+L"%";
                    }else{
                        summary=size_text(used)+L" of "+size_text(total)+L" used";
                        detail=size_text(haveFree?free:0)+L" free · "+pct.str()+L"% used";
                    }
                }else if(haveUsed||capacity.hasWorkspace){
                    auto amount=haveUsed?used:capacity.workspace;
                    summary=(ui::chinese()?L"工作区已使用 ":(L"Workspace uses "))+size_text(amount);
                    detail=ui::tr(L"Total storage capacity isn't reported by this backend.");
                }else{
                    summary=ui::tr(L"Storage usage unavailable");
                    detail=ui::tr(L"Total storage capacity isn't reported by this backend.");
                }
                if(!capacity.backend.empty()||!capacity.source.empty())source=ui::tr(L"Source: ")+backendLabel()+L" · "+sourceLabel();
                if(!capacity.detail.empty())status=capped_text(capacity.detail,240);
            }else if(capacity.state==L"unknown"||capacity.state==L"unsupported"){
                summary=ui::tr(L"Storage usage unavailable");
                if(capacity.hasWorkspace&&capacity.workspace>0)detail=ui::tr(L"Workspace uses ")+size_text(capacity.workspace);
                if(!capacity.detail.empty()){if(!detail.empty())detail+=L" · ";detail+=capped_text(capacity.detail,240);}
                if(detail.empty())detail=ui::tr(L"Total storage capacity isn't reported by this backend.");
                if(!capacity.backend.empty()||!capacity.source.empty())source=ui::tr(L"Source: ")+backendLabel()+L" · "+sourceLabel();
                status=ui::tr(L"Quota information is unavailable for this backend.");
            }else{
                error=true;summary=ui::tr(L"Couldn't load storage usage");
                if(!capacity.detail.empty())detail=capped_text(capacity.detail,240);
                if(!capacity.error.empty()){if(!detail.empty())detail+=L" · ";detail+=capped_text(capacity.error,300);}
                if(detail.empty())detail=ui::tr(L"Check your connection and try again.");
                if(!capacity.backend.empty()||!capacity.source.empty())source=ui::tr(L"Source: ")+backendLabel()+L" · "+sourceLabel();
                status=ui::tr(L"Refresh to check storage usage again.");
            }
            if(v.compact){
                if(!status.empty()){detail=detail.empty()?status:detail+L" · "+status;status.clear();}
            }
            v.summary.Text(hstring(summary));
            v.bar.Visibility(showBar?Visibility::Visible:Visibility::Collapsed);
            v.bar.Value(showBar?percent:0.0);
            Automation::AutomationProperties::SetName(v.bar,hstring(ui::tr(L"Storage used")));
            Automation::AutomationProperties::SetHelpText(v.bar,hstring(summary));
            v.detail.Text(hstring(detail));v.detail.Visibility(detail.empty()?Visibility::Collapsed:Visibility::Visible);
            v.source.Text(hstring(source));v.source.Visibility((!v.compact&&!source.empty())?Visibility::Visible:Visibility::Collapsed);
            v.status.Text(hstring(status));v.status.Visibility((!v.compact&&!status.empty())?Visibility::Visible:Visibility::Collapsed);
            if(error&&!v.compact)v.status.Foreground(critical_brush(theme));else v.status.ClearValue(TextBlock::ForegroundProperty());
            v.progress.IsActive(loading);v.progress.Visibility(loading?Visibility::Visible:Visibility::Collapsed);
            v.refresh.IsEnabled(!loading);
        };
        apply(capacitySettings,settings_theme());apply(capacityPanel,panel_theme());
    }
    winrt::fire_and_forget refresh_capacity(bool announce=false){
        if(capacityBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto m=mode();auto cfg=storageConfig?trim_copy(std::wstring(storageConfig.Text())):std::wstring{};
        auto folder=child&&!activeRoot.empty()?activeRoot.wstring():(root?trim_copy(std::wstring(root.Text())):std::wstring{});
        auto index=child&&!activeState.empty()?activeState.wstring():(state?trim_copy(std::wstring(state.Text())):std::wstring{});
        std::wstring args,storage;std::error_code ec;
        if(m==1||m==3){
            if(cfg.empty()||!fs::is_regular_file(fs::path(cfg),ec)||ec){
                capacity=CapacityInfo{};capacity.state=L"unknown";capacity.detail=ui::tr(L"Choose a direct-storage or WPS 365 configuration in Account to check storage usage.");apply_capacity();co_return;
            }
            args=L"storage-usage --storage "+quote(cfg)+L" --json";
            if(!folder.empty()&&fs::is_directory(fs::path(folder),ec)&&!ec)args+=L" --root "+quote(folder);
            if(m==3&&!index.empty())args+=L" --state "+quote(index);
            storage=cfg;
        }else{
            if(folder.empty()||!fs::is_directory(fs::path(folder),ec)||ec){
                capacity=CapacityInfo{};capacity.state=L"unknown";capacity.detail=ui::tr(L"Choose an existing CloudSync folder in Account to check storage usage.");apply_capacity();co_return;
            }
            args=L"storage-usage --root "+quote(folder)+L" --json";
            if(!index.empty())args+=L" --state "+quote(index);
        }
        capacityBusy=true;apply_capacity();
        std::string output,error;bool ok=false;
        co_await winrt::resume_background();
        try{output=run_agent(args,L"",storage);ok=true;}catch(std::exception const& e){error=e.what();}
        co_await ui;capacityBusy=false;
        CapacityInfo next=parse_capacity(ok?output:error);
        if(!next.valid){next=CapacityInfo{};next.state=L"error";next.error=capped_text(widen_text(ok?output:error),400);}
        if(next.state==L"error"&&next.error.empty())next.error=next.detail;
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
        if(unmountButton)unmountButton.IsEnabled(!busy&&!mountList.empty());
        if(mountRefreshButton)mountRefreshButton.IsEnabled(!busy);
        if(mountNextLetter)mountNextLetter.IsEnabled(!busy);
    }
    winrt::fire_and_forget refresh_mount_status(bool announce=false){
        if(mountStatusBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        mountStatusBusy=true;update_mount_controls();
        std::string output;std::wstring error;
        co_await winrt::resume_background();
        try{output=run_agent(L"mount-status --json");}catch(std::exception const& e){error=widen_text(e.what());}
        co_await ui;mountStatusBusy=false;
        if(error.empty()){
            auto snapshot=parse_mount_status(output);
            if(snapshot.available){mountStatusAvailable=true;mountStatusError.clear();mountList=std::move(snapshot.mounts);staleMountList=std::move(snapshot.stale);}
            else{mountStatusAvailable=false;mountStatusError=ui::tr(L"The drive status response was not recognized.");mountList.clear();staleMountList.clear();}
        }else{
            mountStatusAvailable=false;mountList.clear();staleMountList.clear();
            std::wstring parsedError=error;
            try{auto parsed=Windows::Data::Json::JsonObject::Parse(hstring(error));auto field=json_string(parsed,L"error");if(!field.empty())parsedError=field;}catch(...){}
            mountStatusError=capped_text(parsedError,400);
        }
        nextMountPoll=unix_time()+((settingsVisible||panelVisible)?(mountStatusAvailable?5:10):15);
        update_mount_controls();
        if(announce)trace(std::string("mount status: ")+(mountStatusAvailable?"available":"error")+" count="+std::to_string(mountList.size()));
    }
    winrt::fire_and_forget mount_drive(){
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
            try{output=run_agent(args,L"",environmentStorage);ok=true;}catch(std::exception const& e){error=widen_text(e.what());}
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
        if(mountBusy||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        if(mountList.empty()){settings_message(L"No mounted CloudSync drive was found. Refresh the drive status and try again.",2);co_return;}
        auto wanted=normalize_mount_point(std::wstring(mountPoint.Text()));
        std::wstring point;
        for(auto const& mount:mountList)if(!wanted.empty()&&same_text_ci(normalize_mount_point(mount.mountpoint),wanted)){point=normalize_mount_point(mount.mountpoint);break;}
        if(point.empty())point=normalize_mount_point(mountList.front().mountpoint);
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
        auto browsePoint=button(L"Browse…");browsePoint.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(browsePoint,2);pointRow.Children().Append(browsePoint);
        browsePoint.Click([this](auto&&,auto&&){safe([this]{browse(mountPoint);});});
        mountNextLetter.Click([this](auto&&,auto&&){safe([this]{auto next=next_free_drive_letter();if(next.empty())throw std::runtime_error("No free drive letter is available. Choose an existing folder as the mount point.");mountPoint.Text(hstring(next));});});
        body.Children().Append(pointRow);
        body.Children().Append(subdued(L"Use a free drive letter such as R: (recommended) for a network drive, or a not-yet-existing folder path for a local WinFsp junction. Network drives appear in File Explorer under This PC.",12));
        mountNetwork=toggle(L"Mount as a network drive (recommended)",load_setting(L"MountNetwork",L"1")==L"1");Automation::AutomationProperties::SetAutomationId(mountNetwork,hstring(L"MountNetworkMode"));mountNetwork.Toggled([this](auto&&,auto&&){update_mount_controls();});body.Children().Append(mountNetwork);
        mountCacheMode=ComboBox();mountCacheMode.Header(box_value(ui::htr(L"Cache mode")));mountCacheMode.HorizontalAlignment(HorizontalAlignment::Stretch);Automation::AutomationProperties::SetAutomationId(mountCacheMode,hstring(L"MountCacheMode"));
        for(auto name:{L"Auto — tuned per backend (recommended)",L"Off",L"Minimal",L"Writes",L"Full"})mountCacheMode.Items().Append(box_value(ui::htr(name)));
        mountCacheMode.SelectedIndex(std::clamp(mount_cache_mode_index(load_setting(L"MountCacheMode",L"auto")),0,4));body.Children().Append(mountCacheMode);
        mountCacheSize=TextBox();mountCacheSize.Header(box_value(ui::htr(L"Cache size limit")));mountCacheSize.PlaceholderText(ui::htr(L"Auto (backend-tuned)"));mountCacheSize.Text(hstring(load_setting(L"MountCacheSize")));Automation::AutomationProperties::SetAutomationId(mountCacheSize,hstring(L"MountCacheSize"));body.Children().Append(mountCacheSize);
        mountCacheDir=TextBox();mountCacheDir.Header(box_value(ui::htr(L"Cache folder (optional)")));mountCacheDir.PlaceholderText(ui::htr(L"Automatic (%LOCALAPPDATA%\\CloudSync\\mount-cache)"));mountCacheDir.Text(hstring(load_setting(L"MountCacheDir")));Automation::AutomationProperties::SetAutomationId(mountCacheDir,hstring(L"MountCacheDir"));body.Children().Append(mountCacheDir);
        mountReadOnly=toggle(L"Mount as read-only",load_setting(L"MountReadOnly",L"0")==L"1");Automation::AutomationProperties::SetAutomationId(mountReadOnly,hstring(L"MountReadOnly"));body.Children().Append(mountReadOnly);
        auto actions=Grid();actions.ColumnSpacing(8);col_def(actions,GridUnitType::Star);col_def(actions,GridUnitType::Star);
        mountButton=button(L"Mount cloud drive");Automation::AutomationProperties::SetAutomationId(mountButton,hstring(L"MountDrive"));mountButton.Background(brush(23,110,199));mountButton.Foreground(brush(255,255,255));mountButton.HorizontalAlignment(HorizontalAlignment::Stretch);
        unmountButton=button(L"Unmount drive");Automation::AutomationProperties::SetAutomationId(unmountButton,hstring(L"UnmountDrive"));unmountButton.HorizontalAlignment(HorizontalAlignment::Stretch);Grid::SetColumn(unmountButton,1);
        mountButton.Click([this](auto&&,auto&&){mount_drive();});unmountButton.Click([this](auto&&,auto&&){unmount_drive();});
        actions.Children().Append(mountButton);actions.Children().Append(unmountButton);body.Children().Append(actions);
        body.Children().Append(subdued(L"Cloud drives use WinFsp. Mounting does not change your synchronization settings. Unmount targets the drive in the box above when it is mounted; otherwise it unmounts the first mounted CloudSync drive.",12));
        mountCard=setting_card(L"Cloud drive",L"Mount CloudSync storage as a virtual drive in File Explorer. Network drive is the default; cache settings follow the backend automatically unless you override them.",body);
        update_mount_controls();
        return mountCard;
    }
    struct WpsFormData{
        std::wstring cookie;
        std::vector<std::wstring> folders;
        std::wstring root,state;
        unsigned interval=0;
        bool foldersScope=false,deleteBoth=true,cloudFiles=false;
        std::wstring conflictPolicy=L"copy";
    };
    static bool wps_busy(std::shared_ptr<wps_ui::WpsSetup> const& s){
        return s&&(s->verifying||s->testing||s->saving);
    }
    std::vector<std::wstring> effective_wps_folders(std::shared_ptr<wps_ui::WpsSetup> const& s) const{
        std::vector<std::wstring> result;if(!s)return result;
        std::set<std::wstring> selected(s->selectedKeys.begin(),s->selectedKeys.end());
        std::vector<bool> effective(s->rows.size(),false);
        std::set<std::wstring> known;
        auto group_of=[](std::wstring const& key){return key.substr(0,key.find(L':'));};
        auto row_group=[&](size_t index){return std::to_wstring(s->rows[index].folder.group_id);};
        for(size_t i=0;i<s->rows.size();++i){
            auto const& row=s->rows[i];auto key=wps_ui::folder_key(row.folder);known.insert(key);
            bool has_ancestor=row.parent>=0&&static_cast<size_t>(row.parent)<i&&effective[static_cast<size_t>(row.parent)];
            effective[i]=selected.contains(key)&&!has_ancestor;
            if(effective[i])result.push_back(key);
        }
        // Keep a previously saved selection whose row fell outside a truncated
        // or changed folder listing, unless a selected space root covers it.
        for(auto const& key:s->selectedKeys){
            if(known.contains(key))continue;
            bool covered=false;
            for(size_t i=0;i<s->rows.size();++i)
                if(effective[i]&&s->rows[i].folder.is_space()&&row_group(i)==group_of(key)){covered=true;break;}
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
        data.deleteBoth=s->deleteBoth.IsOn();
        data.cloudFiles=s->cloudFiles.IsOn()&&s->cloudAvailable;
        data.conflictPolicy=(s->conflictCopies&&s->conflictCopies.IsOn())?L"copy":L"latest";
        if(for_save){
            if(data.root.empty()||!fs::is_directory(fs::path(data.root)))return L"Choose an existing local folder.";
            if(data.state.empty())return L"Choose an index directory for synchronization state.";
            data.interval=parse_interval(std::wstring(s->interval.Text()),10,3600,L"Enter a WPS 365 polling interval from 10 to 3600 seconds.");
        }
        return {};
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
        for(auto button:{s->openSignIn,s->paste,s->webSignIn,s->verify,s->test})if(button)button.IsEnabled(idle);
        if(s->webSignIn)s->webSignIn.IsEnabled(idle&&!wpsLoginOpen);
        if(s->cookie)s->cookie.IsEnabled(idle);
        if(s->scopeDrive)s->scopeDrive.IsEnabled(idle);
        if(s->scopeFolders)s->scopeFolders.IsEnabled(idle);
        if(s->root)s->root.IsEnabled(idle);
        if(s->state)s->state.IsEnabled(idle);
        if(s->interval)s->interval.IsEnabled(idle);
        if(s->deleteBoth)s->deleteBoth.IsEnabled(idle);
        if(s->cloudFiles)s->cloudFiles.IsEnabled(idle&&s->cloudAvailable);
        if(s->conflictCopies)s->conflictCopies.IsEnabled(idle);
        for(auto& row:s->rows)if(row.check)row.check.IsEnabled(idle&&s->scopeFolders&&toggle_checked(s->scopeFolders));
    }
    void update_wps_cloud_availability(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s||!s->cloudFiles)return;
        bool supported=wps_cloud_filter_supported();
        auto filesystem=volume_filesystem(wps_ui::trim_copy(std::wstring(s->root.Text())));
        bool ntfs=filesystem.empty()||_wcsicmp(filesystem.c_str(),L"NTFS")==0;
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
            else if(s->missingSaved>0)hint=std::to_wstring(s->missingSaved)+ui::tr(L" previously saved selection(s) were not in the loaded folder list and are kept. Selecting a parent covers everything inside it.");
            else hint=ui::tr(L"Check the folders and team spaces to sync. Selecting a parent covers everything inside it; children of a selected parent are skipped.");
            s->folderHint.Text(hstring(hint));
        }
        refresh_wps_controls(s);
    }
    void clear_wps_rows(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;
        if(s->folderPanel)s->folderPanel.Children().Clear();
        s->rows.clear();
    }
    void build_wps_rows(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s)return;clear_wps_rows(s);
        std::map<std::pair<long long,long long>,int> index;
        s->missingSaved=0;
        for(auto const& key:s->selectedKeys){
            bool found=false;
            for(auto const& folder:s->inspect.folders)if(wps_ui::folder_key(folder)==key){found=true;break;}
            if(!found)++s->missingSaved;
        }
        for(auto const& folder:s->inspect.folders){
            int parent=-1;
            if(!folder.is_space()){
                auto found=index.find({folder.group_id,folder.parent_id});
                if(found!=index.end())parent=found->second;
            }
            auto key=wps_ui::folder_key(folder);
            auto box=CheckBox();box.MinHeight(30);
            box.Margin({std::min(90.0,static_cast<double>(folder.depth)*18.0),0,0,2});
            auto label=raw_text(hstring(wps_ui::space_label(folder)),14);label.TextWrapping(TextWrapping::Wrap);label.MaxLines(2);label.TextTrimming(TextTrimming::CharacterEllipsis);label.MaxWidth(520);
            box.Content(label);box.IsChecked(std::find(s->selectedKeys.begin(),s->selectedKeys.end(),key)!=s->selectedKeys.end());
            Automation::AutomationProperties::SetName(box,hstring(ui::tr(L"Sync ")+folder.path));
            ToolTipService::SetToolTip(box,box_value(hstring(folder.path)));
            auto position=s->rows.size();
            auto toggled=[this,s,position](auto const& sender,auto&&){
                if(!s||s->closed||position>=s->rows.size())return;
                auto rowKey=wps_ui::folder_key(s->rows[position].folder);
                auto found=std::find(s->selectedKeys.begin(),s->selectedKeys.end(),rowKey);
                bool checked=false;
                if(auto control=sender.template as<CheckBox>()){auto state=control.IsChecked();checked=state&&state.Value();}
                if(checked){if(found==s->selectedKeys.end())s->selectedKeys.push_back(rowKey);}
                else if(found!=s->selectedKeys.end())s->selectedKeys.erase(found);
                update_wps_review(s);
            };
            box.Checked(toggled);box.Unchecked(toggled);
            s->rows.push_back({box,folder,parent});
            index[{folder.group_id,folder.file_id}]=static_cast<int>(position);
            s->folderPanel.Children().Append(box);
        }
        update_wps_scope(s);
    }
    void update_wps_review(std::shared_ptr<wps_ui::WpsSetup> const& s){
        if(!s||!s->reviewPanel)return;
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
        if(data.foldersScope){
            std::wstring scope=ui::tr(L"Selected folders and teams");
            if(!data.folders.empty()){
                scope+=L" ("+std::to_wstring(data.folders.size())+L")";
                size_t shown=0;for(auto const& key:data.folders){if(shown>=6){scope+=L", …";break;}for(auto const& row:s->rows)if(wps_ui::folder_key(row.folder)==key){scope+=(shown?L"; ":(L" · "))+row.folder.path;++shown;break;}}
            }
            add_row(L"Scope",scope,nullptr,false);
            if(s->inspect.truncated)add_row(L"Folder list warning",L"The WPS folder listing was truncated. Select a parent folder or team space to cover everything inside it.",warning_brush(theme));
            if(s->missingSaved>0)add_row(L"Saved selections",std::to_wstring(s->missingSaved)+ui::tr(L" selection(s) were not in the loaded list and are kept unchanged."),warning_brush(theme),false);
        }else add_row(L"Scope",ui::tr(L"Entire WPS drive — all accessible private and team spaces"),nullptr,false);
        add_row(L"Local folder",data.root.empty()?ui::tr(L"Not chosen"):data.root,nullptr,false);
        add_row(L"Index directory",data.state.empty()?ui::tr(L"Not chosen"):data.state,nullptr,false);
        add_row(L"Polling interval",wps_ui::trim_copy(std::wstring(s->interval.Text()))+ui::tr(L" seconds (minimum 10)"),nullptr,false);
        add_row(L"Propagate deletions",ui::tr(data.deleteBoth?L"Both directions — deletions on either side delete the counterpart":L"Off — deletions stay on the side where they happened"),data.deleteBoth?warning_brush(theme):nullptr,false);
        add_row(L"Files On-Demand",s->cloudAvailable?(data.cloudFiles?L"On — online-only files may hydrate when opened; locally created or edited files stay ordinary unless WPS sync marks them":L"Off — files download normally"):L"Unavailable on this PC (requires NTFS and Windows Cloud Filter) — files download normally");
        auto preserveConflicts=!s->conflictCopies||s->conflictCopies.IsOn();
        add_row(L"Conflicts",preserveConflicts
            ?L"Copies — the WPS original stays canonical, and your local edit is saved as “name (conflict copy <unix time>).ext” and uploaded on the next pass"
            :L"Newest edit wins — ties go to local; the other side is replaced. Only file/file conflicts; file/folder type changes still keep a copy");
        if(s->reviewHint)s->reviewHint.Text(hstring(problem.empty()?ui::tr(L"Ready to save. Save & connect stores this configuration and starts WPS 365 synchronization."):ui::tr(L"Before saving: ")+ui::tr(problem)));
    }
    std::shared_ptr<wps_ui::WpsSetup> make_wps_setup(){
        auto s=std::make_shared<wps_ui::WpsSetup>();
        auto settingsRoot=settings.Content().as<FrameworkElement>();
        auto theme=settingsRoot.ActualTheme();
        StorageJson saved;bool hasSaved=load_wps_config(saved,std::wstring(storageConfig.Text()));
        bool scopeFolders=false,deleteBoth=true,cloudPreferred=wps_cloud_filter_supported()&&nativeCloudPreference,conflictCopies=true;
        if(hasSaved){
            s->existingConfigPath=std::wstring(storageConfig.Text());
            auto options=storage_map(saved,L"options");auto credentials=storage_map(saved,L"credentials");
            scopeFolders=(options.contains(L"scope")?options.at(L"scope"):L"drive")==L"folders";
            if(scopeFolders)s->selectedKeys=wps_ui::split_folders(options.contains(L"folders")?options.at(L"folders"):L"");
            deleteBoth=!(options.contains(L"delete_remote")&&options.at(L"delete_remote")==L"false")&&
                        !(options.contains(L"delete_local")&&options.at(L"delete_local")==L"false");
            cloudPreferred=options.contains(L"cloud_files")&&options.at(L"cloud_files")==L"true";
            conflictCopies=!(options.contains(L"conflict_policy")&&options.at(L"conflict_policy")==L"latest");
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
            if(s->savedCookie.empty()&&options.contains(L"cookie"))s->savedCookie=options.at(L"cookie");
        }
        s->dialog=ContentDialog();s->dialog.XamlRoot(settingsRoot.XamlRoot());s->dialog.RequestedTheme(theme);
        s->dialog.Title(box_value(ui::htr(hasSaved?L"WPS 365 settings":L"Set up WPS 365")));
        s->dialog.PrimaryButtonText(ui::htr(L"Save & connect"));s->dialog.SecondaryButtonText(ui::htr(L"Save only"));s->dialog.CloseButtonText(ui::htr(L"Cancel"));
        s->dialog.DefaultButton(ContentDialogButton::Primary);
        s->dialog.MaxWidth(std::min(820.0,std::max(380.0,settingsRoot.ActualWidth()-40.0)));
        try{s->dialog.Resources().Insert(box_value(hstring(L"ContentDialogMaxWidth")),box_value(820.0));}catch(...){}
        auto formWidth=std::max(340.0,std::min(720.0,settingsRoot.ActualWidth()-120.0));
        s->form=StackPanel();s->form.Width(formWidth);s->form.Spacing(12);s->form.Padding({0,0,4,4});
        auto step=[&](hstring title){
            auto headingText=text(title,18,true);heading(headingText);s->form.Children().Append(headingText);
            auto line=Border();line.Height(1);line.Background(brush(128,128,128,38));s->form.Children().Append(line);
        };
        auto note=[&](hstring value){s->form.Children().Append(subdued(value));};
        s->form.Children().Append(subdued(L"Sync a local folder with your WPS 365 drive. CloudSync signs in with your browser session cookie; it never asks for or stores your WPS password."));

        step(L"1 · Sign in to WPS 365");
        note(L"Sign in directly in CloudSync (recommended), or open WPS in your default browser, copy the Cookie request header from browser developer tools, paste it below, and verify it. The cookie is masked and never written to logs or status text.");
        auto signInRow=StackPanel();signInRow.Orientation(Orientation::Horizontal);signInRow.Spacing(8);
        s->openSignIn=button(L"Open WPS sign-in");s->openSignIn.HorizontalAlignment(HorizontalAlignment::Left);
        s->webSignIn=button(L"Sign in in CloudSync");s->webSignIn.HorizontalAlignment(HorizontalAlignment::Left);
        s->paste=button(L"Paste from clipboard");s->paste.HorizontalAlignment(HorizontalAlignment::Left);
        signInRow.Children().Append(s->openSignIn);signInRow.Children().Append(s->webSignIn);signInRow.Children().Append(s->paste);s->form.Children().Append(signInRow);
        auto guide=Expander();guide.Header(box_value(ui::htr(L"How to copy your WPS cookie")));guide.HorizontalAlignment(HorizontalAlignment::Stretch);guide.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        guide.Content(text(L"1. Select Open WPS sign-in and sign in to your WPS 365 account in the browser.\n2. Press F12, open the Network tab, and refresh the kdocs.cn page.\n3. Select a request to kdocs.cn and copy the full value of its Cookie request header (not the Set-Cookie response header).\n4. Paste it above, select Verify & load WPS folders, then choose what to sync.",13));
        s->form.Children().Append(guide);
        s->cookie=PasswordBox();s->cookie.Header(box_value(ui::htr(L"WPS Cookie header")));s->cookie.PlaceholderText(ui::htr(L"Paste the Cookie request header value"));s->cookie.PasswordRevealMode(PasswordRevealMode::Peek);s->cookie.MaxLength(65536);
        Automation::AutomationProperties::SetName(s->cookie,ui::htr(L"WPS Cookie header"));s->form.Children().Append(s->cookie);
        s->verify=button(L"Verify & load WPS folders");s->verify.HorizontalAlignment(HorizontalAlignment::Left);
        s->form.Children().Append(s->verify);
        s->accountStatus=text(L"",13);s->accountStatus.TextWrapping(TextWrapping::Wrap);s->accountStatus.Opacity(.84);s->accountStatus.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetLiveSetting(s->accountStatus,Automation::Peers::AutomationLiveSetting::Polite);
        s->form.Children().Append(s->accountStatus);

        step(L"2 · Choose what to sync");
        note(L"Sync every space in your WPS 365 account, or limit synchronization to the folders and team spaces you select. WPS 365 is polled on an interval rather than using realtime server events.");
        s->scopeDrive=RadioButton();s->scopeDrive.Content(box_value(ui::htr(L"Entire WPS drive")));s->scopeDrive.GroupName(L"WpsSetupScope");
        Automation::AutomationProperties::SetName(s->scopeDrive,ui::htr(L"Entire WPS drive — all accessible private and team spaces"));
        s->scopeFolders=RadioButton();s->scopeFolders.Content(box_value(ui::htr(L"Selected folders and teams")));s->scopeFolders.GroupName(L"WpsSetupScope");
        Automation::AutomationProperties::SetName(s->scopeFolders,ui::htr(L"Selected folders and teams"));
        s->form.Children().Append(s->scopeDrive);
        s->form.Children().Append(subdued(L"All accessible private and team spaces are synchronized."));
        s->form.Children().Append(s->scopeFolders);
        s->folderHint=subdued(L"Verify your sign-in to load folders and teams.");s->folderHint.TextWrapping(TextWrapping::Wrap);s->form.Children().Append(s->folderHint);
        s->folderPanel=StackPanel();s->folderPanel.Spacing(2);
        s->folderScroll=ScrollViewer();s->folderScroll.Content(s->folderPanel);s->folderScroll.MaxHeight(240);s->folderScroll.MinHeight(48);
        s->folderScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);s->folderScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        s->folderScroll.Visibility(Visibility::Collapsed);s->folderScroll.Padding({4,4,4,4});
        s->form.Children().Append(s->folderScroll);

        step(L"3 · Local folder and options");
        s->root=TextBox();s->root.Header(box_value(ui::htr(L"Local folder")));s->root.PlaceholderText(L"C:\\Users\\You\\Documents\\WPS 365");s->root.Text(root.Text());
        s->form.Children().Append(folder_field(s->root));s->root.MinHeight(44);s->root.MaxHeight(96);
        s->state=TextBox();s->state.Header(box_value(ui::htr(L"Index directory (stores synchronization state)")));s->state.Text(state.Text());
        s->form.Children().Append(folder_field(s->state));s->state.MinHeight(44);s->state.MaxHeight(96);
        s->interval=TextBox();s->interval.Header(box_value(ui::htr(L"Polling interval in seconds (minimum 10)")));s->interval.Text(hstring(wpsPolling));
        Automation::AutomationProperties::SetName(s->interval,ui::htr(L"WPS 365 polling interval in seconds, minimum 10"));s->form.Children().Append(s->interval);
        s->deleteBoth=toggle(L"Propagate deletions in both directions",deleteBoth);s->form.Children().Append(s->deleteBoth);
        note(L"Files deleted locally are also deleted in WPS 365, and files deleted in WPS 365 are also deleted on this PC. Review deletions carefully before they are applied.");
        s->cloudFiles=toggle(L"Files On-Demand",cloudPreferred);s->form.Children().Append(s->cloudFiles);
        s->cloudNote=subdued(L"");s->cloudNote.TextWrapping(TextWrapping::Wrap);s->form.Children().Append(s->cloudNote);
        note(L"Polling checks for changes on this interval; WPS 365 does not push realtime events. Dot-prefixed or hidden local files are skipped. File renames and moves are optimized; a folder rename is applied as a remove and recreate.");
        s->conflictCopies=toggle(L"Preserve conflict copies",conflictCopies);s->form.Children().Append(s->conflictCopies);
        note(L"On, both edits are kept: the WPS original stays canonical and your local edit is saved as “name (conflict copy <unix time>).ext”, then uploaded on the next pass. Off, the newer edit wins (ties go to the local file) and the other side is replaced. This applies only to file/file conflicts; file/folder type changes still keep a copy.");

        step(L"4 · Review and connect");
        s->reviewPanel=StackPanel();s->reviewPanel.Spacing(2);s->form.Children().Append(s->reviewPanel);
        auto deletionWarning=text(L"Deletion warning: With deletion propagation on, deleting a file on either side deletes its counterpart on the other side. Deleted files may be recoverable only from WPS version history or local backups. Keep a backup before the first sync.",13);
        deletionWarning.Foreground(warning_brush(theme));deletionWarning.TextWrapping(TextWrapping::Wrap);deletionWarning.Opacity(1.0);
        s->form.Children().Append(deletionWarning);
        s->reviewHint=subdued(L"Review the settings above before saving.");s->reviewHint.TextWrapping(TextWrapping::Wrap);s->form.Children().Append(s->reviewHint);
        s->test=button(L"Test access");s->test.HorizontalAlignment(HorizontalAlignment::Left);s->form.Children().Append(s->test);
        note(L"Test access writes one uniquely named temporary test file in the chosen scope (prefers a team space), reads it back and removes it.");
        note(L"Save & connect stores this configuration, starts WPS 365 synchronization and enables the connection on Account. Cancel leaves any existing configuration unchanged.");

        s->scroll=ScrollViewer();s->scroll.Content(s->form);s->scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);s->scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        s->scroll.MaxHeight(std::max(170.0,std::min(500.0,settingsRoot.ActualHeight()-300.0)));
        auto live=Grid();live.ColumnSpacing(8);col_def(live,GridUnitType::Auto);col_def(live,GridUnitType::Star);
        s->progress=ProgressRing();s->progress.Width(18);s->progress.Height(18);s->progress.IsActive(false);s->progress.Visibility(Visibility::Collapsed);s->progress.VerticalAlignment(VerticalAlignment::Top);live.Children().Append(s->progress);
        s->status=text(L"",13);s->status.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetLiveSetting(s->status,Automation::Peers::AutomationLiveSetting::Polite);Grid::SetColumn(s->status,1);live.Children().Append(s->status);
        auto layout=Grid();row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);layout.Children().Append(s->scroll);Grid::SetRow(live,1);live.Margin({0,8,0,0});layout.Children().Append(live);
        s->dialog.Content(layout);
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
        s->deleteBoth.Toggled([this,s](auto&&,auto&&){update_wps_review(s);});
        s->conflictCopies.Toggled([this,s](auto&&,auto&&){update_wps_review(s);});
        s->cloudFiles.Toggled([this,s](auto&&,auto&&){
            if(!s||s->suppressCloud||s->closed)return;
            s->cloudPreferred=s->cloudFiles.IsOn()&&s->cloudAvailable;update_wps_review(s);
        });
        s->cookie.PasswordChanged([this,s](auto&&,auto&&){update_wps_review(s);});
        s->root.TextChanged([this,s](auto&&,auto&&){update_wps_cloud_availability(s);update_wps_review(s);});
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
        std::wstring managed;StorageMap secrets;
        bool reuse=!s->existingManagedCookie.empty()&&data.cookie==s->savedCookie;
        if(reuse)managed=s->existingManagedCookie;
        else{managed=std::wstring(storage_secret_prefix)+storage_id();secrets.emplace(managed,data.cookie);}
        auto json=wps_ui::make_config(data.cookie,data.foldersScope,wps_ui::join_folders(data.folders),data.deleteBoth,false,managed,data.cloudFiles,data.conflictPolicy);
        if(!registered_root().empty()){
            auto registeredMode=load_setting(L"RegisteredMode",L"0");
            std::error_code sameEc;
            bool sameRoot=!data.root.empty()&&fs::equivalent(fs::path(registered_root()),fs::path(data.root),sameEc)&&!sameEc;
            auto fail=[&](wchar_t const* message){
                for(auto& [name,value]:secrets)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
                throw std::runtime_error(to_string(hstring(message)));
            };
            if(!sameRoot||load_setting(L"RegisteredState",load_setting(L"State"))!=data.state)
                fail(L"Keep files locally and disconnect the existing Files On-Demand workspace before changing its local folder or index directory.");
            if(registeredMode==L"3"&&!data.cloudFiles)
                fail(L"Keep files locally and disconnect the Files On-Demand workspace before turning off Files On-Demand for WPS 365.");
            if(registeredMode!=L"3"||s->existingConfigPath.empty()||registered_endpoint()!=s->existingConfigPath||!storage_configuration_can_update(s->existingConfigPath,json))
                fail(L"Keep files locally and disconnect the registered workspace before changing its WPS 365 scope or folder selection.");
        }
        std::wstring path;
        try{path=save_storage_configuration(json,secrets,s->existingConfigPath);}
        catch(...){for(auto& [name,value]:secrets)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));throw;}
        storageConfig.Text(hstring(path));root.Text(hstring(data.root));state.Text(hstring(data.state));wpsPolling=std::to_wstring(data.interval);s->interval.Text(hstring(wpsPolling));
        s->existingConfigPath=path;s->existingManagedCookie=managed;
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
            auto depth=std::to_wstring(wps_ui::max_inspect_depth),limit=std::to_wstring(wps_ui::max_inspect_nodes);
            if(useSaved)output=run_agent(L"wps-inspect --storage "+quote(s->existingConfigPath)+L" --max-depth "+depth+L" --max-nodes "+limit,L"",s->existingConfigPath);
            else{
                wps_ui::TemporaryFile candidate;
                auto json=wps_ui::make_config(cookie,true,L"",true,true);
                wps_ui::write_candidate(json,candidate);
                try{output=run_agent(L"wps-inspect --storage "+quote(candidate.path.wstring())+L" --max-depth "+depth+L" --max-nodes "+limit);}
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
            s->inspect=std::move(parsed);s->treeLoaded=true;wps_ui::zero_string(s->verifiedCookie);s->verifiedCookie=cookie;
            build_wps_rows(s);
            auto accountSummaryText=wps_ui::account_summary(s->inspect);
            s->accountStatus.Text(hstring(accountSummaryText));s->accountStatus.Visibility(Visibility::Visible);s->accountStatus.Opacity(.84);
            update_wps_scope(s);refresh_wps_controls(s);update_wps_review(s);
            if(s->inspect.truncated)set_wps_status(s,L"Sign-in verified, but the folder list was truncated at 2,000 items. Choose a parent folder or team space to cover everything inside it.",0);
            else set_wps_status(s,L"WPS 365 sign-in verified. Choose a scope, then review before saving.",1);
            add_log(L"WPS 365 sign-in verified; "+accountSummaryText);
        }catch(std::exception const& e){
            auto full=std::wstring(to_hstring(e.what()));clear_wps_rows(s);s->treeLoaded=false;wps_ui::zero_string(s->verifiedCookie);
            update_wps_scope(s);refresh_wps_controls(s);update_wps_review(s);add_log(L"WPS 365 folder listing was invalid: "+full);
            set_wps_status(s,std::wstring(L"Could not read the WPS folder listing: ")+capped_text(full),2);
        }
        wps_ui::zero_string(cookie);
    }
    winrt::fire_and_forget wps_test(std::shared_ptr<wps_ui::WpsSetup> s){
        if(!s||s->closed||wps_busy(s))co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        WpsFormData data;auto problem=wps_form_problem(s,data,false);
        if(!problem.empty()){set_wps_status(s,problem,2);update_wps_review(s);co_return;}
        s->testing=true;refresh_wps_controls(s);update_wps_scope(s);
        set_wps_status(s,L"Testing WPS 365 access — one temporary test file is written, read back and removed…",0);
        std::string error;
        co_await winrt::resume_background();
        try{
            wps_ui::TemporaryFile candidate;
            auto json=wps_ui::make_config(data.cookie,data.foldersScope,wps_ui::join_folders(data.folders),data.deleteBoth,true,L"",data.cloudFiles,data.conflictPolicy);
            wps_ui::write_candidate(json,candidate);
            try{run_agent(L"storage-test --storage "+quote(candidate.path.wstring())+L" --write");}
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
            set_wps_status(s,L"WPS 365 test passed: sign-in, listing, upload, read-back and deletion verified.",1);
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
    void close_wps_login(){
        if(!wpsLoginOpen&&!wpsLoginWindow&&!wpsLoginView)return;
        wpsLoginOpen=false;
        if(wpsLoginTimer){try{wpsLoginTimer.Stop();}catch(...){}wpsLoginTimer=nullptr;}
        auto view=wpsLoginView;auto window=wpsLoginWindow;
        wpsLoginView=nullptr;wpsLoginStatus=nullptr;wpsLoginUse=nullptr;wpsLoginCancel=nullptr;wpsLoginProgress=nullptr;wpsLoginWindow=nullptr;
        if(view){try{view.Close();}catch(...){}}
        if(window){try{window.Close();}catch(...){}}
        if(settings)EnableWindow(hwnd(settings),TRUE);
        wpsLoginSignedIn=false;wpsLoginChecking=false;wpsLoginCapturing=false;
    }
    winrt::fire_and_forget wps_login_probe(){
        if(!wpsLoginOpen||wpsLoginChecking||wpsLoginCapturing||!wpsLoginView)co_return;
        wpsLoginChecking=true;
        try{
            auto view=wpsLoginView;
            if(view){
                auto raw=co_await collect_wps_cookie_header(view);std::wstring header(raw);
                bool signedIn=wps_cookie_header_signed_in(header);wps_ui::zero_string(header);
                if(wpsLoginOpen&&!wpsLoginCapturing&&wpsLoginStatus&&signedIn!=wpsLoginSignedIn){
                    wpsLoginSignedIn=signedIn;
                    if(wpsLoginUse)wpsLoginUse.IsEnabled(wpsLoginSignedIn);
                    wpsLoginStatus.Foreground(wpsLoginSignedIn?success_brush(settings_theme()):brush(128,128,128));
                    wpsLoginStatus.Opacity(wpsLoginSignedIn?1.0:.72);
                    wpsLoginStatus.Text(ui::htr(wpsLoginSignedIn?L"Signed in — use this session":L"Waiting for WPS sign-in…"));
                }
            }
        }catch(...){}
        wpsLoginChecking=false;
    }
    winrt::fire_and_forget wps_login_use(std::shared_ptr<wps_ui::WpsSetup> s){
        if(!s||s->closed||wpsLoginCapturing||!wpsLoginOpen||!wpsLoginView||!wpsLoginUse||!wpsLoginCancel||!wpsLoginStatus)co_return;
        auto lifetime=get_strong();
        wpsLoginCapturing=true;wpsLoginUse.IsEnabled(false);wpsLoginCancel.IsEnabled(false);
        wpsLoginStatus.Foreground(brush(128,128,128));wpsLoginStatus.Opacity(.72);wpsLoginStatus.Text(ui::htr(L"Capturing WPS session…"));
        if(wpsLoginProgress){wpsLoginProgress.IsActive(true);wpsLoginProgress.Visibility(Visibility::Visible);}
        std::wstring cookie;std::string error;
        try{auto raw=co_await collect_wps_cookie_header(wpsLoginView);cookie=std::wstring(raw);}catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
        if(error.empty()&&wps_cookie_header_signed_in(cookie)&&!cookie.empty()){
            try{cookie=wps_ui::normalize_cookie(cookie);}catch(std::exception const& e){error=e.what();}
        }
        if(error.empty()&&!wps_cookie_header_signed_in(cookie))wps_ui::zero_string(cookie);
        if(!wpsLoginOpen||s->closed){wps_ui::zero_string(cookie);co_return;}
        wpsLoginCapturing=false;
        if(error.empty()&&!cookie.empty()){
            if(s->cookie)s->cookie.Password(hstring(cookie));
            wps_ui::zero_string(cookie);
            close_wps_login();
            set_wps_status(s,L"WPS session captured. Verifying…",0);
            wps_verify(s,false);
            co_return;
        }
        wps_ui::zero_string(cookie);
        if(wpsLoginProgress){wpsLoginProgress.IsActive(false);wpsLoginProgress.Visibility(Visibility::Collapsed);}
        if(wpsLoginCancel)wpsLoginCancel.IsEnabled(true);
        if(wpsLoginUse)wpsLoginUse.IsEnabled(wpsLoginSignedIn);
        if(wpsLoginStatus){
            std::wstring message=error.empty()?ui::tr(L"No WPS session cookie was found yet. Finish signing in, then try again."):ui::tr(L"Could not read the WPS session cookies: ")+ui::tr(std::wstring(to_hstring(error)));
            wpsLoginStatus.Text(hstring(message));wpsLoginStatus.Opacity(1.0);wpsLoginStatus.Foreground(critical_brush(settings_theme()));
        }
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
            header.Children().Append(subdued(L"Sign in with your WPS account in this window. CloudSync reads the session cookies only after you choose Use this session; your password is entered directly on the official WPS page."));
            wpsLoginStatus=subdued(L"Opening WPS sign-in…");wpsLoginStatus.TextWrapping(TextWrapping::Wrap);
            Automation::AutomationProperties::SetLiveSetting(wpsLoginStatus,Automation::Peers::AutomationLiveSetting::Polite);header.Children().Append(wpsLoginStatus);
            rootGrid.Children().Append(header);
            wpsLoginView=WebView2();wpsLoginView.Margin({20,0,20,0});Grid::SetRow(wpsLoginView,1);rootGrid.Children().Append(wpsLoginView);
            auto footer=StackPanel();footer.Orientation(Orientation::Horizontal);footer.Spacing(8);footer.HorizontalAlignment(HorizontalAlignment::Right);footer.Padding({20,12,20,16});
            wpsLoginProgress=ProgressRing();wpsLoginProgress.Width(18);wpsLoginProgress.Height(18);wpsLoginProgress.IsActive(true);footer.Children().Append(wpsLoginProgress);
            wpsLoginUse=button(L"Use this session");wpsLoginUse.IsEnabled(false);footer.Children().Append(wpsLoginUse);
            wpsLoginCancel=button(L"Cancel sign-in");footer.Children().Append(wpsLoginCancel);
            Grid::SetRow(footer,2);rootGrid.Children().Append(footer);
            wpsLoginWindow.Content(rootGrid);
            wpsLoginWindow.Closed([this](auto&&,auto&&){if(wpsLoginOpen)close_wps_login();});
            wpsLoginUse.Click([this,s](auto&&,auto&&){wps_login_use(s);});
            wpsLoginCancel.Click([this](auto&&,auto&&){close_wps_login();});
            RECT sr{};GetWindowRect(hwnd(settings),&sr);MONITORINFO mi{sizeof(mi)};int width=800,height=700,x=0,y=0;
            if(GetMonitorInfoW(MonitorFromWindow(hwnd(settings),MONITOR_DEFAULTTONEAREST),&mi)){
                width=std::min(width,static_cast<int>(mi.rcWork.right-mi.rcWork.left)-40);height=std::min(height,static_cast<int>(mi.rcWork.bottom-mi.rcWork.top)-40);
                x=std::clamp(static_cast<int>(sr.left+(sr.right-sr.left-width)/2),static_cast<int>(mi.rcWork.left),static_cast<int>(mi.rcWork.right)-width);
                y=std::clamp(static_cast<int>(sr.top+(sr.bottom-sr.top-height)/2),static_cast<int>(mi.rcWork.top),static_cast<int>(mi.rcWork.bottom)-height);
            }
            wpsLoginWindow.AppWindow().MoveAndResize({x,y,width,height});
            SetWindowLongPtrW(hwnd(wpsLoginWindow),GWLP_HWNDPARENT,reinterpret_cast<LONG_PTR>(hwnd(settings)));
            wpsLoginOpen=true;wpsLoginSignedIn=false;wpsLoginChecking=false;wpsLoginCapturing=false;
            EnableWindow(hwnd(settings),FALSE);wpsLoginWindow.Activate();
            try{
                co_await wpsLoginView.EnsureCoreWebView2Async();
                if(!wpsLoginOpen)co_return;
                wpsLoginView.Source(Windows::Foundation::Uri(hstring(wps_ui::login_url)));
                if(wpsLoginStatus){wpsLoginStatus.Text(ui::htr(L"Waiting for WPS sign-in…"));}
                wpsLoginTimer=settings.DispatcherQueue().CreateTimer();wpsLoginTimer.Interval(std::chrono::milliseconds(1000));
                wpsLoginTimer.Tick([this](auto&&,auto&&){wps_login_probe();});wpsLoginTimer.Start();
            }catch(hresult_error const& e){
                if(wpsLoginOpen&&wpsLoginStatus){wpsLoginStatus.Text(hstring(ui::tr(L"The embedded WPS sign-in could not start: ")+std::wstring(e.message())));wpsLoginStatus.Opacity(1.0);wpsLoginStatus.Foreground(critical_brush(settings_theme()));}
                if(wpsLoginProgress){wpsLoginProgress.IsActive(false);wpsLoginProgress.Visibility(Visibility::Collapsed);}
            }
            catch(std::exception const& e){
                if(wpsLoginOpen&&wpsLoginStatus){wpsLoginStatus.Text(hstring(ui::tr(L"The embedded WPS sign-in could not start: ")+std::wstring(to_hstring(e.what()))));wpsLoginStatus.Opacity(1.0);wpsLoginStatus.Foreground(critical_brush(settings_theme()));}
                if(wpsLoginProgress){wpsLoginProgress.IsActive(false);wpsLoginProgress.Visibility(Visibility::Collapsed);}
            }
        }catch(hresult_error const& e){close_wps_login();set_wps_status(s,ui::tr(L"Could not open WPS sign-in: ")+std::wstring(e.message()),2);}
        catch(std::exception const& e){close_wps_login();set_wps_status(s,ui::tr(L"Could not open WPS sign-in: ")+std::wstring(to_hstring(e.what())),2);}
    }
    winrt::fire_and_forget edit_wps_setup(){
        if(wpsSetup||storageEditorOpen||storageTestBusy||quitting)co_return;
        auto lifetime=get_strong();
        if(child){settings_message(L"Disconnect before changing WPS 365 settings.",0);co_return;}
        try{
            auto s=make_wps_setup();wpsSetup=s;
            auto themeRoot=settings.Content().as<FrameworkElement>();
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
            if(wpsLoginOpen||wpsLoginWindow||wpsLoginView)close_wps_login();
            if(s->themeHooked){themeRoot.ActualThemeChanged(s->themeToken);s->themeHooked=false;}
            wpsSetup.reset();
            if(s->saved){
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
        }catch(hresult_error const& e){wpsSetup.reset();if(!quitting)settings_failure(L"WPS 365 setup failed: ",std::wstring(e.message()));}
        catch(std::exception const& e){wpsSetup.reset();if(!quitting)settings_failure(L"WPS 365 setup failed: ",std::wstring(to_hstring(e.what())));}
    }
    winrt::fire_and_forget edit_storage(bool import=false){
        if(storageEditorOpen||storageTestBusy||quitting)co_return;
        auto lifetime=get_strong();storageEditorOpen=true;
        try{
            if(child)throw std::runtime_error("Disconnect before editing storage configuration");
            std::wstring current(storageConfig.Text()),source=current;
            if(import){TextBox selected;browse(selected,false);source=std::wstring(selected.Text());if(source.empty()){storageEditorOpen=false;co_return;}}
            StorageEditor editor(settings,source);
            TextBlock error;error.TextWrapping(TextWrapping::Wrap);error.Foreground(critical_brush(settings_theme()));
            Automation::AutomationProperties::SetLiveSetting(error,Automation::Peers::AutomationLiveSetting::Assertive);
            editor.dialog.ActualThemeChanged([error](FrameworkElement const& sender,auto&&){error.Foreground(critical_brush(sender.ActualTheme()));});
            editor.form.Children().Append(error);
            editor.dialog.PrimaryButtonClick([this,&editor,&current,&error](auto const&,ContentDialogButtonClickEventArgs const& args){
                try{
                    auto [json,secrets]=editor.configuration();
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
    }
    winrt::fire_and_forget test_storage(){
        if(storageTestBusy||storageEditorOpen||wpsSetup||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto config=std::wstring(storageConfig.Text());
        auto selectedMode=mode();
        if(config.empty()){settings_message(selectedMode==3?L"Set up WPS 365 and save the configuration before testing.":L"Configure a storage destination first.",2);co_return;}
        set_storage_test_busy(true);
        settings_message(selectedMode==3?L"Testing WPS 365 access — writes, reads and removes one temporary test file…":L"Testing storage access — writes, reads and removes one temporary test object…",0);
        std::string error;
        co_await winrt::resume_background();
        try{run_agent(L"storage-test --storage "+quote(config)+L" --write",L"",config);}
        catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
        co_await ui;set_storage_test_busy(false);
        if(!quitting){
            refresh_wps_card();
            if(error.empty())settings_message(selectedMode==3?L"WPS 365 test passed: sign-in, listing, upload, read-back and deletion verified.":L"Storage test passed: connection, listing, write, read-back and deletion verified.",1);
            else{
                auto full=std::wstring(to_hstring(error));add_log(L"Storage access test failed: "+full);
                settings_message(std::wstring(L"Storage access test failed: ")+capped_text(full),2);
            }
        }
    }
    winrt::fire_and_forget initialize_repository(){
        auto lifetime=get_strong();winrt::apartment_context ui;
        if(child){settings_message(L"Disconnect before initializing a repository",2);co_return;}
        std::wstring config(storageConfig.Text()),password(repositoryPassword.Password());
        if(config.empty()||password.empty()){settings_message(L"Select a configuration and enter the repository password",2);co_return;}
        auto dialog=ContentDialog();dialog.XamlRoot(settings.Content().as<FrameworkElement>().XamlRoot());dialog.Title(box_value(ui::htr(L"Initialize an empty repository?")));dialog.Content(box_value(ui::htr(L"An encrypted Restic repository will be created only if the destination is empty.")));dialog.PrimaryButtonText(ui::htr(L"Initialize"));dialog.CloseButtonText(ui::htr(L"Cancel"));
        if(co_await dialog.ShowAsync()!=ContentDialogResult::Primary){SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));co_return;}
        settings_message(L"Initializing repository…",0);std::string error;
        co_await winrt::resume_background();try{run_agent(L"restic --storage "+quote(config)+L" init",std::move(password),config);}catch(std::exception const& e){error=e.what();}
        co_await ui;if(!quitting){if(error.empty())settings_message(L"Repository initialized",1);else settings_failure(L"",std::wstring(to_hstring(error)));}
    }
    struct HistoryPresentation{ContentDialog dialog;ListView list;std::vector<std::wstring> ids;};
    HistoryPresentation make_history_dialog(std::wstring const& selected,Windows::Data::Json::JsonArray const& versions){
        auto list=ListView();list.MaxHeight(380);list.SelectionMode(ListViewSelectionMode::Single);
        std::vector<std::wstring> ids;
        for(auto const& value:versions){auto v=value.GetObject();if(v.GetNamedString(L"kind")!=L"file")continue;auto id=std::wstring(v.GetNamedString(L"snapshot"));ids.push_back(id);auto row=StackPanel();row.Spacing(4);row.Padding({6,8,6,8});row.Children().Append(raw_text(v.GetNamedString(L"time"),14,true));row.Children().Append(raw_subdued(hstring(size_text(static_cast<uint64_t>(v.GetNamedNumber(L"size")))+L" · "+id.substr(0,12))));list.Items().Append(row);}
        auto body=StackPanel();body.Spacing(12);body.Children().Append(raw_text(hstring(fs::path(selected).filename().wstring()),16,true));body.Children().Append(subdued(L"Restore a copy of a historical version. Your current file is preserved."));
        if(ids.empty())body.Children().Append(text(L"No file versions are available."));else{list.SelectedIndex(0);body.Children().Append(list);}
        auto dialog=ContentDialog();auto content=settings.Content().as<FrameworkElement>();dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());dialog.Title(box_value(ui::htr(L"File history")));dialog.Content(body);dialog.PrimaryButtonText(ui::htr(L"Restore copy"));dialog.IsPrimaryButtonEnabled(!ids.empty());dialog.CloseButtonText(ui::htr(L"Close"));
        return {dialog,list,std::move(ids)};
    }
    winrt::fire_and_forget show_history(std::wstring selected){
        if(historyOpen||quitting)co_return;auto lifetime=get_strong();winrt::apartment_context ui;historyOpen=true;
        show_settings(1);settings_message(L"Loading file history…",0);auto config=std::wstring(storageConfig.Text()),password=std::wstring(repositoryPassword.Password()),label=std::wstring(repositoryLabel.Text());std::string result,error;std::wstring relative;
        try{
            co_await winrt::resume_background();
            try{
                auto selection=Windows::Data::Json::JsonObject::Parse(to_hstring(run_agent(L"shell-lookup --path "+quote(selected))));
                auto w=selection.GetNamedObject(L"workspace");if(w.GetNamedString(L"profile")!=hstring(profileId)||w.GetNamedString(L"mode")!=L"restic")throw std::runtime_error("Select a file in this repository workspace");
                relative=std::wstring(selection.GetNamedString(L"repository_path"));if(password.empty())throw std::runtime_error("Enter the repository password in Settings");
                result=run_agent(L"restic --storage "+quote(config)+L" history --path "+quote(relative)+L" --label "+quote(label),password,config);
            }catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
            co_await ui;if(quitting){historyOpen=false;co_return;}if(!error.empty())throw std::runtime_error(error);
            auto history=make_history_dialog(selected,Windows::Data::Json::JsonArray::Parse(to_hstring(result)));
            auto dialog=history.dialog;auto list=history.list;auto& ids=history.ids;
            auto choice=co_await dialog.ShowAsync();if(choice==ContentDialogResult::Primary&&list.SelectedIndex()>=0&&static_cast<size_t>(list.SelectedIndex())<ids.size()){
                auto id=ids[list.SelectedIndex()];auto source=fs::path(selected);auto save=create_instance<IFileSaveDialog>(CLSID_FileSaveDialog);auto name=source.stem().wstring()+L" (version "+id.substr(0,8)+L")"+source.extension().wstring();check_hresult(save->SetFileName(name.c_str()));
                auto hr=save->Show(hwnd(settings));if(hr!=HRESULT_FROM_WIN32(ERROR_CANCELLED)){
                    check_hresult(hr);com_ptr<IShellItem> item;check_hresult(save->GetResult(item.put()));PWSTR raw=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&raw));std::wstring output(raw);CoTaskMemFree(raw);
                    if(fs::exists(output))throw std::runtime_error("Choose a new filename to preserve existing data.");
                    settings_message(L"Restoring file version…",0);
                    co_await winrt::resume_background();try{run_agent(L"restic --storage "+quote(config)+L" export --snapshot "+quote(id)+L" --path "+quote(relative)+L" --output "+quote(output),password,config);}catch(std::exception const& e){error=e.what();}
                    co_await ui;if(!error.empty())throw std::runtime_error(error);if(!quitting)settings_message(L"Historical version restored as a separate file",1);
                }
            }else if(!quitting)settings_message(L"File history",0);
        }catch(hresult_error const& e){if(!quitting)settings_message(std::wstring(e.message()),2);}catch(std::exception const& e){if(!quitting)settings_message(std::wstring(to_hstring(e.what())),2);}
        SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));historyOpen=false;
    }
    void rebuild_ui_for_language(int pageIndex){
        if(rebuilding||quitting)return;
        rebuilding=true;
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
            summary.Text(ui::htr(L"Checking files…"));if(!oldAccount.empty())accountLabel.Text(hstring(oldAccount));
            connect.IsEnabled(false);disconnect.IsEnabled(true);apply.IsEnabled(true);detachButton.IsEnabled(!registered_root().empty()||activeCloud);
            update_mode_cards();refresh_wps_card();
            if(detaching)update_status(L"Keeping files on this device",L"Downloading online-only files before disconnecting. Your local edits are preserved.",true,1);
            else if(paused)update_status(L"Syncing is paused",L"Your local and on-demand files remain available.",false,4);
            else if(wasError)update_status(L"Syncing is interrupted",L"CloudSync will retry automatically.",false,2);
            else update_status(L"Syncing files",L"Checking for changes.",false,1);
        }else{
            connect.IsEnabled(true);disconnect.IsEnabled(false);apply.IsEnabled(true);update_mode_cards();refresh_wps_card();
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
        }
        show_settings(pageIndex);
        update_cloud_preview_controls();apply_cloud_preview_result();
        if(!pendingCloudPath.empty()&&mode()==3){if(cloudPreview.path)cloudPreview.path.Text(hstring(pendingCloudPath));load_wps_cloud_preview();}
    }
    void build_settings(){
        trace("settings: create window");settings=Window();settings.Title(hstring(profile_title()+ui::tr(L" Settings")));settings.SystemBackdrop(MicaBackdrop());fit_settings(settings,940,740);
        try{wpsPolling=std::to_wstring(parse_interval(load_setting(L"WpsInterval",L"60"),10,3600,L""));}catch(...){wpsPolling=L"60";}
        auto layout=Grid();row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);col_def(layout,GridUnitType::Pixel,222);col_def(layout,GridUnitType::Star);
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
        nav(L"Sync and backup",L"\uE895");nav(L"Account",L"\uE77B");nav(L"Notifications",L"\uEA8F");nav(L"About",L"\uE946");sidebar.Children().Append(navigation);layout.Children().Append(sidebar);
        pageHost=ContentControl();pageHost.HorizontalContentAlignment(HorizontalAlignment::Stretch);pageHost.VerticalContentAlignment(VerticalAlignment::Stretch);Grid::SetColumn(pageHost,1);layout.Children().Append(pageHost);
        trace("settings: sync page");auto syncPage=page(L"Sync and backup",L"Choose how CloudSync keeps this computer synchronized.");
        auto prefs=StackPanel();prefs.Spacing(14);autostart=toggle(L"Start CloudSync when I sign in to Windows",load_setting(L"Autostart",L"0")==L"1");prefs.Children().Append(autostart);
        interval=TextBox();interval.Header(box_value(ui::htr(L"Check for changes every (seconds)")));interval.Text(hstring(load_setting(L"Interval",L"5")));prefs.Children().Append(interval);syncPage.Children().Append(setting_card(L"Preferences",L"Synchronization also responds to local file changes and server notifications.",prefs));
        nativeCloudPreference=load_setting(L"NativeCloud",load_setting(L"Mode",L"0")==L"0"?load_setting(L"Cloud",L"1"):L"1")==L"1";
        auto onDemand=StackPanel();onDemand.Spacing(10);cloud=toggle(L"Files On-Demand",nativeCloudPreference);cloud.Toggled([this](auto&&,auto&&){if(mode()==0)nativeCloudPreference=cloud.IsOn();});onDemand.Children().Append(cloud);onDemand.Children().Append(subdued(L"Open online-only files in File Explorer to download them. Keep the synchronization agent connected while using placeholders."));
        onDemandCard=setting_card(L"Files On-Demand",L"Save space by keeping remote files online until you need them.",onDemand);syncPage.Children().Append(onDemandCard);
        syncPage.Children().Append(make_mount_card());
        auto editExclusions=button(L"Edit synchronization exclusions");
        editExclusions.Click([this](auto&&,auto&&){safe([this]{
            fs::path dir=child?activeState:fs::path(std::wstring(state.Text()));
            if(dir.empty())throw std::runtime_error("Choose an index directory in Account first.");
            fs::create_directories(dir);
            auto file=dir/L"exclusions.txt";
            if(!fs::exists(file)){std::ofstream out(file,std::ios::app);if(!out)throw std::runtime_error("Cannot create exclusions.txt.");}
            std::wstring args=L"\""+file.wstring()+L"\"";
            if(reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",L"notepad.exe",args.c_str(),nullptr,SW_SHOWNORMAL))<=32)
                throw std::runtime_error("Cannot open the exclusion list.");
        });});
        syncPage.Children().Append(setting_card(L"Selective synchronization",L"Enter one relative file or folder path per line. Excluded items stay on the device and server; remove a line to synchronize it again.",editExclusions));
        transport=ComboBox();transport.Header(box_value(ui::htr(L"Server change notifications")));transport.HorizontalAlignment(HorizontalAlignment::Stretch);for(auto v:{L"Server-Sent Events",L"WebSocket",L"HTTP polling"})transport.Items().Append(box_value(ui::htr(v)));int selected=0;try{selected=std::stoi(load_setting(L"Transport",L"0"));}catch(...){}transport.SelectedIndex(std::clamp(selected,0,2));
        auto advanced=StackPanel();advanced.Spacing(12);advanced.Children().Append(transport);
        parallelism=TextBox();parallelism.Header(box_value(ui::htr(L"Simultaneous data transfers (1–32)")));parallelism.Text(hstring(load_setting(L"Parallelism",L"8")));
        advanced.Children().Append(parallelism);
        advanced.Children().Append(subdued(L"Increase concurrency on fast or high-latency networks. Reduce it on slower connections."));
        advancedCard=setting_card(L"Advanced settings",L"All notification methods use the same HTTP synchronization protocol.",advanced);syncPage.Children().Append(advancedCard);
        pages.push_back(syncPage);
        trace("settings: account page");auto accountPage=page(L"Account",L"Manage your CloudSync connection and local workspace.");
        auto capacityContent=make_capacity_view(capacitySettings,false);apply_capacity();
        accountPage.Children().Append(setting_card(L"Storage",L"See how much storage is available for this workspace. Used and free space come from the storage provider or local volume.",capacityContent));
        auto profiles=StackPanel();profiles.Spacing(10);auto names=ComboBox();names.Header(box_value(ui::htr(L"Workspace profile")));names.HorizontalAlignment(HorizontalAlignment::Stretch);
        auto ids=profile_ids();int current=0;for(auto const& id:ids){if(id==profileId)current=static_cast<int>(names.Items().Size());names.Items().Append(box_value(hstring(id)));}names.SelectedIndex(current);profiles.Children().Append(names);
        auto switchProfile=button(L"Open selected workspace");switchProfile.Click([this,names](auto&&,auto&&){safe([&]{auto value=names.SelectedItem();if(value)open_profile(std::wstring(unbox_value<hstring>(value)));});});profiles.Children().Append(switchProfile);
        auto newProfile=TextBox();newProfile.Header(box_value(ui::htr(L"New profile name")));newProfile.PlaceholderText(ui::htr(L"work, photos, backup"));profiles.Children().Append(newProfile);
        auto addProfile=button(L"Add workspace");addProfile.Click([this,newProfile](auto&&,auto&&){safe([&]{auto id=std::wstring(newProfile.Text());if(id.empty()||id==L"default"||id.size()>64||id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")!=std::wstring::npos)throw std::runtime_error("Use a unique name with lowercase letters, digits or hyphens");open_profile(id);});});profiles.Children().Append(addProfile);
        accountPage.Children().Append(setting_card(L"Workspaces",L"Profiles have independent settings, credentials, synchronization processes and notification icons.",profiles));
        auto connection=StackPanel();connection.Spacing(12);
        storageMode=ComboBox();storageMode.Header(box_value(ui::htr(L"Synchronization mode")));storageMode.HorizontalAlignment(HorizontalAlignment::Stretch);
        for(auto name:{L"CloudSync server",L"Direct storage",L"Restic repository",L"WPS 365"})storageMode.Items().Append(box_value(ui::htr(name)));
        int configuredMode=0;try{configuredMode=std::stoi(load_setting(L"Mode",L"0"));}catch(...){}storageMode.SelectedIndex(std::clamp(configuredMode,0,3));connection.Children().Append(storageMode);
        server=TextBox();server.Header(box_value(ui::htr(L"Server URL")));server.PlaceholderText(L"https://sync.example.com");server.Text(hstring(load_setting(L"Server")));connection.Children().Append(server);
        token=PasswordBox();token.Header(box_value(ui::htr(L"Access token")));token.PlaceholderText(ui::htr(L"Server access token"));auto saved=load_secret();token.Password(hstring(saved));connection.Children().Append(token);
        remember=toggle(L"Remember credentials on this device",!saved.empty());connection.Children().Append(remember);SecureZeroMemory(saved.data(),saved.size()*sizeof(wchar_t));
        auto buttons=Grid();buttons.ColumnSpacing(8);col_def(buttons,GridUnitType::Star);col_def(buttons,GridUnitType::Star);
        connect=button(L"Connect");connect.Background(brush(23,110,199));connect.Foreground(brush(255,255,255));connect.HorizontalAlignment(HorizontalAlignment::Stretch);
        disconnect=button(L"Disconnect");disconnect.IsEnabled(false);disconnect.HorizontalAlignment(HorizontalAlignment::Stretch);Grid::SetColumn(disconnect,1);
        buttons.Children().Append(connect);buttons.Children().Append(disconnect);connection.Children().Append(buttons);
        accountPage.Children().Append(setting_card(L"Connection",L"Choose a synchronization mode and enter its credentials.",connection));
        auto storage=StackPanel();storage.Spacing(10);
        storageSummary=text(L"No storage configured",15,true);storage.Children().Append(storageSummary);
        storageConfig=TextBox();storageConfig.Header(box_value(ui::htr(L"Configuration file")));storageConfig.IsReadOnly(true);storageConfig.Text(hstring(load_setting(L"StorageConfig")));storage.Children().Append(storageConfig);
        refresh_storage_summary();
        auto storageActions=StackPanel();storageActions.Spacing(8);
        configureStorage=button(L"Configure storage…");configureStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        configureStorage.Click([this](auto&&,auto&&){edit_storage();});storageActions.Children().Append(configureStorage);
        importStorage=button(L"Import JSON configuration…");importStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        importStorage.Click([this](auto&&,auto&&){edit_storage(true);});storageActions.Children().Append(importStorage);
        testStorage=button(L"Test storage access");testStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        testStorage.Click([this](auto&&,auto&&){test_storage();});storageActions.Children().Append(testStorage);
        storage.Children().Append(storageActions);
        storageTestNote=subdued(L"Tests storage access by listing the destination and writing, reading and removing one temporary test object.");storage.Children().Append(storageTestNote);
        auto directRememberNote=subdued(L"Direct storage credentials are always saved encrypted with Windows DPAPI for this Windows account, even though the Remember credentials toggle is hidden for Direct storage.");storage.Children().Append(directRememberNote);
        initializeDirect=toggle(L"Initialize an empty direct-storage destination",load_setting(L"DirectInitialize",L"0")==L"1");storage.Children().Append(initializeDirect);
        checkMtime=toggle(L"Check remote modification times",load_setting(L"DirectMtime",L"0")==L"1");storage.Children().Append(checkMtime);
        deleteRemote=toggle(L"Propagate local file deletions",load_setting(L"DirectDelete",L"0")==L"1");storage.Children().Append(deleteRemote);
        repositoryLabel=TextBox();repositoryLabel.Header(box_value(ui::htr(L"Repository workspace label")));repositoryLabel.Text(hstring(load_setting(L"RepositoryLabel",profileId)));storage.Children().Append(repositoryLabel);
        repositoryPassword=PasswordBox();repositoryPassword.Header(box_value(ui::htr(L"Restic repository password")));auto pass=load_secret(L"RepositoryPassword");repositoryPassword.Password(hstring(pass));if(!pass.empty())remember.IsOn(true);SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));storage.Children().Append(repositoryPassword);
        remoteCheck=TextBox();remoteCheck.Header(box_value(ui::htr(L"Remote snapshot check (seconds, 0 = single writer)")));remoteCheck.Text(hstring(load_setting(L"RemoteCheck",L"60")));storage.Children().Append(remoteCheck);
        auto initRepo=button(L"Initialize Restic repository");initRepo.Click([this](auto&&,auto&&){initialize_repository();});storage.Children().Append(initRepo);
        auto historyButton=button(L"File version history");historyButton.Click([this](auto&&,auto&&){safe([this]{TextBox selected;browse(selected,false);if(!selected.Text().empty())show_history(std::wstring(selected.Text()));});});storage.Children().Append(historyButton);
        storageCard=setting_card(L"Storage and repository",L"Configure direct transfers or a snapshot-backed workspace.",storage);
        auto wps=StackPanel();wps.Spacing(10);
        wpsSummary=text(L"WPS 365 is not configured yet",15,true);wpsSummary.TextWrapping(TextWrapping::Wrap);wps.Children().Append(wpsSummary);
        wpsCloudSummary=subdued(L"");wpsCloudSummary.TextWrapping(TextWrapping::Wrap);wpsCloudSummary.Visibility(Visibility::Collapsed);wps.Children().Append(wpsCloudSummary);
        wps.Children().Append(subdued(L"Guided setup signs in with a browser session cookie, loads your spaces and folders, and stores the cookie encrypted with Windows DPAPI. WPS 365 polls on an interval instead of using realtime server events."));
        wpsConfigPath=TextBox();wpsConfigPath.Header(box_value(ui::htr(L"Configuration file")));wpsConfigPath.IsReadOnly(true);wpsConfigPath.Text(hstring(load_setting(L"StorageConfig")));wps.Children().Append(wpsConfigPath);
        auto wpsActions=StackPanel();wpsActions.Spacing(8);
        wpsConfigure=button(L"Set up WPS 365…");wpsConfigure.HorizontalAlignment(HorizontalAlignment::Stretch);
        wpsConfigure.Click([this](auto&&,auto&&){edit_wps_setup();});wpsActions.Children().Append(wpsConfigure);
        wpsTestStorage=button(L"Test storage access");wpsTestStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        wpsTestStorage.Click([this](auto&&,auto&&){test_storage();});wpsActions.Children().Append(wpsTestStorage);
        wps.Children().Append(wpsActions);
        wpsTestNote=subdued(L"Tests WPS 365 sign-in, listing, upload, read-back and deletion by writing one uniquely named temporary test file in the configured scope (prefers a team space) and removing it. It does not verify or change your synchronized files.");wps.Children().Append(wpsTestNote);
        wps.Children().Append(subdued(L"WPS 365 polls on an interval instead of using realtime events and skips dot-prefixed or hidden local files. Files On-Demand requires an NTFS local folder and Windows Cloud Filter; online-only files may hydrate when opened, while files you create or edit locally remain ordinary files. File renames and moves are optimized; folder renames are applied as remove and recreate."));
        wpsConnectionHint=subdued(L"WPS 365 is connected. Disconnect before changing WPS 365 settings.");wpsConnectionHint.TextWrapping(TextWrapping::Wrap);wpsConnectionHint.Visibility(Visibility::Collapsed);wps.Children().Append(wpsConnectionHint);
        wpsCard=setting_card(L"WPS 365",L"Choose a scope, local folder and polling interval. WPS 365 is polled, not realtime; optional Files-On-Demand placeholders need an NTFS folder and Windows Cloud Filter.",wps);
        cloudPreview.card=make_cloud_preview_card();
        auto visibility=[this,initRepo,historyButton,directRememberNote]{
            auto m=mode();auto native=m==0?Visibility::Visible:Visibility::Collapsed;auto direct=m==1?Visibility::Visible:Visibility::Collapsed;auto restic=m==2?Visibility::Visible:Visibility::Collapsed;auto wpsVisible=m==3?Visibility::Visible:Visibility::Collapsed;
            server.Visibility(native);token.Visibility(native);storageCard.Visibility((m==1||m==2)?Visibility::Visible:Visibility::Collapsed);wpsCard.Visibility(wpsVisible);if(cloudPreview.card)cloudPreview.card.Visibility(wpsVisible);remember.Visibility((m==1||m==3)?Visibility::Collapsed:Visibility::Visible);
            interval.Visibility(m==3?Visibility::Collapsed:Visibility::Visible);directRememberNote.Visibility(direct);
            initializeDirect.Visibility(direct);checkMtime.Visibility(direct);deleteRemote.Visibility(direct);
            repositoryLabel.Visibility(restic);repositoryPassword.Visibility(restic);remoteCheck.Visibility(restic);initRepo.Visibility(restic);historyButton.Visibility(restic);
            auto wpsCloud=m==3&&wps_config_cloud_files();
            cloud.IsEnabled(m==0);cloud.IsOn(m==2||(m==0&&nativeCloudPreference)||wpsCloud);update_mode_cards();refresh_wps_card();update_mount_controls();update_cloud_preview_controls();
            if(storageTestNote)storageTestNote.Text(ui::htr(m==2?L"Tests storage access by listing the destination and writing, reading and removing one temporary object. It does not verify the Restic repository password.":L"Tests storage access by listing the destination and writing, reading and removing one temporary object."));
        };
        storageMode.SelectionChanged([visibility](auto&&,auto&&){visibility();});visibility();
        accountPage.Children().Append(storageCard);
        accountPage.Children().Append(wpsCard);
        if(cloudPreview.card)accountPage.Children().Append(cloudPreview.card);
        auto folders=StackPanel();folders.Spacing(12);root=TextBox();root.Header(box_value(ui::htr(L"CloudSync folder")));root.Text(hstring(load_setting(L"Root")));folders.Children().Append(folder_field(root));
        state=TextBox();state.Header(box_value(ui::htr(L"Index directory")));state.Text(hstring(load_setting(L"State",local_app_data()+L"\\CloudSync\\Workspace"+(profileId==L"default"?L"":L"-"+profileId))));folders.Children().Append(folder_field(state));
        accountPage.Children().Append(setting_card(L"Your folders",L"Choose any existing directory. The SQLite index is stored separately.",folders));
        detachButton=button(L"Keep files locally and disconnect");detachButton.IsEnabled(!registered_root().empty());
        detachButton.Click([this](auto&&,auto&&){confirm_detach();});
        detachCard=setting_card(L"Disconnect Files On-Demand",L"Restore every placeholder to an ordinary file before moving the workspace, switching servers or uninstalling CloudSync.",detachButton);accountPage.Children().Append(detachCard);update_mode_cards();
        pages.push_back(accountPage);
        trace("settings: notifications page");auto notificationsPage=page(L"Notifications",L"Choose which CloudSync notifications appear in Windows.");
        auto options=StackPanel();options.Spacing(12);notifyError=toggle(L"Notify me when synchronization needs attention",load_setting(L"NotifyError",L"1")==L"1");notifyComplete=toggle(L"Notify me when synchronization completes",load_setting(L"NotifyComplete",L"0")==L"1");options.Children().Append(notifyError);options.Children().Append(notifyComplete);
        notificationsPage.Children().Append(setting_card(L"Notification preferences",L"Notifications appear near the taskbar.",options));pages.push_back(notificationsPage);
        trace("settings: about page");auto aboutPage=page(L"About",L"CloudSync for Windows");
        auto version=StackPanel();version.Spacing(8);version.Children().Append(text(L"Version " CLOUDSYNC_VERSION,15,true));version.Children().Append(subdued(L"Native Rust synchronization engine · WinUI 3"));auto repo=button(L"Project on GitHub");repo.Click([](auto&&,auto&&){ShellExecuteW(nullptr,L"open",L"https://github.com/HSOS6Miyabi/CloudSync",nullptr,nullptr,SW_SHOWNORMAL);});version.Children().Append(repo);
        aboutPage.Children().Append(setting_card(L"Application information",L"",version));
        auto languagePanel=StackPanel();languagePanel.Spacing(8);
        languagePicker=ComboBox();languagePicker.Header(box_value(ui::htr(L"Display language")));languagePicker.HorizontalAlignment(HorizontalAlignment::Stretch);
        languagePicker.Items().Append(box_value(hstring(L"English")));languagePicker.Items().Append(box_value(hstring(L"简体中文")));
        languagePicker.SelectedIndex(ui::chinese()?1:0);
        Automation::AutomationProperties::SetName(languagePicker,ui::htr(L"Display language"));
        languagePanel.Children().Append(languagePicker);
        languagePanel.Children().Append(subdued(L"Changes apply immediately and are saved for this Windows account."));
        languagePicker.SelectionChanged([this](auto&&,auto&&){
            if(rebuilding||!languagePicker)return;
            auto code=languagePicker.SelectedIndex()==1?L"zh-CN":L"en-US";
            if(ui::language_code()==code)return;
            try{auto pageIndex=navigation?navigation.SelectedIndex():3;save_setting(L"UiLanguage",code);ui::set_language(code);rebuild_ui_for_language(pageIndex);}
            catch(hresult_error const& e){safe([&]{throw e;});}
            catch(std::exception const& e){safe([&]{throw e;});}
        });
        aboutPage.Children().Append(setting_card(L"Language",L"",languagePanel));
        auto updates=StackPanel();updates.Spacing(12);
        automaticUpdates=toggle(L"Automatically install trusted updates",load_setting(L"AutomaticUpdates",L"0")==L"1");
        automaticUpdates.Toggled([this](auto&&,auto&&){safe([this]{save_setting(L"AutomaticUpdates",automaticUpdates.IsOn()?L"1":L"0");if(automaticUpdates.IsOn())nextUpdateCheck=unix_time()+5;});});
        updates.Children().Append(automaticUpdates);
        updateStatus=subdued(L"Check for a newer CloudSync release.");updates.Children().Append(updateStatus);
        auto updateActions=Grid();updateActions.ColumnSpacing(8);for(int i=0;i<3;++i)col_def(updateActions,GridUnitType::Star);
        checkUpdateButton=button(L"Check for updates");installUpdateButton=button(L"Install update");installUpdateButton.IsEnabled(false);
        checkUpdateButton.Click([this](auto&&,auto&&){check_updates();});installUpdateButton.Click([this](auto&&,auto&&){check_updates(true,false);});
        checkUpdateButton.HorizontalAlignment(HorizontalAlignment::Stretch);installUpdateButton.HorizontalAlignment(HorizontalAlignment::Stretch);
        checkUpdateButton.VerticalAlignment(VerticalAlignment::Stretch);installUpdateButton.VerticalAlignment(VerticalAlignment::Stretch);
        Grid::SetColumn(installUpdateButton,1);updateActions.Children().Append(checkUpdateButton);updateActions.Children().Append(installUpdateButton);
        auto releases=button(L"Release notes");releases.Click([](auto&&,auto&&){ShellExecuteW(nullptr,L"open",L"https://github.com/HSOS6Miyabi/CloudSync/releases",nullptr,nullptr,SW_SHOWNORMAL);});
        releases.HorizontalAlignment(HorizontalAlignment::Stretch);releases.VerticalAlignment(VerticalAlignment::Stretch);Grid::SetColumn(releases,2);updateActions.Children().Append(releases);updates.Children().Append(updateActions);
        aboutPage.Children().Append(setting_card(L"Updates",L"Automatic installation is available for signed releases from the current trusted publisher.",updates));
        activity=TextBox();activity.IsReadOnly(true);activity.AcceptsReturn(true);activity.TextWrapping(TextWrapping::Wrap);activity.Height(220);activity.PlaceholderText(ui::htr(L"Synchronization messages appear here."));activity.Text(hstring(ui::tr_multiline(log)));
        aboutPage.Children().Append(setting_card(L"Activity log",L"Details about synchronization, connection and recovery.",activity));pages.push_back(aboutPage);
        navigation.SelectionChanged([this](auto&&,auto&&){int i=navigation.SelectedIndex();if(i>=0&&static_cast<size_t>(i)<pages.size()){auto scroll=ScrollViewer();scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);if(auto old=pageHost.Content().try_as<ScrollViewer>())old.Content(nullptr);scroll.Content(pages[i]);pageHost.Content(scroll);}});
        auto bottom=Grid();bottom.Padding({18,12,18,12});bottom.ColumnSpacing(12);bottom.Background(brush(128,128,128,10));col_def(bottom,GridUnitType::Star);col_def(bottom,GridUnitType::Auto);col_def(bottom,GridUnitType::Auto);
        auto statusArea=StackPanel();statusArea.Orientation(Orientation::Horizontal);statusArea.Spacing(8);statusArea.VerticalAlignment(VerticalAlignment::Center);
        storageProgress=ProgressRing();storageProgress.Width(16);storageProgress.Height(16);storageProgress.IsActive(false);storageProgress.Visibility(Visibility::Collapsed);storageProgress.VerticalAlignment(VerticalAlignment::Center);statusArea.Children().Append(storageProgress);
        settingsStatus=subdued(L"Not connected");settingsStatus.VerticalAlignment(VerticalAlignment::Center);statusArea.Children().Append(settingsStatus);bottom.Children().Append(statusArea);
        apply=button(L"Apply");apply.Background(brush(23,110,199));apply.Foreground(brush(255,255,255));Grid::SetColumn(apply,1);bottom.Children().Append(apply);auto close=button(L"Close");Grid::SetColumn(close,2);bottom.Children().Append(close);Grid::SetRow(bottom,1);Grid::SetColumnSpan(bottom,2);layout.Children().Append(bottom);
        connect.Click([this](auto&&,auto&&){safe([this]{launch();});});disconnect.Click([this](auto&&,auto&&){safe([this]{stop_agent(false);});});
        apply.Click([this](auto&&,auto&&){
            try{persist();if(child)stop_agent(true);else settings_message(L"Settings saved",1);}
            catch(hresult_error const& e){auto message=std::wstring(e.message());add_log(message);settings_message(message,2);}
            catch(std::exception const& e){auto message=to_hstring(e.what());add_log(message.c_str());settings_message(std::wstring(message),2);}
        });close.Click([this](auto&&,auto&&){settings.AppWindow().Hide();settingsVisible=false;});
        trace("settings: set content");settings.Content(layout);navigation.SelectedIndex(0);
        auto icon=LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101));
        if(icon){SendMessageW(hwnd(settings),WM_SETICON,ICON_SMALL,reinterpret_cast<LPARAM>(icon));SendMessageW(hwnd(settings),WM_SETICON,ICON_BIG,reinterpret_cast<LPARAM>(icon));}
        apply_title_theme(settings,layout.ActualTheme());
        layout.ActualThemeChanged([this](FrameworkElement const& element,auto&&){apply_title_theme(settings,element.ActualTheme());apply_settings_status_style();});
        trace("settings: content set");
        settings.AppWindow().Closing([this](auto&&,auto const& args){if(!quitting&&!rebuilding){args.Cancel(true);settings.AppWindow().Hide();settingsVisible=false;}});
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
                capture_visual(settings,directory,theme.second+L"-"+viewport.second+L"-wps-wizard-top",true,&setup);
                auto fixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"account":{"userid":100001,"companyid":200002,"is_company_account":true,"is_plus":false,"loginmode":"visual"},"spaces":[{"kind":"team","group_id":2438391622,"company_id":200002,"name":"Design team"},{"kind":"private","group_id":2438391623,"company_id":200002,"name":"My files"}],"folders":[{"kind":"space","root_kind":"team","group_id":2438391622,"file_id":0,"parent_id":0,"depth":0,"name":"Design team","path":"Design team"},{"kind":"folder","root_kind":"team","group_id":2438391622,"file_id":401509158112,"parent_id":0,"depth":1,"name":"Contracts","path":"Design team/Contracts"},{"kind":"folder","root_kind":"team","group_id":2438391622,"file_id":401509158113,"parent_id":401509158112,"depth":2,"name":"2026","path":"Design team/Contracts/2026"},{"kind":"space","root_kind":"private","group_id":2438391623,"file_id":0,"parent_id":0,"depth":0,"name":"My files","path":"My files"},{"kind":"folder","root_kind":"private","group_id":2438391623,"file_id":888,"parent_id":0,"depth":1,"name":"Writing","path":"My files/Writing"}],"truncated":false})WPS"));
                auto sampleCookie=std::wstring(L"sid=visual-test-session; csrf=visual-test-token");
                wps->cookie.Password(hstring(sampleCookie));wps->inspect=std::move(fixture);wps->treeLoaded=true;wps->verifiedCookie=sampleCookie;
                wps->selectedKeys={L"2438391622:401509158112"};wps->root.Text(L"C:\\Users\\Example\\Documents\\WPS 365");wps->state.Text(L"C:\\Users\\Example\\AppData\\Local\\CloudSync\\Workspace-WPS");wps->interval.Text(L"60");
                build_wps_rows(wps);wps->scopeFolders.IsChecked(true);
                wps->accountStatus.Text(hstring(wps_ui::account_summary(wps->inspect)));wps->accountStatus.Visibility(Visibility::Visible);wps->accountStatus.Opacity(.84);
                set_wps_status(wps,L"WPS 365 sign-in verified. Choose a scope, then review before saving.",1);
                update_wps_scope(wps);update_wps_review(wps);
                if(wps->rows.size()!=5||wps->reviewPanel.Children().Size()<5||effective_wps_folders(wps).size()!=1)
                    throw std::runtime_error("WPS 365 fixture folder selection was not rendered");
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
            settings.AppWindow().Hide();settingsVisible=false;events.clear();render_recent();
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
        events.clear();recentDirty=false;render_recent();
        settingsRoot.RequestedTheme(ElementTheme::Default);panelRoot.RequestedTheme(ElementTheme::Default);
        capacity=CapacityInfo{};capacity.state=L"unknown";capacity.detail=ui::tr(L"Refresh to check the available storage.");apply_capacity();
        mountList.clear();staleMountList.clear();mountStatusAvailable=true;mountStatusError.clear();update_mount_controls();
        show_settings(0);fit_settings(settings,940,740);
    }
    winrt::fire_and_forget smoke_test(){
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto report=[](std::string const& value){
            wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
            if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
        };
        try{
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
            settings.AppWindow().Hide();settingsVisible=false;
            show_panel();
            co_await winrt::resume_after(std::chrono::milliseconds(500));co_await ui;
            auto layout=panel.Content().as<FrameworkElement>();
            if(layout.ActualWidth()<=0||layout.ActualHeight()<=0)throw std::runtime_error("activity center not laid out");
            handle_line(R"(ACTIVITY {"path":"Projects/example.txt","action":"downloaded","size":1024,"time":1700000000})");
            handle_line(R"(SYNC SUMMARY {"files":1,"bytes":1024})");
            render_recent();handle_line("SYNC OK");
            if(events.size()!=1||std::wstring(summary.Text())!=std::to_wstring(1)+ui::tr(L" file · ")+L"1.0 KB")throw std::runtime_error("activity message not displayed");
            hide_panel();show_settings(1);
            co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;
            if(navigation.SelectedIndex()!=1)throw std::runtime_error("account navigation failed");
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
                auto tempRoot=fs::temp_directory_path()/L"cloudsync-wps-preview-smoke-root";
                fs::create_directories(tempRoot);auto tempFile=tempRoot/L"inside.jpg";{std::ofstream out(tempFile,std::ios::binary|std::ios::trunc);out<<"x";}
                if(normalize_cloud_file_path(tempFile.wstring(),tempRoot)!=L"inside.jpg")throw std::runtime_error("WPS cloud absolute file path was not mapped into the workspace");
                bool outside=false;try{normalize_cloud_file_path((fs::temp_directory_path()/L"cloudsync-outside-smoke.jpg").wstring(),tempRoot);}catch(std::exception const&){outside=true;}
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
            if(savedOptions.contains(L"cookie")||!savedWps.HasKey(L"credentials")||storage_map(savedWps,L"credentials").at(L"cookie")!=managedName||
                savedOptions.at(L"cloud_files")!=L"true"||savedOptions.at(L"conflict_policy")!=L"copy")
                throw std::runtime_error("Saved WPS configuration does not keep the cookie as a managed credential");
            auto candidateWps=wps_ui::make_config(normalized,true,L"10:5",true,true);
            auto candidateOptions=storage_map(candidateWps,L"options");
            if(candidateWps.HasKey(L"credentials")||candidateOptions.at(L"cookie")!=normalized||
                candidateOptions.at(L"cloud_files")!=L"false"||candidateOptions.at(L"conflict_policy")!=L"copy")
                throw std::runtime_error("Temporary WPS candidate configuration is incorrect");
            {
                auto envPath=fs::temp_directory_path()/L"cloudsync-wps-env-smoke.json";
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
                cloudPreviewResult=CloudPreviewResult{};cloudPreviewResult.error=ui::tr(L"The file is not in the WPS synchronized index yet. Wait for synchronization to finish, or choose another file.");cloudPreviewPath.clear();apply_cloud_preview_result();
                if(std::wstring(cloudPreview.status.Text())!=ui::tr(L"Cloud preview unavailable")||cloudPreview.source.Visibility()!=Visibility::Collapsed)
                    throw std::runtime_error("WPS cloud preview error state is not displayed");
                cloudPreviewPath=savedPath;cloudPreviewResult=savedResult;cloudPreviewBusy=savedBusy;apply_cloud_preview_result();
            }
            if(ui::chinese()&&(ui::tr(L"WPS cloud preview")==L"WPS cloud preview"||ui::tr(L"Source: Local fallback")==L"Source: Local fallback"||ui::tr(L"Cloud properties")==L"Cloud properties"||ui::tr(L"Thumbnail policy: ")==L"Thumbnail policy: "))
                throw std::runtime_error("WPS cloud preview Chinese localization is missing");
            auto setup=make_wps_setup();wpsSetup=setup;
            auto operation=setup->dialog.ShowAsync();
            for(int attempt=0;attempt<40&&(setup->dialog.ActualWidth()<=0||setup->scroll.ViewportHeight()<=0||setup->cookie.ActualWidth()<=0||setup->verify.ActualWidth()<=0||setup->test.ActualWidth()<=0);++attempt){
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            }
            if(setup->dialog.ActualWidth()<=0||setup->scroll.ViewportHeight()<=0||setup->cookie.ActualWidth()<=0||setup->verify.ActualWidth()<=0||setup->test.ActualWidth()<=0)
                throw std::runtime_error("WPS 365 setup dialog did not lay out");
            if(!setup->conflictCopies||setup->conflictCopies.ActualWidth()<=0||!setup->conflictCopies.IsOn()||!setup->conflictCopies.IsEnabled())
                throw std::runtime_error("WPS 365 conflict-copy toggle does not default to on and enabled");
            if(!setup->webSignIn||setup->webSignIn.ActualWidth()<=0||!setup->webSignIn.IsEnabled()||
                std::wstring(setup->webSignIn.Content().as<TextBlock>().Text())!=ui::tr(L"Sign in in CloudSync"))
                throw std::runtime_error("WPS 365 in-app sign-in button is missing or incorrectly labelled");
            wchar_t webTest[8]{};auto webTestLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_WEBVIEW",webTest,8);
            if(webTestLength&&webTestLength<8&&webTest[0]==L'1'){
                open_wps_web_login(setup);
                for(int attempt=0;attempt<160&&wpsLoginOpen&&!wpsLoginTimer;++attempt){
                    if(wpsLoginStatus&&std::wstring(wpsLoginStatus.Text()).find(L"could not start")!=std::wstring::npos)break;
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                }
                if(!wpsLoginOpen||!wpsLoginTimer)throw std::runtime_error("WebView2 WPS sign-in window did not initialize");
                co_await winrt::resume_after(std::chrono::milliseconds(1200));co_await ui;
                close_wps_login();
                co_await winrt::resume_after(std::chrono::milliseconds(250));co_await ui;
            }
            bool cloudSupported=wps_cloud_filter_supported();
            bool expectedCloud=cloudSupported&&nativeCloudPreference;
            if(!setup->cloudFiles||setup->cloudFiles.ActualWidth()<=0||setup->cloudFiles.IsOn()!=expectedCloud||setup->cloudFiles.IsEnabled()!=cloudSupported||
                setup->cloudNote.ActualHeight()<=0)
                throw std::runtime_error("WPS 365 Files-On-Demand availability toggle is incorrect");
            auto fixture=wps_ui::parse_inspect(std::wstring(LR"WPS({"version":1,"account":{"userid":7,"companyid":9,"is_company_account":true,"is_plus":false,"loginmode":"smoke"},"spaces":[{"kind":"team","group_id":10,"company_id":9,"name":"Team"}],"folders":[{"kind":"space","root_kind":"team","group_id":10,"file_id":0,"parent_id":0,"depth":0,"name":"Team","path":"Team"},{"kind":"folder","root_kind":"team","group_id":10,"file_id":5,"parent_id":0,"depth":1,"name":"Parent","path":"Team/Parent"},{"kind":"folder","root_kind":"team","group_id":10,"file_id":6,"parent_id":5,"depth":2,"name":"Child","path":"Team/Parent/Child"}],"truncated":false})WPS"));
            setup->cookie.Password(hstring(normalized));setup->inspect=std::move(fixture);setup->treeLoaded=true;setup->verifiedCookie=normalized;
            setup->selectedKeys={L"10:5",L"10:6"};
            build_wps_rows(setup);setup->scopeFolders.IsChecked(true);update_wps_scope(setup);update_wps_review(setup);
            auto effective=effective_wps_folders(setup);
            if(setup->rows.size()!=3||effective.size()!=1||effective[0]!=L"10:5"||setup->reviewPanel.Children().Size()<5)
                throw std::runtime_error("WPS 365 parent-before-child selection or review did not render");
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
            for(int attempt=0;attempt<25&&std::wstring(setup->root.Text())!=L"C:\\Temp\\WPS 365";++attempt){
                co_await winrt::resume_after(std::chrono::milliseconds(60));co_await ui;
            }
            if(std::wstring(setup->root.Text())!=L"C:\\Temp\\WPS 365")throw std::runtime_error("Folder field did not sanitize a trailing newline");
            setup->dialog.Hide();co_await operation;setup->closed=true;wpsSetup.reset();wps_ui::zero_string(normalized);
            storageMode.SelectedIndex(0);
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
                auto smokeRoot=fs::temp_directory_path(smokeEc)/L"cloudsync-wps-smoke-root";
                auto smokeState=fs::temp_directory_path(smokeEc)/L"cloudsync-wps-smoke-state";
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
                bool cloudOffRejected=false;try{check_workspace_settings();}catch(std::exception const&){cloudOffRejected=true;}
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
                if(std::wstring(Automation::AutomationProperties::GetName(capacitySettings.bar))!=ui::tr(L"Storage used")||
                    std::wstring(Automation::AutomationProperties::GetAutomationId(capacitySettings.bar))!=L"CapacityBarSettings"||
                    std::wstring(Automation::AutomationProperties::GetAutomationId(capacityPanel.bar))!=L"CapacityBarPanel")
                    throw std::runtime_error("storage capacity accessibility metadata is missing");
                auto unknownCap=parse_capacity(R"({"version":1,"state":"unknown","backend":"s3","source":"none","total_bytes":null,"used_bytes":null,"free_bytes":null,"percent_used":null,"workspace_bytes":null,"detail":"provider quota unavailable","error":null,"collected_at":1700000000})");
                if(!unknownCap.valid||unknownCap.state!=L"unknown"||unknownCap.hasTotal||unknownCap.hasUsed||unknownCap.hasFree)
                    throw std::runtime_error("unknown storage capacity response was not parsed");
                capacity=unknownCap;apply_capacity();
                if(capacitySettings.bar.Visibility()!=Visibility::Collapsed||capacityPanel.bar.Visibility()!=Visibility::Collapsed||
                    std::wstring(capacitySettings.summary.Text())!=ui::tr(L"Storage usage unavailable")||std::wstring(capacityPanel.summary.Text())!=ui::tr(L"Storage usage unavailable")||
                    std::wstring(capacitySettings.detail.Text()).find(L"provider quota unavailable")==std::wstring::npos||
                    std::wstring(capacitySettings.source.Text()).find(ui::tr(L"S3-compatible object storage"))==std::wstring::npos)
                    throw std::runtime_error("unknown storage capacity is not shown gracefully without a fake bar");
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
                capacity=CapacityInfo{};capacity.state=L"unknown";capacity.detail=ui::tr(L"Refresh to check the available storage.");apply_capacity();

                auto snapshot=parse_mount_status(R"({"version":1,"mounts":[{"mountpoint":"R:","remote":"local:C:\\CloudSync","backend":"local","state":"mounted","pid":4242,"network_mode":true,"drive_type":4,"volname":"CloudSync","read_only":false,"cache_mode":"auto","cache_dir":"","cache_max_size":"10Gi","read_ahead":"16Mi","dir_cache_time":"1m","started_at":1700000000,"error":null}],"stale":[]})");
                if(!snapshot.available||snapshot.mounts.size()!=1||snapshot.mounts[0].mountpoint!=L"R:"||!snapshot.mounts[0].networkMode||snapshot.mounts[0].driveType!=4||snapshot.mounts[0].cacheMode!=L"auto")
                    throw std::runtime_error("mount status mounted response was not parsed");
                if(!path_within_point(L"R:\\",L"R:")||!path_within_point(L"r:\\folder\\file.txt",L"R:")||path_within_point(L"R2:\\x",L"R:")||
                    path_within_point(L"C:\\Data",L"C:\\Data\\Cloud")||!path_within_point(L"C:\\Data\\Cloud",L"C:\\Data\\Cloud")||path_within_point(L"C:\\Data\\Cloud2",L"C:\\Data\\Cloud"))
                    throw std::runtime_error("mount point containment matching is incorrect");
                if(next_free_drive_letter().empty()||normalize_mount_point(L" r:\\ ").size()!=2)
                    throw std::runtime_error("drive letter helpers are incorrect");
                mountList=snapshot.mounts;staleMountList=snapshot.stale;mountStatusAvailable=true;mountStatusError.clear();update_mount_controls();
                auto mountedText=std::wstring(mountStatusText.Text());
                if(mountedText.find(L"R:")==std::wstring::npos||mountedText.find(ui::tr(L"Network drive"))==std::wstring::npos||
                    std::wstring(mountStatusDetail.Text()).find(ui::tr(L"cache ")+L"auto")==std::wstring::npos||!unmountButton.IsEnabled()||mountStatusDetail.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("mounted network-drive status and unmount action are not shown correctly");
                MountSource localSource;localSource.ok=true;localSource.local=true;localSource.root=L"C:\\Sync Data";
                auto oldPoint=std::wstring(mountPoint.Text()),oldCacheSize=std::wstring(mountCacheSize.Text()),oldCacheDir=std::wstring(mountCacheDir.Text());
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
                auto ownerValue=[&](){wchar_t buf[128]{};DWORD bytes=sizeof(buf);if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\CloudSync\\Desktop\\MountOwners",L"SmokeTest:",RRF_RT_REG_SZ,nullptr,buf,&bytes)!=ERROR_SUCCESS)return std::wstring{};return std::wstring(buf);};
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
            apply_taskbar_overlay(state_paused);
            if(!taskbarList||overlayIconState!=state_paused)throw std::runtime_error("taskbar overlay helper is unavailable");
            apply_taskbar_overlay(state_offline);
            report("PASS: settings navigation, activity center, real layout, event rendering, WPS 365 panel, wizard layout, cookie hygiene, scope guard, Files-On-Demand option, FOD registration guard, conflict policy, taskbar overlay");
        }catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));}
        catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
        quit();
    }
    void OnLaunched(LaunchActivatedEventArgs const&){
      try{
        trace("OnLaunched: initialize resources");
        UnhandledException([](auto&&,UnhandledExceptionEventArgs const& e){trace("Unhandled XAML: "+to_string(e.Message()));});
        Resources().MergedDictionaries().Append(XamlControlsResources());trace("OnLaunched: resources ready");
        smoke=std::wstring(GetCommandLineW()).find(L"--smoke-test")!=std::wstring::npos;
        build_panel();trace("panel built");build_settings();trace("settings built");create_tray();trace("tray ready");update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
        timer=settings.DispatcherQueue().CreateTimer();timer.Interval(std::chrono::milliseconds(250));timer.Tick([this](auto&&,auto&&){poll();});timer.Start();nextUpdateCheck=unix_time()+10;
        if(smoke){trace("smoke: activate settings");show_settings(0);trace("smoke: settings active");smoke_test();return;}
        if(!shellMountPath.empty()){
            auto point=next_free_drive_letter();if(!point.empty())mountPoint.Text(hstring(point));
            show_settings(0);trace("shell: mount requested");safe([this]{mount_drive();});return;
        }
        if(shellOpenRequested){show_settings(0);trace("shell: settings requested");return;}
        bool wpsAuto=false;
        if(mode()==3){std::error_code ec;wpsAuto=fs::is_regular_file(fs::path(std::wstring(storageConfig.Text())),ec)&&!ec;}
        if(!root.Text().empty()&&((mode()==0&&!server.Text().empty()&&token.Password().size()>=16)||(mode()==1&&!storageConfig.Text().empty())||(mode()==2&&!storageConfig.Text().empty()&&!repositoryPassword.Password().empty())||(mode()==3&&wpsAuto)))safe([this]{launch();});
        else show_settings(1);
        if(child&&std::wstring(GetCommandLineW()).find(L"--background")==std::wstring::npos)show_panel();
        if(!trayAdded&&!settingsVisible)show_settings();
        if(!historySelection.empty())show_history(historySelection);
      }catch(hresult_error const& e){trace("OnLaunched HRESULT: "+to_string(e.message()));throw;}
      catch(std::exception const& e){trace(std::string("OnLaunched error: ")+e.what());throw;}
    }
};
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
    std::wstring commandLine=GetCommandLineW();
    bool smoke=commandLine.find(L"--smoke-test")!=std::wstring::npos;
    try{
        winrt::init_apartment(winrt::apartment_type::single_threaded);
        int argc=0;auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);if(!argv)return 1;
        std::vector<std::wstring> args;for(int i=1;i<argc;++i)args.emplace_back(argv[i]);LocalFree(argv);
        auto has=[&](std::wstring const& v){return std::find(args.begin(),args.end(),v)!=args.end();};
        auto value=[&](std::wstring const& v){auto i=std::find(args.begin(),args.end(),v);return i!=args.end()&&++i!=args.end()?*i:std::wstring{};};
        shellMountPath=value(L"--shell-mount");shellPinPath=value(L"--shell-pin");shellOpenRequested=has(L"--shell-open");
        auto shellUnmountPoint=value(L"--shell-unmount");
        if(has(L"--shutdown")){EnumWindows([](HWND h,LPARAM)->BOOL{wchar_t cls[128]{};if(GetClassNameW(h,cls,128)&&wcscmp(cls,L"CloudSync.NotificationHost")==0)PostMessageW(h,WM_APP+44,0,0);return TRUE;},0);return 0;}
        if(has(L"--cleanup-storage-secrets")){
            auto registryValue=[&](wchar_t const* name){
                wchar_t buffer[32768]{};DWORD bytes=sizeof(buffer);
                if(RegGetValueW(HKEY_CURRENT_USER,baseSettings,name,RRF_RT_REG_SZ,nullptr,buffer,&bytes)!=ERROR_SUCCESS)return std::wstring{};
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
            if(RegOpenKeyExW(HKEY_CURRENT_USER,(std::wstring(baseSettings)+L"\\Profiles").c_str(),0,KEY_READ,&profiles)==ERROR_SUCCESS){
                for(DWORD index=0;;++index){
                    wchar_t name[256]{};DWORD length=256;auto result=RegEnumKeyExW(profiles,index,name,&length,nullptr,nullptr,nullptr,nullptr);
                    if(result==ERROR_NO_MORE_ITEMS)break;
                    if(result==ERROR_SUCCESS)cleanup(std::wstring(baseSettings)+L"\\Profiles\\"+name);
                }
                RegCloseKey(profiles);
            }
            return 0;
        }
        if(has(L"--all-profiles")||has(L"--restart-profiles")){
            bool restartProfiles=has(L"--restart-profiles");
            for(auto const& id:profile_ids())if(restartProfiles||profile_autostart(id))open_profile(id,true);
            return 0;
        }
        auto id=value(L"--profile");if(!id.empty())choose_profile(id);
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
            if(wcscmp(action,L"--shell-history")==0){auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(run_agent(L"shell-lookup --path "+quote(path))));auto workspace=result.GetNamedObject(L"workspace");if(workspace.GetNamedString(L"mode")!=L"restic")throw std::runtime_error("File history is available for repository workspaces");choose_profile(std::wstring(workspace.GetNamedString(L"profile")));historySelection=path;}
            else{auto result=run_agent(L"shell-exclude --path "+quote(path)+(wcscmp(action,L"--shell-include")==0?L" --include":L""));if(wcscmp(action,L"--shell-include")==0&&Windows::Data::Json::JsonObject::Parse(to_hstring(result)).GetNamedBoolean(L"excluded"))MessageBoxW(nullptr,ui::tr(L"The file is still excluded by a custom or parent-directory rule.").c_str(),L"CloudSync",MB_ICONINFORMATION);return 0;}
        }
    }catch(hresult_error const& e){MessageBoxW(nullptr,e.message().c_str(),L"CloudSync",MB_ICONERROR);return 1;}
    catch(std::exception const& e){MessageBoxA(nullptr,e.what(),"CloudSync",MB_ICONERROR);return 1;}
    HANDLE presence=CreateMutexW(nullptr,FALSE,L"Local\\CloudSync.Desktop");
    auto mutexName=L"Local\\CloudSync.Desktop.Profile."+profileId;HANDLE instance=CreateMutexW(nullptr,TRUE,mutexName.c_str());
    if(!instance){if(presence)CloseHandle(presence);return 1;}
    if(GetLastError()==ERROR_ALREADY_EXISTS){
        if(auto h=FindWindowW(L"CloudSync.NotificationHost",profile_title().c_str())){
            if(!historySelection.empty()){COPYDATASTRUCT data{0x43534831,static_cast<DWORD>((historySelection.size()+1)*sizeof(wchar_t)),historySelection.data()};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
            else if(!shellMountPath.empty()){COPYDATASTRUCT data{0x43534832,static_cast<DWORD>((shellMountPath.size()+1)*sizeof(wchar_t)),shellMountPath.data()};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
            else if(shellOpenRequested){COPYDATASTRUCT data{0x43534834,0,nullptr};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
            else PostMessageW(h,WM_APP+43,0,0);
        }CloseHandle(instance);if(presence)CloseHandle(presence);return smoke?1:0;
    }
    int result=0;
    try{
        trace("main: initialize apartment");
        PACKAGE_VERSION minVersion{};
        check_hresult(MddBootstrapInitialize2(0x00010008,L"",minVersion,0x0010));
        trace("main: runtime initialized");Application::Start([](auto&&){trace("main: application start");make<App>();});trace("main: application stopped");
        MddBootstrapShutdown();
    }catch(hresult_error const& e){trace("main HRESULT: "+to_string(e.message()));if(!smoke)MessageBoxW(nullptr,e.message().c_str(),L"CloudSync Desktop",MB_ICONERROR);result=1;}
    catch(std::exception const& e){trace(std::string("main error: ")+e.what());if(!smoke)MessageBoxA(nullptr,e.what(),"CloudSync Desktop",MB_ICONERROR);result=1;}
    ReleaseMutex(instance);CloseHandle(instance);if(presence)CloseHandle(presence);return result;
}
