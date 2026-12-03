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
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Text.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include <winrt/Microsoft.UI.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Provider.h>
#include <winrt/Microsoft.UI.Windowing.h>

extern "C" {
HRESULT __stdcall MddBootstrapInitialize2(UINT32,PCWSTR,PACKAGE_VERSION,UINT32) noexcept;
void __stdcall MddBootstrapShutdown() noexcept;
}
using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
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
std::vector<wchar_t> child_environment(std::wstring const& token,std::wstring const& password={},std::wstring const& storage={}){
    auto credentials=storage_environment(storage);
    LPWCH block=GetEnvironmentStringsW();if(!block)throw std::runtime_error("cannot read environment");
    std::vector<std::wstring> entries;
    for(auto p=block;*p;p+=wcslen(p)+1){std::wstring s(p);if(!s.starts_with(L"=")&&(_wcsnicmp(s.c_str(),L"CLOUDSYNC_TOKEN=",16)==0||_wcsnicmp(s.c_str(),L"RESTIC_PASSWORD=",16)==0||_wcsnicmp(s.c_str(),L"CLOUDSYNC_DESKTOP_PROFILE=",26)==0))continue;entries.push_back(std::move(s));}
    FreeEnvironmentStringsW(block);
    for(auto& [name,value]:credentials){
        auto prefix=name+L"=";
        std::erase_if(entries,[&](auto const& item){return _wcsnicmp(item.c_str(),prefix.c_str(),prefix.size())==0;});
        entries.push_back(prefix+value);SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
    }
    entries.push_back(L"CLOUDSYNC_TOKEN="+token);entries.push_back(L"RESTIC_PASSWORD="+password);entries.push_back(L"CLOUDSYNC_DESKTOP_PROFILE="+profileId);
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
    TextBlock t;t.Text(value);t.FontSize(size);t.TextWrapping(TextWrapping::Wrap);
    if(bold)t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());return t;
}
Button button(hstring const& title){
    Button b;auto label=text(title);label.TextAlignment(TextAlignment::Center);
    b.Content(label);b.Padding({14,8,14,8});b.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetName(b,title);return b;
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
    Automation::AutomationProperties::SetName(b,label);ToolTipService::SetToolTip(b,box_value(label));return b;
}
void row_def(Grid const& grid,GridUnitType unit,double value=1){RowDefinition r;r.Height({value,unit});grid.RowDefinitions().Append(r);}
void col_def(Grid const& grid,GridUnitType unit,double value=1){ColumnDefinition c;c.Width({value,unit});grid.ColumnDefinitions().Append(c);}
TextBlock subdued(hstring const& value,double size=13){auto t=text(value,size);t.Opacity(.72);return t;}
void ellipsis(TextBlock const& t){t.TextWrapping(TextWrapping::NoWrap);t.TextTrimming(TextTrimming::CharacterEllipsis);t.MaxLines(1);}
Border separator(){Border b;b.Height(1);b.Background(brush(128,128,128,45));return b;}
HWND hwnd(Window const& w){HWND h{};check_hresult(w.as<::IWindowNative>()->get_WindowHandle(&h));return h;}
#include "storage_settings.h"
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
    wchar_t b[64]{};wcsftime(b,64,L"%b %d, %H:%M",&t);return b;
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
HICON make_cloud_icon(int state){
    constexpr int dim=32;BITMAPV5HEADER h{};h.bV5Size=sizeof(h);h.bV5Width=dim;h.bV5Height=-dim;h.bV5Planes=1;h.bV5BitCount=32;h.bV5Compression=BI_BITFIELDS;
    h.bV5RedMask=0x00ff0000;h.bV5GreenMask=0x0000ff00;h.bV5BlueMask=0x000000ff;h.bV5AlphaMask=0xff000000;
    void* raw=nullptr;auto bitmap=CreateDIBSection(nullptr,reinterpret_cast<BITMAPINFO*>(&h),DIB_RGB_COLORS,&raw,nullptr,0);
    if(!bitmap)return nullptr;
    auto* pixels=static_cast<uint32_t*>(raw);
    auto inside=[](double x,double y,double cx,double cy,double rx,double ry){double a=(x-cx)/rx,b=(y-cy)/ry;return a*a+b*b<=1;};
    for(int y=0;y<dim;++y)for(int x=0;x<dim;++x){
        int alpha=0,red=0,green=0,blue=0;
        for(int sy=0;sy<4;++sy)for(int sx=0;sx<4;++sx){
            double px=x+(sx+.5)/4,py=y+(sy+.5)/4;
            bool cloud=inside(px,py,8.5,19.5,7.2,6.5)||inside(px,py,16,13,9.2,9.2)||inside(px,py,24,19,7,7)|| (px>=8&&px<=24&&py>=17&&py<=26);
            bool badge=state!=0&&inside(px,py,25,25,6,6);
            if(cloud||badge){++alpha;if(badge){red+=state==2?215:state==3?133:20;green+=state==2?90:state==3?133:163;blue+=state==2?28:state==3?133:77;}else{red+=35;green+=125;blue+=217;}}
        }
        pixels[y*dim+x]=(uint32_t(alpha*255/16)<<24)|(uint32_t(red/16)<<16)|(uint32_t(green/16)<<8)|uint32_t(blue/16);
    }
    uint8_t maskBits[dim*dim/8]{};auto mask=CreateBitmap(dim,dim,1,1,maskBits);
    ICONINFO i{};i.fIcon=TRUE;i.hbmColor=bitmap;i.hbmMask=mask;auto icon=CreateIconIndirect(&i);DeleteObject(bitmap);DeleteObject(mask);return icon;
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
    Button configureStorage{nullptr},testStorage{nullptr},importStorage{nullptr};TextBlock storageSummary{nullptr};
    bool storageEditorOpen=false,storageTestBusy=false;
    ToggleSwitch initializeDirect{nullptr},checkMtime{nullptr},deleteRemote{nullptr};bool historyOpen=false,nativeCloudPreference=true;
    ToggleSwitch cloud{nullptr},remember{nullptr},autostart{nullptr},notifyError{nullptr},notifyComplete{nullptr},automaticUpdates{nullptr};
    ComboBox transport{nullptr};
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
        if(activity)activity.Text(hstring(log));
    }
    void balloon(std::wstring const& title,std::wstring const& message,DWORD flags){
        if(!trayAdded)return;NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_INFO;n.dwInfoFlags=flags;
        wcsncpy_s(n.szInfoTitle,title.c_str(),_TRUNCATE);wcsncpy_s(n.szInfo,message.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&n);
    }
    void tray_update(int icon,hstring const& title){
        if(!trayAdded)return;
        if(iconState!=icon){auto next=make_cloud_icon(icon);if(next){if(trayIcon)DestroyIcon(trayIcon);trayIcon=next;}iconState=icon;}
        NOTIFYICONDATAW n{};n.cbSize=sizeof(n);n.hWnd=trayWindow;n.uID=1;n.uFlags=NIF_TIP|NIF_SHOWTIP|NIF_ICON;n.hIcon=trayIcon;
        std::wstring tip=profile_title()+L" — "+std::wstring(title);wcsncpy_s(n.szTip,tip.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&n);
    }
    void update_status(hstring const& title,hstring const& description,bool busy,int icon=0){
        status.Text(title);detail.Text(description);settingsStatus.Text(title);progress.IsActive(busy);
        progress.Visibility(busy?Visibility::Visible:Visibility::Collapsed);statusIcon.Visibility(busy?Visibility::Collapsed:Visibility::Visible);
        statusIcon.Glyph(icon==2?L"\uEA39":icon==3?(title==L"Syncing is paused"||title==L"Pausing synchronization"?L"\uE769":L"\uE753"):L"\uE73E");
        statusIcon.Foreground(icon==2?brush(205,94,30):icon==3?brush(128,128,128):brush(23,153,75));
        wasBusy=busy;tray_update(icon,title);
    }
    void safe(std::function<void()> f){
        try{f();}catch(hresult_error const& e){update_status(L"Attention required",e.message(),false,2);add_log(e.message().c_str());}
        catch(std::exception const& e){auto message=to_hstring(e.what());update_status(L"Attention required",message,false,2);add_log(message.c_str());}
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
        paused=true;update_status(L"Pausing synchronization",L"Finishing the current file. On-demand files remain available.",true,3);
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
        auto endpoint=child?activeEndpoint:std::wstring(server.Text());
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
    std::wstring registered_root(){
        auto p=load_setting(L"RegisteredRoot");
        if(p.empty()&&load_setting(L"Cloud",L"0")==L"1")p=load_setting(L"Root");
        return p;
    }
    std::wstring registered_endpoint(){
        return load_setting(L"RegisteredEndpoint",load_setting(L"Server"));
    }
    int mode() const{return storageMode?std::clamp(storageMode.SelectedIndex(),0,2):0;}
    void update_mode_cards(){
        auto m=mode();
        if(onDemandCard)onDemandCard.Visibility(m==1?Visibility::Collapsed:Visibility::Visible);
        if(advancedCard)advancedCard.Visibility(m==0?Visibility::Visible:Visibility::Collapsed);
        if(detachCard)detachCard.Visibility(m!=1||!registered_root().empty()||activeCloud?Visibility::Visible:Visibility::Collapsed);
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
        if(!same||!(mode()==2||(mode()==0&&cloud.IsOn()))||load_setting(L"RegisteredMode",L"0")!=std::to_wstring(mode())||registered_endpoint()!=endpoint||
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
        save_setting(L"Cloud",(mode()==2||(mode()==0&&cloud.IsOn()))?L"1":L"0");save_setting(L"Transport",std::to_wstring(transport.SelectedIndex()));save_setting(L"Interval",std::to_wstring(scan_interval()));save_setting(L"Parallelism",std::to_wstring(transfer_parallelism()));
        save_setting(L"Autostart",autostart.IsOn()?L"1":L"0");save_setting(L"NotifyError",notifyError.IsOn()?L"1":L"0");save_setting(L"NotifyComplete",notifyComplete.IsOn()?L"1":L"0");
        if(remember.IsOn()){auto secret=std::wstring(token.Password());if(secret.size()>=16)save_secret(secret);else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));}
        else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");
        if(remember.IsOn()){auto pass=std::wstring(repositoryPassword.Password());if(!pass.empty())save_secret(pass,L"RepositoryPassword");else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"RepositoryPassword");SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));}
        else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"RepositoryPassword");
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
        std::wstring endpoint(server.Text()),folder(root.Text()),db(state.Text()),secret(token.Password());
        auto selectedMode=mode();
        std::wstring config(storageConfig.Text()),password(repositoryPassword.Password()),label(repositoryLabel.Text());
        if(!fs::is_directory(folder)||db.empty())throw std::runtime_error("Choose an existing local folder and a separate index directory.");
        if(selectedMode==0&&((!endpoint.starts_with(L"http://")&&!endpoint.starts_with(L"https://"))||secret.size()<16))throw std::runtime_error("Enter a server URL and an access token of at least 16 characters.");
        if(selectedMode!=0&&!fs::is_regular_file(config))throw std::runtime_error("Select a storage configuration JSON file.");
        if(selectedMode==2&&(password.empty()||label.empty()))throw std::runtime_error("Enter the repository password and workspace label.");
        auto secs=scan_interval();fs::create_directories(db);activeState=fs::canonical(db);activeRoot=fs::canonical(folder);activeEndpoint=endpoint;
        persist();
        activeCloud=selectedMode==2||(selectedMode==0&&cloud.IsOn());detaching=false;detachOnly=false;detachSucceeded=false;
        if(activeCloud){save_setting(L"RegisteredRoot",activeRoot.wstring());save_setting(L"RegisteredEndpoint",selectedMode==0?endpoint:config);save_setting(L"RegisteredMode",std::to_wstring(selectedMode));save_setting(L"RegisteredLabel",label);save_setting(L"RegisteredState",db);}
        std::error_code ec;fs::remove(activeState/L"stop.request",ec);fs::remove(activeState/L"sync.request",ec);fs::remove(activeState/L"detach.request",ec);
        auto exe=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(exe))throw std::runtime_error("cloudsync.exe must be beside CloudSyncDesktop.exe");
        const wchar_t* modes[]={L"sse",L"websocket",L"poll"};
        int mode=std::clamp(transport.SelectedIndex(),0,2);
        auto locations=L" --root "+quote(activeRoot.wstring())+L" --state "+quote(activeState.wstring());std::wstring cmd=quote(exe.wstring());
        if(selectedMode==0){cmd+=L" client"+locations+L" --server "+quote(endpoint)+L" --notify "+modes[mode]+L" --interval "+std::to_wstring(secs)+L" --parallelism "+std::to_wstring(transfer_parallelism());if(cloud.IsOn())cmd+=L" --cloud-files";}
        else if(selectedMode==1){cmd+=L" direct"+locations+L" --storage "+quote(config)+L" --interval "+std::to_wstring(secs);if(initializeDirect.IsOn())cmd+=L" --initialize";if(checkMtime.IsOn())cmd+=L" --check-remote-mtime";if(deleteRemote.IsOn())cmd+=L" --delete-remote";}
        else{cmd+=L" restic --storage "+quote(config)+L" mount"+locations+L" --label "+quote(label)+L" --remote-check-seconds "+std::to_wstring(remote_check());}
        spawn_agent(exe,cmd,secret,std::move(password),selectedMode==0?L"":config);
        save_setting(L"ShellRoot",activeRoot.wstring());
        detachButton.IsEnabled(activeCloud);update_mode_cards();
        connect.IsEnabled(false);disconnect.IsEnabled(true);accountLabel.Text(hstring(activeRoot.filename().wstring().empty()?activeRoot.wstring():activeRoot.filename().wstring()));
        events.clear();render_recent();summary.Text(L"Checking files…");pending.clear();paused=false;wasError=false;
        update_status(L"Connecting",L"Checking local and remote files.",true,1);add_log(L"Synchronization agent started.");
    }
    void start_detach(){
        if(detaching)return;
        if(child){
            if(!activeCloud)throw std::runtime_error("Disconnect the current connection before detaching the previous Files On-Demand workspace.");
            request(L"detach.request");detaching=true;detachOnly=false;
        }else{
            auto previous=registered_root();
            if(previous.empty()){settingsStatus.Text(L"No Files On-Demand workspace to detach");return;}
            auto exe=executable_dir()/L"cloudsync.exe";
            std::wstring secret(token.Password());
            auto endpoint=registered_endpoint();
            std::wstring cmd=quote(exe.wstring());
            if(load_setting(L"RegisteredMode",L"0")==L"2"){
                cmd+=L" restic --storage "+quote(endpoint)+L" detach-workspace --root "+quote(previous)+L" --state "+quote(load_setting(L"RegisteredState",load_setting(L"State")))+L" --label "+quote(load_setting(L"RegisteredLabel",load_setting(L"RepositoryLabel")));
                auto pass=std::wstring(repositoryPassword.Password());if(pass.empty())throw std::runtime_error("Enter the repository password to disconnect");
                spawn_agent(exe,cmd,secret,std::move(pass),endpoint);
            }else{cmd+=L" detach --root "+quote(previous);if(secret.size()>=16&&!endpoint.empty())cmd+=L" --server "+quote(endpoint);spawn_agent(exe,cmd,secret);}
            detaching=true;detachOnly=true;detachSucceeded=false;activeCloud=false;
        }
        connect.IsEnabled(false);disconnect.IsEnabled(false);apply.IsEnabled(false);detachButton.IsEnabled(false);
        update_status(L"Keeping files on this device",L"Downloading online-only files before disconnecting. Your local edits are preserved.",true,1);
    }
    ContentDialog make_detach_dialog(){
        ContentDialog dialog;auto content=settings.Content().as<FrameworkElement>();
        dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());
        dialog.Title(text(L"Keep files locally and disconnect?",20,true));
        dialog.Content(text(L"CloudSync will restore every online-only file to a normal local file. This may require network access and free disk space. Your existing local changes and server files will be preserved."));
        dialog.PrimaryButtonText(L"Keep files");dialog.CloseButtonText(L"Cancel");dialog.DefaultButton(ContentDialogButton::Close);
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
        restart=reconnect;request(L"stop.request");disconnect.IsEnabled(false);apply.IsEnabled(false);update_status(L"Disconnecting",L"Finishing the current synchronization pass.",true,1);
    }
    void quit(){
        quitting=true;restart=false;hide_panel();settings.AppWindow().Hide();settingsVisible=false;
        if(child){if(!detaching)request(L"stop.request");return;}
        finish_quit();
    }
    void finish_quit(){
        if(timer)timer.Stop();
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
            auto p=fs::path(a.path);auto name=text(hstring(p.filename().wstring()),14,true);ellipsis(name);labels.Children().Append(name);
            auto action=a.action==L"uploaded"?L"Uploaded":a.action==L"downloaded"?L"Synced":a.action==L"removed"?L"Removed":L"Conflict copy saved";
            auto sub=subdued(hstring(std::wstring(action)+(a.action==L"removed"?L"":L" · "+size_text(a.size))),12);ellipsis(sub);labels.Children().Append(sub);
            auto location=subdued(hstring(p.parent_path().wstring()),11);ellipsis(location);if(!p.parent_path().empty())labels.Children().Append(location);
            Grid::SetColumn(labels,1);row.Children().Append(labels);
            auto right=StackPanel();right.Spacing(5);right.HorizontalAlignment(HorizontalAlignment::Right);auto mark=glyph(a.action==L"conflict"?L"\uEA39":L"\uE73E",13);mark.Foreground(a.action==L"conflict"?brush(205,94,30):brush(31,157,82));mark.HorizontalAlignment(HorizontalAlignment::Right);right.Children().Append(mark);
            auto stamp=subdued(hstring(time_text(a.time)),10);stamp.HorizontalAlignment(HorizontalAlignment::Right);right.Children().Append(stamp);Grid::SetColumn(right,2);row.Children().Append(right);
            ToolTipService::SetToolTip(row,box_value(hstring(a.path)));recent.Children().Append(row);recent.Children().Append(separator());
        }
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
            summary.Text(hstring(std::to_wstring(count)+(count==1?L" file · ":L" files · ")+size_text(static_cast<uint64_t>(value.GetNamedNumber(L"bytes")))));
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
        if(line=="SYNC PAUSED"){paused=true;update_status(L"Syncing is paused",L"Your local and on-demand files remain available.",false,3);return;}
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
        updateStatus.Text(download?L"Downloading and verifying update…":L"Checking for updates…");
        std::string result,error;
        co_await winrt::resume_background();
        try{result=update_tool(download);}catch(std::exception const& e){error=e.what();}
        co_await ui;
        if(quitting)co_return;
        updateBusy=false;checkUpdateButton.IsEnabled(true);
        nextUpdateCheck=unix_time()+86400;
        if(!error.empty()){
            try{updateStatus.Text(to_hstring(error));}catch(...){updateStatus.Text(L"Update check failed. Try again later.");}
            co_return;
        }
        try{
            auto data=Windows::Data::Json::JsonObject::Parse(to_hstring(result));
            bool available=data.GetNamedBoolean(L"available"),trusted=data.GetNamedBoolean(L"can_install");
            if(!available){updateStatus.Text(L"CloudSync is up to date.");co_return;}
            auto version=std::wstring(data.GetNamedString(L"version"));
            if(!trusted){updateStatus.Text(hstring(L"Version "+version+L" is available. Download it from GitHub Releases."));co_return;}
            updateStatus.Text(hstring(L"Version "+version+L" is available."));
            installUpdateButton.IsEnabled(true);
            if(download){
                auto path=std::wstring(data.GetNamedString(L"installer"));
                if(path.empty()||!fs::is_regular_file(path))throw std::runtime_error("Verified installer missing");
                if(automatic&&(!automaticUpdates.IsOn()||wasBusy||detaching)){
                    updateStatus.Text(L"Update ready. Install it when synchronization has finished.");co_return;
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
                updateStatus.Text(L"Installer started. CloudSync will close safely during the upgrade.");
            }else if(automatic&&automaticUpdates.IsOn()){
                check_updates(true,true);
            }
        }catch(hresult_error const& e){updateStatus.Text(e.message());}
        catch(std::exception const& e){updateStatus.Text(to_hstring(e.what()));}
    }
    void poll(){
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
            bool completedDetach=detachSucceeded||(!code&&detachOnly);
            if(completedDetach){save_setting(L"RegisteredRoot",L"");save_setting(L"RegisteredEndpoint",L"");save_setting(L"RegisteredMode",L"0");save_setting(L"Cloud",L"0");cloud.IsOn(false);}
            detaching=false;detachOnly=false;detachSucceeded=false;activeCloud=false;
            connect.IsEnabled(true);disconnect.IsEnabled(false);apply.IsEnabled(true);detachButton.IsEnabled(!registered_root().empty());update_mode_cards();paused=false;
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
        if(quitting)return;hide_panel();navigation.SelectedIndex(page);settingsVisible=true;settings.Activate();
    }
    void tray_context(){
        HMENU menu=CreatePopupMenu();if(!menu)return;
        AppendMenuW(menu,MF_STRING,1,L"Open CloudSync");AppendMenuW(menu,MF_STRING,2,L"Settings");
        AppendMenuW(menu,MF_SEPARATOR,0,nullptr);
        AppendMenuW(menu,MF_STRING,3,paused?L"Resume syncing":L"Pause syncing");if(!child)EnableMenuItem(menu,3,MF_BYCOMMAND|MF_GRAYED);
        AppendMenuW(menu,MF_STRING,4,L"Open folder");AppendMenuW(menu,MF_STRING,5,L"Quit CloudSync");
        POINT p{};GetCursorPos(&p);SetForegroundWindow(trayWindow);
        auto selected=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,p.x,p.y,0,trayWindow,nullptr);DestroyMenu(menu);PostMessageW(trayWindow,WM_NULL,0,0);
        safe([this,selected]{switch(selected){case 1:show_panel();break;case 2:show_settings();break;case 3:if(paused)resume();else pause_for(7200);break;case 4:open_folder();break;case 5:quit();break;}});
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
            if(msg==WM_COPYDATA){auto data=reinterpret_cast<COPYDATASTRUCT*>(l);if(data&&data->dwData==0x43534831&&data->cbData>=sizeof(wchar_t)&&data->cbData<=65536&&data->cbData%sizeof(wchar_t)==0){auto b=static_cast<const wchar_t*>(data->lpData);auto n=data->cbData/sizeof(wchar_t);if(b&&b[n-1]==0){self->show_history(std::wstring(b,n-1));return TRUE;}}return FALSE;}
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
        trace("panel: build layout");auto layout=Grid();row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Auto);row_def(layout,GridUnitType::Star);row_def(layout,GridUnitType::Auto);
        auto header=Grid();header.Padding({16,12,12,10});header.ColumnSpacing(10);col_def(header,GridUnitType::Auto);col_def(header,GridUnitType::Star);col_def(header,GridUnitType::Auto);
        auto logo=glyph(L"\uE753",24);logo.Foreground(brush(30,120,214));header.Children().Append(logo);
        auto title=StackPanel();title.Spacing(2);title.Children().Append(text(L"CloudSync",16,true));accountLabel=subdued(L"Personal workspace",12);ellipsis(accountLabel);title.Children().Append(accountLabel);Grid::SetColumn(title,1);header.Children().Append(title);
        auto gear=icon_button(L"Help & settings",L"\uE713");gearButton=gear;Grid::SetColumn(gear,2);header.Children().Append(gear);layout.Children().Append(header);
        auto menu=MenuFlyout();settingsMenu=menu;
        menu.Placement(Microsoft::UI::Xaml::Controls::Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        auto item=[this,&menu](hstring title,hstring symbol,std::function<void()> action){MenuFlyoutItem i;i.Text(title);i.Icon(glyph(symbol));i.Click([this,action](auto&&,auto&&){safe(action);});menu.Items().Append(i);return i;};
        item(L"Settings",L"\uE713",[this]{show_settings();});item(L"Sync now",L"\uE895",[this]{sync_now();});
        pauseOptions=MenuFlyout();
        pauseOptions.Placement(Microsoft::UI::Xaml::Controls::Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        pauseOptions.Opened([this](auto&&,auto&&){menuOpen=true;});
        pauseOptions.Closed([this](auto&&,auto&&){menuOpen=false;});
        for(auto const& [label,seconds]:std::vector<std::pair<hstring,uint64_t>>{{L"Pause for 2 hours",7200},{L"Pause for 8 hours",28800},{L"Pause for 24 hours",86400},{L"Pause until resumed",0}}){
            MenuFlyoutItem i;i.Text(label);i.Icon(glyph(L"\uE769"));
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
        auto activityGrid=Grid();row_def(activityGrid,GridUnitType::Auto);row_def(activityGrid,GridUnitType::Star);
        auto heading=Grid();heading.Padding({16,8,16,8});heading.Background(brush(128,128,128,16));heading.Children().Append(text(L"Recent activity",12,true));activityGrid.Children().Append(heading);
        recent=StackPanel();auto scroll=ScrollViewer();scroll.Content(recent);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);Grid::SetRow(scroll,1);activityGrid.Children().Append(scroll);Grid::SetRow(activityGrid,2);layout.Children().Append(activityGrid);render_recent();
        auto footer=StackPanel();footer.Spacing(8);footer.Padding({0,0,0,10});footer.Children().Append(separator());summary=subdued(L"No workspace connected",12);summary.TextAlignment(TextAlignment::Center);footer.Children().Append(summary);
        auto buttons=Grid();buttons.Padding({8,0,8,0});buttons.ColumnSpacing(6);for(int i=0;i<3;++i)col_def(buttons,GridUnitType::Star);
        auto action=[&](int col,hstring label,hstring symbol,std::function<void()> f){
            auto b=Button();b.HorizontalAlignment(HorizontalAlignment::Stretch);b.Background(brush(0,0,0,0));b.Padding({4,8,4,8});
            auto p=StackPanel();p.Spacing(6);p.HorizontalAlignment(HorizontalAlignment::Center);auto icon=glyph(symbol,20);icon.HorizontalAlignment(HorizontalAlignment::Center);p.Children().Append(icon);auto t=text(label,12);t.TextAlignment(TextAlignment::Center);p.Children().Append(t);b.Content(p);Automation::AutomationProperties::SetName(b,label);
            b.Click([this,f](auto&&,auto&&){safe(f);});Grid::SetColumn(b,col);buttons.Children().Append(b);
        };
        action(0,L"Open folder",L"\uE8B7",[this]{open_folder();});action(1,L"View online",L"\uE774",[this]{open_online();});action(2,L"Sync now",L"\uE895",[this]{sync_now();});
        footer.Children().Append(buttons);Grid::SetRow(footer,3);layout.Children().Append(footer);trace("panel: set content");panel.Content(layout);
        aw.Closing([this](auto&&,auto const& args){if(!quitting){args.Cancel(true);hide_panel();}});
        panel.Activated([this](auto&&,WindowActivatedEventArgs const& e){if(e.WindowActivationState()==WindowActivationState::Deactivated&&!menuOpen&&!smoke)hide_panel();});
    }
    UIElement setting_card(hstring heading,hstring description,UIElement const& control){
        auto p=StackPanel();p.Spacing(9);p.Children().Append(text(heading,16,true));if(!description.empty())p.Children().Append(subdued(description));p.Children().Append(control);return card(p);
    }
    StackPanel page(hstring const& title,hstring const& description){
        StackPanel p;p.Spacing(14);p.Padding({24,20,24,24});p.Children().Append(text(title,27,true));p.Children().Append(subdued(description));return p;
    }
    ToggleSwitch toggle(hstring const& label,bool on){ToggleSwitch t;t.Header(text(label));Automation::AutomationProperties::SetName(t,label);t.IsOn(on);return t;}
    UIElement folder_field(TextBox const& box){
        box.AcceptsReturn(true);box.TextWrapping(TextWrapping::Wrap);
        box.MinHeight(64);box.MaxHeight(128);
        box.BeforeTextChanging([](auto&&,TextBoxBeforeTextChangingEventArgs const& args){
            if(std::wstring(args.NewText()).find_first_of(L"\r\n")!=std::wstring::npos)args.Cancel(true);
        });
        ToolTipService::SetToolTip(box,box_value(box.Text()));
        box.TextChanged([](auto const& sender,auto&&){
            auto field=sender.template as<TextBox>();ToolTipService::SetToolTip(field,box_value(field.Text()));
        });
        auto row=Grid();row.ColumnSpacing(8);col_def(row,GridUnitType::Star);col_def(row,GridUnitType::Auto);row.Children().Append(box);auto select=button(L"Browse…");select.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(select,1);row.Children().Append(select);select.Click([this,box](auto&&,auto&&){safe([this,box]{browse(box);});});return row;
    }
    void refresh_storage_summary(){
        if(!storageSummary)return;
        try{
            auto path=std::wstring(storageConfig.Text());
            if(path.empty()){storageSummary.Text(L"No storage configured");return;}
            auto json=read_storage_json(fs::path(path));auto options=storage_map(json,L"options");
            auto backend=std::wstring(json.GetNamedString(L"backend"));
            std::wstring summary=backend;
            if(options.contains(L"endpoint"))summary+=L" · "+options.at(L"endpoint");
            if(options.contains(L"bucket"))summary+=L" / "+options.at(L"bucket");
            if(options.contains(L"root"))summary+=L" · "+options.at(L"root");
            storageSummary.Text(hstring(summary));
        }catch(...){storageSummary.Text(L"Configuration file is unavailable or invalid");}
    }
    winrt::fire_and_forget edit_storage(bool import=false){
        if(storageEditorOpen||storageTestBusy||quitting)co_return;
        auto lifetime=get_strong();storageEditorOpen=true;
        try{
            if(child)throw std::runtime_error("Disconnect before editing storage configuration");
            std::wstring current(storageConfig.Text()),source=current;
            if(import){TextBox selected;browse(selected,false);source=std::wstring(selected.Text());if(source.empty()){storageEditorOpen=false;co_return;}}
            StorageEditor editor(settings,source);
            TextBlock error;error.TextWrapping(TextWrapping::Wrap);error.Foreground(brush(190,64,64));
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
                    refresh_storage_summary();settingsStatus.Text(L"Storage configuration saved. Apply settings or connect to use it.");
                }catch(hresult_error const& e){args.Cancel(true);error.Text(e.message());}
                catch(std::exception const& e){args.Cancel(true);error.Text(to_hstring(e.what()));}
            });
            co_await editor.dialog.ShowAsync();
        }catch(hresult_error const& e){if(!quitting)settingsStatus.Text(e.message());}
        catch(std::exception const& e){if(!quitting)settingsStatus.Text(to_hstring(e.what()));}
        storageEditorOpen=false;
    }
    winrt::fire_and_forget test_storage(){
        if(storageTestBusy||storageEditorOpen||quitting)co_return;
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto config=std::wstring(storageConfig.Text());
        if(config.empty()){settingsStatus.Text(L"Configure a storage destination first");co_return;}
        storageTestBusy=true;testStorage.IsEnabled(false);configureStorage.IsEnabled(false);importStorage.IsEnabled(false);
        settingsStatus.Text(L"Testing storage connection…");
        std::string error;
        co_await winrt::resume_background();
        try{run_agent(L"storage-test --storage "+quote(config)+L" --write",L"",config);}
        catch(hresult_error const& e){error=to_string(e.message());}catch(std::exception const& e){error=e.what();}
        co_await ui;storageTestBusy=false;
        if(!quitting){
            testStorage.IsEnabled(true);configureStorage.IsEnabled(true);importStorage.IsEnabled(true);
            settingsStatus.Text(error.empty()?hstring(L"Connection, listing, write, read and deletion verified"):to_hstring(error));
        }
    }
    winrt::fire_and_forget initialize_repository(){
        auto lifetime=get_strong();winrt::apartment_context ui;
        if(child){settingsStatus.Text(L"Disconnect before initializing a repository");co_return;}
        std::wstring config(storageConfig.Text()),password(repositoryPassword.Password());
        if(config.empty()||password.empty()){settingsStatus.Text(L"Select a configuration and enter the repository password");co_return;}
        auto dialog=ContentDialog();dialog.XamlRoot(settings.Content().as<FrameworkElement>().XamlRoot());dialog.Title(box_value(L"Initialize an empty repository?"));dialog.Content(box_value(L"An encrypted Restic repository will be created only if the destination is empty."));dialog.PrimaryButtonText(L"Initialize");dialog.CloseButtonText(L"Cancel");
        if(co_await dialog.ShowAsync()!=ContentDialogResult::Primary){SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));co_return;}
        settingsStatus.Text(L"Initializing repository…");std::string error;
        co_await winrt::resume_background();try{run_agent(L"restic --storage "+quote(config)+L" init",std::move(password),config);}catch(std::exception const& e){error=e.what();}
        co_await ui;if(!quitting)settingsStatus.Text(error.empty()?hstring(L"Repository initialized"):to_hstring(error));
    }
    struct HistoryPresentation{ContentDialog dialog;ListView list;std::vector<std::wstring> ids;};
    HistoryPresentation make_history_dialog(std::wstring const& selected,Windows::Data::Json::JsonArray const& versions){
        auto list=ListView();list.MaxHeight(380);list.SelectionMode(ListViewSelectionMode::Single);
        std::vector<std::wstring> ids;
        for(auto const& value:versions){auto v=value.GetObject();if(v.GetNamedString(L"kind")!=L"file")continue;auto id=std::wstring(v.GetNamedString(L"snapshot"));ids.push_back(id);auto row=StackPanel();row.Spacing(4);row.Padding({6,8,6,8});row.Children().Append(text(v.GetNamedString(L"time"),14,true));row.Children().Append(subdued(hstring(size_text(static_cast<uint64_t>(v.GetNamedNumber(L"size")))+L" · "+id.substr(0,12))));list.Items().Append(row);}
        auto body=StackPanel();body.Spacing(12);body.Children().Append(text(hstring(fs::path(selected).filename().wstring()),16,true));body.Children().Append(subdued(L"Restore a copy of a historical version. Your current file is preserved."));
        if(ids.empty())body.Children().Append(text(L"No file versions are available."));else{list.SelectedIndex(0);body.Children().Append(list);}
        auto dialog=ContentDialog();auto content=settings.Content().as<FrameworkElement>();dialog.XamlRoot(content.XamlRoot());dialog.RequestedTheme(content.ActualTheme());dialog.Title(box_value(L"File history"));dialog.Content(body);dialog.PrimaryButtonText(L"Restore copy");dialog.IsPrimaryButtonEnabled(!ids.empty());dialog.CloseButtonText(L"Close");
        return {dialog,list,std::move(ids)};
    }
    winrt::fire_and_forget show_history(std::wstring selected){
        if(historyOpen||quitting)co_return;auto lifetime=get_strong();winrt::apartment_context ui;historyOpen=true;
        show_settings(1);settingsStatus.Text(L"Loading file history…");auto config=std::wstring(storageConfig.Text()),password=std::wstring(repositoryPassword.Password()),label=std::wstring(repositoryLabel.Text());std::string result,error;std::wstring relative;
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
                    settingsStatus.Text(L"Restoring file version…");
                    co_await winrt::resume_background();try{run_agent(L"restic --storage "+quote(config)+L" export --snapshot "+quote(id)+L" --path "+quote(relative)+L" --output "+quote(output),password,config);}catch(std::exception const& e){error=e.what();}
                    co_await ui;if(!error.empty())throw std::runtime_error(error);if(!quitting)settingsStatus.Text(L"Historical version restored as a separate file");
                }
            }else if(!quitting)settingsStatus.Text(L"File history");
        }catch(hresult_error const& e){if(!quitting)settingsStatus.Text(e.message());}catch(std::exception const& e){if(!quitting)settingsStatus.Text(to_hstring(e.what()));}
        SecureZeroMemory(password.data(),password.size()*sizeof(wchar_t));historyOpen=false;
    }
    void build_settings(){
        trace("settings: create window");settings=Window();settings.Title(hstring(profile_title()+L" Settings"));settings.SystemBackdrop(MicaBackdrop());fit_settings(settings,940,740);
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
            Automation::AutomationProperties::SetName(i,name);navigation.Items().Append(i);
        };
        nav(L"Sync and backup",L"\uE895");nav(L"Account",L"\uE77B");nav(L"Notifications",L"\uEA8F");nav(L"About",L"\uE946");sidebar.Children().Append(navigation);layout.Children().Append(sidebar);
        pageHost=ContentControl();pageHost.HorizontalContentAlignment(HorizontalAlignment::Stretch);pageHost.VerticalContentAlignment(VerticalAlignment::Stretch);Grid::SetColumn(pageHost,1);layout.Children().Append(pageHost);
        trace("settings: sync page");auto syncPage=page(L"Sync and backup",L"Choose how CloudSync keeps this computer synchronized.");
        auto prefs=StackPanel();prefs.Spacing(14);autostart=toggle(L"Start CloudSync when I sign in to Windows",load_setting(L"Autostart",L"0")==L"1");prefs.Children().Append(autostart);
        interval=TextBox();interval.Header(box_value(L"Check for changes every (seconds)"));interval.Text(hstring(load_setting(L"Interval",L"5")));prefs.Children().Append(interval);syncPage.Children().Append(setting_card(L"Preferences",L"Synchronization also responds to local file changes and server notifications.",prefs));
        nativeCloudPreference=load_setting(L"NativeCloud",load_setting(L"Mode",L"0")==L"0"?load_setting(L"Cloud",L"1"):L"1")==L"1";
        auto onDemand=StackPanel();onDemand.Spacing(10);cloud=toggle(L"Files On-Demand",nativeCloudPreference);cloud.Toggled([this](auto&&,auto&&){if(mode()==0)nativeCloudPreference=cloud.IsOn();});onDemand.Children().Append(cloud);onDemand.Children().Append(subdued(L"Open online-only files in File Explorer to download them. Keep the synchronization agent connected while using placeholders."));
        onDemandCard=setting_card(L"Files On-Demand",L"Save space by keeping remote files online until you need them.",onDemand);syncPage.Children().Append(onDemandCard);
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
        transport=ComboBox();transport.Header(box_value(L"Server change notifications"));transport.HorizontalAlignment(HorizontalAlignment::Stretch);for(auto v:{L"Server-Sent Events",L"WebSocket",L"HTTP polling"})transport.Items().Append(box_value(v));int selected=0;try{selected=std::stoi(load_setting(L"Transport",L"0"));}catch(...){}transport.SelectedIndex(std::clamp(selected,0,2));
        auto advanced=StackPanel();advanced.Spacing(12);advanced.Children().Append(transport);
        parallelism=TextBox();parallelism.Header(box_value(L"Simultaneous data transfers (1–32)"));parallelism.Text(hstring(load_setting(L"Parallelism",L"8")));
        advanced.Children().Append(parallelism);
        advanced.Children().Append(subdued(L"Increase concurrency on fast or high-latency networks. Reduce it on slower connections."));
        advancedCard=setting_card(L"Advanced settings",L"All notification methods use the same HTTP synchronization protocol.",advanced);syncPage.Children().Append(advancedCard);
        pages.push_back(syncPage);
        trace("settings: account page");auto accountPage=page(L"Account",L"Manage your CloudSync connection and local workspace.");
        auto profiles=StackPanel();profiles.Spacing(10);auto names=ComboBox();names.Header(box_value(L"Workspace profile"));names.HorizontalAlignment(HorizontalAlignment::Stretch);
        auto ids=profile_ids();int current=0;for(auto const& id:ids){if(id==profileId)current=static_cast<int>(names.Items().Size());names.Items().Append(box_value(hstring(id)));}names.SelectedIndex(current);profiles.Children().Append(names);
        auto switchProfile=button(L"Open selected workspace");switchProfile.Click([this,names](auto&&,auto&&){safe([&]{auto value=names.SelectedItem();if(value)open_profile(std::wstring(unbox_value<hstring>(value)));});});profiles.Children().Append(switchProfile);
        auto newProfile=TextBox();newProfile.Header(box_value(L"New profile name"));newProfile.PlaceholderText(L"work, photos, backup");profiles.Children().Append(newProfile);
        auto addProfile=button(L"Add workspace");addProfile.Click([this,newProfile](auto&&,auto&&){safe([&]{auto id=std::wstring(newProfile.Text());if(id.empty()||id==L"default"||id.size()>64||id.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")!=std::wstring::npos)throw std::runtime_error("Use a unique name with lowercase letters, digits or hyphens");open_profile(id);});});profiles.Children().Append(addProfile);
        accountPage.Children().Append(setting_card(L"Workspaces",L"Profiles have independent settings, credentials, synchronization processes and notification icons.",profiles));
        auto connection=StackPanel();connection.Spacing(12);
        storageMode=ComboBox();storageMode.Header(box_value(L"Synchronization mode"));storageMode.HorizontalAlignment(HorizontalAlignment::Stretch);
        for(auto name:{L"CloudSync server",L"Direct storage",L"Restic repository"})storageMode.Items().Append(box_value(hstring(name)));
        int configuredMode=0;try{configuredMode=std::stoi(load_setting(L"Mode",L"0"));}catch(...){}storageMode.SelectedIndex(std::clamp(configuredMode,0,2));connection.Children().Append(storageMode);
        server=TextBox();server.Header(box_value(L"Server URL"));server.PlaceholderText(L"https://sync.example.com");server.Text(hstring(load_setting(L"Server")));connection.Children().Append(server);
        token=PasswordBox();token.Header(box_value(L"Access token"));token.PlaceholderText(L"Server access token");auto saved=load_secret();token.Password(hstring(saved));connection.Children().Append(token);
        remember=toggle(L"Remember credentials on this device",!saved.empty());connection.Children().Append(remember);SecureZeroMemory(saved.data(),saved.size()*sizeof(wchar_t));
        auto buttons=Grid();buttons.ColumnSpacing(8);col_def(buttons,GridUnitType::Star);col_def(buttons,GridUnitType::Star);
        connect=button(L"Connect");connect.Background(brush(23,110,199));connect.Foreground(brush(255,255,255));connect.HorizontalAlignment(HorizontalAlignment::Stretch);
        disconnect=button(L"Disconnect");disconnect.IsEnabled(false);disconnect.HorizontalAlignment(HorizontalAlignment::Stretch);Grid::SetColumn(disconnect,1);
        buttons.Children().Append(connect);buttons.Children().Append(disconnect);connection.Children().Append(buttons);
        accountPage.Children().Append(setting_card(L"Connection",L"Choose a synchronization mode and enter its credentials.",connection));
        auto storage=StackPanel();storage.Spacing(10);
        storageSummary=text(L"No storage configured",15,true);storage.Children().Append(storageSummary);
        storageConfig=TextBox();storageConfig.Header(box_value(L"Configuration file"));storageConfig.IsReadOnly(true);storageConfig.Text(hstring(load_setting(L"StorageConfig")));storage.Children().Append(storageConfig);
        refresh_storage_summary();
        auto storageActions=StackPanel();storageActions.Spacing(8);
        configureStorage=button(L"Configure storage…");configureStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        configureStorage.Click([this](auto&&,auto&&){edit_storage();});storageActions.Children().Append(configureStorage);
        importStorage=button(L"Import JSON configuration…");importStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        importStorage.Click([this](auto&&,auto&&){edit_storage(true);});storageActions.Children().Append(importStorage);
        testStorage=button(L"Test connection");testStorage.HorizontalAlignment(HorizontalAlignment::Stretch);
        testStorage.Click([this](auto&&,auto&&){test_storage();});storageActions.Children().Append(testStorage);
        storage.Children().Append(storageActions);
        storage.Children().Append(subdued(L"Test connection lists the destination and writes, reads and removes one temporary test object."));
        initializeDirect=toggle(L"Initialize an empty direct-storage destination",load_setting(L"DirectInitialize",L"0")==L"1");storage.Children().Append(initializeDirect);
        checkMtime=toggle(L"Check remote modification times",load_setting(L"DirectMtime",L"0")==L"1");storage.Children().Append(checkMtime);
        deleteRemote=toggle(L"Propagate local file deletions",load_setting(L"DirectDelete",L"0")==L"1");storage.Children().Append(deleteRemote);
        repositoryLabel=TextBox();repositoryLabel.Header(box_value(L"Repository workspace label"));repositoryLabel.Text(hstring(load_setting(L"RepositoryLabel",profileId)));storage.Children().Append(repositoryLabel);
        repositoryPassword=PasswordBox();repositoryPassword.Header(box_value(L"Restic repository password"));auto pass=load_secret(L"RepositoryPassword");repositoryPassword.Password(hstring(pass));if(!pass.empty())remember.IsOn(true);SecureZeroMemory(pass.data(),pass.size()*sizeof(wchar_t));storage.Children().Append(repositoryPassword);
        remoteCheck=TextBox();remoteCheck.Header(box_value(L"Remote snapshot check (seconds, 0 = single writer)"));remoteCheck.Text(hstring(load_setting(L"RemoteCheck",L"60")));storage.Children().Append(remoteCheck);
        auto initRepo=button(L"Initialize Restic repository");initRepo.Click([this](auto&&,auto&&){initialize_repository();});storage.Children().Append(initRepo);
        auto historyButton=button(L"File version history");historyButton.Click([this](auto&&,auto&&){safe([this]{TextBox selected;browse(selected,false);if(!selected.Text().empty())show_history(std::wstring(selected.Text()));});});storage.Children().Append(historyButton);
        auto storageCard=setting_card(L"Storage and repository",L"Configure direct transfers or a snapshot-backed workspace.",storage);
        auto visibility=[this,storageCard,initRepo,historyButton]{
            auto m=mode();auto native=m==0?Visibility::Visible:Visibility::Collapsed;auto direct=m==1?Visibility::Visible:Visibility::Collapsed;auto restic=m==2?Visibility::Visible:Visibility::Collapsed;
            server.Visibility(native);token.Visibility(native);storageCard.Visibility(m==0?Visibility::Collapsed:Visibility::Visible);remember.Visibility(m==1?Visibility::Collapsed:Visibility::Visible);
            initializeDirect.Visibility(direct);checkMtime.Visibility(direct);deleteRemote.Visibility(direct);
            repositoryLabel.Visibility(restic);repositoryPassword.Visibility(restic);remoteCheck.Visibility(restic);initRepo.Visibility(restic);historyButton.Visibility(restic);
            cloud.IsEnabled(m==0);cloud.IsOn(m==2||(m==0&&nativeCloudPreference));update_mode_cards();
        };
        storageMode.SelectionChanged([visibility](auto&&,auto&&){visibility();});visibility();
        accountPage.Children().Append(storageCard);
        auto folders=StackPanel();folders.Spacing(12);root=TextBox();root.Header(box_value(L"CloudSync folder"));root.Text(hstring(load_setting(L"Root")));folders.Children().Append(folder_field(root));
        state=TextBox();state.Header(box_value(L"Index directory"));state.Text(hstring(load_setting(L"State",local_app_data()+L"\\CloudSync\\Workspace"+(profileId==L"default"?L"":L"-"+profileId))));folders.Children().Append(folder_field(state));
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
        activity=TextBox();activity.IsReadOnly(true);activity.AcceptsReturn(true);activity.TextWrapping(TextWrapping::Wrap);activity.Height(220);activity.PlaceholderText(L"Synchronization messages appear here.");activity.Text(hstring(log));
        aboutPage.Children().Append(setting_card(L"Activity log",L"Details about synchronization, connection and recovery.",activity));pages.push_back(aboutPage);
        navigation.SelectionChanged([this](auto&&,auto&&){int i=navigation.SelectedIndex();if(i>=0&&static_cast<size_t>(i)<pages.size()){auto scroll=ScrollViewer();scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);if(auto old=pageHost.Content().try_as<ScrollViewer>())old.Content(nullptr);scroll.Content(pages[i]);pageHost.Content(scroll);}});
        auto bottom=Grid();bottom.Padding({18,12,18,12});bottom.ColumnSpacing(12);bottom.Background(brush(128,128,128,10));col_def(bottom,GridUnitType::Star);col_def(bottom,GridUnitType::Auto);col_def(bottom,GridUnitType::Auto);settingsStatus=subdued(L"Not connected");settingsStatus.VerticalAlignment(VerticalAlignment::Center);bottom.Children().Append(settingsStatus);
        apply=button(L"Apply");apply.Background(brush(23,110,199));apply.Foreground(brush(255,255,255));Grid::SetColumn(apply,1);bottom.Children().Append(apply);auto close=button(L"Close");Grid::SetColumn(close,2);bottom.Children().Append(close);Grid::SetRow(bottom,1);Grid::SetColumnSpan(bottom,2);layout.Children().Append(bottom);
        connect.Click([this](auto&&,auto&&){safe([this]{launch();});});disconnect.Click([this](auto&&,auto&&){safe([this]{stop_agent(false);});});
        apply.Click([this](auto&&,auto&&){safe([this]{persist();if(child)stop_agent(true);else settingsStatus.Text(L"Settings saved");});});close.Click([this](auto&&,auto&&){settings.AppWindow().Hide();settingsVisible=false;});
        trace("settings: set content");settings.Content(layout);navigation.SelectedIndex(0);
        auto icon=LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101));
        if(icon){SendMessageW(hwnd(settings),WM_SETICON,ICON_SMALL,reinterpret_cast<LPARAM>(icon));SendMessageW(hwnd(settings),WM_SETICON,ICON_BIG,reinterpret_cast<LPARAM>(icon));}
        apply_title_theme(settings,layout.ActualTheme());
        layout.ActualThemeChanged([this](FrameworkElement const& element,auto&&){apply_title_theme(settings,element.ActualTheme());});
        trace("settings: content set");
        settings.AppWindow().Closing([this](auto&&,auto const& args){if(!quitting){args.Cancel(true);settings.AppWindow().Hide();settingsVisible=false;}});
    }
    Windows::Foundation::IAsyncAction visual_test(fs::path directory){
        auto lifetime=get_strong();winrt::apartment_context ui;
        auto settingsRoot=settings.Content().as<FrameworkElement>();
        auto panelRoot=panel.Content().as<FrameworkElement>();
        SetupWindowGuard setup;
        const wchar_t* names[]={L"sync",L"account",L"notifications",L"about"};
        server.Text(L"https://sync.example.com");root.Text(L"C:\\Users\\Example\\Documents\\CloudSync");
        state.Text(L"C:\\Users\\Example\\AppData\\Local\\CloudSync\\Workspace");
        token.Password(L"visual-test-placeholder");remember.IsOn(true);notifyComplete.IsOn(false);notifyError.IsOn(false);
        storageConfig.Text(L"C:\\Users\\Example\\Documents\\storage.json");storageSummary.Text(L"s3 · https://s3.example.com / documents");repositoryLabel.Text(L"Documents");repositoryPassword.Password(L"visual-test-repository-password");
        detachButton.IsEnabled(true);activity.Text(L"Synchronization agent started.\r\nConnected to server.\r\nAll changes are up to date.");
        for(auto const& theme:std::vector<std::pair<ElementTheme,std::wstring>>{{ElementTheme::Light,L"light"},{ElementTheme::Dark,L"dark"}}){
            settingsRoot.RequestedTheme(theme.first);panelRoot.RequestedTheme(theme.first);
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
            activity.Text(L"Synchronization agent started.\r\nConnected to server.\r\nAll changes are up to date.");
            apply_title_theme(settings,theme.first);
            for(auto const& viewport:std::vector<std::pair<int,std::wstring>>{{940,L"regular"},{700,L"compact"}}){
                show_settings(0);fit_settings(settings,viewport.first,viewport.first==940?740:540);
                co_await winrt::resume_after(std::chrono::milliseconds(450));co_await ui;
                for(int i=0;i<4;++i){
                    navigation.SelectedIndex(i);
                    co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
                    auto scroll=pageHost.Content().as<ScrollViewer>();auto page=pages[i].as<FrameworkElement>();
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
                        detachCard.Visibility()!=((selected==1&&registered_root().empty()&&!activeCloud)?Visibility::Collapsed:Visibility::Visible))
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
                                co_await winrt::resume_after(std::chrono::milliseconds(400));co_await ui;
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
                                co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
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
                storageMode.SelectedIndex(0);
                if(!cloud.IsEnabled()||cloud.IsOn())throw std::runtime_error("Native Files On-Demand preference changed while switching modes");
                cloud.IsOn(true);
            }
            settings.AppWindow().Hide();settingsVisible=false;events.clear();render_recent();
            accountLabel.Text(L"Personal workspace");summary.Text(L"No workspace connected");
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
                co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
                auto page=pages[i].as<FrameworkElement>();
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
            if(events.size()!=1||summary.Text()!=L"1 file · 1.0 KB")throw std::runtime_error("activity message not displayed");
            hide_panel();show_settings(1);
            co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;
            if(navigation.SelectedIndex()!=1)throw std::runtime_error("account navigation failed");
            report("PASS: settings navigation, activity center, real layout, event rendering");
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
        if(!root.Text().empty()&&((mode()==0&&!server.Text().empty()&&token.Password().size()>=16)||(mode()==1&&!storageConfig.Text().empty())||(mode()==2&&!storageConfig.Text().empty()&&!repositoryPassword.Password().empty())))safe([this]{launch();});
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
        if(has(L"--shutdown")){EnumWindows([](HWND h,LPARAM)->BOOL{wchar_t cls[128]{};if(GetClassNameW(h,cls,128)&&wcscmp(cls,L"CloudSync.NotificationHost")==0)PostMessageW(h,WM_APP+44,0,0);return TRUE;},0);return 0;}
        if(has(L"--all-profiles")||has(L"--restart-profiles")){
            bool restartProfiles=has(L"--restart-profiles");
            for(auto const& id:profile_ids())if(restartProfiles||profile_autostart(id))open_profile(id,true);
            return 0;
        }
        auto id=value(L"--profile");if(!id.empty())choose_profile(id);
        for(auto const& action:{L"--shell-exclude",L"--shell-include",L"--shell-history"}){
            auto path=value(action);if(path.empty())continue;
            if(wcscmp(action,L"--shell-history")==0){auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(run_agent(L"shell-lookup --path "+quote(path))));auto workspace=result.GetNamedObject(L"workspace");if(workspace.GetNamedString(L"mode")!=L"restic")throw std::runtime_error("File history is available for repository workspaces");choose_profile(std::wstring(workspace.GetNamedString(L"profile")));historySelection=path;}
            else{auto result=run_agent(L"shell-exclude --path "+quote(path)+(wcscmp(action,L"--shell-include")==0?L" --include":L""));if(wcscmp(action,L"--shell-include")==0&&Windows::Data::Json::JsonObject::Parse(to_hstring(result)).GetNamedBoolean(L"excluded"))MessageBoxW(nullptr,L"The file is still excluded by a custom or parent-directory rule.",L"CloudSync",MB_ICONINFORMATION);return 0;}
        }
    }catch(hresult_error const& e){MessageBoxW(nullptr,e.message().c_str(),L"CloudSync",MB_ICONERROR);return 1;}
    catch(std::exception const& e){MessageBoxA(nullptr,e.what(),"CloudSync",MB_ICONERROR);return 1;}
    HANDLE presence=CreateMutexW(nullptr,FALSE,L"Local\\CloudSync.Desktop");
    auto mutexName=L"Local\\CloudSync.Desktop.Profile."+profileId;HANDLE instance=CreateMutexW(nullptr,TRUE,mutexName.c_str());
    if(!instance){if(presence)CloseHandle(presence);return 1;}
    if(GetLastError()==ERROR_ALREADY_EXISTS){
        if(auto h=FindWindowW(L"CloudSync.NotificationHost",profile_title().c_str())){
            if(!historySelection.empty()){COPYDATASTRUCT data{0x43534831,static_cast<DWORD>((historySelection.size()+1)*sizeof(wchar_t)),historySelection.data()};DWORD_PTR reply=0;SendMessageTimeoutW(h,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),SMTO_ABORTIFHUNG,5000,&reply);}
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
