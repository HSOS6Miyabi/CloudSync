#include <windows.h>
#include <appmodel.h>
#include <shobjidl.h>
#include <shellapi.h>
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
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Windowing.h>

extern "C" {
HRESULT __stdcall MddBootstrapInitialize2(UINT32,PCWSTR,PACKAGE_VERSION,UINT32) noexcept;
void __stdcall MddBootstrapShutdown() noexcept;
}
using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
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
constexpr wchar_t settingsKey[]=L"Software\\CloudSync\\Desktop";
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
void save_secret(std::wstring const& secret){
    DATA_BLOB input{static_cast<DWORD>(secret.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(const_cast<wchar_t*>(secret.data()))},encrypted{};
    if(!CryptProtectData(&input,L"CloudSync",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&encrypted))throw std::runtime_error("cannot protect credentials");
    HKEY key{};auto r=RegCreateKeyExW(HKEY_CURRENT_USER,settingsKey,0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr);
    if(r==ERROR_SUCCESS){r=RegSetValueExW(key,L"Token",0,REG_BINARY,encrypted.pbData,encrypted.cbData);RegCloseKey(key);}
    LocalFree(encrypted.pbData);if(r!=ERROR_SUCCESS)throw std::runtime_error("cannot save credentials");
}
std::wstring load_secret(){
    DWORD bytes=0;
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,L"Token",RRF_RT_REG_BINARY,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||bytes>131072)return {};
    std::vector<BYTE> b(bytes);
    if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,L"Token",RRF_RT_REG_BINARY,nullptr,b.data(),&bytes)!=ERROR_SUCCESS)return {};
    DATA_BLOB input{bytes,b.data()},plain{};
    if(!CryptUnprotectData(&input,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&plain))return {};
    std::wstring out(reinterpret_cast<wchar_t*>(plain.pbData),plain.cbData/sizeof(wchar_t));
    SecureZeroMemory(plain.pbData,plain.cbData);LocalFree(plain.pbData);return out;
}
std::vector<wchar_t> child_environment(std::wstring const& token){
    LPWCH block=GetEnvironmentStringsW();if(!block)throw std::runtime_error("cannot read environment");
    std::vector<std::wstring> entries;
    for(auto p=block;*p;p+=wcslen(p)+1){std::wstring s(p);if(_wcsnicmp(s.c_str(),L"CLOUDSYNC_TOKEN=",16)!=0)entries.push_back(std::move(s));}
    FreeEnvironmentStringsW(block);entries.push_back(L"CLOUDSYNC_TOKEN="+token);
    std::sort(entries.begin(),entries.end(),[](auto const& a,auto const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    std::vector<wchar_t> out;for(auto const& s:entries){out.insert(out.end(),s.begin(),s.end());out.push_back(0);}out.push_back(0);return out;
}
SolidColorBrush brush(uint8_t r,uint8_t g,uint8_t b,uint8_t a=255){return SolidColorBrush(Windows::UI::Color{a,r,g,b});}
TextBlock text(hstring const& value,double size=14,bool bold=false){
    TextBlock t;t.Text(value);t.FontSize(size);t.TextWrapping(TextWrapping::Wrap);
    if(bold)t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());return t;
}
Button button(hstring const& title){Button b;b.Content(box_value(title));b.Padding({14,8,14,8});return b;}
Border card(UIElement const& body){
    Border b;b.CornerRadius({12,12,12,12});b.Padding({22,20,22,20});
    b.BorderThickness({1,1,1,1});b.BorderBrush(brush(128,128,128,45));b.Background(brush(128,128,128,13));b.Child(body);return b;
}
}
struct App:ApplicationT<App,Markup::IXamlMetadataProvider>{
    Markup::IXamlType GetXamlType(Windows::UI::Xaml::Interop::TypeName const&){return nullptr;}
    Markup::IXamlType GetXamlType(hstring const&){return nullptr;}
    com_array<Markup::XmlnsDefinition> GetXmlnsDefinitions(){return {};}

    Window window{nullptr};
    TextBox server{nullptr},root{nullptr},state{nullptr},activity{nullptr};
    PasswordBox token{nullptr};
    ToggleSwitch cloud{nullptr},remember{nullptr};
    ComboBox transport{nullptr};
    Button start{nullptr},stop{nullptr},sync{nullptr};
    TextBlock status{nullptr},detail{nullptr};
    ProgressRing progress{nullptr};
    Microsoft::UI::Dispatching::DispatcherQueueTimer timer{nullptr};
    HANDLE child=nullptr,pipe=nullptr;
    fs::path activeState;
    std::string pending;
    std::wstring log;
    bool closing=false;

    void update_status(hstring const& title,hstring const& description,bool busy){
        status.Text(title);detail.Text(description);progress.IsActive(busy);
    }
    void add_log(std::wstring const& line){
        log+=line+L"\r\n";if(log.size()>24000)log.erase(0,log.size()-18000);
        activity.Text(hstring(log));
    }
    void browse(TextBox const& target){
        auto dialog=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
        DWORD options{};check_hresult(dialog->GetOptions(&options));check_hresult(dialog->SetOptions(options|FOS_PICKFOLDERS|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST));
        auto h=dialog->Show(nullptr);if(h==HRESULT_FROM_WIN32(ERROR_CANCELLED))return;check_hresult(h);
        com_ptr<IShellItem> item;check_hresult(dialog->GetResult(item.put()));
        PWSTR name=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&name));target.Text(hstring(name));CoTaskMemFree(name);
    }
    void request(wchar_t const* name){if(child){std::ofstream file(activeState/name,std::ios::trunc);if(!file)throw std::runtime_error("cannot signal synchronization agent");file<<"1\n";}}
    void safe(std::function<void()> f){
        try{f();}catch(hresult_error const& e){update_status(L"Attention",e.message(),false);add_log(e.message().c_str());}
        catch(std::exception const& e){auto message=to_hstring(e.what());update_status(L"Attention",message,false);add_log(message.c_str());}
    }
    void launch(){
        if(child)return;
        std::wstring endpoint(server.Text()),folder(root.Text()),db(state.Text()),secret(token.Password());
        if(!fs::is_directory(folder)||endpoint.empty()||db.empty()||secret.size()<16)throw std::runtime_error("Enter a server URL, an existing folder, a separate state directory and a token of at least 16 characters.");
        fs::create_directories(db);activeState=fs::canonical(db);auto workspace=fs::canonical(folder);
        save_setting(L"Server",endpoint);save_setting(L"Root",folder);save_setting(L"State",db);
        save_setting(L"Cloud",cloud.IsOn()?L"1":L"0");save_setting(L"Transport",std::to_wstring(transport.SelectedIndex()));
        if(remember.IsOn())save_secret(secret);else RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,L"Token");
        std::error_code ec;fs::remove(activeState/L"stop.request",ec);fs::remove(activeState/L"sync.request",ec);
        auto exe=executable_dir()/L"cloudsync.exe";
        if(!fs::is_regular_file(exe))throw std::runtime_error("cloudsync.exe must be beside CloudSyncDesktop.exe");
        const wchar_t* modes[]={L"sse",L"websocket",L"poll"};
        int mode=std::clamp(transport.SelectedIndex(),0,2);
        std::wstring cmd=quote(exe.wstring())+L" client --root "+quote(workspace.wstring())+L" --state "+quote(activeState.wstring())+L" --server "+quote(endpoint)+L" --notify "+modes[mode];
        if(cloud.IsOn())cmd+=L" --cloud-files";
        auto env=child_environment(secret);
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE writer=nullptr;
        if(!CreatePipe(&pipe,&writer,&sa,0))throw std::runtime_error("cannot create activity pipe");
        SetHandleInformation(pipe,HANDLE_FLAG_INHERIT,0);
        STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=writer;si.hStdError=writer;si.hStdInput=nullptr;
        PROCESS_INFORMATION pi{};
        BOOL ok=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,env.data(),executable_dir().c_str(),&si,&pi);
        SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));CloseHandle(writer);
        if(!ok){CloseHandle(pipe);pipe=nullptr;throw std::runtime_error("cannot start synchronization agent");}
        child=pi.hProcess;CloseHandle(pi.hThread);
        start.IsEnabled(false);stop.IsEnabled(true);sync.IsEnabled(true);
        server.IsEnabled(false);root.IsEnabled(false);state.IsEnabled(false);token.IsEnabled(false);cloud.IsEnabled(false);transport.IsEnabled(false);remember.IsEnabled(false);
        update_status(L"Connecting",L"Checking local and remote files",true);add_log(L"Synchronization agent started.");
    }
    void poll(){
        if(!child)return;
        DWORD avail=0;
        while(PeekNamedPipe(pipe,nullptr,0,nullptr,&avail,nullptr)&&avail){
            char data[4096];DWORD n=0;if(!ReadFile(pipe,data,std::min<DWORD>(avail,sizeof data),&n,nullptr)||!n)break;pending.append(data,n);
            size_t nl;while((nl=pending.find('\n'))!=std::string::npos){
                auto line=pending.substr(0,nl);pending.erase(0,nl+1);if(!line.empty()&&line.back()=='\r')line.pop_back();
                try{add_log(to_hstring(line).c_str());}catch(...){add_log(L"Agent returned a non-UTF-8 message.");}
                if(line=="SYNC OK")update_status(L"Up to date",L"Changes checked. Monitoring this workspace.",false);
                else if(line.starts_with("SYNC ERROR"))update_status(L"Waiting to retry",L"Review the activity log for details.",false);
            }
        }
        if(WaitForSingleObject(child,0)==WAIT_OBJECT_0){
            DWORD code=0;GetExitCodeProcess(child,&code);CloseHandle(child);CloseHandle(pipe);child=pipe=nullptr;
            start.IsEnabled(true);stop.IsEnabled(false);sync.IsEnabled(false);
            server.IsEnabled(true);root.IsEnabled(true);state.IsEnabled(true);token.IsEnabled(true);cloud.IsEnabled(true);transport.IsEnabled(true);remember.IsEnabled(true);
            update_status(code?L"Stopped with an error":L"Paused",code?L"Review the activity log.":L"Your local files remain available.",false);
            add_log(L"Agent exited with code "+std::to_wstring(code));
            if(closing)window.Close();
        }
    }
    void OnLaunched(LaunchActivatedEventArgs const&){
        Resources().MergedDictionaries().Append(XamlControlsResources());
        window=Window();window.Title(L"CloudSync");
        window.SystemBackdrop(MicaBackdrop());
        auto main=StackPanel();main.Spacing(16);main.Padding({30,24,30,24});main.MaxWidth(1080);
        auto header=StackPanel();header.Spacing(5);
        auto eyebrow=text(L"CLOUDSYNC  /  WORKSPACE",12,true);eyebrow.Foreground(brush(44,135,218));header.Children().Append(eyebrow);
        header.Children().Append(text(L"Your files, everywhere.",32,true));
        header.Children().Append(text(L"Manage your synchronization connection and keep your files available on demand.",14));
        main.Children().Append(header);
        auto statusPanel=StackPanel();statusPanel.Spacing(10);
        auto statusRow=StackPanel();statusRow.Orientation(Orientation::Horizontal);statusRow.Spacing(14);
        progress=ProgressRing();progress.Width(32);progress.Height(32);progress.IsActive(false);statusRow.Children().Append(progress);
        auto labels=StackPanel();labels.Spacing(4);status=text(L"Ready to connect",23,true);detail=text(L"Choose a folder and enter your server details.",13);labels.Children().Append(status);labels.Children().Append(detail);statusRow.Children().Append(labels);statusPanel.Children().Append(statusRow);
        auto actions=StackPanel();actions.Orientation(Orientation::Horizontal);actions.Spacing(8);
        start=button(L"Start synchronization");start.Background(brush(21,111,199));start.Foreground(brush(255,255,255));stop=button(L"Pause");stop.IsEnabled(false);sync=button(L"Sync now");sync.IsEnabled(false);auto openFolder=button(L"Open folder");
        for(auto const& b:{start,stop,sync,openFolder})actions.Children().Append(b);statusPanel.Children().Append(actions);main.Children().Append(card(statusPanel));
        auto config=StackPanel();config.Spacing(12);config.Children().Append(text(L"Workspace settings",20,true));
        server=TextBox();server.Header(box_value(L"Server URL"));server.PlaceholderText(L"https://sync.example.com");server.Text(hstring(load_setting(L"Server")));config.Children().Append(server);
        root=TextBox();root.Header(box_value(L"Local folder"));root.Text(hstring(load_setting(L"Root")));auto folderRow=Grid();auto col1=ColumnDefinition();col1.Width({1,GridUnitType::Star});auto col2=ColumnDefinition();col2.Width({1,GridUnitType::Auto});folderRow.ColumnDefinitions().Append(col1);folderRow.ColumnDefinitions().Append(col2);auto browseRoot=button(L"Browse…");browseRoot.Margin({8,24,0,0});Grid::SetColumn(browseRoot,1);folderRow.Children().Append(root);folderRow.Children().Append(browseRoot);config.Children().Append(folderRow);
        state=TextBox();state.Header(box_value(L"Index and settings folder"));state.Text(hstring(load_setting(L"State",local_app_data()+L"\\CloudSync\\Workspace")));config.Children().Append(state);
        token=PasswordBox();token.Header(box_value(L"Access token"));token.PlaceholderText(L"Server access token");auto saved=load_secret();token.Password(hstring(saved));config.Children().Append(token);
        remember=ToggleSwitch();remember.Header(box_value(L"Remember access token on this device"));remember.IsOn(!saved.empty());config.Children().Append(remember);SecureZeroMemory(saved.data(),saved.size()*sizeof(wchar_t));
        auto options=StackPanel();options.Orientation(Orientation::Horizontal);options.Spacing(28);
        cloud=ToggleSwitch();cloud.Header(box_value(L"Files on demand"));cloud.IsOn(load_setting(L"Cloud",L"1")==L"1");options.Children().Append(cloud);
        transport=ComboBox();transport.Header(box_value(L"Change notifications"));for(auto m:{L"Server-Sent Events",L"WebSocket",L"HTTP polling"})transport.Items().Append(box_value(m));int selected=0;try{selected=std::stoi(load_setting(L"Transport",L"0"));}catch(...){}transport.SelectedIndex(std::clamp(selected,0,2));transport.MinWidth(210);options.Children().Append(transport);config.Children().Append(options);
        config.Children().Append(text(L"Files on demand uses the Windows Cloud Filter driver. The index must be outside the synchronized folder.",12));
        main.Children().Append(card(config));
        auto activityPanel=StackPanel();activityPanel.Spacing(8);activityPanel.Children().Append(text(L"Activity",20,true));
        activity=TextBox();activity.IsReadOnly(true);activity.AcceptsReturn(true);activity.TextWrapping(TextWrapping::Wrap);activity.Height(150);activity.PlaceholderText(L"Synchronization messages appear here.");activityPanel.Children().Append(activity);main.Children().Append(card(activityPanel));
        auto scroll=ScrollViewer();scroll.Content(main);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);window.Content(scroll);
        start.Click([this](auto&&,auto&&){safe([this]{launch();});});
        stop.Click([this](auto&&,auto&&){safe([this]{request(L"stop.request");stop.IsEnabled(false);sync.IsEnabled(false);update_status(L"Pausing",L"Finishing the current synchronization pass.",true);});});
        sync.Click([this](auto&&,auto&&){safe([this]{request(L"sync.request");update_status(L"Synchronizing",L"Checking for changes.",true);});});
        browseRoot.Click([this](auto&&,auto&&){if(!child)safe([this]{browse(root);});});
        openFolder.Click([this](auto&&,auto&&){safe([this]{if(!fs::is_directory(std::wstring(root.Text())))throw std::runtime_error("Choose a local folder first.");ShellExecuteW(nullptr,L"open",root.Text().c_str(),nullptr,nullptr,SW_SHOWNORMAL);});});
        timer=window.DispatcherQueue().CreateTimer();timer.Interval(std::chrono::milliseconds(250));timer.Tick([this](auto&&,auto&&){poll();});timer.Start();
        window.Closed([this](auto&&,WindowEventArgs const& e){
            if(child){e.Handled(true);closing=true;safe([this]{request(L"stop.request");update_status(L"Closing",L"Finishing synchronization safely.",true);});}else timer.Stop();
        });
        window.AppWindow().Resize({1040,900});
        window.Activate();
        if(std::wstring(GetCommandLineW()).find(L"--smoke-test")!=std::wstring::npos){
            auto once=window.DispatcherQueue().CreateTimer();once.Interval(std::chrono::milliseconds(500));once.IsRepeating(false);once.Tick([this,once](auto&&,auto&&){window.Close();});once.Start();
        }
    }
};
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
    try{
        init_apartment(apartment_type::single_threaded);
        PACKAGE_VERSION minVersion{};
        check_hresult(MddBootstrapInitialize2(0x00010008,L"",minVersion,0x0010));
        Application::Start([](auto&&){make<App>();});
        MddBootstrapShutdown();return 0;
    }catch(hresult_error const& e){MessageBoxW(nullptr,e.message().c_str(),L"CloudSync Desktop",MB_ICONERROR);return 1;}
    catch(std::exception const& e){MessageBoxA(nullptr,e.what(),"CloudSync Desktop",MB_ICONERROR);return 1;}
}
