// Ordinary dedicated selection settings helper. No fixture admission, no
// user-supplied master/path, no other CreateProcess/ShellExecute/WebView path.
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
#error Normal selection settings helper must never use a fixture admission.
#endif
#include <windows.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <appmodel.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include "managed_selection_settings_profile.h"
#include "managed_workspace_picker_active_host.h"
extern "C" HRESULT __stdcall MddBootstrapInitialize2(UINT32,PCWSTR,PACKAGE_VERSION,UINT32) noexcept;
extern "C" void __stdcall MddBootstrapShutdown() noexcept;
namespace ux=winrt::Microsoft::UI::Xaml;namespace picker=managed_workspace_picker;namespace tr=picker::transport;namespace installed=managed_selection_settings_installed;namespace profiles=managed_selection_settings_profile;
namespace{
struct Startup{std::shared_ptr<installed::Verified const> verifiedInstall;std::shared_ptr<profiles::Profile const> profile;tr::ManagedPickerLaunchIntegration::Dedicated admission;};
std::optional<Startup> startup;int resultCode=ERROR_NOT_READY;tr::Handle instance;
bool chinese(){wchar_t language[LOCALE_NAME_MAX_LENGTH]{};return GetUserDefaultLocaleName(language,LOCALE_NAME_MAX_LENGTH)>0&&std::wstring_view(language).starts_with(L"zh");}
void fit_and_style_window(ux::Window const& window,int widthDip,int heightDip){
    HWND nativeHwnd{};
    if(FAILED(window.as<::IWindowNative>()->get_WindowHandle(&nativeHwnd))||!nativeHwnd)return;
    auto dpi=GetDpiForWindow(nativeHwnd);if(!dpi)dpi=96;
    MONITORINFO info{sizeof(info)};
    if(GetMonitorInfoW(MonitorFromWindow(nativeHwnd,MONITOR_DEFAULTTONEAREST),&info)){
        int availW=std::max<int>(1,info.rcWork.right-info.rcWork.left);
        int availH=std::max<int>(1,info.rcWork.bottom-info.rcWork.top);
        int w=std::min<int>(MulDiv(widthDip,static_cast<int>(dpi),96),availW);
        int h=std::min<int>(MulDiv(heightDip,static_cast<int>(dpi),96),availH);
        int x=info.rcWork.left+(availW-w)/2;
        int y=info.rcWork.top+(availH-h)/2;
        window.AppWindow().MoveAndResize({x,y,w,h});
    }else{
        window.AppWindow().Resize({MulDiv(widthDip,static_cast<int>(dpi),96),MulDiv(heightDip,static_cast<int>(dpi),96)});
    }
    if(auto icon=LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101))){
        SendMessageW(nativeHwnd,WM_SETICON,ICON_SMALL,reinterpret_cast<LPARAM>(icon));
        SendMessageW(nativeHwnd,WM_SETICON,ICON_BIG,reinterpret_cast<LPARAM>(icon));
    }
    ux::ElementTheme theme=ux::ElementTheme::Light;
    if(auto root=window.Content().try_as<ux::FrameworkElement>())theme=root.ActualTheme();
    using winrt::Microsoft::UI::Windowing::AppWindowTitleBar;
    using winrt::Microsoft::UI::Windowing::TitleBarTheme;
    if(AppWindowTitleBar::IsCustomizationSupported()){
        window.AppWindow().TitleBar().PreferredTheme(theme==ux::ElementTheme::Dark?TitleBarTheme::Dark:TitleBarTheme::Light);
    }
    BOOL dark=theme==ux::ElementTheme::Dark;
    DwmSetWindowAttribute(nativeHwnd,DWMWA_USE_IMMERSIVE_DARK_MODE,&dark,sizeof(dark));
}
struct SettingsApp:ux::ApplicationT<SettingsApp,ux::Markup::IXamlMetadataProvider>{
    ux::XamlTypeInfo::XamlControlsXamlMetaDataProvider metadata;ux::Window window{nullptr};std::shared_ptr<picker::active::host::Host> owner;bool activated{};
    ux::Markup::IXamlType GetXamlType(winrt::Windows::UI::Xaml::Interop::TypeName const& name){return metadata.GetXamlType(name);}
    ux::Markup::IXamlType GetXamlType(winrt::hstring const& name){return metadata.GetXamlType(name);}
    winrt::com_array<ux::Markup::XmlnsDefinition> GetXmlnsDefinitions(){return metadata.GetXmlnsDefinitions();}
    void OnLaunched(ux::LaunchActivatedEventArgs const&){
        try{if(!startup||!startup->verifiedInstall->recheck()){ux::Application::Current().Exit();return;}
            Resources().MergedDictionaries().Append(ux::Controls::XamlControlsResources());window=ux::Window();window.Title(winrt::hstring(chinese()?L"CloudSync 选择同步范围":L"CloudSync selection settings"));window.SystemBackdrop(ux::Media::MicaBackdrop());fit_and_style_window(window,940,740);
            auto profile=startup->profile;auto installed=startup->verifiedInstall;
            owner=picker::active::host::Host::attach(window,profile->binding,startup->admission.gate,startup->admission.pair,[profile,installed]{return profiles::current_master(*profile,installed);},chinese());
            if(!owner){window.Close();ux::Application::Current().Exit();return;}
            window.Closed([weak=get_weak()](auto&&,auto&&){if(auto self=weak.get();self&&self->owner&&self->owner->safe_to_release()){if(self->activated)resultCode=0;self->owner.reset();ux::Application::Current().Exit();}});
            window.Activate();activated=true;
        }catch(...){activated=false;resultCode=ERROR_NOT_READY;if(owner&&!owner->safe_to_release())return;if(owner)owner->request_close();else if(window)try{window.Close();}catch(...){}ux::Application::Current().Exit();}
    }
};
}
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int){try{
    winrt::init_apartment(winrt::apartment_type::single_threaded);int argc{};auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);if(!argv)return ERROR_NOT_READY;
    struct Free{LPWSTR* value;~Free(){LocalFree(value);}} free{argv};if(argc!=3||std::wstring_view(argv[1])!=L"--profile"||!managed_master_cache::valid_profile(argv[2]))return ERROR_NOT_READY;
    auto verified=installed::read(installed::Role::SettingsHost);if(!verified)return ERROR_NOT_READY;
    auto admission=tr::ManagedPickerLaunchIntegration::admit_dedicated(verified);if(!admission)return ERROR_NOT_READY;
    auto observed=profiles::observe(argv[2]);if(!observed)return ERROR_NOT_READY;
    // One owned settings window for this profile/repository in this session.
    // Existing mutex only means an owner may exist; never steal/replace it.
    auto name=L"Local\\CloudSyncSelectionSettings-"+observed->id+L"-"+observed->binding.repositoryId;
    auto rawMutex=CreateMutexW(nullptr,FALSE,name.c_str());auto last=GetLastError();instance=tr::Handle(rawMutex);if(!instance||last==ERROR_ALREADY_EXISTS)return ERROR_ALREADY_EXISTS;
    startup=Startup{std::move(verified),std::make_shared<profiles::Profile const>(std::move(*observed)),std::move(*admission)};
    winrt::check_hresult(MddBootstrapInitialize2(0x00010008,L"",PACKAGE_VERSION{},0x0010));struct Bootstrap{~Bootstrap(){MddBootstrapShutdown();}} bootstrap;
    ux::Application::Start([](auto&&){winrt::make<SettingsApp>();});return resultCode;
}catch(...){return ERROR_NOT_READY;}}