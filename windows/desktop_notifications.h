#pragma once
#include <cstring>
#include <objbase.h>
#include <winrt/Microsoft.Windows.AppLifecycle.h>
#include <winrt/Microsoft.Windows.AppNotifications.h>
#include "notification_payload.h"

namespace cs_notice {
namespace sdk = winrt::Microsoft::Windows::AppNotifications;
inline constexpr wchar_t owner_property[]=L"CloudSync.Toast.Owner.v1";
inline constexpr UINT action_message = WM_APP + 83;
enum class Action : WPARAM { activity=1, folder=2 };

// Windows may deliver activation to a different running workspace. Only the
// original live window recognizes the random token. Never consume a shell path.
inline void dispatch(std::wstring const& arg) {
    if(arg.size()!=23 && arg.size()!=25)return;
    auto key=arg.substr(0,16);
    if(key.find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)return;
    auto suffix=arg.substr(16);
    if(suffix!=L".activity" && suffix!=L".folder")return;
    struct Request { Action action; LPARAM token; };
    Request request{suffix==L".folder"?Action::folder:Action::activity,
                    static_cast<LPARAM>(std::stoull(key,nullptr,16))};
    if(!request.token)return;
    EnumWindows([](HWND window,LPARAM ptr)->BOOL{
        wchar_t name[80]{};
        if(GetClassNameW(window,name,80)&&wcscmp(name,L"CloudSync.NotificationHost")==0){
            auto& r=*reinterpret_cast<Request*>(ptr);
            if(GetPropW(window,owner_property)!=reinterpret_cast<HANDLE>(r.token))return TRUE;
            PostMessageW(window,action_message,static_cast<WPARAM>(r.action),r.token);
        }
        return TRUE;
    },reinterpret_cast<LPARAM>(&request));
}
// An unpackaged App SDK COM launch carries no profile or action on the
// command line. Retrieve activation data only from the SDK. Never open the
// default workspace if the original host has gone away.
inline constexpr std::wstring_view activation_switch=L"----AppNotificationActivated:";
inline void forward_callback(sdk::AppNotificationManager const&,
                             sdk::AppNotificationActivatedEventArgs const& args) noexcept {
    try { dispatch(std::wstring(args.Argument())); } catch (...) {}
}
inline bool forward_launch_activation() {
    namespace lifecycle=winrt::Microsoft::Windows::AppLifecycle;
    auto activation=lifecycle::AppInstance::GetCurrent().GetActivatedEventArgs();
    if(!activation||activation.Kind()!=lifecycle::ExtendedActivationKind::AppNotification)return false;
    auto data=activation.Data().try_as<sdk::AppNotificationActivatedEventArgs>();
    if(!data)return false;
    dispatch(std::wstring(data.Argument()));
    return true;
}
inline bool handle_activation_launch() {
    if(!sdk::AppNotificationManager::IsSupported())return false;
    auto current=sdk::AppNotificationManager::Default();
    auto callback=current.NotificationInvoked(winrt::auto_revoke,forward_callback);
    current.Register();
    struct Registration {
        sdk::AppNotificationManager manager;
        ~Registration(){try{manager.Unregister();}catch(...){}}
    } registration{current};
    return forward_launch_activation();
}
struct Notices {
    sdk::AppNotificationManager manager{nullptr};
    winrt::event_token handler{};
    LPARAM token=0;
    std::wstring key;
    bool attempted=false;
    ULONGLONG lastComplete=0,lastWarning=0;
    std::wstring lastText;

    HWND host=nullptr;
    bool start(HWND window){
        if(attempted)return bool(manager);
        attempted=true;
        if(!sdk::AppNotificationManager::IsSupported())return false;
        GUID id{};
        winrt::check_hresult(CoCreateGuid(&id));
        static_assert(sizeof(token)==8);
        std::memcpy(&token,id.Data4,sizeof(token));
        wchar_t hex[17]{};
        swprintf_s(hex,L"%016llx",static_cast<unsigned long long>(token));
        key=hex;
        auto current=sdk::AppNotificationManager::Default();
        handler=current.NotificationInvoked(forward_callback);
        try{current.Register();}
        catch(...){current.NotificationInvoked(handler);token=0;throw;}
        manager=current;
        if(!SetPropW(window,owner_property,reinterpret_cast<HANDLE>(token))){stop();return false;}
        host=window;
        return true;
    }
    void stop() noexcept {
        if(host){RemovePropW(host,owner_property);host=nullptr;}
        token=0;
        if(!manager)return;
        try{manager.NotificationInvoked(handler);}catch(...){}
        try{manager.RemoveByGroupAsync(key);}catch(...){}
        try{manager.Unregister();}catch(...){}
        manager=nullptr;
    }
    ~Notices(){stop();}
    bool show(HWND window,Kind kind,bool chinese,std::wstring const& title,std::wstring const& body) noexcept {
        try{
            auto now=GetTickCount64();
            bool complete=kind==Kind::complete;
            if(complete){
                if(lastComplete && now-lastComplete<60000)return true;
                lastComplete=now;
            }else{
                auto text=title+L"\n"+body;
                if(lastWarning && now-lastWarning<30000 && text==lastText)return true;
                lastWarning=now;lastText=std::move(text);
            }
            if(!start(window))return false;
            if(manager.Setting()!=sdk::AppNotificationSetting::Enabled)return true;
            sdk::AppNotification n{winrt::hstring(payload(kind,chinese,title,body,key))};
            n.Group(key);
            n.Tag(complete?L"complete":kind==Kind::conflict?L"conflict":kind==Kind::retained?L"retained":L"attention");
            n.Expiration(winrt::clock::now()+std::chrono::minutes(complete?5:60));
            manager.Show(n);
            return true;
        }catch(...){return false;}
    }
};
}
