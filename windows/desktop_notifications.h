#pragma once
#include <cstring>
#include <vector>
#include <objbase.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Microsoft.Windows.AppLifecycle.h>
#include <winrt/Microsoft.Windows.AppNotifications.h>
#include "notification_payload.h"

namespace cs_notice {
namespace sdk = winrt::Microsoft::Windows::AppNotifications;
inline constexpr wchar_t owner_property[]=L"CloudSync.Toast.Owner.v1";
inline constexpr UINT action_message = WM_APP + 83;
inline constexpr wchar_t decision_property[]=L"CloudSync.Toast.Missing.v1";
inline constexpr wchar_t pressure_property[]=L"CloudSync.Toast.Pressure.v1";
inline constexpr wchar_t reconcile_property[]=L"CloudSync.Toast.Reconcile.v1";
inline constexpr wchar_t verify_property[]=L"CloudSync.Toast.Recovery.v1";
inline constexpr wchar_t conflict_property[]=L"CloudSync.Toast.FileConflict.v1";
inline constexpr size_t recent_token_slots = 8;
inline std::wstring recent_token_property(size_t index){
    return L"CloudSync.Toast.Recent."+std::to_wstring(index);
}
inline bool is_recent_token(HWND window,LPARAM token) noexcept {
    if(!window||!token)return false;
    for(size_t i=0;i<recent_token_slots;++i){
        const auto name=L"CloudSync.Toast.Recent."+std::to_wstring(i);
        if(GetPropW(window,name.c_str())==reinterpret_cast<HANDLE>(token))return true;
    }
    return false;
}
inline void allow_window_foreground(HWND window) noexcept {
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    if(pid)AllowSetForegroundWindow(pid);
}

// Windows may deliver activation to a different running workspace. Only the
// original live window recognizes the random token. Never consume a shell path.
inline void (*openChooser)()=nullptr;
inline bool (*openMappedFileToken)(std::wstring const&,bool)=nullptr;
inline void dispatch(std::wstring const& arg,std::wstring_view selected={}) {
    if(arg==workspace_action){
        if(openChooser)openChooser();
        return;
    }
    auto action=action_for(arg,selected);
    if(!action)return;
    if(*action==Action::open_restored_file||*action==Action::open_restored_folder){
        if(openMappedFileToken){
            (void)openMappedFileToken(arg.substr(0,16),*action==Action::open_restored_folder);
        }
        return;
    }
    struct Request { Action action; LPARAM token; bool delivered=false; };
    Request request{*action,static_cast<LPARAM>(std::stoull(arg.substr(0,16),nullptr,16))};
    if(!request.token)return;
    EnumWindows([](HWND window,LPARAM ptr)->BOOL{
        wchar_t name[80]{};
        if(GetClassNameW(window,name,80)&&wcscmp(name,L"CloudSync.NotificationHost")==0){
            auto& r=*reinterpret_cast<Request*>(ptr);
            auto property=is_conflict_action(r.action)?conflict_property:is_missing_action(r.action)?
                decision_property:is_recovery_action(r.action)?verify_property:is_pressure_action(r.action)?pressure_property:is_processor_reconcile_action(r.action)?reconcile_property:owner_property;
            const bool matched=GetPropW(window,property)==reinterpret_cast<HANDLE>(r.token)||
                (r.action==Action::processors&&GetPropW(window,reconcile_property)==reinterpret_cast<HANDLE>(r.token));
            if(!matched)return TRUE;
            allow_window_foreground(window);
            PostMessageW(window,action_message,static_cast<WPARAM>(r.action),r.token);
            r.delivered=true;
        }
        return TRUE;
    },reinterpret_cast<LPARAM>(&request));
    if(!request.delivered){
        // Fallback for rotated/expired dynamic tokens owned by this live workspace:
        // lParam == 0 strictly permits read-only focus/review, never stale mutations.
        EnumWindows([](HWND window,LPARAM ptr)->BOOL{
            wchar_t name[80]{};
            if(GetClassNameW(window,name,80)&&wcscmp(name,L"CloudSync.NotificationHost")==0){
                auto& r=*reinterpret_cast<Request*>(ptr);
                if(GetPropW(window,owner_property)!=reinterpret_cast<HANDLE>(r.token)&&!is_recent_token(window,r.token))
                    return TRUE;
                allow_window_foreground(window);
                PostMessageW(window,action_message,static_cast<WPARAM>(r.action),0);
                r.delivered=true;
                return FALSE;
            }
            return TRUE;
        },reinterpret_cast<LPARAM>(&request));
    }
}
inline void dispatch_activation(sdk::AppNotificationActivatedEventArgs const& args) {
    const auto arg=std::wstring(args.Argument());
    std::wstring selected;
    if(arg.ends_with(L".resolve")){
        const auto input=args.UserInput();
        if(input&&input.HasKey(L"decision"))selected=input.Lookup(L"decision");
    }
    dispatch(arg,selected);
}
// An unpackaged App SDK COM launch carries no profile or action on the
// command line. Retrieve activation data only from the SDK. Never open the
// default workspace if the original host has gone away.
inline constexpr std::wstring_view activation_switch=L"----AppNotificationActivated:";
// COM appends -Embedding to the unpackaged server command line.
inline bool is_activation_launch(std::vector<std::wstring> const& args) {
    return (args.size()==1 || (args.size()==2 && args[1]==L"-Embedding")) &&
           args.front()==activation_switch;
}
inline void forward_callback(sdk::AppNotificationManager const&,
                             sdk::AppNotificationActivatedEventArgs const& args) noexcept {
    try { dispatch_activation(args); } catch (...) {}
}
inline bool forward_launch_activation() {
    namespace lifecycle=winrt::Microsoft::Windows::AppLifecycle;
    auto activation=lifecycle::AppInstance::GetCurrent().GetActivatedEventArgs();
    if(!activation||activation.Kind()!=lifecycle::ExtendedActivationKind::AppNotification)return false;
    auto data=activation.Data().try_as<sdk::AppNotificationActivatedEventArgs>();
    if(!data)return false;
    dispatch_activation(data);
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
enum class FailureStage { None, Support, Elevated, Register, OwnerWindow, Settings, Route, Payload, Show };
inline std::wstring_view failure_stage(FailureStage stage) noexcept {
    switch(stage){
    case FailureStage::Support:return L"support";
    case FailureStage::Elevated:return L"elevated";
    case FailureStage::Register:return L"register";
    case FailureStage::OwnerWindow:return L"owner-window";
    case FailureStage::Settings:return L"settings";
    case FailureStage::Route:return L"action-route";
    case FailureStage::Payload:return L"payload";
    case FailureStage::Show:return L"show";
    default:return L"unknown";
    }
}
inline bool elevated_process() noexcept {
    TOKEN_ELEVATION level{};DWORD used{};
    return GetTokenInformation(GetCurrentProcessToken(),TokenElevation,&level,sizeof level,&used) && level.TokenIsElevated!=0;
}
struct DeliveryFailure {
    FailureStage stage=FailureStage::None;
    HRESULT hr=S_OK;
    // One diagnostic per outage. Only successful delivery resets it.
    bool changed(FailureStage next,HRESULT result) noexcept {
        if(stage==next&&hr==result)return false;
        stage=next;hr=result;
        return true;
    }
};
struct Notices {
    sdk::AppNotificationManager manager{nullptr};
    winrt::event_token handler{};
    LPARAM token=0,decisionToken=0,conflictToken=0,verifyToken=0,pressureToken=0,reconcileToken=0;
    size_t recentCursor=0;
    void record_recent_token(HWND window,LPARAM value) noexcept {
        if(!window||!value)return;
        try{
            const auto name=recent_token_property(recentCursor);
            SetPropW(window,name.c_str(),reinterpret_cast<HANDLE>(value));
            recentCursor=(recentCursor+1)%recent_token_slots;
        }catch(...){}
    }
    void clear_recent_tokens() noexcept {
        if(!host)return;
        for(size_t i=0;i<recent_token_slots;++i){
            try{
                const auto name=recent_token_property(i);
                RemovePropW(host,name.c_str());
            }catch(...){}
        }
        recentCursor=0;
    }
    HRESULT failure=S_OK;
    std::wstring key;
    ULONGLONG recheckAt=0;
    FailureStage phase=FailureStage::None;
    DeliveryFailure reported;
    NotificationThrottle throttle;

    HWND host=nullptr;
    bool start(HWND window){
        if(manager)return true;
        phase=FailureStage::Support;
        if(elevated_process()){
            phase=FailureStage::Elevated;
            failure=HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            return false;
        }
        if(GetTickCount64()<recheckAt||!sdk::AppNotificationManager::IsSupported()){
            failure=HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            if(GetTickCount64()>=recheckAt)recheckAt=GetTickCount64()+300000;
            return false;
        }
        recheckAt=0;
        phase=FailureStage::Register;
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
        catch(...){current.NotificationInvoked(handler);token=0;key.clear();throw;}
        manager=current;
        phase=FailureStage::OwnerWindow;
        if(!SetPropW(window,owner_property,reinterpret_cast<HANDLE>(token))){
            auto error=GetLastError();failure=error?HRESULT_FROM_WIN32(error):E_FAIL;
            stop();return false;
        }
        host=window;
        return true;
    }
    void forget_decision() noexcept {
        if(host&&decisionToken)RemovePropW(host,decision_property);
        decisionToken=0;
    }
    void forget_conflict() noexcept {
        if(host&&conflictToken)RemovePropW(host,conflict_property);
        conflictToken=0;
    }
    void forget_recovery() noexcept {
        if(host&&verifyToken)RemovePropW(host,verify_property);
        verifyToken=0;
    }
    void forget_pressure() noexcept {
        if(host&&pressureToken)RemovePropW(host,pressure_property);
        pressureToken=0;
    }
    void forget_reconcile() noexcept {
        if(host&&reconcileToken)RemovePropW(host,reconcile_property);
        reconcileToken=0;
    }
    void stop() noexcept {
        recheckAt=0;
        forget_reconcile();
        forget_pressure();
        forget_recovery();
        forget_conflict();
        forget_decision();
        clear_recent_tokens();
        if(host){RemovePropW(host,owner_property);host=nullptr;}
        token=0;
        if(!manager)return;
        try{manager.NotificationInvoked(handler);}catch(...){}
        try{
            auto op=manager.RemoveByGroupAsync(key);
            APTTYPE aptType{};
            APTTYPEQUALIFIER aptQual{};
            bool isSta=SUCCEEDED(CoGetApartmentType(&aptType,&aptQual))&&
                (aptType==APTTYPE_STA||aptType==APTTYPE_MAINSTA);
            if(!isSta){
                (void)op.wait_for(std::chrono::milliseconds(250));
            }else{
                auto deadline=GetTickCount64()+150ULL;
                while(op.Status()==winrt::Windows::Foundation::AsyncStatus::Started&&GetTickCount64()<deadline){
                    Sleep(5);
                }
            }
        }catch(...){}
        try{manager.Unregister();}catch(...){}
        manager=nullptr;
    }
    ~Notices(){stop();}
    bool show(HWND window,Kind kind,bool chinese,std::wstring const& title,std::wstring const& body,
              std::optional<SyncIssue> issue = {},unsigned removable=0,unsigned total=0, bool silent=false, std::wstring const& repairLabel={}) noexcept {
        try{
            failure=S_OK;
            const bool recovery=is_recovery(kind),pressure=kind==Kind::pressure,reconcile=kind==Kind::processors_reconcile;
            if(!silent&&!throttle.admit(kind,title,body,GetTickCount64(),issue)){
                // A previous action consumed its route. Leave the current
                // action in Notification Center without another popup.
                if(!recovery||verifyToken)return true;
                silent=true;
            }
            bool complete=kind==Kind::complete;
            if(!start(window))return false;
            phase=FailureStage::Settings;
            if(manager.Setting()!=sdk::AppNotificationSetting::Enabled){failure=E_ACCESSDENIED;return false;}
            phase=FailureStage::Route;
            auto route=key;
            if(is_missing(kind)||is_file_choice(kind)||recovery||pressure||reconcile){
                const bool conflict=is_file_choice(kind);
                if(reconcile)forget_reconcile();else if(pressure)forget_pressure();else if(conflict)forget_conflict();else if(recovery)forget_recovery();else forget_decision();
                auto& live=reconcile?reconcileToken:pressure?pressureToken:conflict?conflictToken:recovery?verifyToken:decisionToken;
                auto property=reconcile?reconcile_property:pressure?pressure_property:conflict?conflict_property:recovery?verify_property:decision_property;
                GUID id{};
                winrt::check_hresult(CoCreateGuid(&id));
                std::memcpy(&live,id.Data4,sizeof(live));
                if(!live||!SetPropW(window,property,reinterpret_cast<HANDLE>(live))){
                    auto error=live?GetLastError():ERROR_INVALID_DATA;
                    failure=error?HRESULT_FROM_WIN32(error):E_FAIL;
                    live=0;
                    return false;
                }
                record_recent_token(window,live);
                wchar_t hex[17]{};
                swprintf_s(hex,L"%016llx",static_cast<unsigned long long>(live));
                route=hex;
            }
            phase=FailureStage::Payload;
            sdk::AppNotification n{winrt::hstring(payload(kind,chinese,title,body,route,removable,total,repairLabel))};
            n.Group(key);
            if(silent)n.SuppressDisplay(true);
            n.Tag(reconcile?L"processors-reconcile":pressure?L"parallel":kind==Kind::processors?L"processors":recovery?L"recovery":kind==Kind::test?L"test":is_file_choice(kind)?L"file-conflict":is_missing(kind)?L"missing":complete?L"complete":kind==Kind::conflict?L"conflict":kind==Kind::retained?L"retained":L"attention");
            n.Expiration(winrt::clock::now()+std::chrono::minutes(complete?5:pressure?15:60));
            phase=FailureStage::Show;
            manager.Show(n);
            phase=FailureStage::None;
            reported={};
            return true;
        }catch(...){
            failure=winrt::to_hresult();
            if(is_missing(kind))forget_decision();
            if(is_file_choice(kind))forget_conflict();
            if(is_recovery(kind))forget_recovery();
            if(kind==Kind::processors_reconcile)forget_reconcile();
            return false;
        }
    }
};
}
