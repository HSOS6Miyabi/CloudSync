#pragma once
#include <windows.h>
#include <cwchar>
#include <deque>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include "shell_decision_snapshot.h"

namespace cloudsync::shell_activation {
inline constexpr ULONG_PTR history=0x43534831, mount=0x43534832, open=0x43534834,
                           policy=0x43534835, resolve=0x43534836, reconcile=0x43534837, toggle=0x43534a00;
inline constexpr UINT drain=WM_APP+91;
inline constexpr wchar_t host_class[]=L"CloudSync.NotificationHost";
constexpr bool valid_switch(unsigned code){
    auto bit=code&shell_decisions::AllProcessors;
    return bit&&!(bit&(bit-1))&&(code==bit||code==(128u|bit));
}
constexpr bool is_toggle(ULONG_PTR op){
    return (op&~ULONG_PTR{255})==toggle&&valid_switch(static_cast<unsigned>(op&255));
}
struct Request {
    ULONG_PTR op=0;
    std::wstring path;
    bool valid() const {
        if(op==open)return path.empty();
        if(op!=history&&op!=mount&&op!=policy&&op!=resolve&&op!=reconcile&&!is_toggle(op))return false;
        return !path.empty()&&path.size()<32768&&path.find(L'\0')==std::wstring::npos&&
               std::filesystem::path(path).is_absolute();
    }
    static std::optional<Request> decode(COPYDATASTRUCT const* wire){
        if(!wire)return {};
        if(wire->dwData==open){
            if(wire->cbData||wire->lpData)return {};
            return Request{open,{}};
        }
        if(!wire->lpData||wire->cbData<2*sizeof(wchar_t)||wire->cbData>65536||
           wire->cbData%sizeof(wchar_t))return {};
        const auto n=wire->cbData/sizeof(wchar_t);
        auto data=static_cast<wchar_t const*>(wire->lpData);
        if(wcsnlen_s(data,n)!=n-1)return {};
        Request request{wire->dwData,std::wstring(data,n-1)};
        if(!request.valid())return {};
        return request;
    }
};

// Do not touch XAML or enter COM during a cross-process synchronous send.
// The sending process can leave as soon as we own and enqueue the request.
class Inbox {
    std::deque<Request> pending;
public:
    LRESULT accept(HWND host,COPYDATASTRUCT const* wire) noexcept {
        try{
            if(pending.size()>=32)return FALSE;
            auto request=Request::decode(wire);
            if(!request)return FALSE;
            pending.push_back(std::move(*request));
            if(!PostMessageW(host,drain,0,0)){pending.pop_back();return FALSE;}
            return TRUE;
        }catch(...){return FALSE;}
    }
    std::optional<Request> pop(){
        if(pending.empty())return {};
        auto next=std::move(pending.front());
        pending.pop_front();
        return next;
    }
};
enum class Status { Accepted, Invalid, NoHost, Refused, Denied, Timeout, DifferentInstallation, Failed };
struct Outcome{
    Status status;
    DWORD error=0;
    bool accepted()const{return status==Status::Accepted;}
};
inline std::wstring event_name(std::wstring const& profile){
    return L"Local\\CloudSync.Desktop.ShellReady.v1."+profile;
}
struct Ready {
    HANDLE event=nullptr;
    Ready()=default;
    Ready(Ready const&)=delete;
    ~Ready(){reset();}
    void reset()noexcept{
        if(event){ResetEvent(event);CloseHandle(event);event=nullptr;}
    }
    void signal(std::wstring const& profile){
        reset();
        event=CreateEventW(nullptr,TRUE,FALSE,event_name(profile).c_str());
        if(event)SetEvent(event);
    }
};
inline HWND find(std::wstring const& title){
    return FindWindowW(host_class,title.c_str());
}
inline HWND await_start(std::wstring const& profile,std::wstring const& title){
    if(auto host=find(title))return host;
    // A second click can race the first launch between acquiring the instance
    // mutex and creating the tray. Only the transient helper waits.
    HANDLE event=CreateEventW(nullptr,TRUE,FALSE,event_name(profile).c_str());
    if(event){WaitForSingleObject(event,3500);CloseHandle(event);}
    return find(title);
}
inline bool same_image(DWORD pid){
    if(pid==GetCurrentProcessId())return true;
    std::wstring a(32768,L'\0'),b(32768,L'\0');
    auto other=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if(!other)return false;
    DWORD n=static_cast<DWORD>(a.size()),m=static_cast<DWORD>(b.size());
    const bool ok=QueryFullProcessImageNameW(other,0,a.data(),&n)&&
                  QueryFullProcessImageNameW(GetCurrentProcess(),0,b.data(),&m);
    const DWORD error=ok?ERROR_SUCCESS:GetLastError();
    CloseHandle(other);
    const bool match=ok&&n==m&&CompareStringOrdinal(a.data(),n,b.data(),m,TRUE)==CSTR_EQUAL;
    SetLastError(error);
    return match;
}
inline Outcome deliver(HWND host,Request const& request,UINT timeout=5000){
    if(!request.valid())return {Status::Invalid};
    if(!host)return {Status::NoHost};
    DWORD pid=0;
    if(!GetWindowThreadProcessId(host,&pid)||!pid)return {Status::NoHost};
    SetLastError(ERROR_SUCCESS);
    if(!same_image(pid)){
        auto error=GetLastError();
        return {error==ERROR_ACCESS_DENIED?Status::Denied:Status::DifferentInstallation,error};
    }
    AllowSetForegroundWindow(pid);
    COPYDATASTRUCT wire{request.op,0,nullptr};
    if(!request.path.empty()){
        wire.cbData=static_cast<DWORD>((request.path.size()+1)*sizeof(wchar_t));
        wire.lpData=const_cast<wchar_t*>(request.path.c_str());
    }
    DWORD_PTR reply=0;
    SetLastError(ERROR_SUCCESS);
    const auto sent=SendMessageTimeoutW(host,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&wire),
        SMTO_BLOCK|SMTO_ABORTIFHUNG|SMTO_ERRORONEXIT,timeout,&reply);
    if(sent)return {reply==TRUE?Status::Accepted:Status::Refused};
    const auto error=GetLastError();
    if(error==ERROR_ACCESS_DENIED)return {Status::Denied,error};
    if(error==ERROR_TIMEOUT)return {Status::Timeout,error};
    return {Status::Failed,error};
}
}
