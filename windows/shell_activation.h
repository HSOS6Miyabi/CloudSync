#pragma once
#include <windows.h>
#include <cwchar>
#include <deque>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include "shell_decision_snapshot.h"
#include "workspace_entry_route.h"

namespace cloudsync::shell_activation {
inline constexpr ULONG_PTR history=0x43534831, mount=0x43534832, open=0x43534834,
                           policy=0x43534835, resolve=0x43534836, reconcile=0x43534837,
                           free_space=0x43534838, download_device=0x43534839, always_keep=0x4353483a,
                           exclude_batch=0x4353483b, include_batch=0x4353483c,
                           chooser_manage=0x4353483d, chooser_create=0x4353483e,
                           workspace_entry=0x4353483f,
                           toggle=0x43534a00;
inline constexpr UINT drain=WM_APP+91;
inline constexpr wchar_t host_class[]=L"CloudSync.NotificationHost";
inline constexpr wchar_t chooser_host_class[]=L"CloudSync.WorkspaceChooser.EntryHost";
inline constexpr wchar_t chooser_host_title[]=L"CloudSync.WorkspaceChooser.Entry";
inline constexpr wchar_t chooser_ready_id[]=L"@workspace-chooser";
inline constexpr wchar_t entry_host_class[]=L"CloudSync.Workspace.EntryHost";
inline std::wstring entry_ready_id(std::wstring const& profile){return L"@workspace-entry:"+profile;}
constexpr bool is_chooser(ULONG_PTR op){return op==chooser_manage||op==chooser_create;}
constexpr bool empty_payload(ULONG_PTR op){return op==open||is_chooser(op);}
constexpr bool valid_switch(unsigned code){
    auto bit=code&shell_decisions::AllProcessors;
    return bit&&!(bit&(bit-1))&&(code==bit||code==(128u|bit));
}
constexpr bool is_toggle(ULONG_PTR op){
    return (op&~ULONG_PTR{255})==toggle&&valid_switch(static_cast<unsigned>(op&255));
}
constexpr bool is_hydration(ULONG_PTR op){
    return op==free_space||op==download_device||op==always_keep;
}
constexpr bool is_exclusion_batch(ULONG_PTR op){
    return op==exclude_batch||op==include_batch;
}
constexpr size_t max_wire_bytes=4u*1024u*1024u;
struct Request {
    ULONG_PTR op=0;
    std::wstring path;
    std::vector<std::wstring> paths;
    Request()=default;
    Request(ULONG_PTR o,std::wstring p):op(o),path(std::move(p)){
        if(!path.empty())paths.push_back(path);
    }
    Request(ULONG_PTR o,std::vector<std::wstring> ps):op(o),paths(std::move(ps)){
        if(!paths.empty())path=paths.front();
    }
    std::vector<std::wstring> all_paths() const {
        if(!paths.empty())return paths;
        if(!path.empty())return {path};
        return {};
    }
    static bool valid_path(std::wstring const& p){
        return !p.empty()&&p.size()<32768&&p.find(L'\0')==std::wstring::npos&&
               p.find(L'\n')==std::wstring::npos&&p.find(L'\r')==std::wstring::npos&&
               std::filesystem::path(p).is_absolute();
    }
    bool valid() const {
        if(empty_payload(op))return path.empty()&&paths.empty();
        if(op==workspace_entry)return paths.size()==1&&paths.front()==path&&
            workspace_entry_route::valid_generation(path);
        if(op!=history&&op!=mount&&op!=policy&&op!=resolve&&op!=reconcile&&
           !is_hydration(op)&&!is_exclusion_batch(op)&&!is_toggle(op))return false;
        auto list=all_paths();
        if(list.empty()||list.size()>4096)return false;
        for(auto const& p:list)if(!valid_path(p))return false;
        return true;
    }
    std::wstring encode_wire() const {
        auto list=all_paths();
        if(list.empty())return {};
        if(list.size()==1)return list.front();
        std::wstring out;
        for(size_t i=0;i<list.size();++i){
            if(i)out.push_back(L'\n');
            out+=list[i];
        }
        return out;
    }
    static std::optional<Request> decode(COPYDATASTRUCT const* wire){
        if(!wire)return {};
        if(empty_payload(wire->dwData)){
            if(wire->cbData||wire->lpData)return {};
            return Request{wire->dwData,std::wstring{}};
        }
        if(!wire->lpData||wire->cbData<2*sizeof(wchar_t)||wire->cbData>max_wire_bytes||
           wire->cbData%sizeof(wchar_t))return {};
        const auto n=wire->cbData/sizeof(wchar_t);
        auto data=static_cast<wchar_t const*>(wire->lpData);
        if(wcsnlen_s(data,n)!=n-1)return {};
        std::wstring joined(data,n-1);
        std::vector<std::wstring> list;
        size_t pos=0;
        while(pos<=joined.size()){
            auto nl=joined.find(L'\n',pos);
            if(nl==std::wstring::npos){list.push_back(joined.substr(pos));break;}
            list.push_back(joined.substr(pos,nl-pos));
            pos=nl+1;
        }
        Request request{wire->dwData,std::move(list)};
        if(!request.valid())return {};
        return request;
    }
};

// Do not touch XAML or enter COM during a cross-process synchronous send.
// The sending process can leave as soon as we own and enqueue the request.
class Inbox {
    std::deque<Request> pending;
public:
    enum class Target { shell, chooser, workspace };
    LRESULT accept(HWND host,COPYDATASTRUCT const* wire,Target target=Target::shell) noexcept {
        try{
            if(pending.size()>=32)return FALSE;
            auto request=Request::decode(wire);
            // An otherwise valid command is still wrong for the other host.
            if(!request||
                (is_chooser(request->op)!=(target==Target::chooser))||
                ((request->op==workspace_entry)!=(target==Target::workspace)))return FALSE;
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
inline HWND find(std::wstring const& title,wchar_t const* windowClass=host_class){
    return FindWindowW(windowClass,title.c_str());
}
inline HWND await_start(std::wstring const& profile,std::wstring const& title,wchar_t const* windowClass=host_class){
    if(auto host=find(title,windowClass))return host;
    // A second click can race the first launch between acquiring the instance
    // mutex and creating the tray. Only the transient helper waits.
    HANDLE event=CreateEventW(nullptr,TRUE,FALSE,event_name(profile).c_str());
    if(event){WaitForSingleObject(event,3500);CloseHandle(event);}
    return find(title,windowClass);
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
    std::wstring encoded=request.encode_wire();
    if(!encoded.empty()){
        const auto bytes=(encoded.size()+1)*sizeof(wchar_t);
        if(bytes>max_wire_bytes)return {Status::Invalid};
        wire.cbData=static_cast<DWORD>(bytes);
        wire.lpData=const_cast<wchar_t*>(encoded.c_str());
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
