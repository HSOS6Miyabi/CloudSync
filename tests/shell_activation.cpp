#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../windows/shell_activation.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using cloudsync::shell_activation::Inbox;
using cloudsync::shell_activation::Outcome;
using cloudsync::shell_activation::Request;
using cloudsync::shell_activation::Status;
struct ChildState { Inbox inbox; HANDLE ack=nullptr, slow=nullptr; std::wstring record; unsigned count=0;
    Inbox::Target target=Inbox::Target::shell;std::wstring generation; };
ChildState* active=nullptr;
constexpr DWORD delay_ms=320;

[[noreturn]] void fail(std::string const& s){throw std::runtime_error(s);}
void require(bool b,std::string const& s){if(!b)fail(s);}
std::string ascii(std::wstring const& s){std::string r;r.reserve(s.size());for(auto c:s){if(c<0||c>127)return {};r.push_back(static_cast<char>(c));}return r;}
std::wstring token(){std::random_device rd;std::mt19937_64 g(rd()^GetTickCount64()^(static_cast<unsigned long long>(GetCurrentProcessId())<<32));constexpr wchar_t h[]=L"0123456789abcdef";std::wstring s(32,L'0');for(auto& c:s)c=h[g()&15];return s;}
std::wstring quote(std::wstring const& s){std::wstring r=L"\"";for(auto c:s){if(c==L'\"')r+=L'\\';r+=c;}return r+L"\"";}

LRESULT CALLBACK window_proc(HWND hwnd,UINT msg,WPARAM wp,LPARAM lp){
    if(active&&msg==WM_COPYDATA){
        auto wire=reinterpret_cast<COPYDATASTRUCT*>(lp);
        if(active->target==Inbox::Target::workspace){
            auto request=Request::decode(wire);
            if(!request||request->op!=cloudsync::shell_activation::workspace_entry||
               request->path!=active->generation)return FALSE;
        }
        auto result=active->inbox.accept(hwnd,wire,active->target);
        // Sleep only after Inbox has copied the marshalled payload and posted its drain.
        if(WaitForSingleObject(active->slow,0)==WAIT_OBJECT_0){ResetEvent(active->slow);Sleep(delay_ms);}
        return result;
    }
    if(active&&msg==cloudsync::shell_activation::drain){
        while(auto r=active->inbox.pop()){
            auto p=ascii(r->path);if(!p.empty()&&p.size()!=r->path.size())return 0;
            std::ofstream out(active->record,std::ios::binary|std::ios::app);if(!out)return 0;
            out<<active->count++<<'|'<<r->op<<'|'<<p<<'\n';out.flush();SetEvent(active->ack);
        }
        return 0;
    }
    if(msg==WM_CLOSE){DestroyWindow(hwnd);return 0;}
    if(msg==WM_DESTROY){PostQuitMessage(0);return 0;}
    return DefWindowProcW(hwnd,msg,wp,lp);
}

std::wstring exe_path(){std::wstring p(32768,L'\0');auto n=GetModuleFileNameW(nullptr,p.data(),static_cast<DWORD>(p.size()));require(n&&n<p.size(),"cannot read executable path");p.resize(n);return p;}
int child(std::wstring const& profile,std::wstring const& title,std::wstring const& ack_name,
          std::wstring const& slow_name,std::wstring const& record,Inbox::Target target=Inbox::Target::shell,
          std::wstring generation={}){
    using namespace cloudsync::shell_activation;
    ChildState s;s.record=record;s.target=target;s.generation=std::move(generation);
    s.ack=OpenEventW(EVENT_MODIFY_STATE,FALSE,ack_name.c_str());s.slow=OpenEventW(EVENT_MODIFY_STATE|SYNCHRONIZE,FALSE,slow_name.c_str());if(!s.ack||!s.slow)return 21;active=&s;
    auto mutexName=L"Local\\CloudSync.EntryFixture."+profile;
    HANDLE owner=CreateMutexW(nullptr,TRUE,mutexName.c_str());if(!owner||GetLastError()==ERROR_ALREADY_EXISTS)return 24;
    Sleep(280);WNDCLASSW wc{};wc.hInstance=GetModuleHandleW(nullptr);wc.lpfnWndProc=window_proc;
    wc.lpszClassName=target==Inbox::Target::workspace?entry_host_class:target==Inbox::Target::chooser?chooser_host_class:host_class;
    if(!RegisterClassW(&wc))return 22;
    HWND h=CreateWindowExW(0,wc.lpszClassName,title.c_str(),WS_POPUP,0,0,0,0,nullptr,nullptr,wc.hInstance,nullptr);if(!h)return 23;
    Ready ready;ready.signal(profile);MSG m{};while(GetMessageW(&m,nullptr,0,0)>0){TranslateMessage(&m);DispatchMessageW(&m);}ready.reset();CloseHandle(s.ack);CloseHandle(s.slow);ReleaseMutex(owner);CloseHandle(owner);active=nullptr;return 0;
}
std::vector<std::string> records(std::filesystem::path const& p){std::ifstream in(p,std::ios::binary);std::vector<std::string> v;std::string s;while(std::getline(in,s))v.push_back(s);return v;}
unsigned long long record_op(std::string const& s){auto i=s.find('|');require(i!=s.npos,"bad record");return std::stoull(s.substr(i+1));}
std::string record_path(std::string const& s){auto i=s.find('|');auto j=s.find('|',i+1);require(j!=s.npos,"bad record path");return s.substr(j+1);}
void refused(HWND host,ULONG_PTR op,void* data,DWORD bytes,std::string const& label){COPYDATASTRUCT w{op,bytes,data};DWORD_PTR reply=99;auto sent=SendMessageTimeoutW(host,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&w),SMTO_BLOCK|SMTO_ABORTIFHUNG|SMTO_ERRORONEXIT,2000,&reply);require(sent!=0,label+" no reply");require(reply==FALSE,label+" was accepted");}
struct ParentCleanup {
    PROCESS_INFORMATION process{};HANDLE ack=nullptr,slow=nullptr;HWND host=nullptr;
    std::filesystem::path dir,record;
    ~ParentCleanup(){
        if(host&&IsWindow(host))PostMessageW(host,WM_CLOSE,0,0);
        if(process.hProcess){if(WaitForSingleObject(process.hProcess,3000)!=WAIT_OBJECT_0){TerminateProcess(process.hProcess,1);WaitForSingleObject(process.hProcess,2000);}CloseHandle(process.hProcess);}
        if(process.hThread)CloseHandle(process.hThread);if(ack)CloseHandle(ack);if(slow)CloseHandle(slow);
        std::error_code ec;if(!record.empty())std::filesystem::remove(record,ec);if(!dir.empty())std::filesystem::remove(dir,ec);
    }
};

int parent(){
    const auto id=token(),profile=L"shell-smoke-"+id,title=L"CloudSync.NotificationHost.smoke."+id;
    const auto ack_name=L"Local\\CloudSync.ShellActivation.Ack."+id,slow_name=L"Local\\CloudSync.ShellActivation.Slow."+id;
    const auto dir=std::filesystem::temp_directory_path()/(L"CloudSync-ShellActivation-"+id);std::filesystem::create_directory(dir);const auto record=dir/L"received.txt";
    ParentCleanup cleanup;cleanup.dir=dir;cleanup.record=record;
    cleanup.ack=CreateEventW(nullptr,TRUE,FALSE,ack_name.c_str());cleanup.slow=CreateEventW(nullptr,TRUE,FALSE,slow_name.c_str());require(cleanup.ack&&cleanup.slow,"cannot create private smoke events");
    const auto exe=exe_path();std::wstring command=quote(exe)+L" --child "+quote(profile)+L" "+quote(title)+L" "+quote(ack_name)+L" "+quote(slow_name)+L" "+quote(record.wstring());
    STARTUPINFOW si{};si.cb=sizeof(si);require(CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&cleanup.process)!=FALSE,"cannot launch same-executable child");
    require(cloudsync::shell_activation::find(title)==nullptr,"random host existed before child startup");
    HWND host=cloudsync::shell_activation::await_start(profile,title);cleanup.host=host;require(host!=nullptr,"startup race signal did not find host");DWORD host_pid=0;require(GetWindowThreadProcessId(host,&host_pid)&&host_pid==cleanup.process.dwProcessId,"startup found a different process");require(cloudsync::shell_activation::same_image(host_pid),"same-executable image check failed");

    size_t count=0;auto send=[&](Request r,std::string const& label){require(r.valid(),label+" is locally invalid");const auto op=r.op;const auto original=r.path;ResetEvent(cleanup.ack);Outcome out=cloudsync::shell_activation::deliver(host,r,2000);require(out.status==Status::Accepted,label+" not accepted");r.path=L"C:\\invalidated-after-copy\\changed.txt";require(WaitForSingleObject(cleanup.ack,3000)==WAIT_OBJECT_0,label+" not drained");auto lines=records(record);require(lines.size()==count+1,label+" duplicated or lost");require(record_op(lines.back())==op,label+" op changed");require(record_path(lines.back())==ascii(original),label+" buffer was not copied");++count;};
    const auto abs=(dir/L"ordinary-file.txt").wstring(),lnk=(dir/L"shell-item.lnk").wstring();using namespace cloudsync::shell_activation;
    send(Request{history,abs},"history absolute path");send(Request{mount,abs},"mount absolute path");send(Request{open,L""},"open empty payload");send(Request{policy,lnk},"absolute .lnk path");send(Request{resolve,abs},"resolve absolute path");
    for(unsigned bit:{cloudsync::shell_decisions::Compression,cloudsync::shell_decisions::Encryption,cloudsync::shell_decisions::Split,cloudsync::shell_decisions::Pack,cloudsync::shell_decisions::Preview}){send(Request{toggle|bit,abs},"toggle without 128");send(Request{toggle|128u|bit,abs},"toggle with 128");}
    require(deliver(host,Request{history,L"relative.txt"}).status==Status::Invalid,"relative path not rejected locally");require(deliver(host,Request{history,L""}).status==Status::Invalid,"empty history path not rejected locally");require(deliver(nullptr,Request{open,L""}).status==Status::NoHost,"missing host reply wrong");
    std::wstring embedded=L"C:\\smoke\\left";embedded.push_back(L'\0');embedded+=L"right";embedded.push_back(L'\0');refused(host,history,embedded.data(),static_cast<DWORD>(embedded.size()*sizeof(wchar_t)),"embedded-NUL path");
    std::wstring big(32770,L'x');big.back()=L'\0';refused(host,history,big.data(),static_cast<DWORD>(big.size()*sizeof(wchar_t)),"oversized path");
    std::wstring normal=L"C:\\smoke\\ordinary.txt";refused(host,0x43534899,normal.data(),static_cast<DWORD>((normal.size()+1)*sizeof(wchar_t)),"unknown command");refused(host,open,normal.data(),static_cast<DWORD>((normal.size()+1)*sizeof(wchar_t)),"open with payload");require(deliver(host,Request{open,abs}).status==Status::Invalid,"invalid open not rejected locally");

    ResetEvent(cleanup.ack);SetEvent(cleanup.slow);Request timeout{history,(dir/L"timeout-no-replay.txt").wstring()};const auto timeout_op=timeout.op;const auto timeout_path=timeout.path;Outcome timed=deliver(host,timeout,50);require(timed.status==Status::Timeout&&timed.error==ERROR_TIMEOUT,"slow reply did not time out");timeout.path=L"C:\\invalidated-after-timeout\\never-resend.txt";require(WaitForSingleObject(cleanup.ack,3000)==WAIT_OBJECT_0,"timed-out request not drained");auto lines=records(record);require(lines.size()==count+1,"timeout caused a replay or lost message");require(record_op(lines.back())==timeout_op&&record_path(lines.back())==ascii(timeout_path),"timed-out owned payload changed");++count;
    require(PostMessageW(host,WM_CLOSE,0,0)!=FALSE,"could not close child host");require(WaitForSingleObject(cleanup.process.hProcess,5000)==WAIT_OBJECT_0,"child did not exit normally");DWORD code=99;require(GetExitCodeProcess(cleanup.process.hProcess,&code)&&code==0,"child returned an error");
    std::cout<<"PASS: isolated cross-process WM_COPYDATA; startup race, "<<count<<" owned deliveries, validation, replies, timeout no-replay\n";return 0;
}
int entry_parent(Inbox::Target target){
    using namespace cloudsync::shell_activation;
    const auto id=token(),generation=token(),profile=L"entry-fixture-"+id,title=L"CloudSync.EntryFixture."+id;
    const auto ack_name=L"Local\\CloudSync.EntryFixture.Ack."+id,slow_name=L"Local\\CloudSync.EntryFixture.Slow."+id;
    const auto dir=std::filesystem::temp_directory_path()/(L"CloudSync-EntryFixture-"+id);require(std::filesystem::create_directory(dir),"private entry fixture folder");
    const auto record=dir/L"received.txt";ParentCleanup cleanup;cleanup.dir=dir;cleanup.record=record;
    cleanup.ack=CreateEventW(nullptr,TRUE,FALSE,ack_name.c_str());cleanup.slow=CreateEventW(nullptr,TRUE,FALSE,slow_name.c_str());require(cleanup.ack&&cleanup.slow,"entry events");
    const auto exe=exe_path();const auto role=target==Inbox::Target::workspace?L"workspace":L"chooser";
    std::wstring command=quote(exe)+L" --child "+quote(profile)+L" "+quote(title)+L" "+quote(ack_name)+L" "+quote(slow_name)+L" "+quote(record.wstring())+L" "+role+L" "+generation;
    STARTUPINFOW si{};si.cb=sizeof(si);
    require(CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&cleanup.process)!=FALSE,"launch private entry host");
    const auto cls=target==Inbox::Target::workspace?entry_host_class:chooser_host_class;
    HWND host=await_start(profile,title,cls);cleanup.host=host;
    require(host!=nullptr&&find(title)==nullptr,"dedicated entry host class");
    DWORD pid=0;require(GetWindowThreadProcessId(host,&pid)&&pid==cleanup.process.dwProcessId,"exact child host");
    const auto mutexName=L"Local\\CloudSync.EntryFixture."+profile;
    HANDLE contender=CreateMutexW(nullptr,TRUE,mutexName.c_str());
    const bool existing=contender&&GetLastError()==ERROR_ALREADY_EXISTS;
    if(contender)CloseHandle(contender);
    require(existing,"single owner mutex won by cold-start host");
    size_t count=0;
    auto send=[&](Request req){
        ResetEvent(cleanup.ack);require(deliver(host,req).accepted(),"entry ack");
        require(WaitForSingleObject(cleanup.ack,3000)==WAIT_OBJECT_0,"entry drained");
        auto rows=records(record);require(rows.size()==++count&&record_op(rows.back())==req.op&&record_path(rows.back())==ascii(req.path),"exact entry receipt");
    };
    if(target==Inbox::Target::workspace){
        auto stale=generation;stale[0]=stale[0]==L'0'?L'1':L'0';
        require(deliver(host,Request{workspace_entry,stale}).status==Status::Refused,"stale same-ID generation not acknowledged");
        require(deliver(host,Request{chooser_create,L""}).status==Status::Refused,"not a chooser host");
        send(Request{workspace_entry,generation});
    }else{
        require(deliver(host,Request{workspace_entry,generation}).status==Status::Refused,"not a workspace host");
        send(Request{chooser_manage,L""});send(Request{chooser_create,L""});
    }
    require(PostMessageW(host,WM_CLOSE,0,0)!=FALSE,"close entry fixture");
    require(WaitForSingleObject(cleanup.process.hProcess,5000)==WAIT_OBJECT_0,"natural entry fixture exit");
    DWORD code=99;require(GetExitCodeProcess(cleanup.process.hProcess,&code)&&code==0,"entry fixture exit code");
    std::cout<<"PASS: isolated "<<ascii(role)<<" one-owner mutex, exact entry host, "<<count<<" acknowledged activation(s)\n";
    return 0;
}
}

int wmain(int argc,wchar_t** argv){try{
    if(argc==7&&std::wstring(argv[1])==L"--child")return child(argv[2],argv[3],argv[4],argv[5],argv[6]);
    if(argc==9&&std::wstring(argv[1])==L"--child")return child(argv[2],argv[3],argv[4],argv[5],argv[6],
        std::wstring(argv[7])==L"workspace"?Inbox::Target::workspace:Inbox::Target::chooser,argv[8]);
    if(argc!=1)fail("unexpected arguments");
    if(parent())return 1;
    if(entry_parent(Inbox::Target::workspace))return 1;
    return entry_parent(Inbox::Target::chooser);
}catch(std::exception const& e){std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}}
