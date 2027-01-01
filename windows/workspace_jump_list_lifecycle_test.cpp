#include "workspace_jump_list.h"
#include <iostream>
#include <mutex>
#include <condition_variable>

namespace jl = cloudsync::workspace_jump_list;
using cloudsync::jump_list::Result;
static void need(bool ok, char const* what) { if (!ok) throw std::runtime_error(what); }
static void write(std::wstring const& path, wchar_t const* name, std::wstring const& val) {
    workspace_reuse::Key k;
    jl::require(RegCreateKeyExW(HKEY_CURRENT_USER,path.c_str(),0,nullptr,REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE,nullptr,&k.handle,nullptr));
    jl::require(RegSetValueExW(k.handle,name,0,REG_SZ,reinterpret_cast<BYTE const*>(val.c_str()),
        static_cast<DWORD>((val.size()+1)*sizeof(wchar_t))));
}
struct Observer {
    std::mutex mutex; std::condition_variable changed; std::vector<Result> attempts;
    void record(Result const& r) {
        std::lock_guard lock(mutex); attempts.push_back(r); changed.notify_all();
    }
    Result wait(size_t n) {
        std::unique_lock lock(mutex);
        need(changed.wait_for(lock,std::chrono::seconds(12),[&]{return attempts.size()>=n;}),"actual publisher timeout");
        return attempts[n-1];
    }
    size_t count() { std::lock_guard lock(mutex);return attempts.size(); }
};
static void check(Result const& r,size_t count,size_t removed) {
    std::cout<<"actual_commit="<<r.committed<<" hr="<<std::hex<<r.hr<<" category="<<r.category_hr<<std::dec
        <<" workspaces="<<r.workspace_count<<" removed="<<r.removed_count<<" tasks="<<r.task_count<<" shell_slots="<<r.shell_min_slots<<"\n";
    need(r.committed&&SUCCEEDED(r.hr)&&SUCCEEDED(r.category_hr)&&r.workspace_count==count&&
        r.removed_count==removed&&r.task_count==2,"actual list commit");
}
int wmain(int argc,wchar_t** argv) {
    // Executing test-generated links must be inert; verify the real parser
    // contract but never activate any product workspace.
    if(argc>1) return cloudsync::workspace_entry_route::parse(
        std::vector<std::wstring>(argv+1,argv+argc)).kind==cloudsync::workspace_entry_route::Kind::invalid?2:0;
    auto unique=std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64());
    auto app=L"CloudSync.JumpList.LifecycleFixture."+unique;
    auto root=L"Software\\CloudSyncJumpListFixture-"+unique;
    auto alpha=root+L"\\Profiles\\alpha";
    auto beta=root+L"\\Profiles\\beta";
    auto suppression=root+L"\\Suppressed";
    struct Cleanup {
        std::wstring root,app;
        ~Cleanup() {
            RegDeleteTreeW(HKEY_CURRENT_USER,root.c_str());
            if(SUCCEEDED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED))){
                cloudsync::jump_list::detail::ComPtr<ICustomDestinationList> list;
                if(SUCCEEDED(CoCreateInstance(CLSID_DestinationList,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(list.GetAddressOf()))))
                    list->DeleteList(app.c_str());
                CoUninitialize();
            }
        }
    } cleanup{root,app};
    try {
        write(root,L"UiLanguage",L"zh-CN");
        write(root,L"Mode",L"0");
        need(jl::read_snapshot(root,root).workspaces.empty(),"UI-only and mode-only default must not appear");
        write(alpha,L"WorkspaceDisplayNameV1",L"original");
        auto snapshot=jl::read_snapshot(root,root);
        need(snapshot.workspaces.size()==1&&snapshot.workspaces[0].id==L"alpha"&&snapshot.workspaces[0].title==L"original",
            "actual registry one named profile only");
        auto old=snapshot.workspaces[0].generation;
        need(jl::valid_generation(old),"shared generation obtained");
        auto args=jl::workspace_argv(L"alpha",old);
        need(cloudsync::workspace_entry_route::parse(args).generation==old,"actual activation argv contract");
        auto removed=jl::removed_id(cloudsync::jump_list::detail::command_arguments(args));
        need(removed&&removed->first==L"alpha"&&removed->second==old,"generation-bound removed identity");
        need(!jl::removed_id(L"--profile alpha --workspace-entry"),"reject legacy removed args");
        jl::persist_suppressed(suppression,{*removed});
        need(jl::read_suppressed(suppression)==std::set<jl::Identity>{*removed},"durable removal readback");
        wchar_t path[32768]{}; auto sized=GetModuleFileNameW(nullptr,path,static_cast<DWORD>(std::size(path)));
        need(sized>0&&sized<std::size(path),"test executable");
        need(SUCCEEDED(SetCurrentProcessExplicitAppUserModelID(app.c_str())),"fixture AUMID");
        Observer first,second;
        jl::Lifecycle owner,standby;
        owner.start(root,root,path,app,suppression,[&](Result const&r){first.record(r);});
        check(first.wait(1),0,1);
        standby.start(root,root,path,app,suppression,[&](Result const&r){second.record(r);});
        write(beta,L"WorkspaceDisplayNameV1",L"beta");
        check(first.wait(2),1,1);
        write(beta,L"WorkspaceDisplayNameV1",L"renamed");
        check(first.wait(3),1,1);
        auto renamed=jl::read_snapshot(root,root);
        need(renamed.workspaces[1].title==L"renamed","renamed title");
        write(root,L"Root",L"synthetic://workspace");
        check(first.wait(4),2,1);
        write(beta,L"WorkspaceRetirementPendingV1",L"1");
        check(first.wait(5),1,1);
        need(RegDeleteTreeW(HKEY_CURRENT_USER,alpha.c_str())==ERROR_SUCCESS,"delete synthetic alpha");
        check(first.wait(6),1,0);
        write(alpha,L"WorkspaceDisplayNameV1",L"original");
        check(first.wait(7),2,0);
        auto after=jl::read_snapshot(root,root);
        need(after.workspaces[1].id==L"alpha"&&after.workspaces[1].generation!=old,"same name recreated different generation");
        std::this_thread::sleep_for(std::chrono::milliseconds(2300));
        need(first.count()==7&&second.count()==0,"unchanged snapshot and standby must not republish");
        owner.stop();
        check(second.wait(1),2,0);
        standby.stop();
        std::cout<<"PASS startup/create/rename/default qualification/pending/delete/reuse/suppression/no-op/handoff\n";
    }catch(std::exception const& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
    return 0;
}
