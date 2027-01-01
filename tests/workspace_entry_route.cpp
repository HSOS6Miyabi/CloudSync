#include <windows.h>
#include <iostream>
#include <stdexcept>
#include "../windows/workspace_entry_route.h"
#include "../windows/shell_activation.h"

namespace route = cloudsync::workspace_entry_route;
namespace wire = cloudsync::shell_activation;
void require(bool p,char const* what){if(!p)throw std::runtime_error(what);}
struct Fixture {
    std::wstring path;
    HKEY root{};
    Fixture(){
        GUID g{};require(SUCCEEDED(CoCreateGuid(&g)),"fixture GUID");
        wchar_t name[40]{};require(StringFromGUID2(g,name,40)>0,"fixture GUID string");
        path=std::wstring(L"Software\\CloudSyncWorkspaceEntryTest-")+name;
        DWORD disposition=0;
        require(RegCreateKeyExW(HKEY_CURRENT_USER,path.c_str(),0,nullptr,REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS,nullptr,&root,&disposition)==ERROR_SUCCESS&&disposition==REG_CREATED_NEW_KEY,"private scratch key");
    }
    ~Fixture(){
        if(root)RegCloseKey(root);
        // Only this invocation's exclusive volatile scratch key can be removed.
        if(!path.empty())RegDeleteTreeW(HKEY_CURRENT_USER,path.c_str());
    }
    std::wstring profile(std::wstring const& id){return path+L"\\"+id;}
    void create(std::wstring const& id){
        route::Key key;DWORD disposition=0;
        require(RegCreateKeyExW(root,id.c_str(),0,nullptr,REG_OPTION_VOLATILE,KEY_ALL_ACCESS,
            nullptr,&key.handle,&disposition)==ERROR_SUCCESS&&disposition==REG_CREATED_NEW_KEY,"fixture profile create");
    }
    void put(std::wstring const& id,wchar_t const* keyName,std::wstring const& value){
        route::Key key;require(RegOpenKeyExW(root,id.c_str(),0,KEY_SET_VALUE,&key.handle)==ERROR_SUCCESS,"fixture profile open");
        require(RegSetValueExW(key.handle,keyName,0,REG_SZ,reinterpret_cast<BYTE const*>(value.c_str()),
            static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)))==ERROR_SUCCESS,"fixture value");
    }
};

int main(){
    try{
        const auto gen=L"0123456789abcdef0123456789abcdef";
        using route::Kind;
        require(route::parse({}).kind==Kind::legacy,"normal entry");
        require(route::parse({L"--profile",L"alpha"}).kind==Kind::legacy,"legacy profile");
        require(route::parse({L"--profile",L"alpha",L"--background"}).kind==Kind::legacy,"background compatibility");
        require(route::parse({L"--workspace-chooser"}).kind==Kind::manage,"manage entry");
        require(route::parse({L"--new-workspace"}).kind==Kind::create,"create entry");
        const auto command=route::parse({L"--profile",L"alpha",L"--workspace-entry",gen});
        require(command.kind==Kind::workspace&&command.id==L"alpha"&&command.generation==gen,"exact entry");
        require(route::parse({L"--profile",L"default",L"--workspace-entry",gen}).kind==Kind::workspace,"default entry syntax");
        for(auto const& args:std::vector<std::vector<std::wstring>>{
            {L"--workspace-entry"},{L"--workspace-entry=alpha"},{L"--new-workspace=alpha"},
            {L"--profile",L"alpha",L"--workspace-entry"},{L"--profile",L"alpha",L"--workspace-entry",L"short"},
            {L"--profile",L"../bad",L"--workspace-entry",gen},{L"--profile",L"Alpha",L"--workspace-entry",gen},
            {L"--profile",L"alpha",L"--workspace-entry",gen,L"--background"},
            {L"--profile",L"alpha",L"--workspace-entry",gen,L"--shell-open"},
            {L"--new-workspace",L"--profile",L"alpha"},{L"--new-workspace",L"--workspace-chooser"},
            {L"--workspace-entry",gen,L"--profile",L"alpha"},
            {L"--profile",L"alpha",L"--workspace-entry",L"0123456789ABCDEF0123456789ABCDEF"}})
            require(route::parse(args).kind==Kind::invalid,"invalid/mixed command must not fall back");

        Fixture f;
        auto p=f.profile(L"alpha");
        require(!route::ensure_generation(p),"missing profile must not be created");
        route::Key missing;
        require(RegOpenKeyExW(HKEY_CURRENT_USER,p.c_str(),0,KEY_READ,&missing.handle)==ERROR_FILE_NOT_FOUND,"missing key still absent");
        f.create(L"alpha");
        auto first=route::ensure_generation(p);
        require(first&&route::valid_generation(*first),"first persisted generation");
        require(route::ensure_generation(p)==first&&route::read_generation(p)==first,"generation remains stable");
        require(route::matches_generation(p,*first,false),"matching persisted generation");
        require(!route::matches_generation(p,L"00000000000000000000000000000000",false),"wrong generation refused");
        f.put(L"alpha",L"WorkspaceRetirementPendingV1",L"malformed");
        require(!route::ensure_generation(p)&&!route::matches_generation(p,*first,false),"pending marker fails closed");
        require(route::read_generation(p)==first,"retired cleanup can read old token");
        require(RegDeleteTreeW(f.root,L"alpha")==ERROR_SUCCESS,"synthetic forced removal");
        require(!route::matches_generation(p,*first,false),"deleted profile refused");
        f.create(L"alpha");
        auto second=route::ensure_generation(p);
        require(second&&*second!=*first&&!route::matches_generation(p,*first,false),"same ID recreation invalidates old link");
        require(route::matches_generation(p,*second,false),"new incarnation valid");
        f.put(L"alpha",route::generation_value,L"corrupt");
        require(!route::ensure_generation(p)&&!route::read_generation(p),"malformed generation never overwritten");
        f.create(L"default");auto d=f.profile(L"default");f.put(L"default",L"UiLanguage",L"zh-CN");
        require(!route::ensure_generation(d,true),"global preferences are not a workspace");
        f.put(L"default",L"Mode",L"3");
        require(!route::ensure_generation(d,true),"global mode without workspace metadata refused");
        f.put(L"default",L"Root",L"X:\\synthetic");
        auto dg=route::ensure_generation(d,true);
        require(dg&&route::matches_generation(d,*dg,true),"configured default entry");
        f.put(L"default",L"WorkspaceRetiredV1",L"1");
        require(!route::matches_generation(d,*dg,true),"retired default refused");

        wire::Request activation{wire::workspace_entry,std::wstring(gen)};
        require(activation.valid()&&activation.encode_wire()==gen,"generation payload");
        require(!wire::Request{wire::workspace_entry,L"C:\\path"}.valid(),"path not generation");
        require(!wire::Request{wire::workspace_entry,std::vector<std::wstring>{gen,gen}}.valid(),"batch not generation");
        require(wire::Request{wire::chooser_create,L""}.valid()&&wire::Request{wire::chooser_manage,L""}.valid(),"distinct chooser tasks");
        require(!wire::Request{wire::chooser_create,gen}.valid(),"chooser payload refused");
        std::wstring payload(gen);
        COPYDATASTRUCT data{wire::workspace_entry,static_cast<DWORD>((payload.size()+1)*sizeof(wchar_t)),payload.data()};
        auto decoded=wire::Request::decode(&data);
        require(decoded&&decoded->op==wire::workspace_entry&&decoded->path==gen,"wire decode");
        wire::Inbox mailbox;
        require(!mailbox.accept(nullptr,&data),"ordinary shell mailbox refuses workspace entry");
        require(!mailbox.accept(nullptr,&data,wire::Inbox::Target::chooser),"chooser mailbox refuses profile entry");
        COPYDATASTRUCT chooser{wire::chooser_create,0,nullptr};
        require(!mailbox.accept(nullptr,&chooser,wire::Inbox::Target::workspace),"profile mailbox refuses chooser create");
        std::cout<<"PASS: exact CLI route, actual private volatile HKCU generation lifecycle, stale same-ID shortcut, retired/default/invalid rejection, separate binary entry payloads\n";
        return 0;
    }catch(std::exception const& e){std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
}
