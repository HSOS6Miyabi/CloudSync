#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <wrl/client.h>
#include <chrono>
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <iostream>
#include <string>
#include <vector>
#include "shell_decision_snapshot.h"
#include "shell_mount_target.h"

using Microsoft::WRL::ComPtr;
namespace fs=std::filesystem;
void check(HRESULT hr){if(FAILED(hr))throw std::runtime_error("COM operation failed: "+std::to_string(hr));}
void require(bool v,const char* m){if(!v)throw std::runtime_error(m);}
void set(HKEY k,const wchar_t* n,std::wstring const& v){if(RegSetValueExW(k,n,0,REG_SZ,reinterpret_cast<const BYTE*>(v.c_str()),static_cast<DWORD>((v.size()+1)*sizeof(wchar_t)))!=ERROR_SUCCESS)throw std::runtime_error("registry write failed");}
ComPtr<IShellItemArray> items(fs::path const& p){
    ComPtr<IShellItem> item;check(SHCreateItemFromParsingName(p.c_str(),nullptr,IID_PPV_ARGS(&item)));
    ComPtr<IShellItemArray> array;check(SHCreateShellItemArrayFromShellItem(item.Get(),IID_PPV_ARGS(&array)));return array;
}
ComPtr<IShellItemArray> mixed_items(IShellItemArray* a,IShellItemArray* b){
    ComPtr<IShellItem> first,second;
    check(a->GetItemAt(0,&first));check(b->GetItemAt(0,&second));
    struct ItemId{PIDLIST_ABSOLUTE id{};~ItemId(){CoTaskMemFree(id);}} x,y;
    check(SHGetIDListFromObject(first.Get(),&x.id));
    check(SHGetIDListFromObject(second.Get(),&y.id));
    PCIDLIST_ABSOLUTE ids[]={x.id,y.id};
    ComPtr<IShellItemArray> array;
    check(SHCreateShellItemArrayFromIDLists(2,ids,&array));
    return array;
}
void write_mount_state(fs::path const& directory,std::wstring const& mountpoint){
    std::error_code ec;fs::create_directories(directory,ec);
    std::wstring json=L"{\"version\":1,\"mounts\":[";
    if(!mountpoint.empty()){
        std::wstring escaped;for(wchar_t c:mountpoint){if(c==L'\\')escaped+=L"\\\\";else if(c==L'"')escaped+=L"\\\"";else escaped.push_back(c);}
        json+=L"{\"mountpoint\":\""+escaped+L"\",\"state\":\"mounted\",\"network_mode\":true,\"drive_type\":4,\"cache_mode\":\"auto\"}";
    }
    json+=L"],\"stale\":[]}";
    std::ofstream narrow(directory/L"state.json",std::ios::binary|std::ios::trunc);
    std::string ascii;for(wchar_t c:json)ascii.push_back(static_cast<char>(c));
    narrow<<ascii;
}
bool missing_path(DWORD error){return error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND;}
bool fixture_path_type(fs::path const& path,bool directory){
    auto attributes=GetFileAttributesW(path.c_str());
    if(attributes==INVALID_FILE_ATTRIBUTES)return missing_path(GetLastError());
    return !(attributes&FILE_ATTRIBUTE_REPARSE_POINT)&&((attributes&FILE_ATTRIBUTE_DIRECTORY)!=0)==directory;
}
bool remove_fixture_path(fs::path const& path,bool directory){
    if(!fixture_path_type(path,directory))return false;
    std::error_code ec;fs::remove(path,ec);return !ec;
}
void verify_shell_kind(IShellItemArray* items,bool directory){
    require(items!=nullptr,"missing Shell item array for kind assertion");
    SFGAOF attrs=0;check(items->GetAttributes(SIATTRIBFLAGS_AND,SFGAO_FOLDER,&attrs));
    require(((attrs&SFGAO_FOLDER)!=0)==directory,"Shell item folder attribute differs from fixture kind");
}
struct NamedEventLease{
    HANDLE value{};
    explicit NamedEventLease(std::wstring const& name){
        value=CreateEventW(nullptr,TRUE,FALSE,name.c_str());
        require(value!=nullptr,"could not create isolated named-event fixture");
        if(GetLastError()==ERROR_ALREADY_EXISTS){CloseHandle(value);value=nullptr;throw std::runtime_error("named-event fixture collided with an existing event");}
    }
    NamedEventLease(NamedEventLease const&)=delete;
    NamedEventLease& operator=(NamedEventLease const&)=delete;
    ~NamedEventLease(){close();}
    void close(){if(value){CloseHandle(value);value=nullptr;}}
};
std::wstring mount_hint_live_event_name(std::wstring path){
    for(auto& c:path){if(c==L'/')c=L'\\';if(c>=L'A'&&c<=L'Z')c=static_cast<wchar_t>(c+32);}
    uint64_t hash=14695981039346656037ull;
    for(wchar_t c:path)hash=(hash^static_cast<uint64_t>(c))*1099511628211ull;
    return L"Local\\CloudSync.LiveMount.v1."+std::to_wstring(hash);
}
std::wstring mount_hint_volume_event_name(std::wstring const& path){
    require(path.size()>=2&&path[1]==L':',"mount hint fixture path must have a drive letter");
    const auto drive=path[0]>=L'A'&&path[0]<=L'Z'?static_cast<wchar_t>(path[0]+32):path[0];
    return std::wstring(L"Local\\CloudSync.MountVolume.v1.")+drive;
}
constexpr CLSID titleIds[]={
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x41}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x42}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x43}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x44}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x45}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x46}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x47}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x48}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x49}}
};
constexpr CLSID processorIds[]={
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x4a}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x4b}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x4c}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x4d}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x4e}}
};
const wchar_t* expectedTitles[]={
    L"Exclude from synchronization",L"Remove manual sync exclusion",L"File version history",
    L"Mount as CloudSync drive",L"Unmount CloudSync drive",L"Open CloudSync",L"Pin CloudSync to Quick Access",
    L"Preprocessor policy…",L"Resolve sync conflict / pending…"
};
const wchar_t* expectedTitlesZh[]={L"排除同步",L"移除手工同步排除",L"文件版本历史",L"挂载为 CloudSync 驱动器",L"卸载 CloudSync 驱动器",L"打开 CloudSync",L"将 CloudSync 固定到快速访问",L"透明预处理策略…",L"解决同步冲突 / 待处理项…"};
void verify_title(IExplorerCommand* command,IShellItemArray* selection,unsigned i){
    require(command&&i<9,"title action index invalid");
    PWSTR title=nullptr;check(command->GetTitle(selection,&title));
    const bool chinese=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
    const std::wstring expectedTitle=(chinese?expectedTitlesZh:expectedTitles)[i];
    const std::wstring observedTitle=title?std::wstring(title):std::wstring();
    const bool exactTitle=title&&observedTitle==expectedTitle;
    if(!exactTitle){
        // Fixed command titles only: render UTF-16 units in ASCII so
        // CI console encoding cannot hide an encoding mismatch.
        auto units=[](const char* label,std::wstring const& value){
            std::cerr<<' '<<label<<"_length="<<value.size()<<' '<<label<<"_units=";
            for(size_t n=0;n<value.size()&&n<64;++n)
                std::cerr<<' '<<std::hex<<static_cast<unsigned>(value[n])<<std::dec;
            if(value.size()>64)std::cerr<<" (truncated)";
        };
        std::cerr<<"incorrect command title action_index="<<i<<" locale="<<(chinese?"zh":"en")
                 <<" title_present="<<(title?1:0);
        units("expected",expectedTitle);units("observed",observedTitle);std::cerr<<'\n';
    }
    CoTaskMemFree(title);require(exactTitle,"incorrect command title");
}
void verify_toggle_title(IExplorerCommand* command,IShellItemArray* selection,bool enabled){
    PWSTR title=nullptr;check(command->GetTitle(selection,&title));
    require(title!=nullptr,"processor toggle title missing");
    const std::wstring value(title);CoTaskMemFree(title);
    const bool chinese=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
    const std::wstring_view on=chinese?L"启用":L"Turn on";
    const std::wstring_view off=chinese?L"关闭":L"Turn off";
    require(value.find(enabled?off:on)!=std::wstring::npos,"processor toggle title does not describe its current state");
}
std::wstring encode_item_hints(std::vector<std::pair<wchar_t,std::wstring>> const& values){
    using namespace cloudsync::shell_decisions;
    std::vector<std::pair<uint64_t,wchar_t>> sorted;
    sorted.reserve(values.size());
    for(auto const& [state,path]:values)sorted.emplace_back(hash(fold(path)),state);
    std::sort(sorted.begin(),sorted.end());
    for(size_t i=1;i<sorted.size();++i)require(sorted[i-1].first<sorted[i].first,"hint fixture contains duplicate or colliding path hashes");
    std::wostringstream wire;
    for(auto const& [key,state]:sorted)
        wire<<state<<std::hex<<std::nouppercase<<std::setw(16)<<std::setfill(L'0')<<key;
    return wire.str();
}
void verify_item_hint_cache(cloudsync::shell_decisions::Publisher& publisher,
                            std::wstring const& profile,std::wstring const& root){
    using namespace cloudsync::shell_decisions;
    Scope scope;scope.epoch=L"v10-hints-a";scope.defaultInclude=true;
    scope.available=AllProcessors;scope.patterns={L"**/*.cache"};
    require(publisher.publish(profile,root,{}, {},scope),"could not publish scanner hint fixture");
    const std::wstring inScope=L"folder/explicit.cache",excluded=L"folder/excluded.cache";
    const std::wstring outside=L"folder/outside.cache",fallback=L"folder/fallback.cache";
    const std::wstring visible=L"folder/visible.bin";
    auto wire=encode_item_hints({{L'i',inScope},{L'e',excluded},{L'o',outside}});
    require(wire.size()==51&&publisher.accept_items(scope.epoch,wire),"sorted scanner hint batch was rejected");
    Reader reader;
    auto in=reader.get(profile,root,inScope),ex=reader.get(profile,root,excluded),out=reader.get(profile,root,outside);
    require(in.observed==InScope&&in.included,"explicit i hint did not bypass a stale glob exclusion");
    require(ex.observed==Excluded&&!ex.included,"e hint did not exclude a non-glob path");
    require(out.observed==Outside&&!out.included,"o hint did not block an outside path");
    require(reader.get(profile,root,fallback).observed==Unknown&&!reader.get(profile,root,fallback).included,
        "unscanned path did not fall back to the local exclusion rules");
    require(reader.get(profile,root,visible).observed==Unknown&&reader.get(profile,root,visible).included,
        "unscanned in-scope path did not use workspace selection rules");
    const auto revisionBeforeMalformed=reader.get(profile,root,visible);
    require(!publisher.accept_items(L"stale-epoch",encode_item_hints({{L'e',visible}})),
        "stale scanner epoch was accepted");
    require(!publisher.accept_items(scope.epoch,L"e000000000000000z"),"malformed scanner hash was accepted");
    auto malformedOrder=encode_item_hints({{L'i',L"folder/order-a.bin"},{L'e',L"folder/order-b.bin"}});
    std::reverse(malformedOrder.begin(),malformedOrder.begin()+17);
    require(!publisher.accept_items(scope.epoch,malformedOrder),"out-of-order scanner results were accepted");
    auto stillVisible=reader.get(profile,root,visible);
    require(revisionBeforeMalformed.included&&stillVisible.observed==Unknown&&stillVisible.included,
        "rejected epoch or malformed scanner data changed the active selection");
    scope.epoch=L"v10-hints-b";scope.patterns.clear();
    require(publisher.publish(profile,root,{}, {},scope),"could not publish changed scanner scope");
    auto cleared=reader.get(profile,root,excluded);
    require(cleared.observed==Unknown&&cleared.included,"scope change did not clear old scanner hints");
    scope.epoch=L"v10-prefix";scope.patterns.clear();
    require(publisher.publish(profile,root,{}, {L"folder"},scope),"could not publish prefix-exclusion fixture");
    require(publisher.accept_items(scope.epoch,encode_item_hints({{L'i',inScope}})),"could not publish explicit include hint under excluded parent");
    auto underExcludedParent=reader.get(profile,root,inScope);
    require(underExcludedParent.observed==InScope&&!underExcludedParent.included,
        "an explicit i hint incorrectly bypassed a parent exclusion");

    Scope benchmark;benchmark.epoch=L"v10-benchmark";benchmark.defaultInclude=true;benchmark.available=AllProcessors;
    for(unsigned i=0;i<64;++i)benchmark.patterns.push_back(L"deep/**/never-match-"+std::to_wstring(i)+L"/*.cache");
    require(publisher.publish(profile,root,{}, {},benchmark),"could not publish multi-menu benchmark rules");
    std::vector<std::wstring> paths={L"folder/cache-a.bin",L"folder/cache-b.bin",L"folder/cache-c.bin",L"folder/cache-d.bin"};
    constexpr int iterations=10000;
    auto runQueries=[&](const char* name){
        auto start=std::chrono::steady_clock::now();
        for(int i=0;i<iterations;++i){auto const& path=paths[static_cast<size_t>(i)%paths.size()];auto state=reader.get(profile,root,path);require(state.present&&state.included,"multi-menu hint benchmark state changed");}
        const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
        std::cout<<"Explorer multi-menu "<<name<<" benchmark: "<<iterations<<" queries across "<<paths.size()<<" in-scope paths in "<<elapsed<<" us ("<<static_cast<double>(elapsed)/iterations<<" us/query)\n";
        return elapsed;
    };
    const auto ruleFallbackUs=runQueries("rule fallback");
    std::vector<std::pair<wchar_t,std::wstring>> batch;for(auto const& path:paths)batch.emplace_back(L'i',path);
    require(publisher.accept_items(benchmark.epoch,encode_item_hints(batch)),"could not accept multi-menu cache batch");
    const auto hintedUs=runQueries("pre-scanned cache");
    std::cout<<"Explorer multi-menu cache delta: "<<ruleFallbackUs-hintedUs<<" us (positive means hinted path was faster)\n";
}
int titles_only(const wchar_t* dllPath){
    // GetTitle deliberately ignores selection. This focused check uses the
    // same class IDs, literal expectations and exact comparison as full CI,
    // without any synthetic profile, filesystem fixture or registry writes.
    check(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED));
    HMODULE dll=nullptr;int result=0;
    try{
        dll=LoadLibraryW(dllPath);require(dll!=nullptr,"shell DLL could not load");
        using GetFactory=HRESULT(__stdcall*)(REFCLSID,REFIID,void**);
        auto factory=reinterpret_cast<GetFactory>(GetProcAddress(dll,"DllGetClassObject"));require(factory!=nullptr,"missing COM entry point");
        for(unsigned i=0;i<9;++i){
            ComPtr<IClassFactory> f;check(factory(titleIds[i],IID_PPV_ARGS(&f)));
            ComPtr<IExplorerCommand> command;check(f->CreateInstance(nullptr,IID_PPV_ARGS(&command)));
            verify_title(command.Get(),nullptr,i);
        }
        std::cout<<"PASS: exact Explorer command titles (9), no profile or registry fixture\n";
    }catch(std::exception const& e){std::cerr<<e.what()<<"\n";result=1;}
    if(dll)FreeLibrary(dll);CoUninitialize();return result;
}
// A private copy of this test executable is the only Desktop beside the test DLL.
// Compare CRT-parsed arguments in the child, including spaces in the .lnk name.
constexpr wchar_t captureEnv[]=L"CLOUDSYNC_TEST_SHELL_CAPTURE";
constexpr wchar_t expectedEnv[]=L"CLOUDSYNC_TEST_SHELL_EXPECTED";
std::wstring command_fields(std::vector<std::wstring> const& args){
    std::wstring result;
    for(auto const& arg:args)result+=std::to_wstring(arg.size())+L":"+arg;
    return result;
}
int capture_desktop(wchar_t const* name,int argc,wchar_t** argv){
    wchar_t expected[32768]{};
    auto n=GetEnvironmentVariableW(expectedEnv,expected,32768);
    if(!n||n>=32768||command_fields(std::vector<std::wstring>(argv+1,argv+argc))!=expected)return 10;
    auto ready=OpenEventW(EVENT_MODIFY_STATE,FALSE,name);
    if(!ready)return 11;
    auto ok=SetEvent(ready);CloseHandle(ready);
    return ok?0:12;
}
int invoke_only(wchar_t const* source);
int wmain(int argc,wchar_t** argv){
    wchar_t captureName[128]{};
    auto length=GetEnvironmentVariableW(captureEnv,captureName,128);
    if(length)return length<128?capture_desktop(captureName,argc,argv):2;
    if(argc==3&&std::wstring(argv[2])==L"--invoke-only")return invoke_only(argv[1]);
    const bool processorOnly=argc==3&&std::wstring(argv[2])==L"--processor-policy-only";
    const bool titlesOnly=argc==3&&std::wstring(argv[2])==L"--titles-only";
    if(argc!=2&&!processorOnly&&!titlesOnly)return 2;
    if(titlesOnly)return titles_only(argv[1]);
    check(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED));
    GUID guid{};wchar_t nonce[39]{};
    if(FAILED(CoCreateGuid(&guid))||StringFromGUID2(guid,nonce,39)!=39){CoUninitialize();return 1;}
    const std::wstring id(nonce+1,36);
    auto root=fs::temp_directory_path()/(L"cloudsync-shell-test-"+id);
    auto stateDir=root/L"mount-state";
    auto key=L"Software\\CloudSync\\Desktop\\Profiles\\shell-test-"+id;
    auto managedKey=L"Software\\CloudSync\\Desktop\\Profiles\\shell-managed-"+id;
    HKEY registry=nullptr,managedRegistry=nullptr;HMODULE dll=nullptr;int result=0;
    bool ownRoot=false,ownKey=false,ownManagedKey=false;
    try{
        // Neither a reused PID nor a pre-existing fixture is ownership.
        require(GetFileAttributesW(root.c_str())==INVALID_FILE_ATTRIBUTES&&missing_path(GetLastError()),"fixture directory already exists or cannot be inspected");
        require(CreateDirectoryW(root.c_str(),nullptr)!=FALSE,"fixture directory could not be created exclusively");
        ownRoot=true;
        fs::create_directories(root/L"workspace"/L"folder");
        std::ofstream(root/L"workspace"/L"file.txt")<<"payload";
        std::ofstream(root/L"workspace"/L"folder"/L"nested.txt")<<"nested";
        fs::create_directories(root/L"managed-workspace"/L"subfolder");
        std::ofstream(root/L"managed-workspace"/L"managed-file.txt")<<"managed";
        std::ofstream(root/L"outside.txt")<<"outside";
        HKEY prior=nullptr;
        const auto priorStatus=RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ,&prior);
        if(prior)RegCloseKey(prior);
        require(priorStatus==ERROR_FILE_NOT_FOUND||priorStatus==ERROR_PATH_NOT_FOUND,"fixture profile already exists or cannot be inspected");
        HKEY priorManaged=nullptr;
        const auto priorManagedStatus=RegOpenKeyExW(HKEY_CURRENT_USER,managedKey.c_str(),0,KEY_READ,&priorManaged);
        if(priorManaged)RegCloseKey(priorManaged);
        require(priorManagedStatus==ERROR_FILE_NOT_FOUND||priorManagedStatus==ERROR_PATH_NOT_FOUND,"managed fixture profile already exists or cannot be inspected");
        DWORD disposition=0;
        require(RegCreateKeyExW(HKEY_CURRENT_USER,key.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&registry,&disposition)==ERROR_SUCCESS,"profile registry creation failed");
        require(disposition==REG_CREATED_NEW_KEY,"fixture profile was not newly created");
        ownKey=true;
        DWORD managedDisposition=0;
        require(RegCreateKeyExW(HKEY_CURRENT_USER,managedKey.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&managedRegistry,&managedDisposition)==ERROR_SUCCESS,"managed profile registry creation failed");
        require(managedDisposition==REG_CREATED_NEW_KEY,"managed fixture profile was not newly created");
        ownManagedKey=true;
        const auto canonicalRoot=fs::canonical(root/L"workspace");
        const auto canonicalOutside=fs::canonical(root/L"outside.txt");
        const auto canonicalManagedRoot=fs::canonical(root/L"managed-workspace");
        std::wstring escapedManaged;
        for(wchar_t c:canonicalManagedRoot.wstring()){if(c==L'\\')escapedManaged+=L"\\\\";else if(c==L'"')escapedManaged+=L"\\\"";else escapedManaged.push_back(c);}
        set(managedRegistry,L"ManagedLocalManualV1",L"{\"schema\":1,\"mode\":\"managed_local_manual_v1\",\"workspace\":\""+escapedManaged+L"\"}");
        set(registry,L"ShellRoot",canonicalRoot.wstring());set(registry,L"Mode",L"2");
        require(SetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",stateDir.c_str())!=FALSE,"fixture mount-state override failed");
        std::wcout<<L"Synthetic workspace root: "<<canonicalRoot.wstring()<<L"\n";
        dll=LoadLibraryW(argv[1]);require(dll!=nullptr,"shell DLL could not load");
        using GetFactory=HRESULT(__stdcall*)(REFCLSID,REFIID,void**);
        using CanUnload=HRESULT(__stdcall*)();
        auto factory=reinterpret_cast<GetFactory>(GetProcAddress(dll,"DllGetClassObject"));require(factory!=nullptr,"missing COM entry point");
        auto canUnload=reinterpret_cast<CanUnload>(GetProcAddress(dll,"DllCanUnloadNow"));require(canUnload!=nullptr,"missing DllCanUnloadNow");
        constexpr CLSID rootMenuId={0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x40}};
        auto const& ids=titleIds;
        const std::wstring testProfile=L"shell-test-"+id;
        auto file=items(canonicalRoot/L"file.txt"),folder=items(canonicalRoot/L"folder"),nested=items(canonicalRoot/L"folder"/L"nested.txt"),rootFolder=items(canonicalRoot),outside=items(canonicalOutside);
        auto managedFile=items(canonicalManagedRoot/L"managed-file.txt"),managedFolder=items(canonicalManagedRoot/L"subfolder"),managedRootFolder=items(canonicalManagedRoot);
        verify_shell_kind(file.Get(),false);verify_shell_kind(folder.Get(),true);verify_shell_kind(nested.Get(),false);verify_shell_kind(rootFolder.Get(),true);
        auto mixed=mixed_items(folder.Get(),file.Get());
        require(cloudsync_shell_mount::directory_now(canonicalRoot.wstring())&&
                !cloudsync_shell_mount::directory_now((canonicalRoot/L"file.txt").wstring())&&
                !cloudsync_shell_mount::directory_now((canonicalRoot/L"missing").wstring()),"mount execution must verify a live directory");
        require(cloudsync_shell_mount::in_workspace((canonicalRoot/L"folder").wstring(),canonicalRoot.wstring())&&
                !cloudsync_shell_mount::in_workspace(canonicalRoot.wstring()+L"-other",canonicalRoot.wstring())&&
                !cloudsync_shell_mount::in_workspace((canonicalRoot/L".."/L"other").wstring(),canonicalRoot.wstring()),
                "mount execution must not escape the workspace");
        verify_shell_kind(outside.Get(),false);verify_shell_kind(managedFile.Get(),false);verify_shell_kind(managedFolder.Get(),true);verify_shell_kind(managedRootFolder.Get(),true);
        ComPtr<IShellItem> selected;check(file->GetItemAt(0,&selected));
        PWSTR selectedPath=nullptr;check(selected->GetDisplayName(SIGDN_FILESYSPATH,&selectedPath));
        std::wcout<<L"Shell selection: "<<selectedPath<<L"\n";CoTaskMemFree(selectedPath);

        auto expectState=[](ComPtr<IExplorerCommand>& cmd,IShellItemArray* target,EXPCMDSTATE expected,const char* message){
            EXPCMDSTATE state=ECS_ENABLED;
            require(cmd->GetState(target,FALSE,&state)==E_PENDING&&state==ECS_HIDDEN,"fast command query must defer without enabling a verb");
            require(cmd->GetState(target,FALSE,nullptr)==E_POINTER,"fast command query must validate its output pointer");
            check(cmd->GetState(target,TRUE,&state));
            if(state!=expected)throw std::runtime_error(message);
        };
        auto expectMenuState=[](ComPtr<IExplorerCommand>& cmd,IShellItemArray* target,EXPCMDSTATE expected,const char* message){
            EXPCMDSTATE fast=ECS_HIDDEN,slow=ECS_ENABLED;
            check(cmd->GetState(target,FALSE,&fast));check(cmd->GetState(target,TRUE,&slow));
            require(fast==slow&&slow==expected,message);
        };
        auto expectSubState=[](ComPtr<IExplorerCommand>& cmd,IShellItemArray* target,EXPCMDSTATE expected,const char* message){
            EXPCMDSTATE fast=ECS_ENABLED,slow=ECS_HIDDEN;
            require(cmd->GetState(target,FALSE,&fast)==S_OK,"submenu state query must be synchronous");
            check(cmd->GetState(target,TRUE,&slow));
            require(fast==slow&&slow==expected,message);
        };
        cloudsync::shell_decisions::Publisher decisionPublisher;
        cloudsync::shell_decisions::Publisher managedDecisionPublisher;
        cloudsync::shell_decisions::Scope managedScope;
        require(managedDecisionPublisher.publish(L"shell-managed-"+id,canonicalManagedRoot.wstring(),{}, {},managedScope),"could not publish the managed-workspace policy fixture");
        verify_item_hint_cache(decisionPublisher,testProfile,canonicalRoot.wstring());
        if(processorOnly){
            cloudsync::shell_decisions::Scope scope;
            scope.defaultInclude=false;
            scope.roots={{L"folder",true}};
            scope.available=cloudsync::shell_decisions::AllProcessors;
            scope.defaults=cloudsync::shell_decisions::Compression;
            scope.processors.push_back({L"folder/nested.txt",
                cloudsync::shell_decisions::Compression|cloudsync::shell_decisions::Preview,
                cloudsync::shell_decisions::Preview});
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not publish the test-owned processor scope");
            ComPtr<IClassFactory> rootFactory,leafFactory;
            check(factory(rootMenuId,IID_PPV_ARGS(&rootFactory)));check(factory(ids[7],IID_PPV_ARGS(&leafFactory)));
            ComPtr<IExplorerCommand> rootCmd,leaf;check(rootFactory->CreateInstance(nullptr,IID_PPV_ARGS(&rootCmd)));check(leafFactory->CreateInstance(nullptr,IID_PPV_ARGS(&leaf)));
            for(auto target:{managedFile.Get(),managedFolder.Get(),managedRootFolder.Get(),folder.Get()}){
                EXPCMDSTATE state=ECS_HIDDEN;check(rootCmd->GetState(target,FALSE,&state));require(state==ECS_ENABLED,"new policy context root not visible on fast path");
                expectState(leaf,target,ECS_ENABLED,"policy leaf missing");
            }
            for(auto target:{file.Get(),rootFolder.Get(),outside.Get()})expectState(leaf,target,ECS_HIDDEN,"policy leaf visible outside configured processor scope");
            PWSTR icon=nullptr;check(leaf->GetIcon(file.Get(),&icon));require(icon!=nullptr,"missing policy icon");std::wstring loc(icon);CoTaskMemFree(icon);
            auto comma=loc.rfind(L',');require(comma!=std::wstring::npos&&(loc.substr(comma)==L",-208"||loc.substr(comma)==L",-218"),"wrong policy icon");
            HICON largeIcon=nullptr,smallIcon=nullptr;auto count=ExtractIconExW(loc.substr(0,comma).c_str(),std::stoi(loc.substr(comma+1)),&largeIcon,&smallIcon,1);
            bool readable=count>=1&&largeIcon&&smallIcon;if(largeIcon)DestroyIcon(largeIcon);if(smallIcon)DestroyIcon(smallIcon);require(readable,"policy icon missing in Desktop resource module");
            ComPtr<IEnumExplorerCommand> enumerator;check(rootCmd->EnumSubCommands(&enumerator));
            std::vector<ComPtr<IExplorerCommand>> children;
            for(;;){ComPtr<IExplorerCommand> cmd;ULONG fetched=0;auto hr=enumerator->Next(1,&cmd,&fetched);if(hr==S_FALSE||!fetched)break;check(hr);children.push_back(cmd);}
            require(children.size()==21,"policy menu must contain 21 ordered entries");
            GUID policyId{};check(children[7]->GetCanonicalName(&policyId));require(policyId==ids[7],"policy leaf order changed");
            constexpr unsigned expectedProcIdx[4]={0,1,3,4};
            for(unsigned i=0;i<4;++i){GUID got{};check(children[8+i]->GetCanonicalName(&got));require(got==processorIds[expectedProcIdx[i]],"processor leaf canonical ID/order mismatch");}
            for(auto const& child:children){GUID got{};check(child->GetCanonicalName(&got));require(got!=processorIds[2],"per-item Split toggle must not appear in Explorer submenu");}
            GUID openId{};check(children[13]->GetCanonicalName(&openId));require(openId==ids[5],"Open CloudSync leaf must remain after reconcile");
            for(unsigned i=0;i<4;++i){
                expectMenuState(children[8+i],file.Get(),ECS_HIDDEN,"processor toggle visible outside included root");
                expectMenuState(children[8+i],folder.Get(),ECS_ENABLED,"available processor toggle hidden inside configured root");
                expectMenuState(children[8+i],nested.Get(),ECS_ENABLED,"available processor toggle hidden on scoped exception item");
                verify_toggle_title(children[8+i].Get(),folder.Get(),i==0);
                verify_toggle_title(children[8+i].Get(),nested.Get(),i==3);
            }
            verify_toggle_title(children[8].Get(),nested.Get(),false);
            scope.epoch=L"v10-menu-e";scope.patterns.clear();
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not publish non-glob exclusion hint scope");
            require(decisionPublisher.accept_items(scope.epoch,encode_item_hints({{L'e',L"folder/nested.txt"}})),"could not accept explicit exclusion hint");
            expectMenuState(children[7],nested.Get(),ECS_HIDDEN,"explicit e hint left processor policy visible");
            for(unsigned i=0;i<4;++i)expectMenuState(children[8+i],nested.Get(),ECS_HIDDEN,"explicit e hint left a processor toggle visible");
            scope.epoch=L"v10-menu-manual";
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {L"folder/nested.txt"},scope),"could not publish manual exclusion processor fixture");
            expectMenuState(children[7],nested.Get(),ECS_HIDDEN,"processor policy visible for manually excluded item");
            expectMenuState(children[2],nested.Get(),ECS_HIDDEN,"manual exclusion showed a second action besides undo");
            expectMenuState(children[3],nested.Get(),ECS_ENABLED,"manual exclusion did not show its undo action");
            for(unsigned i=0;i<4;++i)expectMenuState(children[8+i],nested.Get(),ECS_HIDDEN,"processor toggle visible for manually excluded item");
            scope.epoch=L"v10-menu-o";
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not publish outside hint scope");
            require(decisionPublisher.accept_items(scope.epoch,encode_item_hints({{L'o',L"folder/nested.txt"}})),"could not accept explicit outside hint");
            expectMenuState(children[7],nested.Get(),ECS_HIDDEN,"o hint left processor policy visible");
            expectMenuState(children[3],nested.Get(),ECS_HIDDEN,"o hint incorrectly offered an undo");
            for(unsigned i=0;i<4;++i)expectMenuState(children[8+i],nested.Get(),ECS_HIDDEN,"o hint left a processor toggle visible");
            scope.epoch=L"v10-menu-i";scope.patterns={L"**/nested.txt"};
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not publish explicit include hint scope");
            require(decisionPublisher.accept_items(scope.epoch,encode_item_hints({{L'i',L"folder/nested.txt"}})),"could not accept explicit include hint");
            expectMenuState(children[7],nested.Get(),ECS_ENABLED,"i hint did not keep policy visible despite stale glob match");
            for(unsigned i=0;i<4;++i)expectMenuState(children[8+i],nested.Get(),ECS_ENABLED,"i hint did not keep processor toggles visible despite stale glob match");
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{L"folder/nested.txt"}, {},scope),"could not publish live conflict-state change");
            expectMenuState(children[0],nested.Get(),ECS_ENABLED,"conflict change was not visible immediately through the open enumerator");
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not clear live conflict-state change");
            expectMenuState(children[0],nested.Get(),ECS_HIDDEN,"cleared conflict remained visible in the open enumerator");
            for(unsigned repeat=0;repeat<8;++repeat)
                expectMenuState(children[8],nested.Get(),ECS_ENABLED,"stable enumerator query changed without a snapshot revision");
            scope.epoch=L"v10-menu-manual-existing";scope.patterns.clear();
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {L"folder/nested.txt"},scope),"could not publish manual exclusion processor fixture");
            expectMenuState(children[7],nested.Get(),ECS_HIDDEN,"processor policy visible for manually excluded item");
            expectMenuState(children[3],nested.Get(),ECS_ENABLED,"manual exclusion undo action was hidden");
            for(unsigned i=0;i<4;++i)expectMenuState(children[8+i],nested.Get(),ECS_HIDDEN,"processor toggle visible for manually excluded item");
            scope.epoch=L"v10-menu-wildcard";
            scope.patterns={L"**/ne*.txt"};
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not publish recursive exclusion");
            expectMenuState(children[7],nested.Get(),ECS_HIDDEN,"processor policy visible for wildcard-excluded item");
            for(unsigned i=0;i<4;++i)expectMenuState(children[8+i],nested.Get(),ECS_HIDDEN,"processor toggle visible for wildcard-excluded item");
            auto included=[&](std::wstring const& relative){
                return cloudsync::shell_decisions::query(testProfile,canonicalRoot.wstring(),relative).included;
            };
            require(!included(L"folder/subfolder/deep/nested.txt")&&included(L"folder/one.txt"),"directory wildcard crossed a component boundary");
            scope.patterns={L"folder/**/n?st*.txt"};
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not publish inner recursive exclusion");
            require(!included(L"folder/nested.txt")&&!included(L"folder/abc/nested.txt")&&included(L"folder/abc/chosen.txt"),"directory wildcard lost zero-level or nested match");
            scope.patterns.clear();
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},scope),"could not restore processor fixture scope");
            std::cout<<"PASS: processor scope / four per-item toggles (Split global-only) / stateful titles / menu order / excluded-item hiding\n";
        }else{
        // 1. Verify root cascading secondary-menu command ({...7a40}).
        {
            ComPtr<IClassFactory> rf;check(factory(rootMenuId,IID_PPV_ARGS(&rf)));
            ComPtr<IExplorerCommand> rootCmd;check(rf->CreateInstance(nullptr,IID_PPV_ARGS(&rootCmd)));
            require(canUnload()==S_FALSE,"DllCanUnloadNow must report S_FALSE while root command is alive");
            PWSTR rTitle=nullptr;check(rootCmd->GetTitle(file.Get(),&rTitle));
            require(rTitle&&std::wstring(rTitle)==L"CloudSync","root cascading menu title must be CloudSync");
            CoTaskMemFree(rTitle);
            GUID canon{};check(rootCmd->GetCanonicalName(&canon));
            require(canon==rootMenuId,"root canonical GUID mismatch");
            EXPCMDFLAGS flags=ECF_DEFAULT;check(rootCmd->GetFlags(&flags));
            require((flags&ECF_HASSUBCOMMANDS)!=0,"root menu must advertise ECF_HASSUBCOMMANDS");
            require(rootCmd->Invoke(file.Get(),nullptr)==E_NOTIMPL,"root menu container must not directly invoke");
            PWSTR rTip=nullptr;require(rootCmd->GetToolTip(file.Get(),&rTip)==E_NOTIMPL&&rTip==nullptr,"root menu should not return a tooltip");
            require(rootCmd->GetIcon(file.Get(),nullptr)==E_POINTER,"root icon query must validate pointer");
            PWSTR rIcon=nullptr;check(rootCmd->GetIcon(file.Get(),&rIcon));
            require(rIcon!=nullptr,"missing root menu icon");
            std::wstring rLoc(rIcon);CoTaskMemFree(rIcon);
            auto rComma=rLoc.rfind(L',');
            require(rComma!=std::wstring::npos&&fs::path(rLoc.substr(0,rComma)).is_absolute()&&rLoc.substr(rComma)==L",-101","root menu icon must reference CloudSyncDesktop.exe,-101");
            HICON rLarge=nullptr,rSmall=nullptr;
            auto rCount=ExtractIconExW(rLoc.substr(0,rComma).c_str(),-101,&rLarge,&rSmall,1);
            bool rReadable=rCount>=1&&rLarge&&rSmall;
            if(rLarge)DestroyIcon(rLarge);if(rSmall)DestroyIcon(rSmall);
            require(rReadable,"root menu icon resource -101 cannot be loaded");

            // Fast synchronous evaluation (fOkToBeSlow == FALSE) for local drives:
            // Non-CloudSync directories return S_OK + ECS_HIDDEN immediately without E_PENDING worker dispatch!
            write_mount_state(stateDir,L"");
            EXPCMDSTATE fastState=ECS_ENABLED;
            require(rootCmd->GetState(outside.Get(),FALSE,nullptr)==E_POINTER,"root GetState must validate output pointer");
            require(rootCmd->GetState(nullptr,FALSE,&fastState)==S_OK&&fastState==ECS_HIDDEN,"null selection must hide root menu synchronously");
            check(rootCmd->GetState(outside.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"eligible outside local target must expose CloudSync menu for link actions");
            check(rootCmd->GetState(file.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace file must enable root menu synchronously on fast pass");
            check(rootCmd->GetState(folder.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace folder must enable root menu synchronously on fast pass");
            check(rootCmd->GetState(rootFolder.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace root must enable root menu synchronously on fast pass");

            // Live RegNotifyChangeKeyValue cache invalidation proof:
            // rootCmd intentionally stays visible on eligible outside link targets,
            // so assert invalidation on workspace-scoped Open CloudSync (subCmds[14]).
            ComPtr<IEnumExplorerCommand> cacheEnum;
            check(rootCmd->EnumSubCommands(&cacheEnum));
            std::vector<ComPtr<IExplorerCommand>> cacheSubs;
            for(;;){ComPtr<IExplorerCommand> c;ULONG got=0;if(cacheEnum->Next(1,&c,&got)!=S_OK||!got)break;cacheSubs.push_back(c);}
            require(cacheSubs.size()==21,"cache probe requires 21 subcommands");
            set(registry,L"ShellRoot",(canonicalRoot/L"nonexistent-subdir").wstring());
            check(cacheSubs[13]->GetState(file.Get(),FALSE,&fastState));
            require(fastState==ECS_HIDDEN,"workspace cache did not invalidate immediately after ShellRoot change");
            set(registry,L"ShellRoot",canonicalRoot.wstring());
            check(cacheSubs[13]->GetState(file.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace cache did not observe restored ShellRoot immediately");

            // EnumSubCommands verification (Next, Skip, Reset, Clone, and enabled counts):
            ComPtr<IEnumExplorerCommand> enumerator;
            check(rootCmd->EnumSubCommands(&enumerator));
            std::vector<ComPtr<IExplorerCommand>> subCmds;
            while(true){
                ComPtr<IExplorerCommand> sub;ULONG fetched=0;
                auto hr=enumerator->Next(1,&sub,&fetched);
                if(hr==S_FALSE||fetched==0)break;
                check(hr);
                subCmds.push_back(sub);
            }
            require(subCmds.size()==21,"root menu must enumerate all 21 subcommands");
            // Verify IObjectWithSite parity support on both root menu and submenu children.
            {
                ComPtr<IObjectWithSite> rootSite,childSite;
                check(rootCmd.As(&rootSite));
                check(subCmds[0].As(&childSite));
            }
            // Verify every non-separator verb has a UNIQUE icon ID and ZERO reuse of sync/status badge IDs (221..260).
            {
                std::set<int> usedIconIds;
                auto checkUniqueIcon=[&](IExplorerCommand* c,IShellItemArray* target,const char* label){
                    EXPCMDFLAGS fl=ECF_DEFAULT;check(c->GetFlags(&fl));
                    if(fl&ECF_ISSEPARATOR)return;
                    PWSTR ic=nullptr;check(c->GetIcon(target,&ic));require(ic!=nullptr,label);
                    std::wstring loc(ic);CoTaskMemFree(ic);
                    auto pos=loc.rfind(L',');require(pos!=std::wstring::npos&&loc.size()>pos+2&&loc[pos+1]==L'-',"icon location must reference resource ID");
                    int id=std::stoi(loc.substr(pos+2));
                    require(id<221||id>260,"context menu verb icon must NOT reuse sync/status/processor badge IDs (221..260)");
                    require(usedIconIds.insert(id).second,"duplicate icon resource ID detected across CloudSync context menu verbs");
                    HICON lg=nullptr,sm=nullptr;
                    auto n=ExtractIconExW(loc.substr(0,pos).c_str(),-id,&lg,&sm,1);
                    bool ok=n>=1&&lg&&sm;if(lg)DestroyIcon(lg);if(sm)DestroyIcon(sm);
                    require(ok,"context menu verb icon resource could not be extracted from Desktop module");
                };
                checkUniqueIcon(rootCmd.Get(),file.Get(),"root icon missing");
                for(size_t idx=0;idx<subCmds.size();++idx){
                    if(idx==19)continue;
                    checkUniqueIcon(subCmds[idx].Get(),file.Get(),"subcommand icon missing");
                }
                checkUniqueIcon(subCmds[19].Get(),folder.Get(),"junction icon missing");
                checkUniqueIcon(subCmds[19].Get(),file.Get(),"hardlink icon missing");
                require(usedIconIds.size()==21,"expected 21 unique icon IDs (root + 18 verbs + junction + hardlink)");
            }
            // Verify Directory Junction / 目录联结 terminology on entity link verb.
            {
                const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
                auto checkLinkTitle=[&](IShellItemArray* target,wchar_t const* expected,char const* msg){
                    PWSTR t=nullptr;check(subCmds[19]->GetTitle(target,&t));
                    const bool ok=t&&std::wstring(t)==expected;
                    CoTaskMemFree(t);
                    require(ok,msg);
                };
                checkLinkTitle(folder.Get(),zh?L"创建目录联结":L"Create Directory Junction","folder link title must use 目录联结 / Directory Junction");
                checkLinkTitle(mixed.Get(),zh?L"创建目录联结 / 硬链接":L"Create Directory Junction / Hard Link","mixed link title must use 目录联结 / Directory Junction");
                checkLinkTitle(file.Get(),zh?L"创建硬链接":L"Create hard link","file link title mismatch");
            }
            // Multi-select root menu visibility (files, folders, mixed in/out of workspace).
            {
                auto mixedInOut=mixed_items(file.Get(),outside.Get());
                EXPCMDSTATE ms=ECS_HIDDEN;
                check(rootCmd->GetState(mixed.Get(),FALSE,&ms));require(ms==ECS_ENABLED,"mixed folder+file selection must show CloudSync root menu");
                check(rootCmd->GetState(mixedInOut.Get(),FALSE,&ms));require(ms==ECS_ENABLED,"mixed workspace+outside selection must show CloudSync root menu");
            }
            expectSubState(subCmds[4],file.Get(),ECS_HIDDEN,"cascade mount exposed on file");
            expectSubState(subCmds[4],mixed.Get(),ECS_ENABLED,"cascade mount union must expose Mount on mixed folder+file selection");
            expectSubState(subCmds[4],nullptr,ECS_HIDDEN,"cascade mount exposed on unknown selection");
            expectSubState(subCmds[4],folder.Get(),ECS_ENABLED,"cascade mount missing on workspace directory");
            expectSubState(subCmds[1],mixed.Get(),ECS_ENABLED,"mixed union must expose History");
            expectSubState(subCmds[6],mixed.Get(),ECS_ENABLED,"mixed union must expose Pin");
            expectSubState(subCmds[14],mixed.Get(),ECS_ENABLED,"hydration separator must be visible in workspace");
            for(unsigned h:{15u,16u,17u})expectSubState(subCmds[h],mixed.Get(),ECS_ENABLED,"hydration verb must be visible for workspace multi-select");
            expectSubState(subCmds[18],file.Get(),ECS_ENABLED,"link separator must be visible in workspace");
            expectSubState(subCmds[18],outside.Get(),ECS_HIDDEN,"link separator must be hidden outside workspace");
            decisionPublisher.clear();
            expectSubState(subCmds[0],file.Get(),ECS_HIDDEN,"conflict item must be hidden without snapshot evidence");
            expectSubState(subCmds[2],file.Get(),ECS_HIDDEN,"Exclude must be hidden without snapshot evidence");
            expectSubState(subCmds[3],file.Get(),ECS_HIDDEN,"Include must be hidden without snapshot evidence");
            expectSubState(subCmds[7],file.Get(),ECS_HIDDEN,"processor policy must be hidden without snapshot on ordinary file");
            expectSubState(subCmds[7],folder.Get(),ECS_HIDDEN,"processor policy must be hidden without snapshot on ordinary directory");
            expectSubState(subCmds[7],rootFolder.Get(),ECS_HIDDEN,"processor policy must be hidden without snapshot on workspace root");
            for(unsigned i=8;i<12;++i)expectSubState(subCmds[i],folder.Get(),ECS_HIDDEN,"processor toggle must be hidden without available scope");
            const auto hintPath=canonicalOutside.wstring();
            auto volumeEvent=std::make_unique<NamedEventLease>(mount_hint_volume_event_name(hintPath));
            check(rootCmd->GetState(outside.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"eligible outside link target must expose CloudSync menu");
            auto liveEvent=std::make_unique<NamedEventLease>(mount_hint_live_event_name(hintPath));
            check(rootCmd->GetState(outside.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"CLI live-mount events did not expose the top-level menu on the fast path");
            check(rootCmd->GetState(outside.Get(),TRUE,&fastState));
            require(fastState==ECS_ENABLED,"CLI live-mount events did not expose the top-level menu on the slow path");
            expectSubState(subCmds[4],outside.Get(),ECS_HIDDEN,"mounted CLI path must hide Mount in the cascade");
            expectSubState(subCmds[5],outside.Get(),ECS_ENABLED,"mounted CLI path must expose Unmount in the cascade");
            expectSubState(subCmds[13],outside.Get(),ECS_ENABLED,"mounted CLI path must expose Open CloudSync in the cascade");
            volumeEvent->close();
            expectSubState(subCmds[5],outside.Get(),ECS_HIDDEN,"closing the CLI volume event must revoke Unmount");
            volumeEvent=std::make_unique<NamedEventLease>(mount_hint_volume_event_name(hintPath));
            check(rootCmd->GetState(outside.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"restoring both CLI hint events must restore top-level visibility");
            constexpr int hintIterations=10000;
            auto hintT0=std::chrono::steady_clock::now();
            for(int iter=0;iter<hintIterations;++iter){
                EXPCMDSTATE state=ECS_HIDDEN;
                if(rootCmd->GetState(outside.Get(),FALSE,&state)!=S_OK||state!=ECS_ENABLED)
                    throw std::runtime_error("CLI live-mount event fast-path benchmark iteration failed");
            }
            auto hintElapsedUs=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-hintT0).count();
            std::cout<<"CLI mount-hint fast-path benchmark: "<<hintIterations<<" queries in "<<hintElapsedUs<<" us ("<<static_cast<double>(hintElapsedUs)/hintIterations<<" us/query)\n";
            liveEvent->close();
            expectSubState(subCmds[5],outside.Get(),ECS_HIDDEN,"closing the CLI live-mount event did not revoke Unmount");
            expectSubState(subCmds[13],outside.Get(),ECS_HIDDEN,"closing the CLI live-mount event did not revoke Open CloudSync");
            volumeEvent->close();
            liveEvent.reset();volumeEvent.reset();
            cloudsync::shell_decisions::Scope baselineScope;
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},baselineScope),"could not publish baseline test decision scope");
            check(enumerator->Reset());
            require(enumerator->Skip(5)==S_OK,"Skip(5) failed");
            ComPtr<IEnumExplorerCommand> cloned;
            check(enumerator->Clone(&cloned));
            ComPtr<IExplorerCommand> tail[16];ULONG tailFetched=0;
            require(cloned->Next(16,&tail[0],&tailFetched)==S_OK&&tailFetched==16,"cloned enumerator must yield remaining 16 items");
            for(ULONG k=0;k<tailFetched;++k)tail[k].Reset();

            auto countEnabled=[&](IShellItemArray* target){
                unsigned enabled=0;
                for(auto& sub:subCmds){
                    EXPCMDSTATE fastSt=ECS_HIDDEN,slowSt=ECS_HIDDEN;
                    require(sub->GetState(target,FALSE,&fastSt)==S_OK,"submenu child must answer synchronously during WM_INITMENUPOPUP");
                    check(sub->GetState(target,TRUE,&slowSt));
                    require(fastSt==slowSt,"submenu child fast and slow state must match");
                    if(fastSt==ECS_ENABLED)++enabled;
                }
                return enabled;
            };
            require(countEnabled(outside.Get())==2,"outside workspace must expose only the two link verbs");
            require(countEnabled(managedFile.Get())==4,"managed file must enable policy, link separator, and link verbs");
            require(countEnabled(managedFolder.Get())==4,"managed folder must enable policy, link separator, and link verbs");
            require(countEnabled(managedRootFolder.Get())==4,"managed root must enable policy, link separator, and link verbs");
            require(countEnabled(file.Get())==11,"workspace file in Mode 2 should enable expected 11 entries");
            require(countEnabled(folder.Get())==12,"workspace folder should enable expected 12 entries");
            { unsigned cnt=countEnabled(rootFolder.Get()); if(cnt!=11){ std::cerr<<"rootFolder enabled count="<<cnt<<" indices:"; for(size_t k=0;k<subCmds.size();++k){EXPCMDSTATE st=ECS_HIDDEN;subCmds[k]->GetState(rootFolder.Get(),TRUE,&st);if(st==ECS_ENABLED)std::cerr<<" "<<k;} std::cerr<<"\n"; } require(cnt==11,"workspace root should enable expected 11 entries"); }
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {L"folder"}),"could not publish union exclusion fixture");
            auto unionExcl=mixed_items(file.Get(),folder.Get());
            expectSubState(subCmds[2],unionExcl.Get(),ECS_ENABLED,"union must show Exclude when at least one item is included");
            expectSubState(subCmds[3],unionExcl.Get(),ECS_ENABLED,"union must show Include when at least one item is manually excluded");
            require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {},baselineScope),"could not restore baseline scope");

            // Benchmark 10,000 non-CloudSync synchronous fast-path queries:
            constexpr int iterations=10000;
            auto t0=std::chrono::steady_clock::now();
            for(int iter=0;iter<iterations;++iter){
                EXPCMDSTATE st=ECS_ENABLED;
                if(rootCmd->GetState(outside.Get(),FALSE,&st)!=S_OK||st!=ECS_ENABLED){
                    throw std::runtime_error("fast-path benchmark iteration failed");
                }
            }
            auto elapsedUs=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-t0).count();
            double avgUs=static_cast<double>(elapsedUs)/iterations;
            std::cout<<"Non-CloudSync fast-path benchmark: "<<iterations<<" queries in "<<elapsedUs<<" us ("<<avgUs<<" us/query)\n";
        }
        require(canUnload()==S_OK,"DllCanUnloadNow must return S_OK after releasing root menu objects");

        // 2. Existing 7 individual leaf commands keep their exact behaviour & CLSID compatibility.
        ComPtr<IExplorerCommand> commands[9];
        for(unsigned i=0;i<9;++i){
            ComPtr<IClassFactory> f;check(factory(ids[i],IID_PPV_ARGS(&f)));
            check(f->CreateInstance(nullptr,IID_PPV_ARGS(&commands[i])));
            verify_title(commands[i].Get(),file.Get(),i);
            require(commands[i]->GetIcon(file.Get(),nullptr)==E_POINTER,"icon query must validate its output pointer");
            PWSTR tip=nullptr;
            auto tipResult=commands[i]->GetToolTip(file.Get(),&tip);
            if(i==2){
                check(tipResult);
                require(tip&&std::wstring(tip)==(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?L"查看历史版本并另存为副本":L"View previous versions and save a separate copy"),"history must explain that it saves a separate copy");
                CoTaskMemFree(tip);
            }else if(i==8){
                check(tipResult);
                require(tip&&std::wstring(tip)==(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?L"检查并处理所选文件或工作区的同步冲突与待确认记录":L"Inspect and resolve sync conflicts or pending items for selected items or workspace"),"conflict command tooltip must describe the inspection scope");
                CoTaskMemFree(tip);
            }else require(tipResult==E_NOTIMPL&&tip==nullptr,"unrelated command unexpectedly returned a tooltip");
            PWSTR icon=nullptr;check(commands[i]->GetIcon(file.Get(),&icon));require(icon!=nullptr,"missing command icon");std::wstring location(icon);CoTaskMemFree(icon);auto comma=location.rfind(L',');require(comma!=std::wstring::npos&&fs::path(location.substr(0,comma)).is_absolute(),"icon location must use an absolute module path");
            if(i==8){require(location.substr(comma)==L",-271"||location.substr(comma)==L",-281","conflict command must use its dedicated Fluent 2 verb icon");int cid=std::stoi(location.substr(comma+2));HICON largeIcon=nullptr,smallIcon=nullptr;auto count=ExtractIconExW(location.substr(0,comma).c_str(),-cid,&largeIcon,&smallIcon,1);auto readable=count>=1&&largeIcon&&smallIcon;if(largeIcon)DestroyIcon(largeIcon);if(smallIcon)DestroyIcon(smallIcon);require(readable,"conflict command icon resource cannot be loaded");}
            else{require(location.substr(comma)==L",-"+std::to_wstring(201+i)||location.substr(comma)==L",-"+std::to_wstring(211+i),"wrong themed command icon resource ID");for(int base:{201,211}){HICON largeIcon=nullptr,smallIcon=nullptr;auto count=ExtractIconExW(location.substr(0,comma).c_str(),-static_cast<int>(base+i),&largeIcon,&smallIcon,1);auto readable=count>=1&&largeIcon&&smallIcon;if(largeIcon)DestroyIcon(largeIcon);if(smallIcon)DestroyIcon(smallIcon);require(readable,"themed command icon resource cannot be loaded");}}
        }
        for(unsigned i=0;i<3;++i){
            const auto expectedFile=i==1?ECS_HIDDEN:ECS_ENABLED;
            expectState(commands[i],file.Get(),expectedFile,"exclude/include/history visibility incorrect for workspace file");
            expectState(commands[i],folder.Get(),i==1||i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect folder command visibility");
            expectState(commands[i],outside.Get(),ECS_HIDDEN,"command visible outside workspace");
            set(registry,L"Mode",L"0");
            expectState(commands[i],file.Get(),i==2?ECS_HIDDEN:expectedFile,"incorrect native command visibility");set(registry,L"Mode",L"3");expectState(commands[i],file.Get(),expectedFile,"WPS exclusion/history command visibility incorrect");expectState(commands[i],folder.Get(),i==1||i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect WPS folder command visibility");expectState(commands[i],outside.Get(),ECS_HIDDEN,"WPS command visible outside workspace");
            set(registry,L"Mode",L"2");
        }
        write_mount_state(stateDir,L"");
        expectSubState(commands[3],file.Get(),ECS_HIDDEN,"Mount was visible on an ordinary workspace file");
        expectSubState(commands[3],mixed.Get(),ECS_ENABLED,"Mount union must expose Mount on mixed folder+file selection");
        expectSubState(commands[3],nullptr,ECS_HIDDEN,"Mount was visible on an unknown selection");
        require(commands[3]->Invoke(file.Get(),nullptr)==E_ACCESSDENIED,"file must not launch Mount");
        expectSubState(commands[3],folder.Get(),ECS_ENABLED,"Mount was not enabled for a workspace folder");
        expectSubState(commands[3],rootFolder.Get(),ECS_ENABLED,"Mount was not enabled for the workspace root");
        expectState(commands[4],file.Get(),ECS_HIDDEN,"Unmount was visible without an active Cloud drive mount");
        expectState(commands[5],file.Get(),ECS_ENABLED,"Open CloudSync was not enabled for a workspace file");
        expectState(commands[5],outside.Get(),ECS_HIDDEN,"Open CloudSync was visible outside a workspace");
        expectState(commands[6],folder.Get(),ECS_ENABLED,"Pin to Quick Access was not enabled for a workspace folder");
        expectState(commands[6],file.Get(),ECS_HIDDEN,"Pin to Quick Access was visible for a file");
        expectSubState(commands[3],outside.Get(),ECS_HIDDEN,"Mount was visible outside workspace");
        for(unsigned i=4;i<7;++i)expectState(commands[i],outside.Get(),ECS_HIDDEN,"Cloud drive command visible outside workspace");
        write_mount_state(stateDir,canonicalRoot.wstring());
        expectState(commands[4],file.Get(),ECS_HIDDEN,"mount state alone must not trigger menu file I/O");
        NamedEventLease mountedVolume(mount_hint_volume_event_name(canonicalRoot.wstring()));
        NamedEventLease mountedRoot(mount_hint_live_event_name(canonicalRoot.wstring()));
        expectState(commands[4],file.Get(),ECS_ENABLED,"Unmount was not enabled for a file inside a Cloud drive");
        expectState(commands[4],folder.Get(),ECS_ENABLED,"Unmount was not enabled for a folder inside a Cloud drive");
        expectState(commands[4],rootFolder.Get(),ECS_ENABLED,"Unmount was not enabled for the Cloud drive root");
        expectState(commands[4],outside.Get(),ECS_HIDDEN,"Unmount was visible outside the active Cloud drive");
        expectSubState(commands[3],folder.Get(),ECS_HIDDEN,"Mount was visible inside an already mounted Cloud drive");
        mountedRoot.close();mountedVolume.close();
        expectState(commands[5],folder.Get(),ECS_ENABLED,"Open CloudSync was not enabled inside a Cloud drive");
        expectState(commands[6],folder.Get(),ECS_ENABLED,"Pin was not enabled for a folder inside a Cloud drive");
        std::error_code ec;fs::remove(stateDir/L"state.json",ec);
        expectState(commands[4],file.Get(),ECS_HIDDEN,"Unmount was visible without mount state");
        expectSubState(commands[3],file.Get(),ECS_HIDDEN,"Mount was visible on a file without mount state");
        expectSubState(commands[3],folder.Get(),ECS_ENABLED,"Mount was not enabled on a folder without mount state");
        // Preprocessor policy verb (7a48) is enabled for ordinary and managed workspaces, and hidden outside.
        expectState(commands[7],file.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for an ordinary workspace file");
        expectState(commands[7],folder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for an ordinary workspace folder");
        expectState(commands[7],rootFolder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for the ordinary workspace root");
        expectState(commands[7],outside.Get(),ECS_HIDDEN,"Preprocessor policy was visible outside workspaces");
        expectState(commands[7],managedFile.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for a managed workspace file");
        expectState(commands[7],managedFolder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for a managed workspace subfolder");
        expectState(commands[7],managedRootFolder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for a managed workspace root");
        expectState(commands[8],file.Get(),ECS_HIDDEN,"conflict command must be hidden without current conflict evidence");
        expectState(commands[8],folder.Get(),ECS_HIDDEN,"conflict command must be hidden without current conflict evidence on a directory");
        expectState(commands[8],rootFolder.Get(),ECS_HIDDEN,"conflict command must be hidden without current conflict evidence on the workspace root");
        expectState(commands[8],outside.Get(),ECS_HIDDEN,"conflict command must be hidden outside a workspace");
        expectState(commands[8],nullptr,ECS_HIDDEN,"conflict command must be hidden for an invalid selection");
        require(decisionPublisher.publish(L"unrelated-profile-"+id,canonicalRoot.wstring(),{L"folder/nested.txt"},{}),"could not publish unrelated-profile conflict fixture");
        expectState(commands[8],nested.Get(),ECS_HIDDEN,"a different profile's conflict must not affect this test workspace");
        require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{L"folder/nested.txt"},{}),"could not publish test-profile conflict fixture");
        expectState(commands[8],nested.Get(),ECS_ENABLED,"exact current conflict item must expose the decision command");
        expectState(commands[8],folder.Get(),ECS_ENABLED,"parent directory of current conflict must expose the decision command");
        expectState(commands[8],rootFolder.Get(),ECS_ENABLED,"workspace root containing current conflict must expose the decision command");
        expectState(commands[8],file.Get(),ECS_HIDDEN,"unrelated file must not inherit a sibling conflict");
        expectState(commands[8],outside.Get(),ECS_HIDDEN,"current conflict must not expose a command outside the workspace");
        require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {L"file.txt"}),"could not publish exact manual-exclusion fixture");
        expectState(commands[0],file.Get(),ECS_HIDDEN,"an exactly excluded file must hide Exclude");
        expectState(commands[1],file.Get(),ECS_ENABLED,"an exactly excluded file must show Include");
        expectState(commands[0],folder.Get(),ECS_ENABLED,"an unrelated directory must keep Exclude available");
        expectState(commands[1],folder.Get(),ECS_HIDDEN,"an unrelated directory must hide Include");
        require(decisionPublisher.publish(testProfile,canonicalRoot.wstring(),{}, {L"folder"}),"could not publish parent-directory exclusion fixture");
        expectState(commands[1],folder.Get(),ECS_ENABLED,"an exactly excluded directory must show Include");
        expectState(commands[0],nested.Get(),ECS_HIDDEN,"an item beneath an excluded directory must hide Exclude");
        expectState(commands[1],nested.Get(),ECS_HIDDEN,"an item beneath an excluded directory must hide Include");
        decisionPublisher.clear();
        for(unsigned i:{0u,1u,8u})
            expectState(commands[i],file.Get(),ECS_HIDDEN,"clearing current decisions must hide state-dependent commands");
        for(unsigned i=0;i<9;++i){
            if(i==7)continue;
            if(i==3){expectSubState(commands[i],managedFile.Get(),ECS_HIDDEN,"Mount exposed on a managed file");continue;}
            expectState(commands[i],managedFile.Get(),ECS_HIDDEN,"ordinary command unexpectedly enabled in managed-local workspace");
        }
        std::cout<<"PASS: Explorer command factory (14 submenu items), workspace/folder filtering, managed-local policy, history, mount/unmount/Open/Pin and processor scope\n";
        }
    }catch(std::exception const& e){std::cerr<<e.what()<<"\n";result=1;}
    SetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",nullptr);
    if(registry)RegCloseKey(registry);
    if(managedRegistry)RegCloseKey(managedRegistry);
    // The test creates only values, never subkeys. Refuse recursive cleanup
    // if unexpected contents exist, and never delete an unowned profile.
    if(ownKey&&RegDeleteKeyW(HKEY_CURRENT_USER,key.c_str())!=ERROR_SUCCESS){
        std::cerr<<"Owned fixture profile cleanup not confirmed\n";result=1;
    }
    if(ownManagedKey&&RegDeleteKeyW(HKEY_CURRENT_USER,managedKey.c_str())!=ERROR_SUCCESS){
        std::cerr<<"Owned managed fixture profile cleanup not confirmed\n";result=1;
    }
    if(dll)FreeLibrary(dll);
    if(ownRoot){
        // Check every known parent before touching a descendant. No recursive
        // delete: an unexpected node or extra file means retain and report.
        bool clean=fixture_path_type(root,true)&&fixture_path_type(root/L"workspace",true)&&fixture_path_type(root/L"managed-workspace",true)&&fixture_path_type(stateDir,true);
        if(clean){
            clean=remove_fixture_path(root/L"workspace"/L"file.txt",false)&&clean;
            clean=remove_fixture_path(root/L"workspace"/L"folder"/L"nested.txt",false)&&clean;
            clean=remove_fixture_path(root/L"managed-workspace"/L"managed-file.txt",false)&&clean;
            clean=remove_fixture_path(root/L"outside.txt",false)&&clean;
            clean=remove_fixture_path(stateDir/L"state.json",false)&&clean;
            clean=remove_fixture_path(root/L"workspace"/L"folder",true)&&clean;
            clean=remove_fixture_path(root/L"workspace",true)&&clean;
            clean=remove_fixture_path(root/L"managed-workspace"/L"subfolder",true)&&clean;
            clean=remove_fixture_path(root/L"managed-workspace",true)&&clean;
            clean=remove_fixture_path(stateDir,true)&&clean;
            clean=remove_fixture_path(root,true)&&clean;
        }
        if(!clean){std::cerr<<"Owned fixture directory cleanup not confirmed\n";result=1;}
    }
    CoUninitialize();return result;
}

int invoke_only(wchar_t const* source){
    check(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED));
    GUID nonce{};wchar_t guid[39]{};
    check(CoCreateGuid(&nonce));StringFromGUID2(nonce,guid,39);
    const auto id=std::wstring(L"CloudSyncShellFixture-")+guid;
    auto base=fs::temp_directory_path()/id;
    auto dllPath=base/L"CloudSyncShell.dll",stub=base/L"CloudSyncDesktop.exe";
    auto root=base/L"workspace",folderPath=root/L"folder",filePath=root/L"file.txt",linkPath=root/L"An example link.lnk";
    auto stateDir=base/L"mount-state";
    const std::wstring profile=L"invoke-test";
    const std::wstring key=L"Software\\CloudSync\\Desktop\\Profiles\\"+profile;
    bool ownRoot=false,ownHive=false,overridden=false;
    HKEY hive{},settings{};
    HMODULE dll{};
    int result=0;
    try{
        require(CreateDirectoryW(base.c_str(),nullptr)!=FALSE,"private Invoke directory unavailable");
        ownRoot=true;
        wchar_t self[32768]{};
        auto n=GetModuleFileNameW(nullptr,self,32768);
        require(n&&n<32768&&CopyFileW(self,stub.c_str(),TRUE)&&CopyFileW(source,dllPath.c_str(),TRUE),"private shell/stub copy failed");
        fs::create_directories(folderPath);
        std::ofstream(filePath)<<"fixture";
        ComPtr<IShellLinkW> link;
        check(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link)));
        check(link->SetPath(filePath.c_str()));
        ComPtr<IPersistFile> saved;check(link.As(&saved));check(saved->Save(linkPath.c_str(),TRUE));
        auto file=items(filePath),folder=items(folderPath),shortcut=items(linkPath);
        auto mixed=mixed_items(file.Get(),folder.Get());
        DWORD disposition{};
        require(RegCreateKeyExW(HKEY_CURRENT_USER,id.c_str(),0,nullptr,REG_OPTION_VOLATILE,KEY_ALL_ACCESS,nullptr,&hive,&disposition)==ERROR_SUCCESS&&
            disposition==REG_CREATED_NEW_KEY,"isolated volatile key unavailable");
        ownHive=true;
        require(RegOverridePredefKey(HKEY_CURRENT_USER,hive)==ERROR_SUCCESS,"test registry redirection failed");
        overridden=true;
        require(RegCreateKeyExW(hive,key.c_str(),0,nullptr,REG_OPTION_VOLATILE,KEY_SET_VALUE,nullptr,&settings,&disposition)==ERROR_SUCCESS,
            "isolated profile creation failed");
        set(settings,L"ShellRoot",root.wstring());set(settings,L"Mode",L"3");
        require(SetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",stateDir.c_str())!=FALSE,"fixture mount-state override failed");
        write_mount_state(stateDir,L"");
        auto name=L"Local\\"+id;
        NamedEventLease ready(name);
        require(SetEnvironmentVariableW(captureEnv,name.c_str())!=FALSE,"capture setup failed");
        dll=LoadLibraryW(dllPath.c_str());require(dll!=nullptr,"private shell DLL could not load");
        using GetFactory=HRESULT(__stdcall*)(REFCLSID,REFIID,void**);
        auto factory=reinterpret_cast<GetFactory>(GetProcAddress(dll,"DllGetClassObject"));require(factory!=nullptr,"no command factory");
        constexpr CLSID menu={0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x40}};
        ComPtr<IClassFactory> f;check(factory(menu,IID_PPV_ARGS(&f)));
        ComPtr<IExplorerCommand> parent;check(f->CreateInstance(nullptr,IID_PPV_ARGS(&parent)));
        ComPtr<IEnumExplorerCommand> enumerator;check(parent->EnumSubCommands(&enumerator));
        ComPtr<IExplorerCommand> commands[21];
        for(auto& cmd:commands){
            ULONG fetched{};check(enumerator->Next(1,&cmd,&fetched));require(fetched==1&&cmd,"missing submenu command");
            EXPCMDFLAGS fl=ECF_DEFAULT;check(cmd->GetFlags(&fl));
            if(fl&ECF_ISSEPARATOR)continue;
            LPWSTR icon{};check(cmd->GetIcon(nullptr,&icon));
            bool isolated=icon&&std::wstring(icon).starts_with(stub.wstring()+L",-");CoTaskMemFree(icon);
            require(isolated,"refusing to invoke a command outside the private capture directory");
        }
        using namespace cloudsync::shell_decisions;
        Publisher publisher;
        Scope scope;scope.available=AllProcessors;
        auto publish=[&](unsigned defaults){
            scope.defaults=defaults;
            require(publisher.publish(profile,root.wstring(),{L"file.txt"},{},scope),"private scope publication failed");
        };
        auto run=[&](unsigned i,IShellItemArray* selection,wchar_t const* verb,fs::path const& path,unsigned code=0){
            std::vector<std::wstring> args;
            if(i!=5)args={L"--profile",profile};
            args.push_back(verb);
            if(!path.empty())args.push_back(path.wstring());
            if(code){args.push_back(L"--shell-toggle-processor");args.push_back(std::to_wstring(code));}
            std::cout<<"Invoke fixture item "<<i<<" code "<<code<<std::endl;
            require(ResetEvent(ready.value)&&SetEnvironmentVariableW(expectedEnv,command_fields(args).c_str()),"capture setup failed");
            check(commands[i]->Invoke(selection,nullptr));
            require(WaitForSingleObject(ready.value,10000)==WAIT_OBJECT_0,"no matching action, profile and exact path received");
        };
        publish(0);
        run(0,file.Get(),L"--shell-conflict-decision",filePath);
        run(1,file.Get(),L"--shell-history",filePath);
        run(2,file.Get(),L"--shell-exclude",filePath);
        require(publisher.publish(profile,root.wstring(),{},{L"file.txt"},scope),"private exclusion publication failed");
        run(3,file.Get(),L"--shell-include",filePath);
        publish(0);
        run(4,folder.Get(),L"--shell-mount",folderPath);
        run(6,folder.Get(),L"--shell-pin",folderPath);
        run(7,shortcut.Get(),L"--shell-processor-policy",linkPath);
        run(13,file.Get(),L"--shell-open",{});
        run(15,file.Get(),L"--shell-free-space",filePath);
        run(16,file.Get(),L"--shell-download-device",filePath);
        run(17,file.Get(),L"--shell-always-keep",filePath);
        {
            write_mount_state(stateDir,root.wstring());
            NamedEventLease volume(mount_hint_volume_event_name(root.wstring())),live(mount_hint_live_event_name(root.wstring()));
            run(5,file.Get(),L"--shell-unmount",root);
        }
        constexpr auto policy=L"--shell-processor-policy";
        run(8,file.Get(),policy,filePath); // No evidence: open the editor only.
        constexpr unsigned toggleBits[4]={1u,2u,8u,16u};
        for(unsigned i=0;i<4;++i){
            auto cmd=commands[8+i].Get();
            unsigned bit=toggleBits[i];
            EXPCMDSTATE state=ECS_HIDDEN;
            check(cmd->GetState(file.Get(),FALSE,&state));require(state==ECS_ENABLED,"no-title toggle unavailable");
            run(8+i,file.Get(),policy,filePath,128u|bit);
            publish(AllProcessors);
            verify_toggle_title(cmd,folder.Get(),true);
            LPWSTR text{};check(cmd->GetTitle(nullptr,&text));CoTaskMemFree(text);
            run(8+i,folder.Get(),policy,folderPath,bit);
            publish(0);
            verify_toggle_title(cmd,shortcut.Get(),false);
            run(8+i,shortcut.Get(),policy,linkPath,128u|bit);
            publish(AllProcessors);
            check(cmd->GetState(shortcut.Get(),FALSE,&state));
            run(8+i,shortcut.Get(),policy,linkPath); // A stale title must not reverse direction.
            publish(0);
        }
    }catch(std::exception const& e){std::cerr<<e.what()<<"\n";result=1;}
    if(dll)FreeLibrary(dll);
    if(settings)RegCloseKey(settings);
    if(overridden&&RegOverridePredefKey(HKEY_CURRENT_USER,nullptr)!=ERROR_SUCCESS)result=1;
    if(ownHive){
        for(auto const& path:{key,std::wstring(L"Software\\CloudSync\\Desktop\\Profiles"),std::wstring(L"Software\\CloudSync\\Desktop"),
                              std::wstring(L"Software\\CloudSync"),std::wstring(L"Software")}){
            auto status=RegDeleteKeyW(hive,path.c_str());
            if(status!=ERROR_SUCCESS&&!missing_path(status))result=1;
        }
    }
    if(hive)RegCloseKey(hive);
    if(ownHive&&RegDeleteKeyW(HKEY_CURRENT_USER,id.c_str())!=ERROR_SUCCESS)result=1;
    if(ownRoot&&fixture_path_type(base,true)&&fixture_path_type(root,true)&&fixture_path_type(stateDir,true)){
        // A matched argument event precedes the child process exit by a few milliseconds.
        for(unsigned i=0;i<100&&GetFileAttributesW(stub.c_str())!=INVALID_FILE_ATTRIBUTES;++i){
            if(remove_fixture_path(stub,false))break;
            Sleep(10);
        }
        for(auto const& path:{stub,dllPath,filePath,linkPath,stateDir/L"state.json"})if(!remove_fixture_path(path,false))result=1;
        for(auto const& path:{folderPath,root,stateDir,base})if(!remove_fixture_path(path,true))result=1;
    }else result=1;
    if(!result)std::cout<<"PASS: all 14 Invoke commands, profile, file/folder/link, both toggle directions, absent/null title, stale choice\n";
    CoUninitialize();return result;
}
