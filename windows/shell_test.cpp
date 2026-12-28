#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <wrl/client.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <iostream>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;
namespace fs=std::filesystem;
void check(HRESULT hr){if(FAILED(hr))throw std::runtime_error("COM operation failed: "+std::to_string(hr));}
void require(bool v,const char* m){if(!v)throw std::runtime_error(m);}
void set(HKEY k,const wchar_t* n,std::wstring const& v){if(RegSetValueExW(k,n,0,REG_SZ,reinterpret_cast<const BYTE*>(v.c_str()),static_cast<DWORD>((v.size()+1)*sizeof(wchar_t)))!=ERROR_SUCCESS)throw std::runtime_error("registry write failed");}
ComPtr<IShellItemArray> items(fs::path const& p){
    ComPtr<IShellItem> item;check(SHCreateItemFromParsingName(p.c_str(),nullptr,IID_PPV_ARGS(&item)));
    ComPtr<IShellItemArray> array;check(SHCreateShellItemArrayFromShellItem(item.Get(),IID_PPV_ARGS(&array)));return array;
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
constexpr CLSID titleIds[]={
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x41}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x42}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x43}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x44}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x45}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x46}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x47}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x48}}
};
const wchar_t* expectedTitles[]={
    L"Exclude from synchronization",L"Remove manual sync exclusion",L"File version history",
    L"Mount as CloudSync drive",L"Unmount CloudSync drive",L"Open CloudSync",L"Pin CloudSync to Quick Access",
    L"Preprocessor policy…"
};
const wchar_t* expectedTitlesZh[]={L"排除同步",L"移除手工同步排除",L"文件版本历史",L"挂载为 CloudSync 驱动器",L"卸载 CloudSync 驱动器",L"打开 CloudSync",L"将 CloudSync 固定到快速访问",L"透明预处理策略…"};
void verify_title(IExplorerCommand* command,IShellItemArray* selection,unsigned i){
    require(command&&i<8,"title action index invalid");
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
        for(unsigned i=0;i<8;++i){
            ComPtr<IClassFactory> f;check(factory(titleIds[i],IID_PPV_ARGS(&f)));
            ComPtr<IExplorerCommand> command;check(f->CreateInstance(nullptr,IID_PPV_ARGS(&command)));
            verify_title(command.Get(),nullptr,i);
        }
        std::cout<<"PASS: exact Explorer command titles (8), no profile or registry fixture\n";
    }catch(std::exception const& e){std::cerr<<e.what()<<"\n";result=1;}
    if(dll)FreeLibrary(dll);CoUninitialize();return result;
}
int wmain(int argc,wchar_t** argv){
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
        auto file=items(canonicalRoot/L"file.txt"),folder=items(canonicalRoot/L"folder"),rootFolder=items(canonicalRoot),outside=items(canonicalOutside);
        auto managedFile=items(canonicalManagedRoot/L"managed-file.txt"),managedFolder=items(canonicalManagedRoot/L"subfolder"),managedRootFolder=items(canonicalManagedRoot);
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
        if(processorOnly){
            ComPtr<IClassFactory> rootFactory,leafFactory;
            check(factory(rootMenuId,IID_PPV_ARGS(&rootFactory)));check(factory(ids[7],IID_PPV_ARGS(&leafFactory)));
            ComPtr<IExplorerCommand> rootCmd,leaf;check(rootFactory->CreateInstance(nullptr,IID_PPV_ARGS(&rootCmd)));check(leafFactory->CreateInstance(nullptr,IID_PPV_ARGS(&leaf)));
            for(auto target:{managedFile.Get(),managedFolder.Get(),managedRootFolder.Get(),file.Get(),folder.Get(),rootFolder.Get()}){
                EXPCMDSTATE state=ECS_HIDDEN;check(rootCmd->GetState(target,FALSE,&state));require(state==ECS_ENABLED,"new policy context root not visible on fast path");
                expectState(leaf,target,ECS_ENABLED,"policy leaf missing");
            }
            expectState(leaf,outside.Get(),ECS_HIDDEN,"policy leaf visible outside");
            PWSTR icon=nullptr;check(leaf->GetIcon(file.Get(),&icon));require(icon!=nullptr,"missing policy icon");std::wstring loc(icon);CoTaskMemFree(icon);
            auto comma=loc.rfind(L',');require(comma!=std::wstring::npos&&(loc.substr(comma)==L",-208"||loc.substr(comma)==L",-218"),"wrong policy icon");
            HICON largeIcon=nullptr,smallIcon=nullptr;auto count=ExtractIconExW(loc.substr(0,comma).c_str(),std::stoi(loc.substr(comma+1)),&largeIcon,&smallIcon,1);
            bool readable=count>=1&&largeIcon&&smallIcon;if(largeIcon)DestroyIcon(largeIcon);if(smallIcon)DestroyIcon(smallIcon);require(readable,"policy icon missing in Desktop resource module");
            ComPtr<IEnumExplorerCommand> enumerator;check(rootCmd->EnumSubCommands(&enumerator));
            unsigned seen=0,enabledManaged=0;for(;;){ComPtr<IExplorerCommand> cmd;ULONG fetched=0;auto hr=enumerator->Next(1,&cmd,&fetched);if(hr==S_FALSE||!fetched)break;check(hr);
                GUID id{};check(cmd->GetCanonicalName(&id));EXPCMDSTATE state=ECS_HIDDEN;check(cmd->GetState(managedFile.Get(),FALSE,&state));if(state==ECS_ENABLED){++enabledManaged;require(id==ids[7],"unexpected managed contextual leaf");}
                if(id==ids[7]){require(seen==6,"policy leaf order changed");}++seen;
            }
            require(seen==8&&enabledManaged==1,"new policy cascade count mismatch");
            std::cout<<"PASS: new processor policy leaf / managed cached root / cascade placement / icon only\n";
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
            require(fastState==ECS_HIDDEN,"non-CloudSync path must hide root menu synchronously on fast pass");
            check(rootCmd->GetState(file.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace file must enable root menu synchronously on fast pass");
            check(rootCmd->GetState(folder.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace folder must enable root menu synchronously on fast pass");
            check(rootCmd->GetState(rootFolder.Get(),FALSE,&fastState));
            require(fastState==ECS_ENABLED,"workspace root must enable root menu synchronously on fast pass");

            // Live RegNotifyChangeKeyValue cache invalidation proof:
            set(registry,L"ShellRoot",(canonicalRoot/L"nonexistent-subdir").wstring());
            check(rootCmd->GetState(file.Get(),FALSE,&fastState));
            require(fastState==ECS_HIDDEN,"workspace cache did not invalidate immediately after ShellRoot change");
            set(registry,L"ShellRoot",canonicalRoot.wstring());
            check(rootCmd->GetState(file.Get(),FALSE,&fastState));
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
            require(subCmds.size()==8,"root menu must enumerate all 8 subcommands");
            check(enumerator->Reset());
            require(enumerator->Skip(5)==S_OK,"Skip(5) failed");
            ComPtr<IEnumExplorerCommand> cloned;
            check(enumerator->Clone(&cloned));
            ComPtr<IExplorerCommand> tail[3];ULONG tailFetched=0;
            require(cloned->Next(3,&tail[0],&tailFetched)==S_OK&&tailFetched==3,"cloned enumerator must yield remaining 3 items");
            for(ULONG k=0;k<tailFetched;++k)tail[k].Reset();

            auto countEnabled=[&](IShellItemArray* target){
                unsigned enabled=0;
                for(auto& sub:subCmds){
                    EXPCMDSTATE fastSt=ECS_HIDDEN,slowSt=ECS_HIDDEN;
                    // shell32 WM_INITMENUPOPUP queries submenu children with fOkToBeSlow == FALSE;
                    // verify synchronous S_OK (never E_PENDING) matching slow evaluation.
                    require(sub->GetState(target,FALSE,&fastSt)==S_OK,"submenu child must answer synchronously during WM_INITMENUPOPUP");
                    check(sub->GetState(target,TRUE,&slowSt));
                    require(fastSt==slowSt,"submenu child fast and slow state must match");
                    if(fastSt==ECS_ENABLED)++enabled;
                }
                return enabled;
            };
            require(countEnabled(managedFile.Get())==1,"managed file must enable only preprocessor policy");
            require(countEnabled(managedFolder.Get())==1,"managed folder must enable only preprocessor policy");
            require(countEnabled(managedRootFolder.Get())==1,"managed root must enable only preprocessor policy");
            require(countEnabled(outside.Get())==0,"no subcommand may be enabled outside workspace");
            require(countEnabled(file.Get())==6,"workspace file in Mode 2 should enable History, Exclude, Include, Mount, Open");
            require(countEnabled(folder.Get())==6,"workspace folder should enable Exclude, Include, Mount, Pin, Open");
            require(countEnabled(rootFolder.Get())==4,"workspace root should enable Mount, Pin, Open");

            // Benchmark 10,000 non-CloudSync synchronous fast-path queries:
            constexpr int iterations=10000;
            auto t0=std::chrono::steady_clock::now();
            for(int iter=0;iter<iterations;++iter){
                EXPCMDSTATE st=ECS_ENABLED;
                if(rootCmd->GetState(outside.Get(),FALSE,&st)!=S_OK||st!=ECS_HIDDEN){
                    throw std::runtime_error("fast-path benchmark iteration failed");
                }
            }
            auto elapsedUs=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-t0).count();
            double avgUs=static_cast<double>(elapsedUs)/iterations;
            std::cout<<"Non-CloudSync fast-path benchmark: "<<iterations<<" queries in "<<elapsedUs<<" us ("<<avgUs<<" us/query)\n";
        }
        require(canUnload()==S_OK,"DllCanUnloadNow must return S_OK after releasing root menu objects");

        // 2. Existing 7 individual leaf commands keep their exact behaviour & CLSID compatibility.
        ComPtr<IExplorerCommand> commands[8];
        for(unsigned i=0;i<8;++i){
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
            }else require(tipResult==E_NOTIMPL&&tip==nullptr,"unrelated command unexpectedly returned a tooltip");
            PWSTR icon=nullptr;check(commands[i]->GetIcon(file.Get(),&icon));require(icon!=nullptr,"missing command icon");std::wstring location(icon);CoTaskMemFree(icon);auto comma=location.rfind(L',');require(comma!=std::wstring::npos&&fs::path(location.substr(0,comma)).is_absolute(),"icon location must use an absolute module path");require(comma!=std::wstring::npos&&(location.substr(comma)==L",- "+std::to_wstring(201+i)||location.substr(comma)==L",-"+std::to_wstring(201+i)||location.substr(comma)==L",-"+std::to_wstring(211+i)),"wrong themed command icon resource ID");
            require(location.substr(comma)==L",-"+std::to_wstring(201+i)||location.substr(comma)==L",-"+std::to_wstring(211+i),"icon resource ID must have no stray whitespace");
            for(int base:{201,211}){HICON largeIcon=nullptr,smallIcon=nullptr;auto count=ExtractIconExW(location.substr(0,comma).c_str(),-static_cast<int>(base+i),&largeIcon,&smallIcon,1);auto readable=count>=1&&largeIcon&&smallIcon;if(largeIcon)DestroyIcon(largeIcon);if(smallIcon)DestroyIcon(smallIcon);require(readable,"themed command icon resource cannot be loaded");}
        }
        for(unsigned i=0;i<3;++i){
            expectState(commands[i],file.Get(),ECS_ENABLED,"command not enabled for workspace file");
            expectState(commands[i],folder.Get(),i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect folder command visibility");
            expectState(commands[i],outside.Get(),ECS_HIDDEN,"command visible outside workspace");
            set(registry,L"Mode",L"0");
            expectState(commands[i],file.Get(),i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect native command visibility");set(registry,L"Mode",L"3");expectState(commands[i],file.Get(),ECS_ENABLED,"WPS workspace command was not enabled");expectState(commands[i],folder.Get(),i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect WPS folder command visibility");expectState(commands[i],outside.Get(),ECS_HIDDEN,"WPS command visible outside workspace");
            set(registry,L"Mode",L"2");
        }
        write_mount_state(stateDir,L"");
        expectState(commands[3],file.Get(),ECS_ENABLED,"Mount was not enabled for a workspace file");
        expectState(commands[3],folder.Get(),ECS_ENABLED,"Mount was not enabled for a workspace folder");
        expectState(commands[3],rootFolder.Get(),ECS_ENABLED,"Mount was not enabled for the workspace root");
        expectState(commands[4],file.Get(),ECS_HIDDEN,"Unmount was visible without an active Cloud drive mount");
        expectState(commands[5],file.Get(),ECS_ENABLED,"Open CloudSync was not enabled for a workspace file");
        expectState(commands[5],outside.Get(),ECS_HIDDEN,"Open CloudSync was visible outside a workspace");
        expectState(commands[6],folder.Get(),ECS_ENABLED,"Pin to Quick Access was not enabled for a workspace folder");
        expectState(commands[6],file.Get(),ECS_HIDDEN,"Pin to Quick Access was visible for a file");
        for(unsigned i=3;i<7;++i)expectState(commands[i],outside.Get(),ECS_HIDDEN,"Cloud drive command visible outside workspace");
        write_mount_state(stateDir,canonicalRoot.wstring());
        expectState(commands[4],file.Get(),ECS_ENABLED,"Unmount was not enabled for a file inside a Cloud drive");
        expectState(commands[4],folder.Get(),ECS_ENABLED,"Unmount was not enabled for a folder inside a Cloud drive");
        expectState(commands[4],rootFolder.Get(),ECS_ENABLED,"Unmount was not enabled for the Cloud drive root");
        expectState(commands[4],outside.Get(),ECS_HIDDEN,"Unmount was visible outside the active Cloud drive");
        expectState(commands[3],file.Get(),ECS_HIDDEN,"Mount was visible inside an already mounted Cloud drive");
        expectState(commands[5],folder.Get(),ECS_ENABLED,"Open CloudSync was not enabled inside a Cloud drive");
        expectState(commands[6],folder.Get(),ECS_ENABLED,"Pin was not enabled for a folder inside a Cloud drive");
        std::error_code ec;fs::remove(stateDir/L"state.json",ec);
        expectState(commands[4],file.Get(),ECS_HIDDEN,"Unmount was visible without mount state");
        expectState(commands[3],file.Get(),ECS_ENABLED,"Mount was not enabled without mount state");
        // Preprocessor policy verb (7a48) is enabled for ordinary and managed workspaces, and hidden outside.
        expectState(commands[7],file.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for an ordinary workspace file");
        expectState(commands[7],folder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for an ordinary workspace folder");
        expectState(commands[7],rootFolder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for the ordinary workspace root");
        expectState(commands[7],outside.Get(),ECS_HIDDEN,"Preprocessor policy was visible outside workspaces");
        expectState(commands[7],managedFile.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for a managed workspace file");
        expectState(commands[7],managedFolder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for a managed workspace subfolder");
        expectState(commands[7],managedRootFolder.Get(),ECS_ENABLED,"Preprocessor policy was not enabled for a managed workspace root");
        for(unsigned i=0;i<7;++i){
            expectState(commands[i],managedFile.Get(),ECS_HIDDEN,"ordinary command unexpectedly enabled in managed-local workspace");
        }
        std::cout<<"PASS: Explorer command factory (8 verbs), workspace/folder filtering, managed-local preprocessor policy verb, Restic history visibility, mount/unmount/Open/Pin state and active-drive unmount\n";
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
