#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <wrl/client.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <iostream>
#include <string>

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
    std::ofstream out(directory/L"state.json",std::ios::binary|std::ios::trunc);
    out.write(reinterpret_cast<const char*>(json.data()),static_cast<std::streamsize>(json.size()*sizeof(wchar_t)));
    // JSON is expected to be UTF-8; rewrite as narrow ASCII for this test.
    out.close();
    std::ofstream narrow(directory/L"state.json",std::ios::binary|std::ios::trunc);
    std::string ascii;for(wchar_t c:json)ascii.push_back(static_cast<char>(c));
    narrow<<ascii;
}
int wmain(int argc,wchar_t** argv){
    if(argc!=2)return 2;
    check(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED));
    auto root=fs::temp_directory_path()/(L"cloudsync-shell-test-"+std::to_wstring(GetCurrentProcessId()));
    auto stateDir=root/L"mount-state";
    auto key=L"Software\\CloudSync\\Desktop\\Profiles\\shell-test-"+std::to_wstring(GetCurrentProcessId());
    HKEY registry=nullptr;HMODULE dll=nullptr;int result=0;bool rootCreated=false,keyCreated=false;fs::path ownCanonical;
    try{
        rootCreated=fs::create_directory(root);require(rootCreated,"isolated shell fixture root already exists");ownCanonical=fs::canonical(root);
        fs::create_directories(root/L"workspace"/L"folder");
        std::ofstream(root/L"workspace"/L"file.txt")<<"payload";
        std::ofstream(root/L"outside.txt")<<"outside";
        DWORD disposition=0;require(RegCreateKeyExW(HKEY_CURRENT_USER,key.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&registry,&disposition)==ERROR_SUCCESS,"profile registry creation failed");
        keyCreated=disposition==REG_CREATED_NEW_KEY;require(keyCreated,"isolated shell test profile already exists");
        const auto canonicalRoot=fs::canonical(root/L"workspace");
        set(registry,L"ShellRoot",canonicalRoot.wstring());set(registry,L"Mode",L"2");
        SetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",stateDir.c_str());
        std::wcout<<L"Registered root: "<<canonicalRoot.wstring()<<L"\n";
        dll=LoadLibraryW(argv[1]);require(dll!=nullptr,"shell DLL could not load");
        using GetFactory=HRESULT(__stdcall*)(REFCLSID,REFIID,void**);
        auto factory=reinterpret_cast<GetFactory>(GetProcAddress(dll,"DllGetClassObject"));require(factory!=nullptr,"missing COM entry point");
        constexpr CLSID ids[]={
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x41}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x42}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x43}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x44}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x45}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x46}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x47}}
        };
        const wchar_t* expectedTitles[]={
            L"Exclude from synchronization",L"Include in synchronization",L"File version history",
            L"Mount as CloudSync drive",L"Unmount CloudSync drive",L"Open CloudSync",L"Pin CloudSync to Quick Access"
        };
        const wchar_t* expectedTitlesZh[]={L"排除同步",L"包含在同步中",L"文件版本历史",L"挂载为 CloudSync 驱动器",L"卸载 CloudSync 驱动器",L"打开 CloudSync",L"将 CloudSync 固定到快速访问"};
        auto file=items(canonicalRoot/L"file.txt"),folder=items(canonicalRoot/L"folder"),rootFolder=items(canonicalRoot),outside=items(fs::canonical(root/L"outside.txt"));
        ComPtr<IShellItem> selected;check(file->GetItemAt(0,&selected));
        PWSTR selectedPath=nullptr;check(selected->GetDisplayName(SIGDN_FILESYSPATH,&selectedPath));
        std::wcout<<L"Shell selection: "<<selectedPath<<L"\n";CoTaskMemFree(selectedPath);
        ComPtr<IExplorerCommand> commands[7];
        for(unsigned i=0;i<7;++i){
            ComPtr<IClassFactory> f;check(factory(ids[i],IID_PPV_ARGS(&f)));
            check(f->CreateInstance(nullptr,IID_PPV_ARGS(&commands[i])));
            PWSTR title=nullptr;check(commands[i]->GetTitle(file.Get(),&title));
            require(title&&std::wstring(title)==(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?expectedTitlesZh:expectedTitles)[i],"incorrect command title");CoTaskMemFree(title);
            PWSTR icon=nullptr;check(commands[i]->GetIcon(file.Get(),&icon));require(icon!=nullptr,"missing command icon");std::wstring location(icon);CoTaskMemFree(icon);auto comma=location.rfind(L',');require(comma!=std::wstring::npos&&(location.substr(comma)==L",-"+std::to_wstring(201+i)||location.substr(comma)==L",-"+std::to_wstring(211+i)),"wrong themed command icon resource ID");for(int base:{201,211}){HICON largeIcon=nullptr,smallIcon=nullptr;auto count=ExtractIconExW(location.substr(0,comma).c_str(),-static_cast<int>(base+i),&largeIcon,&smallIcon,1);auto readable=count>=1&&largeIcon&&smallIcon;if(largeIcon)DestroyIcon(largeIcon);if(smallIcon)DestroyIcon(smallIcon);require(readable,"themed command icon resource cannot be loaded");}
        }
        auto expectState=[](ComPtr<IExplorerCommand>& cmd,IShellItemArray* target,EXPCMDSTATE expected,const char* message){
            EXPCMDSTATE state{};check(cmd->GetState(target,TRUE,&state));
            if(state!=expected)throw std::runtime_error(message);
        };
        // Existing workspace commands keep their behaviour.
        for(unsigned i=0;i<3;++i){
            expectState(commands[i],file.Get(),ECS_ENABLED,"command not enabled for workspace file");
            expectState(commands[i],folder.Get(),i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect folder command visibility");
            expectState(commands[i],outside.Get(),ECS_HIDDEN,"command visible outside workspace");
            set(registry,L"Mode",L"0");
            expectState(commands[i],file.Get(),i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect native command visibility");set(registry,L"Mode",L"3");expectState(commands[i],file.Get(),ECS_ENABLED,"WPS workspace command was not enabled");expectState(commands[i],folder.Get(),i==2?ECS_HIDDEN:ECS_ENABLED,"incorrect WPS folder command visibility");expectState(commands[i],outside.Get(),ECS_HIDDEN,"WPS command visible outside workspace");
            set(registry,L"Mode",L"2");
        }
        // No mount state: Mount, Open and Pin (folder only) are available in the workspace; Unmount is hidden.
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
        // Active mount state: Unmount is enabled for the mount root and items within; Mount is hidden.
        write_mount_state(stateDir,canonicalRoot.wstring());
        expectState(commands[4],file.Get(),ECS_ENABLED,"Unmount was not enabled for a file inside a Cloud drive");
        expectState(commands[4],folder.Get(),ECS_ENABLED,"Unmount was not enabled for a folder inside a Cloud drive");
        expectState(commands[4],rootFolder.Get(),ECS_ENABLED,"Unmount was not enabled for the Cloud drive root");
        expectState(commands[4],outside.Get(),ECS_HIDDEN,"Unmount was visible outside the active Cloud drive");
        expectState(commands[3],file.Get(),ECS_HIDDEN,"Mount was visible inside an already mounted Cloud drive");
        expectState(commands[5],folder.Get(),ECS_ENABLED,"Open CloudSync was not enabled inside a Cloud drive");
        expectState(commands[6],folder.Get(),ECS_ENABLED,"Pin was not enabled for a folder inside a Cloud drive");
        // A missing state file falls back to the workspace rules without enabling Unmount.
        std::error_code ec;fs::remove(stateDir/L"state.json",ec);
        expectState(commands[4],file.Get(),ECS_HIDDEN,"Unmount was visible without mount state");
        expectState(commands[3],file.Get(),ECS_ENABLED,"Mount was not enabled without mount state");
        std::cout<<"PASS: Explorer command factory, workspace/folder filtering, Restic history visibility, mount/unmount/Open/Pin state and active-drive unmount\n";
    }catch(std::exception const& e){std::cerr<<e.what()<<"\n";result=1;}
    SetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",nullptr);
    if(registry)RegCloseKey(registry);
    if(keyCreated)RegDeleteTreeW(HKEY_CURRENT_USER,key.c_str());
    if(dll)FreeLibrary(dll);
    std::error_code ec;auto attrs=GetFileAttributesW(root.c_str());
    if(rootCreated&&attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_REPARSE_POINT)==0&&fs::canonical(root,ec)==ownCanonical&&!ec)fs::remove_all(root,ec);
    CoUninitialize();return result;
}
