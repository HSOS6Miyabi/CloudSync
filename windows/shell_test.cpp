#include <windows.h>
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
int wmain(int argc,wchar_t** argv){
    if(argc!=2)return 2;
    check(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED));
    auto root=fs::temp_directory_path()/(L"cloudsync-shell-test-"+std::to_wstring(GetCurrentProcessId()));
    auto key=L"Software\\CloudSync\\Desktop\\Profiles\\shell-test-"+std::to_wstring(GetCurrentProcessId());
    HKEY registry=nullptr;HMODULE dll=nullptr;int result=0;
    try{
        fs::create_directories(root/L"workspace"/L"folder");
        std::ofstream(root/L"workspace"/L"file.txt")<<"payload";
        std::ofstream(root/L"outside.txt")<<"outside";
        require(RegCreateKeyExW(HKEY_CURRENT_USER,key.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&registry,nullptr)==ERROR_SUCCESS,"profile registry creation failed");
        const auto canonicalRoot=fs::canonical(root/L"workspace");
        set(registry,L"ShellRoot",canonicalRoot.wstring());set(registry,L"Mode",L"2");
        std::wcout<<L"Registered root: "<<canonicalRoot.wstring()<<L"\n";
        dll=LoadLibraryW(argv[1]);require(dll!=nullptr,"shell DLL could not load");
        using GetFactory=HRESULT(__stdcall*)(REFCLSID,REFIID,void**);
        auto factory=reinterpret_cast<GetFactory>(GetProcAddress(dll,"DllGetClassObject"));require(factory!=nullptr,"missing COM entry point");
        constexpr CLSID ids[]={
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x41}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x42}},
            {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x43}}
        };
        auto file=items(canonicalRoot/L"file.txt"),folder=items(canonicalRoot/L"folder"),outside=items(fs::canonical(root/L"outside.txt"));
        ComPtr<IShellItem> selected;check(file->GetItemAt(0,&selected));
        PWSTR selectedPath=nullptr;check(selected->GetDisplayName(SIGDN_FILESYSPATH,&selectedPath));
        std::wcout<<L"Shell selection: "<<selectedPath<<L"\n";CoTaskMemFree(selectedPath);
        for(unsigned i=0;i<3;++i){
            ComPtr<IClassFactory> f;check(factory(ids[i],IID_PPV_ARGS(&f)));
            ComPtr<IExplorerCommand> cmd;check(f->CreateInstance(nullptr,IID_PPV_ARGS(&cmd)));
            EXPCMDSTATE state{};check(cmd->GetState(file.Get(),TRUE,&state));require(state==ECS_ENABLED,"command not enabled for workspace file");
            check(cmd->GetState(folder.Get(),TRUE,&state));require(state==(i==2?ECS_HIDDEN:ECS_ENABLED),"incorrect folder command visibility");
            check(cmd->GetState(outside.Get(),TRUE,&state));require(state==ECS_HIDDEN,"command visible outside workspace");
            PWSTR title=nullptr;check(cmd->GetTitle(file.Get(),&title));require(title&&*title,"missing command title");CoTaskMemFree(title);
            set(registry,L"Mode",L"0");
            check(cmd->GetState(file.Get(),TRUE,&state));require(state==(i==2?ECS_HIDDEN:ECS_ENABLED),"incorrect non-Restic command visibility");
            set(registry,L"Mode",L"2");
        }
        std::cout<<"PASS: Explorer command factory, workspace and folder filtering, Restic history visibility\n";
    }catch(std::exception const& e){std::cerr<<e.what()<<"\n";result=1;}
    if(registry)RegCloseKey(registry);
    RegDeleteTreeW(HKEY_CURRENT_USER,key.c_str());
    if(dll)FreeLibrary(dll);
    std::error_code ec;fs::remove_all(root,ec);CoUninitialize();return result;
}
