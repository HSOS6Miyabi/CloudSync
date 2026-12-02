#include <windows.h>
#include <shobjidl.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <new>
#include <string>
#include <vector>

namespace {
HINSTANCE module=nullptr;
std::atomic<long> objects{0};
constexpr CLSID ids[]={
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x41}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x42}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x43}}
};
const wchar_t* titles[]={L"Exclude from synchronization",L"Include in synchronization",L"File version history"};
const wchar_t* args[]={L"--shell-exclude",L"--shell-include",L"--shell-history"};
HRESULT duplicate(std::wstring const& s,LPWSTR* out){
    if(!out)return E_POINTER;*out=nullptr;
    auto n=(s.size()+1)*sizeof(wchar_t);auto p=static_cast<LPWSTR>(CoTaskMemAlloc(n));if(!p)return E_OUTOFMEMORY;
    memcpy(p,s.c_str(),n);*out=p;return S_OK;
}
std::wstring read(std::wstring const& key,const wchar_t* name){
    DWORD n=0;if(RegGetValueW(HKEY_CURRENT_USER,key.c_str(),name,RRF_RT_REG_SZ,nullptr,nullptr,&n)!=ERROR_SUCCESS||n>65536||n<sizeof(wchar_t))return {};
    std::vector<wchar_t> b(n/sizeof(wchar_t)+1);
    if(RegGetValueW(HKEY_CURRENT_USER,key.c_str(),name,RRF_RT_REG_SZ,nullptr,b.data(),&n)!=ERROR_SUCCESS)return {};
    return std::wstring(b.data());
}
std::wstring normal(std::wstring p){
    if(p.starts_with(L"\\\\?\\UNC\\"))p=L"\\\\"+p.substr(8);
    else if(p.starts_with(L"\\\\?\\"))p=p.substr(4);
    for(auto& c:p)if(c==L'/')c=L'\\';
    // The Shell may return the long name for a path saved with a legacy
    // DOS short-name component. Avoid resolving ordinary network paths here.
    if(p.size()>=3&&p[1]==L':'&&p.find(L'~')!=std::wstring::npos){
        DWORD size=GetLongPathNameW(p.c_str(),nullptr,0);
        if(size>0&&size<=32768){std::vector<wchar_t> b(size);DWORD n=GetLongPathNameW(p.c_str(),b.data(),size);if(n>0&&n<size)p.assign(b.data(),n);}
    }
    while(p.size()>3&&p.back()==L'\\')p.pop_back();return p;
}
bool within(std::wstring const& p,std::wstring const& key,bool history){
    auto root=normal(read(key,L"ShellRoot"));if(root.empty())root=normal(read(key,L"RegisteredRoot"));
    if(root.empty()||(history&&read(key,L"Mode")!=L"2"))return false;
    if(p.size()<=root.size()||CompareStringOrdinal(p.data(),static_cast<int>(root.size()),root.data(),static_cast<int>(root.size()),TRUE)!=CSTR_EQUAL)return false;
    return root.back()==L'\\'||p[root.size()]==L'\\';
}
bool workspace(std::wstring const& path,bool history){
    auto p=normal(path);std::wstring base=L"Software\\CloudSync\\Desktop";
    if(within(p,base,history))return true;
    HKEY profiles{};auto key=base+L"\\Profiles";
    if(RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ,&profiles)!=ERROR_SUCCESS)return false;
    bool found=false;
    for(DWORD i=0;i<1024&&!found;++i){wchar_t b[256]{};DWORD n=256;if(RegEnumKeyExW(profiles,i,b,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)break;found=within(p,key+L"\\"+std::wstring(b,n),history);}
    RegCloseKey(profiles);return found;
}
HRESULT selection(IShellItemArray* items,std::wstring& path){
    if(!items)return E_INVALIDARG;DWORD n=0;if(FAILED(items->GetCount(&n))||n!=1)return E_INVALIDARG;
    IShellItem* item=nullptr;auto hr=items->GetItemAt(0,&item);if(FAILED(hr))return hr;
    PWSTR value=nullptr;hr=item->GetDisplayName(SIGDN_FILESYSPATH,&value);item->Release();if(FAILED(hr))return hr;
    try{path=value;}catch(...){CoTaskMemFree(value);return E_OUTOFMEMORY;}CoTaskMemFree(value);return S_OK;
}
std::wstring quote(std::wstring const& value){
    std::wstring out=L"\"";size_t slashes=0;
    for(wchar_t c:value){if(c==L'\\'){++slashes;continue;}if(c==L'"'){out.append(slashes*2+1,L'\\');out.push_back(c);}else{out.append(slashes,L'\\');out.push_back(c);}slashes=0;}
    out.append(slashes*2,L'\\');return out+L"\"";
}
std::filesystem::path desktop(){
    wchar_t b[32768]{};auto n=GetModuleFileNameW(module,b,32768);
    if(!n||n>=32768)return {};return std::filesystem::path(std::wstring(b,n)).parent_path()/L"CloudSyncDesktop.exe";
}
class Command final:public IExplorerCommand{
    std::atomic<ULONG> refs{1};unsigned action;
public:
    explicit Command(unsigned a):action(a){++objects;}~Command(){--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;if(iid!=IID_IUnknown&&iid!=__uuidof(IExplorerCommand))return E_NOINTERFACE;
        *out=static_cast<IExplorerCommand*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray*,LPWSTR* out) override{try{return duplicate(titles[action],out);}catch(...){return E_OUTOFMEMORY;}}
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray*,LPWSTR* out) override{try{return duplicate(desktop().wstring()+L",0",out);}catch(...){return E_FAIL;}}
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray*,LPWSTR* out) override{if(out)*out=nullptr;return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* out) override{if(!out)return E_POINTER;*out=ids[action];return S_OK;}
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items,BOOL,EXPCMDSTATE* out) override{
        if(!out)return E_POINTER;*out=ECS_HIDDEN;
        try{std::wstring p;if(FAILED(selection(items,p))||!workspace(p,action==2))return S_OK;
            if(action==2){auto attr=GetFileAttributesW(p.c_str());if(attr==INVALID_FILE_ATTRIBUTES||(attr&FILE_ATTRIBUTE_DIRECTORY))return S_OK;}
            *out=ECS_ENABLED;
        }catch(...){}return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray* items,IBindCtx*) override{
        try{EXPCMDSTATE state{};GetState(items,TRUE,&state);if(state!=ECS_ENABLED)return E_ACCESSDENIED;
            std::wstring p;auto hr=selection(items,p);if(FAILED(hr))return hr;auto exe=desktop();if(exe.empty())return E_FAIL;
            auto cmd=quote(exe.wstring())+L" "+args[action]+L" "+quote(p);STARTUPINFOW si{};si.cb=sizeof si;PROCESS_INFORMATION pi{};
            if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,exe.parent_path().c_str(),&si,&pi))return HRESULT_FROM_WIN32(GetLastError());
            CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return S_OK;
        }catch(...){return E_FAIL;}
    }
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* out) override{if(!out)return E_POINTER;*out=ECF_DEFAULT;return S_OK;}
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** out) override{if(out)*out=nullptr;return E_NOTIMPL;}
};
class Factory final:public IClassFactory{
    std::atomic<ULONG> refs{1};unsigned action;
public:
    explicit Factory(unsigned a):action(a){++objects;}~Factory(){--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;if(iid!=IID_IUnknown&&iid!=IID_IClassFactory)return E_NOINTERFACE;
        *out=static_cast<IClassFactory*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer,REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;if(outer)return CLASS_E_NOAGGREGATION;
        auto p=new(std::nothrow) Command(action);if(!p)return E_OUTOFMEMORY;auto hr=p->QueryInterface(iid,out);p->Release();return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override{if(lock)++objects;else --objects;return S_OK;}
};
}
BOOL WINAPI DllMain(HINSTANCE h,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH){module=h;DisableThreadLibraryCalls(h);}return TRUE;}
STDAPI DllGetClassObject(REFCLSID id,REFIID iid,void** out){
    if(!out)return E_POINTER;*out=nullptr;unsigned action=0;while(action<3&&id!=ids[action])++action;if(action==3)return CLASS_E_CLASSNOTAVAILABLE;
    auto p=new(std::nothrow) Factory(action);if(!p)return E_OUTOFMEMORY;auto hr=p->QueryInterface(iid,out);p->Release();return hr;
}
STDAPI DllCanUnloadNow(){return objects.load()==0?S_OK:S_FALSE;}
