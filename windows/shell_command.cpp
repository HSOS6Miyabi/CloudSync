#include <windows.h>
#include <shobjidl.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <atomic>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include "shell_generation_path.h"
#include <fstream>
#include <iterator>
#include <new>
#include <string>
#include <vector>

namespace {
HINSTANCE module=nullptr;
std::atomic<long> objects{0};
constexpr CLSID ids[]={
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x41}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x42}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x43}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x44}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x45}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x46}},
    {0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x47}}
};
const wchar_t* titles[]={
    L"Exclude from synchronization",L"Remove manual sync exclusion",L"File version history",
    L"Mount as CloudSync drive",L"Unmount CloudSync drive",L"Open CloudSync",L"Pin CloudSync to Quick Access"
};
const wchar_t* titles_zh[]={L"排除同步",L"移除手工同步排除",L"文件版本历史",L"挂载为 CloudSync 驱动器",L"卸载 CloudSync 驱动器",L"打开 CloudSync",L"将 CloudSync 固定到快速访问"};
const wchar_t* args[]={
    L"--shell-exclude",L"--shell-include",L"--shell-history",
    L"--shell-mount",L"--shell-unmount",L"--shell-open",L"--shell-pin"
};
constexpr unsigned excludeAction=0,includeAction=1,historyAction=2,mountAction=3,unmountAction=4,openAction=5,pinAction=6;
// Use the documented Windows theme foreground; high contrast follows the system menu text.
bool light_menu_foreground() noexcept {
    auto isLight=[](unsigned r,unsigned g,unsigned b){return 2*r+5*g+b>8*128;};
    HIGHCONTRASTW contrast{sizeof(HIGHCONTRASTW)};
    if(SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(contrast),&contrast,0)&&
       (contrast.dwFlags&HCF_HIGHCONTRASTON)){auto c=GetSysColor(COLOR_MENUTEXT);return isLight(GetRValue(c),GetGValue(c),GetBValue(c));}
    try {
        using namespace winrt::Windows::UI::ViewManagement;
        auto c=UISettings().GetColorValue(UIColorType::Foreground);
        return isLight(c.R,c.G,c.B);
    } catch (...) {auto c=GetSysColor(COLOR_MENUTEXT);return isLight(GetRValue(c),GetGValue(c),GetBValue(c));}
}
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
bool same_ci(std::wstring const& a,std::wstring const& b){
    return a.size()==b.size()&&CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
bool under_root(std::wstring const& p,std::wstring const& root){
    if(root.empty())return false;
    if(same_ci(p,root))return true;
    if(p.size()<=root.size())return false;
    if(CompareStringOrdinal(p.data(),static_cast<int>(root.size()),root.data(),static_cast<int>(root.size()),TRUE)!=CSTR_EQUAL)return false;
    return root.back()==L'\\'||p[root.size()]==L'\\';
}
bool history_mode(std::wstring const& key){auto mode=read(key,L"Mode");return mode==L"2"||mode==L"3";} bool within(std::wstring const& p,std::wstring const& key,bool history){
    auto root=normal(read(key,L"ShellRoot"));if(root.empty())root=normal(read(key,L"RegisteredRoot"));
    if(root.empty()||(history&&!history_mode(key)))return false;
    if(p.size()<=root.size()||CompareStringOrdinal(p.data(),static_cast<int>(root.size()),root.data(),static_cast<int>(root.size()),TRUE)!=CSTR_EQUAL)return false;
    return root.back()==L'\\'||p[root.size()]==L'\\';
}
bool workspace(std::wstring const& path,bool history,std::wstring* profile=nullptr,bool includeRoot=false){
    auto p=normal(path);std::wstring base=L"Software\\CloudSync\\Desktop";
    auto check=[&](std::wstring const& key)->bool{
        auto root=normal(read(key,L"ShellRoot"));if(root.empty())root=normal(read(key,L"RegisteredRoot"));
        if(root.empty()||(history&&!history_mode(key)))return false;
        if(includeRoot&&same_ci(p,root))return true;
        if(p.size()<=root.size())return false;
        if(CompareStringOrdinal(p.data(),static_cast<int>(root.size()),root.data(),static_cast<int>(root.size()),TRUE)!=CSTR_EQUAL)return false;
        return root.back()==L'\\'||p[root.size()]==L'\\';
    };
    if(check(base)){if(profile)*profile=L"default";return true;}
    HKEY profiles{};auto key=base+L"\\Profiles";
    if(RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ,&profiles)!=ERROR_SUCCESS)return false;
    bool found=false;
    for(DWORD i=0;i<1024&&!found;++i){wchar_t b[256]{};DWORD n=256;if(RegEnumKeyExW(profiles,i,b,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)break;auto candidate=key+L"\\"+std::wstring(b,n);found=check(candidate);if(found&&profile)*profile=std::wstring(b,n);}
    RegCloseKey(profiles);return found;
}
bool is_root_drive(std::wstring const& point){
    auto p=normal(point);
    return p.size()==2&&iswalpha(p[0])&&p[1]==L':';
}
bool path_within_point(std::wstring const& rawPath,std::wstring const& rawPoint){
    auto p=normal(rawPath);auto point=normal(rawPoint);
    if(point.empty())return false;
    if(is_root_drive(point))return p.size()>=2&&towupper(p[0])==towupper(point[0])&&p[1]==L':'&&(p.size()==2||p[2]==L'\\');
    return under_root(p,point);
}
std::wstring widen(std::string const& value){
    if(value.empty())return {};
    auto size=MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0);
    if(size<=0)return {};
    std::wstring out(size,L'\0');MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),size);return out;
}
std::wstring state_file(){
    wchar_t directory[32768]{};auto length=GetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",directory,32768);
    std::filesystem::path root;
    if(length&&length<32768)root=std::wstring(directory,length);
    else{
        wchar_t local[32768]{};auto n=GetEnvironmentVariableW(L"LOCALAPPDATA",local,32768);
        if(!n||n>=32768)return {};
        root=std::filesystem::path(std::wstring(local,n))/L"CloudSync"/L"mounts";
    }
    return (root/L"state.json").wstring();
}
struct MountRef{std::wstring mountpoint,remote,root;};
bool read_json_string(std::string const& text,size_t from,size_t limit,const char* key,std::wstring& out){
    auto marker=std::string("\"")+key+"\"";
    auto pos=text.find(marker,from);
    if(pos==std::string::npos||pos>=limit)return false;
    auto colon=text.find(':',pos+marker.size());
    if(colon==std::string::npos||colon>=limit)return false;
    auto first=text.find('"',colon+1);
    if(first==std::string::npos||first>=limit)return false;
    std::string raw;size_t i=first+1;
    for(;i<limit&&text[i]!='"';++i){
        if(text[i]=='\\'&&i+1<limit){
            auto c=text[i+1];
            if(c=='\\'||c=='"'){raw.push_back(c);++i;continue;}
            if(c=='n'){raw.push_back('\n');++i;continue;}
            if(c=='u'&&i+6<limit){
                wchar_t code=static_cast<wchar_t>(std::stoul(text.substr(i+2,4),nullptr,16));
                if(code<0x80)raw.push_back(static_cast<char>(code));
                i+=5;continue;
            }
        }
        raw.push_back(text[i]);
    }
    out=widen(raw);return true;
}
std::vector<MountRef> active_mounts(){
    std::vector<MountRef> result;
    std::ifstream in(state_file(),std::ios::binary);
    if(!in)return result;
    std::string data((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());
    if(data.size()>1048576)data.resize(1048576);
    auto start=data.find("\"mounts\"");
    if(start==std::string::npos)return result;
    auto end=data.find("\"stale\"",start);
    auto section=data.substr(start,end==std::string::npos?std::string::npos:end-start);
    size_t pos=0;
    while((pos=section.find("\"mountpoint\"",pos))!=std::string::npos){
        auto next=section.find("\"mountpoint\"",pos+12);
        auto limit=next==std::string::npos?section.size():next;
        MountRef mount;
        read_json_string(section,pos,limit,"mountpoint",mount.mountpoint);
        read_json_string(section,pos,limit,"remote",mount.remote);
        read_json_string(section,pos,limit,"root",mount.root);
        if(!mount.mountpoint.empty())result.push_back(std::move(mount));
        pos=limit;
    }
    return result;
}
bool cloud_drive_label(std::wstring const& path){
    auto p=normal(path);
    if(p.size()<2||p[1]!=L':')return false;
    wchar_t root[4]={static_cast<wchar_t>(towupper(p[0])),L':',L'\\',0};
    wchar_t label[64]{};DWORD serial=0,maximum=0,flags=0;
    if(!GetVolumeInformationW(root,label,64,&serial,&maximum,&flags,nullptr,0))return false;
    return _wcsicmp(label,L"CloudSync")==0&&GetDriveTypeW(root)==DRIVE_REMOTE;
}
std::wstring matching_mount_point(std::wstring const& path){
    for(auto const& mount:active_mounts())if(path_within_point(path,mount.mountpoint))return mount.mountpoint;
    auto p=normal(path);
    if(p.size()>=2&&p[1]==L':'&&cloud_drive_label(p))return std::wstring(1,towupper(p[0]))+L":";
    return {};
}
bool mounted_root(std::wstring const& path){
    auto mounts=active_mounts();
    for(auto const& mount:mounts)if(path_within_point(path,mount.mountpoint))return true;
    if(!mounts.empty())return false;
    return cloud_drive_label(path);
}
std::wstring profile_key_for(std::wstring const& profile){
    return profile==L"default"?std::wstring(L"Software\\CloudSync\\Desktop"):L"Software\\CloudSync\\Desktop\\Profiles\\"+profile;
}
bool profile_exists(std::wstring const& profile){
    if(profile==L"default")return true;
    HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,profile_key_for(profile).c_str(),0,KEY_READ,&key)!=ERROR_SUCCESS)return false;
    RegCloseKey(key);return true;
}
bool profile_matches_mount(std::wstring const& profile,MountRef const& mount){
    auto key=profile_key_for(profile);
    auto root=normal(read(key,L"Root"));auto shellRoot=normal(read(key,L"ShellRoot"));auto cfg=normal(read(key,L"StorageConfig"));
    auto remoteRoot=normal(mount.remote.rfind(L"local:",0)==0?mount.remote.substr(6):L"");
    auto mountRoot=normal(mount.root);
    if(!root.empty()){
        if(!remoteRoot.empty()&&(same_ci(root,remoteRoot)||under_root(remoteRoot,root)))return true;
        if(!mountRoot.empty()&&(same_ci(root,mountRoot)||under_root(mountRoot,root)))return true;
    }
    if(!shellRoot.empty()){
        if(!remoteRoot.empty()&&(same_ci(shellRoot,remoteRoot)||under_root(remoteRoot,shellRoot)))return true;
        if(!mountRoot.empty()&&(same_ci(shellRoot,mountRoot)||under_root(mountRoot,shellRoot)))return true;
    }
    if(!cfg.empty()){
        auto lower=[](std::wstring value){for(auto& c:value)c=static_cast<wchar_t>(towlower(c));return value;};
        auto remote=lower(mount.remote);auto config=lower(cfg);
        if(remote==config||remote==L"storage:"+config||remote==L"wps:"+config||
            remote.rfind(L"storage:"+config+L":",0)==0||remote.rfind(L"wps:"+config+L":",0)==0)return true;
    }
    return false;
}
// "Open CloudSync" on a mounted drive should open the profile that mounted it.
// Prefer the owner recorded by the GUI, then infer it from the mount's
// remote/root against each registered workspace profile. Empty means fall back
// to the default profile.
std::wstring mount_owner_profile(std::wstring const& path){
    MountRef matched;bool found=false;
    for(auto const& mount:active_mounts())if(path_within_point(path,mount.mountpoint)){matched=mount;found=true;break;}
    if(!found)return {};
    auto recorded=read(L"Software\\CloudSync\\Desktop\\MountOwners",matched.mountpoint.c_str());
    if(!recorded.empty()&&profile_exists(recorded))return recorded;
    if(profile_matches_mount(L"default",matched))return L"default";
    HKEY profiles{};auto key=std::wstring(L"Software\\CloudSync\\Desktop\\Profiles");
    if(RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ,&profiles)!=ERROR_SUCCESS)return {};
    std::wstring result;
    for(DWORD i=0;i<1024;++i){
        wchar_t b[256]{};DWORD n=256;
        if(RegEnumKeyExW(profiles,i,b,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)break;
        std::wstring candidate(b,n);
        if(profile_matches_mount(candidate,matched)){result=candidate;break;}
    }
    RegCloseKey(profiles);return result;
}
bool is_directory(std::wstring const& path){
    auto attr=GetFileAttributesW(path.c_str());return attr!=INVALID_FILE_ATTRIBUTES&&(attr&FILE_ATTRIBUTE_DIRECTORY);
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
    if(!n||n>=32768)return {};return cloudsync::shell_generation::desktop_from_module(std::filesystem::path(std::wstring(b,n)));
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
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray*,LPWSTR* out) override{try{return duplicate((PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?titles_zh:titles)[action],out);}catch(...){return E_OUTOFMEMORY;}}
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray*,LPWSTR* out) override{
        if(!out)return E_POINTER;*out=nullptr;
        try{
            auto exe=desktop();
            // A failed module lookup must not yield a successful relative
            // icon location such as ",-201". Do not probe the filesystem here.
            if(exe.empty()||!exe.is_absolute())return E_FAIL;
            return duplicate(exe.wstring()+L",-"+std::to_wstring((light_menu_foreground()?211:201)+action),out);
        }catch(...){return E_FAIL;}
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray*,LPWSTR* out) override{if(action!=historyAction){if(out)*out=nullptr;return E_NOTIMPL;}if(!out)return E_POINTER;*out=nullptr;try{return duplicate(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?L"查看历史版本并另存为副本":L"View previous versions and save a separate copy",out);}catch(...){return E_OUTOFMEMORY;}}
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* out) override{if(!out)return E_POINTER;*out=ids[action];return S_OK;}
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items,BOOL fOkToBeSlow,EXPCMDSTATE* out) override{
        if(!out)return E_POINTER;*out=ECS_HIDDEN;
        // The shell may ask on its UI thread. Workspace/volume lookups can block;
        // defer them until the shell permits the slower query.
        if(!fOkToBeSlow)return E_PENDING;
        try{
            std::wstring p;if(FAILED(selection(items,p)))return S_OK;
            // Mount detection can query a volume. Only evaluate it for verbs
            // whose state actually depends on a mounted drive.
            switch(action){
                case excludeAction:case includeAction:
                    if(!workspace(p,false))return S_OK;
                    *out=ECS_ENABLED;break;
                case historyAction:
                    if(!workspace(p,true))return S_OK;
                    {auto attr=GetFileAttributesW(p.c_str());if(attr==INVALID_FILE_ATTRIBUTES||(attr&FILE_ATTRIBUTE_DIRECTORY))return S_OK;}
                    *out=ECS_ENABLED;break;
                case mountAction:
                    if(workspace(p,false,nullptr,true)&&!mounted_root(p))*out=ECS_ENABLED;
                    break;
                case unmountAction:{
                    // Invoke performs this workspace lookup even though the
                    // unmount predicate itself only uses the active mount.
                    std::wstring profile;(void)workspace(p,false,&profile,true);
                    bool mounted=mounted_root(p);
                    if(mounted)*out=ECS_ENABLED;
                    break;
                }
                case openAction:{
                    // Invoke uses mount metadata to resolve the owning profile
                    // even when the selected item already belongs to a workspace.
                    std::wstring profile;bool inWorkspace=workspace(p,false,&profile,true);
                    bool mounted=mounted_root(p);
                    if(inWorkspace||mounted)*out=ECS_ENABLED;
                    break;
                }
                case pinAction:
                    if((workspace(p,false,nullptr,true)||mounted_root(p))&&is_directory(p))*out=ECS_ENABLED;
                    break;
            }
        }catch(...){}return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray* items,IBindCtx*) override{
        try{EXPCMDSTATE state{};GetState(items,TRUE,&state);if(state!=ECS_ENABLED)return E_ACCESSDENIED;
            std::wstring p;auto hr=selection(items,p);if(FAILED(hr))return hr;auto exe=desktop();if(exe.empty())return E_FAIL;
            std::wstring profile;bool inWorkspace=workspace(p,action==historyAction,&profile,true);
            if(action==openAction&&mounted_root(p)){auto owner=mount_owner_profile(p);if(!owner.empty())profile=owner;}
            std::wstring cmd=quote(exe.wstring());
            if(action==unmountAction){
                auto point=matching_mount_point(p);if(point.empty())return E_FAIL;
                cmd+=L" --shell-unmount "+quote(point);
            }else if(action==mountAction||action==pinAction){
                if(!inWorkspace&&action==pinAction&&mounted_root(p)){}else if(!inWorkspace)return E_ACCESSDENIED;
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" "+std::wstring(args[action])+L" "+quote(p);
            }else if(action==openAction){
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" --shell-open";
            }else{
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" "+std::wstring(args[action])+L" "+quote(p);
            }
            STARTUPINFOW si{};si.cb=sizeof si;PROCESS_INFORMATION pi{};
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
    if(!out)return E_POINTER;*out=nullptr;unsigned action=0;while(action<std::size(ids)&&id!=ids[action])++action;if(action==std::size(ids))return CLASS_E_CLASSNOTAVAILABLE;
    auto p=new(std::nothrow) Factory(action);if(!p)return E_OUTOFMEMORY;auto hr=p->QueryInterface(iid,out);p->Release();return hr;
}
STDAPI DllCanUnloadNow(){return objects.load()==0?S_OK:S_FALSE;}
