#include <windows.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <atomic>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include "shell_generation_path.h"
#include "shell_mount_target.h"
#include "shell_decision_snapshot.h"
#include "incompressible_extensions.h"
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace {
HINSTANCE module=nullptr;
std::atomic<long> objects{0};
// Cascading root verb CLSID ("CloudSync >") consolidating all legacy top-level verbs.
constexpr CLSID rootMenuId={0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x40}};
constexpr CLSID ids[]={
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
const wchar_t* titles[]={
    L"Exclude from synchronization",L"Remove manual sync exclusion",L"File version history",
    L"Mount as CloudSync drive",L"Unmount CloudSync drive",L"Open CloudSync",L"Pin CloudSync to Quick Access",L"Preprocessor policy…",
    L"Resolve sync conflict / pending…"
};
const wchar_t* titles_zh[]={
    L"排除同步",L"移除手工同步排除",L"文件版本历史",
    L"挂载为 CloudSync 驱动器",L"卸载 CloudSync 驱动器",L"打开 CloudSync",L"将 CloudSync 固定到快速访问",L"透明预处理策略…",
    L"解决同步冲突 / 待处理项…"
};
const wchar_t* args[]={
    L"--shell-exclude",L"--shell-include",L"--shell-history",
    L"--shell-mount",L"--shell-unmount",L"--shell-open",L"--shell-pin",L"--shell-processor-policy",
    L"--shell-conflict-decision"
};
constexpr unsigned excludeAction=0,includeAction=1,historyAction=2,mountAction=3,unmountAction=4,openAction=5,pinAction=6,processorPolicyAction=7,conflictDecisionAction=8,firstToggleAction=9,reconcileProcessorAction=14,hydrationSeparatorAction=15,freeSpaceAction=16,downloadDeviceAction=17,alwaysKeepAction=18,linkSeparatorAction=19,createEntityLinkAction=20,createSymlinkAction=21,rootMenuAction=22;
constexpr const wchar_t* processorsZh[]={L"压缩",L"内容加密",L"分块",L"打包",L"预览"};
constexpr const wchar_t* processorsEn[]={L"compression",L"content encryption",L"splitting",L"packing",L"previews"};
constexpr unsigned processorLightIcons[]={291,292,293,294,295};
constexpr unsigned processorDarkIcons[]={301,302,303,304,305};
static_assert(firstToggleAction==std::size(ids)&&reconcileProcessorAction==firstToggleAction+std::size(processorLightIcons));
constexpr unsigned subMenuOrder[]={
    conflictDecisionAction,historyAction,excludeAction,includeAction,
    mountAction,unmountAction,pinAction,
    processorPolicyAction,9,10,12,13,reconcileProcessorAction,
    openAction,
    hydrationSeparatorAction,freeSpaceAction,downloadDeviceAction,alwaysKeepAction,
    linkSeparatorAction,createEntityLinkAction,createSymlinkAction
};
inline bool is_toggle_action(unsigned a) noexcept {return a>=firstToggleAction&&a<reconcileProcessorAction;}
inline bool is_separator_action(unsigned a) noexcept {return a==hydrationSeparatorAction||a==linkSeparatorAction;}
inline bool is_hydration_action(unsigned a) noexcept {return a==freeSpaceAction||a==downloadDeviceAction||a==alwaysKeepAction;}
inline bool is_link_action(unsigned a) noexcept {return a==createEntityLinkAction||a==createSymlinkAction;}
std::wstring lower_copy(std::wstring value);
inline bool eligible_link_target(std::wstring const& p) noexcept {
    if(p.size()<=3||!iswalpha(p[0])||p[1]!=L':'||p[2]!=L'\\')return false;
    auto low=lower_copy(p);
    if(low.find(L"\\.cloudsync-work")!=std::wstring::npos)return false;
    return true;
}

// Cache theme foreground polarity briefly so opening a 7-item submenu does not
// activate WinRT UISettings 7 times in the same millisecond.
std::atomic<uint64_t> g_themeCache{0};
bool query_light_menu_foreground() noexcept {
    auto isLight=[](unsigned r,unsigned g,unsigned b){return 2*r+5*g+b>8*128;};
    HIGHCONTRASTW contrast{sizeof(HIGHCONTRASTW)};
    if(SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(contrast),&contrast,0)&&
       (contrast.dwFlags&HCF_HIGHCONTRASTON)){auto c=GetSysColor(COLOR_MENUTEXT);return isLight(GetRValue(c),GetGValue(c),GetBValue(c));}
    // Reliable in both dllhost.exe (Win11 modern menu surrogate) and explorer.exe (classic menu).
    DWORD lightTheme=0,cb=sizeof(lightTheme);
    if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                    L"AppsUseLightTheme",RRF_RT_REG_DWORD,nullptr,&lightTheme,&cb)==ERROR_SUCCESS){
        return lightTheme==0;
    }
    try {
        using namespace winrt::Windows::UI::ViewManagement;
        auto c=UISettings().GetColorValue(UIColorType::Foreground);
        return isLight(c.R,c.G,c.B);
    } catch (...) {auto c=GetSysColor(COLOR_MENUTEXT);return isLight(GetRValue(c),GetGValue(c),GetBValue(c));}
}
bool light_menu_foreground() noexcept {
    const uint64_t now=GetTickCount64();
    const uint64_t packed=g_themeCache.load(std::memory_order_relaxed);
    if((packed&2ULL)!=0&&now>=(packed>>2)&&(now-(packed>>2))<1000ULL)return (packed&1ULL)!=0;
    const bool light=query_light_menu_foreground();
    g_themeCache.store((now<<2)|2ULL|(light?1ULL:0ULL),std::memory_order_relaxed);
    return light;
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
std::wstring lower_copy(std::wstring value){
    for(auto& c:value)c=static_cast<wchar_t>(towlower(c));
    return value;
}
std::wstring normal(std::wstring p){
    if(p.starts_with(L"\\\\?\\UNC\\"))p=L"\\\\"+p.substr(8);
    else if(p.starts_with(L"\\\\?\\"))p=p.substr(4);
    for(auto& c:p)if(c==L'/')c=L'\\';
    while(p.size()>3&&p.back()==L'\\')p.pop_back();
    return p;
}
// Zero-I/O normalization for local non-remote drive paths without 8.3 '~' segments.
// Returns false whenever evaluation could touch a network redirector or volume driver.
bool try_normalize_fast_local(std::wstring p,std::wstring& out) noexcept {
    if(p.starts_with(L"\\\\?\\UNC\\"))return false;
    if(p.starts_with(L"\\\\?\\"))p.erase(0,4);
    else if(p.starts_with(L"\\\\"))return false;
    for(auto& c:p)if(c==L'/')c=L'\\';
    if(p.size()<2||!iswalpha(p[0])||p[1]!=L':')return false;
    if(p.size()>2&&p[2]!=L'\\')return false;
    if(p.find(L'~')!=std::wstring::npos)return false;
    while(p.size()>3&&p.back()==L'\\')p.pop_back();
    out=std::move(p);
    return true;
}
bool same_ci(std::wstring const& a,std::wstring const& b) noexcept {
    return a.size()==b.size()&&CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
bool under_root(std::wstring const& p,std::wstring const& root) noexcept {
    if(root.empty())return false;
    if(same_ci(p,root))return true;
    if(p.size()<=root.size())return false;
    if(CompareStringOrdinal(p.data(),static_cast<int>(root.size()),root.data(),static_cast<int>(root.size()),TRUE)!=CSTR_EQUAL)return false;
    return root.back()==L'\\'||p[root.size()]==L'\\';
}
bool history_mode(std::wstring const& key){
    auto mode=read(key,L"Mode");return mode==L"2"||mode==L"3";
}

bool read_wide_json_string(std::wstring const& text,const wchar_t* key,std::wstring& out){
    std::wstring marker=std::wstring(L"\"")+key+L"\"";
    auto pos=text.find(marker);if(pos==std::wstring::npos)return false;
    auto colon=text.find(L':',pos+marker.size());if(colon==std::wstring::npos)return false;
    auto first=text.find(L'"',colon+1);if(first==std::wstring::npos)return false;
    std::wstring value;
    for(size_t i=first+1;i<text.size();++i){
        if(text[i]==L'"'){out=std::move(value);return true;}
        if(text[i]==L'\\'&&i+1<text.size()){
            auto c=text[++i];
            if(c==L'\\'||c==L'"'||c==L'/')value.push_back(c);
            else if(c==L'n')value.push_back(L'\n');
            else if(c==L'r')value.push_back(L'\r');
            else if(c==L't')value.push_back(L'\t');
            else if(c==L'u'&&i+4<text.size()){
                try{value.push_back(static_cast<wchar_t>(std::stoul(text.substr(i+1,4),nullptr,16)));i+=4;}catch(...){return false;}
            }
            continue;
        }
        value.push_back(text[i]);
    }
    return false;
}
struct WorkspaceProfileEntry{
    std::wstring profile;
    std::wstring shellRoot;
    std::wstring managedRoot;
    std::wstring rawRoot;
    std::wstring storageConfigLower;
    bool historyCapable{false};
    std::vector<std::wstring> mountPoints;
};

// Event-invalidated in-memory snapshot of HKCU\Software\CloudSync\Desktop (+ Profiles\*).
// Eliminates O(N_profiles) registry scans on every right-click across non-CloudSync folders
// while observing any profile/root/mode mutation immediately via RegNotifyChangeKeyValue.
class WorkspaceSnapshotCache{
    std::mutex mtx;
    HKEY watchKey{nullptr};
    HANDLE changeEvent{nullptr};
    bool armed{false};
    bool loaded{false};
    std::shared_ptr<const std::vector<WorkspaceProfileEntry>> current{std::make_shared<std::vector<WorkspaceProfileEntry>>()};

    static WorkspaceProfileEntry read_profile_entry(std::wstring const& profileName,std::wstring const& regKey){
        WorkspaceProfileEntry e;
        e.profile=profileName;
        e.shellRoot=normal(read(regKey,L"ShellRoot"));
        if(e.shellRoot.empty())e.shellRoot=normal(read(regKey,L"RegisteredRoot"));
        e.rawRoot=normal(read(regKey,L"Root"));
        e.storageConfigLower=lower_copy(normal(read(regKey,L"StorageConfig")));
        e.historyCapable=history_mode(regKey);
        auto managed=read(regKey,L"ManagedLocalManualV1");
        std::wstring mode,ws;
        if(read_wide_json_string(managed,L"mode",mode)&&mode==L"managed_local_manual_v1"&&read_wide_json_string(managed,L"workspace",ws))
            e.managedRoot=normal(ws);
        return e;
    }
    static std::vector<WorkspaceProfileEntry> load_all(){
        std::vector<WorkspaceProfileEntry> out;
        const std::wstring base=L"Software\\CloudSync\\Desktop";
        out.push_back(read_profile_entry(L"default",base));
        HKEY owners{};
        if(RegOpenKeyExW(HKEY_CURRENT_USER,(base+L"\\MountOwners").c_str(),0,KEY_QUERY_VALUE,&owners)==ERROR_SUCCESS){
            for(DWORD i=0;i<1024;++i){
                wchar_t name[4096];DWORD n=std::size(name);
                if(RegEnumValueW(owners,i,name,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)break;
                if(n)out.front().mountPoints.push_back(normal(std::wstring(name,n)));
            }
            RegCloseKey(owners);
        }
        HKEY profiles{};
        const std::wstring profilesKey=base+L"\\Profiles";
        if(RegOpenKeyExW(HKEY_CURRENT_USER,profilesKey.c_str(),0,KEY_READ,&profiles)==ERROR_SUCCESS){
            for(DWORD i=0;i<1024;++i){
                wchar_t b[256]{};DWORD n=256;
                if(RegEnumKeyExW(profiles,i,b,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)break;
                std::wstring name(b,n);
                out.push_back(read_profile_entry(name,profilesKey+L"\\"+name));
            }
            RegCloseKey(profiles);
        }
        return out;
    }
    void arm_locked() noexcept {
        armed=false;
        if(!watchKey){
            if(RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\CloudSync\\Desktop",0,KEY_NOTIFY|KEY_READ,&watchKey)!=ERROR_SUCCESS){
                watchKey=nullptr;
                return;
            }
        }
        if(!changeEvent){
            changeEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            if(!changeEvent)return;
        }else{
            ResetEvent(changeEvent);
        }
        if(RegNotifyChangeKeyValue(watchKey,TRUE,REG_NOTIFY_CHANGE_NAME|REG_NOTIFY_CHANGE_LAST_SET,changeEvent,TRUE)==ERROR_SUCCESS){
            armed=true;
        }
    }
public:
    void shutdown_dynamic_unload() noexcept {
        std::lock_guard<std::mutex> lock(mtx);
        if(watchKey){RegCloseKey(watchKey);watchKey=nullptr;}
        if(changeEvent){CloseHandle(changeEvent);changeEvent=nullptr;}
        armed=false;loaded=false;
    }
    std::shared_ptr<const std::vector<WorkspaceProfileEntry>> snapshot(bool dispatchWorker=false){
        // A menu query must never queue behind a concurrent settings refresh.
        // Only an already-dispatched action needs an authoritative owner.
        std::unique_lock lock(mtx,std::defer_lock);
        if(dispatchWorker)lock.lock();
        else if(!lock.try_lock())return std::make_shared<const std::vector<WorkspaceProfileEntry>>();
        bool needReload=!loaded||!armed;
        if(!needReload&&changeEvent&&WaitForSingleObject(changeEvent,0)==WAIT_OBJECT_0){
            needReload=true;
        }
        if(!needReload)return current;
        if(watchKey){RegCloseKey(watchKey);watchKey=nullptr;}
        arm_locked();
        if(!watchKey){
            if(!loaded||!current->empty())current=std::make_shared<std::vector<WorkspaceProfileEntry>>();
            loaded=true;
            return current;
        }
        current=std::make_shared<std::vector<WorkspaceProfileEntry>>(load_all());
        loaded=true;
        return current;
    }
};

WorkspaceSnapshotCache& workspace_cache(){
    static WorkspaceSnapshotCache instance;
    return instance;
}

bool workspace_normalized(std::wstring const& p,bool history,std::wstring* profile=nullptr,bool includeRoot=false){
    auto snap=workspace_cache().snapshot(profile!=nullptr);
    for(auto const& entry:*snap){
        if(entry.shellRoot.empty()||(history&&!entry.historyCapable))continue;
        if(includeRoot&&same_ci(p,entry.shellRoot)){
            if(profile)*profile=entry.profile;
            return true;
        }
        if(p.size()<=entry.shellRoot.size())continue;
        if(CompareStringOrdinal(p.data(),static_cast<int>(entry.shellRoot.size()),entry.shellRoot.data(),static_cast<int>(entry.shellRoot.size()),TRUE)!=CSTR_EQUAL)continue;
        if(entry.shellRoot.back()==L'\\'||p[entry.shellRoot.size()]==L'\\'){
            if(profile)*profile=entry.profile;
            return true;
        }
    }
    return false;
}
bool workspace(std::wstring const& path,bool history,std::wstring* profile=nullptr,bool includeRoot=false){
    return workspace_normalized(normal(path),history,profile,includeRoot);
}
bool managed_workspace_normalized(std::wstring const& p,std::wstring* profile=nullptr){
    auto snap=workspace_cache().snapshot(profile!=nullptr);
    for(auto const& entry:*snap){
        if(!under_root(p,entry.managedRoot))continue;
        if(profile)*profile=entry.profile;
        return true;
    }
    return false;
}
bool managed_workspace(std::wstring const& p,std::wstring* profile=nullptr){
    return managed_workspace_normalized(normal(p),profile);
}
bool is_root_drive_normalized(std::wstring const& p) noexcept {
    return p.size()==2&&iswalpha(p[0])&&p[1]==L':';
}
bool path_within_point_normalized(std::wstring const& p,std::wstring const& point) noexcept {
    if(point.empty())return false;
    if(is_root_drive_normalized(point))return p.size()>=2&&towupper(p[0])==towupper(point[0])&&p[1]==L':'&&(p.size()==2||p[2]==L'\\');
    return under_root(p,point);
}
std::wstring widen(std::string const& value){
    if(value.empty())return {};
    auto size=MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0);
    if(size<=0)return {};
    std::wstring out(size,L'\0');MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),out.data(),size);return out;
}
std::wstring state_file(bool* hasCustomEnv=nullptr){
    wchar_t directory[32768]{};auto length=GetEnvironmentVariableW(L"CLOUDSYNC_MOUNT_STATE_DIR",directory,32768);
    if(hasCustomEnv)*hasCustomEnv=(length>0&&length<32768);
    std::filesystem::path root;
    if(length&&length<32768)root=std::wstring(directory,length);
    else{
        wchar_t local[32768]{};auto n=GetEnvironmentVariableW(L"LOCALAPPDATA",local,32768);
        if(!n||n>=32768)return {};
        root=std::filesystem::path(std::wstring(local,n))/L"CloudSync"/L"mounts";
    }
    return (root/L"state.json").wstring();
}
struct MountRef{std::wstring mountpoint,mountpointNorm,remote,root;};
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
std::vector<MountRef> parse_mounts_file(std::wstring const& filePath){
    std::vector<MountRef> result;
    std::ifstream in(filePath,std::ios::binary);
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
        if(!mount.mountpoint.empty()){
            mount.mountpointNorm=normal(mount.mountpoint);
            result.push_back(std::move(mount));
        }
        pos=limit;
    }
    return result;
}

class MountSnapshotCache{
    std::mutex mtx;
    std::wstring cachedPath;
    bool cachedExists{false};
    FILETIME cachedWriteTime{};
    FILETIME cachedCreationTime{};
    DWORD cachedSizeHigh{0};
    DWORD cachedSizeLow{0};
    ULONGLONG lastStatTick{0};
    bool initialized{false};
    std::shared_ptr<const std::vector<MountRef>> current{std::make_shared<std::vector<MountRef>>()};
public:
    std::shared_ptr<const std::vector<MountRef>> snapshot(){
        bool customEnv=false;
        const std::wstring path=state_file(&customEnv);
        const ULONGLONG now=GetTickCount64();
        std::lock_guard<std::mutex> lock(mtx);
        if(!customEnv&&initialized&&cachedPath==path&&(now-lastStatTick)<250ULL){
            return current;
        }
        lastStatTick=now;
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        const bool exists=!path.empty()&&
            GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&fad)&&
            !(fad.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY);
        if(!exists){
            if(!initialized||cachedExists||cachedPath!=path){
                current=std::make_shared<std::vector<MountRef>>();
            }
            cachedPath=path;
            cachedExists=false;
            initialized=true;
            return current;
        }
        if(!customEnv&&initialized&&cachedExists&&cachedPath==path&&
           fad.nFileSizeHigh==cachedSizeHigh&&fad.nFileSizeLow==cachedSizeLow&&
           CompareFileTime(&fad.ftLastWriteTime,&cachedWriteTime)==0&&
           CompareFileTime(&fad.ftCreationTime,&cachedCreationTime)==0){
            return current;
        }
        current=std::make_shared<std::vector<MountRef>>(parse_mounts_file(path));
        cachedPath=path;
        cachedExists=true;
        cachedWriteTime=fad.ftLastWriteTime;
        cachedCreationTime=fad.ftCreationTime;
        cachedSizeHigh=fad.nFileSizeHigh;
        cachedSizeLow=fad.nFileSizeLow;
        initialized=true;
        return current;
    }
};

MountSnapshotCache& mount_cache(){
    static MountSnapshotCache instance;
    return instance;
}

std::shared_ptr<const std::vector<MountRef>> active_mounts(){
    return mount_cache().snapshot();
}
// CLI mounts have no Desktop profile. The mount process owns both event
// handles for its lifetime. Existence is a hint only. Never wait on a hint.
bool live_mount_hint(std::wstring const& path){
    if(path.size()<2||path[1]!=L':')return false;
    auto present=[](std::wstring const& name){
        HANDLE event=OpenEventW(SYNCHRONIZE,FALSE,name.c_str());
        if(!event)return false;
        CloseHandle(event);
        return true;
    };
    auto lower=[](wchar_t c){return static_cast<wchar_t>((c>=L'A'&&c<=L'Z')?c+32:c);};
    if(!present(std::wstring(L"Local\\CloudSync.MountVolume.v1.")+lower(path.front())))return false;
    uint64_t hash=14695981039346656037ull;
    unsigned prefixes=0;
    for(size_t i=0;i<path.size();++i){
        hash=(hash^static_cast<uint64_t>(lower(path[i])))*1099511628211ull;
        if(i+1<path.size()&&path[i+1]!=L'\\')continue;
        if(++prefixes>128)break;
        if(present(L"Local\\CloudSync.LiveMount.v1."+std::to_wstring(hash)))return true;
    }
    return false;
}
bool known_mount(std::wstring const& path,bool dispatchWorker=false){
    auto snapshot=workspace_cache().snapshot(dispatchWorker);
    if(!snapshot->empty()){
        for(auto const& point:snapshot->front().mountPoints)
            if(path_within_point_normalized(path,point))return true;
    }
    return live_mount_hint(path);
}
bool active_mount_contains_normalized(std::wstring const& normalizedPath){
    auto mounts=active_mounts();
    for(auto const& mount:*mounts){
        if(path_within_point_normalized(normalizedPath,mount.mountpointNorm))return true;
    }
    return false;
}
// Check GetDriveTypeW == DRIVE_REMOTE before GetVolumeInformationW so local fixed/removable
// drives never pay volume filesystem I/O when mounts/state.json is absent or empty.
bool cloud_drive_label_normalized(std::wstring const& p){
    if(p.size()<2||p[1]!=L':')return false;
    wchar_t root[4]={static_cast<wchar_t>(towupper(p[0])),L':',L'\\',0};
    if(GetDriveTypeW(root)!=DRIVE_REMOTE)return false;
    wchar_t label[64]{};DWORD serial=0,maximum=0,flags=0;
    if(!GetVolumeInformationW(root,label,64,&serial,&maximum,&flags,nullptr,0))return false;
    return _wcsicmp(label,L"CloudSync")==0;
}
std::wstring matching_mount_point(std::wstring const& path){
    auto p=normal(path);
    auto mounts=active_mounts();
    for(auto const& mount:*mounts)if(path_within_point_normalized(p,mount.mountpointNorm))return mount.mountpoint;
    if(p.size()>=2&&p[1]==L':'&&cloud_drive_label_normalized(p))return std::wstring(1,static_cast<wchar_t>(towupper(p[0])))+L":";
    return {};
}
bool mounted_root(std::wstring const& path){
    auto p=normal(path);
    auto mounts=active_mounts();
    for(auto const& mount:*mounts)if(path_within_point_normalized(p,mount.mountpointNorm))return true;
    if(!mounts->empty())return false;
    return cloud_drive_label_normalized(p);
}
bool profile_entry_matches_mount(WorkspaceProfileEntry const& entry,MountRef const& mount,std::wstring const& remoteRoot,std::wstring const& mountRoot,std::wstring const& remoteLower){
    if(!entry.rawRoot.empty()){
        if(!remoteRoot.empty()&&(same_ci(entry.rawRoot,remoteRoot)||under_root(remoteRoot,entry.rawRoot)))return true;
        if(!mountRoot.empty()&&(same_ci(entry.rawRoot,mountRoot)||under_root(mountRoot,entry.rawRoot)))return true;
    }
    if(!entry.shellRoot.empty()){
        if(!remoteRoot.empty()&&(same_ci(entry.shellRoot,remoteRoot)||under_root(remoteRoot,entry.shellRoot)))return true;
        if(!mountRoot.empty()&&(same_ci(entry.shellRoot,mountRoot)||under_root(mountRoot,entry.shellRoot)))return true;
    }
    if(!entry.storageConfigLower.empty()){
        auto const& config=entry.storageConfigLower;
        if(remoteLower==config||remoteLower==L"storage:"+config||remoteLower==L"wps:"+config||
           remoteLower.rfind(L"storage:"+config+L":",0)==0||remoteLower.rfind(L"wps:"+config+L":",0)==0)return true;
    }
    (void)mount;
    return false;
}
// "Open CloudSync" on a mounted drive should open the profile that mounted it.
// Prefer the owner recorded by the GUI, then infer it from the mount's
// remote/root against each registered workspace profile. Empty means fall back
// to the default profile.
std::wstring mount_owner_profile(std::wstring const& path){
    auto p=normal(path);
    auto mounts=active_mounts();
    MountRef matched;bool found=false;
    for(auto const& mount:*mounts)if(path_within_point_normalized(p,mount.mountpointNorm)){matched=mount;found=true;break;}
    if(!found)return {};
    auto snap=workspace_cache().snapshot(true);
    auto recorded=read(L"Software\\CloudSync\\Desktop\\MountOwners",matched.mountpoint.c_str());
    if(!recorded.empty()){
        if(recorded==L"default")return recorded;
        for(auto const& entry:*snap)if(entry.profile==recorded)return recorded;
    }
    const auto remoteRoot=normal(matched.remote.rfind(L"local:",0)==0?matched.remote.substr(6):L"");
    const auto mountRoot=normal(matched.root);
    const auto remoteLower=lower_copy(matched.remote);
    for(auto const& entry:*snap){
        if(profile_entry_matches_mount(entry,matched,remoteRoot,mountRoot,remoteLower))return entry.profile;
    }
    return {};
}
bool shortcut_name(std::wstring const& path) noexcept {
    return path.size()>=4&&CompareStringOrdinal(path.data()+path.size()-4,4,L".lnk",4,TRUE)==CSTR_EQUAL;
}
struct SelectedItem {
    std::wstring path;
    std::wstring norm;
    SFGAOF attrs{0};
    bool isDir{false};
    bool isShortcut{false};
    bool isFilesystem{false};
    bool isStream{false};
    bool isLink{false};
};
constexpr DWORD kMaxStateItems=256;
// Zero-I/O extraction of selected items' filesystem paths and Shell attributes.
// Never binds to link handlers, opens files, or follows symlinks/shortcuts.
HRESULT extract_selection(IShellItemArray* items,std::vector<SelectedItem>& out,DWORD maxItems=kMaxStateItems,bool normalizeNow=true){
    out.clear();
    if(!items)return E_INVALIDARG;
    DWORD count=0;
    auto hr=items->GetCount(&count);
    if(FAILED(hr)||count==0)return E_INVALIDARG;
    const DWORD limit=count<=maxItems?count:maxItems;
    out.reserve(limit+(count>maxItems?1u:0u));
    auto append=[&](DWORD idx){
        IShellItem* item=nullptr;
        if(FAILED(items->GetItemAt(idx,&item))||!item)return;
        PWSTR value=nullptr;
        SFGAOF attrs=0;
        const bool gotPath=SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH,&value))&&value!=nullptr;
        const bool gotAttrs=SUCCEEDED(item->GetAttributes(SFGAO_FOLDER|SFGAO_FILESYSTEM|SFGAO_STREAM|SFGAO_LINK,&attrs));
        item->Release();
        if(!gotPath){if(value)CoTaskMemFree(value);return;}
        SelectedItem s;
        try{s.path=value;}catch(...){CoTaskMemFree(value);throw;}
        CoTaskMemFree(value);
        if(s.path.empty())return;
        if(normalizeNow)s.norm=normal(s.path);
        s.isShortcut=shortcut_name(s.path);
        if(gotAttrs){
            s.attrs=attrs;
            s.isDir=!s.isShortcut&&(attrs&SFGAO_FOLDER)!=0;
            s.isFilesystem=(attrs&SFGAO_FILESYSTEM)!=0;
            s.isStream=(attrs&SFGAO_STREAM)!=0;
            s.isLink=(attrs&SFGAO_LINK)!=0;
        }
        out.push_back(std::move(s));
    };
    for(DWORD i=0;i<limit;++i)append(i);
    if(count>maxItems)append(count-1);
    return out.empty()?E_INVALIDARG:S_OK;
}
// Classic/modern Explorer edge cases can pass items == nullptr; resolve from IObjectWithSite.
HRESULT resolve_selection_from_site(IUnknown* site,IShellItemArray** out) noexcept {
    if(!out)return E_POINTER;
    *out=nullptr;
    if(!site)return E_NOINTERFACE;
    IServiceProvider* sp=nullptr;
    if(FAILED(site->QueryInterface(IID_PPV_ARGS(&sp)))||!sp)return E_NOINTERFACE;
    IShellBrowser* browser=nullptr;
    HRESULT hr=sp->QueryService(SID_STopLevelBrowser,IID_PPV_ARGS(&browser));
    sp->Release();
    if(FAILED(hr)||!browser)return hr;
    IShellView* view=nullptr;
    hr=browser->QueryActiveShellView(&view);
    browser->Release();
    if(FAILED(hr)||!view)return hr;
    IFolderView2* fv2=nullptr;
    hr=view->QueryInterface(IID_PPV_ARGS(&fv2));
    if(SUCCEEDED(hr)&&fv2){
        hr=fv2->GetSelection(FALSE,out);
        if(FAILED(hr)||!*out){
            IPersistFolder2* pf=nullptr;
            if(SUCCEEDED(fv2->GetFolder(IID_PPV_ARGS(&pf)))&&pf){
                PIDLIST_ABSOLUTE pidl=nullptr;
                if(SUCCEEDED(pf->GetCurFolder(&pidl))&&pidl){
                    PCIDLIST_ABSOLUTE arr[]={pidl};
                    hr=SHCreateShellItemArrayFromIDLists(1,arr,out);
                    CoTaskMemFree(pidl);
                }
                pf->Release();
            }
        }
        fv2->Release();
    }
    view->Release();
    return (*out)?S_OK:E_FAIL;
}
HRESULT extract_selection_or_site(IShellItemArray* items,IUnknown* site,std::vector<SelectedItem>& out,DWORD maxItems=kMaxStateItems,bool normalizeNow=true){
    if(items)return extract_selection(items,out,maxItems,normalizeNow);
    IShellItemArray* fallback=nullptr;
    if(FAILED(resolve_selection_from_site(site,&fallback))||!fallback)return E_INVALIDARG;
    HRESULT hr=extract_selection(fallback,out,maxItems,normalizeNow);
    fallback->Release();
    return hr;
}
bool directory_item(SelectedItem const& item,bool wantDirectory) noexcept {
    if(item.isShortcut)return !wantDirectory;
    return item.isDir==wantDirectory;
}
bool directory_selection(IShellItemArray* items,std::wstring const& path,bool wantDirectory){
    if(shortcut_name(path))return !wantDirectory;
    SFGAOF attrs{};
    return items&&SUCCEEDED(items->GetAttributes(SIATTRIBFLAGS_AND,SFGAO_FOLDER,&attrs))&&
           bool(attrs&SFGAO_FOLDER)==wantDirectory;
}
// Zero-I/O, zero-allocation fast check (~15-50 ns): grey out per-file
// compression on blacklisted already-compressed / high-entropy formats.
bool compression_skipped_item(SelectedItem const& item) noexcept {
    return !item.isDir&&cloudsync::is_high_entropy_file_path(item.norm);
}
bool compression_skipped_file(IShellItemArray* items,std::wstring const& path){
    return cloudsync::is_high_entropy_file_path(path)&&directory_selection(items,path,false);
}
// Shell namespace folders also include archives and shortcuts. Only accept
// a filesystem directory described by the supplied selection.
bool mount_item(SelectedItem const& item) noexcept {
    constexpr SFGAOF required=SFGAO_FOLDER|SFGAO_FILESYSTEM;
    constexpr SFGAOF mask=required|SFGAO_STREAM|SFGAO_LINK;
    return !item.isShortcut&&cloudsync_shell_mount::local_path(item.path)&&(item.attrs&mask)==required;
}
bool mount_selection(IShellItemArray* items,std::wstring const& path){
    constexpr SFGAOF required=SFGAO_FOLDER|SFGAO_FILESYSTEM;
    constexpr SFGAOF mask=required|SFGAO_STREAM|SFGAO_LINK;
    SFGAOF attrs{};
    return !shortcut_name(path)&&cloudsync_shell_mount::local_path(path)&&items&&
        SUCCEEDED(items->GetAttributes(SIATTRIBFLAGS_AND,mask,&attrs))&&(attrs&mask)==required;
}
std::string utf8_encode(std::wstring const& w){
    if(w.empty())return {};
    int n=WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);
    if(n<=0)return {};
    std::string out(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),out.data(),n,nullptr,nullptr);
    return out;
}
std::wstring write_batch_file(std::vector<std::wstring> const& paths){
    if(paths.size()<=1)return {};
    std::filesystem::path dir;
    wchar_t local[32768]{};
    DWORD n=GetEnvironmentVariableW(L"LOCALAPPDATA",local,32768);
    if(n&&n<32768)dir=std::filesystem::path(std::wstring(local,n))/L"CloudSync"/L"Temp";
    else{
        wchar_t tmp[32768]{};
        DWORD t=GetTempPathW(32768,tmp);
        if(!t||t>=32768)return {};
        dir=std::filesystem::path(std::wstring(tmp,t))/L"CloudSync";
    }
    std::error_code ec;
    std::filesystem::create_directories(dir,ec);
    GUID g{};
    if(FAILED(CoCreateGuid(&g)))return {};
    wchar_t guidStr[40]{};
    if(!StringFromGUID2(g,guidStr,40))return {};
    std::wstring name=L"shell-batch-";
    for(wchar_t c:guidStr)if(c&&c!=L'{'&&c!=L'}')name.push_back(c);
    name+=L".txt";
    auto full=dir/name;
    std::ofstream out(full,std::ios::binary|std::ios::trunc);
    if(!out)return {};
    for(auto const& p:paths){
        auto line=utf8_encode(p);
        out.write(line.data(),static_cast<std::streamsize>(line.size()));
        out.put('\n');
    }
    out.flush();
    if(!out)return {};
    return full.wstring();
}
cloudsync::shell_decisions::State decision_for(std::wstring const& normalized,std::wstring* owner=nullptr,
                                          cloudsync::shell_decisions::Reader* reader=nullptr,bool dispatchWorker=false){
    auto snap=workspace_cache().snapshot(dispatchWorker);
    WorkspaceProfileEntry const* best=nullptr;
    bool ambiguous=false;
    for(auto const& entry:*snap){
        if(!under_root(normalized,entry.shellRoot))continue;
        if(!best||entry.shellRoot.size()>best->shellRoot.size()){best=&entry;ambiguous=false;}
        else if(entry.shellRoot.size()==best->shellRoot.size())ambiguous=true;
    }
    if(!best||ambiguous)return {};
    auto start=best->shellRoot.size();
    if(start<normalized.size()&&normalized[start]==L'\\')++start;
    if(owner)*owner=best->profile;
    if(reader)return reader->get(best->profile,best->shellRoot,normalized.substr(start));
    return cloudsync::shell_decisions::query(best->profile,best->shellRoot,normalized.substr(start));
}
HRESULT selection(IShellItemArray* items,std::wstring& path){
    if(!items)return E_INVALIDARG;DWORD n=0;if(FAILED(items->GetCount(&n))||n!=1)return E_INVALIDARG;
    IShellItem* item=nullptr;auto hr=items->GetItemAt(0,&item);if(FAILED(hr))return hr;if(!item)return E_INVALIDARG;
    // The filesystem name denotes the selected .lnk itself. Never bind to its
    // handler, follow a link, or obtain its target for a processor command.
    PWSTR value=nullptr;hr=item->GetDisplayName(SIGDN_FILESYSPATH,&value);item->Release();if(FAILED(hr))return hr;if(!value)return E_INVALIDARG;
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

class Command final:public IExplorerCommand,public IObjectWithSite{
    std::atomic<ULONG> refs{1};unsigned action;bool submenuChild;
    std::mutex siteLock;
    IUnknown* siteObj{nullptr};
    IUnknown* acquire_site() noexcept {
        std::lock_guard<std::mutex> lock(siteLock);
        if(siteObj)siteObj->AddRef();
        return siteObj;
    }
    struct SiteGuard {
        IUnknown* p{};
        ~SiteGuard(){if(p)p->Release();}
    };
    struct Offer {
        std::wstring signature,profile;
        unsigned code{};
        bool titled{};
    };
    std::mutex offerLock;
    Offer offered;
    static std::wstring selection_signature(std::vector<SelectedItem> const& items){
        if(items.empty())return {};
        if(items.size()==1)return items[0].norm;
        return std::to_wstring(items.size())+L"|"+items.front().norm+L"|"+items.back().norm;
    }
    // Union toggle evaluation across 1..N items:
    // If ANY eligible item does NOT have `bit` enabled -> offer "Turn on" (128|bit).
    // Only if ALL eligible items already have `bit` enabled -> offer "Turn off" (bit).
    unsigned observe_items(std::vector<SelectedItem> const& items,bool title){
        const unsigned bit=1u<<(action-firstToggleAction);
        std::wstring profile;
        bool anyEligible=false;
        bool anyDisabled=false;
        bool singleProfile=true;
        for(auto const& item:items){
            if(item.norm.empty())continue;
            std::wstring owner;
            auto st=decision_for(item.norm,&owner,reader.get());
            if(!(st.available&bit))continue;
            anyEligible=true;
            if(!(st.enabled&bit))anyDisabled=true;
            if(profile.empty())profile=std::move(owner);
            else if(profile!=owner)singleProfile=false;
            if(anyDisabled&&!singleProfile)break;
        }
        const unsigned code=anyEligible?(anyDisabled?(128u|bit):bit):0;
        const auto sig=selection_signature(items);
        std::unique_lock lock(offerLock,std::try_to_lock);
        if(!lock)return 0;
        if(title&&!code&&(sig.empty()||sig==offered.signature)){
            if(offered.code)offered.titled=true;
            return offered.code;
        }
        if(code&&(title||!offered.titled||sig!=offered.signature))
            offered={sig,singleProfile?std::move(profile):std::wstring{},code,title};
        return code;
    }
    static bool hydration_eligible(SelectedItem const& item,cloudsync::shell_decisions::Reader* r){
        if(!workspace_normalized(item.norm,false,nullptr,true))return false;
        auto st=decision_for(item.norm,nullptr,r);
        if(!st.present)return true;
        return st.included||st.rootSelected;
    }
    static EXPCMDSTATE item_action_state(unsigned act,SelectedItem const& item,cloudsync::shell_decisions::Reader* r){
        auto const& p=item.norm;
        if(p.empty())return ECS_HIDDEN;
        auto mounted=[&]{return known_mount(p);};
        switch(act){
            case excludeAction:case includeAction:{
                auto st=decision_for(p,nullptr,r);
                return (act==excludeAction?st.included:st.manual)?ECS_ENABLED:ECS_HIDDEN;
            }
            case historyAction:
                return (workspace_normalized(p,true)&&directory_item(item,false))?ECS_ENABLED:ECS_HIDDEN;
            case mountAction:
                return (mount_item(item)&&workspace_normalized(p,false,nullptr,true)&&!known_mount(p))?ECS_ENABLED:ECS_HIDDEN;
            case unmountAction:
                return mounted()?ECS_ENABLED:ECS_HIDDEN;
            case openAction:
                return (workspace_normalized(p,false,nullptr,true)||mounted())?ECS_ENABLED:ECS_HIDDEN;
            case processorPolicyAction:{
                auto st=decision_for(p,nullptr,r);
                if((st.present&&(st.included||st.rootSelected))||
                   (!workspace_normalized(p,false,nullptr,true)&&managed_workspace_normalized(p)))return ECS_ENABLED;
                return ECS_HIDDEN;
            }
            case conflictDecisionAction:
                return decision_for(p,nullptr,r).conflict?ECS_ENABLED:ECS_HIDDEN;
            case pinAction:
                return ((workspace_normalized(p,false,nullptr,true)||mounted())&&directory_item(item,true))?ECS_ENABLED:ECS_HIDDEN;
            case reconcileProcessorAction:{
                auto st=decision_for(p,nullptr,r);
                return (st.present&&(st.included||st.rootSelected)&&st.available!=0)?ECS_ENABLED:ECS_HIDDEN;
            }
            case freeSpaceAction:
            case downloadDeviceAction:
            case alwaysKeepAction:
                return hydration_eligible(item,r)?ECS_ENABLED:ECS_HIDDEN;
            case createEntityLinkAction:
            case createSymlinkAction:
                return eligible_link_target(p)?ECS_ENABLED:ECS_HIDDEN;
            default:
                if(is_toggle_action(act)){
                    if(act==firstToggleAction+2)return ECS_HIDDEN;
                    const unsigned bit=1u<<(act-firstToggleAction);
                    auto st=decision_for(p,nullptr,r);
                    if(!(st.available&bit))return ECS_HIDDEN;
                    if(act==firstToggleAction&&compression_skipped_item(item))return ECS_DISABLED;
                    return ECS_ENABLED;
                }
                return ECS_HIDDEN;
        }
    }
    static bool any_enabled(std::vector<SelectedItem> const& items,std::initializer_list<unsigned> actions,cloudsync::shell_decisions::Reader* r){
        for(auto const& item:items){
            for(unsigned act:actions){
                if(item_action_state(act,item,r)==ECS_ENABLED)return true;
            }
        }
        return false;
    }
    std::shared_ptr<cloudsync::shell_decisions::Reader> reader;
public:
    explicit Command(unsigned a,bool isSubmenuChild=false,std::shared_ptr<cloudsync::shell_decisions::Reader> shared={}):
        action(a),submenuChild(isSubmenuChild),reader(std::move(shared)){++objects;}
    ~Command(){if(siteObj)siteObj->Release();--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        if(iid==IID_IUnknown||iid==__uuidof(IExplorerCommand))*out=static_cast<IExplorerCommand*>(this);
        else if(iid==__uuidof(IObjectWithSite))*out=static_cast<IObjectWithSite*>(this);
        else return E_NOINTERFACE;
        AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE SetSite(IUnknown* pUnkSite) override{
        std::lock_guard<std::mutex> lock(siteLock);
        if(pUnkSite)pUnkSite->AddRef();
        if(siteObj)siteObj->Release();
        siteObj=pUnkSite;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetSite(REFIID riid,void** ppvSite) override{
        if(!ppvSite)return E_POINTER;*ppvSite=nullptr;
        SiteGuard guard{acquire_site()};
        if(!guard.p)return E_FAIL;
        return guard.p->QueryInterface(riid,ppvSite);
    }
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray* items,LPWSTR* out) override{
        try{
            const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
            if(is_separator_action(action))return duplicate(L"",out);
            if(action==freeSpaceAction)return duplicate(zh?L"释放空间":L"Free up space",out);
            if(action==downloadDeviceAction)return duplicate(zh?L"下载到设备":L"Download to this device",out);
            if(action==alwaysKeepAction)return duplicate(zh?L"始终保留到设备上":L"Always keep on this device",out);
            if(action==createEntityLinkAction){
                std::vector<SelectedItem> sel;
                bool hasDir=false,hasFile=false;
                if(SUCCEEDED(extract_selection(items,sel,kMaxStateItems,false))){
                    for(auto const& it:sel){if(it.isDir)hasDir=true;else hasFile=true;if(hasDir&&hasFile)break;}
                }
                if(hasDir&&hasFile)return duplicate(zh?L"创建目录联结 / 硬链接":L"Create Directory Junction / Hard Link",out);
                if(hasDir)return duplicate(zh?L"创建目录联结":L"Create Directory Junction",out);
                return duplicate(zh?L"创建硬链接":L"Create hard link",out);
            }
            if(action==createSymlinkAction)return duplicate(zh?L"创建软链接":L"Create symbolic link",out);
            if(action==reconcileProcessorAction)return duplicate(zh?L"立即一致化前处理状态":L"Reconcile preprocessor state now",out);
            if(action<firstToggleAction)return duplicate((zh?titles_zh:titles)[action],out);
            const auto index=action-firstToggleAction,bit=1u<<index;
            std::vector<SelectedItem> sel;
            if(FAILED(extract_selection(items,sel,kMaxStateItems,true)))sel.clear();
            if(action==firstToggleAction&&!sel.empty()){
                bool anyEligible=false,anyCompressible=false;
                for(auto const& it:sel){
                    if(!(decision_for(it.norm,nullptr,reader.get()).available&bit))continue;
                    anyEligible=true;
                    if(!compression_skipped_item(it)){anyCompressible=true;break;}
                }
                if(anyEligible&&!anyCompressible){
                    return duplicate(zh?L"压缩（高熵/已压缩格式自动跳过）":L"Compression (skipped for compressed format)",out);
                }
            }
            const auto code=observe_items(sel,true);
            if(!code)return duplicate(std::wstring((zh?processorsZh:processorsEn)[index])+L"…",out);
            bool enabled=code==bit;
            return duplicate(std::wstring(zh?(enabled?L"关闭":L"启用"):(enabled?L"Turn off ":L"Turn on "))+
                             (zh?processorsZh:processorsEn)[index],out);
        }catch(...){return E_OUTOFMEMORY;}
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray* items,LPWSTR* out) override{
        if(!out)return E_POINTER;*out=nullptr;
        try{
            auto exe=desktop();
            // A failed module lookup must not yield a successful relative
            // icon location such as ",-201". Do not probe the filesystem here.
            if(exe.empty()||!exe.is_absolute())return E_FAIL;
            if(is_separator_action(action))return E_NOTIMPL;
            const bool dark=light_menu_foreground();
            auto res=[&](unsigned lightId,unsigned darkId){
                return duplicate(exe.wstring()+L",-"+std::to_wstring(dark?darkId:lightId),out);
            };
            if(action==conflictDecisionAction)return res(271,281);
            if(action==reconcileProcessorAction)return res(272,282);
            if(action==freeSpaceAction)return res(273,283);
            if(action==downloadDeviceAction)return res(274,284);
            if(action==alwaysKeepAction)return res(275,285);
            if(action==createEntityLinkAction){
                std::vector<SelectedItem> sel;
                bool hasDir=false,hasFile=false;
                if(items&&SUCCEEDED(extract_selection(items,sel,kMaxStateItems,false))){
                    for(auto const& it:sel){if(it.isDir)hasDir=true;else hasFile=true;if(hasDir&&hasFile)break;}
                }
                return (!hasDir&&hasFile)?res(277,287):res(276,286);
            }
            if(action==createSymlinkAction)return res(278,288);
            if(is_toggle_action(action)){
                const unsigned idx=action-firstToggleAction;
                return res(processorLightIcons[idx],processorDarkIcons[idx]);
            }
            return duplicate(exe.wstring()+L",-"+std::to_wstring((dark?211:201)+action),out);
        }catch(...){return E_FAIL;}
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray* items,LPWSTR* out) override{
        const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
        if(action==firstToggleAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{
                std::vector<SelectedItem> sel;
                if(SUCCEEDED(extract_selection(items,sel,kMaxStateItems,true))&&!sel.empty()){
                    bool allSkipped=true;
                    for(auto const& it:sel){
                        if(!compression_skipped_item(it)){allSkipped=false;break;}
                    }
                    if(allSkipped){
                        return duplicate(zh?L"所选文件属于已压缩或高熵格式，透明压缩会自动跳过（加密功能不受影响）。":L"Selected files are already compressed or high-entropy formats; transparent compression always skips them (encryption is unaffected).",out);
                    }
                }
            }catch(...){}
            return E_NOTIMPL;
        }
        if(action==freeSpaceAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(zh?L"释放已同步且支持按需加载的文件的本地空间（跳过预处理常驻文件与未同步文件）":L"Free local disk space for synced on-demand files (skips resident preprocessed and dirty files)",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action==downloadDeviceAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(zh?L"将所选云端文件下载到本机缓存，不强制设为始终保留":L"Download selected cloud files to this device without pinning them as always keep",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action==alwaysKeepAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(zh?L"下载并锁定所选文件或目录始终保留在此设备上":L"Download and pin selected items to always stay available on this device",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action==reconcileProcessorAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(zh?L"立即重新处理并上传所选文件或目录下与当前前处理规则不一致的已有文件":L"Re-process and re-upload selected files or existing files in selected folders that do not match current preprocessor rules",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action==conflictDecisionAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(zh?L"检查并处理所选文件或工作区的同步冲突与待确认记录":L"Inspect and resolve sync conflicts or pending items for selected items or workspace",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action!=historyAction){if(out)*out=nullptr;return E_NOTIMPL;}
        if(!out)return E_POINTER;*out=nullptr;
        try{return duplicate(zh?L"查看历史版本并另存为副本":L"View previous versions and save a separate copy",out);}catch(...){return E_OUTOFMEMORY;}
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* out) override{
        if(!out)return E_POINTER;
        *out=ids[action<firstToggleAction?action:0];
        if(is_toggle_action(action))out->Data4[7]=static_cast<BYTE>(0x41+action);
        else if(action>=reconcileProcessorAction)out->Data4[7]=static_cast<BYTE>(0x60+(action-reconcileProcessorAction));
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items,BOOL fOkToBeSlow,EXPCMDSTATE* out) override{
        if(!out)return E_POINTER;*out=ECS_HIDDEN;
        if(!fOkToBeSlow&&!submenuChild&&action!=mountAction)return E_PENDING;
        try{
            std::vector<SelectedItem> sel;
            SiteGuard sg{items?nullptr:acquire_site()};
            if(FAILED(extract_selection_or_site(items,sg.p,sel,kMaxStateItems,true))||sel.empty())return S_OK;
            if(action==hydrationSeparatorAction){
                const bool hasMain=any_enabled(sel,{conflictDecisionAction,historyAction,excludeAction,includeAction,mountAction,unmountAction,pinAction,processorPolicyAction,9,10,12,13,reconcileProcessorAction,openAction},reader.get());
                const bool hasHydration=any_enabled(sel,{freeSpaceAction,downloadDeviceAction,alwaysKeepAction},reader.get());
                if(hasMain&&hasHydration)*out=ECS_ENABLED;
                return S_OK;
            }
            if(action==linkSeparatorAction){
                const bool hasAbove=any_enabled(sel,{conflictDecisionAction,historyAction,excludeAction,includeAction,mountAction,unmountAction,pinAction,processorPolicyAction,9,10,12,13,reconcileProcessorAction,openAction,freeSpaceAction,downloadDeviceAction,alwaysKeepAction},reader.get());
                const bool hasLinks=any_enabled(sel,{createEntityLinkAction,createSymlinkAction},reader.get());
                if(hasAbove&&hasLinks)*out=ECS_ENABLED;
                return S_OK;
            }
            // UNION (并集) across all selected items: enabled if ANY item is enabled.
            bool sawDisabled=false;
            for(auto const& item:sel){
                const auto st=item_action_state(action,item,reader.get());
                if(st==ECS_ENABLED){*out=ECS_ENABLED;break;}
                if(st==ECS_DISABLED)sawDisabled=true;
            }
            if(*out!=ECS_ENABLED&&sawDisabled)*out=ECS_DISABLED;
            if(is_toggle_action(action)&&*out!=ECS_HIDDEN){
                (void)observe_items(sel,false);
            }
        }catch(...){}return S_OK;
    }
private:
    struct Launch {
        unsigned action;
        std::vector<std::wstring> paths;
        Offer offer;
        HMODULE lease{};
    };
    static HRESULT launch_group(std::filesystem::path const& exe,unsigned action,std::wstring const& profile,
                                std::vector<std::wstring> const& group,Offer const& offer) noexcept {
        try{
            if(group.empty())return E_ACCESSDENIED;
            std::wstring cmd=quote(exe.wstring());
            const bool multi=group.size()>1;
            std::wstring batchFile;
            if(multi){
                batchFile=write_batch_file(group);
                if(batchFile.empty())return E_FAIL;
            }
            auto append_target=[&](wchar_t const* flag){
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" "+std::wstring(flag)+L" "+quote(group.front());
                if(multi)cmd+=L" --shell-batch-file "+quote(batchFile);
            };
            if(action==createEntityLinkAction)append_target(L"--shell-create-entity-link");
            else if(action==createSymlinkAction)append_target(L"--shell-create-symlink");
            else if(action==reconcileProcessorAction)append_target(L"--shell-reconcile-processors");
            else if(action==freeSpaceAction)append_target(L"--shell-free-space");
            else if(action==downloadDeviceAction)append_target(L"--shell-download-device");
            else if(action==alwaysKeepAction)append_target(L"--shell-always-keep");
            else if(is_toggle_action(action)){
                append_target(L"--shell-processor-policy");
                const unsigned bit=1u<<(action-firstToggleAction);
                if((offer.code&bit)&&(offer.code==bit||offer.code==(128u|bit))){
                    cmd+=L" --shell-toggle-processor "+std::to_wstring(offer.code);
                }
            }else if(action==unmountAction){
                auto point=matching_mount_point(group.front());if(point.empty())return E_FAIL;
                cmd+=L" --shell-unmount "+quote(point);
            }else if(action==openAction){
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" --shell-open";
            }else{
                append_target(args[action]);
            }
            STARTUPINFOW si{};si.cb=sizeof si;si.dwFlags=STARTF_FORCEOFFFEEDBACK;PROCESS_INFORMATION pi{};
            if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,exe.parent_path().c_str(),&si,&pi)){
                if(!batchFile.empty())DeleteFileW(batchFile.c_str());
                return HRESULT_FROM_WIN32(GetLastError());
            }
            if(action==historyAction||action==processorPolicyAction||action==conflictDecisionAction||is_toggle_action(action))
                AllowSetForegroundWindow(pi.dwProcessId);
            CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
            return S_OK;
        }catch(...){return E_FAIL;}
    }
    static HRESULT launch(Launch const& request) noexcept {
        try{
            const auto action=request.action;
            auto exe=desktop();if(exe.empty()||!exe.is_absolute())return E_FAIL;
            if(request.paths.empty())return E_ACCESSDENIED;
            if(is_link_action(action)){
                std::vector<std::wstring> eligible;
                for(auto const& raw:request.paths){
                    if(eligible_link_target(normal(raw)))eligible.push_back(raw);
                }
                return eligible.empty()?E_ACCESSDENIED:launch_group(exe,action,{},eligible,request.offer);
            }
            if(action==openAction){
                std::wstring profile;
                auto const& p=request.paths.front();
                bool inWs=workspace(p,false,&profile,true);
                if(!inWs&&mounted_root(p)){auto owner=mount_owner_profile(p);if(!owner.empty())profile=owner;}
                return launch_group(exe,action,profile,{p},request.offer);
            }
            if(action==unmountAction){
                std::vector<std::wstring> seenPoints;
                bool any=false;
                for(auto const& raw:request.paths){
                    auto point=matching_mount_point(raw);
                    if(point.empty())continue;
                    if(std::find_if(seenPoints.begin(),seenPoints.end(),[&](auto const& s){return same_ci(s,point);})!=seenPoints.end())continue;
                    seenPoints.push_back(point);
                    if(SUCCEEDED(launch_group(exe,action,{},{raw},request.offer)))any=true;
                }
                return any?S_OK:E_ACCESSDENIED;
            }
            // Group all eligible items by owning workspace profile.
            std::vector<std::pair<std::wstring,std::vector<std::wstring>>> groups;
            auto add_to_group=[&](std::wstring const& prof,std::wstring const& rawPath){
                for(auto& [gProf,gList]:groups){
                    if(gProf==prof){gList.push_back(rawPath);return;}
                }
                groups.emplace_back(prof,std::vector<std::wstring>{rawPath});
            };
            for(auto const& raw:request.paths){
                auto p=normal(raw);
                std::wstring profile;
                bool inWs=workspace(p,action==historyAction,&profile,true);
                if(action==historyAction){
                    if(inWs&&!profile.empty())add_to_group(profile,raw);
                }else if(action==excludeAction||action==includeAction||action==conflictDecisionAction){
                    auto st=decision_for(p,&profile,nullptr,true);
                    bool ok=action==excludeAction?st.included:(action==includeAction?st.manual:st.conflict);
                    if(ok&&!profile.empty())add_to_group(profile,raw);
                }else if(action==processorPolicyAction){
                    if(inWs){profile.clear();decision_for(p,&profile,nullptr,true);}
                    else inWs=managed_workspace(p,&profile);
                    if(inWs&&!profile.empty())add_to_group(profile,raw);
                }else if(action==reconcileProcessorAction){
                    profile.clear();
                    auto st=decision_for(p,&profile,nullptr,true);
                    if(!profile.empty()&&st.present&&(st.included||st.rootSelected)&&st.available!=0)add_to_group(profile,raw);
                }else if(is_toggle_action(action)){
                    profile.clear();
                    auto st=decision_for(p,&profile,nullptr,true);
                    const unsigned bit=1u<<(action-firstToggleAction);
                    if(!profile.empty()&&(st.available&bit))add_to_group(profile,raw);
                }else if(is_hydration_action(action)){
                    if(!inWs)continue;
                    profile.clear();
                    auto st=decision_for(p,&profile,nullptr,true);
                    if(profile.empty())workspace(p,false,&profile,true);
                    if(st.present&&!(st.included||st.rootSelected))continue;
                    if(!profile.empty())add_to_group(profile,raw);
                }else if(action==mountAction){
                    if(!inWs)continue;
                    if(!cloudsync_shell_mount::directory_now(p)||known_mount(p,true)||active_mount_contains_normalized(p))continue;
                    add_to_group(profile,raw);
                }else if(action==pinAction){
                    if(!inWs&&!mounted_root(p))continue;
                    if(!cloudsync_shell_mount::directory_now(p))continue;
                    add_to_group(profile,raw);
                }
            }
            if(groups.empty())return E_ACCESSDENIED;
            HRESULT last=S_OK;bool anyOk=false;
            for(auto const& [prof,list]:groups){
                Offer groupOffer=request.offer;
                if(is_toggle_action(action)){
                    const unsigned bit=1u<<(action-firstToggleAction);
                    if(list.size()==1){
                        auto st=decision_for(normal(list.front()),nullptr,nullptr,true);
                        const unsigned expected=(st.enabled&bit)?bit:(128u|bit);
                        if(groupOffer.signature!=normal(list.front())||groupOffer.profile!=prof||
                           !(st.available&bit)||groupOffer.code!=expected){
                            groupOffer.code=0;
                        }
                    }else if(groupOffer.signature!=selection_signature_from_paths(list)||(!groupOffer.profile.empty()&&groupOffer.profile!=prof)){
                        groupOffer.code=0;
                    }
                }
                auto hr=launch_group(exe,action,prof,list,groupOffer);
                if(SUCCEEDED(hr))anyOk=true;else last=hr;
            }
            return anyOk?S_OK:last;
        }catch(...){return E_FAIL;}
    }
    static std::wstring selection_signature_from_paths(std::vector<std::wstring> const& paths){
        if(paths.empty())return {};
        if(paths.size()==1)return normal(paths.front());
        return std::to_wstring(paths.size())+L"|"+normal(paths.front())+L"|"+normal(paths.back());
    }
    static void CALLBACK dispatch(PTP_CALLBACK_INSTANCE instance,void* context) noexcept {
        std::unique_ptr<Launch> request(static_cast<Launch*>(context));
        FreeLibraryWhenCallbackReturns(instance,request->lease);
        if(FAILED(launch(*request)))OutputDebugStringW(L"CloudSync: Explorer command dispatch failed.\n");
        request.reset();
        --objects;
    }
public:
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray* items,IBindCtx*) override{
        try{
            if(is_separator_action(action))return E_ACCESSDENIED;
            std::vector<SelectedItem> sel;
            SiteGuard sg{items?nullptr:acquire_site()};
            if(FAILED(extract_selection_or_site(items,sg.p,sel,UINT32_MAX,true))||sel.empty())return E_ACCESSDENIED;
            auto request=std::make_unique<Launch>();
            request->action=action;
            if(is_link_action(action)){
                for(auto const& it:sel)if(eligible_link_target(it.norm))request->paths.push_back(it.path);
            }else if(is_toggle_action(action)){
                for(auto const& it:sel){
                    if(!cloudsync_shell_mount::local_path(it.path))continue;
                    if(action==firstToggleAction&&compression_skipped_item(it))continue;
                    if(item_action_state(action,it,reader.get())==ECS_ENABLED)request->paths.push_back(it.path);
                }
                std::unique_lock lock(offerLock,std::try_to_lock);
                if(lock)request->offer=offered;
            }else{
                for(auto const& it:sel){
                    if(item_action_state(action,it,reader.get())==ECS_ENABLED)request->paths.push_back(it.path);
                }
            }
            if(request->paths.empty())return E_ACCESSDENIED;
            if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                    reinterpret_cast<LPCWSTR>(&module),&request->lease))return HRESULT_FROM_WIN32(GetLastError());
            ++objects;
            auto raw=request.release();
            if(!TrySubmitThreadpoolCallback(dispatch,raw,nullptr)){
                auto error=GetLastError();
                --objects;
                FreeLibrary(raw->lease);
                delete raw;
                return HRESULT_FROM_WIN32(error);
            }
            return S_OK;
        }catch(...){return E_FAIL;}
    }
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* out) override{if(!out)return E_POINTER;*out=is_separator_action(action)?ECF_ISSEPARATOR:ECF_DEFAULT;return S_OK;}
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** out) override{if(out)*out=nullptr;return E_NOTIMPL;}
};

class SubCommandEnumerator final:public IEnumExplorerCommand{
    std::atomic<ULONG> refs{1};
    size_t position{0};
    std::shared_ptr<cloudsync::shell_decisions::Reader> shared;
    IUnknown* siteObj{nullptr};
public:
    explicit SubCommandEnumerator(size_t start=0,IUnknown* site=nullptr):position(start),siteObj(site){if(siteObj)siteObj->AddRef();++objects;}
    ~SubCommandEnumerator(){if(siteObj)siteObj->Release();--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        if(iid!=IID_IUnknown&&iid!=__uuidof(IEnumExplorerCommand))return E_NOINTERFACE;
        *out=static_cast<IEnumExplorerCommand*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE Next(ULONG celt,IExplorerCommand** pUICommand,ULONG* pceltFetched) override{
        if(!pUICommand)return E_POINTER;
        if(celt>1&&!pceltFetched)return E_INVALIDARG;
        ULONG fetched=0;
        constexpr size_t total=std::size(subMenuOrder);
        if(!shared){
            try{shared=std::make_shared<cloudsync::shell_decisions::Reader>();}
            catch(...){return E_OUTOFMEMORY;}
        }
        while(fetched<celt&&position<total){
            auto cmd=new(std::nothrow) Command(subMenuOrder[position],true,shared);
            if(!cmd){
                for(ULONG i=0;i<fetched;++i){pUICommand[i]->Release();pUICommand[i]=nullptr;}
                if(pceltFetched)*pceltFetched=0;
                return E_OUTOFMEMORY;
            }
            if(siteObj)cmd->SetSite(siteObj);
            pUICommand[fetched]=cmd;
            ++position;++fetched;
        }
        if(pceltFetched)*pceltFetched=fetched;
        return fetched==celt?S_OK:S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Skip(ULONG celt) override{
        constexpr size_t total=std::size(subMenuOrder);
        if(celt>total-position){position=total;return S_FALSE;}
        position+=celt;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Reset() override{position=0;return S_OK;}
    HRESULT STDMETHODCALLTYPE Clone(IEnumExplorerCommand** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        auto copy=new(std::nothrow) SubCommandEnumerator(position,siteObj);
        if(!copy)return E_OUTOFMEMORY;
        *out=copy;
        return S_OK;
    }
};

// Single top-level cascading "CloudSync >" command.
// Outside CloudSync workspaces/mounts on local drives, GetState(..., FALSE, ...)
// returns S_OK + ECS_HIDDEN immediately in memory without spawning Explorer worker
// tasks, opening mount files, querying volume labels, or instantiating subcommands.
class RootMenuCommand final:public IExplorerCommand,public IObjectWithSite{
    std::atomic<ULONG> refs{1};
    std::mutex siteLock;
    IUnknown* siteObj{nullptr};
    IUnknown* acquire_site() noexcept {
        std::lock_guard<std::mutex> lock(siteLock);
        if(siteObj)siteObj->AddRef();
        return siteObj;
    }
    struct SiteGuard {
        IUnknown* p{};
        ~SiteGuard(){if(p)p->Release();}
    };
public:
    RootMenuCommand(){++objects;}
    ~RootMenuCommand(){if(siteObj)siteObj->Release();--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        if(iid==IID_IUnknown||iid==__uuidof(IExplorerCommand))*out=static_cast<IExplorerCommand*>(this);
        else if(iid==__uuidof(IObjectWithSite))*out=static_cast<IObjectWithSite*>(this);
        else return E_NOINTERFACE;
        AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE SetSite(IUnknown* pUnkSite) override{
        std::lock_guard<std::mutex> lock(siteLock);
        if(pUnkSite)pUnkSite->AddRef();
        if(siteObj)siteObj->Release();
        siteObj=pUnkSite;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetSite(REFIID riid,void** ppvSite) override{
        if(!ppvSite)return E_POINTER;*ppvSite=nullptr;
        SiteGuard guard{acquire_site()};
        if(!guard.p)return E_FAIL;
        return guard.p->QueryInterface(riid,ppvSite);
    }
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray*,LPWSTR* out) override{
        try{return duplicate(L"CloudSync",out);}catch(...){return E_OUTOFMEMORY;}
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray*,LPWSTR* out) override{
        if(!out)return E_POINTER;*out=nullptr;
        try{
            auto exe=desktop();
            if(exe.empty()||!exe.is_absolute())return E_FAIL;
            return duplicate(exe.wstring()+L",-101",out);
        }catch(...){return E_FAIL;}
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray*,LPWSTR* out) override{if(out)*out=nullptr;return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* out) override{if(!out)return E_POINTER;*out=rootMenuId;return S_OK;}
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items,BOOL fOkToBeSlow,EXPCMDSTATE* out) override{
        if(!out)return E_POINTER;*out=ECS_HIDDEN;
        try{
            SiteGuard sg{items?nullptr:acquire_site()};
            if(!items&&!sg.p)return S_OK;
            std::vector<SelectedItem> sel;
            if(FAILED(extract_selection_or_site(items,sg.p,sel,kMaxStateItems,false))||sel.empty())return S_OK;
            auto matches=[](std::wstring const& p){
                return workspace_normalized(p,false,nullptr,true)||managed_workspace_normalized(p)||known_mount(p)||eligible_link_target(p);
            };
            bool sawPending=false;
            for(auto const& item:sel){
                if(!fOkToBeSlow){
                    std::wstring fastPath;
                    if(!try_normalize_fast_local(item.path,fastPath)){sawPending=true;continue;}
                    if(matches(fastPath)){*out=ECS_ENABLED;return S_OK;}
                }else{
                    if(matches(normal(item.path))){*out=ECS_ENABLED;return S_OK;}
                }
            }
            if(!fOkToBeSlow&&sawPending)return E_PENDING;
        }catch(...){}
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray*,IBindCtx*) override{return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* out) override{if(!out)return E_POINTER;*out=ECF_HASSUBCOMMANDS;return S_OK;}
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        SiteGuard sg{acquire_site()};
        auto enumerator=new(std::nothrow) SubCommandEnumerator(0,sg.p);
        if(!enumerator)return E_OUTOFMEMORY;
        *out=enumerator;
        return S_OK;
    }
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
        IExplorerCommand* p=action==rootMenuAction
            ?static_cast<IExplorerCommand*>(new(std::nothrow) RootMenuCommand())
            :static_cast<IExplorerCommand*>(new(std::nothrow) Command(action));
        if(!p)return E_OUTOFMEMORY;
        auto hr=p->QueryInterface(iid,out);p->Release();return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override{if(lock)++objects;else --objects;return S_OK;}
};
}
BOOL WINAPI DllMain(HINSTANCE h,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){module=h;DisableThreadLibraryCalls(h);}
    else if(reason==DLL_PROCESS_DETACH&&reserved==nullptr){workspace_cache().shutdown_dynamic_unload();}
    return TRUE;
}
STDAPI DllGetClassObject(REFCLSID id,REFIID iid,void** out){
    if(!out)return E_POINTER;*out=nullptr;
    unsigned action=0;
    if(id==rootMenuId){
        action=rootMenuAction;
    }else{
        while(action<std::size(ids)&&id!=ids[action])++action;
        if(action==std::size(ids))return CLASS_E_CLASSNOTAVAILABLE;
    }
    auto p=new(std::nothrow) Factory(action);if(!p)return E_OUTOFMEMORY;
    auto hr=p->QueryInterface(iid,out);p->Release();return hr;
}
STDAPI DllCanUnloadNow(){return objects.load()==0?S_OK:S_FALSE;}
