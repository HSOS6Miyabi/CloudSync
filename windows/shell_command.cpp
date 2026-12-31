#include <windows.h>
#include <shobjidl.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <atomic>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include "shell_generation_path.h"
#include "shell_mount_target.h"
#include "shell_decision_snapshot.h"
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
constexpr unsigned excludeAction=0,includeAction=1,historyAction=2,mountAction=3,unmountAction=4,openAction=5,pinAction=6,processorPolicyAction=7,conflictDecisionAction=8,firstToggleAction=9,separatorAction=14,createEntityLinkAction=15,createSymlinkAction=16,reconcileProcessorAction=17,rootMenuAction=18;
constexpr const wchar_t* processorsZh[]={L"压缩",L"内容加密",L"分块",L"打包",L"预览"};
constexpr const wchar_t* processorsEn[]={L"compression",L"content encryption",L"splitting",L"packing",L"previews"};
constexpr unsigned processorIcons[]={242,241,245,243,244};
static_assert(firstToggleAction==std::size(ids)&&separatorAction==firstToggleAction+std::size(processorIcons));
constexpr unsigned subMenuOrder[]={conflictDecisionAction,historyAction,excludeAction,includeAction,mountAction,unmountAction,pinAction,processorPolicyAction,9,10,11,12,13,reconcileProcessorAction,openAction,separatorAction,createEntityLinkAction,createSymlinkAction};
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
bool directory_selection(IShellItemArray* items,std::wstring const& path,bool wantDirectory){
    if(shortcut_name(path))return !wantDirectory;
    SFGAOF attrs{};
    return items&&SUCCEEDED(items->GetAttributes(SIATTRIBFLAGS_AND,SFGAO_FOLDER,&attrs))&&
           bool(attrs&SFGAO_FOLDER)==wantDirectory;
}
// Shell namespace folders also include archives and shortcuts. Only accept
// the single filesystem directory described by the supplied selection.
// No SFGAO_VALIDATE, selected-item open, mount-state file or volume probe.
bool mount_selection(IShellItemArray* items,std::wstring const& path){
    constexpr SFGAOF required=SFGAO_FOLDER|SFGAO_FILESYSTEM;
    constexpr SFGAOF mask=required|SFGAO_STREAM|SFGAO_LINK;
    SFGAOF attrs{};
    return !shortcut_name(path)&&cloudsync_shell_mount::local_path(path)&&items&&
        SUCCEEDED(items->GetAttributes(SIATTRIBFLAGS_AND,mask,&attrs))&&(attrs&mask)==required;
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

class Command final:public IExplorerCommand{
    std::atomic<ULONG> refs{1};unsigned action;bool submenuChild;
    struct Offer {
        std::wstring path,profile;
        unsigned code{};
        bool titled{};
    };
    std::mutex offerLock;
    Offer offered;
    // Both the legacy cascade and the packaged command can query title/state
    // in either order, including a final GetTitle(nullptr). Never turn a
    // missing argument into a new direction or overwrite a displayed choice
    // merely because Explorer polled GetState again.
    unsigned observe(std::wstring const& path,bool title){
        const unsigned bit=1u<<(action-firstToggleAction);
        std::wstring profile;
        auto state=path.empty()?cloudsync::shell_decisions::State{}:decision_for(path,&profile,reader.get());
        unsigned code=(state.available&bit)?((state.enabled&bit)?bit:128u|bit):0;
        std::unique_lock lock(offerLock,std::try_to_lock);
        if(!lock)return 0;
        if(title&&!code&&(path.empty()||path==offered.path)){
            if(offered.code)offered.titled=true;
            return offered.code;
        }
        if(code&&(title||!offered.titled||path!=offered.path))
            offered={path,std::move(profile),code,title};
        return code;
    }
    std::shared_ptr<cloudsync::shell_decisions::Reader> reader;
public:
    explicit Command(unsigned a,bool isSubmenuChild=false,std::shared_ptr<cloudsync::shell_decisions::Reader> shared={}):
        action(a),submenuChild(isSubmenuChild),reader(std::move(shared)){++objects;}~Command(){--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;if(iid!=IID_IUnknown&&iid!=__uuidof(IExplorerCommand))return E_NOINTERFACE;
        *out=static_cast<IExplorerCommand*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray* items,LPWSTR* out) override{
        try{
            const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
            if(action==separatorAction)return duplicate(L"",out);
            if(action==createEntityLinkAction){
                std::wstring p;bool isDir=false;
                if(SUCCEEDED(selection(items,p))&&!p.empty()){
                    DWORD attr=GetFileAttributesW(normal(p).c_str());
                    isDir=(attr!=INVALID_FILE_ATTRIBUTES&&(attr&FILE_ATTRIBUTE_DIRECTORY)!=0);
                }
                return duplicate(zh?(isDir?L"创建目录链接":L"创建硬链接"):(isDir?L"Create directory junction":L"Create hard link"),out);
            }
            if(action==createSymlinkAction)return duplicate(zh?L"创建软链接":L"Create symbolic link",out);
            if(action==reconcileProcessorAction)return duplicate(zh?L"立即一致化目录前处理状态":L"Reconcile folder preprocessor state now",out);
            if(action<firstToggleAction)return duplicate((zh?titles_zh:titles)[action],out);
            const auto index=action-firstToggleAction,bit=1u<<index;
            std::wstring path;
            if(FAILED(selection(items,path)))path.clear();
            const auto code=observe(normal(path),true);
            if(!code)return duplicate(std::wstring((zh?processorsZh:processorsEn)[index])+L"…",out);
            bool enabled=code==bit;
            return duplicate(std::wstring(zh?(enabled?L"关闭":L"启用"):(enabled?L"Turn off ":L"Turn on "))+
                             (zh?processorsZh:processorsEn)[index],out);
        }catch(...){return E_OUTOFMEMORY;}
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray*,LPWSTR* out) override{
        if(!out)return E_POINTER;*out=nullptr;
        try{
            auto exe=desktop();
            // A failed module lookup must not yield a successful relative
            // icon location such as ",-201". Do not probe the filesystem here.
            if(exe.empty()||!exe.is_absolute())return E_FAIL;
            if(action==separatorAction)return E_NOTIMPL;
            if(action==createEntityLinkAction||action==createSymlinkAction)return duplicate(exe.wstring()+L",-101",out);
            if(action==reconcileProcessorAction)return duplicate(exe.wstring()+L",-242",out);
            if(action>=firstToggleAction)return duplicate(exe.wstring()+L",-"+std::to_wstring(processorIcons[action-firstToggleAction]),out);
            if(action==conflictDecisionAction)return duplicate(exe.wstring()+L",-233",out);
            return duplicate(exe.wstring()+L",-"+std::to_wstring((light_menu_foreground()?211:201)+action),out);
        }catch(...){return E_FAIL;}
    }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray*,LPWSTR* out) override{
        if(action==reconcileProcessorAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?L"重新处理并上传此目录下与当前前处理规则不一致的已有文件":L"Re-process and re-upload existing files in this folder that do not match the current preprocessor rules",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action==conflictDecisionAction){
            if(!out)return E_POINTER;*out=nullptr;
            try{return duplicate(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?L"检查并处理该文件或工作区的同步冲突与待确认记录":L"Inspect and resolve sync conflicts or pending items for this file or workspace",out);}catch(...){return E_OUTOFMEMORY;}
        }
        if(action!=historyAction){if(out)*out=nullptr;return E_NOTIMPL;}if(!out)return E_POINTER;*out=nullptr;try{return duplicate(PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE?L"查看历史版本并另存为副本":L"View previous versions and save a separate copy",out);}catch(...){return E_OUTOFMEMORY;}
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* out) override{if(!out)return E_POINTER;
        *out=ids[action<firstToggleAction?action:0];
        if(action>=firstToggleAction)out->Data4[7]=static_cast<BYTE>(0x41+action);
        return S_OK;}
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items,BOOL fOkToBeSlow,EXPCMDSTATE* out) override{
        if(!out)return E_POINTER;*out=ECS_HIDDEN;
        // Standalone top-level COM instances defer fast queries via E_PENDING, whereas
        // cascading submenu children enumerated during WM_INITMENUPOPUP must answer
        // synchronously (shell32 treats E_PENDING inside WM_INITMENUPOPUP as enabled).
        if(!fOkToBeSlow&&!submenuChild&&action!=mountAction)return E_PENDING;
        try{
            std::wstring p;if(FAILED(selection(items,p)))return S_OK;
            if(action==mountAction&&!mount_selection(items,p))return S_OK;
            p=normal(std::move(p));
            // The legacy and packaged handlers share the same live hints.
            // Only the dispatch worker may consult the on-disk mount list.
            auto mounted=[&]{return known_mount(p);};
            switch(action){
                case excludeAction:case includeAction:{
                    auto state=decision_for(p,nullptr,reader.get());
                    if(action==excludeAction?state.included:state.manual)*out=ECS_ENABLED;
                    break;
                }
                case historyAction:
                    if(workspace_normalized(p,true)&&directory_selection(items,p,false))*out=ECS_ENABLED;
                    break;
                case mountAction:
                    if(workspace_normalized(p,false,nullptr,true)&&!known_mount(p))*out=ECS_ENABLED;
                    break;
                case unmountAction:
                    if(mounted())*out=ECS_ENABLED;
                    break;
                case openAction:
                    if(workspace_normalized(p,false,nullptr,true)||mounted())*out=ECS_ENABLED;
                    break;
                case processorPolicyAction:{
                    auto state=decision_for(p,nullptr,reader.get());
                    if((state.present&&(state.included||state.rootSelected))||
                       (!workspace_normalized(p,false,nullptr,true)&&managed_workspace_normalized(p)))*out=ECS_ENABLED;
                    break;
                }
                case conflictDecisionAction:
                    if(decision_for(p,nullptr,reader.get()).conflict)*out=ECS_ENABLED;
                    break;
                case pinAction:
                    if((workspace_normalized(p,false,nullptr,true)||mounted())&&directory_selection(items,p,true))*out=ECS_ENABLED;
                    break;
                case separatorAction:
                    if(workspace_normalized(p,false,nullptr,true)||managed_workspace_normalized(p)||mounted())*out=ECS_ENABLED;
                    break;
                case createEntityLinkAction:
                case createSymlinkAction:
                    if(eligible_link_target(p))*out=ECS_ENABLED;
                    break;
                case reconcileProcessorAction:
                    if(directory_selection(items,p,true)){
                        auto state=decision_for(p,nullptr,reader.get());
                        if(state.present&&(state.included||state.rootSelected)&&state.available!=0)*out=ECS_ENABLED;
                    }
                    break;
                default:
                    if(action>=firstToggleAction&&observe(p,false))*out=ECS_ENABLED;
                    break;
            }
        }catch(...){}return S_OK;
    }
private:
    struct Launch {
        unsigned action;
        std::wstring path;
        Offer offer;
        HMODULE lease{};
    };
    static HRESULT launch(Launch const& request) noexcept {
        try{
            const auto action=request.action;
            auto const& p=request.path;
            auto exe=desktop();if(exe.empty()||!exe.is_absolute())return E_FAIL;
            std::wstring profile;bool inWorkspace=workspace(p,action==historyAction,&profile,true);
            if(action==historyAction&&(!inWorkspace||profile.empty()))return E_ACCESSDENIED;
            if(action==excludeAction||action==includeAction||action==conflictDecisionAction){
                auto current=decision_for(normal(p),&profile,nullptr,true);
                if(!(action==excludeAction?current.included:action==includeAction?current.manual:current.conflict))return E_ACCESSDENIED;
            }
            if(action==processorPolicyAction&&inWorkspace){
                profile.clear();
                decision_for(normal(p),&profile,nullptr,true);
                if(profile.empty())return E_ACCESSDENIED;
            }
            if(!inWorkspace&&action==processorPolicyAction)inWorkspace=managed_workspace(p,&profile);
            if(action==processorPolicyAction&&!inWorkspace)return E_ACCESSDENIED;
            if(action==openAction&&mounted_root(p)){auto owner=mount_owner_profile(p);if(!owner.empty())profile=owner;}
            std::wstring cmd=quote(exe.wstring());
            if(action==createEntityLinkAction){
                cmd+=L" --shell-create-entity-link "+quote(p);
            }else if(action==createSymlinkAction){
                cmd+=L" --shell-create-symlink "+quote(p);
            }else if(action==reconcileProcessorAction){
                profile.clear();
                auto path=normal(p);
                auto current=decision_for(path,&profile,nullptr,true);
                if(profile.empty()||!current.present||!(current.included||current.rootSelected))return E_ACCESSDENIED;
                cmd+=L" --profile "+quote(profile)+L" --shell-reconcile-processors "+quote(p);
            }else if(action>=firstToggleAction){
                profile.clear();
                auto path=normal(p);
                auto current=decision_for(path,&profile,nullptr,true);
                if(profile.empty())return E_ACCESSDENIED;
                cmd+=L" --profile "+quote(profile)+L" --shell-processor-policy "+quote(p);
                const unsigned bit=1u<<(action-firstToggleAction);
                auto const& offer=request.offer;
                // An expired/ambiguous choice may only open the policy editor.
                // The desktop revalidates the exact selection and desired state.
                if(offer.path==path&&offer.profile==profile&&(current.available&bit)&&
                   offer.code==((current.enabled&bit)?bit:(128u|bit)))
                    cmd+=L" --shell-toggle-processor "+std::to_wstring(offer.code);
            }else if(action==unmountAction){
                auto point=matching_mount_point(p);if(point.empty())return E_FAIL;
                cmd+=L" --shell-unmount "+quote(point);
            }else if(action==mountAction||action==pinAction){
                if(!inWorkspace&&action==pinAction&&mounted_root(p)){}else if(!inWorkspace)return E_ACCESSDENIED;
                if(action==mountAction&&(!cloudsync_shell_mount::directory_now(p)||
                    known_mount(normal(p),true)||active_mount_contains_normalized(normal(p))))return E_ACCESSDENIED;
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" "+std::wstring(args[action])+L" "+quote(p);
            }else if(action==openAction){
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" --shell-open";
            }else{
                if(!profile.empty())cmd+=L" --profile "+quote(profile);
                cmd+=L" "+std::wstring(args[action])+L" "+quote(p);
            }
            STARTUPINFOW si{};si.cb=sizeof si;si.dwFlags=STARTF_FORCEOFFFEEDBACK;PROCESS_INFORMATION pi{};
            if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,exe.parent_path().c_str(),&si,&pi))return HRESULT_FROM_WIN32(GetLastError());
            if(action==historyAction||action==processorPolicyAction||action>=firstToggleAction)AllowSetForegroundWindow(pi.dwProcessId);
            CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return S_OK;
        }catch(...){return E_FAIL;}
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
            std::wstring path;
            if(FAILED(selection(items,path))||path.empty())return E_ACCESSDENIED;
            auto request=std::make_unique<Launch>();
            request->action=action;
            if(action==separatorAction)return E_ACCESSDENIED;
            if(action==createEntityLinkAction||action==createSymlinkAction){
                if(!eligible_link_target(normal(path)))return E_ACCESSDENIED;
            }else if(action>=firstToggleAction){
                if(!cloudsync_shell_mount::local_path(path))return E_ACCESSDENIED;
                std::unique_lock lock(offerLock,std::try_to_lock);
                if(lock)request->offer=offered;
            }else{
                EXPCMDSTATE state{};
                GetState(items,TRUE,&state);
                if(state!=ECS_ENABLED)return E_ACCESSDENIED;
            }
            request->path=std::move(path);
            // Capture only values on the Shell apartment. Hold the DLL through
            // callback return even if all COM references disappear immediately.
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
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* out) override{if(!out)return E_POINTER;*out=action==separatorAction?ECF_ISSEPARATOR:ECF_DEFAULT;return S_OK;}
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** out) override{if(out)*out=nullptr;return E_NOTIMPL;}
};

class SubCommandEnumerator final:public IEnumExplorerCommand{
    std::atomic<ULONG> refs{1};
    size_t position{0};
    std::shared_ptr<cloudsync::shell_decisions::Reader> shared;
public:
    explicit SubCommandEnumerator(size_t start=0):position(start){++objects;}
    ~SubCommandEnumerator(){--objects;}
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
        auto copy=new(std::nothrow) SubCommandEnumerator(position);
        if(!copy)return E_OUTOFMEMORY;
        *out=copy;
        return S_OK;
    }
};

// Single top-level cascading "CloudSync >" command.
// Outside CloudSync workspaces/mounts on local drives, GetState(..., FALSE, ...)
// returns S_OK + ECS_HIDDEN immediately in memory without spawning Explorer worker
// tasks, opening mount files, querying volume labels, or instantiating subcommands.
class RootMenuCommand final:public IExplorerCommand{
    std::atomic<ULONG> refs{1};
public:
    RootMenuCommand(){++objects;}
    ~RootMenuCommand(){--objects;}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        if(iid!=IID_IUnknown&&iid!=__uuidof(IExplorerCommand))return E_NOINTERFACE;
        *out=static_cast<IExplorerCommand*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release() override{auto n=--refs;if(!n)delete this;return n;}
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
            if(!items)return S_OK;
            DWORD count=0;
            if(FAILED(items->GetCount(&count))||count!=1)return S_OK;
            std::wstring rawPath;
            if(FAILED(selection(items,rawPath))||rawPath.empty())return S_OK;
            if(!fOkToBeSlow){
                std::wstring fastPath;
                if(!try_normalize_fast_local(rawPath,fastPath))return E_PENDING;
                if(workspace_normalized(fastPath,false,nullptr,true)||managed_workspace_normalized(fastPath)||known_mount(fastPath)||eligible_link_target(fastPath)){
                    *out=ECS_ENABLED;
                }
                return S_OK;
            }
            rawPath=normal(rawPath);
            if(workspace_normalized(rawPath,false,nullptr,true)||managed_workspace_normalized(rawPath)||known_mount(rawPath)||eligible_link_target(rawPath)){
                *out=ECS_ENABLED;
            }
        }catch(...){}
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray*,IBindCtx*) override{return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* out) override{if(!out)return E_POINTER;*out=ECF_HASSUBCOMMANDS;return S_OK;}
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** out) override{
        if(!out)return E_POINTER;*out=nullptr;
        auto enumerator=new(std::nothrow) SubCommandEnumerator();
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
