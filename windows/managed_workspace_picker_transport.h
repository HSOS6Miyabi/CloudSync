#pragma once
// Dedicated read-only child transport. No use of managed_operation, no cache
// write, no irreversible operation, and no force/relaunch on uncertain exit.
#include "managed_workspace_picker_json.h"
#include "managed_workspace_picker_proof_json.h"
#include "managed_workspace_picker_active_contract.h"
#include "managed_picker_inheritance_window.h"
#include <atomic>
#include <filesystem>
#include <memory>
#include <mutex>
#include "child_pipe_iocp.h"
#include "managed_master_cache.h"
#include "managed_picker_coordinator.h"
#include <variant>
#include <iterator>
#include <type_traits>
#include <stdexcept>
namespace managed_workspace_picker::transport {
namespace fs=std::filesystem;
using Query=std::variant<Request,proof::ProofRequest>;
struct Binding {std::wstring repositoryId;fs::path workspace,repository,state;std::wstring profileId;fs::path storage;};
// Pair provenance must come from an independently verified installed package
// receipt (protected marker) or a separately qualified synthetic build pair.
// Current runtime marker lacks these digests, so production remains blocked.
struct PairEvidence{
    fs::path desktop,companion;
    std::wstring desktopBlake3,companionBlake3;
    std::uint64_t desktopBytes{},companionBytes{};
    bool normalNonTest{},verifiedSourceReceipt{};
};
inline bool pair_shape(PairEvidence const& p){
    constexpr std::uint64_t fileLimit=1024ull*1024ull*1024ull;
    return p.normalNonTest&&p.verifiedSourceReceipt&&digest(p.desktopBlake3)&&digest(p.companionBlake3)&&
        p.desktopBytes>0&&p.desktopBytes<=fileLimit&&p.companionBytes>0&&p.companionBytes<=fileLimit;
}
struct DedicatedHostEvidence{fs::path executable;std::wstring blake3;std::uint64_t bytes{};};
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
struct FixtureHostEvidence{fs::path executable;std::wstring blake3;std::uint64_t bytes{};bool separateReceiptVerified{};};
#endif
class CompanionAdmission{
    PairEvidence pair_;std::shared_ptr<void const> maintenance_;bool qualified_{};std::optional<DedicatedHostEvidence> dedicatedHost_;
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    std::optional<FixtureHostEvidence> fixtureHost_;
#endif
    explicit CompanionAdmission(PairEvidence p,std::shared_ptr<void const> maintenance={}):pair_(std::move(p)),maintenance_(std::move(maintenance)),qualified_(maintenance_&&pair_shape(pair_)){}
    friend struct ManagedPickerLaunchIntegration;
 public:
    static std::shared_ptr<CompanionAdmission> unavailable(){return std::shared_ptr<CompanionAdmission>(new CompanionAdmission({}));}
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    static std::shared_ptr<CompanionAdmission> isolated_fixture(PairEvidence ordinaryPair,FixtureHostEvidence host){
        auto p=std::shared_ptr<CompanionAdmission>(new CompanionAdmission(std::move(ordinaryPair),std::make_shared<int>(0)));
        p->qualified_=p->qualified_&&host.separateReceiptVerified&&digest(host.blake3)&&host.bytes>0&&host.bytes<=1024ull*1024ull*1024ull
            &&host.executable!=p->pair_.desktop&&host.executable!=p->pair_.companion&&host.blake3!=p->pair_.desktopBlake3&&host.blake3!=p->pair_.companionBlake3;
        p->fixtureHost_=std::move(host);return p;
    }
    auto const& fixture_host()const{return fixtureHost_;}
#endif
    bool qualified()const{return qualified_;}
    PairEvidence const& pair()const{return pair_;}
    auto const& dedicated_host()const{return dedicatedHost_;}
};
struct WireRequest {std::vector<std::wstring> args;std::string input;};
// Existing app has inheriting launch sites without HANDLE_LIST. Explicit
// child HANDLE_LIST is not an app-wide serialization proof. Production
// integration must make all inheriting launch windows share this gate before
// the private qualified constructor can be issued by the integration layer.
// No such integration exists in this source candidate.
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
struct FixtureBarrier{
    std::atomic_bool armed{true},reached{false},released{false};
    bool claim()noexcept{bool expected=true;return armed.compare_exchange_strong(expected,false);}
    void observe()noexcept{reached.store(true);}
    void release()noexcept{released.store(true);}
};
#endif
class InheritanceGate{
    enum class Coverage{Unavailable,IsolatedFixture,AllAppLaunches,DedicatedSettingsHost};
    Coverage coverage_;
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    std::shared_ptr<FixtureBarrier> barrier_;
#endif
    explicit InheritanceGate(Coverage c,managed_picker_inheritance::CoverageEvidence evidence={}):coverage_(c==Coverage::AllAppLaunches&&!managed_picker_inheritance::complete(evidence)?Coverage::Unavailable:c){}
    friend struct ManagedPickerLaunchIntegration;
 public:
    static std::shared_ptr<InheritanceGate> unavailable(){return std::shared_ptr<InheritanceGate>(new InheritanceGate(Coverage::Unavailable));}
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    // Only the independent single-launcher synthetic process may issue this.
    static std::shared_ptr<InheritanceGate> isolated_fixture(std::shared_ptr<FixtureBarrier> barrier={}){
        auto p=std::shared_ptr<InheritanceGate>(new InheritanceGate(Coverage::IsolatedFixture));p->barrier_=std::move(barrier);return p;
    }
    auto const& fixture_barrier()const{return barrier_;}
#endif
    bool qualified()const{return coverage_!=Coverage::Unavailable;}
    std::unique_lock<std::mutex> enter(){return managed_picker_inheritance::enter();}
};
inline std::optional<WireRequest> read_only_request(Query const& query){
    return std::visit([](auto const& r)->std::optional<WireRequest>{
        auto args=arguments(r);if(!args)return std::nullopt;
        return WireRequest{std::move(*args),r.stdinJson};
    },query);
}
inline WireRequest list_request(){return {{L"list"},{}};}
inline bool fixed_verb(std::wstring_view v){
    return v==L"list"||v==L"workspace-selection-tree"||v==L"workspace-selection-preview"||v==L"workspace-selection-tree-proof"||v==L"workspace-selection-preview-proof";
}
inline bool fixed_request(WireRequest const& r){
    if(r.args.empty()||!fixed_verb(r.args.front())||r.input.size()>max_input)return false;
    auto const& verb=r.args.front();
    if(verb==L"list")return r.args.size()==1&&r.input.empty();
    if(verb==L"workspace-selection-preview"||verb==L"workspace-selection-preview-proof")return r.args.size()==1&&!r.input.empty();
    if(!r.input.empty()||(r.args.size()!=7&&r.args.size()!=13))return false;
    if(r.args[1]!=L"--parent"||r.args[3]!=L"--offset"||r.args[5]!=L"--page-size"||!logical_path(r.args[2],true))return false;
    auto number=[](std::wstring_view n){return !n.empty()&&n.size()<=20&&std::all_of(n.begin(),n.end(),[](wchar_t c){return c>=L'0'&&c<=L'9';});};
    if(!number(r.args[4])||!number(r.args[6]))return false;
    return r.args.size()==7||(r.args[7]==L"--generation"&&number(r.args[8])&&r.args[9]==L"--profile-scope"&&digest(r.args[10])&&r.args[11]==L"--local-inventory"&&digest(r.args[12]));
}inline std::wstring quote_arg(std::wstring_view s){
    std::wstring out=L"\"";std::size_t slash=0;
    for(auto c:s){
        if(c==L'\\'){++slash;continue;}
        if(c==L'\"'){out.append(slash*2+1,L'\\');out.push_back(c);}
        else{out.append(slash,L'\\');out.push_back(c);}
        slash=0;
    }
    out.append(slash*2,L'\\');out.push_back(L'\"');return out;
}
inline bool safe_absolute(fs::path const& p){
    auto text=p.wstring();if(!p.is_absolute()||text.empty()||text.size()>=32750||text.find(L'\0')!=text.npos||text.find(L'"')!=text.npos)return false;
    for(auto const& part:p)if(part==L"."||part==L"..")return false;
    return p.lexically_normal()==p;
}
inline bool environment_name(std::wstring_view entry){
    constexpr std::wstring_view allowed[]={L"SystemRoot=",L"WINDIR=",L"PATH=",L"TEMP=",L"TMP=",L"USERPROFILE=",L"LOCALAPPDATA=",L"APPDATA=",L"PROGRAMDATA=",L"SystemDrive=",L"HOMEDRIVE=",L"HOMEPATH="};
    return std::any_of(std::begin(allowed),std::end(allowed),[&](auto name){return entry.size()>=name.size()&&CompareStringOrdinal(entry.data(),static_cast<int>(name.size()),name.data(),static_cast<int>(name.size()),TRUE)==CSTR_EQUAL;});
}
struct Handle{
    HANDLE value{};
    Handle()=default;explicit Handle(HANDLE h):value(h){}
    Handle(Handle const&)=delete;Handle& operator=(Handle const&)=delete;
    Handle(Handle&& h)noexcept:value(std::exchange(h.value,nullptr)){}
    Handle& operator=(Handle&& h)noexcept{if(this!=&h){reset();value=std::exchange(h.value,nullptr);}return *this;}
    ~Handle(){reset();}
    void reset(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);value=nullptr;}
    explicit operator bool()const{return value&&value!=INVALID_HANDLE_VALUE;}
};
struct WipeString{std::wstring& value;~WipeString(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}};
struct WipeBytes{std::vector<wchar_t>& value;~WipeBytes(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}};
inline void ephemeral_environment(std::wstring const& master,std::vector<wchar_t>& result){
    if(master.empty()||master.size()>1024||master.find(L'\0')!=master.npos)throw std::runtime_error("invalid managed master");
    auto block=GetEnvironmentStringsW();if(!block)throw std::runtime_error("environment unavailable");
    struct Free{LPWCH p;~Free(){FreeEnvironmentStringsW(p);}} free{block};
    std::vector<std::wstring> entries;
    struct WipeEntries{std::vector<std::wstring>& e;~WipeEntries(){for(auto& s:e)if(!s.empty())SecureZeroMemory(s.data(),s.size()*sizeof(wchar_t));}} wipe{entries};
    for(auto p=block;*p;p+=wcslen(p)+1)if(environment_name(p))entries.emplace_back(p);
    std::sort(entries.begin(),entries.end(),[](auto const& a,auto const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    constexpr std::wstring_view prefix=L"CLOUDSYNC_MANAGED_MASTER=";std::wstring variable;WipeString wipeVariable{variable};variable.reserve(prefix.size()+master.size());
    variable.append(prefix);variable.append(master);
    // Reserve the complete block before inserting the master; avoid secret
    // reallocations and avoid sorting/copying the secret string with entries.
    std::size_t total=variable.size()+2;
    for(auto const& e:entries)total+=e.size()+1;
    result.reserve(total);
    auto append=[&](std::wstring const& e){result.insert(result.end(),e.begin(),e.end());result.push_back(0);};
    bool inserted=false;
    for(auto const& e:entries){if(!inserted&&_wcsicmp(variable.c_str(),e.c_str())<0){append(variable);inserted=true;}append(e);}
    if(!inserted)append(variable);result.push_back(0);
}
inline std::optional<std::wstring> directory_id(fs::path const& path){
    if(!safe_absolute(path))return std::nullopt;
    Handle h(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION data{};
    if(!h||!GetFileInformationByHandle(h.value,&data)||(data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))!=FILE_ATTRIBUTE_DIRECTORY)return std::nullopt;
    wchar_t text[26]{};swprintf_s(text,L"%08x:%08x%08x",data.dwVolumeSerialNumber,data.nFileIndexHigh,data.nFileIndexLow);return std::wstring(text);
}
inline std::optional<std::wstring> profile_token(Binding const& binding){
    if(!digest(binding.repositoryId)||!managed_master_cache::valid_profile(binding.profileId)||!safe_absolute(binding.storage))return std::nullopt;
    auto w=directory_id(binding.workspace);auto r=directory_id(binding.repository);auto s=directory_id(binding.state);
    if(!w||!r||!s||*w==*r||*w==*s||*r==*s)return std::nullopt;
    Handle config(CreateFileW(binding.storage.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION c{};if(!config||!GetFileInformationByHandle(config.value,&c)||(c.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return std::nullopt;
    wchar_t configId[26]{};swprintf_s(configId,L"%08x:%08x%08x",c.dwVolumeSerialNumber,c.nFileIndexHigh,c.nFileIndexLow);
    return binding.profileId+L"/"+*w+L"/"+*r+L"/"+*s+L"/"+configId;
}
// Hold ordinary directory ancestors without delete sharing. A read-only
// transaction must not silently attach to a replacement profile/companion.
inline bool hold_ancestors(fs::path path,std::vector<Handle>& leases){
    if(!safe_absolute(path))return false;
    std::vector<fs::path> parents;
    for(;;){parents.push_back(path);auto parent=path.parent_path();if(parent.empty()||parent==path)break;path=std::move(parent);}
    for(auto it=parents.rbegin();it!=parents.rend();++it){
        Handle h(CreateFileW(it->c_str(),FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        BY_HANDLE_FILE_INFORMATION info{};
        if(!h||!GetFileInformationByHandle(h.value,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))!=FILE_ATTRIBUTE_DIRECTORY)return false;
        leases.push_back(std::move(h));
    }return true;
}
inline std::optional<Handle> held_ordinary_file(fs::path const& path){
    if(!safe_absolute(path))return std::nullopt;
    Handle h(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if(!h||!GetFileInformationByHandle(h.value,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return std::nullopt;
    return std::optional<Handle>(std::move(h));
}
inline bool same_held_file(HANDLE first,HANDLE second){
    BY_HANDLE_FILE_INFORMATION a{},b{};
    return GetFileInformationByHandle(first,&a)&&GetFileInformationByHandle(second,&b)
      &&!(a.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
      &&!(b.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
      &&a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow;
}
// Preserve the original lease and sharing restriction throughout the hash.
// A separate OVERLAPPED handle is reopened by identity, never by path.
class HeldImageHash {
    Handle file_,port_;
    OVERLAPPED ov_{};
    alignas(64) std::array<unsigned char,262144> buffer_{};
    blake3_hasher hash_{};
    std::uint64_t total_{},expected_{};
    DWORD request_{};
    bool pending_{},valid_{};

    bool complete(DWORD error,DWORD count) noexcept {
        if(total_==expected_){
            valid_=!count&&(error==ERROR_SUCCESS||error==ERROR_HANDLE_EOF);
            return true;
        }
        if(error||!count||count>request_)return true;
        blake3_hasher_update(&hash_,buffer_.data(),count);
        total_+=count;
        return false;
    }
 public:
    HeldImageHash()=default;
    HeldImageHash(HeldImageHash const&)=delete;
    HeldImageHash& operator=(HeldImageHash const&)=delete;
    ~HeldImageHash(){
        if(pending_){
            (void)CancelIoEx(file_.value,&ov_);
            DWORD n{};ULONG_PTR key{};OVERLAPPED* done{};
            do{(void)GetQueuedCompletionStatus(port_.value,&n,&key,&done,INFINITE);}while(done!=&ov_);
        }
    }
    bool begin(HANDLE held,std::uint64_t bytes){
        LARGE_INTEGER length{};
        if(!bytes||bytes>1024ull*1024ull*1024ull||!GetFileSizeEx(held,&length)||
           length.QuadPart<0||static_cast<std::uint64_t>(length.QuadPart)!=bytes)return false;
        expected_=bytes;
        file_=Handle(ReOpenFile(held,GENERIC_READ,FILE_SHARE_READ,FILE_FLAG_OVERLAPPED|FILE_FLAG_OPEN_REPARSE_POINT));
        if(!file_||!same_held_file(held,file_.value))return false;
        port_=Handle(CreateIoCompletionPort(file_.value,nullptr,0,1));
        if(!port_)return false;
        blake3_hasher_init(&hash_);
        return true;
    }
    // true = terminal (success or failure). The picker always uses wait=0.
    bool step(DWORD wait) noexcept {
        for(unsigned packet=0;packet<16;++packet){
            if(!pending_){
                request_=total_==expected_?1:static_cast<DWORD>((std::min<std::uint64_t>)(expected_-total_,buffer_.size()));
                ov_={};ov_.Offset=static_cast<DWORD>(total_);ov_.OffsetHigh=static_cast<DWORD>(total_>>32);
                if(!ReadFile(file_.value,buffer_.data(),request_,nullptr,&ov_)){
                    auto error=GetLastError();
                    if(error!=ERROR_IO_PENDING)return complete(error,0);
                }
                pending_=true;
            }
            DWORD count{};ULONG_PTR key{};OVERLAPPED* done{};
            auto ok=GetQueuedCompletionStatus(port_.value,&count,&key,&done,wait);
            DWORD error=ok?ERROR_SUCCESS:GetLastError();
            if(!done)return error!=WAIT_TIMEOUT;
            if(done!=&ov_)return true;
            pending_=false;
            if(complete(error,count))return true;
        }
        return false;
    }
    std::optional<std::wstring> finish(){
        unsigned char digestBytes[32]{};
        if(!valid_)return std::nullopt;
        blake3_hasher_finalize(&hash_,digestBytes,sizeof(digestBytes));
        constexpr wchar_t hex[]=L"0123456789abcdef";std::wstring result;result.reserve(64);
        for(auto v:digestBytes){result.push_back(hex[v>>4]);result.push_back(hex[v&15]);}
        return result;
    }
};
// Existing installed-package admission is a synchronous boundary. It does
// not allocate a worker, weaken the lease or fall back to a synchronous read.
inline std::optional<std::wstring> held_blake3(HANDLE file,std::uint64_t bytes){
    auto hash=std::make_unique<HeldImageHash>();
    if(!hash->begin(file,bytes))return std::nullopt;
    while(!hash->step(INFINITE)){}
    return hash->finish();
}
inline schedule::Task<std::optional<std::wstring>> picker_blake3(HANDLE file,std::uint64_t bytes){
    auto hash=std::make_unique<HeldImageHash>();
    if(!hash->begin(file,bytes))co_return std::nullopt;
    while(!hash->step(0))co_await schedule::NextTurn{};
    co_return hash->finish();
}
struct CompanionLease{std::vector<Handle> ancestors;Handle exe,desktop,dedicatedHost;
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    Handle fixtureHost;
#endif
};
inline schedule::Task<std::optional<CompanionLease>> lock_companion(fs::path const& executable,CompanionAdmission const& admission){
    if(!admission.qualified()||!safe_absolute(executable)||_wcsicmp(executable.filename().c_str(),L"cloudsync.exe")!=0)co_return std::nullopt;
    auto const& expected=admission.pair();
    if(executable!=expected.companion||!safe_absolute(expected.desktop)||!safe_absolute(expected.companion))co_return std::nullopt;
    wchar_t module[32768]{};auto n=GetModuleFileNameW(nullptr,module,32768);
    if(!n||n>=32768)co_return std::nullopt;
    auto running=fs::path(std::wstring(module,n));
    auto const& dedicated=admission.dedicated_host();
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    auto const& fixture=admission.fixture_host();
#endif
    if(dedicated){if(running!=dedicated->executable||!safe_absolute(running))co_return std::nullopt;}else{
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    if(fixture){if(running!=fixture->executable||!safe_absolute(running))co_return std::nullopt;}else
#endif
    if(running!=expected.desktop)co_return std::nullopt;
    }
    CompanionLease lease;if(!hold_ancestors(executable.parent_path(),lease.ancestors)||!hold_ancestors(expected.desktop.parent_path(),lease.ancestors))co_return std::nullopt;
    auto exe=held_ordinary_file(executable);auto desktop=held_ordinary_file(expected.desktop);
    if(!exe||!desktop||(co_await picker_blake3(exe->value,expected.companionBytes))!=std::optional<std::wstring>(expected.companionBlake3)||
       (co_await picker_blake3(desktop->value,expected.desktopBytes))!=std::optional<std::wstring>(expected.desktopBlake3))co_return std::nullopt;
    lease.exe=std::move(*exe);lease.desktop=std::move(*desktop);
    if(dedicated){if(!hold_ancestors(running.parent_path(),lease.ancestors))co_return std::nullopt;auto held=held_ordinary_file(running);if(!held||(co_await picker_blake3(held->value,dedicated->bytes))!=std::optional<std::wstring>(dedicated->blake3))co_return std::nullopt;lease.dedicatedHost=std::move(*held);}
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
    if(fixture){
        if(!hold_ancestors(running.parent_path(),lease.ancestors))co_return std::nullopt;
        auto held=held_ordinary_file(running);if(!held||(co_await picker_blake3(held->value,fixture->bytes))!=std::optional<std::wstring>(fixture->blake3))co_return std::nullopt;
        lease.fixtureHost=std::move(*held);
    }
#endif
    co_return std::optional<CompanionLease>(std::move(lease));
}
struct ProfileLease{std::vector<Handle> ancestors;Handle profile,storage;};
inline std::optional<ProfileLease> lock_profile(Binding const& binding){
    ProfileLease lease;
    if(!hold_ancestors(binding.state,lease.ancestors)||!hold_ancestors(binding.workspace,lease.ancestors)||!hold_ancestors(binding.repository,lease.ancestors)||!hold_ancestors(binding.storage.parent_path(),lease.ancestors))return std::nullopt;
    auto held=held_ordinary_file(binding.state/L"profile.json");if(!held)return std::nullopt;lease.profile=std::move(*held);auto config=held_ordinary_file(binding.storage);if(!config)return std::nullopt;lease.storage=std::move(*config);
    return std::optional<ProfileLease>(std::move(lease));
}
inline bool same_named_file(fs::path const& path,HANDLE held){
    auto current=held_ordinary_file(path);return current&&same_held_file(current->value,held);
}
inline bool same_child_image(HANDLE child,HANDLE held)noexcept{try{
    std::wstring path(32768,L'\0');DWORD size=static_cast<DWORD>(path.size());
    if(!QueryFullProcessImageNameW(child,0,path.data(),&size)||!size||size>=path.size())return false;
    path.resize(size);return same_named_file(fs::path(path),held);
}catch(...){return false;}}
struct Capture{
    std::string bytes;std::size_t observed{};bool eof{},failed{},overflow{};
    Capture()=default;Capture(Capture const&)=delete;Capture& operator=(Capture const&)=delete;Capture(Capture&&)=default;Capture& operator=(Capture&&)=default;~Capture(){if(!bytes.empty())SecureZeroMemory(bytes.data(),bytes.size());}
    void append(char const* data,std::size_t n,std::size_t cap){
        if(observed>cap||n>cap-observed){overflow=true;observed=cap+1;}
        else observed+=n;
        auto room=cap-bytes.size();auto take=std::min(room,n);if(take)bytes.append(data,take);
    }
};
struct ChildResult{
    TransportReceipt receipt;
    Capture output,error;
    std::uint32_t pid{};std::uint64_t birth{};bool resumed{};
    bool started{},invalidated{},inputFailed{},readFailed{},overflow{};
};
enum class JobPhase{Preparing,Suspended,Running,UnconfirmedSuspended,Draining,BetweenChildren,Done};
struct LiveDiagnostic{std::uint32_t pid{};std::uint64_t birth{};bool resumed{};JobPhase phase{JobPhase::Preparing};};
struct JobStatus {
    std::atomic_bool busy{true},invalidated{false},deadline{false},uncertain{false};
    std::atomic<std::uint32_t> currentPid{};std::atomic<std::uint64_t> currentBirth{};std::atomic_bool currentResumed{false};std::atomic<JobPhase> phase{JobPhase::Preparing};
    std::atomic<std::uint64_t> observationVersion{};
    // Single transaction writer; bounded coherent snapshot, no allocation after create.
    void publish(LiveDiagnostic d)noexcept{observationVersion.fetch_add(1);currentPid.store(d.pid);currentBirth.store(d.birth);currentResumed.store(d.resumed);phase.store(d.phase);observationVersion.fetch_add(1);}
    std::optional<LiveDiagnostic> diagnostic()const noexcept{for(int i=0;i<3;++i){auto first=observationVersion.load();if(first&1)continue;LiveDiagnostic d{currentPid.load(),currentBirth.load(),currentResumed.load(),phase.load()};if(first==observationVersion.load())return d;}return std::nullopt;}
    void cancel()noexcept{invalidated.store(true);}
};
// The caller owns the suspended image checks, capabilities and ticket.
// IOCP owns only the transport. An invalid ticket must still drain.
inline schedule::Task<ChildResult> run_child(fs::path const& executable,Binding const& b,WireRequest request,std::wstring const& master,JobStatus& job,CompanionLease const& companion,ProfileLease const& profile,InheritanceGate& inheritance,active::Request const* settings=nullptr){
    struct WipeInput{std::string& text;~WipeInput(){if(!text.empty())SecureZeroMemory(text.data(),text.size());}} wipeInput{request.input};
    ChildResult result;job.publish({0,0,false,JobPhase::Preparing});
    // Existing read-only verb gate stays unchanged. An active settings child
    // accepts only an independently validated typed request and its exact
    // generated argv/input, never a raw string or the generic manual launcher.
    bool exactRequest=fixed_request(request);
    if(settings){auto args=active::arguments(*settings);exactRequest=args&&*args==request.args&&active::input(*settings)==request.input;}
    if(!inheritance.qualified()||job.invalidated.load()||!safe_absolute(executable)||!safe_absolute(b.state)||!safe_absolute(b.storage)||!managed_master_cache::valid_profile(b.profileId)||!exactRequest)co_return std::move(result);
    std::vector<wchar_t> env;WipeBytes envWipe{env};ephemeral_environment(master,env);
    std::wstring command=quote_arg(executable.wstring())+L" --desktop-profile "+quote_arg(b.profileId)+L" --processor-family cloudsync managed-local --root "+quote_arg(b.workspace.wstring())+L" --state "+quote_arg(b.state.wstring())+L" --storage "+quote_arg(b.storage.wstring());
    for(auto const& arg:request.args)command+=L" "+quote_arg(arg);
    if(command.size()>=32760)co_return std::move(result);
    auto inheritanceWindow=inheritance.enter();
    using child_pipe_iocp::Stream;
    child_pipe_iocp::Pump io;
    Handle outWrite,errWrite,inRead;
    // Reserve all I/O resources and arm reads before creating the child.
    // Keep stdin idle until the held image and actual birth are verified.
    if(!io.open(Stream::Out,&outWrite.value)||!io.open(Stream::Err,&errWrite.value)||
       !io.open(Stream::In,&inRead.value)||!io.start({},true))co_return std::move(result);
    STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES | STARTF_FORCEOFFFEEDBACK;
    startup.StartupInfo.hStdInput=inRead.value;startup.StartupInfo.hStdOutput=outWrite.value;startup.StartupInfo.hStdError=errWrite.value;
    SIZE_T needed=0;InitializeProcThreadAttributeList(nullptr,1,0,&needed);if(!needed)co_return std::move(result);
    std::vector<unsigned char> attrs(needed);startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrs.data());
    if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&needed))co_return std::move(result);
    struct Attrs{LPPROC_THREAD_ATTRIBUTE_LIST value;~Attrs(){DeleteProcThreadAttributeList(value);}} release{startup.lpAttributeList};
    HANDLE inherit[]={inRead.value,outWrite.value,errWrite.value};
    if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),nullptr,nullptr))co_return std::move(result);
    PROCESS_INFORMATION pi{};
    if(job.invalidated.load()||!same_named_file(executable,companion.exe.value)||!same_named_file(b.state/L"profile.json",profile.profile.value)||!same_named_file(b.storage,profile.storage.value))co_return std::move(result);
    if(!CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED,env.data(),executable.parent_path().c_str(),&startup.StartupInfo,&pi))co_return std::move(result);
    result.started=true;result.pid=pi.dwProcessId;Handle child(pi.hProcess),thread(pi.hThread);
    // Parent no longer owns the three inherited child ends; EOF is observable.
    inRead.reset();outWrite.reset();errWrite.reset();inheritanceWindow.unlock();
    if(!env.empty())SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));
    FILETIME create{},exit{},kernel{},user{};
    bool birthKnown=GetProcessTimes(child.value,&create,&exit,&kernel,&user)!=0;
    result.birth=(static_cast<std::uint64_t>(create.dwHighDateTime)<<32)|create.dwLowDateTime;
    job.publish({result.pid,result.birth,false,JobPhase::Suspended});
    result.receipt.exactOwnChild=GetProcessId(child.value)==pi.dwProcessId&&birthKnown&&result.birth!=0&&same_child_image(child.value,companion.exe.value);

    if(!result.receipt.exactOwnChild){job.uncertain.store(true);job.invalidated.store(true);}
    // The exact suspended image is checked against the held companion before
    // allowing execution. In an unconfirmed state retain the owned child
    // and busy observation; do not resume, force or pretend it exited.
    // Cancellation after an exactly qualified suspended read-only child exists
    // can let that same child finish naturally, with all output discarded.
    if(result.receipt.exactOwnChild){
#ifdef CLOUDSYNC_MANAGED_PICKER_ISOLATED_FIXTURE
        // One-shot deterministic fixture-only pause after actual image and owned
        // PID/birth qualification, before same child resume. No production hook.
        if(auto barrier=inheritance.fixture_barrier();barrier&&barrier->claim()){
            barrier->observe();auto due=GetTickCount64()+120000;
            while(!barrier->released.load()){if(GetTickCount64()>=due){job.deadline.store(true);job.invalidated.store(true);}co_await schedule::NextTurn{};}
        }
#endif
        auto count=ResumeThread(thread.value);result.resumed=count==1;
        job.publish({result.pid,result.birth,result.resumed,result.resumed?JobPhase::Running:JobPhase::UnconfirmedSuspended});
        if(!result.resumed){job.invalidated.store(true);job.uncertain.store(true);}
    }else{job.invalidated.store(true);job.uncertain.store(true);job.publish({result.pid,result.birth,false,JobPhase::UnconfirmedSuspended});}
    // A user-requested bounded content batch can take longer than a query.
    // Deadline only invalidates acceptance; owner still waits natural + drains.
    auto deadline=GetTickCount64()+(settings&&settings->operation==active::Operation::Batch?3600000ull:120000ull);
    if(result.resumed&&!io.write(request.input))result.inputFailed=true;
    auto capture=[&](Stream lane,std::string_view bytes){
        if(lane==Stream::Out)result.output.append(bytes.data(),bytes.size(),max_output);
        else result.error.append(bytes.data(),bytes.size(),max_error);
    };
    // Cancellation/deadline only revokes acceptance. Keep servicing all
    // streams and the natural terminal independently. Limit work per turn.
    while(!result.receipt.naturalTerminal||!io.done()){
        for(unsigned packets=0;packets<32&&io.poll(0,capture);++packets){}
        if(io.write_idle()&&!io.status(Stream::In).done)(void)io.close_input();
        if(!result.receipt.naturalTerminal){
            auto wait=WaitForSingleObject(child.value,0);
            if(wait==WAIT_OBJECT_0){
                DWORD code=0;
                if(GetExitCodeProcess(child.value,&code)&&code!=STILL_ACTIVE){
                    result.receipt.exitCode=code;
                    result.receipt.naturalTerminal=true;
                    job.publish({result.pid,result.birth,result.resumed,JobPhase::Draining});
                }else{job.uncertain.store(true);job.invalidated.store(true);}
            }else if(wait!=WAIT_TIMEOUT){job.uncertain.store(true);job.invalidated.store(true);}
        }
        if(GetTickCount64()>=deadline){job.deadline.store(true);job.invalidated.store(true);}
        if(!result.receipt.naturalTerminal||!io.done())co_await schedule::NextTurn{};
    }
    const auto in=io.status(Stream::In),out=io.status(Stream::Out),err=io.status(Stream::Err);
    result.receipt.stdinBytes=in.bytes;
    result.receipt.stdinEof=in.eof;
    result.inputFailed=result.inputFailed||in.error||in.bytes!=request.input.size();
    result.output.eof=out.eof;result.output.failed=out.error!=0;
    result.error.eof=err.eof;result.error.failed=err.error!=0;
    result.receipt.stdoutEof=result.output.eof;result.receipt.stderrEof=result.error.eof;
    result.receipt.stdoutBytes=result.output.observed;result.receipt.stderrBytes=result.error.observed;
    result.readFailed=result.output.failed||result.error.failed;result.overflow=result.output.overflow||result.error.overflow;
    try{auto secret=winrt::to_string(winrt::hstring(master));if(!secret.empty()){bool leaked=result.output.bytes.find(secret)!=std::string::npos||result.error.bytes.find(secret)!=std::string::npos;SecureZeroMemory(secret.data(),secret.size());if(leaked)job.invalidated.store(true);}}catch(...){job.invalidated.store(true);}
    job.publish({0,0,false,JobPhase::BetweenChildren});result.invalidated=job.invalidated.load();co_return std::move(result);
}
inline std::optional<BoundList> qualified_list(Binding const& b,std::wstring const& beforeToken,ChildResult const& raw){
    auto const& r=raw.receipt;
    if(!raw.resumed||!raw.pid||!raw.birth||raw.invalidated||raw.inputFailed||raw.readFailed||raw.overflow||!r.exactOwnChild||!r.naturalTerminal||r.forced||!r.stdinEof||!r.stdoutEof||!r.stderrEof||r.stdinBytes||r.exitCode||r.stderrBytes||!r.stdoutBytes||r.stdoutBytes!=raw.output.bytes.size())return std::nullopt;
    try{
        auto j=wire::Json::Parse(winrt::to_hstring(raw.output.bytes));auto info=j.GetNamedObject(L"profile");
        auto id=wire::string(info,L"repository_id",64);if(id!=b.repositoryId||info.GetNamedString(L"mode")!=L"managed_local_v1")return std::nullopt;
        std::error_code ec;auto workspace=fs::path(std::wstring(info.GetNamedString(L"workspace")));
        auto repository=fs::path(std::wstring(info.GetNamedString(L"repository")));
        if(!fs::equivalent(workspace,b.workspace,ec)||ec)return std::nullopt;
        ec.clear();if(!fs::equivalent(repository,b.repository,ec)||ec)return std::nullopt;
        auto token=profile_token(b);if(!token||*token!=beforeToken)return std::nullopt;
        auto generation=wire::number(info,L"generation",max_generation);if(!generation)return std::nullopt;
        auto content=wire::parse_content_configuration(info);if(!content)return std::nullopt;
        return BoundList{id,*token,generation,true,std::move(content)};
    }catch(...){return std::nullopt;}
}
using Parsed=std::variant<std::monostate,Page,Preview,proof::ProofPage,proof::ProofPreview>;
struct ChildIdentity{std::uint32_t pid{};std::uint64_t birth{};bool exact{},resumed{},natural{},completePipes{},unforced{};std::uint32_t exitCode{};};
inline ChildIdentity observed_identity(ChildResult const& r){return {r.pid,r.birth,r.receipt.exactOwnChild,r.resumed,r.receipt.naturalTerminal,
    r.receipt.stdinEof&&r.receipt.stdoutEof&&r.receipt.stderrEof&&!r.inputFailed&&!r.readFailed&&!r.overflow,!r.receipt.forced,r.receipt.exitCode};}
struct TransactionResult{
    Completion completion{Completion::Failed};
    std::wstring status{L"read-only-query-failed"};
    BoundList before,after;Parsed parsed;std::vector<ChildIdentity> children;
};
inline schedule::Task<TransactionResult> run_transaction(fs::path executable,Binding b,Query query,std::wstring master,JobStatus& job,InheritanceGate& inheritance,CompanionAdmission const& admission){
    WipeString wipe{master};TransactionResult result;
    try{
        auto request=read_only_request(query);auto companion=co_await lock_companion(executable,admission);auto profile=lock_profile(b);auto initial=profile_token(b);
        if(!inheritance.qualified()||!request||!initial||!companion||!profile||job.invalidated.load())co_return std::move(result);
        auto beforeRaw=co_await run_child(executable,b,list_request(),master,job,*companion,*profile,inheritance);result.children.push_back(observed_identity(beforeRaw));auto before=qualified_list(b,*initial,beforeRaw);
        if(!before||job.invalidated.load())co_return std::move(result);
        result.before=*before;
        if(profile_token(b)!=initial){result.completion=Completion::RefreshRequired;result.status=L"workspace-review-changed";co_return std::move(result);}
        auto queryRaw=co_await run_child(executable,b,std::move(*request),master,job,*companion,*profile,inheritance);result.children.push_back(observed_identity(queryRaw));
        if(!queryRaw.resumed||!queryRaw.pid||!queryRaw.birth||job.invalidated.load()||queryRaw.inputFailed||queryRaw.readFailed||queryRaw.overflow)co_return std::move(result);
        bool stale=std::visit([&](auto const& r){return transport_stale(r,queryRaw.receipt,queryRaw.error.bytes);},query);
        if(stale){result.completion=Completion::RefreshRequired;result.status=L"workspace-review-changed";co_return std::move(result);}
        result.parsed=std::visit([&](auto const& r)->Parsed{
            using T=std::decay_t<decltype(r)>;
            if constexpr(std::is_same_v<T,Request>){
                if(r.operation==Operation::Tree){auto parsed=wire::parse_page(queryRaw.output.bytes,r,queryRaw.receipt);if(parsed)return std::move(*parsed);}
                else{auto parsed=wire::parse_preview(queryRaw.output.bytes,r,queryRaw.receipt);if(parsed)return std::move(*parsed);}
            }else{
                if(r.operation==Operation::Tree){auto parsed=proof::json::parse_page(queryRaw.output.bytes,r,queryRaw.receipt);if(parsed)return std::move(*parsed);}
                else{auto parsed=proof::json::parse_preview(queryRaw.output.bytes,r,queryRaw.receipt);if(parsed)return std::move(*parsed);}
            }return {};
        },query);
        if(std::holds_alternative<std::monostate>(result.parsed)||job.invalidated.load())co_return std::move(result);
        if(profile_token(b)!=initial){result.completion=Completion::RefreshRequired;result.status=L"workspace-review-changed";result.parsed=std::monostate{};co_return std::move(result);}
        auto afterRaw=co_await run_child(executable,b,list_request(),master,job,*companion,*profile,inheritance);result.children.push_back(observed_identity(afterRaw));auto after=qualified_list(b,*initial,afterRaw);
        if(!after||job.invalidated.load()){result.parsed=std::monostate{};co_return std::move(result);}result.after=*after;
        auto observed=std::visit([](auto const& p)->std::optional<Context>{using T=std::decay_t<decltype(p)>;if constexpr(std::is_same_v<T,std::monostate>)return std::nullopt;else if constexpr(std::is_same_v<T,proof::ProofPreview>)return p.preview.context;else return p.context;},result.parsed);
        if(!observed||!list_pair(result.before,result.after,*observed)){result.completion=Completion::RefreshRequired;result.status=L"workspace-review-changed";result.parsed=std::monostate{};co_return std::move(result);}
        result.completion=Completion::Accepted;result.status=L"read-only-query-complete";co_return std::move(result);
    }catch(...){result.parsed=std::monostate{};co_return std::move(result);}
}
struct Ticket{
    JobStatus status;std::mutex mutex;std::optional<TransactionResult> result;
    void cancel()noexcept{status.cancel();}
    std::optional<TransactionResult> take(){
        if(status.busy.load())return std::nullopt;std::lock_guard lock(mutex);
        if(!result)return std::nullopt;
        if(status.invalidated.load()){TransactionResult discarded;discarded.status=L"read-only-result-discarded";discarded.children=std::move(result->children);result.reset();return discarded;}
        auto out=std::move(result);result.reset();return out;
    }
};
// The ticket and master stay owned through natural termination and both EOFs.
namespace detail {
struct Secret {
    std::wstring value;
    ~Secret(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
};
inline schedule::Entry query_owner(std::shared_ptr<Ticket> ticket,fs::path executable,Binding binding,Query query,
        std::shared_ptr<Secret> secret,std::shared_ptr<InheritanceGate> gate,std::shared_ptr<CompanionAdmission> admission){
    TransactionResult result;
    try{
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        struct Apartment{~Apartment(){winrt::uninit_apartment();}} apartment;
        result=co_await run_transaction(std::move(executable),std::move(binding),std::move(query),
            secret->value,ticket->status,*gate,*admission);
    }catch(...){/* No raw error, argv, master or child output escapes. */}
    {std::lock_guard lock(ticket->mutex);ticket->result=std::move(result);}
    ticket->status.publish({0,0,false,JobPhase::Done});ticket->status.busy.store(false);
}
inline std::shared_ptr<Ticket> start_owned(fs::path executable,Binding b,Query query,std::wstring master,std::shared_ptr<InheritanceGate> inheritance,std::shared_ptr<CompanionAdmission> admission){
    WipeString callerWipe{master};
    if(!inheritance||!inheritance->qualified()||!admission||!admission->qualified())return {};
    auto ticket=std::make_shared<Ticket>();auto secret=std::make_shared<Secret>();secret->value=master;
    if(!schedule::coordinator().admit(query_owner(ticket,std::move(executable),std::move(b),
        std::move(query),std::move(secret),std::move(inheritance),std::move(admission))))return {};
    return ticket;
}
} // namespace detail
// The workspace/profile owner retains one controller across dialog close/reopen.
// Do not replace a live/uncertain
// transaction; cancellation invalidates it but leaves the retained ticket.
class Controller{
    std::shared_ptr<Ticket> current_;
 public:
    Controller()=default;Controller(Controller const&)=delete;Controller& operator=(Controller const&)=delete;
    ~Controller(){cancel();}
    bool busy()const{return current_&&current_->status.busy.load();}
    bool deadline()const{return current_&&current_->status.deadline.load();}
    bool uncertain()const{return current_&&current_->status.uncertain.load();}
    std::optional<LiveDiagnostic> diagnostic()const noexcept{return current_?current_->status.diagnostic():std::optional<LiveDiagnostic>{LiveDiagnostic{0,0,false,JobPhase::Done}};}



    bool launch(fs::path executable,Binding b,Query query,std::wstring master,std::shared_ptr<InheritanceGate> inheritance,std::shared_ptr<CompanionAdmission> admission){
        WipeString wipe{master};
        if(current_||!inheritance||!inheritance->qualified()||!admission||!admission->qualified())return false; // no unqualified inheritance window
        try{current_=detail::start_owned(std::move(executable),std::move(b),std::move(query),master,std::move(inheritance),std::move(admission));return !!current_;}catch(...){return false;}
    }
    void cancel()noexcept{if(current_)current_->cancel();}
    std::optional<TransactionResult> take(){
        if(!current_||busy())return std::nullopt;
        auto result=current_->take();current_.reset();return result;
    }
};
}