// DETACHED SOURCE ONLY. Not built or executed. Build as separate trusted parent
// library or worker executable by defining CLOUDSYNC_RESIDENT_CHILD_MAIN.
// No profile creation, registry changes, remote calls, Shell association or
// fallback to an unrestricted process. The product must independently approve
// an already provisioned non-networked AppContainer, immutable install root and
// exact renderer executable hash. This file cannot establish that approval.
#include "resident-renderer-candidate-pdf-mp4-r5.cpp"
#include "resident_job_accounting_fence.h"
#include <array>
#include <string>
#include <bcrypt.h>
#include <processthreadsapi.h>
#include <sddl.h>
#include <userenv.h>
#ifdef _MSC_VER
#pragma comment(lib,"Userenv.lib")
#endif

namespace cloudsync_resident_worker_candidate {
using namespace cloudsync_resident_renderer_candidate;
using Nonce=std::array<BYTE,16>;
using Request=std::array<BYTE,96>;
using ReplyHeader=std::array<BYTE,32>;
constexpr DWORD kVersion=1,kPdf=1,kMp4=2,kDocx=3,kXlsx=4,kPptx=5;
static constexpr bool valid_render_kind(DWORD kind) noexcept {
    return kind>=kPdf && kind<=kPptx;
}
static constexpr bool uses_decoded_budget(DWORD kind) noexcept {
    return kind!=kPdf;
}
constexpr DWORD kReplyCap=static_cast<DWORD>(kMaxPng+sizeof(ReplyHeader));

static void put32(BYTE* p,std::uint32_t v){for(unsigned i=0;i<4;++i)p[i]=BYTE(v>>(i*8));}
static void put64(BYTE* p,std::uint64_t v){for(unsigned i=0;i<8;++i)p[i]=BYTE(v>>(i*8));}
static std::uint32_t get32(const BYTE* p){std::uint32_t v=0;for(unsigned i=0;i<4;++i)v|=std::uint32_t(p[i])<<(i*8);return v;}
static std::uint64_t get64(const BYTE* p){std::uint64_t v=0;for(unsigned i=0;i<8;++i)v|=std::uint64_t(p[i])<<(i*8);return v;}
static HRESULT last_error(){DWORD e=GetLastError();return HRESULT_FROM_WIN32(e?e:ERROR_GEN_FAILURE);}
static bool exact_read(HANDLE h,BYTE* p,DWORD n){
    while(n){DWORD got=0;if(!ReadFile(h,p,n,&got,nullptr)||!got||got>n)return false;p+=got;n-=got;}return true;
}
static bool exact_write(HANDLE h,const BYTE* p,DWORD n){
    while(n){DWORD sent=0;DWORD chunk=std::min(n,65536ul);
        if(!WriteFile(h,p,chunk,&sent,nullptr)||!sent||sent>chunk)return false;p+=sent;n-=sent;
    }return true;
}
static bool eof(HANDLE h){
    BYTE x{};DWORD n=0;
    if(ReadFile(h,&x,1,&n,nullptr))return n==0;
    return GetLastError()==ERROR_BROKEN_PIPE;
}
static Request request(const FileIdentity& id,DWORD kind,UINT edge,
                       std::uint64_t source_budget,std::uint64_t decoded_budget,const Nonce& nonce){
    Request q{};std::memcpy(q.data(),"CSRP",4);put32(q.data()+4,kVersion);
    put32(q.data()+8,kind);put32(q.data()+12,edge);
    std::memcpy(q.data()+16,nonce.data(),nonce.size());
    put64(q.data()+32,id.id.VolumeSerialNumber);
    std::memcpy(q.data()+40,id.id.FileId.Identifier,16);
    put64(q.data()+56,id.length);put64(q.data()+64,source_budget);put64(q.data()+72,decoded_budget);
    return q;
}
static bool decode_request(const Request& q,FileIdentity& id,DWORD& kind,UINT& edge,
                           std::uint64_t& source_budget,std::uint64_t& decoded_budget,Nonce& nonce){
    if(std::memcmp(q.data(),"CSRP",4)||get32(q.data()+4)!=kVersion)return false;
    for(size_t i=80;i<q.size();++i)if(q[i])return false;
    kind=get32(q.data()+8);edge=get32(q.data()+12);
    if(!valid_render_kind(kind)||edge<kMinEdge||edge>kMaxEdge)return false;
    std::memcpy(nonce.data(),q.data()+16,nonce.size());
    if(std::all_of(nonce.begin(),nonce.end(),[](BYTE v){return v==0;}))return false;
    id.id.VolumeSerialNumber=get64(q.data()+32);
    std::memcpy(id.id.FileId.Identifier,q.data()+40,16);
    id.length=get64(q.data()+56);source_budget=get64(q.data()+64);decoded_budget=get64(q.data()+72);
    return id.length&&source_budget>=id.length&&(uses_decoded_budget(kind)?decoded_budget>0:decoded_budget==0);
}
static bool send_reply(HANDLE h,const Nonce& nonce,HRESULT hr,const std::vector<BYTE>& bytes){
    ReplyHeader out{};std::memcpy(out.data(),"CSRR",4);put32(out.data()+4,kVersion);
    const bool good=hr==S_OK&&!bytes.empty()&&bytes.size()<=kMaxPng;
    if(!good&&SUCCEEDED(hr))hr=kInvalidData;
    put32(out.data()+8,static_cast<DWORD>(hr));put32(out.data()+12,good?static_cast<DWORD>(bytes.size()):0);
    std::memcpy(out.data()+16,nonce.data(),nonce.size());
    return exact_write(h,out.data(),static_cast<DWORD>(out.size()))&&
        (!good||exact_write(h,bytes.data(),static_cast<DWORD>(bytes.size())));
}
static bool parse_handle(const wchar_t* s,HANDLE& h){
    if(!s||!*s)return false;std::uintptr_t v=0;
    for(;*s;++s){if(*s<L'0'||*s>L'9')return false;auto n=std::uintptr_t(*s-L'0');
        if(v>(UINTPTR_MAX-n)/10)return false;v=v*10+n;}
    h=reinterpret_cast<HANDLE>(v);return h&&h!=INVALID_HANDLE_VALUE;
}

// Both the parent and child must actually be configured using an independently
// reviewed existing AppContainer SID/ACL and zero capabilities. No policy bit
// from a request can stand in for that approval; worker also checks its token.
static bool zero_capability_appcontainer(HANDLE process,PSID expected){
    HANDLE raw=nullptr;if(!OpenProcessToken(process,TOKEN_QUERY,&raw))return false;
    UniqueHandle token(raw);
    DWORD yes=0,n=0;if(!GetTokenInformation(token.get(),TokenIsAppContainer,&yes,sizeof(yes),&n)||!yes)return false;
    auto info=[&](TOKEN_INFORMATION_CLASS kind,std::vector<BYTE>& out){
        DWORD size=0;GetTokenInformation(token.get(),kind,nullptr,0,&size);
        if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!size||size>65536)return false;
        out.resize(size);return GetTokenInformation(token.get(),kind,out.data(),size,&n)!=FALSE;
    };
    std::vector<BYTE> sid,caps;
    if(!info(TokenAppContainerSid,sid)||sid.size()<sizeof(TOKEN_APPCONTAINER_INFORMATION)||
       !info(TokenCapabilities,caps)||caps.size()<FIELD_OFFSET(TOKEN_GROUPS,Groups))return false;
    const auto* app=reinterpret_cast<const TOKEN_APPCONTAINER_INFORMATION*>(sid.data());
    const auto* groups=reinterpret_cast<const TOKEN_GROUPS*>(caps.data());
    return app->TokenAppContainer&&IsValidSid(app->TokenAppContainer)&&groups->GroupCount==0&&
        (!expected||(IsValidSid(expected)&&EqualSid(expected,app->TokenAppContainer)));
}
static int worker_main(HANDLE req,HANDLE reply,HANDLE stage){
    if(req==reply||req==stage||reply==stage)return 2;
    UniqueHandle in(req),out(reply),file(stage);
    if(GetFileType(req)!=FILE_TYPE_PIPE||
       GetFileType(reply)!=FILE_TYPE_PIPE||GetFileType(stage)!=FILE_TYPE_DISK||
       !zero_capability_appcontainer(GetCurrentProcess(),nullptr))return 2;
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32|LOAD_LIBRARY_SEARCH_APPLICATION_DIR))return 3;
    Request q{};
    if(!exact_read(req,q.data(),static_cast<DWORD>(q.size()))||!eof(req))return 4;
    in.reset();
    FileIdentity identity{};DWORD kind=0;UINT edge=0;std::uint64_t max_source=0,max_decoded=0;Nonce nonce{};
    if(!decode_request(q,identity,kind,edge,max_source,max_decoded,nonce))return 5;
    HRESULT hr=E_UNEXPECTED;std::vector<BYTE> png;
    try{
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        struct Apartment { ~Apartment(){winrt::uninit_apartment();} } apartment;
        switch(kind){
            case kPdf: hr=render_bound_pdf_stage(stage,identity,L"pdf",max_source,edge,png); break;
            case kMp4: hr=render_bound_mp4_stage(stage,identity,L"mp4",max_source,max_decoded,edge,png); break;
            case kDocx: hr=render_bound_office_stage(stage,identity,L"docx",max_source,max_decoded,edge,png); break;
            case kXlsx: hr=render_bound_office_stage(stage,identity,L"xlsx",max_source,max_decoded,edge,png); break;
            case kPptx: hr=render_bound_office_stage(stage,identity,L"pptx",max_source,max_decoded,edge,png); break;
            default: hr=kUnsupported; break;
        }
    }catch(const winrt::hresult_error& e){hr=e.code();png.clear();}
     catch(...){hr=E_UNEXPECTED;png.clear();}
    file.reset();
    return send_reply(reply,nonce,hr,png)?0:6;
}

// Trusted owner-side context only (not deserializable wire data). Before use
// the actual app must verify the immutable executable hash, ordinary trusted
// installation directory, existing SID, ACLs and effective network isolation
// (including no exemption or delegated broker that escapes scope). The
// concrete product owner provider that creates this context is NOT wired.
struct OwnerApprovedWorker {
    HANDLE immutable_executable;
    FileIdentity executable_identity;
    PSID existing_appcontainer_sid;
    DWORD deadline_ms;
    SIZE_T memory_limit;
    std::uint64_t max_source_bytes,max_decoded_bytes;
};
static HRESULT fixed_executable_name(HANDLE h,const FileIdentity& expected,std::wstring& path){
    FileIdentity seen{};
    if(FAILED(file_identity(h,seen))||!same(seen,expected))return kInvalidData;
    std::array<wchar_t,32768> buf{};
    DWORD n=GetFinalPathNameByHandleW(h,buf.data(),static_cast<DWORD>(buf.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!n||n>=buf.size())return kInvalidData;
    path.assign(buf.data(),n);
    if(path.size()<8||path[0]!=wchar_t(92)||path[1]!=wchar_t(92)||path[2]!=L'?'||path[3]!=wchar_t(92)||path[5]!=L':'||path[6]!=wchar_t(92))return kInvalidData;
    wchar_t root[]={path[4],L':',L'\\',0};
    if(GetDriveTypeW(root)!=DRIVE_FIXED)return kInvalidData;
    return S_OK;
}
struct Attributes {
    std::vector<BYTE> data;LPPROC_THREAD_ATTRIBUTE_LIST p=nullptr;
    ~Attributes(){if(p)DeleteProcThreadAttributeList(p);}
    bool initialize(DWORD count){
        SIZE_T size=0;InitializeProcThreadAttributeList(nullptr,count,0,&size);
        if(!size||size>65536)return false;
        data.resize(size);auto* q=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(data.data());
        if(!InitializeProcThreadAttributeList(q,count,0,&size))return false;p=q;return true;
    }
};
static bool make_pipe(UniqueHandle& rd,UniqueHandle& wr,bool parent_reads){
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE a=nullptr,b=nullptr;
    if(!CreatePipe(&a,&b,&sa,4096))return false;
    rd.reset(a);wr.reset(b);
    return SetHandleInformation(parent_reads?a:b,HANDLE_FLAG_INHERIT,0)!=FALSE;
}
static bool job_empty(HANDLE job){
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a{};
    return QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&a,sizeof(a),nullptr)&&a.ActiveProcesses==0;
}

// Always own the retained process object, never terminate a PID by name.
// Before successful assignment only this newly created suspended process may
// be terminated. After assignment failure/timeout terminate only our Job.
// Cleanup verification failure never produces a PNG or a success.
struct OwnedChild {
    UniqueHandle process,thread,job;
    bool assigned=false,finished=false;
    bool* cleanup_confirmed=nullptr;
    ~OwnedChild(){if(!finished&&process){
        if(assigned)TerminateJobObject(job.get(),ERROR_CANCELLED);
        else TerminateProcess(process.get(),ERROR_CANCELLED);
        const bool stopped=WaitForSingleObject(process.get(),5000)==WAIT_OBJECT_0;
        if(cleanup_confirmed)*cleanup_confirmed=stopped&&(!assigned||job_empty(job.get()));
    }}
    HRESULT success_cleanup(ULONGLONG deadline,std::uint32_t& subphase,std::uint32_t& exit_known,std::uint32_t& exit_code,
                            std::uint32_t& job_api_error,std::uint32_t& job_active_known,std::uint32_t& job_active_count){
        subphase=7; // retained child signaled; never read an exit code from a running process
        if(WaitForSingleObject(process.get(),0)!=WAIT_OBJECT_0)return kInvalidData;
        subphase=8;
        // Read the signaled retained process before waiting for the same Job's
        // accounting to settle. No forced-cleanup exit can become evidence.
        DWORD code=0;
        const bool known=GetExitCodeProcess(process.get(),&code)!=FALSE;
        if(known){exit_known=1;exit_code=code;}
        const auto settled=cloudsync_job_fence::wait_zero(deadline,
            []{return static_cast<std::uint64_t>(GetTickCount64());},
            [&]{JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a{};
                if(!QueryInformationJobObject(job.get(),JobObjectBasicAccountingInformation,&a,sizeof(a),nullptr))
                    return cloudsync_job_fence::Observation{false,0,static_cast<std::uint32_t>(GetLastError())};
                return cloudsync_job_fence::Observation{true,static_cast<std::uint32_t>(a.ActiveProcesses),0};},
            [](std::uint64_t ms){Sleep(static_cast<DWORD>(ms));});
        job_api_error=settled.last.api_error;job_active_known=settled.last.known?1u:0u;job_active_count=settled.last.active;
        if(settled.outcome==cloudsync_job_fence::Outcome::ApiError){subphase=12;return HRESULT_FROM_WIN32(job_api_error?job_api_error:ERROR_GEN_FAILURE);}
        if(settled.outcome!=cloudsync_job_fence::Outcome::Empty)return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        subphase=9;
        if(!known)return kInvalidData;
        subphase=10;
        if(code!=0)return kInvalidData;
        subphase=11;
        finished=true;if(cleanup_confirmed)*cleanup_confirmed=true;return S_OK;
    }
};
static HRESULT collect_reply(OwnedChild& child,HANDLE pipe,ULONGLONG deadline,std::vector<BYTE>& wire,
                             std::uint32_t& subphase,std::uint32_t& exit_known,std::uint32_t& exit_code,
                             std::uint32_t& wire_bytes,std::uint32_t& job_api_error,std::uint32_t& job_active_known,std::uint32_t& job_active_count){
    std::array<BYTE,8192> chunk{};bool closed=false;
    while(GetTickCount64()<deadline){
        subphase=1;
        DWORD available=0;
        if(!PeekNamedPipe(pipe,nullptr,0,nullptr,&available,nullptr)){
            if(GetLastError()!=ERROR_BROKEN_PIPE)return last_error();closed=true;break;
        }
        if(available){
            subphase=2;
            if(wire.size()>kReplyCap||available>kReplyCap-wire.size())return kInvalidData;
            subphase=3;
            const DWORD take=std::min<DWORD>(available,static_cast<DWORD>(chunk.size()));DWORD got=0;
            if(!ReadFile(pipe,chunk.data(),take,&got,nullptr)||!got||got>take)return kInvalidData;
            wire_bytes=static_cast<std::uint32_t>(wire.size()+got);
            wire.insert(wire.end(),chunk.begin(),chunk.begin()+got);
        }else{
            subphase=4;
            const DWORD wait=WaitForSingleObject(child.process.get(),10);
            if(wait==WAIT_FAILED)return last_error();
            // Do not mistake process exit for pipe closure; drain until EOF or deadline.
            if(wait==WAIT_OBJECT_0)Sleep(1);
        }
    }
    subphase=5;
    if(!closed)return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    const auto now=GetTickCount64();
    if(now>=deadline)return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    subphase=6;
    if(WaitForSingleObject(child.process.get(),static_cast<DWORD>(deadline-now))!=WAIT_OBJECT_0)return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    return child.success_cleanup(deadline,subphase,exit_known,exit_code,job_api_error,job_active_known,job_active_count);
}

// Returns only UNTRUSTED encoded preview bytes, never an authorization receipt.
// The existing Rust render_verified full image validation, input hash and
// current authority recheck are still mandatory before pack publication.
// Diagnostic only, fixed numeric categories; no path, token, nonce or bytes.
enum : std::uint32_t {
 kPhaseAbi=1,kPhasePolicy=2,kPhaseInput=3,kPhaseExe=4,kPhaseStage=5,kPhaseDuplicate=6,
 kPhasePipe=7,kPhaseRequest=8,kPhaseJob=9,kPhaseAttributes=10,kPhaseCreate=11,
 kPhaseAssign=12,kPhaseToken=13,kPhaseImage=14,kPhaseExeAfter=15,kPhaseResume=16,
 kPhaseCollect=17,kPhaseReply=18,kPhaseWorkerStatus=19,kPhasePng=20,kPhaseStageAfter=21,kPhaseDone=22,kPhaseProfileEnvironment=23
};
HRESULT run_supervised_candidate(const OwnerApprovedWorker& policy,HANDLE verified_read_stage,
                                const FileIdentity& expected,DWORD type,UINT edge,
                                std::vector<BYTE>& untrusted_png,bool& cleanup_confirmed,std::uint32_t& phase,std::uint32_t& child_state,std::uint32_t& collect_subphase,std::uint32_t& exit_known,std::uint32_t& exit_code,std::uint32_t& wire_bytes,std::uint32_t& job_api_error,std::uint32_t& job_active_known,std::uint32_t& job_active_count) noexcept {
    untrusted_png.clear();
    cleanup_confirmed=true; phase=kPhasePolicy; child_state=0; // no child launched yet
    if(!policy.existing_appcontainer_sid||!IsValidSid(policy.existing_appcontainer_sid)||
       !policy.deadline_ms||policy.deadline_ms>120000||!policy.memory_limit||
       !policy.max_source_bytes||expected.length>policy.max_source_bytes||
       !valid_render_kind(type)||edge<kMinEdge||edge>kMaxEdge||
       (uses_decoded_budget(type)&&!policy.max_decoded_bytes))return E_INVALIDARG;
    try{
        phase=kPhaseInput;
        FileIdentity before{};
        if(FAILED(file_identity(verified_read_stage,before))||!same(before,expected))return kInvalidData;
        phase=kPhaseExe;
        UniqueHandle exe_lease(ReOpenFile(policy.immutable_executable,GENERIC_READ,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT));
        if(!exe_lease||exe_lease.get()==INVALID_HANDLE_VALUE)return kInvalidData;
        std::wstring executable;
        auto hr=fixed_executable_name(exe_lease.get(),policy.executable_identity,executable);if(FAILED(hr))return hr;
        phase=kPhaseStage;
        UniqueHandle stage_lease(ReOpenFile(verified_read_stage,GENERIC_READ,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT));
        FileIdentity reopened{};
        if(!stage_lease||stage_lease.get()==INVALID_HANDLE_VALUE||
           FAILED(file_identity(stage_lease.get(),reopened))||!same(reopened,expected))return kInvalidData;
        phase=kPhaseDuplicate;
        HANDLE inherited_stage=nullptr;
        if(!DuplicateHandle(GetCurrentProcess(),stage_lease.get(),GetCurrentProcess(),&inherited_stage,0,TRUE,DUPLICATE_SAME_ACCESS))return last_error();
        UniqueHandle child_stage(inherited_stage);
        phase=kPhasePipe;
        UniqueHandle req_read,req_write,rep_read,rep_write;
        if(!make_pipe(req_read,req_write,false)||!make_pipe(rep_read,rep_write,true))return last_error();
        phase=kPhaseRequest;
        Nonce nonce{};if(BCryptGenRandom(nullptr,nonce.data(),static_cast<ULONG>(nonce.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)return E_FAIL;
        const auto q=request(expected,type,edge,policy.max_source_bytes,uses_decoded_budget(type)?policy.max_decoded_bytes:0,nonce);
        // Fixed 96-byte bounded request fits ordinary pipe capacity before spawn.
        // No decoder or child is started until it is written and the writer closed.
        if(!exact_write(req_write.get(),q.data(),static_cast<DWORD>(q.size())))return last_error();
        req_write.reset();

        phase=kPhaseJob;
        OwnedChild child;child.cleanup_confirmed=&cleanup_confirmed;
        child.job.reset(CreateJobObjectW(nullptr,nullptr));if(!child.job)return last_error();
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|
            JOB_OBJECT_LIMIT_PROCESS_MEMORY|JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.BasicLimitInformation.ActiveProcessLimit=1;
        limits.ProcessMemoryLimit=policy.memory_limit;limits.JobMemoryLimit=policy.memory_limit;
        if(!SetInformationJobObject(child.job.get(),JobObjectExtendedLimitInformation,&limits,sizeof(limits)))return last_error();
        phase=kPhaseAttributes;
        Attributes attributes;if(!attributes.initialize(2))return last_error();
        HANDLE handles[]={req_read.get(),rep_write.get(),child_stage.get()};
        SECURITY_CAPABILITIES caps{};caps.AppContainerSid=policy.existing_appcontainer_sid;
        if(!UpdateProcThreadAttribute(attributes.p,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,sizeof(handles),nullptr,nullptr)||
           !UpdateProcThreadAttribute(attributes.p,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr))return last_error();

        std::wstring command=L"CloudSyncResidentWorker --resident-worker "+
            std::to_wstring(reinterpret_cast<std::uintptr_t>(handles[0]))+L" "+
            std::to_wstring(reinterpret_cast<std::uintptr_t>(handles[1]))+L" "+
            std::to_wstring(reinterpret_cast<std::uintptr_t>(handles[2]));
        std::array<wchar_t,32768> sys{};const UINT n=GetSystemDirectoryW(sys.data(),static_cast<UINT>(sys.size()));
        if(!n||n>=sys.size())return kInvalidData;
        // An explicit environment remains isolated from the broker's user and
        // session variables. Supply only system directory values obtained from
        // Windows APIs; the prior empty block produced launch error 203 in the
        // isolated fixture. These values are a narrow candidate, not proof of
        // the exact missing variable or of successful process creation.
        std::array<wchar_t,32768> win{};
        const UINT wn=GetSystemWindowsDirectoryW(win.data(),static_cast<UINT>(win.size()));
        if(!wn||wn>=win.size())return kInvalidData;
        const std::wstring windows(win.data(),wn),system(sys.data(),n);
        const auto ordinary_system_path=[](const std::wstring& p){
            return p.size()>=3&&((p[0]>=L'A'&&p[0]<=L'Z')||(p[0]>=L'a'&&p[0]<=L'z'))&&
                   p[1]==L':'&&p[2]==L'\\'&&p.find(L'=')==std::wstring::npos&&p.find(L'\0')==std::wstring::npos;
        };
        if(!ordinary_system_path(windows)||!ordinary_system_path(system))return kInvalidData;
        // Resolve only the already-qualified AppContainer's own profile for the
        // caller's current identity. The official API returned S_OK with an
        // ordinary profile and existing Temp during the source237 red fixture;
        // this addition is a bounded hypothesis, not a proven launch cure.
        phase=kPhaseProfileEnvironment;
        LPWSTR sid_text_raw=nullptr;
        if(!ConvertSidToStringSidW(policy.existing_appcontainer_sid,&sid_text_raw))return last_error();
        const auto local_free=[](wchar_t* p){if(p)LocalFree(p);};
        std::unique_ptr<wchar_t,decltype(local_free)> sid_text(sid_text_raw,local_free);
        LPWSTR profile_raw=nullptr;
        const auto profile_hr=GetAppContainerFolderPath(sid_text.get(),&profile_raw);
        const auto task_free=[](wchar_t* p){if(p)CoTaskMemFree(p);};
        std::unique_ptr<wchar_t,decltype(task_free)> profile_text(profile_raw,task_free);
        if(FAILED(profile_hr))return profile_hr;
        if(!profile_text)return kInvalidData;
        const auto plen=wcsnlen_s(profile_text.get(),32768);
        if(!plen||plen>=32768)return kInvalidData;
        const std::wstring profile(profile_text.get(),plen);
        if(!ordinary_system_path(profile)||profile.size()<=3||profile.back()==L'\\'||profile.find(L'/',3)!=std::wstring::npos||profile.find(L':',2)!=std::wstring::npos)return kInvalidData;
        const std::wstring profile_temp=profile+L"\\Temp";
        // No directory creation, reparse traversal, UNC or inherited profile
        // fallback. Hold ordinary directory metadata handles without delete
        // sharing through CreateProcess. No handle is inherited by the child.
        std::vector<UniqueHandle> profile_leases;
        const auto hold_directory=[&](const std::wstring& name){
            UniqueHandle d(CreateFileW(name.c_str(),FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
                                       nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            BY_HANDLE_FILE_INFORMATION info{};
            if(!d||d.get()==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(d.get(),&info)||
               !(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
            profile_leases.push_back(std::move(d));return true;
        };
        if(GetDriveTypeW(profile.substr(0,3).c_str())!=DRIVE_FIXED||!hold_directory(profile.substr(0,3)))return kInvalidData;
        std::size_t at=3;
        while(at<profile.size()){
            const auto slash=profile.find(L'\\',at);
            const auto end=slash==std::wstring::npos?profile.size():slash;
            const auto component=profile.substr(at,end-at);
            if(component.empty()||component==L"."||component==L".."||!hold_directory(profile.substr(0,end)))return kInvalidData;
            if(end==profile.size())break;at=end+1;
        }
        if(!hold_directory(profile_temp))return kInvalidData;
        std::wstring environment;
        const auto add=[&](const wchar_t* name,const std::wstring& value){environment.append(name);environment.push_back(L'=');environment.append(value);environment.push_back(L'\0');};
        // Alphabetical (case-insensitive) order. OS-supplied own AppContainer
        // paths only; no inherited broker PATH, account, credentials or session.
        add(L"LOCALAPPDATA",profile);
        add(L"Path",system);
        add(L"SystemDrive",windows.substr(0,2));
        add(L"SystemRoot",windows);
        add(L"TEMP",profile_temp);
        add(L"TMP",profile_temp);
        add(L"WINDIR",windows);
        environment.push_back(L'\0');
        STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_FORCEOFFFEEDBACK;si.lpAttributeList=attributes.p;
        phase=kPhaseCreate;
        PROCESS_INFORMATION pi{};
        if(!CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,TRUE,
                          EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,
                          environment.data(),sys.data(),&si.StartupInfo,&pi))return last_error();
        cleanup_confirmed=false;child_state=1;phase=kPhaseAssign;child.process.reset(pi.hProcess);child.thread.reset(pi.hThread);
        req_read.reset();rep_write.reset();child_stage.reset();
        if(!AssignProcessToJobObject(child.job.get(),child.process.get()))return last_error();
        child.assigned=true;phase=kPhaseToken;
        BOOL in_job=FALSE;
        if(!IsProcessInJob(child.process.get(),child.job.get(),&in_job)||!in_job||
           !zero_capability_appcontainer(child.process.get(),policy.existing_appcontainer_sid))return kInvalidData;
        phase=kPhaseImage;
        // Parent keeps immutable executable lease. Independent installed-root
        // proof is still required; this path check alone cannot prove it.
        std::array<wchar_t,32768> found{};DWORD found_n=static_cast<DWORD>(found.size());
        if(!QueryFullProcessImageNameW(child.process.get(),0,found.data(),&found_n))return last_error();
        std::wstring expected_name=executable.substr(4);
        if(_wcsicmp(expected_name.c_str(),found.data())!=0)return kInvalidData;
        phase=kPhaseExeAfter;
        FileIdentity exe_after{};
        if(FAILED(file_identity(exe_lease.get(),exe_after))||!same(exe_after,policy.executable_identity))return kInvalidData;
        const ULONGLONG deadline=GetTickCount64()+policy.deadline_ms;
        phase=kPhaseResume;
        if(ResumeThread(child.thread.get())!=1)return kInvalidData;
        child_state=2;phase=kPhaseCollect;
        std::vector<BYTE> wire;
        hr=collect_reply(child,rep_read.get(),deadline,wire,collect_subphase,exit_known,exit_code,wire_bytes,job_api_error,job_active_known,job_active_count);if(FAILED(hr))return hr;
        phase=kPhaseReply;
        if(wire.size()<sizeof(ReplyHeader)||std::memcmp(wire.data(),"CSRR",4)||get32(wire.data()+4)!=kVersion||
           std::memcmp(wire.data()+16,nonce.data(),nonce.size()))return kInvalidData;
        const auto status=get32(wire.data()+8),len=get32(wire.data()+12);
        if(len>kMaxPng||wire.size()!=sizeof(ReplyHeader)+len)return kInvalidData;
        phase=kPhaseWorkerStatus;
        if(status!=0)return len==0&&FAILED(static_cast<HRESULT>(status))?static_cast<HRESULT>(status):kInvalidData;
        if(!len)return kInvalidData;
        phase=kPhasePng;
        std::vector<BYTE> png(wire.begin()+sizeof(ReplyHeader),wire.end());
        if(!png_header_and_end(png,edge))return kInvalidData;
        phase=kPhaseStageAfter;
        FileIdentity after{};
        if(FAILED(file_identity(stage_lease.get(),after))||!same(after,expected))return kInvalidData;
        untrusted_png=std::move(png);phase=kPhaseDone;
        return S_OK;
    }catch(const std::bad_alloc&){untrusted_png.clear();return E_OUTOFMEMORY;}
     catch(...){untrusted_png.clear();return E_UNEXPECTED;}
}
} // namespace cloudsync_resident_worker_candidate

#ifdef CLOUDSYNC_RESIDENT_CHILD_MAIN
int wmain(int argc,wchar_t** argv){
    using namespace cloudsync_resident_worker_candidate;
    HANDLE req=nullptr,rep=nullptr,stage=nullptr;
    if(argc!=5||std::wstring_view(argv[1])!=L"--resident-worker"||
       !parse_handle(argv[2],req)||!parse_handle(argv[3],rep)||!parse_handle(argv[4],stage))return 1;
    return worker_main(req,rep,stage);
}
#endif

// Parent-only static ABI. Rust owns the output buffer and passes an already
// verified immutable executable handle and readonly private stage handle.
// No path, config, SID string, or caller-selected executable is accepted from
// the preview request. Owner-issued deployment proof remains required.
// Exact FILE_ID_INFO bytes and length are taken from the Rust verified leases.
#ifndef CLOUDSYNC_RESIDENT_CHILD_MAIN
extern "C" HRESULT cs_resident_worker_render_v4(
    HANDLE exe, HANDLE stage, const BYTE* exe_id24, std::uint64_t exe_len,
    const BYTE* stage_id24, std::uint64_t stage_len,
    const BYTE* sid_bytes, std::uint32_t sid_len,
    std::uint32_t kind,std::uint32_t edge,std::uint32_t deadline_ms,
    std::uint64_t memory_limit,std::uint64_t source_budget,std::uint64_t decoded_budget,
    BYTE* output,std::uint32_t output_cap,std::uint32_t* output_len,std::uint32_t* cleanup,std::uint32_t* phase,std::uint32_t* child_state,std::uint32_t* collect_subphase,std::uint32_t* exit_known,std::uint32_t* exit_code,std::uint32_t* wire_bytes,std::uint32_t* job_api_error,std::uint32_t* job_active_known,std::uint32_t* job_active_count) noexcept {
    using namespace cloudsync_resident_worker_candidate;
    if(!output_len||!cleanup||!phase||!child_state||!collect_subphase||!exit_known||!exit_code||!wire_bytes||!job_api_error||!job_active_known||!job_active_count)return E_POINTER;
    *output_len=0;*cleanup=1;*phase=kPhaseAbi;*child_state=0;
    *collect_subphase=0;*exit_known=0;*exit_code=0;*wire_bytes=0;*job_api_error=0;*job_active_known=0;*job_active_count=0;
    if(!exe_id24||!stage_id24||!sid_bytes||!output||output_cap!=kMaxPng||
       sid_len<8||sid_len>SECURITY_MAX_SID_SIZE||memory_limit>SIZE_MAX)return E_INVALIDARG;
    // Trusted Rust passes exact SID bytes; validate structure before IsValidSid.
    const auto sid_count=sid_bytes[1];
    if(sid_count>SID_MAX_SUB_AUTHORITIES||sid_len!=8u+4u*sid_count)return E_INVALIDARG;
    alignas(SID) BYTE sid[SECURITY_MAX_SID_SIZE]{};
    std::memcpy(sid,sid_bytes,sid_len);
    if(!IsValidSid(sid)||GetLengthSid(sid)!=sid_len)return E_INVALIDARG;
    auto unpack=[](const BYTE* id,std::uint64_t length){
        FileIdentity f{};f.id.VolumeSerialNumber=get64(id);
        std::memcpy(f.id.FileId.Identifier,id+8,16);f.length=length;return f;
    };
    OwnerApprovedWorker approved{exe,unpack(exe_id24,exe_len),sid,deadline_ms,
        static_cast<SIZE_T>(memory_limit),source_budget,decoded_budget};
    std::vector<BYTE> untrusted;
    bool cleaned=true;
    const auto hr=run_supervised_candidate(approved,stage,unpack(stage_id24,stage_len),kind,edge,untrusted,cleaned,*phase,*child_state,*collect_subphase,*exit_known,*exit_code,*wire_bytes,*job_api_error,*job_active_known,*job_active_count);
    *cleanup=cleaned?1u:0u;
    if(FAILED(hr)||!cleaned||untrusted.empty()||untrusted.size()>output_cap)return FAILED(hr)?hr:kInvalidData;
    std::memcpy(output,untrusted.data(),untrusted.size());
    *output_len=static_cast<std::uint32_t>(untrusted.size());
    return S_OK;
}
#endif
