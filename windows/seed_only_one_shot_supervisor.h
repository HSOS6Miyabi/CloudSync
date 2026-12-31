#pragma once
// Detached Windows one-shot supervisor, no default GUI activation.
// Only the future trusted normal app admission supplies these fields/handle
// and the normal dedicated child environment. No raw output is captured.
#include <windows.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
#include <utility>
#include <optional>
#include <algorithm>
#include <array>
#include <map>
#include <limits>
#include <cstdint>
#include "wps_future_mapping_v3.h"

namespace seed_only_one_shot {
class owned_handle{
    HANDLE h_=nullptr;
public:
    explicit owned_handle(HANDLE h=nullptr) noexcept:h_(h){}
    owned_handle(owned_handle const&)=delete;
    owned_handle& operator=(owned_handle const&)=delete;
    owned_handle(owned_handle&& other) noexcept:h_(std::exchange(other.h_,nullptr)){}
    owned_handle& operator=(owned_handle&& other) noexcept{
        if(this!=&other){reset();h_=std::exchange(other.h_,nullptr);}return *this;
    }
    ~owned_handle(){reset();}
    explicit operator bool() const noexcept{return h_&&h_!=INVALID_HANDLE_VALUE;}
    HANDLE get() const noexcept{return h_;}
    void reset() noexcept{if(*this)CloseHandle(h_);h_=nullptr;}
};
class environment_wiper{
    std::vector<wchar_t>& value_;
public:
    explicit environment_wiper(std::vector<wchar_t>& value) noexcept:value_(value){}
    ~environment_wiper(){wipe();}
    void wipe() noexcept{if(!value_.empty()){SecureZeroMemory(value_.data(),value_.size()*sizeof(wchar_t));value_.clear();}}
};
enum class Action{MetadataOnly,SyncOnce,RecoveryObserve,RecoveryGet};
struct ValidatedLaunch{
    // The caller owns the existing retained immutable CLI SHA/x64 witness
    // handle and validated dedicated workspace/config. This struct is not
    // itself authority, and must not be exposed to arbitrary input.
    std::filesystem::path cli,root,state,storage;
    HANDLE retained_cli_handle=nullptr;
    Action action=Action::MetadataOnly;
    std::string approved_file;
    std::optional<std::int64_t> remote_id,remote_version;
    std::optional<std::string> prior_scope_digest;
    std::vector<std::string> storage_authorities; // immutable owner-approved list, never user text
    bool provider_signed_storage=false; // explicit owner test policy, never inferred from a URL
    std::filesystem::path recovery_snapshot,recovery_output;
    std::string recovery_snapshot_sha256,recovery_sha256,recovery_sha1,recovery_blake3;
    std::uint64_t recovery_bytes=0;
};
struct PreflightProof{bool remote_scope_matched=false;int remote_count=0,expected_count=0;bool host_qualified=false,actual_sync=false;std::string scope_digest;std::wstring local_component;std::vector<std::string> approved_authorities;bool provider_signed_storage=false;};
struct DownloadProof{int http_status=0;std::uint64_t bytes=0;std::string blake3;};
struct SyncProof{int remote_count=0;std::int64_t file_id=0,version=0;std::string name,scope_digest,operation,local_blake3;std::uint64_t local_bytes=0;std::optional<DownloadProof> download;};
struct StorageAuthorityProof{std::string host,purpose;int port=0;bool approved=false,storage_request=false;};
struct RecoveryCandidate{std::int64_t file_id=0,version=0;std::string digest;bool operator==(RecoveryCandidate const&) const=default;};
struct RecoveryLocal{std::uint64_t bytes=0;std::string sha256,blake3;int http_status=0;};
struct RecoveryProof{std::string state,count;std::optional<RecoveryCandidate> candidate;std::optional<RecoveryLocal> local;};
enum class Outcome{
    refused_before_start,launch_failed,normal_exit_zero,normal_exit_nonzero,
    resume_failed,wait_failed,deadline,descendant_cleanup,invalid_output,cleanup_unknown,storage_authority_required
};
struct Result{
    Outcome outcome=Outcome::refused_before_start;
    bool process_created=false,started=false,job_assigned=false;
    bool direct_exit_confirmed=false,job_zero_confirmed=false,cleanup_confirmed=false;
    bool containment_termination_requested=false;
    std::optional<DWORD> exit_code,child_pid;
    std::optional<ULONGLONG> child_creation_filetime;
    std::optional<PreflightProof> preflight;
    std::optional<SyncProof> sync;
    std::optional<StorageAuthorityProof> storage_authority;
    std::optional<RecoveryProof> recovery;
    bool recovery_unverified=false;
    DWORD error_code=0;
    // Caller must retain these on uncertainty and refuse additional launch.
    // Closing the Job is kill-on-close, not proof that cleanup completed.
    owned_handle unresolved_job,unresolved_child;
};
inline bool valid_path(std::filesystem::path const& path){
    auto const& s=path.native();
    auto drive=path.root_name().native();
    const bool ordinary_drive=drive.size()==2&&drive[1]==L':'&&
        ((drive[0]>=L'A'&&drive[0]<=L'Z')||(drive[0]>=L'a'&&drive[0]<=L'z'));
    return ordinary_drive&&path.is_absolute()&&path.lexically_normal()==path&&!s.empty()&&s.size()<=32760&&
        s.find(L'\0')==std::wstring::npos&&s.find(L'"')==std::wstring::npos&&s.find(L':',2)==std::wstring::npos;
}
inline std::wstring quote_arg(std::wstring_view value){
    std::wstring out=L"\"";size_t slashes=0;
    for(wchar_t c:value){
        if(c==L'\\'){++slashes;continue;}
        if(c==L'"'){out.append(slashes*2+1,L'\\');out.push_back(c);}
        else{out.append(slashes,L'\\');out.push_back(c);}
        slashes=0;
    }
    out.append(slashes*2,L'\\');out.push_back(L'"');return out;
}
inline bool valid_file(std::string_view name){
    auto alnum=[](char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9');};
    if(name.empty()||name.size()>128||!alnum(name.front()))return false;
    for(char c:name)if(!alnum(c)&&c!='.'&&c!='_'&&c!='-')return false;
    return name!="."&&name!=".."&&name.back()!='.';
}
inline bool valid_scope_digest(std::string_view value){
    if(value.size()!=64)return false;
    for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
    return true;
}
inline bool valid_storage_authority(std::string_view host){
    if(host.empty()||host.size()>253||host.find('.')==std::string_view::npos)return false;
    auto alnum=[](char c){return (c>='a'&&c<='z')||(c>='0'&&c<='9');};
    // Reject numeric final labels (including IPv4 and alternate numeric address syntax).
    size_t start=0;
    for(;;){
        size_t dot=host.find('.',start);
        auto label=host.substr(start,dot==std::string_view::npos?dot:dot-start);
        if(label.empty()||label.size()>63||!alnum(label.front())||!alnum(label.back()))return false;
        for(char c:label)if(!alnum(c)&&c!='-')return false;
        if(dot==std::string_view::npos){
            bool any_letter=false;for(char c:label)if(c>='a'&&c<='z')any_letter=true;
            return any_letter;
        }
        start=dot+1;
    }
}
inline bool valid_authorities(std::vector<std::string> const& hosts){
    if(hosts.size()>4)return false;
    for(size_t i=0;i<hosts.size();++i)
        if(!valid_storage_authority(hosts[i])||(i&&hosts[i-1]>=hosts[i]))return false;
    return true;
}
inline bool recovery_action(Action a){return a==Action::RecoveryObserve||a==Action::RecoveryGet;}
inline bool recovery_hex(std::string_view value,size_t length){
    if(value.size()!=length)return false;
    for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
    return true;
}
inline std::optional<std::wstring> fixed_recovery_command(ValidatedLaunch const& spec){
    if(!recovery_action(spec.action)||!valid_path(spec.cli)||spec.cli.filename().native()!=L"cloudsync.exe"||
       !valid_path(spec.root)||!valid_path(spec.state)||!valid_path(spec.storage)||
       !valid_path(spec.recovery_snapshot)||!valid_file(spec.approved_file)||
       spec.root==spec.state||spec.recovery_snapshot==spec.storage||
       !recovery_hex(spec.recovery_snapshot_sha256,64)||!recovery_hex(spec.recovery_sha256,64)||
       !recovery_hex(spec.recovery_sha1,40)||!recovery_hex(spec.recovery_blake3,64)||
       !spec.recovery_bytes||spec.recovery_bytes>=20ULL*1024*1024||
       !spec.storage_authorities.empty()||spec.provider_signed_storage)return {};
    auto widen=[](std::string const& s){return std::wstring(s.begin(),s.end());};
    std::wstring command=quote_arg(spec.cli.native())+L" wps-seed-only-reconcile --root "+quote_arg(spec.root.native())+
        L" --state "+quote_arg(spec.state.native())+L" --storage "+quote_arg(spec.storage.native())+
        L" --snapshot "+quote_arg(spec.recovery_snapshot.native())+
        L" --snapshot-sha256 "+quote_arg(widen(spec.recovery_snapshot_sha256))+
        L" --name "+quote_arg(widen(spec.approved_file))+L" --bytes "+std::to_wstring(spec.recovery_bytes)+
        L" --sha256 "+quote_arg(widen(spec.recovery_sha256))+L" --sha1 "+quote_arg(widen(spec.recovery_sha1))+
        L" --blake3 "+quote_arg(widen(spec.recovery_blake3));
    if(spec.action==Action::RecoveryObserve){
        if(spec.remote_id||spec.remote_version||spec.prior_scope_digest||!spec.recovery_output.empty())return {};
    }else{
        if(!spec.remote_id||!spec.remote_version||*spec.remote_id<=0||*spec.remote_version<=0||
           !spec.prior_scope_digest||!valid_scope_digest(*spec.prior_scope_digest)||!valid_path(spec.recovery_output)||
           spec.recovery_output==spec.recovery_snapshot||spec.recovery_output==spec.storage)return {};
        command+=L" --remote-id "+std::to_wstring(*spec.remote_id)+L" --remote-version "+std::to_wstring(*spec.remote_version)+
            L" --scope-digest "+quote_arg(widen(*spec.prior_scope_digest))+L" --output "+quote_arg(spec.recovery_output.native());
    }
    if(command.size()>=32767)return {};return command;
}
inline std::optional<std::wstring> fixed_command(ValidatedLaunch const& spec){
    if(recovery_action(spec.action))return fixed_recovery_command(spec);
    if(!valid_path(spec.cli)||!valid_path(spec.root)||!valid_path(spec.state)||
       !valid_path(spec.storage)||spec.cli.filename().native()!=L"cloudsync.exe"||!valid_file(spec.approved_file)||
       spec.remote_id.has_value()!=spec.remote_version.has_value()||
       (spec.remote_id&&(*spec.remote_id<=0||*spec.remote_version<=0))||!valid_authorities(spec.storage_authorities)||(spec.provider_signed_storage&&!spec.storage_authorities.empty()))return {};
    std::wstring name(spec.approved_file.begin(),spec.approved_file.end());
    std::wstring command=quote_arg(spec.cli.native())+L" wps --root "+quote_arg(spec.root.native())+
        L" --state "+quote_arg(spec.state.native())+L" --storage "+quote_arg(spec.storage.native())+
        L" --once --seed-only-ephemeral --seed-only-file "+quote_arg(name);
    if(spec.action==Action::MetadataOnly){
        if(spec.prior_scope_digest)return {};
        command+=L" --seed-only-metadata-only";
    }else if(spec.action==Action::SyncOnce){
        if(!spec.prior_scope_digest||!valid_scope_digest(*spec.prior_scope_digest)||(!spec.provider_signed_storage&&spec.storage_authorities.empty()))return {};
        auto const& digest=*spec.prior_scope_digest;
        command+=L" --seed-only-scope-digest "+quote_arg(std::wstring(digest.begin(),digest.end()));
    }else return {};
    if(spec.remote_id)command+=L" --seed-only-remote-id "+std::to_wstring(*spec.remote_id)+
        L" --seed-only-remote-version "+std::to_wstring(*spec.remote_version);
    if(spec.provider_signed_storage)command+=L" --seed-only-provider-signed-storage";
    for(auto const& host:spec.storage_authorities)
        command+=L" --seed-only-storage-authority "+quote_arg(std::wstring(host.begin(),host.end()));
    if(command.size()>=32767)return {};
    return command;
}
inline bool ordinary_identity(HANDLE file,BY_HANDLE_FILE_INFORMATION& id) noexcept{
    return file&&file!=INVALID_HANDLE_VALUE&&GetFileInformationByHandle(file,&id)&&
        !(id.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))&&
        id.nNumberOfLinks==1&&id.dwVolumeSerialNumber!=0&&(id.nFileIndexHigh||id.nFileIndexLow);
}
inline bool same_identity(BY_HANDLE_FILE_INFORMATION const& a,BY_HANDLE_FILE_INFORMATION const& b) noexcept{
    return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&
        a.nFileIndexLow==b.nFileIndexLow&&a.nFileSizeHigh==b.nFileSizeHigh&&a.nFileSizeLow==b.nFileSizeLow;
}
// Pin every CLI ancestor by exact ordinary directory name and no-delete
// sharing before opening the image. The trusted admission still owns artifact
// digest, workspace/config and ordinary scope verification.
inline std::optional<std::vector<owned_handle>> pin_cli_ancestors(std::filesystem::path const& cli){
    auto root=cli.root_path();
    if(GetDriveTypeW(root.c_str())!=DRIVE_FIXED)return {};
    wchar_t fs_name[64]{};
    if(!GetVolumeInformationW(root.c_str(),nullptr,0,nullptr,nullptr,nullptr,fs_name,64)||
        _wcsicmp(fs_name,L"NTFS")!=0)return {};
    std::vector<std::filesystem::path> ancestors;
    auto current=cli.parent_path();
    while(!current.empty()){
        ancestors.push_back(current);
        if(ancestors.size()>64)return {};
        auto next=current.parent_path();if(next==current)break;current=std::move(next);
    }
    if(ancestors.empty()||ancestors.back()!=root)return {};
    std::reverse(ancestors.begin(),ancestors.end());
    std::vector<owned_handle> leases;
    for(auto const& path:ancestors){
        owned_handle handle(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        BY_HANDLE_FILE_INFORMATION id{};
        if(!handle||!GetFileInformationByHandle(handle.get(),&id)||
           !(id.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(id.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
           id.dwVolumeSerialNumber==0||!(id.nFileIndexHigh||id.nFileIndexLow))return {};
        leases.push_back(std::move(handle));
    }
    return leases;
}
inline std::optional<DWORD> active_processes(HANDLE job) noexcept{
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
    if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&info,sizeof info,nullptr))return {};
    return info.ActiveProcesses;
}
inline void confirm_exit(Result& result,HANDLE child,HANDLE job) noexcept{
    if(WaitForSingleObject(child,0)==WAIT_OBJECT_0){
        result.direct_exit_confirmed=true;
        DWORD code=0;if(GetExitCodeProcess(child,&code))result.exit_code=code;
    }
    auto active=active_processes(job);
    result.job_zero_confirmed=active&&*active==0;
    result.cleanup_confirmed=result.direct_exit_confirmed&&result.job_zero_confirmed;
}
inline void bounded_cleanup(Result& result,owned_handle& child,owned_handle& job) noexcept{
    confirm_exit(result,child.get(),job.get());
    if(result.cleanup_confirmed)return;
    result.containment_termination_requested=true;
    // Exact owned handles only: no process enumeration, name-based kill or retry.
    if(result.job_assigned){(void)TerminateJobObject(job.get(),ERROR_CANCELLED);}
    else if(!result.direct_exit_confirmed){(void)TerminateProcess(child.get(),ERROR_CANCELLED);}
    ULONGLONG until=GetTickCount64()+5000;
    do{
        confirm_exit(result,child.get(),job.get());
        if(result.cleanup_confirmed)return;
        auto now=GetTickCount64();if(now>=until)break;
        DWORD wait=static_cast<DWORD>(until-now);if(wait>50)wait=50;
        if(result.direct_exit_confirmed)Sleep(wait);
        else (void)WaitForSingleObject(child.get(),wait);
    }while(GetTickCount64()<until);
    confirm_exit(result,child.get(),job.get());
    if(!result.cleanup_confirmed){
        result.outcome=Outcome::cleanup_unknown;
        result.unresolved_job=std::move(job);result.unresolved_child=std::move(child);
    }
}
class attribute_list{
    std::vector<unsigned char> storage_;
    LPPROC_THREAD_ATTRIBUTE_LIST list_=nullptr;
public:
    ~attribute_list(){if(list_)DeleteProcThreadAttributeList(list_);}
    bool initialize(std::array<HANDLE,2>& handles){
        SIZE_T bytes=0;
        (void)InitializeProcThreadAttributeList(nullptr,1,0,&bytes);
        if(bytes==0||bytes>1024*1024)return false;
        storage_.resize(bytes);
        auto candidate=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
        if(!InitializeProcThreadAttributeList(candidate,1,0,&bytes))return false;
        list_=candidate;
        return !!UpdateProcThreadAttribute(list_,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.data(),sizeof(HANDLE)*handles.size(),nullptr,nullptr);
    }
    LPPROC_THREAD_ATTRIBUTE_LIST get() const noexcept{return list_;}
};
// Only parse the exact bounded closed status records below. All other stdout
// bytes are discarded in memory; stderr goes to NUL. Never expose raw lines.
// The caller must separately prove actual data operations on its own fixture.
struct tiny_token{std::string_view value;bool quoted=false;};
inline std::optional<std::map<std::string_view,tiny_token>> parse_tiny_object(std::string_view s,bool allow_object=true){
    size_t i=0;auto ws=[&]{while(i<s.size()&&(s[i]==' '||s[i]=='\t'))++i;};
    auto ch=[&](char c){ws();if(i>=s.size()||s[i]!=c)return false;++i;return true;};
    auto token=[&]()->std::optional<tiny_token>{
        ws();if(i>=s.size())return {};
        size_t start=i;
        if(s[i]=='"'){
            ++i;start=i;
            while(i<s.size()&&s[i]!='"'){
                unsigned char c=static_cast<unsigned char>(s[i]);
                if(c<0x20||c>=0x7f||c=='\\')return {};
                ++i;
            }
            if(i==s.size()||i-start>253)return {};
            auto value=s.substr(start,i-start);++i;return tiny_token{value,true};
        }
        if(s[i]=='{'){
            if(!allow_object)return {};
            bool quoted=false;
            do{
                if(++i==s.size()||i-start>512)return {};
                char c=s[i];
                if(c=='\\'||(static_cast<unsigned char>(c)<0x20&&c!='\t'))return {};
                if(c=='"')quoted=!quoted;
                else if(!quoted&&c=='{')return {};
                else if(!quoted&&c=='}'){++i;return tiny_token{s.substr(start,i-start),false};}
            }while(true);
        }
        while(i<s.size()&&s[i]!=','&&s[i]!='}'&&s[i]!=' '&&s[i]!='\t')++i;
        if(i==start||i-start>20)return {};
        return tiny_token{s.substr(start,i-start),false};
    };
    if(!ch('{'))return {};
    std::map<std::string_view,tiny_token> result;
    for(unsigned n=0;n<9;++n){
        ws();if(i>=s.size()||s[i]!='"')return {};
        auto key=token();if(!key||!key->quoted||!ch(':'))return {};
        auto value=token();if(!value||!result.emplace(key->value,*value).second)return {};
        ws();if(i<s.size()&&s[i]=='}'){++i;ws();if(i==s.size())return result;return {};}
        if(!ch(','))return {};
    }
    return {};
}
inline std::optional<std::int64_t> raw_integer(tiny_token const& token){
    auto s=token.value;
    if(token.quoted||s.empty()||(s.size()>1&&s[0]=='0'))return {};
    std::int64_t value=0;
    for(size_t i=0;i<s.size();++i){
        if(s[i]<'0'||s[i]>'9')return {};
        int digit=s[i]-'0';
        if(value>(std::numeric_limits<std::int64_t>::max)()/10||
            (value==(std::numeric_limits<std::int64_t>::max)()/10&&digit>(std::numeric_limits<std::int64_t>::max)()%10))return {};
        value=value*10+digit;
    }
    return value;
}
inline std::optional<std::uint64_t> raw_unsigned(tiny_token const& token){
    auto s=token.value;
    if(token.quoted||s.empty()||(s.size()>1&&s[0]=='0'))return {};
    std::uint64_t value=0;
    for(char c:s){
        if(c<'0'||c>'9')return {};
        auto digit=static_cast<unsigned>(c-'0');
        if(value>((std::numeric_limits<std::uint64_t>::max)()-digit)/10)return {};
        value=value*10+digit;
    }
    return value;
}
inline std::optional<RecoveryProof> parse_recovery(std::string_view line,ValidatedLaunch const& spec){
 if(!recovery_action(spec.action))return {};
 std::optional<RecoveryCandidate> expected_candidate;
 if(spec.action==Action::RecoveryGet){
   if(!spec.remote_id||!spec.remote_version||!spec.prior_scope_digest)return {};
   expected_candidate=RecoveryCandidate{*spec.remote_id,*spec.remote_version,*spec.prior_scope_digest};
 }
 constexpr std::string_view prefix="WPS SEED ONLY RECOVERY ";if(!line.starts_with(prefix))return {};
 auto fields=parse_tiny_object(line.substr(prefix.size()));if(!fields)return {};
 auto field=[&](char const* key)->std::optional<tiny_token>{auto i=fields->find(key);if(i==fields->end())return {};return i->second;};
 auto raw=[&](char const* key,std::string_view value){auto f=field(key);return f&&!f->quoted&&f->value==value;};
 auto state=field("state"),count=field("remote_count"),candidate=field("candidate");
 if(!state||!state->quoted||!count||!count->quoted||!candidate||candidate->quoted||!raw("pending_preserved","true")||!raw("business_mutation_requested","false"))return {};
 if(count->value!="0"&&count->value!="1"&&count->value!="other"&&count->value!="unknown")return {};
 RecoveryProof proof{std::string(state->value),std::string(count->value)};
 if(candidate->value!="null"){
   auto nested=parse_tiny_object(candidate->value,false);if(!nested||nested->size()!=3)return {};
   auto id=nested->find("file_id"),version=nested->find("version"),digest=nested->find("scope_digest");
   if(id==nested->end()||version==nested->end()||digest==nested->end()||!digest->second.quoted||!valid_scope_digest(digest->second.value))return {};
   auto i=raw_integer(id->second),v=raw_integer(version->second);if(!i||!v||*i<=0||*v<=0)return {};proof.candidate=RecoveryCandidate{*i,*v,std::string(digest->second.value)};
 }
 if(spec.action==Action::RecoveryObserve){
   if(fields->size()!=5||expected_candidate)return {};
   if(proof.state=="remote-empty-observed")return proof.count=="0"&&!proof.candidate?std::optional<RecoveryProof>(std::move(proof)):std::nullopt;
   if(proof.state=="remote-unknown")return proof.count!="0"&&!proof.candidate?std::optional<RecoveryProof>(std::move(proof)):std::nullopt;
   if(proof.state=="remote-exact-candidate")return proof.count=="1"&&proof.candidate?std::optional<RecoveryProof>(std::move(proof)):std::nullopt;
   return {};
 }
 if(fields->size()!=9||proof.state!="recovered-observation-verified"||proof.count!="1"||!proof.candidate||!expected_candidate||*proof.candidate!=*expected_candidate||!spec.recovery_bytes||!valid_scope_digest(spec.recovery_sha256)||!valid_scope_digest(spec.recovery_blake3)||!raw("http_status","200"))return {};
 auto bytes=field("local_bytes"),sha=field("local_sha256"),blake=field("local_blake3");if(!bytes||!sha||!sha->quoted||!blake||!blake->quoted||sha->value!=spec.recovery_sha256||blake->value!=spec.recovery_blake3)return {};
 auto n=raw_unsigned(*bytes);if(!n||*n!=spec.recovery_bytes)return {};proof.local=RecoveryLocal{*n,std::string(sha->value),std::string(blake->value),200};return proof;
}
inline bool parse_status_line(ValidatedLaunch const& spec,std::string_view line,Result& result){
    constexpr std::string_view recovery_prefix="WPS SEED ONLY RECOVERY ";
    if(recovery_action(spec.action)){
        if(!line.starts_with(recovery_prefix))return !line.starts_with("WPS SEED ONLY ");
        if(result.recovery||result.recovery_unverified)return false;
        // The host's closed generic nonzero terminal is not a success receipt.
        // Allow it to exit naturally; require a nonzero exit later.
        auto failure=parse_tiny_object(line.substr(recovery_prefix.size()));
        if(failure&&failure->size()==5){
            auto is=[&](char const* key,std::string_view value,bool quoted){
                auto it=failure->find(key);return it!=failure->end()&&it->second.quoted==quoted&&it->second.value==value;
            };
            if(is("state","recovery-unverified",true)&&is("remote_count","unknown",true)&&is("candidate","null",false)&&
               is("pending_preserved","unverified",true)&&is("business_mutation_requested","false",false)){
                result.recovery_unverified=true;return true;
            }
        }
        result.recovery=parse_recovery(line,spec);
        return result.recovery.has_value();
    }
    if(line.starts_with(recovery_prefix))return false;
    constexpr std::string_view pre="WPS SEED ONLY PREFLIGHT ",sync="WPS SEED ONLY RESULT ",blocked="WPS SEED ONLY STORAGE AUTHORITY ";
    bool is_pre=line.starts_with(pre),is_sync=line.starts_with(sync),is_blocked=line.starts_with(blocked);
    if(!is_pre&&!is_sync&&!is_blocked)return true; // ignore and wipe all unrelated stdout
    if(result.preflight||result.sync||result.storage_authority)return false; // exactly one closed receipt
    if(bool(spec.remote_id)!=bool(spec.remote_version)||
       (spec.remote_id&&(*spec.remote_id<=0||*spec.remote_version<=0)))return false;
    if((spec.action==Action::MetadataOnly)!=is_pre||!valid_authorities(spec.storage_authorities)||(spec.provider_signed_storage&&!spec.storage_authorities.empty()))return false;
    if(spec.action==Action::SyncOnce&&!spec.provider_signed_storage&&spec.storage_authorities.empty())return false;
    auto values=parse_tiny_object(line.substr(is_pre?pre.size():(is_blocked?blocked.size():sync.size())));if(!values)return false;
    auto field=[&](char const* key)->std::optional<tiny_token>{auto it=values->find(key);if(it==values->end())return {};return it->second;};
    auto raw_is=[&](char const* key,std::string_view value){auto v=field(key);return v&&!v->quoted&&v->value==value;};
    auto quoted_is=[&](char const* key,std::string_view value){auto v=field(key);return v&&v->quoted&&v->value==value;};
    if(is_blocked){
        if(spec.provider_signed_storage)return false; // dynamic mode never treats arbitrary host discovery as approval
        auto host=field("host"),purpose=field("purpose");
        if(values->size()!=5||!host||!host->quoted||!valid_storage_authority(host->value)||
           std::any_of(spec.storage_authorities.begin(),spec.storage_authorities.end(),[&](auto const& approved){return approved==host->value;})||
           !purpose||!purpose->quoted||purpose->value!=(spec.remote_id?"download":"upload")||
           !raw_is("port","443")||!raw_is("approved","false")||!raw_is("storage_request","false"))return false;
        result.storage_authority=StorageAuthorityProof{std::string(host->value),std::string(purpose->value),443,false,false};
        return true;
    }
    auto digest=field("scope_digest");
    if(!digest||!digest->quoted||!valid_scope_digest(digest->value))return false;
    if(is_pre){
        if(values->size()!=7||!raw_is("remote_scope_matched","true")||!raw_is("host_qualified","false")||!raw_is("actual_sync","false"))return false;
        auto remote=field("remote_count"),expected=field("expected_count");
        if(!remote||!expected)return false;
        auto n=raw_integer(*remote),e=raw_integer(*expected);
        if(!n||!e||*n!=*e||*e!=(spec.remote_id?1:0))return false;
        auto encoded=field("local_component_b64");if(!encoded||!encoded->quoted)return false;
        auto component=wps_future_mapping_v3::local_component(encoded->value);if(!component)return false;
        result.preflight=PreflightProof{true,static_cast<int>(*n),static_cast<int>(*e),false,false,std::string(digest->value),std::move(*component),spec.storage_authorities,spec.provider_signed_storage};return true;
    }
    if(values->size()!=9||!raw_is("remote_count","1")||!quoted_is("name",spec.approved_file)||
        !spec.prior_scope_digest||digest->value!=*spec.prior_scope_digest)return false;
    auto id=field("file_id"),version=field("version");if(!id||!version)return false;
    auto i=raw_integer(*id),v=raw_integer(*version);
    if(!i||!v||*i<=0||*v<=0||(spec.remote_id&&(*i!=*spec.remote_id||*v!=*spec.remote_version)))return false;
    auto bytes=field("local_bytes"),hash=field("local_blake3"),download=field("download");
    if(!bytes||!hash||!download||!hash->quoted||!valid_scope_digest(hash->value)||download->quoted)return false;
    auto length=raw_unsigned(*bytes);if(!length)return false;
    SyncProof proof;proof.remote_count=1;proof.file_id=*i;proof.version=*v;
    proof.name=spec.approved_file;proof.scope_digest=std::string(digest->value);
    proof.local_bytes=*length;proof.local_blake3=std::string(hash->value);
    if(!spec.remote_id){
        if(!quoted_is("operation","upload")||download->value!="null")return false;
        proof.operation="upload";
    }else{
        if(!quoted_is("operation","download"))return false;
        auto nested=parse_tiny_object(download->value,false);
        if(!nested||nested->size()!=3)return false;
        auto status=nested->find("http_status"),size=nested->find("bytes"),blake=nested->find("blake3");
        if(status==nested->end()||size==nested->end()||blake==nested->end()||
           status->second.quoted||status->second.value!="200"||!blake->second.quoted||
           blake->second.value!=hash->value)return false;
        auto downloaded=raw_unsigned(size->second);if(!downloaded||*downloaded!=*length)return false;
        proof.operation="download";
        proof.download=DownloadProof{200,*downloaded,std::string(blake->second.value)};
    }
    result.sync=std::move(proof);return true;
}
class stdout_status_reader{
    std::array<char,4096> line_{};size_t used_=0,total_=0;
public:
    bool eof=false;
    ~stdout_status_reader(){SecureZeroMemory(line_.data(),line_.size());}
    bool drain(HANDLE reader,ValidatedLaunch const& spec,Result& result){
        std::array<char,1024> chunk{};
        struct clear_chunk{std::array<char,1024>& v;~clear_chunk(){SecureZeroMemory(v.data(),v.size());}} wipe{chunk};
        for(;;){
            DWORD available=0;
            if(!PeekNamedPipe(reader,nullptr,0,nullptr,&available,nullptr)){
                if(GetLastError()==ERROR_BROKEN_PIPE){eof=true;return used_==0;}return false;
            }
            if(!available)return true;
            DWORD want=available>chunk.size()?static_cast<DWORD>(chunk.size()):available,n=0;
            if(!ReadFile(reader,chunk.data(),want,&n,nullptr)||n==0||n>want)return false;
            total_+=n;if(total_>65536)return false;
            for(DWORD i=0;i<n;++i){
                char c=chunk[i];
                if(c=='\n'){
                    size_t end=used_;if(end&&line_[end-1]=='\r')--end;
                    bool ok=parse_status_line(spec,std::string_view(line_.data(),end),result);
                    SecureZeroMemory(line_.data(),line_.size());used_=0;if(!ok)return false;
                }else{
                    if(used_==line_.size())return false;line_[used_++]=c;
                }
            }
        }
    }
};
inline Result run(ValidatedLaunch const& spec,std::vector<wchar_t>&& moved_environment,DWORD timeout_ms){
    auto environment=std::move(moved_environment);
    environment_wiper wipe(environment);
    Result result;
    if(timeout_ms==0||timeout_ms>300000||environment.size()<2||
       environment.size()>131072||environment[environment.size()-1]!=0||
       environment[environment.size()-2]!=0)return result;
    auto command=fixed_command(spec);if(!command)return result;
    auto cli_ancestors=pin_cli_ancestors(spec.cli);if(!cli_ancestors)return result;
    BY_HANDLE_FILE_INFORMATION approved{},opened{};
    if(!ordinary_identity(spec.retained_cli_handle,approved))return result;
    // Hold exact current file no-write/no-delete throughout CreateProcess.
    owned_handle immutable(CreateFileW(spec.cli.c_str(),GENERIC_READ,FILE_SHARE_READ,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!immutable||!ordinary_identity(immutable.get(),opened)||!same_identity(approved,opened))return result;
    owned_handle job(CreateJobObjectW(nullptr,nullptr));
    if(!job){result.error_code=GetLastError();return result;}
    // Dedicated one-shot only: bound committed virtual memory of the child
    // and the entire owned job before CreateProcess; not a global/RSS limit.
    constexpr SIZE_T commit_cap=SIZE_T{512}*1024*1024;
    constexpr DWORD exact_flags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|
        JOB_OBJECT_LIMIT_PROCESS_MEMORY|JOB_OBJECT_LIMIT_JOB_MEMORY;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
    limit.BasicLimitInformation.LimitFlags=exact_flags;
    limit.ProcessMemoryLimit=commit_cap;
    limit.JobMemoryLimit=commit_cap;
    if(!SetInformationJobObject(job.get(),JobObjectExtendedLimitInformation,&limit,sizeof limit)){
        result.error_code=GetLastError();return result;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION observed{};
    if(!QueryInformationJobObject(job.get(),JobObjectExtendedLimitInformation,&observed,sizeof observed,nullptr)){
        result.error_code=GetLastError();return result;
    }
    if(observed.BasicLimitInformation.LimitFlags!=exact_flags||
       observed.ProcessMemoryLimit!=commit_cap||observed.JobMemoryLimit!=commit_cap){
        result.error_code=ERROR_INVALID_STATE;return result;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    owned_handle sink(CreateFileW(L"NUL",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,
        &sa,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
    if(!sink){result.error_code=GetLastError();return result;}
    HANDLE raw_reader=nullptr,raw_writer=nullptr;
    if(!CreatePipe(&raw_reader,&raw_writer,&sa,4096)){result.error_code=GetLastError();return result;}
    owned_handle reader(raw_reader),writer(raw_writer);
    if(!SetHandleInformation(reader.get(),HANDLE_FLAG_INHERIT,0)){result.error_code=GetLastError();return result;}
    std::array<HANDLE,2> inherit{sink.get(),writer.get()};
    attribute_list attributes;
    if(!attributes.initialize(inherit)){result.error_code=GetLastError();return result;}
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);
    si.StartupInfo.dwFlags=STARTF_USESTDHANDLES | STARTF_FORCEOFFFEEDBACK;
    si.StartupInfo.hStdInput=si.StartupInfo.hStdError=sink.get();
    si.StartupInfo.hStdOutput=writer.get();
    si.lpAttributeList=attributes.get();
    PROCESS_INFORMATION pi{};auto cwd=spec.cli.parent_path();
    BOOL ok=CreateProcessW(spec.cli.c_str(),command->data(),nullptr,nullptr,TRUE,
        CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
        environment.data(),cwd.c_str(),&si.StartupInfo,&pi);
    DWORD start_error=ok?0:GetLastError();wipe.wipe();writer.reset();
    if(!ok){result.outcome=Outcome::launch_failed;result.error_code=start_error;return result;}
    result.process_created=true;
    owned_handle child(pi.hProcess),thread(pi.hThread);
    if(!AssignProcessToJobObject(job.get(),child.get())){
        result.outcome=Outcome::launch_failed;result.error_code=GetLastError();
        bounded_cleanup(result,child,job);return result;
    }
    result.job_assigned=true;
    BOOL member=FALSE;
    if(!IsProcessInJob(child.get(),job.get(),&member)||!member){
        result.outcome=Outcome::launch_failed;result.error_code=GetLastError();
        bounded_cleanup(result,child,job);return result;
    }
    FILETIME created{},exited{},kernel{},user{};
    if(!pi.dwProcessId||!GetProcessTimes(child.get(),&created,&exited,&kernel,&user)){
        result.outcome=Outcome::launch_failed;result.error_code=GetLastError();
        bounded_cleanup(result,child,job);return result;
    }
    ULONGLONG filetime=(static_cast<ULONGLONG>(created.dwHighDateTime)<<32)|created.dwLowDateTime;
    if(!filetime){result.outcome=Outcome::launch_failed;bounded_cleanup(result,child,job);return result;}
    result.child_pid=pi.dwProcessId;result.child_creation_filetime=filetime;
    DWORD prior_suspend=ResumeThread(thread.get());
    if(prior_suspend!=1){
        result.outcome=Outcome::resume_failed;result.error_code=prior_suspend==static_cast<DWORD>(-1)?GetLastError():ERROR_INVALID_STATE;
        bounded_cleanup(result,child,job);return result;
    }
    result.started=true;thread.reset();
    stdout_status_reader output;
    const auto deadline=GetTickCount64()+timeout_ms;
    while(true){
        bool drained=false;
        try{drained=output.drain(reader.get(),spec,result);}catch(...){drained=false;}
        if(!drained){
            result.preflight.reset();result.sync.reset();result.recovery.reset();result.recovery_unverified=false;result.storage_authority.reset();
            result.outcome=Outcome::invalid_output;bounded_cleanup(result,child,job);return result;
        }
        confirm_exit(result,child.get(),job.get());
        if(result.cleanup_confirmed&&output.eof)break;
        auto now=GetTickCount64();if(now>=deadline){
            result.preflight.reset();result.sync.reset();result.recovery.reset();result.recovery_unverified=false;result.storage_authority.reset();
            result.outcome=Outcome::deadline;bounded_cleanup(result,child,job);return result;
        }
        DWORD wait=static_cast<DWORD>(deadline-now);if(wait>20)wait=20;
        if(result.direct_exit_confirmed)Sleep(wait);
        else{
            auto status=WaitForSingleObject(child.get(),wait);
            if(status!=WAIT_TIMEOUT&&status!=WAIT_OBJECT_0){
                result.preflight.reset();result.sync.reset();result.recovery.reset();result.recovery_unverified=false;result.storage_authority.reset();
                result.outcome=Outcome::wait_failed;result.error_code=GetLastError();
                bounded_cleanup(result,child,job);return result;
            }
        }
    }
    if(!result.exit_code){result.preflight.reset();result.sync.reset();result.recovery.reset();result.recovery_unverified=false;result.storage_authority.reset();result.outcome=Outcome::wait_failed;return result;}
    if(*result.exit_code!=0){
        result.preflight.reset();result.sync.reset();result.recovery.reset();
        result.outcome=result.storage_authority?Outcome::storage_authority_required:Outcome::normal_exit_nonzero;
        return result;
    }
    if(result.storage_authority||result.recovery_unverified){result.storage_authority.reset();result.recovery_unverified=false;result.outcome=Outcome::invalid_output;return result;}
    if((spec.action==Action::MetadataOnly&&!result.preflight)||(spec.action==Action::SyncOnce&&!result.sync)||(recovery_action(spec.action)&&!result.recovery)){
        result.outcome=Outcome::invalid_output;return result;
    }
    result.outcome=Outcome::normal_exit_zero;
    return result;
}
}
