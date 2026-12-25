#pragma once
// Own bound local index only; existing rule-file format remains UTF-8 text.
// Open/Cancel never create directories, lockfiles, temporary files or rules.
#include <windows.h>
#include <objbase.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <optional>
#include <vector>
#include <stdexcept>
#include <cstring>
#include <utility>
namespace manual_exclusions_ui {
namespace fs=std::filesystem;
constexpr size_t max_bytes=1024*1024;
inline std::optional<std::wstring> bound_index_text(bool connected,std::wstring const& saved,
                                                    std::wstring const& typed,std::wstring const& active){
    if(connected)return active.empty()?std::nullopt:std::optional<std::wstring>{active};
    if(saved.empty()||typed!=saved)return std::nullopt;
    return saved;
}
struct Handle{
    HANDLE value=INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h=INVALID_HANDLE_VALUE):value(h){}
    Handle(Handle const&)=delete;Handle& operator=(Handle const&)=delete;
    Handle(Handle&& h)noexcept:value(std::exchange(h.value,INVALID_HANDLE_VALUE)){}
    Handle& operator=(Handle&& h)noexcept{if(this!=&h){close();value=std::exchange(h.value,INVALID_HANDLE_VALUE);}return *this;}
    ~Handle(){close();}
    explicit operator bool()const{return value!=INVALID_HANDLE_VALUE;}
    void close(){if(value!=INVALID_HANDLE_VALUE){CloseHandle(value);value=INVALID_HANDLE_VALUE;}}
};
inline bool same_id(FILE_ID_INFO const&a,FILE_ID_INFO const&b){
    return a.VolumeSerialNumber==b.VolumeSerialNumber&&std::memcmp(a.FileId.Identifier,b.FileId.Identifier,16)==0;
}
inline bool same_name(std::wstring const&a,std::wstring const&b){
    return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;
}
inline std::wstring local_path(fs::path p){
    auto s=p.wstring();
    if(s.find(L'\0')!=std::wstring::npos)throw std::runtime_error("Index path contains NUL");
    if(s.starts_with(L"\\\\?\\"))s=s.substr(4);
    fs::path q(s);auto drive=q.root_name().wstring();
    if(!q.is_absolute()||drive.size()!=2||drive[1]!=L':'||GetDriveTypeW(q.root_path().c_str())!=DRIVE_FIXED)
        throw std::runtime_error("Local fixed-volume index required");
    auto clean=q.lexically_normal().wstring();if(!same_name(clean,s))throw std::runtime_error("Index is not an ordinary absolute path");
    wchar_t filesystem[32]{};if(!GetVolumeInformationW(q.root_path().c_str(),nullptr,0,nullptr,nullptr,nullptr,filesystem,32)||!same_name(filesystem,L"NTFS"))
        throw std::runtime_error("An ordinary local NTFS index is required");
    return clean;
}
inline FILE_ID_INFO identity(HANDLE h,fs::path const& path,bool directory){
    FILE_ATTRIBUTE_TAG_INFO tag{};FILE_ID_INFO id{};wchar_t b[32768]{};
    auto n=GetFinalPathNameByHandleW(h,b,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(n==0||n>=32768||!same_name(b,L"\\\\?\\"+path.wstring())||
       !GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||
       bool(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory||
       (tag.FileAttributes&0x00441400u)||tag.ReparseTag||
       !GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id)))
        throw std::runtime_error("Index or rule file identity is not ordinary");
    if(!directory){BY_HANDLE_FILE_INFORMATION info{};if(!GetFileInformationByHandle(h,&info)||info.nNumberOfLinks!=1)throw std::runtime_error("Rule file has an unqualified link identity");}
    return id;
}
inline Handle dir_handle(fs::path const& p){
    Handle h(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!h)throw std::runtime_error("Saved index must already exist");
    identity(h.value,p,true);return h;
}
inline bool missing(fs::path const& p){
    auto a=GetFileAttributesW(p.c_str());return a==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND;
}
struct Revision{bool exists=false;FILE_ID_INFO id{};LONGLONG stamp=0,changed=0;std::string bytes;};
inline bool same_revision(Revision const&a,Revision const&b){
    return a.exists==b.exists&&(!a.exists||(same_id(a.id,b.id)&&a.stamp==b.stamp&&a.changed==b.changed&&a.bytes==b.bytes));
}
inline bool same_displaced(Revision const&a,Revision const&b){
    return a.exists&&b.exists&&same_id(a.id,b.id)&&a.bytes==b.bytes;
}
struct Snapshot{Revision revision;Handle held{};};
inline Snapshot snapshot(fs::path const& p,DWORD sharing){
    Handle h(CreateFileW(p.c_str(),GENERIC_READ,sharing,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!h){if(GetLastError()==ERROR_FILE_NOT_FOUND)return Snapshot{};throw std::runtime_error("Rule file cannot be read");}
    Revision r;r.exists=true;r.id=identity(h.value,p,false);
    FILE_BASIC_INFO before{},after{};LARGE_INTEGER size{};
    if(!GetFileInformationByHandleEx(h.value,FileBasicInfo,&before,sizeof(before))||!GetFileSizeEx(h.value,&size)||
       size.QuadPart<0||size.QuadPart>static_cast<LONGLONG>(max_bytes))throw std::runtime_error("Rule file exceeds 1 MiB or changed");
    r.stamp=before.LastWriteTime.QuadPart;r.changed=before.ChangeTime.QuadPart;
    r.bytes.resize(static_cast<size_t>(size.QuadPart));DWORD got=0;
    if(!r.bytes.empty()&&(!ReadFile(h.value,r.bytes.data(),static_cast<DWORD>(r.bytes.size()),&got,nullptr)||got!=r.bytes.size()))
        throw std::runtime_error("Rule file read was incomplete");
    char extra{};if(!ReadFile(h.value,&extra,1,&got,nullptr)||got!=0||
       !GetFileInformationByHandleEx(h.value,FileBasicInfo,&after,sizeof(after))||
       before.LastWriteTime.QuadPart!=after.LastWriteTime.QuadPart||before.ChangeTime.QuadPart!=after.ChangeTime.QuadPart||
       !same_id(r.id,identity(h.value,p,false)))throw std::runtime_error("Rule file changed while reading");
    return {std::move(r),std::move(h)};
}
inline std::wstring unique_leaf(){
    GUID id{};wchar_t b[40]{};if(FAILED(CoCreateGuid(&id))||StringFromGUID2(id,b,40)==0)throw std::runtime_error("Cannot allocate unique staging name");
    return std::wstring(b);
}
inline bool valid_utf8(std::string_view bytes){
    if(bytes.size()>max_bytes)return false;
    return bytes.empty()||MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,bytes.data(),static_cast<int>(bytes.size()),nullptr,0)>0;
}
inline FILE_ID_INFO create_flushed(fs::path const& p,std::string const& bytes){
    Handle h(CreateFileW(p.c_str(),GENERIC_WRITE|GENERIC_READ,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!h)throw std::runtime_error("Cannot create unique rule stage");
    auto created=identity(h.value,p,false);DWORD wrote=0;
    if((!bytes.empty()&&(!WriteFile(h.value,bytes.data(),static_cast<DWORD>(bytes.size()),&wrote,nullptr)||wrote!=bytes.size()))||
       !FlushFileBuffers(h.value))throw std::runtime_error("Rule stage write incomplete; retained");
    if(!same_id(created,identity(h.value,p,false)))throw std::runtime_error("Created rule stage identity changed; retained");
    return created;
}
struct Lock{
    Handle h;OVERLAPPED region{};
    explicit Lock(fs::path const& p):h(CreateFileW(p.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,
        OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)){
        if(!h)throw std::runtime_error("Exclusion lock unavailable");
        identity(h.value,p,false);
        if(!LockFileEx(h.value,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0,MAXDWORD,MAXDWORD,&region))
            throw std::runtime_error("Exclusion rules are busy");
    }
    ~Lock(){if(h)UnlockFileEx(h.value,0,MAXDWORD,MAXDWORD,&region);}
};
enum class SaveResult{Unchanged,Committed,Conflict,HoldRetained};
// Closed numeric diagnostics only; never output a rule, path or provider error string.
enum class SavePhase : unsigned {None=0,Prepublish=1,MoveFile=2,StageRelease=3,ReplaceFile=4,Displaced=5,Published=6,Done=7};
struct SaveDiagnostics {SavePhase phase=SavePhase::None;DWORD win32_error=0;};
class Draft{
    fs::path directory_,target_;
    std::vector<std::pair<fs::path,Handle>> ancestors_;
    std::vector<FILE_ID_INFO> ids_;
    Revision original_;
    void recheck(){
        for(size_t i=0;i<ancestors_.size();++i){
            auto const& [p,h]=ancestors_[i];if(!same_id(ids_[i],identity(h.value,p,true)))throw std::runtime_error("Index lease changed");
            auto current=dir_handle(p);if(!same_id(ids_[i],identity(current.value,p,true)))throw std::runtime_error("Index path changed");
        }
    }
public:
    explicit Draft(fs::path const& supplied):directory_(local_path(supplied)),target_(directory_/L"exclusions.txt"){
        // Existing ordinary ancestry only. No create_directories and no locks on open.
        auto p=directory_.root_path();auto add=[&]{auto h=dir_handle(p);ids_.push_back(identity(h.value,p,true));ancestors_.emplace_back(p,std::move(h));};
        add();for(auto const& part:directory_.relative_path()){p/=part;add();}
        recheck();original_=snapshot(target_,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).revision;
        if(!valid_utf8(original_.bytes))throw std::runtime_error("Exclusion file is not valid UTF-8");
    }
    Draft(Draft const&)=delete;Draft& operator=(Draft const&)=delete;
    std::string const& original_bytes()const{return original_.bytes;}
    fs::path const& directory()const{return directory_;}
    // Separate, level-triggered notification. Never invokes save(), truncates
    // an existing marker or claims agent acknowledgement. No automatic retry.
    bool request_refresh() noexcept{
        try{
            recheck();auto path=directory_/L"sync.request";
            Handle marker(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                                      nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            if(marker){identity(marker.value,path,false);return true;}
            if(GetLastError()!=ERROR_FILE_NOT_FOUND)return false;
            // An existing unknown marker is not opened for writing. If a
            // consumer takes this newly created marker quickly, ambiguity is HOLD/pending.
            auto created=create_flushed(path,"1\n");(void)created;return true;
        }catch(...){return false;}
    }
    SaveResult save(std::string const& bytes,SaveDiagnostics* diagnostics=nullptr){
        if(diagnostics)*diagnostics={};
        auto phase=[&](SavePhase value,DWORD error=0){
            if(diagnostics)*diagnostics={value,error};
        };
        if(!valid_utf8(bytes))throw std::runtime_error("Exclusion rules must be UTF-8 and at most 1 MiB");
        recheck();
        if(bytes==original_.bytes){
            auto cur=snapshot(target_,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
            return same_revision(original_,cur.revision)?SaveResult::Unchanged:SaveResult::Conflict;
        }
        // Explicit save only. Cooperates with existing Rust exclusions.lock.
        Lock lock(directory_/L"exclusions.lock");recheck();
        auto current=snapshot(target_,FILE_SHARE_READ|FILE_SHARE_DELETE); // deny in-place writers
        if(!same_revision(original_,current.revision))return SaveResult::Conflict;
        auto unique=unique_leaf();
        auto stage=directory_/(L"exclusions.stage-"+unique+L".tmp");
        auto backup=directory_/(L"exclusions.backup-"+unique+L".tmp");
        if(!missing(stage)||!missing(backup))throw std::runtime_error("Rule stage collision");
        phase(SavePhase::Prepublish);
        auto createdStage=create_flushed(stage,bytes);recheck();
        auto staged=snapshot(stage,FILE_SHARE_READ|FILE_SHARE_DELETE);
        if(!staged.revision.exists||!same_id(createdStage,staged.revision.id)||staged.revision.bytes!=bytes)return SaveResult::HoldRetained;
        auto before=snapshot(target_,FILE_SHARE_READ|FILE_SHARE_DELETE);
        if(!same_revision(original_,before.revision))return SaveResult::HoldRetained;
        // The no-replace move retains the stage reader. ReplaceFileW opens its
        // replacement without sharing, so release only the verified stage
        // reader immediately before that call. The two original target readers,
        // cooperative lock and ancestor leases remain held. This is not external
        // CAS: a race after release can still yield HOLD with displaced evidence.
        if(!original_.exists){
            phase(SavePhase::MoveFile);
            if(!MoveFileExW(stage.c_str(),target_.c_str(),MOVEFILE_WRITE_THROUGH)){
                const DWORD error=GetLastError();phase(SavePhase::MoveFile,error);return SaveResult::HoldRetained;
            }
        }else{
            phase(SavePhase::StageRelease);
            if(!same_id(createdStage,identity(staged.held.value,stage,false)))return SaveResult::HoldRetained;
            if(!CloseHandle(staged.held.value)){
                const DWORD error=GetLastError();phase(SavePhase::StageRelease,error);return SaveResult::HoldRetained;
            }
            staged.held.value=INVALID_HANDLE_VALUE;
            phase(SavePhase::ReplaceFile);
            if(!ReplaceFileW(target_.c_str(),stage.c_str(),backup.c_str(),0,nullptr,nullptr)){
                const DWORD error=GetLastError();phase(SavePhase::ReplaceFile,error);return SaveResult::HoldRetained;
            }
            phase(SavePhase::Displaced);
            try{auto displaced=snapshot(backup,FILE_SHARE_READ|FILE_SHARE_DELETE);
                if(!same_displaced(original_,displaced.revision))return SaveResult::HoldRetained;
            }catch(...){return SaveResult::HoldRetained;}
        }
        phase(SavePhase::Published);
        try{recheck();auto written=snapshot(target_,FILE_SHARE_READ|FILE_SHARE_DELETE);
            // Require the actual published name to be the same created-stage object.
            // If a filesystem/ReplaceFile variant has other identity semantics,
            // retain displaced/staged evidence and HOLD until separately qualified.
            if(!written.revision.exists||!same_id(createdStage,written.revision.id)||written.revision.bytes!=bytes)return SaveResult::HoldRetained;
        }catch(...){return SaveResult::HoldRetained;}
        // Previous existing revision deliberately remains as its unique backup.
        // No external CAS or crash-durability claim. Never delete an unknown file.
        phase(SavePhase::Done);
        return SaveResult::Committed;
    }
};
}