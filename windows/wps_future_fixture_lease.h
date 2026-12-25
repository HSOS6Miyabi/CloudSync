#pragma once
// Future dedicated one-shot UI admission. No provider operations or file creation.
// The separately qualified private-root/ACL policy and actual host checks are still mandatory.
#include <windows.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
#include <optional>
#include <algorithm>
#include <utility>
#include <cstdint>
#include <aclapi.h>
#include <array>
#include <cstring>
#include "wps_future_mapping_v3.h"
namespace wps_future_fixture_lease {
namespace fs=std::filesystem;
struct Handle{HANDLE value=INVALID_HANDLE_VALUE;Handle()=default;explicit Handle(HANDLE h):value(h){};~Handle(){if(value!=INVALID_HANDLE_VALUE&&value)CloseHandle(value);}Handle(Handle const&)=delete;Handle& operator=(Handle const&)=delete;Handle(Handle&& r) noexcept:value(std::exchange(r.value,INVALID_HANDLE_VALUE)){};Handle& operator=(Handle&& r) noexcept{if(this!=&r){if(value!=INVALID_HANDLE_VALUE&&value)CloseHandle(value);value=std::exchange(r.value,INVALID_HANDLE_VALUE);}return *this;}explicit operator bool()const noexcept{return value&&value!=INVALID_HANDLE_VALUE;}};
inline bool valid_approved_leaf(std::wstring_view s) noexcept{
    if(s.empty()||s.size()>120||s.back()==L'.'||!((s.front()>=L'0'&&s.front()<=L'9')||(s.front()>=L'A'&&s.front()<=L'Z')||(s.front()>=L'a'&&s.front()<=L'z')))return false;
    return wps_future_mapping_v3::safe_component(s)&&std::all_of(s.begin(),s.end(),[](wchar_t c){return(c>=L'0'&&c<=L'9')||(c>=L'A'&&c<=L'Z')||(c>=L'a'&&c<=L'z')||c==L'.'||c==L'_'||c==L'-';});
}
inline bool expected_bytes_ok(std::uint64_t bytes) noexcept{return bytes>0&&bytes<20ull*1024*1024;}
struct OwnerDirectoryIdentity{std::wstring volume_hex,file_id_hex;
    bool valid()const noexcept{auto hex=[](wchar_t c){return(c>=L'0'&&c<=L'9')||(c>=L'A'&&c<=L'F');};return volume_hex.size()==16&&file_id_hex.size()==32&&
      volume_hex.find_first_not_of(L'0')!=std::wstring::npos&&file_id_hex.find_first_not_of(L'0')!=std::wstring::npos&&std::all_of(volume_hex.begin(),volume_hex.end(),hex)&&std::all_of(file_id_hex.begin(),file_id_hex.end(),hex);}
    bool matches(HANDLE h)const{
        if(!valid())return false;FILE_ID_INFO actual{};if(!GetFileInformationByHandleEx(h,FileIdInfo,&actual,sizeof actual))return false;
        constexpr wchar_t digits[]=L"0123456789ABCDEF";std::wstring volume(16,L'0'),id;id.reserve(32);
        auto serial=actual.VolumeSerialNumber;for(int i=15;i>=0;--i){volume[static_cast<size_t>(i)]=digits[serial&15];serial>>=4;}
        for(auto b:actual.FileId.Identifier){id.push_back(digits[b>>4]);id.push_back(digits[b&15]);}
        return volume==volume_hex&&id==file_id_hex;
    }
};
inline bool expected_sha(std::wstring_view s) noexcept{return s.size()==64&&std::all_of(s.begin(),s.end(),[](wchar_t c){return(c>=L'0'&&c<=L'9')||(c>=L'A'&&c<=L'F');});}
inline bool same_id(BY_HANDLE_FILE_INFORMATION const&a,BY_HANDLE_FILE_INFORMATION const&b,bool file) noexcept{
    if(!a.dwVolumeSerialNumber||!(a.nFileIndexHigh||a.nFileIndexLow)||a.dwVolumeSerialNumber!=b.dwVolumeSerialNumber||a.nFileIndexHigh!=b.nFileIndexHigh||a.nFileIndexLow!=b.nFileIndexLow)return false;
    return !file||(a.nNumberOfLinks==1&&b.nNumberOfLinks==1&&a.nFileSizeHigh==b.nFileSizeHigh&&a.nFileSizeLow==b.nFileSizeLow&&CompareFileTime(&a.ftLastWriteTime,&b.ftLastWriteTime)==0);
}
struct Witness{fs::path path;Handle handle;BY_HANDLE_FILE_INFORMATION id{};bool file=false;};
inline std::optional<Witness> hold(fs::path const& p,bool file){
    const DWORD attributes=FILE_FLAG_OPEN_REPARSE_POINT|(file?0:FILE_FLAG_BACKUP_SEMANTICS);
    Handle h(CreateFileW(p.c_str(),file?GENERIC_READ:(FILE_READ_ATTRIBUTES|READ_CONTROL),file?FILE_SHARE_READ:(FILE_SHARE_READ|FILE_SHARE_WRITE),nullptr,OPEN_EXISTING,attributes,nullptr));
    BY_HANDLE_FILE_INFORMATION i{};
    if(!h||!GetFileInformationByHandle(h.value,&i)||(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
       (!!(i.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))==file||!same_id(i,i,file))return {};
    return Witness{p,std::move(h),i,file};
}
inline bool still_same(Witness const& w){
    BY_HANDLE_FILE_INFORMATION i{};if(!w.handle||!GetFileInformationByHandle(w.handle.value,&i)||!same_id(w.id,i,w.file))return false;
    auto check=hold(w.path,w.file);return check&&same_id(w.id,check->id,w.file);
}
inline bool owner_ids_match(std::vector<Witness> const& dirs,std::vector<Witness> const& states,OwnerDirectoryIdentity const& root,OwnerDirectoryIdentity const& state,OwnerDirectoryIdentity const& parent){
    return dirs.size()>=3&&states.size()>=2&&root.matches(dirs[dirs.size()-2].handle.value)&&state.matches(states.back().handle.value)&&
        parent.matches(dirs[dirs.size()-3].handle.value)&&parent.matches(states[states.size()-2].handle.value);
}
struct UploadLease{std::vector<Witness> directory_chain,state_chain;Witness file;std::wstring component,approved_name,expected_sha256;std::uint64_t expected_bytes=0;
    bool unchanged() const{for(auto const& d:directory_chain)if(!still_same(d))return false;for(auto const& d:state_chain)if(!still_same(d))return false;return still_same(file);}
};
// hash_existing(handle) is the app's existing normal SHA256 read of the retained ordinary file.
// Expected bytes/SHA and root/state ownership must come from independently authorized own fixture,
// never from arbitrary freeform user data, remote labels, or derived storage URLs.
template<class Hash>std::optional<UploadLease> acquire_existing_upload(fs::path const& root,fs::path const& state,std::wstring_view component,std::wstring_view approved,std::uint64_t expected_bytes,std::wstring_view sha,Hash&& hash_existing){
    if(!root.is_absolute()||root.lexically_normal()!=root||!state.is_absolute()||state.lexically_normal()!=state||state==root||!wps_future_mapping_v3::safe_component(component)||!valid_approved_leaf(approved)||!expected_bytes_ok(expected_bytes)||!expected_sha(sha))return {};
    auto volume=root.root_path();auto drive=volume.native();if(drive.size()!=3||drive[1]!=L':'||drive[2]!=L'\\'||GetDriveTypeW(volume.c_str())!=DRIVE_FIXED)return {};
    wchar_t format[32]{};if(!GetVolumeInformationW(volume.c_str(),nullptr,0,nullptr,nullptr,nullptr,format,32)||_wcsicmp(format,L"NTFS")!=0)return {};
    std::vector<fs::path> ancestors;for(auto p=root;!p.empty();){if(ancestors.size()>=64)return {};ancestors.push_back(p);auto parent=p.parent_path();if(parent==p)break;p=std::move(parent);}
    if(ancestors.empty()||ancestors.back()!=volume)return {};std::reverse(ancestors.begin(),ancestors.end());
    const auto directory=root/fs::path(component);ancestors.push_back(directory);std::vector<Witness> leases;
    for(auto const& p:ancestors){auto w=hold(p,false);if(!w)return {};if(!leases.empty()&&w->id.dwVolumeSerialNumber!=leases.front().id.dwVolumeSerialNumber)return {};leases.push_back(std::move(*w));}
    auto file=hold(directory/fs::path(approved),true);if(!file||file->id.dwVolumeSerialNumber!=leases.front().id.dwVolumeSerialNumber)return {};
    const std::uint64_t size=(std::uint64_t(file->id.nFileSizeHigh)<<32)|file->id.nFileSizeLow;
    if(size!=expected_bytes||hash_existing(file->handle.value)!=sha)return {};
    // Hold a second exact private state ancestry as well. The host owns ACL/lock qualification.
    auto state_volume=state.root_path();if(state_volume!=volume)return {};
    std::vector<fs::path> state_paths;for(auto p=state;!p.empty();){if(state_paths.size()>=64)return {};state_paths.push_back(p);auto parent=p.parent_path();if(parent==p)break;p=std::move(parent);}
    if(state_paths.empty()||state_paths.back()!=state_volume)return {};std::reverse(state_paths.begin(),state_paths.end());
    std::vector<Witness> state_leases;for(auto const& p:state_paths){auto w=hold(p,false);if(!w||w->id.dwVolumeSerialNumber!=leases.front().id.dwVolumeSerialNumber)return {};state_leases.push_back(std::move(*w));}
    // No ancestor overlap between the actual own root and the explicit external state directory.
    for(auto const& w:state_leases)if(same_id(w.id,leases[leases.size()-2].id,false))return {};
    for(auto const& w:leases)if(same_id(w.id,state_leases.back().id,false))return {};
    UploadLease proof{std::move(leases),std::move(state_leases),std::move(*file),std::wstring(component),std::wstring(approved),std::wstring(sha),expected_bytes};
    // The independent host must also recheck root/state privacy, namespace and scope digest immediately before mutation.
    if(!proof.unchanged())return {};return proof;
}
// Strict owner-only effective ACL allowlist. Protected private root/state are mandatory.
inline bool private_acl(HANDLE item,bool protected_required){
    Handle token;HANDLE raw=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))return false;token=Handle(raw);
    DWORD n=0;GetTokenInformation(token.value,TokenUser,nullptr,0,&n);if(!n||n>65536)return false;
    std::vector<unsigned char> user(n);if(!GetTokenInformation(token.value,TokenUser,user.data(),n,&n))return false;
    auto sid=reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;if(!IsValidSid(sid))return false;
    std::array<unsigned char,SECURITY_MAX_SID_SIZE> system{},admins{};DWORD sy=static_cast<DWORD>(system.size()),ad=static_cast<DWORD>(admins.size());
    if(!CreateWellKnownSid(WinLocalSystemSid,nullptr,system.data(),&sy)||!CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins.data(),&ad))return false;
    PSID owner=nullptr;PACL acl=nullptr;PSECURITY_DESCRIPTOR raw_sd=nullptr;
    DWORD status=GetSecurityInfo(item,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&acl,nullptr,&raw_sd);
    struct Desc{PSECURITY_DESCRIPTOR value;~Desc(){if(value)LocalFree(value);}} sd{raw_sd};
    if(status!=ERROR_SUCCESS||!sd.value||!owner||!acl||!IsValidSid(owner)||!EqualSid(owner,sid)||!IsValidAcl(acl))return false;
    SECURITY_DESCRIPTOR_CONTROL flags{};DWORD rev=0;if(!GetSecurityDescriptorControl(sd.value,&flags,&rev)||(protected_required&&!(flags&SE_DACL_PROTECTED)))return false;
    ACL_SIZE_INFORMATION info{};if(!GetAclInformation(acl,&info,sizeof info,AclSizeInformation)||info.AceCount==0||info.AceCount>32)return false;
    bool own_allow=false;for(DWORD i=0;i<info.AceCount;++i){void* raw_ace=nullptr;if(!GetAce(acl,i,&raw_ace)||!raw_ace)return false;
        auto ace=static_cast<ACCESS_ALLOWED_ACE*>(raw_ace);if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE)return false;
        PSID who=&ace->SidStart;if(!IsValidSid(who))return false;
        if(EqualSid(who,sid)){if(!(ace->Header.AceFlags&INHERIT_ONLY_ACE))own_allow=true;}
        else if(!EqualSid(who,system.data())&&!EqualSid(who,admins.data()))return false;
    }return own_allow;
}
inline std::optional<std::vector<Witness>> hold_chain(fs::path const& root){
    if(!root.is_absolute()||root.lexically_normal()!=root)return {};auto volume=root.root_path();auto drive=volume.native();
    if(drive.size()!=3||drive[1]!=L':'||drive[2]!=L'\\'||GetDriveTypeW(volume.c_str())!=DRIVE_FIXED)return {};
    wchar_t format[32]{};if(!GetVolumeInformationW(volume.c_str(),nullptr,0,nullptr,nullptr,nullptr,format,32)||_wcsicmp(format,L"NTFS")!=0)return {};
    std::vector<fs::path> paths;for(auto p=root;!p.empty();){if(paths.size()>=64)return {};paths.push_back(p);auto parent=p.parent_path();if(parent==p)break;p=std::move(parent);}
    if(paths.empty()||paths.back()!=volume)return {};std::reverse(paths.begin(),paths.end());std::vector<Witness> result;
    for(auto const& p:paths){auto w=hold(p,false);if(!w||(!result.empty()&&w->id.dwVolumeSerialNumber!=result.front().id.dwVolumeSerialNumber))return {};result.push_back(std::move(*w));}return result;
}
// Call only after fresh typed metadata empty, explicit owner-approved fixture tuple and normal user confirmation.
// Leaves any partial newly created own fixture in place on failure; never overwrites/deletes/cleans up other data.
// No request or credential operation. The host independently verifies private namespace and digest before upload.
template<class Hash>std::optional<UploadLease> materialize_owned_upload(fs::path const& root,fs::path const& state,fs::path const& source,std::wstring_view component,std::wstring_view approved,std::uint64_t bytes,std::wstring_view sha,OwnerDirectoryIdentity expected_root,OwnerDirectoryIdentity expected_state,OwnerDirectoryIdentity expected_parent,Hash&& hash_existing){
    if(!wps_future_mapping_v3::safe_component(component)||!valid_approved_leaf(approved)||!expected_sha(sha)||!expected_bytes_ok(bytes)||!source.is_absolute()||source.lexically_normal()!=source)return {};
    auto root_chain=hold_chain(root),state_chain=hold_chain(state),source_chain=hold_chain(source.parent_path());
    if(!root_chain||!state_chain||!source_chain||!expected_root.matches(root_chain->back().handle.value)||!expected_state.matches(state_chain->back().handle.value)||root_chain->size()<2||state_chain->size()<2||!expected_parent.matches((*root_chain)[root_chain->size()-2].handle.value)||!expected_parent.matches((*state_chain)[state_chain->size()-2].handle.value)||!private_acl(root_chain->back().handle.value,true)||!private_acl(state_chain->back().handle.value,true)||!private_acl(source_chain->back().handle.value,true))return {};
    for(auto const& w:*state_chain)if(same_id(w.id,root_chain->back().id,false))return {};
    for(auto const& w:*root_chain)if(same_id(w.id,state_chain->back().id,false))return {};
    for(auto const& w:*source_chain)if(same_id(w.id,root_chain->back().id,false)||same_id(w.id,state_chain->back().id,false))return {};
    std::error_code ec;auto empty=[&](fs::path const& p){ec.clear();auto i=fs::directory_iterator(p,ec);return !ec&&i==fs::directory_iterator{};};
    if(!empty(root)||!empty(state))return {};
    auto src=hold(source,true);if(!src||!private_acl(src->handle.value,false)||((std::uint64_t(src->id.nFileSizeHigh)<<32)|src->id.nFileSizeLow)!=bytes||hash_existing(src->handle.value)!=sha)return {};
    const auto directory=root/fs::path(component),target=directory/fs::path(approved);
    if(!CreateDirectoryW(directory.c_str(),nullptr))return {};
    auto dir=hold(directory,false);if(!dir||!private_acl(dir->handle.value,false)||!empty(directory))return {};
    BY_HANDLE_FILE_INFORMATION created{};
    {
        Handle dst(CreateFileW(target.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(!dst||!private_acl(dst.value,false))return {};
        LARGE_INTEGER zero{};if(!SetFilePointerEx(src->handle.value,zero,nullptr,FILE_BEGIN))return {};
        std::array<unsigned char,65536> buffer{};std::uint64_t left=bytes;
        while(left){DWORD got=0,wrote=0;DWORD want=static_cast<DWORD>((std::min)(left,std::uint64_t{buffer.size()}));
            if(!ReadFile(src->handle.value,buffer.data(),want,&got,nullptr)||got==0||got>want||!WriteFile(dst.value,buffer.data(),got,&wrote,nullptr)||wrote!=got)return {};left-=got;}
        DWORD trailing=0;if(!ReadFile(src->handle.value,buffer.data(),1,&trailing,nullptr)||trailing||!FlushFileBuffers(dst.value))return {};
        if(!GetFileInformationByHandle(dst.value,&created)||!same_id(created,created,true)||((std::uint64_t(created.nFileSizeHigh)<<32)|created.nFileSizeLow)!=bytes||hash_existing(dst.value)!=sha)return {};
    }
    auto lease=acquire_existing_upload(root,state,component,approved,bytes,sha,hash_existing);
    // On Windows a newly written file can acquire its final last-write time at close.
    // Exact volume/file identity, one link, size and re-hashed bytes are required across that close;
    // retain the newly reopened identity with its final timestamp from this point onward.
    if(!lease||lease->directory_chain.size()<2||lease->state_chain.empty()||!expected_root.matches(lease->directory_chain[lease->directory_chain.size()-2].handle.value)||!expected_state.matches(lease->state_chain.back().handle.value)||lease->directory_chain.size()<3||lease->state_chain.size()<2||!expected_parent.matches(lease->directory_chain[lease->directory_chain.size()-3].handle.value)||!expected_parent.matches(lease->state_chain[lease->state_chain.size()-2].handle.value)||!same_id(created,lease->file.id,false)||created.nNumberOfLinks!=1||lease->file.id.nNumberOfLinks!=1||
       created.nFileSizeHigh!=lease->file.id.nFileSizeHigh||created.nFileSizeLow!=lease->file.id.nFileSizeLow||
       !private_acl(lease->file.handle.value,false)||!still_same(*src))return {};
    return lease;
}
struct DownloadLease{std::vector<Witness> directory_chain,state_chain,archive_chain;Witness archive;fs::path absent_target;std::uint64_t expected_bytes=0;std::wstring expected_sha256;
    bool held_unchanged()const{for(auto const& d:directory_chain)if(!still_same(d))return false;for(auto const& d:state_chain)if(!still_same(d))return false;for(auto const& d:archive_chain)if(!still_same(d))return false;return still_same(archive);}
    bool target_absent()const{if(GetFileAttributesW(absent_target.c_str())!=INVALID_FILE_ATTRIBUTES)return false;auto error=GetLastError();return error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND;}
    bool unchanged()const{return held_unchanged()&&target_absent();}
};
// Exact local synthetic copy only, after a typed accepted upload; original owner
// source remains untouched. Atomic no-replace rename through reverified exact file handle.
// Any partial or uncertain owned material is retained, never broadly cleaned up.
template<class Hash>std::optional<DownloadLease> archive_owned_upload(UploadLease&& upload,fs::path const& owner_source,Hash&& hash_existing){
    if(!upload.unchanged()||!owner_source.is_absolute()||owner_source.lexically_normal()!=owner_source)return {};
    auto archive_chain=hold_chain(owner_source.parent_path());if(!archive_chain||!private_acl(archive_chain->back().handle.value,true)||upload.directory_chain.size()<2||upload.state_chain.empty())return {};
    for(auto const& w:*archive_chain)if(same_id(w.id,upload.directory_chain[upload.directory_chain.size()-2].id,false)||same_id(w.id,upload.state_chain.back().id,false))return {};
    const auto archive_name=upload.approved_name+L".uploaded-copy";if(!valid_approved_leaf(archive_name))return {};
    const auto archive=owner_source.parent_path()/fs::path(archive_name);
    if(GetFileAttributesW(archive.c_str())!=INVALID_FILE_ATTRIBUTES)return {};auto err=GetLastError();if(err!=ERROR_FILE_NOT_FOUND&&err!=ERROR_PATH_NOT_FOUND)return {};
    const auto before=upload.file.id;const auto target=upload.file.path;
    if(archive_chain->back().id.dwVolumeSerialNumber!=before.dwVolumeSerialNumber)return {};
    // Release old read-only handle only after its exact identity was verified; reopen for
    // DELETE access, verify same identity/bytes/hash, then rename that exact handle.
    upload.file.handle=Handle{};
    Handle moving(CreateFileW(target.c_str(),GENERIC_READ|DELETE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION moving_id{};
    if(!moving||!GetFileInformationByHandle(moving.value,&moving_id)||!same_id(before,moving_id,true)||
       (moving_id.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||!private_acl(moving.value,false)||hash_existing(moving.value)!=upload.expected_sha256)return {};
    const auto text=archive.native();const auto byte_length=text.size()*sizeof(wchar_t);
    if(text.empty()||byte_length>65520)return {};
    std::vector<unsigned char> rename_storage(sizeof(FILE_RENAME_INFO)+byte_length);
    auto info=reinterpret_cast<FILE_RENAME_INFO*>(rename_storage.data());info->ReplaceIfExists=FALSE;info->RootDirectory=nullptr;info->FileNameLength=static_cast<DWORD>(byte_length);
    std::memcpy(info->FileName,text.data(),byte_length);
    if(!SetFileInformationByHandle(moving.value,FileRenameInfo,info,static_cast<DWORD>(rename_storage.size())))return {};
    moving=Handle{};
    auto archived=hold(archive,true);if(!archived||!same_id(before,archived->id,false)||archived->id.nNumberOfLinks!=1||
        ((std::uint64_t(archived->id.nFileSizeHigh)<<32)|archived->id.nFileSizeLow)!=upload.expected_bytes||
        !private_acl(archived->handle.value,false)||hash_existing(archived->handle.value)!=upload.expected_sha256)return {};
    DownloadLease proof{std::move(upload.directory_chain),std::move(upload.state_chain),std::move(*archive_chain),std::move(*archived),target,upload.expected_bytes,std::move(upload.expected_sha256)};
    if(!proof.unchanged())return {};return proof;
}
template<class Hash>bool independently_verify_download(DownloadLease const& proof,Hash&& hash_existing){
    if(!proof.held_unchanged())return false;auto target=hold(proof.absent_target,true);if(!target||!private_acl(target->handle.value,false)||
        ((std::uint64_t(target->id.nFileSizeHigh)<<32)|target->id.nFileSizeLow)!=proof.expected_bytes)return false;
    return hash_existing(target->handle.value)==proof.expected_sha256&&still_same(*target)&&proof.held_unchanged();
}
}