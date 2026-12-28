#pragma once
// Detached typed current-user DPAPI grant for an explicitly reviewed marker2
// profile. This is not the V1 cache or a registry writer. No production caller
// may mint from unqualified JSON, an arbitrary path or an inherited master.
#include "managed_master_cache.h"
#include <array>
#include <functional>
#include <string_view>
namespace managed_packed_master_grant {
struct Binding{
    std::wstring profile,repository,binding,workspace_id,state_id,repository_id,state_lock_id,public_id,public_digest,profile_id,profile_digest,selection_digest;
    unsigned revision{};
    bool operator==(Binding const&) const=default;
};
inline bool fid(std::wstring_view v){
    if(v.size()!=25||v[8]!=L':'||v.substr(0,8)==L"00000000"||v.substr(9)==L"0000000000000000")return false;
    for(size_t i=0;i<v.size();++i)if(i!=8&&!((v[i]>=L'0'&&v[i]<=L'9')||(v[i]>=L'a'&&v[i]<=L'f')))return false;
    return true;
}
inline bool digest(std::wstring const& v){return managed_master_cache::valid_repository(v)&&v.find_first_not_of(L'0')!=v.npos;}
inline bool valid(Binding const& b){
    return managed_master_cache::valid_profile(b.profile)&&b.revision==1&&digest(b.repository)&&digest(b.binding)&&
        fid(b.workspace_id)&&fid(b.state_id)&&fid(b.repository_id)&&fid(b.state_lock_id)&&fid(b.public_id)&&fid(b.profile_id)&&
        b.workspace_id!=b.state_id&&b.workspace_id!=b.repository_id&&b.state_id!=b.repository_id&&
        b.state_lock_id!=b.public_id&&b.state_lock_id!=b.profile_id&&b.public_id!=b.profile_id&&
        digest(b.public_digest)&&digest(b.profile_digest)&&digest(b.selection_digest);
}
struct ReviewFacts{bool userExplicit{},installedPair{},naturalAuthenticatedReview{},currentIdentity{},noCredentialReturned{},noEnrollmentWritten{},noV1{};};
inline bool qualified(ReviewFacts const& f){return f.userExplicit&&f.installedPair&&f.naturalAuthenticatedReview&&f.currentIdentity&&f.noCredentialReturned&&f.noEnrollmentWritten&&f.noV1;}
inline std::wstring entropy(Binding const& b){
    if(!valid(b))throw std::runtime_error("Invalid marker2 grant binding");
    std::wstring out=L"CloudSync.PackedMarker2.Master.v1|";
    for(auto const* v:{&b.profile,&b.repository,&b.binding,&b.workspace_id,&b.state_id,&b.repository_id,&b.state_lock_id,&b.public_id,&b.public_digest,&b.profile_id,&b.profile_digest,&b.selection_digest}){out+=std::to_wstring(v->size())+L":"+*v+L";";}
    out+=std::to_wstring(b.revision);return out;
}
inline std::vector<BYTE> protect_explicit(std::wstring const& entered,Binding const& b,ReviewFacts const& facts){
    if(!qualified(facts)||!valid(b)||entered.empty()||entered.size()>1024||entered.find(L'\0')!=entered.npos)throw std::runtime_error("Marker2 protected enrollment not qualified");
    auto scope=entropy(b);DATA_BLOB input{static_cast<DWORD>(entered.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(const_cast<wchar_t*>(entered.data()))},bind{static_cast<DWORD>(scope.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(scope.data())},out{};
    if(!CryptProtectData(&input,L"CloudSync marker2 shared key",&bind,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out))throw std::runtime_error("Marker2 protected enrollment failed");
    struct Free{BYTE* p;~Free(){if(p)LocalFree(p);}} free{out.pbData};return std::vector<BYTE>(out.pbData,out.pbData+out.cbData);
}
inline bool with_master(std::vector<BYTE>& sealed,Binding const& b,ReviewFacts const& facts,
                        std::function<bool()> const& recheck,std::function<bool(std::wstring_view)> const& use_exact_child){
    if(!qualified(facts)||!valid(b)||sealed.empty()||sealed.size()>131072||!recheck())return false;
    auto scope=entropy(b);DATA_BLOB input{static_cast<DWORD>(sealed.size()),sealed.data()},bind{static_cast<DWORD>(scope.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(scope.data())},out{};
    if(!CryptUnprotectData(&input,nullptr,&bind,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out))return false;
    struct Wipe{DATA_BLOB& b;~Wipe(){if(b.pbData){SecureZeroMemory(b.pbData,b.cbData);LocalFree(b.pbData);}}} wipe{out};
    if(!out.cbData||out.cbData%sizeof(wchar_t)||out.cbData/sizeof(wchar_t)>1024)return false;
    std::wstring_view master(reinterpret_cast<wchar_t const*>(out.pbData),out.cbData/sizeof(wchar_t));
    if(master.empty()||master.find(L'\0')!=master.npos||!recheck())return false;
    return use_exact_child(master)&&recheck();
}
}
