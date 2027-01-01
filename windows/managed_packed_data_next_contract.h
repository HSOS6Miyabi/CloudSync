#pragma once
// Detached marker2 generation2 connector. Existing manual2 contract and
// child qualification helpers retained. A real host must independently
// authenticate the prior folder-batch and current generation2 owner and
// hold all source/output identities. Never launch, retry or cache a master.
#include "managed_packed_data_manual_contract.h"
namespace managed_packed_data_next {
using namespace managed_packed_data_manual;
struct Anchor {std::wstring path,logicalId,digest,packId,manifestDigest;uint64_t bytes{},manifestGeneration{};};
struct RequestNext{
    std::wstring workspace,state,repository,folder,repositoryId,priorCatalogDigest,priorBaselineDigest;
    Anchor old;std::wstring oldPhysicalId;
    std::array<Source,2> newSources;std::array<std::wstring,2> outputs;
std::wstring profile,storage;};
struct ObservedScope{
    std::wstring repositoryId,priorCatalogDigest,priorBaselineDigest,catalogDigest,baselineDigest;
    Anchor old;bool priorAndCurrentAuthenticated{},heldCurrent{};
};
struct VerifiedNext{std::wstring repositoryId,catalogDigest,baselineDigest;Anchor old;std::array<Anchor,2> appended;std::array<std::wstring,2> outputPhysicalIds;};
inline bool anchor_valid(Anchor const&a){return digest(a.logicalId)&&digest(a.digest)&&digest(a.packId)&&digest(a.manifestDigest)&&a.bytes<=8u*1024u*1024u&&(a.manifestGeneration==1||a.manifestGeneration==2);}
inline bool same_anchor(Anchor const&a,Anchor const&b){return a.path==b.path&&a.logicalId==b.logicalId&&a.digest==b.digest&&a.packId==b.packId&&a.manifestDigest==b.manifestDigest&&a.bytes==b.bytes&&a.manifestGeneration==b.manifestGeneration;}
inline std::wstring folder_path(std::wstring const&folder,std::wstring const&name){return folder+L"/"+name;}
inline bool valid_next(RequestNext const&r){
    auto config=normalized_absolute(r.storage);if(!owner_profile(r.profile)||!config)return false;
    auto ownerRoot=normalized_absolute(r.workspace),ownerState=normalized_absolute(r.state),ownerRepository=normalized_absolute(r.repository);
    if(!ownerRoot||!ownerState||!ownerRepository||!disjoint(*config,*ownerRoot)||!disjoint(*config,*ownerState)||!disjoint(*config,*ownerRepository))return false;
    auto w=normalized_absolute(r.workspace),s=normalized_absolute(r.state),p=normalized_absolute(r.repository),o0=normalized_absolute(r.outputs[0]),o1=normalized_absolute(r.outputs[1]);
    if(!w||!s||!p||!o0||!o1||!disjoint(*w,*s)||!disjoint(*w,*p)||!disjoint(*s,*p)||!disjoint(*o0,*o1))return false;
    for(auto const&o:{*o0,*o1})if(!disjoint(o,*w)||!disjoint(o,*s)||!disjoint(o,*p))return false;
    if(!leaf(r.folder)||!digest(r.repositoryId)||!digest(r.priorCatalogDigest)||!digest(r.priorBaselineDigest)||!anchor_valid(r.old)||r.old.manifestGeneration!=1||!physical_id(r.oldPhysicalId))return false;
    auto prefix=r.folder+L"/";if(!r.old.path.starts_with(prefix)||!leaf(std::wstring_view(r.old.path).substr(prefix.size())))return false;
    for(auto const&x:r.newSources)if(!leaf(x.leaf)||!physical_id(x.physicalId)||!digest(x.digest)||x.bytes>8u*1024u*1024u||x.physicalId==r.oldPhysicalId||fold(folder_path(r.folder,x.leaf))==fold(r.old.path))return false;
    return fold(r.newSources[0].leaf)!=fold(r.newSources[1].leaf)&&r.newSources[0].physicalId!=r.newSources[1].physicalId;
}
inline std::optional<Args> put_next_arguments(RequestNext const&r){if(!valid_next(r))return {};return Args{L"--desktop-profile",r.profile,L"--processor-family",L"cloudsync",L"managed-packed-data",L"--root",r.workspace,L"--state",r.state,L"--storage",r.storage,L"put-next",L"--select",r.newSources[0].leaf,r.newSources[1].leaf,L"--prior-catalog",r.priorCatalogDigest,L"--prior-baseline",r.priorBaselineDigest,L"--execute"};}
inline std::optional<Args> read_next_arguments(RequestNext const&r,size_t index){if(!valid_next(r)||index>=2)return {};return Args{L"--desktop-profile",r.profile,L"--processor-family",L"cloudsync",L"managed-packed-data",L"--root",r.workspace,L"--state",r.state,L"--storage",r.storage,L"read-next",L"--path",index==0?r.old.path:folder_path(r.folder,r.newSources[0].leaf),L"--output",r.outputs[index],L"--execute"};}
inline bool common_next(Json const&j,RequestNext const&r,std::wstring_view status){return integer(j,L"schema")==1&&str(j,L"mode")==L"managed_packed_data_next"&&str(j,L"status")==status&&!j.GetNamedBoolean(L"automatic_sync")&&!j.GetNamedBoolean(L"ordinary_catalog_activated")&&str(j,L"repository_id")==r.repositoryId&&str(j,L"prior_catalog_seal_digest")==r.priorCatalogDigest&&str(j,L"prior_baseline_seal_digest")==r.priorBaselineDigest;}
inline Anchor anchor_json(Json const&j){return {str(j,L"path"),str(j,L"logical_id"),str(j,L"logical_digest"),str(j,L"pack_id"),str(j,L"sealed_manifest_digest"),integer(j,L"bytes"),integer(j,L"pack_manifest_generation")};}
inline bool current_next(Json const&j,VerifiedNext const&r){return integer(j,L"catalog_generation")==2&&str(j,L"catalog_seal_digest")==r.catalogDigest&&str(j,L"baseline_seal_digest")==r.baselineDigest;}
inline std::optional<VerifiedNext> qualify_next(RequestNext const&r,std::array<Child,3>const&children,std::array<ObservedOutput,2>const&outputs,ObservedScope const&scope) noexcept{
    try{
        if(!scope.priorAndCurrentAuthenticated||!scope.heldCurrent||scope.repositoryId!=r.repositoryId||scope.priorCatalogDigest!=r.priorCatalogDigest||scope.priorBaselineDigest!=r.priorBaselineDigest||!same_anchor(scope.old,r.old))return {};
        auto put=put_next_arguments(r),a=read_next_arguments(r,0),b=read_next_arguments(r,1);if(!put||!a||!b||!natural(children[0],*put)||!natural(children[1],*a)||!natural(children[2],*b))return {};
        for(size_t i=0;i<3;++i)for(size_t j=0;j<i;++j)if(children[i].pid==children[j].pid&&children[i].birth==children[j].birth)return {};
        auto j=Json::Parse(winrt::hstring(children[0].stdoutText));if(j.Size()!=13||!common_next(j,r,L"committed_baseline_observed")||integer(j,L"files")!=2||integer(j,L"catalog_generation")!=2)return {};
        VerifiedNext result;result.repositoryId=r.repositoryId;result.catalogDigest=str(j,L"catalog_seal_digest");result.baselineDigest=str(j,L"baseline_seal_digest");result.old=r.old;
        if(!digest(result.catalogDigest)||!digest(result.baselineDigest)||result.catalogDigest!=scope.catalogDigest||result.baselineDigest!=scope.baselineDigest||result.catalogDigest==r.priorCatalogDigest||result.baselineDigest==r.priorBaselineDigest)return {};
        auto rows=j.GetNamedArray(L"selected");if(rows.Size()!=2)return {};
        for(size_t i=0;i<2;++i){auto row=rows.GetObjectAt(static_cast<uint32_t>(i));if(row.Size()!=7)return {};auto t=anchor_json(row);auto const&src=r.newSources[i];if(!anchor_valid(t)||t.path!=folder_path(r.folder,src.leaf)||t.digest!=src.digest||t.bytes!=src.bytes||t.manifestGeneration!=2||t.logicalId==r.old.logicalId||t.packId==r.old.packId||t.manifestDigest==r.old.manifestDigest)return {};result.appended[i]=std::move(t);}
        if(result.appended[0].logicalId==result.appended[1].logicalId||result.appended[0].packId!=result.appended[1].packId||result.appended[0].manifestDigest!=result.appended[1].manifestDigest)return {};
        for(size_t i=0;i<2;++i){auto read=Json::Parse(winrt::hstring(children[i+1].stdoutText));auto const& expected=i==0?result.old:result.appended[0];if(read.Size()!=20||!common_next(read,r,L"verified_readback")||!current_next(read,result)||!same_anchor(anchor_json(read),expected))return {};
            auto actual=normalized_absolute(str(read,L"output")),path=normalized_absolute(r.outputs[i]);auto const&obs=outputs[i];auto held=normalized_absolute(obs.canonicalPath);auto physical=str(read,L"output_file_id");
            if(!actual||!path||!held||*actual!=*path||*held!=*path||!obs.heldCurrent||!physical_id(physical)||physical!=obs.physicalId||physical==r.oldPhysicalId||physical==r.newSources[0].physicalId||physical==r.newSources[1].physicalId||obs.digest!=expected.digest||obs.bytes!=expected.bytes)return {};result.outputPhysicalIds[i]=physical;}
        if(result.outputPhysicalIds[0]==result.outputPhysicalIds[1])return {};return result;
    }catch(...){return {};}
}
inline std::wstring display_next(std::optional<VerifiedNext>const&r,bool zh){if(!r)return zh?L"尚无完整第二代验证回执；请检查保留状态，不要自动重试。":L"No complete generation-two receipt. Inspect retained state; do not retry automatically.";return zh?L"第二代：2 个新增选定文件已提交；旧一代与新二代各一个文件独立读回验证。未启用自动同步。":L"Generation two: two new selected files committed; one old and one new file independently read back. Automatic sync not enabled.";}
}