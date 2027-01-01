#pragma once
// Detached typed connector for an explicit new private Data Pack profile. Not a
// child launcher or admission owner: a future dedicated host must establish
// exact current same-head pair, held source/root/output paths and natural child
// receipts independently. Never call legacy managed_operation or cache a master.
#include <array>
#include <algorithm>
#include <cstddef>
#include <initializer_list>
#include <utility>
#include <cmath>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>

namespace managed_packed_data_manual {
using Json=winrt::Windows::Data::Json::JsonObject;
using Args=std::vector<std::wstring>;
struct Source {std::wstring leaf,physicalId,digest;uint64_t bytes{};};
struct Request {std::wstring workspace,state,repository;std::array<Source,2> sources;std::array<std::wstring,2> outputs;std::wstring compression=L"raw";bool contentCrypt=false;std::wstring profile,storage;};
struct Child {uint64_t pid{},birth{};bool exactImage{},sameHeadPair{},natural{},completePipes{},unforced{};uint32_t exitCode{};Args observedArguments;std::wstring stdoutText;};
struct ObservedOutput{std::wstring canonicalPath,physicalId,digest;uint64_t bytes{};bool heldCurrent{};};
struct Row{std::wstring leaf,logicalId,digest;uint64_t bytes{};};
struct Verified {std::wstring repositoryId,catalogDigest,baselineDigest,packId,manifestDigest;std::array<Row,2> selected;std::array<std::wstring,2> outputPhysicalIds;};
inline bool hex(wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');}
inline bool digest(std::wstring_view s){if(s.size()!=64)return false;bool nonzero=false;for(auto c:s){if(!hex(c))return false;nonzero|=c!=L'0';}return nonzero;}
inline bool physical_id(std::wstring_view s){if(s.size()!=25||s[8]!=L':')return false;bool volume=false,index=false;for(size_t i=0;i<s.size();++i)if(i!=8){if(!hex(s[i]))return false;if(i<8)volume|=s[i]!=L'0';else index|=s[i]!=L'0';}return volume&&index;}
inline std::wstring fold(std::wstring_view s){std::wstring r(s);for(auto& c:r)c=static_cast<wchar_t>(std::towlower(c));return r;}
inline bool leaf(std::wstring_view s){if(s.empty()||s.size()>255||s==L"."||s==L".."||s.back()==L'.'||s.back()==L' '||fold(s).starts_with(L".cloudsync"))return false;for(auto c:s)if(c<32||c>126||std::wstring_view(L"\\/:*?\"<>|").find(c)!=std::wstring_view::npos)return false;return true;}
// Text-only preflight. The external qualified owner supplies canonical held
// physical paths; the backend repeats actual ACL/identity checks. Do not infer
// authorization or local NTFS from text. Accept the exact DOS extended prefix.
inline std::optional<std::wstring> normalized_absolute(std::wstring_view input){
    if(input.empty()||input.size()>32750)return {};if(input.starts_with(L"\\\\?\\"))input.remove_prefix(4);
    if(input.size()<4||!((input[0]>=L'A'&&input[0]<=L'Z')||(input[0]>=L'a'&&input[0]<=L'z'))||input[1]!=L':'||input[2]!=L'\\')return {};
    for(size_t i=3;i<input.size();++i){auto c=input[i];if(c<32||std::wstring_view(L"/:*?\"<>|").find(c)!=std::wstring_view::npos)return {};}
    size_t pos=3;while(pos<input.size()){auto end=input.find(L'\\',pos);if(end==std::wstring_view::npos)end=input.size();auto part=input.substr(pos,end-pos);if(part.empty()||part==L"."||part==L".."||part.back()==L'.'||part.back()==L' ')return {};pos=end+1;}
    if(input.back()==L'\\')return {};return fold(input);
}
inline bool disjoint(std::wstring const&a,std::wstring const&b){return a!=b&&!a.starts_with(b+L"\\")&&!b.starts_with(a+L"\\");}
inline bool owner_profile(std::wstring_view p){return !p.empty()&&p.size()<=64&&std::all_of(p.begin(),p.end(),[](wchar_t c){return (c>=L'a'&&c<=L'z')||(c>=L'0'&&c<=L'9')||c==L'-';});}
inline bool valid(Request const&r){
    auto config=normalized_absolute(r.storage);if(!owner_profile(r.profile)||!config)return false;
    auto ownerRoot=normalized_absolute(r.workspace),ownerState=normalized_absolute(r.state),ownerRepository=normalized_absolute(r.repository);
    if(!ownerRoot||!ownerState||!ownerRepository||!disjoint(*config,*ownerRoot)||!disjoint(*config,*ownerState)||!disjoint(*config,*ownerRepository))return false;
    auto w=normalized_absolute(r.workspace),s=normalized_absolute(r.state),p=normalized_absolute(r.repository),o0=normalized_absolute(r.outputs[0]),o1=normalized_absolute(r.outputs[1]);
    if(!w||!s||!p||!o0||!o1||!disjoint(*w,*s)||!disjoint(*w,*p)||!disjoint(*s,*p)||!disjoint(*o0,*o1))return false;
    for(auto const& o:{*o0,*o1})if(!disjoint(o,*w)||!disjoint(o,*s)||!disjoint(o,*p))return false;
    if(r.compression!=L"raw"&&r.compression!=L"gzip"&&r.compression!=L"zstd")return false;
    for(auto const& x:r.sources)if(!leaf(x.leaf)||!physical_id(x.physicalId)||!digest(x.digest)||x.bytes>8u*1024u*1024u)return false;
    return fold(r.sources[0].leaf)!=fold(r.sources[1].leaf)&&r.sources[0].physicalId!=r.sources[1].physicalId;
}
inline std::optional<Args> put_arguments(Request const&r){if(!valid(r))return {};Args a{L"--desktop-profile",r.profile,L"--processor-family",L"cloudsync",L"--enroll-processor-family",L"managed-packed-data",L"--root",r.workspace,L"--state",r.state,L"--storage",r.storage,L"put-first",L"--workspace",r.workspace,L"--repository",r.repository,L"--select",r.sources[0].leaf,r.sources[1].leaf,L"--compression",r.compression};if(r.contentCrypt)a.push_back(L"--content-crypt");a.push_back(L"--execute");return a;}
inline std::optional<Args> read_arguments(Request const&r,size_t index){if(!valid(r)||index>=2)return {};return Args{L"--desktop-profile",r.profile,L"--processor-family",L"cloudsync",L"managed-packed-data",L"--root",r.workspace,L"--state",r.state,L"--storage",r.storage,L"read-first",L"--path",r.sources[index].leaf,L"--output",r.outputs[index],L"--execute"};}
inline bool natural(Child const&c,Args const&expected){return c.pid&&c.birth&&c.exactImage&&c.sameHeadPair&&c.natural&&c.completePipes&&c.unforced&&!c.exitCode&&c.observedArguments==expected&&!c.stdoutText.empty()&&c.stdoutText.size()<=16384;}
inline uint64_t integer(Json const&j,wchar_t const*k){double n=j.GetNamedNumber(k);if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)throw winrt::hresult_invalid_argument();return uint64_t(n);}
inline std::wstring str(Json const&j,wchar_t const*k){return std::wstring(j.GetNamedString(k));}
inline bool base(Json const&j,std::wstring_view status){return integer(j,L"schema")==1&&str(j,L"mode")==L"managed_packed_data"&&str(j,L"status")==status&&!j.GetNamedBoolean(L"automatic_sync")&&!j.GetNamedBoolean(L"ordinary_catalog_activated");}
// A verified result requires all three independent exact natural children and
// current ownership. A successful put alone is historical/inspect, not an
// invitation to retry. No path, key, or arbitrary child stderr is rendered.
inline std::optional<Verified> qualify(Request const&r,std::array<Child,3>const&children,std::array<ObservedOutput,2>const&outputs,bool currentOwner) noexcept{
    try{
        if(!currentOwner)return {};auto put=put_arguments(r);auto a=read_arguments(r,0),b=read_arguments(r,1);if(!put||!a||!b||!natural(children[0],*put)||!natural(children[1],*a)||!natural(children[2],*b))return {};
        for(size_t i=0;i<3;++i)for(size_t j=0;j<i;++j)if(children[i].pid==children[j].pid&&children[i].birth==children[j].birth)return {};
        auto j=Json::Parse(winrt::hstring(children[0].stdoutText));if(j.Size()!=9||!base(j,L"committed_baseline_observed")||!j.GetNamedBoolean(L"actual_data_pack")||integer(j,L"files")!=2||integer(j,L"pack_count")!=1)return {};
        auto v=j.GetNamedObject(L"verified");if(v.Size()!=8||integer(v,L"catalog_generation")!=1||integer(v,L"pack_manifest_generation")!=1)return {};
        Verified result;result.repositoryId=str(v,L"repository_id");result.catalogDigest=str(v,L"catalog_seal_digest");result.baselineDigest=str(v,L"baseline_seal_digest");result.packId=str(v,L"pack_id");result.manifestDigest=str(v,L"sealed_manifest_digest");
        for(auto const& d:{result.repositoryId,result.catalogDigest,result.baselineDigest,result.packId,result.manifestDigest})if(!digest(d))return {};
        auto rows=v.GetNamedArray(L"selected");if(rows.Size()!=2)return {};
        for(size_t i=0;i<2;++i){auto row=rows.GetObjectAt(static_cast<uint32_t>(i));if(row.Size()!=4)return {};auto& target=result.selected[i];target={str(row,L"path"),str(row,L"logical_id"),str(row,L"logical_digest"),integer(row,L"bytes")};if(target.leaf!=r.sources[i].leaf||target.digest!=r.sources[i].digest||target.bytes!=r.sources[i].bytes||!digest(target.logicalId))return {};
            auto read=Json::Parse(winrt::hstring(children[i+1].stdoutText));if(read.Size()!=18||!base(read,L"verified_readback")||integer(read,L"catalog_generation")!=1||integer(read,L"pack_manifest_generation")!=1||str(read,L"repository_id")!=result.repositoryId||str(read,L"catalog_seal_digest")!=result.catalogDigest||str(read,L"baseline_seal_digest")!=result.baselineDigest||str(read,L"pack_id")!=result.packId||str(read,L"sealed_manifest_digest")!=result.manifestDigest||str(read,L"path")!=target.leaf||str(read,L"logical_id")!=target.logicalId||str(read,L"logical_digest")!=target.digest||integer(read,L"bytes")!=target.bytes)return {};
            auto actual=normalized_absolute(str(read,L"output"));auto expected=normalized_absolute(r.outputs[i]);if(!actual||!expected||*actual!=*expected)return {};auto physical=str(read,L"output_file_id");auto const& observed=outputs[i];auto observedPath=normalized_absolute(observed.canonicalPath);if(!physical_id(physical)||physical==r.sources[0].physicalId||physical==r.sources[1].physicalId||!observed.heldCurrent||!observedPath||*observedPath!=*expected||observed.physicalId!=physical||observed.digest!=target.digest||observed.bytes!=target.bytes)return {};result.outputPhysicalIds[i]=physical;}
        if(result.selected[0].logicalId==result.selected[1].logicalId||result.outputPhysicalIds[0]==result.outputPhysicalIds[1])return {};return result;
    }catch(...){return {};}
}
inline std::wstring display(std::optional<Verified>const&r,bool zh){if(!r)return zh?L"尚无完整验证回执；如果已提交，请检查保留状态，不要自动重试。":L"No complete verified receipt. Inspect any retained state; do not retry automatically.";return zh?L"本次手动操作：2 个已选本地文件合为 1 个数据包，两个独立读取均已验证。未启用自动同步或旧仓库迁移。":L"Manual operation: two selected local files in one Data Pack, both independently read back. No automatic sync or old repository migration.";}
}
