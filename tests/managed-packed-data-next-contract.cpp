#include <cassert>
#ifdef NDEBUG
#error packed next contract requires assertions
#endif
#include "../windows/managed_packed_data_next_contract.h"
using namespace managed_packed_data_next;
using Value=winrt::Windows::Data::Json::JsonValue;
using Array=winrt::Windows::Data::Json::JsonArray;
static void putstr(Json const&j,wchar_t const*k,std::wstring const&v){j.SetNamedValue(k,Value::CreateStringValue(winrt::hstring(v)));}
static void num(Json const&j,wchar_t const*k,double n){j.SetNamedValue(k,Value::CreateNumberValue(n));}
static void boolean(Json const&j,wchar_t const*k,bool v){j.SetNamedValue(k,Value::CreateBooleanValue(v));}
static std::wstring h(wchar_t c){return std::wstring(64,c);}
static Json common(RequestNext const&r,ObservedScope const&s,std::wstring const&status){Json j;num(j,L"schema",1);putstr(j,L"mode",L"managed_packed_data_next");putstr(j,L"status",status);boolean(j,L"automatic_sync",false);boolean(j,L"ordinary_catalog_activated",false);putstr(j,L"repository_id",r.repositoryId);putstr(j,L"prior_catalog_seal_digest",r.priorCatalogDigest);putstr(j,L"prior_baseline_seal_digest",r.priorBaselineDigest);num(j,L"catalog_generation",2);putstr(j,L"catalog_seal_digest",s.catalogDigest);putstr(j,L"baseline_seal_digest",s.baselineDigest);return j;}
static void set_anchor(Json const&j,Anchor const&a){putstr(j,L"path",a.path);putstr(j,L"logical_id",a.logicalId);putstr(j,L"logical_digest",a.digest);putstr(j,L"pack_id",a.packId);putstr(j,L"sealed_manifest_digest",a.manifestDigest);num(j,L"bytes",double(a.bytes));num(j,L"pack_manifest_generation",double(a.manifestGeneration));}
static Child child(uint64_t pid,Args args,Json j){Child c;c.pid=pid;c.birth=pid+100;c.exactImage=c.sameHeadPair=c.natural=c.completePipes=c.unforced=true;c.observedArguments=std::move(args);c.stdoutText=std::wstring(j.Stringify());return c;}
int main(){winrt::init_apartment();{
    RequestNext r;r.profile=L"synthetic-next";r.storage=L"D:\\own-config\\next.json";r.workspace=L"D:\\own\\work";r.state=L"D:\\own\\state";r.repository=L"D:\\own\\repo";r.folder=L"Docs";r.repositoryId=h(L'a');r.priorCatalogDigest=h(L'b');r.priorBaselineDigest=h(L'c');
    r.old={L"Docs/old.bin",h(L'1'),h(L'2'),h(L'3'),h(L'4'),8192,1};r.oldPhysicalId=L"00000001:0000000000000001";r.newSources={Source{L"newA.bin",L"00000001:0000000000000002",h(L'5'),4096},Source{L"newB.bin",L"00000001:0000000000000003",h(L'6'),23}};r.outputs={L"D:\\own\\out\\old.bin",L"D:\\own\\out\\newA.bin"};
    ObservedScope scope{r.repositoryId,r.priorCatalogDigest,r.priorBaselineDigest,h(L'd'),h(L'e'),r.old,true,true};std::array<Anchor,2> added{Anchor{L"Docs/newA.bin",h(L'7'),h(L'5'),h(L'8'),h(L'9'),4096,2},Anchor{L"Docs/newB.bin",h(L'f'),h(L'6'),h(L'8'),h(L'9'),23,2}};
    auto p=put_next_arguments(r),a=read_next_arguments(r,0),b=read_next_arguments(r,1);assert(p&&a&&b&&p->at(0)==L"--desktop-profile"&&p->at(11)==L"put-next"&&a->at(13)==r.old.path&&b->at(13)==added[0].path);
    auto put=common(r,scope,L"committed_baseline_observed");num(put,L"files",2);Array rows;for(auto const&x:added){Json j;set_anchor(j,x);rows.Append(j);}put.SetNamedValue(L"selected",rows);
    auto make_read=[&](size_t i){auto j=common(r,scope,L"verified_readback");set_anchor(j,i==0?r.old:added[0]);putstr(j,L"output",r.outputs[i]);putstr(j,L"output_file_id",i==0?L"00000001:0000000000000004":L"00000001:0000000000000005");return j;};
    std::array<Child,3> receipts{child(1,*p,put),child(2,*a,make_read(0)),child(3,*b,make_read(1))};std::array<ObservedOutput,2> outputs{ObservedOutput{r.outputs[0],L"00000001:0000000000000004",r.old.digest,r.old.bytes,true},ObservedOutput{r.outputs[1],L"00000001:0000000000000005",added[0].digest,added[0].bytes,true}};
    auto ok=qualify_next(r,receipts,outputs,scope);assert(ok&&ok->old.manifestGeneration==1&&ok->appended[0].manifestGeneration==2&&display_next(ok,true).find(L"第二代")!=std::wstring::npos);
    auto badScope=scope;badScope.heldCurrent=false;assert(!qualify_next(r,receipts,outputs,badScope));badScope=scope;badScope.old.manifestDigest=h(L'a');assert(!qualify_next(r,receipts,outputs,badScope));badScope=scope;badScope.catalogDigest=h(L'1');assert(!qualify_next(r,receipts,outputs,badScope));
    auto bad=receipts;bad[2].pid=bad[1].pid;bad[2].birth=bad[1].birth;assert(!qualify_next(r,bad,outputs,scope));bad=receipts;bad[0].observedArguments.back()=L"--retry";assert(!qualify_next(r,bad,outputs,scope));
    auto j=make_read(0);num(j,L"pack_manifest_generation",2);bad=receipts;bad[1].stdoutText=std::wstring(j.Stringify());assert(!qualify_next(r,bad,outputs,scope));j=make_read(1);putstr(j,L"pack_id",r.old.packId);bad=receipts;bad[2].stdoutText=std::wstring(j.Stringify());assert(!qualify_next(r,bad,outputs,scope));
    j=make_read(1);putstr(j,L"repository_id",h(L'5'));bad=receipts;bad[2].stdoutText=std::wstring(j.Stringify());assert(!qualify_next(r,bad,outputs,scope));j=make_read(1);putstr(j,L"prior_baseline_seal_digest",h(L'5'));bad=receipts;bad[2].stdoutText=std::wstring(j.Stringify());assert(!qualify_next(r,bad,outputs,scope));
    auto badOutputs=outputs;badOutputs[1].digest=h(L'3');assert(!qualify_next(r,receipts,badOutputs,scope));badOutputs=outputs;badOutputs[1].heldCurrent=false;assert(!qualify_next(r,receipts,badOutputs,scope));
    auto alias=r;alias.newSources[0].leaf=L"OLD.BIN";assert(!put_next_arguments(alias));alias=r;alias.outputs[1]=alias.outputs[0]+L"\\child.bin";assert(!put_next_arguments(alias));alias=r;alias.oldPhysicalId=L"00000000:0000000000000001";assert(!put_next_arguments(alias));
}winrt::uninit_apartment();return 0;}