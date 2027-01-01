#include <cassert>
#ifdef NDEBUG
#error packed manual contract requires assertions
#endif
#include "../windows/managed_packed_data_manual_contract.h"
using namespace managed_packed_data_manual;
using Value=winrt::Windows::Data::Json::JsonValue;
using Array=winrt::Windows::Data::Json::JsonArray;
static void putstr(Json const&j,wchar_t const*k,std::wstring const&v){j.SetNamedValue(k,Value::CreateStringValue(winrt::hstring(v)));}
static void number(Json const&j,wchar_t const*k,double v){j.SetNamedValue(k,Value::CreateNumberValue(v));}
static void boolean(Json const&j,wchar_t const*k,bool v){j.SetNamedValue(k,Value::CreateBooleanValue(v));}
static std::wstring h(wchar_t c){return std::wstring(64,c);}
static Json common(std::wstring const&status){Json j;number(j,L"schema",1);putstr(j,L"mode",L"managed_packed_data");putstr(j,L"status",status);boolean(j,L"automatic_sync",false);boolean(j,L"ordinary_catalog_activated",false);return j;}
static void exact_identity(Json const&j){putstr(j,L"repository_id",h(L'a'));number(j,L"catalog_generation",1);putstr(j,L"catalog_seal_digest",h(L'b'));putstr(j,L"baseline_seal_digest",h(L'c'));putstr(j,L"pack_id",h(L'd'));number(j,L"pack_manifest_generation",1);putstr(j,L"sealed_manifest_digest",h(L'e'));}
static Json put_json(Request const&r){auto j=common(L"committed_baseline_observed");boolean(j,L"actual_data_pack",true);number(j,L"files",2);number(j,L"pack_count",1);Json x;exact_identity(x);Array rows;for(size_t i=0;i<2;++i){Json row;putstr(row,L"path",r.sources[i].leaf);putstr(row,L"logical_id",h(i?L'2':L'1'));putstr(row,L"logical_digest",r.sources[i].digest);number(row,L"bytes",double(r.sources[i].bytes));rows.Append(row);}x.SetNamedValue(L"selected",rows);j.SetNamedValue(L"verified",x);return j;}
static Json read_json(Request const&r,size_t i){auto j=common(L"verified_readback");exact_identity(j);putstr(j,L"path",r.sources[i].leaf);putstr(j,L"logical_id",h(i?L'2':L'1'));putstr(j,L"logical_digest",r.sources[i].digest);number(j,L"bytes",double(r.sources[i].bytes));putstr(j,L"output",r.outputs[i]);putstr(j,L"output_file_id",i?L"00000001:0000000000000004":L"00000001:0000000000000003");return j;}
static Child natural_child(uint64_t pid,Args args,Json j){Child c;c.pid=pid;c.birth=100+pid;c.exactImage=c.sameHeadPair=c.natural=c.completePipes=c.unforced=true;c.observedArguments=std::move(args);c.stdoutText=std::wstring(j.Stringify());return c;}
int main(){winrt::init_apartment();{
    Request r;r.profile=L"synthetic-first";r.storage=L"D:\\own-config\\first.json";r.workspace=L"D:\\own\\work";r.state=L"D:\\own\\state";r.repository=L"D:\\own\\repo";r.outputs={L"D:\\own\\out\\one.bin",L"D:\\own\\out\\two.bin"};r.sources={Source{L"one.bin",L"00000001:0000000000000001",h(L'3'),4096},Source{L"two.bin",L"00000001:0000000000000002",h(L'4'),23}};r.compression=L"gzip";r.contentCrypt=true;
    assert(valid(r));auto a=put_arguments(r);auto b=read_arguments(r,0),c=read_arguments(r,1);assert(a&&b&&c&&a->size()==24&&a->at(0)==L"--desktop-profile"&&a->at(4)==L"--enroll-processor-family"&&a->at(13)==L"--workspace"&&a->at(18)==L"one.bin"&&a->at(19)==L"two.bin");
    std::array<Child,3> receipts{natural_child(1,*a,put_json(r)),natural_child(2,*b,read_json(r,0)),natural_child(3,*c,read_json(r,1))};
    std::array<ObservedOutput,2> observed{ObservedOutput{r.outputs[0],L"00000001:0000000000000003",r.sources[0].digest,r.sources[0].bytes,true},ObservedOutput{r.outputs[1],L"00000001:0000000000000004",r.sources[1].digest,r.sources[1].bytes,true}};
    auto ok=qualify(r,receipts,observed,true);assert(ok&&ok->selected[1].leaf==L"two.bin"&&display(ok,true).find(L"1 个数据包")!=std::wstring::npos);assert(!qualify(r,receipts,observed,false));
    auto bad=receipts;bad[2].birth=bad[1].birth;bad[2].pid=bad[1].pid;assert(!qualify(r,bad,observed,true));bad=receipts;bad[0].natural=false;assert(!qualify(r,bad,observed,true));bad=receipts;bad[1].observedArguments.back()=L"--unknown";assert(!qualify(r,bad,observed,true));
    auto j=read_json(r,1);putstr(j,L"baseline_seal_digest",h(L'9'));bad=receipts;bad[2].stdoutText=std::wstring(j.Stringify());assert(!qualify(r,bad,observed,true));
    j=read_json(r,0);putstr(j,L"output",r.outputs[1]);bad=receipts;bad[1].stdoutText=std::wstring(j.Stringify());assert(!qualify(r,bad,observed,true));
    j=read_json(r,0);putstr(j,L"output_file_id",r.sources[0].physicalId);bad=receipts;bad[1].stdoutText=std::wstring(j.Stringify());assert(!qualify(r,bad,observed,true));
    j=put_json(r);number(j,L"pack_count",2);bad=receipts;bad[0].stdoutText=std::wstring(j.Stringify());assert(!qualify(r,bad,observed,true));
    j=put_json(r);boolean(j,L"automatic_sync",true);bad=receipts;bad[0].stdoutText=std::wstring(j.Stringify());assert(!qualify(r,bad,observed,true));
    auto badObserved=observed;badObserved[0].digest=h(L'7');assert(!qualify(r,receipts,badObserved,true));badObserved=observed;badObserved[1].heldCurrent=false;assert(!qualify(r,receipts,badObserved,true));badObserved=observed;badObserved[1].physicalId=L"00000001:0000000000000005";assert(!qualify(r,receipts,badObserved,true));
    auto alias=r;alias.sources[1].leaf=L"ONE.BIN";assert(!put_arguments(alias));alias=r;alias.outputs[0]=L"D:\\own\\work\\new.bin";assert(!put_arguments(alias));alias=r;alias.sources[1].leaf=L"../other.bin";assert(!put_arguments(alias));alias=r;alias.sources[0].physicalId=L"00000000:0000000000000001";assert(!put_arguments(alias));alias=r;alias.sources[0].physicalId=L"00000001:0000000000000000";assert(!put_arguments(alias));alias=r;alias.outputs[1]=alias.outputs[0]+L"\\child.bin";assert(!put_arguments(alias));
}winrt::uninit_apartment();return 0;}
