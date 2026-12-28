#include "../windows/managed_split_layout_receipt.h"
#include <stdexcept>
using namespace managed_split_layout_receipt;
void require(bool ok){if(!ok)throw std::runtime_error("managed V3 layout receipt display");}
int main(){
    winrt::init_apartment();
    using Value=winrt::Windows::Data::Json::JsonValue;
    auto number=[](uint64_t n){return Value::CreateNumberValue(static_cast<double>(n));};
    auto digestValue=Value::CreateStringValue(winrt::hstring(std::wstring(64,L'a')));
    Json j,v;
    j.Insert(L"mode",Value::CreateStringValue(L"managed_split_v3"));
    j.Insert(L"status",Value::CreateStringValue(L"committed_baseline_observed"));
    for(auto key:{L"logical_id",L"proposal",L"baseline_digest"})j.Insert(key,digestValue);
    j.Insert(L"generation",number(1));j.Insert(L"catalog_attached",Value::CreateBooleanValue(true));
    j.Insert(L"automatic_sync",Value::CreateBooleanValue(false));j.Insert(L"explorer_badge_published",Value::CreateBooleanValue(false));
    v.Insert(L"catalog_seal_digest",digestValue);v.Insert(L"sealed_manifest_digest",digestValue);
    v.Insert(L"part_bytes",number(4194304));v.Insert(L"logical_bytes",number(4194321));v.Insert(L"wire_bytes",number(4194321));
    v.Insert(L"data_parts",number(2));v.Insert(L"physical_members",number(3));j.Insert(L"verified_layout",v);
    auto parse=[&](bool gate=true){auto raw=j.Stringify();return parse_sync_first_stdout(std::wstring_view(raw.c_str(),raw.size()),gate);};
    auto result=parse();require(result&&result->parts==2&&result->physicalMembers==3);
    require(display(result,false).find(L"no Explorer badge published")!=std::wstring::npos);
    require(display(result,true).find(L"未发布资源管理器标记")!=std::wstring::npos);
    require(!parse(false));
    j.Insert(L"explorer_badge_published",Value::CreateBooleanValue(true));require(!parse());j.Insert(L"explorer_badge_published",Value::CreateBooleanValue(false));
    v.Insert(L"data_parts",number(3));require(!parse());v.Insert(L"data_parts",number(2));
    v.Insert(L"part_bytes",number(8388608));require(!parse());v.Insert(L"logical_bytes",number(8388625));v.Insert(L"wire_bytes",number(8388625));require(parse().has_value());
    v.Insert(L"physical_members",number(2));require(!parse());v.Insert(L"physical_members",number(129));require(!parse());v.Insert(L"physical_members",number(4));require(!parse());v.Insert(L"physical_members",number(3));
    v.Insert(L"logical_bytes",number(128ull*8388608));v.Insert(L"wire_bytes",number(128ull*8388608));v.Insert(L"data_parts",number(128));v.Insert(L"physical_members",number(129));require(!parse());v.Insert(L"physical_members",number(4));require(!parse());
    v.Insert(L"logical_bytes",number(8388625));v.Insert(L"wire_bytes",number(8388625));v.Insert(L"data_parts",number(2));v.Insert(L"physical_members",number(3));
    j.Insert(L"catalog_attached",Value::CreateBooleanValue(false));require(!parse());j.Insert(L"catalog_attached",Value::CreateBooleanValue(true));
    j.Insert(L"status",Value::CreateStringValue(L"held_after_attempt"));require(!parse());
    require(display({},false).find(L"before any retry")!=std::wstring::npos);
}
