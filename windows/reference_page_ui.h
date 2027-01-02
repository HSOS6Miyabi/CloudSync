#pragma once
#include "reference_inventory_ui.h"
#include "owner_qualification_ui.h"
#include <vector>
#include <set>
#include <string_view>

// Existing owner OP11 read-only metadata extension. This parser cannot
// qualify ordinary history/recycle or grant any operation/manipulation right.
namespace reference_page_ui {
using J=winrt::Windows::Data::Json::JsonObject;
using V=winrt::Windows::Data::Json::JsonValue;
using T=winrt::Windows::Data::Json::JsonValueType;
using Summary=reference_inventory_ui::Summary;
using Binding=owner_qualification_ui::Binding;
enum class Kind { HistoryList, HistoryVersion, TrashGroups, TrashMembers };
struct Query {
    Kind kind=Kind::HistoryList;
    std::wstring logicalId,token,cursor;
    bool operator==(Query const&) const=default;
};
struct Row {
    std::wstring relative,logicalId,token;
    uint64_t revision=0,logicalBytes=0,members=0;
    bool wasCurrent=false;
};
struct Page {
    std::vector<Row> rows;
    std::wstring nextCursor;
};
inline bool history(Kind k) noexcept{return k==Kind::HistoryList||k==Kind::HistoryVersion;}
inline bool ready(Summary const& summary,Binding const& binding,Kind k){
    return summary.state==reference_inventory_ui::State::VerifiedReadonly&&
        reference_inventory_ui::exact_digest(summary.headDigest)&&owner_qualification_ui::valid_scope(binding)&&
        binding.revision.policy>0&&(history(k)?summary.historyPage:summary.recyclePage);
}
inline bool valid_cursor(std::wstring const& cursor){
    if(cursor.empty())return true;
    if(cursor.size()!=81||cursor[16]!=L':'||!reference_inventory_ui::exact_digest(cursor.substr(17)))return false;
    bool nonzero=false;
    for(size_t i=0;i<16;++i){auto c=cursor[i];if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;nonzero|=c!=L'0';}
    return nonzero;
}
inline bool valid_query(Query const& q){
    if(!valid_cursor(q.cursor))return false;
    switch(q.kind){
    case Kind::HistoryList:return q.logicalId.empty()&&q.token.empty();
    case Kind::HistoryVersion:return q.cursor.empty()&&reference_inventory_ui::exact_digest(q.logicalId)&&reference_inventory_ui::exact_digest(q.token);
    case Kind::TrashGroups:return q.logicalId.empty()&&q.token.empty();
    case Kind::TrashMembers:return q.logicalId.empty()&&reference_inventory_ui::exact_digest(q.token);
    }
    return false;
}
inline J request(Binding const& binding,Summary const& summary,Query const& q){
    if(!ready(summary,binding,q.kind)||!valid_query(q))throw std::runtime_error("reference metadata query unavailable");
    J j;
    auto put=[&](wchar_t const* key,std::wstring const& value){j.Insert(key,V::CreateStringValue(winrt::hstring(value)));};
    put(L"root",binding.root);put(L"state",binding.state);put(L"storage",binding.storage);
    j.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(binding.revision.control)));
    j.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(binding.revision.policy)));
    j.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(binding.revision.split)));
    switch(q.kind){
    case Kind::HistoryList:
        put(L"action",L"history-list-versions");j.Insert(L"history_page_limit",V::CreateNumberValue(32));
        if(!q.cursor.empty())put(L"history_cursor",q.cursor);break;
    case Kind::HistoryVersion:
        put(L"action",L"history-preview-version");put(L"history_logical_id",q.logicalId);put(L"history_version_token",q.token);break;
    case Kind::TrashGroups:
        put(L"action",L"recycle-list");put(L"recycle_origin",L"managed");
        j.Insert(L"recycle_page_limit",V::CreateNumberValue(32));if(!q.cursor.empty())put(L"recycle_cursor",q.cursor);break;
    case Kind::TrashMembers:
        put(L"action",q.cursor.empty()?L"recycle-preview-group":L"recycle-list-members");
        put(L"recycle_origin",L"managed");put(L"recycle_group_token",q.token);
        if(!q.cursor.empty()){j.Insert(L"recycle_page_limit",V::CreateNumberValue(32));put(L"recycle_cursor",q.cursor);}break;
    }
    return j;
}
inline bool safe_display_path(std::wstring const& p){
    if(p.empty()||p.size()>8192)return false;
    for(auto c:p)if(c<32||c==127)return false;
    return true;
}
inline std::optional<Page> decode(J const& response,Summary const& expected,Binding const& binding,Query const& q) noexcept{
    try{
        if(!ready(expected,binding,q.kind)||!valid_query(q)||!owner_qualification_ui::same_revision(response,binding)||
           reference_inventory_ui::decode(response)!=expected||
           response.GetNamedString(L"reference_page_state")!=L"verified_readonly")return {};
        auto body=response.GetNamedObject(L"reference_page");
        if(body.GetNamedString(L"origin")!=L"managed"||body.GetNamedString(L"reference_origin")!=L"cloudsync_owned_pack_reference"||
           !body.GetNamedBoolean(L"complete_for_selected_scope")||body.GetNamedBoolean(L"content_preview_qualified")||
           body.GetNamedBoolean(L"restore_qualified")||body.GetNamedBoolean(L"permanent_delete_qualified")||
           body.GetNamedString(L"head_pointer_digest")!=winrt::hstring(expected.headDigest))return {};
        using reference_inventory_ui::integer;
        constexpr uint64_t maxExact=9007199254740991ULL,maxRefs=1000000;
        if(integer(body,L"head_generation",maxExact)!=expected.generation||
           integer(body,L"selected_history_versions",maxRefs)!=expected.historyVersions||
           integer(body,L"selected_trash_groups",maxRefs)!=expected.trashGroups||
           integer(body,L"selected_trash_members",maxRefs)!=expected.trashMembers)return {};
        Page out;
        if(!body.HasKey(L"next_cursor"))return {};
        auto next=body.GetNamedValue(L"next_cursor");
        if(next.ValueType()==T::String)out.nextCursor=std::wstring(next.GetString());
        else if(next.ValueType()!=T::Null)return {};
        if(!valid_cursor(out.nextCursor)||(!out.nextCursor.empty()&&out.nextCursor==q.cursor))return {};
        auto rows=body.GetNamedArray(L"rows");
        if(rows.Size()>32)return {};
        std::set<std::wstring> tokens;
        for(auto const& value:rows){
            if(value.ValueType()!=T::Object)return {};
            auto item=value.GetObject();auto kind=item.GetNamedString(L"kind");
            Row row;row.relative=std::wstring(item.GetNamedString(L"relative"));
            if(!safe_display_path(row.relative))return {};
            if(q.kind==Kind::TrashGroups){
                if(kind!=L"trash_group"||item.GetNamedValue(L"stored_bytes").ValueType()!=T::Null||
                   item.GetNamedValue(L"recycled_unix_ms").ValueType()!=T::Null)return {};
                row.token=std::wstring(item.GetNamedString(L"group_token"));
                auto n=integer(item,L"members",maxRefs);if(!n||!*n||*n>expected.trashMembers)return {};
                row.members=*n;
            }else{
                if(history(q.kind)?kind!=L"history_version":kind!=L"trash_member")return {};
                row.logicalId=std::wstring(item.GetNamedString(L"logical_id"));
                row.token=std::wstring(item.GetNamedString(history(q.kind)?L"version_token":L"member_token"));
                auto r=integer(item,L"revision",maxExact),bytes=integer(item,L"logical_bytes",maxExact);
                if(!r||!*r||!bytes||!reference_inventory_ui::exact_digest(row.logicalId))return {};
                row.revision=*r;row.logicalBytes=*bytes;
                if(q.kind==Kind::TrashMembers)row.wasCurrent=item.GetNamedBoolean(L"was_current");
                if(q.kind==Kind::HistoryVersion&&(row.logicalId!=q.logicalId||row.token!=q.token))return {};
            }
            if(!reference_inventory_ui::exact_digest(row.token)||!tokens.insert(row.token).second)return {};
            out.rows.push_back(std::move(row));
        }
        if(q.kind==Kind::HistoryVersion&&(out.rows.size()!=1||!out.nextCursor.empty()))return {};
        if(q.kind==Kind::TrashMembers&&out.rows.empty())return {};
        const uint64_t total=history(q.kind)?expected.historyVersions:
            (q.kind==Kind::TrashGroups?expected.trashGroups:expected.trashMembers);
        if(out.rows.size()>total)return {};
        // A confirmed zero is the only empty initial root page. A stale or
        // forged cursor cannot turn an unknown/nonempty inventory into zero.
        if(out.rows.empty()&&(!q.cursor.empty()||total!=0||!out.nextCursor.empty()))return {};
        return out;
    }catch(...){return {};}
}
inline std::optional<Page> fetch(Binding const& binding,Summary const& summary,Query const& q) noexcept{
    try{
        auto j=request(binding,summary,q);std::string response;std::wstring error;
        if(!desktop_ipc::processor_policy_json(winrt::to_string(j.Stringify()),response,error,60000)||response.empty())return {};
        return decode(J::Parse(winrt::to_hstring(response)),summary,binding,q);
    }catch(...){return {};}
}
inline std::wstring display(Row const& row,Kind kind,bool zh){
    if(kind==Kind::TrashGroups)return row.relative+L"  ·  "+std::to_wstring(row.members)+
        (zh?L" 个成员引用；占用空间未知，回收时间未知。":L" member references; stored size unknown, deletion time unknown.");
    auto kindText=kind==Kind::TrashMembers?(row.wasCurrent?(zh?L"回收前当前版本":L"current before recycle"):(zh?L"旧版本":L"old version")):(zh?L"历史版本":L"history version");
    return row.relative+L"  ·  "+kindText+(zh?L" #":L" #")+std::to_wstring(row.revision)+L"  ·  "+
        std::to_wstring(row.logicalBytes)+(zh?L" 逻辑字节":L" logical bytes");
}
} // namespace reference_page_ui
