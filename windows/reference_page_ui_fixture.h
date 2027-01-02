#pragma once
// Isolated synthetic presentation only. No network, real owner or mutation.
namespace reference_page_ui_fixture {
namespace P=reference_page_ui;
using J=P::J;using V=P::V;
using winrt::hstring;
inline std::wstring digest(wchar_t c){return std::wstring(64,c);}
inline std::wstring cursor(){return L"0000000000000001:"+digest(L'c');}
inline P::Binding scope(std::wstring const& root=L"synthetic-root"){
    return {root,L"synthetic-state",L"synthetic-storage",{3,4,5},true};
}
inline void put(J const& j,wchar_t const* k,std::wstring const& v){j.Insert(k,V::CreateStringValue(hstring(v)));}
inline void num(J const& j,wchar_t const* k,double v){j.Insert(k,V::CreateNumberValue(v));}
inline void flag(J const& j,wchar_t const* k,bool v){j.Insert(k,V::CreateBooleanValue(v));}
inline J summary(bool empty=false,bool ready=true){
    J j,b;put(j,L"reference_inventory_state",L"verified_readonly");put(j,L"reference_inventory_origin",L"cloudsync_owned_pack_reference");
    flag(j,L"reference_management_mutation_supported",false);flag(j,L"reference_history_page_supported",ready);flag(j,L"reference_recycle_page_supported",ready);
    num(j,L"expected_control_generation",3);num(j,L"expected_revision",4);num(j,L"expected_split_revision",5);
    num(b,L"head_generation",7);put(b,L"head_pointer_digest",digest(L'a'));flag(b,L"complete_for_selected_scope",true);
    num(b,L"selected_history_versions",empty?0:2);num(b,L"selected_trash_groups",empty?0:1);num(b,L"selected_trash_members",empty?0:2);
    j.Insert(L"reference_inventory",b);return j;
}
inline J page(P::Query const& q,bool empty=false){
    auto j=summary(empty);J b;
    put(j,L"reference_page_state",L"verified_readonly");put(b,L"origin",L"managed");put(b,L"reference_origin",L"cloudsync_owned_pack_reference");
    auto base=j.GetNamedObject(L"reference_inventory");
    for(auto key:{L"head_generation",L"head_pointer_digest",L"complete_for_selected_scope",L"selected_history_versions",L"selected_trash_groups",L"selected_trash_members"})b.Insert(key,base.GetNamedValue(key));
    flag(b,L"content_preview_qualified",false);flag(b,L"restore_qualified",false);flag(b,L"permanent_delete_qualified",false);
    winrt::Windows::Data::Json::JsonArray rows;
    bool more=false;if(!empty){
        J row;
        put(row,L"relative",L"docs/alpha.txt");
        if(q.kind==P::Kind::TrashGroups){
            put(row,L"kind",L"trash_group");put(row,L"group_token",digest(L'b'));num(row,L"members",2);
            row.Insert(L"stored_bytes",V::CreateNullValue());row.Insert(L"recycled_unix_ms",V::CreateNullValue());
        }else{
            const bool second=!q.cursor.empty()||(q.kind==P::Kind::HistoryVersion&&q.token==digest(L'e'));
            const auto version=second?2:1;put(row,L"logical_id",digest(L'f'));num(row,L"revision",version);num(row,L"logical_bytes",second?200:100);
            if(P::history(q.kind)){
                put(row,L"kind",L"history_version");put(row,L"version_token",digest(second?L'e':L'd'));more=q.kind==P::Kind::HistoryList&&!second;
            }else{
                put(row,L"kind",L"trash_member");put(row,L"member_token",digest(second?L'e':L'd'));flag(row,L"was_current",second);more=!second;
            }
        }
        rows.Append(row);
    }
    b.Insert(L"rows",rows);
    if(more)put(b,L"next_cursor",cursor());else b.Insert(L"next_cursor",V::CreateNullValue());
    j.Insert(L"reference_page",b);return j;
}
inline bool request_exact(P::Query const& q,P::Binding const& binding,P::Summary const& summary){
    try{
        auto r=P::request(binding,summary,q);
        const wchar_t* action=q.kind==P::Kind::HistoryList?L"history-list-versions":q.kind==P::Kind::HistoryVersion?L"history-preview-version":
            q.kind==P::Kind::TrashGroups?L"recycle-list":q.cursor.empty()?L"recycle-preview-group":L"recycle-list-members";
        if(r.GetNamedString(L"action")!=action||!owner_qualification_ui::same_revision(r,binding))return false;
        if(P::history(q.kind)){
            if(q.kind==P::Kind::HistoryVersion)return r.GetNamedString(L"history_logical_id")==hstring(q.logicalId)&&r.GetNamedString(L"history_version_token")==hstring(q.token);
            return r.GetNamedNumber(L"history_page_limit")==32&&(q.cursor.empty()?!r.HasKey(L"history_cursor"):r.GetNamedString(L"history_cursor")==hstring(q.cursor));
        }
        if(r.GetNamedString(L"recycle_origin")!=L"managed")return false;
        if(q.kind==P::Kind::TrashMembers&&r.GetNamedString(L"recycle_group_token")!=hstring(q.token))return false;
        return q.cursor.empty()?!r.HasKey(L"recycle_cursor"):r.GetNamedString(L"recycle_cursor")==hstring(q.cursor)&&r.GetNamedNumber(L"recycle_page_limit")==32;
    }catch(...){return false;}
}
} // namespace reference_page_ui_fixture
