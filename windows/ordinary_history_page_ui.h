#pragma once
#include "reference_page_ui.h" // shared bounded integer/digest/display-path primitives only
#include "browse_observe_ui.h"
#include <atomic>
#include <memory>
#include <vector>
#include <set>
#include <tuple>
#include <cwchar>

// Actual ordinary archive metadata. This is NOT a packed-reference parser:
// distinct owner subject, decimal cursor, version time and optional stored
// size. No content/restore/purge/activation permission is represented.
namespace ordinary_history_page_ui {
using J=winrt::Windows::Data::Json::JsonObject;
using V=winrt::Windows::Data::Json::JsonValue;
using T=winrt::Windows::Data::Json::JsonValueType;
using Binding=owner_qualification_ui::Binding;
using reference_inventory_ui::integer;
using reference_inventory_ui::exact_digest;
constexpr uint64_t maxExact=9007199254740991ULL;
struct Scope{
    Binding binding;
    std::wstring subject;
    std::optional<uint64_t> browseWorkspaceGeneration;
    bool operator==(Scope const&) const=default;
};
struct CancelToken{
    std::shared_ptr<std::atomic<bool>> cancelled=std::make_shared<std::atomic<bool>>(false);
    void cancel() const noexcept{if(cancelled)cancelled->store(true,std::memory_order_release);}
    bool is_cancelled() const noexcept{return !cancelled||cancelled->load(std::memory_order_acquire);}
};
struct RequestTicket{
    uint64_t generation=0;
    Scope scope;
    CancelToken token;
    bool active(uint64_t currentGeneration,Scope const& currentScope) const noexcept{
        return generation!=0&&generation==currentGeneration&&scope==currentScope&&!token.is_cancelled();
    }
};
inline bool ready(Scope const& scope){
    return owner_qualification_ui::valid_scope(scope.binding)&&scope.binding.revision.policy>0&&exact_digest(scope.subject);
}
inline Scope decode_scope(J const& response,Binding const& binding) noexcept{
    try{
        if(!owner_qualification_ui::valid_scope(binding)||!binding.revision.policy||
           !owner_qualification_ui::same_revision(response,binding)||
           !response.GetNamedBoolean(L"ordinary_history_metadata_supported")||
           !response.GetNamedBoolean(L"ordinary_history_metadata_readonly")||
           response.GetNamedString(L"ordinary_history_metadata_origin")!=L"cloudsync_owned_archive")return {};
        // A packed reference head must never become the ordinary archive route.
        if(response.HasKey(L"reference_inventory_origin"))return {};
        Scope out{binding,std::wstring(response.GetNamedString(L"ordinary_history_metadata_binding")),browse_observe_ui::owner_generation(response)};
        return ready(out)?out:Scope{};
    }catch(...){return {};}
}
enum class Kind{List,Version};
struct Query{
    Kind kind=Kind::List;
    std::wstring logicalId,versionToken,cursor,inventoryDigest;
    bool refresh=false;
    uint64_t snapshotEpoch=0;
    bool operator==(Query const&) const=default;
};
struct Row{
    std::wstring originalRelative,logicalId,versionToken;
    uint64_t unixMs=0;
    std::optional<uint64_t> storedBytes;
};
struct Page{
    std::vector<Row> rows;
    std::wstring nextCursor,inventoryDigest;
    std::optional<uint64_t> asOfUnixMs,snapshotEpoch,snapshotTtlMs,snapshotRows,snapshotEstimatedBytes;
    bool snapshotCached=false,snapshotHit=false,truncated=false;
    std::wstring degradedReason;
};
inline bool epoch_accepted(std::optional<uint64_t> responseEpoch,uint64_t highestSeenEpoch) noexcept{
    return !responseEpoch||*responseEpoch>=highestSeenEpoch;
}
inline bool valid_degraded_reason(std::wstring_view reason) noexcept{
    return reason.empty()||reason==L"row_cap_exceeded"||reason==L"memory_cap_exceeded"||reason==L"low_memory_fallback";
}
inline bool valid_cursor(std::wstring const& cursor){
    if(cursor.empty())return true;
    auto separator=cursor.find(L':');
    if(separator==0||separator==std::wstring::npos||separator>20||cursor[0]==L'0'||
       !exact_digest(cursor.substr(separator+1)))return false;
    uint64_t offset=0;
    for(size_t i=0;i<separator;++i){
        auto c=cursor[i];if(c<L'0'||c>L'9'||offset>(UINT64_MAX-uint64_t(c-L'0'))/10)return false;
        offset=offset*10+uint64_t(c-L'0');
    }
    return offset>0;
}
inline bool valid_query(Query const& q){
    if(!valid_cursor(q.cursor)||(!q.inventoryDigest.empty()&&!exact_digest(q.inventoryDigest))||
       q.snapshotEpoch>maxExact||(q.kind==Kind::Version&&q.snapshotEpoch))return false;
    if(q.refresh&&(!q.cursor.empty()||q.kind!=Kind::List||!q.versionToken.empty()))return false;
    if(q.kind==Kind::Version)return q.cursor.empty()&&exact_digest(q.logicalId)&&
        exact_digest(q.versionToken)&&exact_digest(q.inventoryDigest);
    return q.versionToken.empty()&&(q.logicalId.empty()||exact_digest(q.logicalId))&&
        ((q.cursor.empty()&&q.logicalId.empty())||exact_digest(q.inventoryDigest));
}
inline J request(Scope const& scope,Query const& q){
    if(!ready(scope)||!valid_query(q))throw std::runtime_error("ordinary history metadata query unavailable");
    J j;auto put=[&](wchar_t const* key,std::wstring const& value){j.Insert(key,V::CreateStringValue(winrt::hstring(value)));};
    auto const& b=scope.binding;
    put(L"root",b.root);put(L"state",b.state);put(L"storage",b.storage);
    j.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(b.revision.control)));
    j.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(b.revision.policy)));
    j.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(b.revision.split)));
    if(q.kind==Kind::List){
        put(L"action",L"history-list-versions");j.Insert(L"history_page_limit",V::CreateNumberValue(32));
        if(!q.logicalId.empty())put(L"history_logical_id",q.logicalId);
        if(!q.cursor.empty())put(L"history_cursor",q.cursor);
        if(scope.browseWorkspaceGeneration){
            browse_observe_ui::attach(j,*scope.browseWorkspaceGeneration,q.snapshotEpoch,q.refresh,scope.subject);
        }else{
            if(q.snapshotEpoch)throw std::runtime_error("asynchronous archive browse capability unavailable");
            if(q.refresh){
                j.Insert(L"refresh",V::CreateBooleanValue(true));
                j.Insert(L"history_refresh",V::CreateBooleanValue(true));
            }
        }
    }else{
        put(L"action",L"history-preview-version");put(L"history_logical_id",q.logicalId);put(L"history_version_token",q.versionToken);
    }
    return j;
}
inline std::optional<Row> decode_row(J const& item){
    Row row;
    row.originalRelative=std::wstring(item.GetNamedString(L"original_relative"));
    row.logicalId=std::wstring(item.GetNamedString(L"logical_id"));
    row.versionToken=std::wstring(item.GetNamedString(L"version_token"));
    const auto ms=integer(item,L"unix_ms",maxExact);
    if(!reference_page_ui::safe_display_path(row.originalRelative)||!exact_digest(row.logicalId)||
       !exact_digest(row.versionToken)||!ms||!item.HasKey(L"stored_bytes")||
       item.HasKey(L"archive_relative")||item.HasKey(L"object_id")||item.HasKey(L"object_version"))return {};
    row.unixMs=*ms;
    if(item.GetNamedValue(L"stored_bytes").ValueType()!=T::Null){
        row.storedBytes=integer(item,L"stored_bytes",maxExact);
        if(!row.storedBytes)return {};
    }
    return row;
}
inline bool decode_snapshot_meta(J const& response,Page& out) noexcept{
    try{
        auto optU64=[&](wchar_t const* key,std::optional<uint64_t>& dst)->bool{
            if(!response.HasKey(key)||response.GetNamedValue(key).ValueType()==T::Null)return true;
            auto v=integer(response,key,maxExact);if(!v)return false;dst=*v;return true;
        };
        auto optBool=[&](wchar_t const* key,bool& dst)->bool{
            if(!response.HasKey(key)||response.GetNamedValue(key).ValueType()==T::Null)return true;
            if(response.GetNamedValue(key).ValueType()!=T::Boolean)return false;
            dst=response.GetNamedBoolean(key);return true;
        };
        if(!optU64(L"as_of_unix_ms",out.asOfUnixMs)||!optU64(L"snapshot_epoch",out.snapshotEpoch)||
           !optU64(L"snapshot_ttl_ms",out.snapshotTtlMs)||!optU64(L"snapshot_rows",out.snapshotRows)||
           !optU64(L"snapshot_estimated_bytes",out.snapshotEstimatedBytes)||!optBool(L"snapshot_cached",out.snapshotCached)||
           !optBool(L"snapshot_hit",out.snapshotHit)||!optBool(L"truncated",out.truncated))return false;
        if(response.HasKey(L"degraded_reason")){
            auto val=response.GetNamedValue(L"degraded_reason");
            if(val.ValueType()==T::String){
                out.degradedReason=std::wstring(val.GetString());
                if(!valid_degraded_reason(out.degradedReason))return false;
            }else if(val.ValueType()!=T::Null)return false;
        }
        if(!out.truncated&&!out.degradedReason.empty())return false;
        return true;
    }catch(...){return false;}
}
inline std::optional<Page> decode(J const& response,Scope const& scope,Query const& q) noexcept{
    try{
        if(!ready(scope)||!valid_query(q)||!response.GetNamedBoolean(L"complete_owned_inventory"))return {};
        auto observed=decode_scope(response,scope.binding);
        if(q.kind==Kind::Version&&!observed.browseWorkspaceGeneration)
            observed.browseWorkspaceGeneration=scope.browseWorkspaceGeneration; // exact version preview remains on the existing qualified readonly route
        if(observed!=scope)return {};
        if(q.kind==Kind::List&&scope.browseWorkspaceGeneration&&
           (!q.snapshotEpoch||!browse_observe_ui::matches(response,*scope.browseWorkspaceGeneration,q.snapshotEpoch)))return {};
        Page out;out.inventoryDigest=std::wstring(response.GetNamedString(L"inventory_digest"));
        if(!exact_digest(out.inventoryDigest)||(!q.inventoryDigest.empty()&&!q.refresh&&q.inventoryDigest!=out.inventoryDigest))return {};
        if(!decode_snapshot_meta(response,out))return {};
        if(q.kind==Kind::Version){
            if(response.GetNamedBoolean(L"content_preview_available")||response.HasKey(L"rows")||response.HasKey(L"next_cursor"))return {};
            auto row=decode_row(response.GetNamedObject(L"version"));
            if(!row||row->logicalId!=q.logicalId||row->versionToken!=q.versionToken)return {};
            out.rows.push_back(std::move(*row));return out;
        }
        if(response.HasKey(L"version")||!response.HasKey(L"next_cursor"))return {};
        auto next=response.GetNamedValue(L"next_cursor");
        if(next.ValueType()==T::String)out.nextCursor=std::wstring(next.GetString());
        else if(next.ValueType()!=T::Null)return {};
        if(!valid_cursor(out.nextCursor)||(!out.nextCursor.empty()&&out.nextCursor==q.cursor))return {};
        // An uncached over-budget degraded response must clear next_cursor to null.
        if(out.truncated&&!out.snapshotCached&&!out.nextCursor.empty())return {};
        auto rows=response.GetNamedArray(L"rows");if(rows.Size()>32)return {};
        std::set<std::wstring> tokens;
        std::optional<std::pair<std::wstring,uint64_t>> previous;
        for(auto const& value:rows){
            if(value.ValueType()!=T::Object)return {};
            auto row=decode_row(value.GetObject());if(!row||(!q.logicalId.empty()&&row->logicalId!=q.logicalId)||
               !tokens.insert(row->versionToken).second)return {};
            auto key=std::pair{row->logicalId,row->unixMs};
            if(previous&&key<=*previous)return {};previous=std::move(key);
            out.rows.push_back(std::move(*row));
        }
        // Empty is a positive complete ordinary initial census only, never
        // a stale cursor, unknown filter or failed provider observation.
        if(out.rows.empty()&&(!q.cursor.empty()||!q.logicalId.empty()||!out.nextCursor.empty()))return {};
        return out;
    }catch(...){return {};}
}
inline std::optional<Page> fetch(Scope const& scope,Query const& q,CancelToken const& cancel) noexcept{
    try{
        if(cancel.is_cancelled())return {};
        auto j=request(scope,q);std::string response;std::wstring error;
        if(!desktop_ipc::processor_policy_json(winrt::to_string(j.Stringify()),response,error,
            scope.browseWorkspaceGeneration?150000:60000,scope.browseWorkspaceGeneration?cancel.cancelled.get():nullptr)||response.empty())return {};
        if(cancel.is_cancelled())return {};
        return decode(J::Parse(winrt::to_hstring(response)),scope,q);
    }catch(...){return {};}
}
inline std::optional<Page> fetch(Scope const& scope,Query const& q) noexcept{
    return fetch(scope,q,CancelToken{});
}
inline std::wstring time_text(uint64_t ms){
    constexpr uint64_t epoch=116444736000000000ULL;
    if(ms<=(UINT64_MAX-epoch)/10000){
        const auto ticks=epoch+ms*10000;
        FILETIME f{static_cast<DWORD>(ticks),static_cast<DWORD>(ticks>>32)};
        SYSTEMTIME t{};
        if(FileTimeToSystemTime(&f,&t)){
            wchar_t text[64]{};
            if(std::swprintf(text,64,L"%04u-%02u-%02u %02u:%02u:%02u.%03u UTC",
                unsigned(t.wYear),unsigned(t.wMonth),unsigned(t.wDay),unsigned(t.wHour),unsigned(t.wMinute),unsigned(t.wSecond),unsigned(t.wMilliseconds))>0)return text;
        }
    }
    return std::to_wstring(ms)+L" ms UTC";
}
inline std::wstring degraded_notice(std::wstring_view reason,bool zh){
    if(reason==L"row_cap_exceeded")return zh?L"结果已达有界快照行数上限，已降级为单页只读展示；点击“刷新快照”或按文件筛选。":L"Snapshot row cap reached; degraded to bounded single-page read. Use Refresh snapshot or filter by file.";
    if(reason==L"memory_cap_exceeded")return zh?L"结果已达有界快照内存上限，未在内存保留整表；点击“刷新快照”或按文件筛选。":L"Snapshot memory cap reached; full listing not retained in memory. Use Refresh snapshot or filter by file.";
    if(reason==L"low_memory_fallback")return zh?L"低内存模式：已启用有界截断展示。":L"Low-memory mode: bounded truncated view active.";
    return zh?L"已达有界快照上限，列表已截断。":L"Bounded snapshot limit reached; listing truncated.";
}
inline std::wstring snapshot_summary(Page const& page,bool zh){
    std::wstring out;
    if(page.asOfUnixMs){
        out+=(zh?L"快照时间：":L"As-of snapshot: ")+time_text(*page.asOfUnixMs);
    }
    if(page.snapshotEpoch){
        if(!out.empty())out+=L"  ·  ";
        out+=(zh?L"代次 #":L"Epoch #")+std::to_wstring(*page.snapshotEpoch);
    }
    if(page.snapshotCached){
        if(!out.empty())out+=L"  ·  ";
        out+=page.snapshotHit?(zh?L"命中绑定快照":L"Bound snapshot page"):(zh?L"已建立只读快照":L"Read-only snapshot created");
    }
    if(page.truncated){
        if(!out.empty())out+=L"\n";
        out+=degraded_notice(page.degradedReason,zh);
    }
    return out;
}
inline std::wstring display(Row const& row,bool zh){
    return row.originalRelative+L"  ·  "+time_text(row.unixMs)+L"  ·  "+
        (row.storedBytes?std::to_wstring(*row.storedBytes)+(zh?L" 存储字节":L" stored bytes"):
        (zh?L"占用空间未知":L"stored size unknown"));
}
} // namespace ordinary_history_page_ui
