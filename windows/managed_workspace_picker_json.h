#pragma once
// Strict JSON wire conversion for the separate read-only Managed picker.
// No process launch, credential retrieval or UI/active policy wiring.
#include "managed_workspace_picker_contract.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <cmath>
#include <stdexcept>
namespace managed_workspace_picker {
namespace wire {
using Json=winrt::Windows::Data::Json::JsonObject;
using Value=winrt::Windows::Data::Json::JsonValue;
using Array=winrt::Windows::Data::Json::JsonArray;
using Type=winrt::Windows::Data::Json::JsonValueType;
inline std::uint64_t number(Json const& j,wchar_t const* key,std::uint64_t cap){
    double n=j.GetNamedNumber(key);if(!std::isfinite(n)||n<0||n>static_cast<double>(cap)||std::floor(n)!=n)throw std::runtime_error("invalid read-only workspace number");return static_cast<std::uint64_t>(n);
}
inline void fields(Json const& j,std::uint32_t count){if(j.Size()!=count)throw std::runtime_error("invalid read-only workspace fields");}
inline std::wstring string(Json const& j,wchar_t const* key,std::size_t cap=8192){auto s=j.GetNamedString(key);if(winrt::to_string(s).size()>cap)throw std::runtime_error("invalid read-only workspace string bound");return std::wstring(s);}
inline std::optional<ContentConfiguration> parse_content_configuration(Json const& profile){
    try{ContentConfiguration c{profile.GetNamedBoolean(L"content_crypt"),string(profile,L"compression",16)};
        return content_configuration_valid(c)?std::optional<ContentConfiguration>{std::move(c)}:std::nullopt;
    }catch(...){return std::nullopt;}
}
inline Context parse_context(Json const& j){
    fields(j,3);if(number(j,L"schema",1)!=1)throw std::runtime_error("invalid context schema");
    auto c=j.GetNamedObject(L"catalog");fields(c,3);if(number(c,L"schema",1)!=1)throw std::runtime_error("invalid catalog schema");
    Context result{number(c,L"generation",max_generation),string(c,L"profile_scope",64),string(j,L"local_inventory",64)};
    if(!valid(result))throw std::runtime_error("invalid context");return result;
}
inline Json encode_context(Context const& c){
    if(!valid(c))throw std::runtime_error("invalid context");
    Json catalog;catalog.Insert(L"schema",Value::CreateNumberValue(1));catalog.Insert(L"profile_scope",Value::CreateStringValue(winrt::hstring(c.profileScope)));
    catalog.Insert(L"generation",Value::CreateNumberValue(static_cast<double>(c.generation)));
    Json j;j.Insert(L"schema",Value::CreateNumberValue(1));j.Insert(L"catalog",catalog);j.Insert(L"local_inventory",Value::CreateStringValue(winrt::hstring(c.localInventory)));return j;
}
inline Row parse_row(Json const& j){
    fields(j,7);auto kind=string(j,L"kind",16);auto presence=string(j,L"presence",16);
    if(kind!=L"directory"&&kind!=L"file")throw std::runtime_error("invalid workspace kind");
    if(presence!=L"local"&&presence!=L"remote"&&presence!=L"both")throw std::runtime_error("invalid workspace presence");
    return {string(j,L"path"),string(j,L"label"),kind==L"directory"?Kind::Directory:Kind::File,
       presence==L"local"?Presence::Local:presence==L"remote"?Presence::Remote:Presence::Both,
       j.GetNamedBoolean(L"local_explicit"),j.GetNamedBoolean(L"remote_explicit"),j.GetNamedBoolean(L"has_children")};
}
inline std::optional<Page> parse_page(std::string_view raw,Request const& request,TransportReceipt const& receipt){
    if(raw.size()!=receipt.stdoutBytes||!transport_accept(request,receipt)||request.operation!=Operation::Tree)return std::nullopt;
    try{
        auto j=Json::Parse(winrt::to_hstring(raw));fields(j,7);if(number(j,L"schema",1)!=1)return std::nullopt;
        Page p;p.context=parse_context(j.GetNamedObject(L"context"));p.parent=string(j,L"parent");
        p.selectionCommit=j.GetNamedBoolean(L"selection_commit");p.syncedOrDeleted=j.GetNamedBoolean(L"synced_or_deleted");
        auto next=j.GetNamedValue(L"next_offset");if(next.ValueType()!=Type::Null)p.nextOffset=static_cast<std::uint32_t>(number(j,L"next_offset",offset_max));
        auto rows=j.GetNamedArray(L"entries");if(rows.Size()>page_max)return std::nullopt;
        for(auto const& row:rows)p.rows.push_back(parse_row(row.GetObject()));
        return page_valid(p,request)?std::optional<Page>(std::move(p)):std::nullopt;
    }catch(...){return std::nullopt;}
}
inline Counts parse_counts(Json const& j){
    fields(j,3);return {static_cast<std::uint32_t>(number(j,L"included",offset_max)),static_cast<std::uint32_t>(number(j,L"traverse_only",offset_max)),static_cast<std::uint32_t>(number(j,L"excluded",offset_max))};
}
inline PresenceCounts parse_presence(Json const& j){fields(j,3);return {parse_counts(j.GetNamedObject(L"local")),parse_counts(j.GetNamedObject(L"remote")),parse_counts(j.GetNamedObject(L"both"))};}
// Current UI design supports only explicit directory choices. This does not
// persist, activate or convert a draft into a write authorization.
inline std::optional<Request> make_preview(Session const& session){
    if(session.state()!=State::Ready||!session.context()||session.selected().size()>4096)return std::nullopt;
    try{
        Array roots;for(auto const& path:session.selected()){if(!logical_path(path))return std::nullopt;roots.Append(Value::CreateStringValue(winrt::hstring(path)));}
        Json selection;selection.Insert(L"mode",Value::CreateStringValue(L"only"));selection.Insert(L"value",roots);
        Json draft;draft.Insert(L"context",encode_context(*session.context()));draft.Insert(L"selection",selection);
        auto expected=canonical_only(session.selected());if(!expected)return std::nullopt;
        Request request;request.operation=Operation::Preview;request.context=session.context();request.stdinJson=winrt::to_string(draft.Stringify());request.expectedRoots=std::move(*expected);
        if(!request_valid(request))return std::nullopt;return request;
    }catch(...){return std::nullopt;}
}
// Re-read exactly the submitted stdin object, not merely the UI's remembered
// roots: a mismatched typed request cannot borrow another canonical summary.
inline bool preview_request_provenance(Request const& request){
    if(!request_valid(request)||request.operation!=Operation::Preview||!request.context)return false;
    try{
        auto draft=Json::Parse(winrt::to_hstring(request.stdinJson));fields(draft,2);
        if(parse_context(draft.GetNamedObject(L"context"))!=*request.context)return false;
        auto selection=draft.GetNamedObject(L"selection");fields(selection,2);if(selection.GetNamedString(L"mode")!=L"only")return false;
        auto values=selection.GetNamedArray(L"value");if(values.Size()>4096)return false;
        std::vector<std::wstring> roots;
        for(auto const& value:values){auto text=value.GetString();if(winrt::to_string(text).size()>8192)return false;roots.emplace_back(text);}
        auto canonical=canonical_only(roots);return canonical&&*canonical==request.expectedRoots;
    }catch(...){return false;}
}inline std::optional<Preview> parse_preview(std::string_view raw,Request const& request,TransportReceipt const& receipt){
    if(raw.size()!=receipt.stdoutBytes||!transport_accept(request,receipt)||!preview_request_provenance(request))return std::nullopt;
    try{
        auto j=Json::Parse(winrt::to_hstring(raw));fields(j,6);Preview p;p.context=parse_context(j.GetNamedObject(L"context"));
        p.files=parse_presence(j.GetNamedObject(L"files"));p.explicitDirectories=parse_presence(j.GetNamedObject(L"explicit_directories"));
        p.selectionCommit=j.GetNamedBoolean(L"selection_commit");p.syncedOrDeleted=j.GetNamedBoolean(L"synced_or_deleted");
        auto choice=j.GetNamedObject(L"selection");fields(choice,2);if(choice.GetNamedString(L"mode")!=L"only")return std::nullopt;
        auto roots=choice.GetNamedArray(L"value");if(roots.Size()>4096)return std::nullopt;
        for(auto const& value:roots){auto text=value.GetString();if(winrt::to_string(text).size()>8192)return std::nullopt;p.canonicalRoots.emplace_back(text);}
        return preview_valid(p,request)?std::optional<Preview>(std::move(p)):std::nullopt;
    }catch(...){return std::nullopt;}
}
}
}