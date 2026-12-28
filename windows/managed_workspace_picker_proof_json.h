#pragma once
// Versioned proof wire parser: backend Rust canonical keys remain distinct
// from display names. No native fold and no active policy or child launch.
#include "managed_workspace_picker_proof_contract.h"
#include "managed_workspace_picker_json.h"
namespace managed_workspace_picker::proof {
namespace json {
inline std::optional<ProofPage> parse_page(std::string_view raw,ProofRequest const& r,TransportReceipt const& receipt){
    if(raw.size()!=receipt.stdoutBytes||!transport_accept(r,receipt)||r.operation!=Operation::Tree)return std::nullopt;
    try{
        auto envelope=wire::Json::Parse(winrt::to_hstring(raw));wire::fields(envelope,3);if(wire::number(envelope,L"schema",1)!=1)return std::nullopt;
        auto page=envelope.GetNamedObject(L"page"),proof=envelope.GetNamedObject(L"proof");wire::fields(page,7);wire::fields(proof,3);
        if(wire::number(page,L"schema",1)!=1)return std::nullopt;
        ProofPage p;p.context=wire::parse_context(page.GetNamedObject(L"context"));p.parent=wire::string(page,L"parent");
        if(wire::parse_context(proof.GetNamedObject(L"context"))!=p.context)return std::nullopt;
        p.canonicalParent=wire::string(proof,L"canonical_parent",32768);
        p.selectionCommit=page.GetNamedBoolean(L"selection_commit");p.syncedOrDeleted=page.GetNamedBoolean(L"synced_or_deleted");
        auto next=page.GetNamedValue(L"next_offset");if(next.ValueType()!=wire::Type::Null)p.nextOffset=static_cast<std::uint32_t>(wire::number(page,L"next_offset",offset_max));
        auto rows=page.GetNamedArray(L"entries"),keys=proof.GetNamedArray(L"canonical_rows");
        if(rows.Size()>page_max||rows.Size()!=keys.Size())return std::nullopt;
        for(std::uint32_t i=0;i<rows.Size();++i){
            auto key=keys.GetStringAt(i);if(winrt::to_string(key).size()>32768)return std::nullopt;
            p.rows.push_back({wire::parse_row(rows.GetObjectAt(i)),std::wstring(key)});
        }
        return page_valid(p,r)?std::optional<ProofPage>(std::move(p)):std::nullopt;
    }catch(...){return std::nullopt;}
}
inline std::optional<std::vector<std::wstring>> only_roots(wire::Json const& selection,std::size_t maxBytes){
    wire::fields(selection,2);if(selection.GetNamedString(L"mode")!=L"only")return std::nullopt;
    auto values=selection.GetNamedArray(L"value");if(values.Size()>4096)return std::nullopt;
    std::vector<std::wstring> roots;std::size_t bytes=0;
    for(auto const& item:values){auto text=item.GetString();auto n=winrt::to_string(text).size();
        if(n>32768||n>maxBytes-bytes)return std::nullopt;bytes+=n;roots.emplace_back(text);}
    return roots;
}
inline bool exact_submitted_draft(ProofRequest const& r){
    if(!request_valid(r)||r.operation!=Operation::Preview||!r.context)return false;
    try{
        auto draft=wire::Json::Parse(winrt::to_hstring(r.stdinJson));wire::fields(draft,2);
        if(wire::parse_context(draft.GetNamedObject(L"context"))!=*r.context)return false;
        auto roots=only_roots(draft.GetNamedObject(L"selection"),max_input);
        if(!roots||roots->size()!=r.choices.size())return false;
        for(std::size_t i=0;i<roots->size();++i)if((*roots)[i]!=r.choices[i].display)return false;
        return true;
    }catch(...){return false;}
}
inline std::optional<ProofRequest> make_preview(ProofSession const& session){
    if(session.state()!=State::Ready||!session.context())return std::nullopt;
    try{
        auto expected=canonical_roots(session.selected());if(!expected)return std::nullopt;
        wire::Array roots;for(auto const& choice:session.selected())roots.Append(wire::Value::CreateStringValue(winrt::hstring(choice.display)));
        wire::Json selection;selection.Insert(L"mode",wire::Value::CreateStringValue(L"only"));selection.Insert(L"value",roots);
        wire::Json draft;draft.Insert(L"context",wire::encode_context(*session.context()));draft.Insert(L"selection",selection);
        ProofRequest r;r.operation=Operation::Preview;r.context=session.context();r.choices=session.selected();r.expectedRoots=std::move(*expected);r.stdinJson=winrt::to_string(draft.Stringify());
        auto hash=sha256(r.stdinJson);if(!hash)return std::nullopt;r.submittedSha256=std::move(*hash);
        if(!exact_submitted_draft(r))return std::nullopt;return r;
    }catch(...){return std::nullopt;}
}
inline std::optional<ProofPreview> parse_preview(std::string_view raw,ProofRequest const& r,TransportReceipt const& receipt){
    if(raw.size()!=receipt.stdoutBytes||!transport_accept(r,receipt)||!exact_submitted_draft(r))return std::nullopt;
    try{
        auto envelope=wire::Json::Parse(winrt::to_hstring(raw));wire::fields(envelope,3);if(wire::number(envelope,L"schema",1)!=1)return std::nullopt;
        auto preview=envelope.GetNamedObject(L"preview"),proof=envelope.GetNamedObject(L"proof");wire::fields(preview,6);wire::fields(proof,3);
        ProofPreview p;p.preview.context=wire::parse_context(preview.GetNamedObject(L"context"));
        if(wire::parse_context(proof.GetNamedObject(L"context"))!=p.preview.context)return std::nullopt;
        p.submittedSha256=winrt::to_string(proof.GetNamedString(L"submitted_sha256"));
        p.preview.files=wire::parse_presence(preview.GetNamedObject(L"files"));p.preview.explicitDirectories=wire::parse_presence(preview.GetNamedObject(L"explicit_directories"));
        p.preview.selectionCommit=preview.GetNamedBoolean(L"selection_commit");p.preview.syncedOrDeleted=preview.GetNamedBoolean(L"synced_or_deleted");
        auto nested=only_roots(preview.GetNamedObject(L"selection"),max_input);auto canonical=only_roots(proof.GetNamedObject(L"canonical_selection"),max_input);
        if(!nested||!canonical||*nested!=*canonical)return std::nullopt;
        p.preview.canonicalRoots=std::move(*canonical);
        return preview_valid(p,r)?std::optional<ProofPreview>(std::move(p)):std::nullopt;
    }catch(...){return std::nullopt;}
}
}
}