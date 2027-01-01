#pragma once
#include "recycle_settings_contract.h"
#include <string>
#include <optional>
namespace recycle_settings_ui {
// Candidate transport contract, not an authorization or live provider call.
// Actual owner must seal preview and verify scope, group, generation/policy.
enum class Operation{Observe,List,PreviewGroup,PreviewPolicy,ApplyPolicy,PreviewRestore,Restore,PreviewPermanentDelete,PermanentDelete,PreviewEmpty,Empty};
inline constexpr std::wstring_view action_wire(Operation op){
    switch(op){
    case Operation::Observe:return L"recycle-observe";case Operation::List:return L"recycle-list";
    case Operation::PreviewGroup:return L"recycle-preview-group";case Operation::PreviewPolicy:return L"recycle-preview-policy";
    case Operation::ApplyPolicy:return L"recycle-apply-policy";case Operation::PreviewRestore:return L"recycle-preview-restore";
    case Operation::Restore:return L"recycle-restore";case Operation::PreviewPermanentDelete:return L"recycle-preview-permanent-delete";
    case Operation::PermanentDelete:return L"recycle-permanent-delete";case Operation::PreviewEmpty:return L"recycle-preview-empty";
    default:return L"recycle-empty";}
}
struct Revision{uint64_t control=0,policy=0,split=0;bool operator==(Revision const&) const=default;};
struct Binding{std::wstring root,state,storage;Revision revision;bool observed=false;bool operator==(Binding const&) const=default;};
struct Request{
    Operation operation=Operation::Observe;Binding binding;
    std::optional<Origin> origin;std::optional<Policy> policy;
    std::wstring groupToken,previewToken,cursor,alternateRelative;
    unsigned pageLimit=64;bool confirmIrreversible=false;
};
inline bool token_valid(std::wstring_view t){
    if(t.size()!=64)return false;
    bool nonzero=false;for(auto c:t){if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;nonzero|=c!=L'0';}
    return nonzero;
}
inline bool origin_required(Operation op){return op!=Operation::Observe&&op!=Operation::PreviewPolicy&&op!=Operation::ApplyPolicy;}
inline bool mutation(Operation op){return op==Operation::ApplyPolicy||op==Operation::Restore||op==Operation::PermanentDelete||op==Operation::Empty;}
inline bool request_valid(Request const& r,bool actualTransportQualified){
    if(!r.binding.observed||r.binding.root.empty()||r.binding.state.empty()||r.binding.storage.empty())return false;
    if(r.operation==Operation::Observe)return !r.origin&&!r.policy&&!r.confirmIrreversible&&r.groupToken.empty()&&r.previewToken.empty();
    if(!actualTransportQualified||!r.binding.revision.control)return false;
    if(origin_required(r.operation)!=r.origin.has_value())return false;
    const bool group=r.operation==Operation::PreviewGroup||r.operation==Operation::PreviewRestore||r.operation==Operation::Restore||
        r.operation==Operation::PreviewPermanentDelete||r.operation==Operation::PermanentDelete;
    if(group?!token_valid(r.groupToken):!r.groupToken.empty())return false;
    const bool policy=r.operation==Operation::PreviewPolicy||r.operation==Operation::ApplyPolicy;
    if(policy?(!r.policy||!valid_policy(*r.policy)):r.policy.has_value())return false;
    if(mutation(r.operation)?!token_valid(r.previewToken):!r.previewToken.empty())return false;
    if(r.operation==Operation::List){
        // Cursor is opaque: echo exactly the last owner-issued 81-char
        // capability, never derive offsets or reinterpret it as a group ID.
        if(r.pageLimit<1||r.pageLimit>128||(!r.cursor.empty()&&r.cursor.size()!=81))return false;
    }else if(!r.cursor.empty())return false;
    if(!r.alternateRelative.empty()&&((r.operation!=Operation::PreviewRestore&&r.operation!=Operation::Restore)||!alternate_leaf(r.alternateRelative)))return false;
    if((r.operation==Operation::PermanentDelete||r.operation==Operation::Empty)&&!r.confirmIrreversible)return false;
    if(!mutation(r.operation)&&r.confirmIrreversible)return false;
    return true;
}
struct PreviewReceipt{
    Request request;std::wstring token;
    bool qualified=false,irreversibleRequired=false;
    std::optional<uint64_t> count,storedBytes;
};
inline std::optional<Request> confirmed_request(PreviewReceipt const& p,Request requested,Binding const& current,bool userConfirmed,bool actualTransportQualified){
    if(!p.qualified||!actualTransportQualified||!userConfirmed||!token_valid(p.token)||p.request.binding!=current||
       requested.binding!=current||p.request.origin!=requested.origin||p.request.groupToken!=requested.groupToken||
       p.request.policy!=requested.policy||p.request.alternateRelative!=requested.alternateRelative)return {};
    bool kind=(p.request.operation==Operation::PreviewPolicy&&requested.operation==Operation::ApplyPolicy)||
        (p.request.operation==Operation::PreviewRestore&&requested.operation==Operation::Restore)||
        (p.request.operation==Operation::PreviewPermanentDelete&&requested.operation==Operation::PermanentDelete)||
        (p.request.operation==Operation::PreviewEmpty&&requested.operation==Operation::Empty);
    if(!kind)return {};
    const bool deletion=requested.operation==Operation::PermanentDelete||requested.operation==Operation::Empty||p.irreversibleRequired;
    if(deletion&&(!p.count||!*p.count))return {};
    requested.previewToken=p.token;requested.confirmIrreversible=deletion;
    if(!request_valid(requested,true))return {};
    return requested;
}
} // namespace recycle_settings_ui
