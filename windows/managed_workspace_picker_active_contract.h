#pragma once
// Active selection is a separate explicit local settings transaction. The
// existing proof tree/preview contract stays read-only. No automatic sync.
#include "managed_workspace_picker_proof_json.h"
namespace managed_workspace_picker::active {
struct Selection {bool all{};std::vector<std::wstring> roots;bool operator==(Selection const&)const=default;};
struct Status {std::uint64_t revision{};std::optional<std::wstring> recordDigest;std::optional<Selection> selection;bool uncertain{},ordinaryHeld{},committed{};};
struct Draft {Context context;Selection selection;std::string raw;std::shared_ptr<const proof::SubmittedBody> body;std::optional<proof::ProofRequest> issued;};
struct Review {Draft draft;Status prior;PresenceCounts files,directories;std::wstring reviewBlake3;bool typedDirsReady{};};
struct BatchRequest {Status prior;std::uint64_t generation{};};
enum class BatchStatus {CompleteFreshOnly,HeldAttemptOrDrift,HeldFinalObservation};
struct BatchItem {std::wstring display,canonical;bool operator==(BatchItem const&)const=default;};
struct BatchReport {
    BatchStatus status{};std::uint64_t revision{},initialGeneration{},lastVerifiedGeneration{},initialCount{},uploaded{},downloaded{};
    std::vector<BatchItem> completed;std::optional<BatchItem> uncertain;
};
enum class Operation {Status,Review,Confirm,Batch};
struct Request {Operation operation{Operation::Status};std::optional<Draft> draft;std::optional<Review> review;std::optional<BatchRequest> batch;};
inline bool mutating(Operation op){return op==Operation::Confirm||op==Operation::Batch;}
inline bool selection_valid(Selection const& value){
    if(value.all)return value.roots.empty();if(value.roots.empty()||value.roots.size()>4096)return false;
    // Backend canonical keys can expand beyond the display path byte bound.
    // Require UTF-8 canonical order, no duplicates/redundant roots, never fold.
    std::string previous;std::size_t total{};std::vector<std::wstring> seen;
    for(auto const& root:value.roots){auto key=proof::key_utf8(root);if(!key||key->size()>max_input-total||(!previous.empty()&&previous>=*key)||std::any_of(seen.begin(),seen.end(),[&](auto const& old){return covers(old,root);}))return false;total+=key->size();previous=*key;seen.push_back(root);}return true;
}
inline bool status_valid(Status const& s){
    if(s.revision>4096||(s.revision==0)!=(!s.recordDigest)||s.recordDigest&&!digest(*s.recordDigest))return false;
    if(!s.selection)return s.uncertain&&s.revision==0&&s.ordinaryHeld&&!s.committed;
    return selection_valid(*s.selection)&&(!s.revision?s.selection->all:true)&&s.ordinaryHeld==(s.uncertain||!s.selection->all)&&(!s.committed||(!s.uncertain&&s.revision>0));
}
inline bool same_status(Status const& a,Status const& b){return status_valid(a)&&status_valid(b)&&a.revision==b.revision&&a.recordDigest==b.recordDigest&&a.selection==b.selection&&a.uncertain==b.uncertain&&a.ordinaryHeld==b.ordinaryHeld;}
inline std::optional<Selection> parse_selection(wire::Json const& j){
    try{auto mode=j.GetNamedString(L"mode");if(mode==L"all"){wire::fields(j,1);return Selection{true,{}};}
        auto roots=proof::json::only_roots(j,max_input);if(!roots)return std::nullopt;Selection s{false,std::move(*roots)};if(selection_valid(s))return s;
    }catch(...){}return std::nullopt;
}
inline std::optional<Draft> selected_draft(proof::ProofRequest const& request){
    if(!proof::json::exact_submitted_draft(request)||!request.context||request.expectedRoots.empty())return std::nullopt;
    Draft d{*request.context,{false,request.expectedRoots},request.stdinJson,request.body,request};return selection_valid(d.selection)?std::optional<Draft>(std::move(d)):std::nullopt;
}
inline std::optional<Draft> restore_draft(Context const& context){
    try{if(!valid(context))return std::nullopt;wire::Json selection;selection.Insert(L"mode",wire::Value::CreateStringValue(L"all"));wire::Json j;j.Insert(L"context",wire::encode_context(context));j.Insert(L"selection",selection);
        auto raw=winrt::to_string(j.Stringify());auto body=proof::submitted_body(raw);if(!body)return std::nullopt;return Draft{context,{true,{}},std::move(raw),std::move(body),std::nullopt};
    }catch(...){return std::nullopt;}
}
inline bool draft_valid(Draft const& d){
    if(!valid(d.context)||!selection_valid(d.selection)||d.raw.empty()||d.raw.size()>max_input||!d.body||d.body->raw!=d.raw)return false;
    try{auto j=wire::Json::Parse(winrt::to_hstring(d.raw));wire::fields(j,2);if(wire::parse_context(j.GetNamedObject(L"context"))!=d.context)return false;
        auto selection=j.GetNamedObject(L"selection");if(d.selection.all){wire::fields(selection,1);return !d.issued&&selection.GetNamedString(L"mode")==L"all";}
        // Bind exact raw bytes and canonical roots to the original issued
        // proof request; a copied/mutated draft cannot substitute either.
        return d.issued&&proof::json::exact_submitted_draft(*d.issued)&&d.issued->context==d.context&&d.issued->expectedRoots==d.selection.roots&&d.issued->stdinJson==d.raw&&d.issued->body==d.body;
    }catch(...){return false;}
}
inline bool review_valid(Review const& r){return draft_valid(r.draft)&&status_valid(r.prior)&&!r.prior.uncertain&&!r.prior.committed&&digest(r.reviewBlake3)&&counts_valid(r.files,true)&&counts_valid(r.directories,false)&&(!r.draft.selection.all||(r.prior.revision>0&&r.prior.selection&&!r.prior.selection->all));}
inline bool request_valid(Request const& r){
    if(r.operation==Operation::Status)return !r.draft&&!r.review&&!r.batch;
    if(r.operation==Operation::Review)return r.draft&&draft_valid(*r.draft)&&!r.review&&!r.batch;
    if(r.operation==Operation::Confirm)return !r.draft&&r.review&&review_valid(*r.review)&&r.review->typedDirsReady&&r.review->prior.revision<4096&&!r.batch;
    return r.operation==Operation::Batch&&!r.draft&&!r.review&&r.batch&&status_valid(r.batch->prior)&&!r.batch->prior.committed&&!r.batch->prior.uncertain&&r.batch->prior.revision&&r.batch->prior.selection&&!r.batch->prior.selection->all&&r.batch->generation&&r.batch->generation<=max_generation;
}
inline std::string_view input(Request const& r){if(r.draft)return r.draft->raw;if(r.review)return r.review->draft.raw;return {};}
inline std::optional<std::vector<std::wstring>> arguments(Request const& r){
    if(!request_valid(r))return std::nullopt;if(r.operation==Operation::Status)return std::vector<std::wstring>{L"workspace-selection-active-status"};if(r.operation==Operation::Review)return std::vector<std::wstring>{L"workspace-selection-active-review"};
    if(r.operation==Operation::Batch)return std::vector<std::wstring>{L"selected-sync-fresh-batch",L"--expected-revision",std::to_wstring(r.batch->prior.revision),L"--expected-generation",std::to_wstring(r.batch->generation),L"--execute"};
    auto const& review=*r.review;std::wstring rawBlake3(review.draft.body->digest.begin(),review.draft.body->digest.end());
    std::vector<std::wstring> args{L"workspace-selection-active-confirm",L"--expected-revision",std::to_wstring(review.prior.revision),L"--submitted-blake3",rawBlake3,L"--review-blake3",review.reviewBlake3};
    if(review.draft.selection.all)args.push_back(L"--restore-all");args.push_back(L"--execute");return args;
}
inline bool accept(Request const& r,TransportReceipt const& x){return request_valid(r)&&r.operation!=Operation::Batch&&x.exactOwnChild&&x.naturalTerminal&&!x.forced&&x.stdinEof&&x.stdoutEof&&x.stderrEof&&x.stdinBytes==input(r).size()&&x.stdoutBytes>0&&x.stdoutBytes<=max_output&&x.stderrBytes==0&&x.exitCode==0;}
inline bool batch_valid(BatchReport const& report,Request const& request){
    if(!request_valid(request)||request.operation!=Operation::Batch||!request.batch)return false;
    auto const& b=*request.batch;
    if(report.revision!=b.prior.revision||report.initialGeneration!=b.generation||report.initialCount>128||
       report.uploaded>report.initialCount||report.downloaded>report.initialCount||report.completed.size()!=report.uploaded+report.downloaded||
       report.completed.size()>report.initialCount||report.lastVerifiedGeneration!=b.generation+report.uploaded||report.lastVerifiedGeneration>max_generation)return false;
    std::string previous;std::set<std::wstring> displays;
    auto add=[&](BatchItem const& item){
        auto key=proof::key_utf8(item.canonical);auto display=utf8(item.display);
        if(!key||!display||!logical_path(item.display)||depth(item.display)!=depth(item.canonical)||depth(item.display)<2||
           (!previous.empty()&&previous>=*key)||!displays.insert(item.display).second)return false;
        if(auto simple=normalized_choice(item.display);simple&&*simple!=item.canonical)return false;
        if(std::none_of(b.prior.selection->roots.begin(),b.prior.selection->roots.end(),[&](auto const& root){return root!=item.canonical&&covers(root,item.canonical);}))return false;
        previous=*key;return true;
    };
    for(auto const& item:report.completed)if(!add(item))return false;
    if(report.status==BatchStatus::HeldAttemptOrDrift)return report.completed.size()<report.initialCount&&report.uncertain&&add(*report.uncertain);
    return (report.status==BatchStatus::CompleteFreshOnly||report.status==BatchStatus::HeldFinalObservation)&&report.completed.size()==report.initialCount&&!report.uncertain;
}
inline bool batch_post_generation(BatchReport const& b,std::uint64_t observed){
    if(!observed||observed>max_generation)return false;
    // A held item might have published one upload before its ack became
    // uncertain. Never convert that into verified success or assume rollback.
    return observed==b.lastVerifiedGeneration||(b.status==BatchStatus::HeldAttemptOrDrift&&b.lastVerifiedGeneration<max_generation&&observed==b.lastVerifiedGeneration+1);
}
inline std::optional<BatchReport> parse_batch(std::string_view raw,Request const& r,TransportReceipt const& receipt){
    if(!request_valid(r)||r.operation!=Operation::Batch||raw.empty()||raw.size()!=receipt.stdoutBytes||raw.size()>max_output||
       !receipt.exactOwnChild||!receipt.naturalTerminal||receipt.forced||!receipt.stdinEof||!receipt.stdoutEof||!receipt.stderrEof||receipt.stdinBytes||
       receipt.stderrBytes>max_error||(receipt.exitCode!=0&&receipt.exitCode!=1))return std::nullopt;
    try{auto j=wire::Json::Parse(winrt::to_hstring(raw));wire::fields(j,16);auto status=j.GetNamedString(L"status");BatchReport b;
        if(status==L"complete_fresh_only"){b.status=BatchStatus::CompleteFreshOnly;if(receipt.exitCode||receipt.stderrBytes)return {};}
        else if(status==L"held_after_attempt_or_drift"){b.status=BatchStatus::HeldAttemptOrDrift;if(receipt.exitCode!=1)return {};}
        else if(status==L"held_after_final_observation"){b.status=BatchStatus::HeldFinalObservation;if(receipt.exitCode!=1)return {};}else return {};
        if(!j.GetNamedBoolean(L"fresh_only")||j.GetNamedBoolean(L"unrestricted_sync")||j.GetNamedBoolean(L"preview_published")||j.GetNamedBoolean(L"ordinary_full_sync_complete")||
            j.GetNamedBoolean(L"all_initial_fresh_verified")!=(b.status==BatchStatus::CompleteFreshOnly))return {};
        b.revision=wire::number(j,L"revision",4096);b.initialGeneration=wire::number(j,L"initial_generation",max_generation);
        b.lastVerifiedGeneration=wire::number(j,L"last_verified_generation",max_generation);b.initialCount=wire::number(j,L"initial_fresh_count",128);
        b.uploaded=wire::number(j,L"uploaded",128);b.downloaded=wire::number(j,L"downloaded",128);
        auto paths=j.GetNamedArray(L"completed_paths"),keys=j.GetNamedArray(L"completed_canonical_paths");if(paths.Size()>128||paths.Size()!=keys.Size())return {};
        for(std::uint32_t i=0;i<paths.Size();++i)b.completed.push_back({std::wstring(paths.GetStringAt(i)),std::wstring(keys.GetStringAt(i))});
        auto uncertain=j.GetNamedValue(L"uncertain_target"),canonical=j.GetNamedValue(L"uncertain_canonical_target");
        if(uncertain.ValueType()!=wire::Type::Null||canonical.ValueType()!=wire::Type::Null){if(uncertain.ValueType()!=wire::Type::String||canonical.ValueType()!=wire::Type::String)return {};b.uncertain=BatchItem{std::wstring(uncertain.GetString()),std::wstring(canonical.GetString())};}
        return batch_valid(b,r)?std::optional<BatchReport>(std::move(b)):std::nullopt;
    }catch(...){return std::nullopt;}
}
inline std::optional<std::wstring> nullable_digest(wire::Json const& j,wchar_t const* member){auto val=j.GetNamedValue(member);if(val.ValueType()==wire::Type::Null)return std::nullopt;std::wstring got(val.GetString());if(!digest(got))throw std::runtime_error("invalid active digest");return got;}
inline std::optional<Status> parse_status(wire::Json const& j,bool committed){
    try{wire::fields(j,9);if(wire::number(j,L"schema",1)!=1||j.GetNamedBoolean(L"synced_or_deleted")||j.GetNamedBoolean(L"selection_commit")!=committed||j.GetNamedString(L"selected_execution")!=L"explicit_named_fresh_file_only")return std::nullopt;
        Status s;s.revision=wire::number(j,L"active_revision",4096);s.recordDigest=nullable_digest(j,L"record_digest");s.uncertain=j.GetNamedBoolean(L"publication_uncertain");s.ordinaryHeld=j.GetNamedBoolean(L"ordinary_sync_held");s.committed=committed;
        auto selected=j.GetNamedValue(L"effective_selection");if(selected.ValueType()!=wire::Type::Null){auto value=parse_selection(selected.GetObject());if(!value)return std::nullopt;s.selection=std::move(*value);}
        return status_valid(s)?std::optional<Status>(std::move(s)):std::nullopt;
    }catch(...){return std::nullopt;}
}
inline std::optional<Status> parse_status(std::string_view raw,Request const& r,TransportReceipt const& receipt){
    if(raw.size()!=receipt.stdoutBytes||!accept(r,receipt)||r.operation==Operation::Review)return std::nullopt;
    try{auto s=parse_status(wire::Json::Parse(winrt::to_hstring(raw)),r.operation==Operation::Confirm);if(!s)return std::nullopt;
        if(r.operation==Operation::Confirm){auto const& prior=*r.review;if(s->revision!=prior.prior.revision+1||!s->selection||*s->selection!=prior.draft.selection||s->uncertain)return std::nullopt;}
        return s;
    }catch(...){return std::nullopt;}
}
inline std::optional<Review> parse_review(std::string_view raw,Request const& r,TransportReceipt const& receipt){
    if(raw.size()!=receipt.stdoutBytes||!accept(r,receipt)||r.operation!=Operation::Review||!r.draft)return std::nullopt;
    try{auto j=wire::Json::Parse(winrt::to_hstring(raw));wire::fields(j,9);if(wire::number(j,L"schema",1)!=1||j.GetNamedBoolean(L"selection_commit")||j.GetNamedBoolean(L"synced_or_deleted")||j.GetNamedString(L"selected_execution")!=L"explicit_named_fresh_file_only"||j.GetNamedBoolean(L"restore_all")!=r.draft->selection.all)return std::nullopt;
        auto prior=parse_status(j.GetNamedObject(L"active"),false);if(!prior)return std::nullopt;
        auto p=j.GetNamedObject(L"preview");wire::fields(p,6);if(p.GetNamedBoolean(L"selection_commit")||p.GetNamedBoolean(L"synced_or_deleted")||wire::parse_context(p.GetNamedObject(L"context"))!=r.draft->context)return std::nullopt;
        auto selection=parse_selection(p.GetNamedObject(L"selection"));if(!selection||*selection!=r.draft->selection)return std::nullopt;
        auto proof=j.GetNamedObject(L"receipt");wire::fields(proof,6);if(wire::parse_context(proof.GetNamedObject(L"context"))!=r.draft->context||wire::number(proof,L"active_revision",4096)!=prior->revision||nullable_digest(proof,L"prior_digest")!=prior->recordDigest||winrt::to_string(proof.GetNamedString(L"submitted_blake3"))!=r.draft->body->digest||proof.GetNamedString(L"intent")!=(r.draft->selection.all?L"restore_all":L"activate_selected"))return std::nullopt;
        Review result{*r.draft,*prior,wire::parse_presence(p.GetNamedObject(L"files")),wire::parse_presence(p.GetNamedObject(L"explicit_directories")),wire::string(proof,L"review_blake3",64),j.GetNamedBoolean(L"initial_typed_dirs_ready")};
        return review_valid(result)?std::optional<Review>(std::move(result)):std::nullopt;
    }catch(...){return std::nullopt;}
}
}