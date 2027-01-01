// Pure source contract tests; no child launch, real profile or policy write.
#include "managed_workspace_picker_active_contract.h"
#ifdef NDEBUG
#error Active settings/batch contract tests require assertions enabled
#endif
#include <cassert>
#include <string_view>
using namespace managed_workspace_picker;
namespace a=managed_workspace_picker::active;
static TransportReceipt receipt(std::size_t in,std::size_t out){return {in,out,0,0,true,true,true,true,true,false};}
static wire::Json status_json(std::uint64_t revision,bool all,bool committed){
    wire::Json j;j.Insert(L"schema",wire::Value::CreateNumberValue(1));j.Insert(L"active_revision",wire::Value::CreateNumberValue(static_cast<double>(revision)));
    j.Insert(L"record_digest",revision?wire::Value::CreateStringValue(winrt::hstring(std::wstring(64,L'a'))):wire::Value::CreateNullValue());
    wire::Json selection;selection.Insert(L"mode",wire::Value::CreateStringValue(all?L"all":L"only"));if(!all){wire::Array roots;roots.Append(wire::Value::CreateStringValue(L"included"));selection.Insert(L"value",roots);}j.Insert(L"effective_selection",selection);
    j.Insert(L"publication_uncertain",wire::Value::CreateBooleanValue(false));j.Insert(L"ordinary_sync_held",wire::Value::CreateBooleanValue(!all));j.Insert(L"selected_execution",wire::Value::CreateStringValue(L"explicit_named_fresh_file_only"));j.Insert(L"selection_commit",wire::Value::CreateBooleanValue(committed));j.Insert(L"synced_or_deleted",wire::Value::CreateBooleanValue(false));return j;
}
static wire::Json counts(){return wire::Json::Parse(L"{\"included\":0,\"traverse_only\":0,\"excluded\":0}");}
static wire::Json presence(){wire::Json j;j.Insert(L"local",counts());j.Insert(L"remote",counts());j.Insert(L"both",counts());return j;}
static void batch_assertions(a::Status const& current){
    // Separate explicit content batch, only an already-current selected
    // revision/generation; never the confirm or restore-all request.
    a::Request batch{a::Operation::Batch,{},{},a::BatchRequest{current,3}};
    auto argv=a::arguments(batch);assert(argv&&*argv==std::vector<std::wstring>({L"selected-sync-fresh-batch",L"--expected-revision",L"1",L"--expected-generation",L"3",L"--execute"}));
    auto invalid=batch;invalid.batch->prior.selection=a::Selection{true,{}};invalid.batch->prior.ordinaryHeld=false;assert(!a::arguments(invalid));
    invalid=batch;invalid.batch->prior.uncertain=true;assert(!a::arguments(invalid));
    invalid=batch;invalid.batch->generation=0;assert(!a::arguments(invalid));
    auto response=wire::Json::Parse(LR"({"status":"complete_fresh_only","revision":1,"initial_generation":3,"last_verified_generation":4,"initial_fresh_count":2,"completed_paths":["Included/\u0130.txt","Included/local.txt"],"completed_canonical_paths":["included/i\u0307.txt","included/local.txt"],"uploaded":1,"downloaded":1,"uncertain_target":null,"uncertain_canonical_target":null,"fresh_only":true,"unrestricted_sync":false,"preview_published":false,"all_initial_fresh_verified":true,"ordinary_full_sync_complete":false})");
    auto parse=[&](wire::Json const& j,std::uint32_t code=0){auto text=winrt::to_string(j.Stringify());auto rec=receipt(0,text.size());rec.exitCode=code;rec.stderrBytes=code?32:0;return a::parse_batch(text,batch,rec);};
    auto full=parse(response);assert(full&&full->status==a::BatchStatus::CompleteFreshOnly&&full->completed.size()==2&&a::batch_post_generation(*full,4)&&!a::batch_post_generation(*full,5));
    assert(!parse(response,1));auto wrongGen=wire::Json::Parse(response.Stringify());wrongGen.Insert(L"last_verified_generation",wire::Value::CreateNumberValue(5));assert(!parse(wrongGen));
    auto wrongScope=wire::Json::Parse(response.Stringify());wrongScope.GetNamedArray(L"completed_canonical_paths").SetAt(1,wire::Value::CreateStringValue(L"excluded/local.txt"));assert(!parse(wrongScope));
    auto wrongDisplay=wire::Json::Parse(response.Stringify());wrongDisplay.GetNamedArray(L"completed_paths").SetAt(1,wire::Value::CreateStringValue(L"Included/other.txt"));assert(!parse(wrongDisplay));
    auto duplicate=wire::Json::Parse(response.Stringify());duplicate.GetNamedArray(L"completed_canonical_paths").SetAt(1,duplicate.GetNamedArray(L"completed_canonical_paths").GetAt(0));assert(!parse(duplicate));
    auto partial=wire::Json::Parse(response.Stringify());partial.Insert(L"status",wire::Value::CreateStringValue(L"held_after_attempt_or_drift"));partial.GetNamedArray(L"completed_paths").RemoveAt(1);partial.GetNamedArray(L"completed_canonical_paths").RemoveAt(1);
    partial.Insert(L"downloaded",wire::Value::CreateNumberValue(0));partial.Insert(L"uncertain_target",wire::Value::CreateStringValue(L"Included/local.txt"));partial.Insert(L"uncertain_canonical_target",wire::Value::CreateStringValue(L"included/local.txt"));partial.Insert(L"all_initial_fresh_verified",wire::Value::CreateBooleanValue(false));
    auto held=parse(partial,1);assert(held&&held->status==a::BatchStatus::HeldAttemptOrDrift&&held->uncertain&&a::batch_post_generation(*held,4)&&a::batch_post_generation(*held,5)&&!a::batch_post_generation(*held,6));assert(!parse(partial,0));
    partial.Insert(L"uncertain_canonical_target",wire::Value::CreateNullValue());assert(!parse(partial,1));
    auto finalHold=wire::Json::Parse(response.Stringify());finalHold.Insert(L"status",wire::Value::CreateStringValue(L"held_after_final_observation"));finalHold.Insert(L"all_initial_fresh_verified",wire::Value::CreateBooleanValue(false));assert(parse(finalHold,1)&&!parse(finalHold,0));
}
static void full_assertions(){Context context{3,std::wstring(64,L'a'),std::wstring(64,L'b')};
    proof::ProofRequest issued;issued.operation=Operation::Preview;issued.context=context;issued.choices={{L"Included",L"included"}};issued.expectedRoots={L"included"};wire::Json selection;selection.Insert(L"mode",wire::Value::CreateStringValue(L"only"));wire::Array display;display.Append(wire::Value::CreateStringValue(L"Included"));selection.Insert(L"value",display);wire::Json draft;draft.Insert(L"context",wire::encode_context(context));draft.Insert(L"selection",selection);issued.stdinJson=winrt::to_string(draft.Stringify());issued.body=proof::submitted_body(issued.stdinJson);
    auto changed=issued;changed.stdinJson+=" ";assert(!a::selected_draft(changed));
    auto d=a::selected_draft(issued);assert(d&&a::draft_valid(*d));auto wrong=*d;wrong.selection.roots={L"other"};assert(!a::draft_valid(wrong));wrong=*d;wrong.raw+=" ";assert(!a::draft_valid(wrong));
    a::Request review{a::Operation::Review,*d,{}};wire::Json preview;preview.Insert(L"context",wire::encode_context(context));preview.Insert(L"selection",status_json(1,false,false).GetNamedObject(L"effective_selection"));preview.Insert(L"files",presence());preview.Insert(L"explicit_directories",presence());preview.Insert(L"selection_commit",wire::Value::CreateBooleanValue(false));preview.Insert(L"synced_or_deleted",wire::Value::CreateBooleanValue(false));
    wire::Json proofValue;proofValue.Insert(L"context",wire::encode_context(context));proofValue.Insert(L"active_revision",wire::Value::CreateNumberValue(0));proofValue.Insert(L"prior_digest",wire::Value::CreateNullValue());proofValue.Insert(L"submitted_blake3",wire::Value::CreateStringValue(winrt::to_hstring(d->body->digest)));proofValue.Insert(L"review_blake3",wire::Value::CreateStringValue(winrt::hstring(std::wstring(64,L'c'))));proofValue.Insert(L"intent",wire::Value::CreateStringValue(L"activate_selected"));
    wire::Json envelope;envelope.Insert(L"schema",wire::Value::CreateNumberValue(1));envelope.Insert(L"active",status_json(0,true,false));envelope.Insert(L"preview",preview);envelope.Insert(L"receipt",proofValue);envelope.Insert(L"restore_all",wire::Value::CreateBooleanValue(false));envelope.Insert(L"initial_typed_dirs_ready",wire::Value::CreateBooleanValue(true));envelope.Insert(L"selected_execution",wire::Value::CreateStringValue(L"explicit_named_fresh_file_only"));envelope.Insert(L"selection_commit",wire::Value::CreateBooleanValue(false));envelope.Insert(L"synced_or_deleted",wire::Value::CreateBooleanValue(false));
    auto raw=winrt::to_string(envelope.Stringify());auto r=a::parse_review(raw,review,receipt(d->raw.size(),raw.size()));assert(r&&r->prior.revision==0&&r->typedDirsReady);a::Request confirm{a::Operation::Confirm,{},*r};auto argv=a::arguments(confirm);assert(argv&&argv->front()==L"workspace-selection-active-confirm"&&argv->back()==L"--execute"&&std::find(argv->begin(),argv->end(),L"--restore-all")==argv->end());
    auto committed=winrt::to_string(status_json(1,false,true).Stringify());auto parsed=a::parse_status(committed,confirm,receipt(d->raw.size(),committed.size()));assert(parsed&&parsed->committed&&parsed->ordinaryHeld);auto stale=winrt::to_string(status_json(2,false,true).Stringify());assert(!a::parse_status(stale,confirm,receipt(d->raw.size(),stale.size())));auto readback=winrt::to_string(status_json(1,false,false).Stringify());a::Request status;auto current=a::parse_status(readback,status,receipt(0,readback.size()));assert(current&&a::same_status(*current,*parsed));
    auto restore=a::restore_draft(context);assert(restore&&restore->selection.all&&a::draft_valid(*restore));auto restoreReview=*r;restoreReview.draft=*restore;assert(!a::review_valid(restoreReview));restoreReview.prior=*current;assert(a::review_valid(restoreReview));a::Request restoreConfirm{a::Operation::Confirm,{},restoreReview};argv=a::arguments(restoreConfirm);assert(argv&&std::find(argv->begin(),argv->end(),L"--restore-all")!=argv->end());
    proofValue.Insert(L"active_revision",wire::Value::CreateNumberValue(1));raw=winrt::to_string(envelope.Stringify());assert(!a::parse_review(raw,review,receipt(d->raw.size(),raw.size())));
    auto encrypted=wire::parse_content_configuration(wire::Json::Parse(L"{\"content_crypt\":true,\"compression\":\"zstd\"}"));auto plain=wire::parse_content_configuration(wire::Json::Parse(L"{\"content_crypt\":false,\"compression\":\"raw\"}"));
    assert(encrypted&&encrypted->contentCrypt&&encrypted->compression==L"zstd"&&plain&&!plain->contentCrypt);
    assert(!wire::parse_content_configuration(wire::Json::Parse(L"{\"content_crypt\":\"true\",\"compression\":\"zstd\"}")));
    assert(!wire::parse_content_configuration(wire::Json::Parse(L"{\"content_crypt\":true,\"compression\":\"unknown\"}")));
    BoundList before{std::wstring(64,L'a'),L"qualified",context.generation,true,encrypted},after=before;assert(list_pair(before,after,context));after.contentConfiguration=plain;assert(!list_pair(before,after,context));
    batch_assertions(*current);
}
int main(int argc,char** argv){
    const bool batchOnly=argc==2&&std::string_view(argv[1])=="--batch-only";
    if(argc!=1&&!batchOnly)return 2;
    winrt::init_apartment();
    {
        if(batchOnly){
            // New assertions only; construct the same qualified synthetic
            // selected status without repeating the externally passed suite.
            auto readback=winrt::to_string(status_json(1,false,false).Stringify());
            a::Request status;
            auto current=a::parse_status(readback,status,receipt(0,readback.size()));
            assert(current);
            batch_assertions(*current);
        }else full_assertions();
    } // No projected COM values survive apartment teardown (P6 B2).
    winrt::uninit_apartment();return 0;
}