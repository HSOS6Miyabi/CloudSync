#pragma once
#include "managed_workspace_picker_active_transport.h"
namespace managed_workspace_picker::active {
enum class ModelState {Unavailable,NeedsStatus,Ready,Busy,ReviewReady,Unknown,Failed};
struct Pending {std::uint64_t token{};Request request;};
struct View{ModelState state{ModelState::Unavailable};std::optional<Status> status;std::optional<Review> review;bool canStatus{},canReview{},canRestore{},canConfirm{},canCancel{},lastConfirmed{},canBatch{},batchReadbackVerified{};std::optional<ContentConfiguration> contentConfiguration;std::optional<std::uint64_t> generation,batchObservedGeneration;std::optional<BatchReport> batch;};
class Model {
    std::shared_ptr<tr::InheritanceGate> gate_;std::shared_ptr<tr::CompanionAdmission> pair_;
    ModelState state_{ModelState::Unavailable};std::optional<Status> status_;std::optional<Review> review_;std::optional<Pending> pending_;std::uint64_t sequence_{};bool lastConfirmed_{};std::optional<ContentConfiguration> contentConfiguration_;
    std::optional<std::uint64_t> generation_,batchObservedGeneration_;std::optional<BatchReport> batchReport_;bool batchReadbackVerified_{};
    bool qualified()const{return gate_&&pair_&&gate_->qualified()&&pair_->qualified();}
    std::optional<Pending> begin(Request r){if(!qualified()||pending_||sequence_==UINT64_MAX||!request_valid(r))return std::nullopt;lastConfirmed_=false;if(mutating(r.operation)){batchReport_.reset();batchObservedGeneration_.reset();batchReadbackVerified_=false;}pending_=Pending{++sequence_,std::move(r)};state_=ModelState::Busy;return pending_;}
 public:
    Model(std::shared_ptr<tr::InheritanceGate> gate,std::shared_ptr<tr::CompanionAdmission> pair):gate_(std::move(gate)),pair_(std::move(pair)),state_(qualified()?ModelState::NeedsStatus:ModelState::Unavailable){}
    auto const& pending()const{return pending_;}
    bool busy()const{return pending_.has_value();}
    void invalidate_review(){if(!pending_){review_.reset();if(state_==ModelState::ReviewReady)state_=status_?ModelState::Ready:ModelState::NeedsStatus;}}
    std::optional<Pending> status(){if(pending_)return {};review_.reset();return begin(Request{});}
    std::optional<Pending> review_selected(proof::ProofRequest const& proof){
        if(!status_||status_->uncertain||pending_)return {};auto draft=selected_draft(proof);if(!draft)return {};review_.reset();return begin(Request{Operation::Review,std::move(draft),{}});
    }
    std::optional<Pending> review_restore(Context const& context){
        if(!status_||status_->uncertain||!status_->selection||status_->selection->all||!status_->revision||pending_)return {};
        auto draft=restore_draft(context);if(!draft)return {};review_.reset();return begin(Request{Operation::Review,std::move(draft),{}});
    }
    // Only an explicit UI action after the exact displayed review can mint a
    // confirm request. Consume the review immediately; failure is not replayable.
    std::optional<Pending> confirm(bool explicitUserAction){
        if(!explicitUserAction||state_!=ModelState::ReviewReady||!review_||!status_||!same_status(*status_,review_->prior)||!review_->typedDirsReady||pending_)return {};
        Request request{Operation::Confirm,{},review_};auto p=begin(std::move(request));if(p)review_.reset();return p;
    }
    // Separate explicit content action, never triggered by a settings confirm
    // or status readback. Requires the exact verified active status+generation.
    std::optional<Pending> batch(bool explicitUserAction){
        if(!explicitUserAction||state_!=ModelState::Ready||pending_||review_||!status_||!generation_)return {};
        return begin(Request{Operation::Batch,{},{},BatchRequest{*status_,*generation_}});
    }
    bool observe(std::uint64_t token,Result const& result){
        if(!pending_||pending_->token!=token)return false;auto pending=std::move(*pending_);pending_.reset();auto operation=pending.request.operation;
        contentConfiguration_.reset();
        if(operation==Operation::Batch){
            review_.reset();generation_.reset();
            if(result.batch&&batch_valid(*result.batch,pending.request)&&distinct_batch(result.children,*result.batch,3)){
                batchReport_=result.batch;
                if((result.outcome==Outcome::Accepted||result.outcome==Outcome::BatchHeld)&&result.status&&result.generation&&
                    same_status(*result.status,pending.request.batch->prior)&&batch_post_generation(*result.batch,*result.generation)&&
                    distinct_batch(result.children,*result.batch,5)&&result.contentConfiguration&&content_configuration_valid(*result.contentConfiguration)&&
                    (result.outcome==Outcome::Accepted)==(result.batch->status==BatchStatus::CompleteFreshOnly)){
                    batchReadbackVerified_=true;batchObservedGeneration_=result.generation;
                    if(result.outcome==Outcome::Accepted){status_=result.status;generation_=result.generation;contentConfiguration_=result.contentConfiguration;state_=ModelState::Ready;return true;}
                }
            }
            // Partial or unknown must not automatically issue another content
            // operation. Even a valid historical report is not current state.
            status_.reset();state_=result.outcome==Outcome::RefreshRequired?ModelState::NeedsStatus:ModelState::Unknown;return true;
        }
        if(result.outcome==Outcome::Accepted&&(!result.contentConfiguration||content_configuration_valid(*result.contentConfiguration))){
            if(operation==Operation::Status&&result.status&&!result.review&&status_valid(*result.status)&&!result.status->committed&&distinct_natural(result.children,3)){status_=result.status;contentConfiguration_=result.contentConfiguration;generation_=result.generation;review_.reset();state_=status_->uncertain?ModelState::Unknown:ModelState::Ready;return true;}
            if(operation==Operation::Review&&result.review&&!result.status&&status_&&pending.request.draft&&review_valid(*result.review)&&same_status(*status_,result.review->prior)&&result.review->draft.raw==pending.request.draft->raw&&result.review->draft.body==pending.request.draft->body&&result.review->draft.selection==pending.request.draft->selection&&distinct_natural(result.children,3)){
                review_=result.review;contentConfiguration_=result.contentConfiguration;generation_=result.generation;state_=ModelState::ReviewReady;return true;
            }
            if(operation==Operation::Confirm&&result.status&&!result.review&&pending.request.review&&status_valid(*result.status)&&!result.status->committed&&distinct_natural(result.children,5)&&result.status->revision==pending.request.review->prior.revision+1&&result.status->selection==std::optional<Selection>{pending.request.review->draft.selection}&&!result.status->uncertain){status_=result.status;contentConfiguration_=result.contentConfiguration;generation_=result.generation;review_.reset();lastConfirmed_=true;state_=ModelState::Ready;return true;}
        }
        review_.reset();generation_.reset();
        if(operation==Operation::Confirm){status_.reset();state_=ModelState::Unknown;return true;}
        if(result.outcome==Outcome::RefreshRequired){status_.reset();state_=ModelState::NeedsStatus;}else {state_=status_?ModelState::Ready:ModelState::Failed;}
        return true;
    }
    View view()const{View v;v.state=qualified()?state_:ModelState::Unavailable;v.status=status_;v.review=review_;v.lastConfirmed=lastConfirmed_;if(qualified()&&!pending_){v.contentConfiguration=contentConfiguration_;v.generation=generation_;v.batch=batchReport_;v.batchObservedGeneration=batchObservedGeneration_;v.batchReadbackVerified=batchReadbackVerified_;}if(!qualified())return v;
        v.canStatus=!pending_;v.canReview=!pending_&&status_&&!status_->uncertain;v.canRestore=v.canReview&&status_->revision&&status_->selection&&!status_->selection->all;
        v.canConfirm=state_==ModelState::ReviewReady&&review_&&review_->typedDirsReady&&!pending_&&review_->prior.revision<4096;v.canCancel=pending_&&!mutating(pending_->request.operation);
        v.canBatch=state_==ModelState::Ready&&!pending_&&!review_&&status_&&generation_&&request_valid(Request{Operation::Batch,{},{},BatchRequest{*status_,*generation_}});return v;
    }
};
}