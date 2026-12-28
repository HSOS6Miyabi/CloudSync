#pragma once
// Dedicated active settings controller. No generic managed_operation, no
// arbitrary argv, cache writes, forced termination or automatic resubmission.
// The installed same-source pair and every inheriting launch site must be
// qualified by the existing admission owner before this controller is usable.
#include "managed_workspace_picker_transport.h"
namespace managed_workspace_picker::active {
namespace tr=transport;
enum class Outcome {Accepted,RefreshRequired,Failed,PublicationUnknown,BatchHeld};
struct Result {Outcome outcome{Outcome::Failed};std::optional<Status> status;std::optional<Review> review;std::vector<tr::ChildIdentity> children;std::optional<ContentConfiguration> contentConfiguration;std::optional<std::uint64_t> generation;std::optional<BatchReport> batch;};
inline bool natural(tr::ChildIdentity const& c){return c.pid&&c.birth&&c.exact&&c.resumed&&c.natural&&c.completePipes&&c.unforced&&c.exitCode==0;}
inline bool distinct_natural(std::vector<tr::ChildIdentity> const& v,std::size_t n){if(v.size()!=n)return false;for(std::size_t i=0;i<n;++i){if(!natural(v[i]))return false;for(std::size_t j=0;j<i;++j)if(v[i].pid==v[j].pid&&v[i].birth==v[j].birth)return false;}return true;}
inline bool same_list_scope(BoundList const& a,BoundList const& b){return a.qualified&&b.qualified&&digest(a.repositoryId)&&a.repositoryId==b.repositoryId&&!a.profileToken.empty()&&a.profileToken==b.profileToken&&a.contentConfiguration&&a.contentConfiguration==b.contentConfiguration&&content_configuration_valid(*a.contentConfiguration);}
inline bool same_list(BoundList const& a,BoundList const& b){return same_list_scope(a,b)&&a.generation==b.generation;}
inline bool distinct_batch(std::vector<tr::ChildIdentity> const& children,BatchReport const& report,std::size_t count){
    if((count!=3&&count!=5)||children.size()<count||(count==5&&children.size()!=5))return false;
    for(std::size_t i=0;i<count;++i){auto const& c=children[i];auto code=i==2&&report.status!=BatchStatus::CompleteFreshOnly?1u:0u;
        if(!c.pid||!c.birth||!c.exact||!c.resumed||!c.natural||!c.completePipes||!c.unforced||c.exitCode!=code)return false;
        for(std::size_t j=0;j<i;++j)if(c.pid==children[j].pid&&c.birth==children[j].birth)return false;
    }return true;
}
inline Result run_settings(std::filesystem::path executable,tr::Binding binding,Request request,std::wstring master,tr::JobStatus& job,tr::InheritanceGate& gate,tr::CompanionAdmission const& admission){
    tr::WipeString wipe{master};Result out;bool attempted=false;
    try{
        if(!request_valid(request)||!gate.qualified()||!admission.qualified()||job.invalidated.load())return out;
        auto companion=tr::lock_companion(executable,admission);auto profile=tr::lock_profile(binding);auto initial=tr::profile_token(binding);
        if(!companion||!profile||!initial)return out;
        auto list=[&]()->std::optional<BoundList>{auto raw=tr::run_child(executable,binding,tr::list_request(),master,job,*companion,*profile,gate);out.children.push_back(tr::observed_identity(raw));return tr::qualified_list(binding,*initial,raw);};
        auto child=[&](Request const& typed)->std::optional<tr::ChildResult>{auto args=arguments(typed);if(!args)return std::nullopt;
            tr::WireRequest wire{std::move(*args),std::string(input(typed))};auto result=tr::run_child(executable,binding,wire,master,job,*companion,*profile,gate,&typed);out.children.push_back(tr::observed_identity(result));return std::optional<tr::ChildResult>{std::move(result)};};
        auto before=list();if(!before||job.invalidated.load())return out;
        if(request.operation==Operation::Batch){
            // Explicit action commits no selection record; require the exact
            // current independently observed active status and catalog version
            // before the single content child, then independently read back.
            auto const& asked=*request.batch;if(before->generation!=asked.generation){out.outcome=Outcome::RefreshRequired;return out;}
            Request statusOnly;auto priorRaw=child(statusOnly);if(!priorRaw||job.invalidated.load())return out;
            auto prior=parse_status(priorRaw->output.bytes,statusOnly,priorRaw->receipt);
            if(!prior||!same_status(*prior,asked.prior)||tr::profile_token(binding)!=initial||!distinct_natural(out.children,2)){out.outcome=Outcome::RefreshRequired;return out;}
            attempted=true;out.outcome=Outcome::PublicationUnknown;
            auto raw=child(request);if(!raw||job.invalidated.load()||raw->invalidated||raw->inputFailed||raw->readFailed||raw->overflow)return out;
            auto report=parse_batch(raw->output.bytes,request,raw->receipt);
            if(!report||!distinct_batch(out.children,*report,3))return out;
            // The natural terminal report is historical evidence even if the
            // following independent status/list cannot be fully qualified.
            out.batch=std::move(report);
            auto currentRaw=child(statusOnly);if(!currentRaw||job.invalidated.load())return out;
            auto current=parse_status(currentRaw->output.bytes,statusOnly,currentRaw->receipt);
            auto after=list();if(!current||!after||job.invalidated.load()||tr::profile_token(binding)!=initial||!same_status(*prior,*current)||!same_list_scope(*before,*after)||!distinct_batch(out.children,*out.batch,5)||!batch_post_generation(*out.batch,after->generation))return out;
            out.status=std::move(current);out.generation=after->generation;out.contentConfiguration=after->contentConfiguration;
            out.outcome=out.batch->status==BatchStatus::CompleteFreshOnly?Outcome::Accepted:Outcome::BatchHeld;return out;
        }
        auto context=request.draft?std::optional<Context>{request.draft->context}:request.review?std::optional<Context>{request.review->draft.context}:std::nullopt;
        if(context&&before->generation!=context->generation){out.outcome=Outcome::RefreshRequired;return out;}
        if(request.operation==Operation::Confirm){
            // One independent live readback before mutation. A stale prior
            // never sends the confirmation child, even though the backend
            // independently re-reviews the exact receipt under sync.lock.
            Request statusOnly;auto raw=child(statusOnly);if(!raw||job.invalidated.load())return out;
            auto prior=parse_status(raw->output.bytes,statusOnly,raw->receipt);
            if(!prior||!same_status(*prior,request.review->prior)){out.outcome=Outcome::RefreshRequired;return out;}
            if(tr::profile_token(binding)!=initial){out.outcome=Outcome::RefreshRequired;return out;}
            attempted=true;out.outcome=Outcome::PublicationUnknown;
        }
        auto raw=child(request);if(!raw||job.invalidated.load()||raw->inputFailed||raw->readFailed||raw->overflow)return out;
        auto observedStatus=request.operation==Operation::Review?std::optional<Status>{}:parse_status(raw->output.bytes,request,raw->receipt);
        auto observedReview=request.operation==Operation::Review?parse_review(raw->output.bytes,request,raw->receipt):std::optional<Review>{};
        if(!observedStatus&&!observedReview)return out;
        if(request.operation==Operation::Confirm){
            Request statusOnly;auto current=child(statusOnly);if(!current||job.invalidated.load())return out;
            auto exact=parse_status(current->output.bytes,statusOnly,current->receipt);
            if(!exact||!same_status(*exact,*observedStatus)||!observedStatus->committed)return out;
            // The displayed result is the independent current status, not the
            // response alone. A failed readback never implies rollback.
            observedStatus=std::move(exact);
        }
        auto after=list();if(!after||job.invalidated.load()||tr::profile_token(binding)!=initial||!same_list(*before,*after)||!distinct_natural(out.children,attempted?5:3))return out;
        if(context&&!list_pair(*before,*after,*context)){if(!attempted)out.outcome=Outcome::RefreshRequired;return out;}
        out.status=std::move(observedStatus);out.review=std::move(observedReview);out.contentConfiguration=after->contentConfiguration;out.generation=after->generation;out.outcome=Outcome::Accepted;return out;
    }catch(...){if(attempted)out.outcome=Outcome::PublicationUnknown;out.status.reset();out.review.reset();return out;}
}
struct SettingsTicket{tr::JobStatus job;std::mutex mutex;std::optional<Result> result;Operation operation{Operation::Status};};
class Controller{
    std::shared_ptr<SettingsTicket> current_;
 public:
    Controller()=default;Controller(Controller const&)=delete;Controller& operator=(Controller const&)=delete;
    bool busy()const noexcept{return current_&&current_->job.busy.load();}
    bool pending()const noexcept{return !!current_;}
    bool uncertain()const noexcept{return current_&&current_->job.uncertain.load();}
    bool deadline()const noexcept{return current_&&current_->job.deadline.load();}
    bool confirming()const noexcept{return current_&&mutating(current_->operation);}
    auto diagnostic()const noexcept{return current_?current_->job.diagnostic():std::optional<tr::LiveDiagnostic>{tr::LiveDiagnostic{0,0,false,tr::JobPhase::Done}};}
    bool launch(std::filesystem::path executable,tr::Binding binding,Request request,std::wstring master,std::shared_ptr<tr::InheritanceGate> gate,std::shared_ptr<tr::CompanionAdmission> admission){
        tr::WipeString wipe{master};if(current_||!gate||!admission||!gate->qualified()||!admission->qualified()||!request_valid(request))return false;
        try{struct Secret{std::wstring value;~Secret(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}};auto secret=std::make_shared<Secret>();secret->value=master;
            auto ticket=std::make_shared<SettingsTicket>();ticket->operation=request.operation;
            std::thread([ticket,executable=std::move(executable),binding=std::move(binding),request=std::move(request),secret=std::move(secret),gate=std::move(gate),admission=std::move(admission)]()mutable{
                Result result;try{winrt::init_apartment(winrt::apartment_type::multi_threaded);struct Apartment{~Apartment(){winrt::uninit_apartment();}} apartment;result=run_settings(std::move(executable),std::move(binding),std::move(request),secret->value,ticket->job,*gate,*admission);}catch(...){if(mutating(ticket->operation))result.outcome=Outcome::PublicationUnknown;}
                {std::lock_guard lock(ticket->mutex);ticket->result=std::move(result);}ticket->job.publish({0,0,false,tr::JobPhase::Done});ticket->job.busy.store(false);
            }).detach();current_=std::move(ticket);return true;
        }catch(...){return false;}
    }
    // A confirmed settings mutation is not cancelable. Close/quit must retain
    // this owner until natural terminal, then an uncertain outcome requires
    // a new explicit status observation, never automatic re-confirmation.
    void cancel_observation()noexcept{if(current_&&!confirming())current_->job.cancel();}
    std::optional<Result> take(){if(!current_||busy())return std::nullopt;auto ticket=std::move(current_);std::lock_guard lock(ticket->mutex);auto result=std::move(ticket->result);if(ticket->job.invalidated.load()&&!mutating(ticket->operation)){Result discarded;result=std::move(discarded);}return result;}
};
}