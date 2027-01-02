#include "../windows/sync_recovery_guidance.h"
#include "../windows/wps_watch_diagnostic.h"
#include <cstdlib>
#include <iostream>
#include <utility>

static void require(bool ok, char const* reason) {
    if (!ok) {
        std::cerr<<"sync_recovery_guidance: "<<reason<<'\n';
        std::exit(1);
    }
}

int main() {
    using namespace sync_recovery;
    using Pair=std::pair<std::wstring_view,Issue>;
    constexpr Pair classifications[]={
        {L"upload-metadata-mismatch",Issue::UploadMetadata},{L"upload-commit-pending",Issue::Upload},
        {L"remote-directory-delete-hold",Issue::WpsRetained},{L"local-directory-delete-hold",Issue::LocalRetained},
        {L"directory-conflict-hold",Issue::Conflict},{L"reconciliation-required",Issue::Reconcile},
        {L"delete-confirm-timeout",Issue::Delete},{L"session-unverified",Issue::Login},
        {L"api-error-401",Issue::Login},{L"api-error-403",Issue::Access},
        {L"api-error-404",Issue::Scope},{L"api-error-409",Issue::Conflict},
        {L"api-error-429",Issue::Busy},{L"api-error-5xx",Issue::Service},
        {L"upload-ticket-rejected",Issue::Ticket},{L"network-transport",Issue::Network},
        {L"local-io-sharing-violation",Issue::Locked},{L"transient-local-race",Issue::Changed},
        {L"local-io-permission-denied",Issue::Access},{L"sqlite-error",Issue::Index},
        {L"local-scan-failed",Issue::Workspace},{L"cfapi-placeholder-error",Issue::Provider},
        {L"scope-unverified",Issue::Scope},{L"transform-mismatch",Issue::Transforms},
        {L"binding-invalid",Issue::Index},{L"options-invalid",Issue::Configuration},
        {L"metadata-invalid",Issue::Integrity},{L"not-a-category",Issue::Unknown}
    };
    for(auto const& [key,issue]:classifications)
        require(wps_issue(key)==issue,"wrong WPS next step");
    constexpr Pair symptoms[]={
        {L"network TIMEOUT",Issue::Network},{L"certificate has expired",Issue::Certificate},
        {L"Disk full (os error 112)",Issue::Disk},{L"quota exceeded",Issue::Quota},
        {L"Authentication required",Issue::Login},{L"access is denied",Issue::Access},
        {L"HTTP 429",Issue::Busy},{L"sharing violation",Issue::Locked},
        {L"database is locked",Issue::Index},{L"checksum mismatch",Issue::Integrity},
        {L"SFTP host identity changed",Issue::Identity},{L"Binary event pipe IPC protocol error",Issue::Connection},
        {L"磁盘空间不足",Issue::Disk},{L"服务端返回未知分类",Issue::Unknown}
    };
    for(auto const& [input,expected]:symptoms)
        require(symptom(input)==expected,"wrong untyped symptom guidance");
    for(int i=0;i<=static_cast<int>(Issue::Integrity);++i) {
        const auto issue=static_cast<Issue>(i);
        for(bool zh:{true,false}) {
            auto text=advice(issue).text(zh);
            require(text.size()>30&&text.size()<420,"missing or unbounded instructions");
            require(!summary(issue,zh).empty()&&summary(issue,zh).size()<240,"missing concise notice");
            if(issue!=Issue::Unknown)require(text!=advice(Issue::Unknown).text(zh),"generic copy for known issue");
        }
    }
    require(advice(Issue::WpsRetained).destination==Destination::Folder,"folder destination");
    require(advice(Issue::UploadMetadata).destination==Destination::Pending,"pending destination");
    require(advice(Issue::Login).destination==Destination::Settings,"login destination");
    require(advice(Issue::Transforms).destination==Destination::Preprocessors,"transforms destination");
    require(advice(Issue::Unknown).destination==Destination::Activity,"activity destination");
    for(auto issue:{Issue::Upload,Issue::UploadMetadata,Issue::Reconcile,Issue::Move,Issue::Publication,
                    Issue::WpsRetained,Issue::Delete,Issue::Identity,Issue::Conflict,Issue::Certificate})
        require(!retry_appropriate(issue),"protected issue offered retry");
    require(retry_appropriate(Issue::Network),"retry allowed after connectivity returns");
    const auto fault=wps_watch_ui::parse("SYNC ERROR: WPS startup stage synchronization (reconciliation-required)");
    require(fault&&wps_watch_ui::attention_kind(fault->operation,fault->stage,fault->code)==
        wps_watch_ui::Attention::Reconcile,"public reconciliation gate lost");
    // The same text as in crates/wps/src/wps/sync/remote_namespace.rs.
    const std::string longName(900,'x');
    const auto moved="SYNC ERROR: WPS watch stage synchronization (reconciliation-required): folder Team/"+longName+
        " -> Team/new is not confirmed by WPS; rename or move the folder";
    const auto stopped=wps_watch_ui::parse(moved);
    const auto folder=wps_watch_ui::unconfirmed_folder(moved);
    require(stopped&&stopped->code==L"reconciliation-required"&&folder&&folder->from=="Team/"+longName&&folder->to=="Team/new",
        "unconfirmed folder is not named");
    RestoreOffer offer;
    require(offer.assign(L"0123456789abcdef0123456789abcdef",2),"valid offer rejected");
    require(offer.event_name()==LR"(Local\CloudSync-Restore-0123456789abcdef0123456789abcdef)","signal changed");
    for(auto invalid:{L"1",L"0123456789abcdef0123456789abcde/",L"0123456789abcdef0123456789abcdeG"})
        require(!offer.assign(invalid,2)&&offer.event_name().empty(),"non-hex or short signal admitted");
    for(double count:{-1.,0.,0.5,4.5,4294967296.})
        require(!offer.assign(L"0123456789abcdef0123456789abcdef",count),"invalid folder count");
    constexpr auto id=L"0123456789abcdef0123456789abcdef";
    require(offer.assign(id,0,1)&&!offer.count&&offer.uploads==1,"pending-only repair rejected");
    require(offer.assign(id,1,20)&&offer.count==1&&offer.uploads==20,"combined repair rejected");
    for(double uploads:{-1.,0.5,3.5,21.,4294967296.})
        require(!offer.assign(id,1,uploads)&&offer.token.empty()&&!offer.count&&!offer.uploads,"invalid upload scope");
    constexpr auto apply=L"1123456789abcdef0123456789abcdef";
    MissingPages pages;
    MissingItem first{L"Root/docs",L"",false,true,0};
    MissingItem second{L"Root/image.jpg",L"changed",true,false,0};
    std::vector<std::wstring> paths{first.path,second.path};
    require(pages.start(id,0,1)&&pages.add(first,3),"first page");
    require(!pages.finish(offer,id,2,0,apply,paths)&&offer.token.empty(),"partial list was actionable");
    require(!pages.start(id,1,1),"accepted an orphan page");
    require(pages.start(id,0,1)&&pages.add(first,3)&&!pages.start(apply,1,1),"mixed watcher pages");
    require(pages.start(id,0,1)&&pages.add(first,3)&&pages.start(id,1,1)&&pages.add(second,0),"join pages");
    require(pages.finish(offer,id,2,1,apply,paths)&&offer.matches(paths),"complete batch rejected");
    require(offer.items[0].can_remove()&&!offer.items[1].can_remove(),"changed item was deletable");
    require(offer.removable_count()==1,"protected item was counted as deletable");
    require(offer.decision_mask({1,1},true)==std::vector<std::uint8_t>({2,0}),
        "delete mask did not skip the protected item");
    require(offer.decision_mask({1,1},false)==std::vector<std::uint8_t>({1,1}),
        "restore mask omitted a protected item");
    require(offer.decision_mask({0,1},true).empty(),"protected-only delete was accepted");
    require(offer.decision_mask({1},false).empty()&&offer.decision_mask({2,0},true).empty(),
        "malformed selection mask was accepted");
    auto single=offer;
    single.count=1;single.items.resize(1);
    require(single.removable_count()==1&&single.decision_mask({1},true)==std::vector<std::uint8_t>({2})&&
        single.decision_mask({1},false)==std::vector<std::uint8_t>({1}),"single-item actions changed");
    require(offer.question(true).find(L"删除")!=std::wstring::npos,"missing question for a batch");
    require(offer.items[1].question(true)==L"你删除了文件「image.jpg」吗？","missing filename");
    require(offer.items[0].description(true).find(L"打开时再下载")!=std::wstring::npos,"online wording");
    std::swap(paths[0],paths[1]);
    require(!offer.matches(paths),"unordered activities selected wrong rows");
    require(!pages.start(id,0,65),"oversized page admitted");
    require(!pages.add(first,0.5)&&!pages.add(second,1),"invalid item count admitted");
    ConflictOffer files;
    ConflictPages filePages;
    constexpr auto remote=L"2123456789abcdef0123456789abcdef";
    constexpr auto local=L"3123456789abcdef0123456789abcdef";
    require(!filePages.start(id,0,0)&&!filePages.start(id,0,65),"invalid conflict page size");
    for(auto bad:{L"",L"..",L"../photo",L"/doc",L"folder//a",L"a/",L"doc\\z",L"file\nname",L"folder/./a"})
        require(filePages.start(id,0,1)&&!filePages.add(bad,1,1,2,2),"unsafe conflict path");
    require(filePages.start(id,0,1)&&!filePages.add(L"file",-1,0,1,1),"invalid version date");
    require(filePages.start(id,0,1)&&filePages.add(L"doc.txt",0,0,3,4)&&
        !filePages.finish(files,2,apply,remote,local)&&!files.complete(),"partial conflicts published");
    require(filePages.start(id,0,1)&&filePages.add(L"doc.txt",0,0,3,4)&&
        !filePages.finish(files,1,id,remote,local),"duplicate handles accepted");
    require(filePages.start(id,0,1)&&filePages.add(L"doc.txt",0,0,3,4)&&
        filePages.start(id,1,1)&&filePages.add(L"Root/doc",13,44,88,67,false)&&
        filePages.finish(files,2,apply,remote,local)&&files.complete()&&!files.canKeepLocal,
        "mixed-capability conflict list");
    require(files.question(true).find(L"2")!=std::wstring::npos&&
        files.explanation(true).find(L"无法安全替换")!=std::wstring::npos,"conflict guidance");
    MissingPrompt filePrompt;
    require(filePrompt.new_items(files.items)&&!filePrompt.new_items(files.items),"conflict repeated");
    files.items.pop_back();
    require(!filePrompt.new_items(files.items),"leftover conflict re-prompted");
    filePrompt.resolved();
    require(filePrompt.new_items(files.items),"new conflict episode ignored");
    MissingPrompt rapid;
    for(unsigned now=0;now<5000;now+=1000){
        rapid.begin_pass();rapid.arm(id,now);
        require(!rapid.take(id,now),"early conflict prompt");
    }
    rapid.begin_pass();
    require(!rapid.take(id,5100),"prompt visible during scan");
    rapid.arm(id,5200);
    require(rapid.take(id,5200),"continuous scans starved an unchanged decision");
    MissingPrompt prompt;
    prompt.arm(id,1000);
    require(!prompt.take(id,5999),"question emitted during a batch");
    prompt.begin_pass();
    require(!prompt.take(id,6100),"old question survived next scan");
    prompt.arm(apply,6300);
    require(!prompt.take(id,11400)&&prompt.take(apply,11400),"did not coalesce into latest list");
    for(std::uint64_t i=1;i<=120;++i){
        prompt.begin_pass();prompt.arm(apply,60000*i);
        require(!prompt.take(apply,60000*i+5500),"dismissed prompt returned every minute");
    }
    std::vector<MissingItem> batch;
    for(int i=0;i<66;++i)batch.push_back({L"Root/row-"+std::to_wstring(i),L"",true,true,0});
    require(prompt.new_items(batch)&&!prompt.new_items(batch),"same batch prompted twice");
    batch.back().path=L"Root/row-last";
    require(prompt.new_items(batch),"a new item after row 64 was missed");
    batch.erase(batch.begin()+1);
    batch.pop_back();
    require(!prompt.new_items(batch),"partial decision prompted again");
    prompt.resolved();prompt.arm(id,7500000);
    require(prompt.new_items(batch),"new incident ignored");
    require(prompt.take(id,7505000),"new incident suppressed after recovery");
    Context c;
    c.connected=c.wps=c.hasMissing=c.interactive=true;
    require(fix(Issue::WpsRetained,c)==Fix::Restore,"one-click restore not available");
    c.permanent=true;
    require(fix(Issue::UploadMetadata,c)==Fix::Verify,"mixed missing items and uploads must verify only");
    require(fix(Issue::Upload,c)==Fix::Verify,"mixed upload recovery routed through restore");
    c.hasMissing=false;
    require(fix(Issue::Upload,c)==Fix::Verify,"pending upload must recheck");
    require(fix(Issue::Reconcile,c)==Fix::Inspect,"generic holds are inspect only");
    require(fix(Issue::Delete,c)==Fix::Inspect,"no replay of unresolved deletes");
    c.wps=false;
    require(fix(Issue::Upload,c)==Fix::None,"other provider reused WPS repair");
    c.interactive=false;
    require(fix(Issue::WpsRetained,c)==Fix::None,"noninteractive workspace invoked an action");
    c.interactive=true;
    c.protectedHold=true;
    require(fix(Issue::Network,c)==Fix::None,"retry bypassed a protective hold");
    require(fix(Issue::UploadMetadata,c)==Fix::None,"verification bypassed a protective hold");
    c.protectedHold=false;
    c.permanent=false;
    c.hasMissing=true;
    require(fix(Issue::RemoteRetained,c)==Fix::Restore,"shared worker cannot restore");
    require(fix(Issue::Upload,c)==Fix::None,"generic restore escalated into WPS verification");
    c.hasMissing=false;
    require(fix(Issue::Network,c)==Fix::Retry,"transient failure lost its retry action");
    require(fix(Issue::Provider,c)==Fix::Reconnect,"provider reconnect missing");
    require(fix(Issue::Disk,c)==Fix::Capacity&&fix(Issue::Quota,c)==Fix::Capacity,"storage check missing");
    require(fix(Issue::Access,c)==Fix::Configure,"unsupported provider must not launch a write test");
    c.canCheckAccess=true;
    require(fix(Issue::Access,c)==Fix::CheckAccess,"read-only access check missing");
    require(fix(Issue::Transforms,c)==Fix::Processors,"preprocessor entry missing");
    c.hasCopies=true;
    require(fix(Issue::Conflict,c)==Fix::KeepBoth,"preserved copies did not offer continuation");
    LocalRetainedOffer lrOffer;
    LocalRetainedPages lrPages;
    LocalRetainedItem lrA{L"Root/kept-a",L"",0,true};
    LocalRetainedItem lrB{L"Root/kept-b",L"reparse-or-symlink",0,false};
    require(lrPages.start(id,0,1)&&lrPages.add(lrA,4),"first local retained page");
    require(!lrPages.finish(lrOffer,id,2,id)&&!lrOffer.complete(),"partial local retained list was actionable");
    require(lrPages.start(id,0,1)&&lrPages.add(lrA,4)&&lrPages.start(id,1,1)&&lrPages.add(lrB,2),"join local retained pages");
    require(lrPages.finish(lrOffer,id,2,id)&&lrOffer.complete(),"complete local retained batch rejected");
    require(lrOffer.items[0].can_recycle()&&!lrOffer.items[1].can_recycle(),"blocked local retained folder was recyclable");
    require(lrOffer.recyclable_count()==1,"wrong recyclable count");
    require(lrOffer.decision_mask({1,1},1)==std::vector<std::uint8_t>({1,1}),"keep-and-upload mask wrong");
    require(lrOffer.decision_mask({1,1},3)==std::vector<std::uint8_t>({3,3}),"exclude mask wrong");
    require(lrOffer.decision_mask({1,1},2)==std::vector<std::uint8_t>({2,0}),"recycle mask did not skip blocked folder");
    require(lrOffer.decision_mask({0,1},2).empty(),"blocked-only recycle was accepted");
    require(lrOffer.decision_mask({1,1},4).empty()&&lrOffer.decision_mask({1},1).empty(),"invalid local retained choice/size accepted");
    require(lrOffer.question(true).find(L"2")!=std::wstring::npos,"missing local retained batch question");
    c.connected=c.interactive=true;c.protectedHold=false;c.hasLocalRetained=true;c.wps=false;c.hasPendingUploads=false;
    require(fix(Issue::LocalRetained,c)==Fix::LocalRetained,"local retained one-click fix missing");
    c.wps=true;c.hasPendingUploads=true;
    require(fix(Issue::LocalRetained,c)==Fix::Verify,"coexisting upload verify suppressed on local retained");
    c.hasPendingUploads=false;
    require(fix(Issue::LocalRetained,c)==Fix::LocalRetained,"local retained fix lost without pending uploads");
    c.hasLocalRetained=false;c.hasMissing=true;
    require(fix(Issue::LocalRetained,c)==Fix::Restore,"coexisting restore suppressed on local retained");
    c.hasMissing=false;c.wps=false;
    for(auto f:{Fix::Retry,Fix::Reconnect,Fix::Folder,Fix::Activity,Fix::Review})
        require(is_generic_fallback(f),"fallback fix not classified as generic");
    for(auto f:{Fix::Verify,Fix::Restore,Fix::LocalRetained,Fix::Inspect,Fix::SignIn,Fix::KeepBoth,Fix::CheckAccess})
        require(!is_generic_fallback(f),"concrete disposal fix misclassified as generic");
    for(auto action:{Fix::Capacity,Fix::CheckAccess,Fix::Activity,Fix::Folder,Fix::Configure,Fix::Processors,Fix::Verify,Fix::Restore,Fix::Inspect,Fix::SignIn,Fix::Reconnect,
                     Fix::Review,Fix::KeepBoth,Fix::Retry,Fix::LocalRetained})
        for(bool zh:{true,false})require(!fix_label(action,zh,2).empty(),"missing action label");
    AffectedItems items;
    for(int i=0;i<120;++i){
        items.add(items.missing,L"Root/docs");
        items.add(items.uploads,L"Root/image.jpg");
        items.add(items.conflicts,L"Root/copy.txt");
        items.add(items.localRetained,L"Root/kept");
    }
    require(items.missing.size()==1&&items.uploads.size()==1&&items.conflicts.size()==1&&items.localRetained.size()==1,"duplicate items");
    items.add(items.missing,L"bad\npath");
    require(items.missing.size()==1,"invalid multiline path admitted");
    for(int i=0;i<250;++i)items.add(items.missing,L"Root/archive"+std::to_wstring(i));
    require(items.missing.size()==20,"affected paths not bounded");
    items.begin_pass();
    require(items.missing.empty()&&items.uploads.empty()&&items.conflicts.empty()&&items.localRetained.empty(),"stale paths survived new pass");
    std::cout<<"sync recovery guidance passed\n";
    return 0;
}
