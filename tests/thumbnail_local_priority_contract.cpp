#include "../native/shell_thumbnail_dispatch.h"
#include "../windows/wps_thumbnail_policy.h"
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using cloudsync::shell_thumbnail_dispatch::try_saved_handlers;
using ::cloudsync_desktop_thumbnail_policy::wps_policy_from_options;
static void require(bool value){if(!value)throw std::runtime_error("thumbnail local ordering contract failed");}
int main(){
    using Opt=std::optional<int>;
    const auto same=[](int a,int b){return a==b;};
    auto verify=[&](Opt original,Opt fallback,bool still_resident,int succeeds,std::vector<int> expected,int rechecks,bool success){
        std::vector<int> actual;int observed=0;
        bool found=try_saved_handlers(original,fallback,[&](int id){actual.push_back(id);return id==succeeds;},same,[&]{++observed;return still_resident;});
        require(actual==expected&&observed==rechecks&&found==success);
    };
    verify(1,2,true,1,{1},0,true);       // Original wins; no fallback or extra read.
    verify(1,2,true,2,{1,2},1,true);    // Distinct machine fallback after local failure.
    verify(1,2,true,0,{1,2},1,false);   // Both unavailable; caller may continue existing flow.
    verify(1,1,true,0,{1},0,false);     // Never repeat identical CLSID.
    verify(1,2,false,2,{1},1,false);    // Unhydrated/changed resident observation: no new attempt.
    verify({},2,false,2,{2},0,true);    // Preserve old delegation when no original (other provider path).
    verify(1,{},true,0,{1},0,false);
    verify({},{},true,0,{},0,false);
    // The existing first/second saved-handler ordering still applies, but any
    // local decoder after an unavailable observation must not run.
    {
        using cloudsync::shell_thumbnail_dispatch::LocalAttemptFence;
        LocalAttemptFence local(true);
        int checks=0,attempts=0;
        bool resident=true;
        auto observe=[&]{++checks;return resident;};
        auto fail=[&]{++attempts;return false;};
        require(!local.attempt(observe,fail)&&checks==1&&attempts==1);
        resident=false;
        require(!local.attempt(observe,fail)&&checks==2&&attempts==1);
        resident=true; // No re-admission of the same chain after losing proof.
        require(!local.attempt(observe,fail)&&checks==2&&attempts==1);
        LocalAttemptFence fresh(true);
        auto succeed=[&]{++attempts;return true;};
        require(fresh.attempt(observe,succeed)&&checks==3&&attempts==2);
        LocalAttemptFence legacy(false);
        require(!legacy.still_resident(observe)&&checks==3);
        require(legacy.attempt(observe,succeed)&&checks==3&&attempts==3);
    }
    {
        using cloudsync::shell_thumbnail_dispatch::ExtractAttempt;
        using cloudsync::shell_thumbnail_dispatch::extract_attempt;
        std::vector<int> disposed;
        auto dispose=[&](int bitmap){disposed.push_back(bitmap);};
        require(extract_attempt(false,true,1,dispose)==ExtractAttempt::accepted&&disposed.empty());
        require(extract_attempt(true,false,2,dispose)==ExtractAttempt::retry&&disposed==std::vector<int>{2});
        require(extract_attempt(false,false,3,dispose)==ExtractAttempt::failed&&disposed==std::vector<int>({2,3}));
        require(extract_attempt(true,false,0,dispose)==ExtractAttempt::retry&&disposed==std::vector<int>({2,3}));
        require(extract_attempt(false,true,0,dispose)==ExtractAttempt::failed&&disposed==std::vector<int>({2,3}));
        require(extract_attempt(false,false,0,dispose)==ExtractAttempt::failed&&disposed==std::vector<int>({2,3}));
    }
    // A single provider can try several initialization APIs or retry Extract.
    // Each boundary shares the same sticky observation, not a fresh fence.
    {
        using cloudsync::shell_thumbnail_dispatch::LocalAttemptFence;
        int checks=0,calls=0;
        bool resident=true;
        auto observe=[&]{++checks;return resident;};
        LocalAttemptFence local(true);
        auto boundary=[&]{if(local.allow(observe)){++calls;return true;}return false;};
        require(boundary()&&boundary()&&checks==2&&calls==2);
        resident=false;
        require(!boundary()&&checks==3&&calls==2);
        resident=true;
        require(!boundary()&&checks==3&&calls==2);
        LocalAttemptFence legacy(false);
        require(legacy.allow(observe)&&legacy.allow(observe)&&checks==3);
    }
    require(wps_policy_from_options(L"",L"")==L"local_first");
    require(wps_policy_from_options(L"  \t",L"\r\n")==::cloudsync_desktop_thumbnail_policy::desktop_default);
    require(wps_policy_from_options(L"cloud_first",L"false")==L"cloud_first");
    require(wps_policy_from_options(L" LOCAL_ONLY ",L"true")==L"local");
    require(wps_policy_from_options(L"Prefer_Local",L"true")==L"local_first");
    require(wps_policy_from_options(L"",L"true")==L"cloud_first");
    require(wps_policy_from_options(L"",L"off")==L"local");
    require(wps_policy_from_options(L"invalid",L"true")==L"invalid");
    require(wps_policy_from_options(L"",L"invalid")==L"invalid");
    std::cout<<"THUMBNAIL_LOCAL_PRIORITY_CONTRACT_PASS dispatch_cases=8 residency_fence_cases=6 extraction_dispose_cases=6 inner_fence_cases=4 policy_cases=9\n";
}
