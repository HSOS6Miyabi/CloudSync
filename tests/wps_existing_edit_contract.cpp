#include "../windows/wps_existing_edit_contract.h"
#include "../windows/wps_startup_diagnostic.h"
#include <iostream>
#include <stdexcept>
using namespace cloudsync::wps_existing_edit;
static void require(bool value){if(!value)throw std::runtime_error("WPS existing edit contract failed");}
template<class F> static void must_hold(F&& f){
    bool held=false;
    try{f();}catch(std::runtime_error const&){held=true;}
    require(held);
}
int main(){
    // Existing fixed startup code remains accepted; only its conditional help copy changes.
    wps_startup_ui::State scope_issue;
    require(scope_issue.accept(wps_startup_ui::Kind::Error,L"wps",L"scope",L"scope-unverified"));
    require(scope_issue.code==L"scope-unverified"&&scope_issue.terminal);
    require(std::wstring_view(wps_startup_ui::code_text(scope_issue.code))==L"CloudSync could not verify the selected WPS folder scope. Check the selected folders; if multiple selections refer to the same folder or map to ambiguous local names, choose distinct roots.");
    require(std::wstring_view(wps_startup_ui::scope_unverified_text_zh)==L"CloudSync 无法验证选定的 WPS 文件夹范围。请检查所选文件夹；如果重复选择了同一文件夹，或不同选择映射到有歧义的本地名称，请改选明确不同的根目录。");
    wps_startup_ui::State unknown_scope_issue;
    require(!unknown_scope_issue.accept(wps_startup_ui::Kind::Error,L"wps",L"scope",L"arbitrary-new-scope-code")&&!unknown_scope_issue.terminal);
    require(std::wstring_view(wps_startup_ui::code_text(L"scope-unavailable"))==L"The selected WPS scope is not accessible.");
    // Synthetic option values and credential names only. No environment,
    // filesystem, network, account or WinRT operation.
    Map prior{{L"scope",L"folders"},{L"folders",L"7:8"},
      {L"delete_remote",L"false"},{L"delete_local",L"false"},{L"enable_rapid_upload",L"true"},
      {L"cloud_files",L"false"},{L"conflict_policy",L"copy"},
      {L"transform_encrypt",L"true"},{L"transform_compress",L"zstd"},
      {L"thumbnail_policy",L"local_first"},{L"check_seconds",L"30"},{L"unmodeled_option",L"synthetic"},
      {L"cookie",L"synthetic inline placeholder"}};
    const Map prior_creds{{L"cookie",L"SYNTHETIC_EXISTING_REF"},{L"crypt_password",L"SYNTHETIC_CRYPT_REF"},
        {L"other_advanced",L"SYNTHETIC_EXTRA_REF"}};
    const Map next{{L"scope",L"folders"},{L"folders",L"7:8"},
      {L"delete_remote",L"false"},{L"delete_local",L"false"},{L"enable_rapid_upload",L"false"},
      {L"cloud_files",L"false"},{L"conflict_policy",L"copy"}};
    const Map next_creds{{L"cookie",L"SYNTHETIC_MANAGED_REF"}};
    auto merged=preserve(prior,prior_creds,next,next_creds,true);
    auto expected=prior;expected.erase(L"cookie");expected[L"enable_rapid_upload"]=L"false";
    auto wanted_creds=prior_creds;wanted_creds[L"cookie"]=L"SYNTHETIC_MANAGED_REF";
    require(merged.options==expected&&merged.credentials==wanted_creds);
    require(!merged.options.contains(L"cookie"));
    require(unchanged_cookie_value(L"fixture-a",L"fixture-a",L"fixture-a",L"fixture-a"));
    require(!unchanged_cookie_value(L"fixture-a",L"fixture-a",L"fixture-a",L"fixture-b"));
    require(!unchanged_cookie_value(L"fixture-a",L"fixture-b",L"fixture-a",L"fixture-a"));
    require(!unchanged_cookie_value(L"fixture-a",L"fixture-a",L"fixture-b",L"fixture-a"));
    require(!unchanged_cookie_value(L"fixture-a",L"fixture-a",L"fixture-a",L""));
    require(!unchanged_cookie_value(L"",L"",L"",L""));
    auto preservedRef=preserve(prior,prior_creds,next,Map{{L"cookie",L"SYNTHETIC_EXISTING_REF"}},true);
    require(preservedRef.credentials==prior_creds);
    require(option_value(prior,L"cloud_files")==std::optional<std::wstring>(L"false"));
    require(option_value(prior,L"conflict_policy")==std::optional<std::wstring>(L"copy"));
    must_hold([&]{(void)preserve(prior,prior_creds,next,next_creds,false);});
    auto changed=next;changed[L"folders"]=L"7:9";
    must_hold([&]{(void)preserve(prior,prior_creds,changed,next_creds,true);});
    changed=next;changed[L"scope"]=L"drive";changed.erase(L"folders");
    must_hold([&]{(void)preserve(prior,prior_creds,changed,next_creds,true);});
    auto bad_policy=prior;bad_policy[L"conflict_policy"]=L"remote";
    must_hold([&]{(void)preserve(bad_policy,prior_creds,next,next_creds,true);});
    changed=next;changed[L"unmodeled_option"]=L"changed";
    must_hold([&]{(void)preserve(prior,prior_creds,changed,next_creds,true);});
    auto conflicting_creds=next_creds;conflicting_creds[L"other_advanced"]=L"SYNTHETIC_DIFFERENT_REF";
    must_hold([&]{(void)preserve(prior,prior_creds,next,conflicting_creds,true);});
    changed=next;changed[L"cookie"]=L"synthetic forbidden";
    must_hold([&]{(void)preserve(prior,prior_creds,changed,next_creds,true);});
    must_hold([&]{(void)preserve(prior,prior_creds,next,Map{},true);});
    // Simple existing configuration has no advanced options to transfer.
    // Normal wizard controlled scope changes are unchanged for this case.
    Map simple{{L"scope",L"folders"},{L"folders",L"7:8"},{L"cookie",L"synthetic legacy inline"}};
    auto ordinary=next;ordinary[L"folders"]=L"7:9";
    auto plain=preserve(simple,{},ordinary,next_creds,false);
    require(plain.options==ordinary&&plain.credentials==next_creds);
    require(scope({})==Scope{L"drive",L""});
    require(!cookie_reference({}).has_value());
    // Fresh setup still publishes its original generated maps; an empty
    // legacy configuration has no extras to merge in.
    auto fresh=preserve({}, {},next,next_creds,false);
    require(fresh.options==next&&fresh.credentials==next_creds);
    std::cout<<"WPS_EXISTING_EDIT_CONTRACT_PASS\n";
}
