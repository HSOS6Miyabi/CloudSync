#include "../windows/wps_existing_edit_contract.h"
#include "../windows/wps_startup_diagnostic.h"
#include "../windows/wps_deletion_display.h"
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
    {
        auto ref=[](wchar_t ch){return L"CLOUDSYNC_UI_STORAGE_"+std::wstring(32,ch);};
        Map refs{{L"cookie",ref(L'a')}};
        require(retirement_cookie_only({},refs));
        refs[L"transform_crypt_password"]=ref(L'b');
        require(retirement_cookie_only({{L"transform_encrypt",L"false"}},refs));
        refs[L"transform_crypt_password2"]=ref(L'c');
        auto saved=refs;
        require(retirement_cookie_only({{L"transform_compress",L"off"}},refs)&&refs==saved);
        require(!recovery_untransformed({},refs));
        require(!retirement_cookie_only({{L"transform_encrypt",L"true"}},refs));
        require(!retirement_cookie_only({{L"transform_compress",L"gzip"}},refs));
        require(!retirement_cookie_only({{L"transform_crypt_password",L"inline"}},refs));
        refs[L"unrelated"]=ref(L'd');require(!retirement_cookie_only({},refs));
        refs=saved;refs[L"transform_crypt_password2"]=ref(L'B');require(!retirement_cookie_only({},refs));
        refs=saved;refs[L"transform_crypt_password"]=ref(L'A');require(!retirement_cookie_only({},refs));
        refs=saved;refs[L"transform_crypt_password"]=L"EXTERNAL";require(!retirement_cookie_only({},refs));
        refs=saved;refs.erase(L"transform_crypt_password");require(!retirement_cookie_only({},refs));
        refs=saved;refs.erase(L"cookie");require(!retirement_cookie_only({},refs));
    }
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
    // Explicit original recovery settings preserve absent/false compatibility
    // and the existing advanced identity/scope merge before assigning flags.
    Map recovery=next;
    auto emptyRecovery=RecoveryOptions::read(recovery);
    require(emptyRecovery.valid()&&!emptyRecovery.track()&&!emptyRecovery.restore());
    set_recovery(recovery,next_creds,emptyRecovery,false,false,true);require(recovery==next);
    must_hold([&]{set_recovery(recovery,next_creds,emptyRecovery,false,true,true);});
    must_hold([&]{set_recovery(recovery,next_creds,emptyRecovery,true,true,false);});
    set_recovery(recovery,next_creds,emptyRecovery,true,true,true);
    auto active=RecoveryOptions::read(recovery);require(active.valid()&&active.track()&&active.restore());
    must_hold([&]{(void)preserve(recovery,next_creds,next,next_creds,false);});
    auto scopedChanged=next;scopedChanged[L"folders"]=L"7:9";
    must_hold([&]{(void)preserve(recovery,next_creds,scopedChanged,next_creds,true);});
    auto remerged=preserve(recovery,next_creds,next,next_creds,true);
    require(RecoveryOptions::read(remerged.options)==active);
    must_hold([&]{set_recovery(remerged.options,remerged.credentials,emptyRecovery,false,false,true);});
    set_recovery(remerged.options,remerged.credentials,active,false,false,false);
    require(RecoveryOptions::read(remerged.options)==RecoveryOptions{L"false",L"false"});
    Map badRecovery{{L"track_original_recovery",L"false"},{L"restore_returned_original",L"true"}};
    require(!RecoveryOptions::read(badRecovery).valid());
    badRecovery[L"restore_returned_original"]=L"TRUE";require(!RecoveryOptions::read(badRecovery).valid());
    Map transformed=next;transformed[L"transform_encrypt"]=L"true";
    require(!recovery_untransformed(transformed,next_creds));
    must_hold([&]{set_recovery(transformed,next_creds,emptyRecovery,true,false,true);});
    transformed[L"transform_encrypt"]=L"false";transformed[L"transform_compress"]=L"off";
    require(recovery_untransformed(transformed,next_creds));
    transformed[L"transform_compress"]=L"unknown";require(!recovery_untransformed(transformed,next_creds));
    require(!recovery_untransformed(next,Map{{L"transform_crypt_password",L"SYNTHETIC_REF"}}));
    // Review reflects proposed or preserved directions only, in both languages.
    // This pure matrix cannot change the configuration or qualify recycle.
    using cloudsync::wps_deletion_display::review;
    using cloudsync::wps_deletion_display::new_configuration_default_note;
    for(bool zh:{false,true}){
        auto has=[](std::wstring const& text,std::wstring_view part){return text.find(part)!=std::wstring::npos;};
        for(bool remote:{false,true})for(bool local:{false,true}){
            auto pair=review(true,true,remote,local,!remote,zh);
            require(pair.warning==(remote||local));
            require(has(pair.text,zh?(remote?L"本地删除 → WPS 删除：开启":L"本地删除 → WPS 删除：关闭"):
                (remote?L"Local deletion → WPS deletion: On":L"Local deletion → WPS deletion: Off")));
            require(has(pair.text,zh?(local?L"WPS 删除 → 本地删除：开启":L"WPS 删除 → 本地删除：关闭"):
                (local?L"WPS deletion → local deletion: On":L"WPS deletion → local deletion: Off")));
            require(has(pair.text,zh?L"已保留":L"preserved")== (remote!=local));
            require(has(pair.text,zh?L"永久删除":L"permanently removed")==local);
        }
        auto freshOff=review(true,false,true,true,false,zh);
        require(!freshOff.warning&&!has(freshOff.text,zh?L"已保留":L"preserved"));
        require(has(freshOff.text,zh?L"本地删除 → WPS 删除：关闭":L"Local deletion → WPS deletion: Off"));
        require(has(freshOff.text,zh?L"WPS 删除 → 本地删除：关闭":L"WPS deletion → local deletion: Off"));
        auto requestedOn=review(true,false,false,false,true,zh);
        require(requestedOn.warning&&has(requestedOn.text,zh?L"永久删除":L"permanently removed"));
        auto unknown=review(false,true,false,false,false,zh);
        require(unknown.warning&&has(unknown.text,zh?L"未知或不受支持":L"unknown or unsupported"));
        require(!has(unknown.text,zh?L"本地删除 →":L"Local deletion →"));
        auto note=new_configuration_default_note(zh);
        require(has(note,zh?L"默认关闭":L"default both deletion directions to Off"));
        require(has(note,zh?L"尚未通过验收":L"not yet verified"));
        require(has(note,zh?L"旧版默认开启":L"legacy On setting"));
    }
    std::cout<<"WPS_EXISTING_EDIT_CONTRACT_PASS\n";
}
