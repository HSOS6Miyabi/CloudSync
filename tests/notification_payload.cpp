#include "../windows/notification_payload.h"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

void require(bool condition, char const* message) {
    if (!condition) {
        std::cerr << "notification_payload: " << message << '\n';
        std::exit(1);
    }
}

bool contains(std::wstring const& value, std::wstring const& fragment) {
    return value.find(fragment) != std::wstring::npos;
}

std::size_t occurrences(std::wstring const& value, std::wstring const& fragment) {
    std::size_t count = 0;
    std::size_t position = 0;
    while ((position = value.find(fragment, position)) != std::wstring::npos) {
        ++count;
        position += fragment.size();
    }
    return count;
}

void check_payload(cs_notice::Kind kind, bool chinese, std::wstring const& key) {
    const std::wstring title = L"A & <title> \"quoted\" 'text'>";
    const std::wstring message = L"Message & <body> \"quoted\" 'text'>";
    const auto xml = cs_notice::payload(kind, chinese, title, message, key);
    const bool complete = kind == cs_notice::Kind::complete;
    const std::wstring activity = key + L".activity";
    const std::wstring folder = key + L".folder";

    require(!xml.empty(), "valid hex profile key returned an empty payload");
    require(occurrences(xml, L"<toast ") == 1 && occurrences(xml, L"</toast>") == 1,
            "payload must have one toast root");
    require(contains(xml, L"<binding template=\"ToastGeneric\">") &&
                occurrences(xml, L"<text>") == 2 && occurrences(xml, L"</text>") == 2,
            "payload must contain two ToastGeneric text fields");
    require(contains(xml, L"<toast launch=\"" + (complete ? folder : activity) + L"\">"),
            "toast launch target does not match the notification body target");

    const std::wstring escaped_title = L"A &amp; &lt;title&gt; &quot;quoted&quot; &apos;text&apos;&gt;";
    const std::wstring escaped_message = L"Message &amp; &lt;body&gt; &quot;quoted&quot; &apos;text&apos;&gt;";
    require(contains(xml, L"<text>" + escaped_title + L"</text>"), "title was not XML-escaped");
    require(contains(xml, L"<text>" + escaped_message + L"</text>"), "message was not XML-escaped");

    const std::wstring activity_label = chinese ? L"\u67e5\u770b\u6d3b\u52a8" : L"View activity";
    const std::wstring folder_label = chinese ? L"\u6253\u5f00\u6587\u4ef6\u5939" : L"Open folder";
    require(contains(xml, L"<action activationType=\"foreground\" content=\"" + activity_label +
                             L"\" arguments=\"" + activity + L"\"/>"),
            "activity button is missing, not foreground, or has the wrong argument");
    require(contains(xml, L"<action activationType=\"foreground\" content=\"" + folder_label +
                             L"\" arguments=\"" + folder + L"\"/>"),
            "folder button is missing, not foreground, or has the wrong argument");
    require(occurrences(xml, L"<action ") == 2, "payload must contain exactly two action buttons");

    if (complete) {
        require(contains(xml, L"<audio silent=\"true\"/>"), "complete payload must be silent");
        require(occurrences(xml, L"<audio") == 1, "complete payload must contain one audio element");
    } else {
        require(occurrences(xml, L"<audio") == 0, "non-complete payload must not add silent audio");
    }
}

} // namespace

int main() {
    using cs_notice::Kind;
    using cs_notice::SyncIssue;
    using cs_notice::Action;
    const std::wstring route=L"ab40618345dad626";
    for(bool chinese:{false,true}){
        const auto standalone=cs_notice::workspace_payload(chinese,L"<owner>",L"one & two");
        require(contains(standalone,L"&lt;owner&gt;")&&contains(standalone,L"one &amp; two")&&
            occurrences(standalone,cs_notice::workspace_action)==2&&!contains(standalone,L"dismiss")&&
            contains(standalone,chinese?L"打开工作区":L"Open workspaces"),"ownerless shell notice has no working action");
    }
    const auto single=cs_notice::payload(Kind::missing,true,L"你删除了这个文件吗？",L"仅测试提示",route);
    require(contains(single,route+L".remove")&&contains(single,route+L".restore")&&
        contains(single,route+L".review")&&!contains(single,L".delete")&&occurrences(single,L"<action ")==3,
        "single missing item did not offer remove, restore and review actions");
    require(contains(single,L"确认删除")&&contains(single,L"恢复此项"),"single missing labels");
    const auto mixedZh=cs_notice::payload(Kind::missing_many,true,L"CloudSync 测试",L"4 项中有 3 项可删除",route,3,4);
    require(contains(mixedZh,L"删除 3 项")&&contains(mixedZh,L"恢复 4 项")&&!contains(mixedZh,L"同步删除 "),"compact Chinese missing batch labels");
    const auto mixed=cs_notice::payload(Kind::missing_many,false,L"CloudSync test",L"3 of 4 items can be removed",route,3,4);
    require(contains(mixed,route+L".remove")&&contains(mixed,route+L".restore")&&
        contains(mixed,route+L".review")&&contains(mixed,L"Delete 3")&&contains(mixed,L"Restore 4")&&
        occurrences(mixed,L"<action ")==3,"mixed missing preview/action count");
    const auto protectedItems=cs_notice::payload(Kind::missing_protected,false,L"CloudSync test",L"Kept items",route,0,4);
    require(!contains(protectedItems,route+L".remove")&&contains(protectedItems,route+L".restore")&&
        contains(protectedItems,route+L".review")&&occurrences(protectedItems,L"<action ")==2,
        "fully protected missing batch offered remove");
    require(cs_notice::action_for(route+L".remove")==Action::remove&&
        cs_notice::action_for(route+L".restore")==Action::restore&&
        cs_notice::action_for(route+L".review")==Action::review,
        "missing actions not recognized");
    require(!contains(single,L"脱水")&&!contains(single,L"占位符"),"technical jargon in a user decision");
    const auto upload=cs_notice::payload(Kind::upload_check,false,L"CloudSync test",L"No upload will run",route);
    require(contains(upload,route+L".verify")&&contains(upload,route+L".details")&&
        !contains(upload,route+L".retry")&&occurrences(upload,L"<action ")==2,"upload-check actions");
    const auto login=cs_notice::payload(Kind::repair,true,L"CloudSync",L"登录已过期",route,0,0,L"重新登录");
    require(contains(login,route+L".repair")&&contains(login,route+L".details")&&
        contains(login,L"重新登录")&&cs_notice::action_for(route+L".repair")==Action::repair&&
        !contains(login,L".retry")&&occurrences(login,L"<action ")==2,"specific repair action");
    const auto retry=cs_notice::payload(Kind::retry_sync,false,L"CloudSync test",L"No retry will run",route);
    require(contains(retry,route+L".retry")&&contains(retry,route+L".details")&&
        !contains(retry,route+L".verify")&&occurrences(retry,L"<action ")==2,"retry-sync actions");
    require(cs_notice::action_for(route+L".verify")==Action::verify&&
        cs_notice::action_for(route+L".retry")==Action::retry&&
        cs_notice::action_for(route+L".details")==Action::details,"recovery actions not recognized");
    const auto pressure=cs_notice::payload(Kind::pressure,true,L"并行传输多次失败",
        L"近期多次失败，建议降低并发上限。",route);
    require(contains(pressure,L"launch=\""+route+L".limits\"")&&
        contains(pressure,L"content=\"降低并发并保存\" arguments=\""+route+L".lower\"")&&
        contains(pressure,L"content=\"传输设置\" arguments=\""+route+L".limits\"")&&
        cs_notice::action_for(route+L".lower")==Action::lower_limits&&
        cs_notice::action_for(route+L".limits")==Action::parallel_settings&&
        occurrences(pressure,L"<action ")==2,"pressure notification did not route save-lower and settings actions");
    require(!cs_notice::action_for(route+L".lower/")&&!cs_notice::action_for(route+L".limitsx"),
        "malformed pressure action accepted");
    const auto test=cs_notice::payload(Kind::test,false,L"CloudSync notification test",L"Test only",route);
    require(contains(test,route+L".activity")&&contains(test,route+L".folder")&&
        !contains(test,route+L".verify")&&occurrences(test,L"<action ")==2,"independent test notification payload");
    require(cs_notice::action_for(route+L".folder")==Action::folder&&cs_notice::action_for(route+L".activity")==Action::activity,
        "legacy actions not recognized");
    for(auto suffix:{L".delete",L".remove/",L".verify x",L".retry/",L".details.",L".restore/",L".review x",L".review.",L".unknown",L".folder/a"})
        require(!cs_notice::action_for(route+suffix),"untrusted notification action accepted");
    require(!cs_notice::action_for(L"xy40618345dad626.restore"),"non-hex route accepted");
    for(bool zh:{false,true}){
        auto xml=cs_notice::payload(Kind::conflict_choice,zh,L"Files & folders",L"Compare",route);
        require(contains(xml,route+L".conflict")&&contains(xml,route+L".resolve")&&
            contains(xml,L"<input id=\"decision\" type=\"selection\" defaultInput=\"details\">")&&
            occurrences(xml,L"<selection ")==5&&occurrences(xml,L"<action ")==1,"incomplete conflict dropdown");
        for(auto a:{Action::conflict_details,Action::keep_both,Action::keep_latest,Action::keep_remote,Action::keep_local})
            require(contains(xml,cs_notice::choice_label(a,zh)),"choice not localized");
        auto limited=cs_notice::payload(Kind::conflict_restricted,zh,L"Conflict",L"Compare",route);
        require(occurrences(limited,L"<selection ")==3&&!contains(limited,L"id=\"local\"")&&
            !contains(limited,L"id=\"latest\""),"offered unsupported overwrite");
    }
    for(auto selection:{L"both",L"latest",L"remote",L"local",L"details",L"",L"unknown",L"local&other"})
        require(cs_notice::action_for(route+L".conflict",selection)==Action::conflict_details,
            "body activated a version choice");
    for(auto selection:{L"details",L"",L"arbitrary",L"remote/file"})
        require(cs_notice::action_for(route+L".resolve",selection)==Action::conflict_details,
            "malformed selection changed data");
    require(cs_notice::action_for(route+L".resolve",L"both")==Action::keep_both&&
        cs_notice::action_for(route+L".resolve",L"latest")==Action::keep_latest&&
        cs_notice::action_for(route+L".resolve",L"remote")==Action::keep_remote&&
        cs_notice::action_for(route+L".resolve",L"local")==Action::keep_local,"selection mapping");
    cs_notice::NotificationThrottle workspace, another;
    workspace.connect_workspace(L"workspace-a");
    auto attempt = [&](SyncIssue issue, std::uint64_t when) {
        return workspace.admit(Kind::attention, L"Sync", std::to_wstring(when), when, issue);
    };
    require(attempt(SyncIssue::retry, 0), "first failure must notify");
    for (unsigned minute=1; minute<=120; ++minute)
        require(!attempt(SyncIssue::retry, minute * 60000ULL), "retry loop generated another toast");
    require(attempt(SyncIssue::reconcile, 7200001), "escalation must notify");
    require(!attempt(SyncIssue::retry, 7260001), "alternating failures repeated the original toast");
    require(!attempt(SyncIssue::reconcile, 7320001), "pending upload generated another toast");
    require(another.admit(Kind::attention, L"Sync", L"Pending", 7320001, SyncIssue::reconcile),
            "a different workspace inherited this failure");
    require(attempt(SyncIssue::sign_in, 7320002), "sign-in action was hidden by reconciliation");
    workspace.reset_sync_issues();
    require(attempt(SyncIssue::reconcile, 7320003), "success did not rearm the same failure");
    require(!attempt(SyncIssue::reconcile, 7380003), "rearmed failure repeated");
    workspace.connect_workspace(L"workspace-a");
    require(!attempt(SyncIssue::reconcile, 7440003), "same-root reconnect rearmed the toast");
    workspace.connect_workspace(L"workspace-b");
    require(attempt(SyncIssue::reconcile, 7500003), "workspace switch suppressed a new issue");
    cs_notice::NotificationThrottle first, second;
    require(first.admit(Kind::missing_many,L"2",L"review",0)&&first.admit(Kind::missing_many,L"2",L"review",1),
            "text throttle swallowed a newly grouped list of the same size");
    require(first.admit(Kind::complete,L"",L"",0), "first completion suppressed");
    require(first.admit(Kind::attention,L"a",L"x",1), "first warning suppressed");
    require(first.admit(Kind::conflict,L"b",L"x",2), "different warning suppressed");
    require(!first.admit(Kind::attention,L"a",L"x",30000), "alternating warning repeated");
    require(second.admit(Kind::attention,L"a",L"x",30000), "workspace shared throttle");
    require(first.admit(Kind::attention,L"a",L"x",30001), "duplicate extended quiet period");
    require(!first.admit(Kind::complete,L"",L"",59999), "completion repeated too soon");
    require(first.admit(Kind::complete,L"",L"",60000), "completion never rearmed");
    const std::wstring visible(384, L'z');
    require(first.admit(Kind::retained,L"a",visible,60001), "new warning suppressed");
    require(!first.admit(Kind::retained,L"a",visible+L"hidden",60002), "invisible suffix repeated warning");
    for (int i=0;i<64;++i)
        require(first.admit(Kind::attention,L"a",std::to_wstring(i),60003), "distinct warning suppressed");
    require(first.admit(Kind::retained,L"a",visible,60004), "oldest entry not evicted");

    const std::wstring key = L"0123456789ABCDEF";
    const std::vector<cs_notice::Kind> kinds = {
        cs_notice::Kind::complete,
        cs_notice::Kind::attention,
        cs_notice::Kind::conflict,
        cs_notice::Kind::retained,
    };
    for (const auto kind : kinds) {
        check_payload(kind, false, key);
        check_payload(kind, true, key);
    }

    require(cs_notice::payload(cs_notice::Kind::complete, false, L"title", L"message", L"").empty(),
            "empty profile key must be rejected");
    require(cs_notice::payload(cs_notice::Kind::complete, false, L"title", L"message", L"AB12-GH").empty(),
            "non-hex profile key must be rejected");
    return 0;
}
