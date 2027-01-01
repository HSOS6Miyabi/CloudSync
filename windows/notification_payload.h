#pragma once

#include <bitset>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace cs_notice {
enum class Kind { complete, attention, conflict, retained, missing, missing_many, missing_protected, conflict_choice, conflict_restricted, upload_check, retry_sync, repair, processors, processors_reconcile, decrypt_key, pressure, mapped_restored, test };
inline bool is_recovery(Kind kind) noexcept {
    return kind==Kind::upload_check||kind==Kind::retry_sync||kind==Kind::repair;
}
inline bool is_file_choice(Kind kind) noexcept {
    return kind==Kind::conflict_choice||kind==Kind::conflict_restricted;
}

inline bool is_missing(Kind kind) noexcept {
    return kind==Kind::missing||kind==Kind::missing_many||kind==Kind::missing_protected;
}

// Arguments carry a random route and a fixed verb. Only a live workspace
// with the original, unchanged review may apply a choice.
enum class Action : std::uintptr_t {
    activity=1, folder=2, restore=3, review=4,
    conflict_details, keep_both, keep_latest, keep_remote, keep_local,
    remove, verify, retry, details, repair, processors, reconcile_processors, lower_limits, parallel_settings,
    open_restored_file, open_restored_folder
};
inline bool is_processor_reconcile_action(Action a) noexcept {
    return a==Action::reconcile_processors;
}
inline bool is_pressure_action(Action a) noexcept {
    return a==Action::lower_limits||a==Action::parallel_settings;
}
inline bool is_missing_action(Action a) noexcept {
    return a==Action::restore||a==Action::remove||a==Action::review;
}
inline bool is_recovery_action(Action a) noexcept {
    return a==Action::verify||a==Action::retry||a==Action::details||a==Action::repair;
}
inline bool is_conflict_action(Action a) noexcept {
    return a>=Action::conflict_details&&a<=Action::keep_local;
}
inline constexpr const wchar_t* choice_label(Action a,bool zh) noexcept {
    switch(a){
    case Action::keep_both:return zh?L"都保留":L"Keep both";
    case Action::keep_latest:return zh?L"保留最新的":L"Keep the newest";
    case Action::keep_remote:return zh?L"只保留远端":L"Keep only the remote version";
    case Action::keep_local:return zh?L"只保留本地":L"Keep only the local version";
    default:return zh?L"查看详情":L"View details";
    }
}
inline std::optional<Action> action_for(std::wstring const& arg,std::wstring_view selection={}) noexcept {
    if(arg.size()<17 || arg.size()>27 || arg.find_first_not_of(L"0123456789abcdef")!=16)return {};
    if(arg.ends_with(L".openfile") && arg.size()==25)return Action::open_restored_file;
    if(arg.ends_with(L".openfolder") && arg.size()==27)return Action::open_restored_folder;
    if(arg.ends_with(L".activity") && arg.size()==25)return Action::activity;
    if(arg.ends_with(L".lower") && arg.size()==22)return Action::lower_limits;
    if(arg.ends_with(L".limits") && arg.size()==23)return Action::parallel_settings;
    if(arg.ends_with(L".reconcile") && arg.size()==26)return Action::reconcile_processors;
    if(arg.ends_with(L".setup") && arg.size()==22)return Action::processors;
    if(arg.ends_with(L".folder") && arg.size()==23)return Action::folder;
    if(arg.ends_with(L".restore") && arg.size()==24)return Action::restore;
    if(arg.ends_with(L".remove") && arg.size()==23)return Action::remove;
    if(arg.ends_with(L".verify") && arg.size()==23)return Action::verify;
    if(arg.ends_with(L".retry") && arg.size()==22)return Action::retry;
    if(arg.ends_with(L".repair") && arg.size()==23)return Action::repair;
    if(arg.ends_with(L".details") && arg.size()==24)return Action::details;
    if(arg.ends_with(L".review") && arg.size()==23)return Action::review;
    // Only the Apply button accepts a selection. Body clicks and missing
    // or unrecognized values always lead to the read-only list first.
    if(arg.ends_with(L".conflict")&&arg.size()==25)return Action::conflict_details;
    if(arg.ends_with(L".resolve")&&arg.size()==24){
        if(selection==L"both")return Action::keep_both;
        if(selection==L"latest")return Action::keep_latest;
        if(selection==L"remote")return Action::keep_remote;
        if(selection==L"local")return Action::keep_local;
        return Action::conflict_details;
    }
    return {};
}

// Stable categories, independent of localized text, attempt counts and the
// transient "Syncing" panel shown between two failed passes.
enum class SyncIssue { retry, permanent, reconcile, sign_in, webdav_move, s3_publication, sftp_identity, count };

namespace detail {
inline void append_text(std::wstring& xml, std::wstring const& text, std::size_t limit) {
    for (std::size_t i = 0; i < text.size() && limit; ++i) {
        const auto c = static_cast<unsigned>(text[i]);
        if (c >= 0xd800 && c <= 0xdbff) {
            if (i + 1 == text.size() || text[i + 1] < 0xdc00 || text[i + 1] > 0xdfff)
                continue;
            if (limit < 2) break;
            xml.append(text, i, 2);
            ++i;
            limit -= 2;
            continue;
        }
        if ((c < 0x20 && c != 9 && c != 10 && c != 13) ||
            (c >= 0xdc00 && c <= 0xdfff) || c == 0xfffe || c == 0xffff || c > 0x10ffff)
            continue;
        const unsigned units = c > 0xffff ? 2 : 1;
        if (units > limit) break;
        limit -= units;
        switch (c) {
        case L'&': xml += L"&amp;"; break;
        case L'<': xml += L"&lt;"; break;
        case L'>': xml += L"&gt;"; break;
        case L'"': xml += L"&quot;"; break;
        case L'\'': xml += L"&apos;"; break;
        default: xml += text[i]; break;
        }
    }
}
} // namespace detail

// One per workspace. Keep only the text that Windows can actually display.
class NotificationThrottle {
    struct Warning { std::uint64_t at; std::wstring text; };
    std::deque<Warning> recent;
    std::optional<std::uint64_t> completed;
    std::bitset<static_cast<std::size_t>(SyncIssue::count)> syncIssues;
    std::wstring workspaceRoot;
public:
    void connect_workspace(std::wstring const& root) {
        if (root == workspaceRoot) return;
        workspaceRoot = root;
        syncIssues.reset();
    }
    void reset_sync_issues() noexcept { syncIssues.reset(); }

    bool admit(Kind kind, std::wstring const& title, std::wstring const& body, std::uint64_t now,
               std::optional<SyncIssue> issue = {}) {
        // MissingPrompt already coalesces complete lists by workspace.
        // Different lists can have exactly the same visible title and count.
        if (is_missing(kind)||is_file_choice(kind)||kind==Kind::test||kind==Kind::processors_reconcile) return true;
        if (issue) {
            const auto index = static_cast<std::size_t>(*issue);
            if (index >= syncIssues.size() || syncIssues.test(index)) return false;
            syncIssues.set(index);
            return true;
        }
        while (!recent.empty() && now - recent.front().at >= 30000) recent.pop_front();
        if (kind == Kind::complete) {
            if (completed && now - *completed < 60000) return false;
            completed = now;
            return true;
        }
        std::wstring text;
        detail::append_text(text, title, 96);
        text += L"</text><text>";
        detail::append_text(text, body, 384);
        for (auto const& item : recent)
            if (item.text == text) return false;
        if (recent.size() == 64) recent.pop_front();
        recent.push_back({now, std::move(text)});
        return true;
    }
};

inline std::wstring payload(Kind kind, bool chinese, std::wstring const& title,
                            std::wstring const& message, std::wstring const& key,
                            unsigned removable=0, unsigned total=0, std::wstring const& repairLabel={}) {
    if (key.empty() || key.size() > 128 ||
        key.find_first_not_of(L"0123456789abcdefABCDEF") != std::wstring::npos)
        return {};

    const auto activity = key + L".activity";
    const auto folder = key + L".folder";
    std::wstring xml = L"<toast launch=\"";
    xml += is_file_choice(kind)?key+L".conflict":is_missing(kind)?key+L".review":
        is_recovery(kind)?key+L".details":kind==Kind::pressure?key+L".limits":kind==Kind::processors_reconcile?key+L".reconcile":(kind==Kind::processors||kind==Kind::decrypt_key)?key+L".setup":kind==Kind::mapped_restored?key+L".openfolder":kind==Kind::complete?folder:activity;
    xml += L"\"><visual><binding template=\"ToastGeneric\"><text>";
    detail::append_text(xml, title, 96);
    xml += L"</text><text>";
    detail::append_text(xml, message, 384);
    xml += L"</text></binding></visual><actions>";
    auto button = [&](const wchar_t* label, std::wstring const& args) {
        xml += L"<action activationType=\"foreground\" content=\"";
        detail::append_text(xml,label,64);
        xml += L"\" arguments=\"" + args + L"\"/>";
    };
    if(is_file_choice(kind)){
        xml+=L"<input id=\"decision\" type=\"selection\" defaultInput=\"details\">";
        auto option=[&](const wchar_t* id,Action a){
            xml+=L"<selection id=\"";xml+=id;xml+=L"\" content=\"";
            xml+=choice_label(a,chinese);xml+=L"\"/>";
        };
        option(L"details",Action::conflict_details);
        option(L"both",Action::keep_both);
        if(kind==Kind::conflict_choice)option(L"latest",Action::keep_latest);
        option(L"remote",Action::keep_remote);
        if(kind==Kind::conflict_choice)option(L"local",Action::keep_local);
        xml+=L"</input>";
        button(chinese?L"确定":L"Apply",key+L".resolve");
    }else if (is_missing(kind)) {
        if(kind==Kind::missing&&!total)removable=total=1;
        auto label=[&](bool remove,unsigned count){
            if(total<=1)return std::wstring(remove?(chinese?L"确认删除":L"Yes, delete"):(chinese?L"恢复此项":L"No, restore"));
            return std::wstring(remove?(chinese?L"删除 ":L"Delete "):(chinese?L"恢复 ":L"Restore "))+std::to_wstring(count)+(chinese?L" 项":L"");
        };
        if(kind!=Kind::missing_protected&&removable&&removable<=total)
            button(label(true,removable).c_str(),key+L".remove");
        button(label(false,total).c_str(),key+L".restore");
        button(chinese?L"查看详情":L"View details",key+L".review");
    } else if(kind==Kind::pressure){
        button(chinese?L"降低并发并保存":L"Save lower limits",key+L".lower");
        button(chinese?L"传输设置":L"Transfer settings",key+L".limits");
    } else if(kind==Kind::processors_reconcile){
        button(chinese?L"立即一致化并重传":L"Reconcile and re-upload now",key+L".reconcile");
        button(chinese?L"配置前处理器":L"Set up preprocessors",key+L".setup");
    } else if(kind==Kind::decrypt_key){
        button(chinese?L"输入密钥":L"Enter key",key+L".setup");
        button(chinese?L"查看活动":L"View activity",activity);
    } else if(kind==Kind::processors){
        button(chinese?L"配置前处理器":L"Set up preprocessors",key+L".setup");
        button(chinese?L"查看活动":L"View activity",activity);
    } else if(kind==Kind::mapped_restored){
        button(chinese?L"打开文件":L"Open file",key+L".openfile");
        button(chinese?L"打开所在文件夹":L"Show in folder",key+L".openfolder");
    } else if(is_recovery(kind)){
        if(kind==Kind::upload_check)button(chinese?L"核对上传并继续":L"Verify uploads",key+L".verify");
        else if(kind==Kind::retry_sync)button(chinese?L"立即重试":L"Retry now",key+L".retry");
        else if(!repairLabel.empty())button(repairLabel.c_str(),key+L".repair");
        button(chinese?L"查看详情":L"View details",key+L".details");
    } else {
        button(chinese ? L"查看活动" : L"View activity", activity);
        button(chinese ? L"打开文件夹" : L"Open folder", folder);
    }
    xml += L"</actions>";
    if (kind == Kind::complete) xml += L"<audio silent=\"true\"/>";
    xml += L"</toast>";
    return xml;
}
// This action only opens the chooser. It carries no path, credentials,
// profile or write request, and works without a live owner token.
inline constexpr wchar_t workspace_action[]=L"cloudsync.open-workspaces.v1";
inline std::wstring workspace_payload(bool chinese,std::wstring const& title,std::wstring const& body){
    std::wstring xml=L"<toast launch=\"";
    xml+=workspace_action;xml+=L"\"><visual><binding template=\"ToastGeneric\"><text>";
    detail::append_text(xml,title,96);
    xml+=L"</text><text>";detail::append_text(xml,body,384);
    xml+=L"</text></binding></visual><actions><action activationType=\"foreground\" arguments=\"";
    xml+=workspace_action;xml+=L"\" content=\"";
    xml+=chinese?L"打开工作区":L"Open workspaces";
    xml+=L"\"/></actions></toast>";
    return xml;
}
} // namespace cs_notice
