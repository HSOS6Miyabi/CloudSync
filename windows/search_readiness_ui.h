#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
namespace search_readiness_ui {
enum class Issue { included, deferred, disabled, missing, unavailable, not_content_indexed, excluded, ambiguous, root_unqualified, query_unavailable, missing_manual };
enum class SystemAction { none, services, indexing_options, reconnect };
template<class Restart>
bool handle_reconnect(SystemAction action,bool active_child,bool transitioning,Restart&& restart) {
    if(action!=SystemAction::reconnect)return false;
    if(active_child&&!transitioning)restart();
    return true;
}
constexpr std::optional<Issue> parse(std::wstring_view state) noexcept {
    if(state==L"scope_included")return Issue::included;
    if(state==L"deferred_service")return Issue::deferred;
    if(state==L"service_disabled")return Issue::disabled;
    if(state==L"service_missing")return Issue::missing;
    if(state==L"service_unavailable")return Issue::unavailable;
    if(state==L"not_content_indexed")return Issue::not_content_indexed;
    if(state==L"scope_excluded")return Issue::excluded;
    if(state==L"receipt_ambiguous")return Issue::ambiguous;
    if(state==L"root_unqualified")return Issue::root_unqualified;
    if(state==L"query_unavailable")return Issue::query_unavailable;
    if(state==L"scope_missing_manual")return Issue::missing_manual;
    return {};
}
struct Advice {std::wstring_view title,body;SystemAction system;};
constexpr Advice advice(Issue issue,bool zh) noexcept {
    const auto title=zh?L"资源管理器进度":L"Explorer progress";
    switch(issue){
        case Issue::included:return {L"",L"",SystemAction::none};
        case Issue::deferred:return {title,zh?L"Windows Search 未就绪，服务恢复后自动检查。":L"Windows Search is not ready. We will recheck automatically.",SystemAction::services};
        case Issue::disabled:return {title,zh?L"Windows Search 已禁用，请检查服务设置。":L"Windows Search is disabled. Check the service settings.",SystemAction::services};
        case Issue::missing:return {title,zh?L"系统缺少 Windows Search，请联系管理员。":L"Windows Search is missing. Contact your administrator.",SystemAction::services};
        case Issue::unavailable:return {title,zh?L"暂时无法确认 Windows Search 状态，将自动复查。":L"Windows Search status is unavailable. We will recheck.",SystemAction::services};
        case Issue::not_content_indexed:return {title,zh?L"此文件夹已设置为不索引内容。":L"This folder is set not to index contents.",SystemAction::indexing_options};
        case Issue::excluded:return {title,zh?L"现有索引规则或策略不允许自动加入。":L"An existing indexing rule or policy prevents enrollment.",SystemAction::indexing_options};
        case Issue::ambiguous:return {title,zh?L"无法确认既有索引规则，请检查索引选项。":L"An existing indexing rule could not be verified.",SystemAction::indexing_options};
        case Issue::root_unqualified:return {zh?L"同步根注册未确认":L"Sync root not verified",zh?L"可重新连接并检查注册，不删除同步文件。":L"Reconnect to check registration without deleting synced files.",SystemAction::reconnect};
        case Issue::query_unavailable:return {title,zh?L"暂时无法查询索引，将自动复查。":L"Indexing scope is unavailable. We will recheck.",SystemAction::indexing_options};
        case Issue::missing_manual:return {title,zh?L"此工作区未纳入索引，请检查索引选项。":L"This workspace is not indexed. Check indexing options.",SystemAction::indexing_options};
    }
    return {title,L"",SystemAction::none};
}
}
