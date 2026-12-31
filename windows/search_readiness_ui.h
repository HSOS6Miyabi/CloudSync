#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
namespace search_readiness_ui {
enum class Issue { included, deferred, disabled, missing, unavailable, not_content_indexed, excluded, ambiguous, root_unqualified, query_unavailable, missing_manual };
enum class SystemAction { none, services, indexing_options, connection_settings };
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
    const auto title=zh?L"资源管理器进度显示":L"Explorer progress display";
    switch(issue){
        case Issue::included:return {L"",L"",SystemAction::none};
        case Issue::deferred:return {title,zh?L"Windows Search 暂未运行或正在转换状态。文件同步仍可继续；服务恢复后 CloudSync 会在可用时检查此工作区的索引。":L"Windows Search is temporarily unavailable or changing state. File sync can continue; CloudSync will check this workspace's index when the service is available.",SystemAction::services};
        case Issue::disabled:return {title,zh?L"Windows Search 已禁用。若需资源管理器进度，请在 Windows 服务中检查设置，或联系管理员。CloudSync 不会更改服务启动策略。":L"Windows Search is disabled. For Explorer progress, check Windows Services or contact your administrator. CloudSync does not change the service startup policy.",SystemAction::services};
        case Issue::missing:return {title,zh?L"当前 Windows 环境未安装或不提供 Windows Search。文件同步不受此项检查影响。请联系管理员确认系统组件。":L"Windows Search is not installed or available on this Windows edition. File sync is unaffected by this check. Ask your administrator to verify the component.",SystemAction::services};
        case Issue::unavailable:return {title,zh?L"暂时无法确认 Windows Search 状态。文件同步可继续；CloudSync 将在下次工作区维护或重新连接时检查。":L"CloudSync cannot verify Windows Search right now. File sync can continue; CloudSync will check this workspace again during maintenance or reconnection.",SystemAction::services};
        case Issue::not_content_indexed:return {title,zh?L"此文件夹已设置为不索引内容。CloudSync 尊重该设置，不会自动清除它。":L"This folder is configured not to index contents. CloudSync respects that setting and will not clear it automatically.",SystemAction::indexing_options};
        case Issue::excluded:return {title,zh?L"此工作区的现有索引规则或系统策略不允许自动加入索引。CloudSync 不会覆盖这些规则。":L"Existing indexing rules or system policy do not allow automatic enrollment of this workspace. CloudSync will not override them.",SystemAction::indexing_options};
        case Issue::ambiguous:return {title,zh?L"无法确认此前索引规则的当前归属。CloudSync 不会无条件重建或删除该规则。可检查 Windows 索引选项。":L"CloudSync cannot verify the ownership of an earlier indexing rule. It will not recreate or remove that rule unconditionally. Check Windows Indexing Options.",SystemAction::indexing_options};
        case Issue::root_unqualified:return {title,zh?L"暂时无法确认此工作区的完整 Windows 同步根注册。请检查工作区连接；文件同步与进度显示分别处理。":L"CloudSync cannot verify this workspace's full Windows sync-root registration. Check the workspace connection; sync and progress display are handled independently.",SystemAction::connection_settings};
        case Issue::query_unavailable:return {title,zh?L"暂时无法查询此工作区的索引范围。CloudSync 将在下次工作区维护或重新连接时检查；不能据此判断文件同步失败。":L"CloudSync cannot query this workspace indexing scope right now. It will check again during workspace maintenance or reconnection; this is not evidence of a file-sync failure.",SystemAction::indexing_options};
        case Issue::missing_manual:return {title,zh?L"此工作区目前未纳入索引。为保留既有设置，CloudSync 不会自动重新加入。":L"This workspace is not currently included in the indexing scope. To preserve existing settings, CloudSync will not automatically add it again.",SystemAction::indexing_options};
    }
    return {title,L"",SystemAction::none};
}
}
