#pragma once
#include <string_view>
namespace webdav_move_notice {
inline constexpr std::string_view startup_event="DIRECT-STARTUP 1 index WEBDAV_MOVE_UNRESOLVED";
inline constexpr wchar_t reason[]=L"WEBDAV_MOVE_UNRESOLVED";
inline constexpr std::string_view error_event="SYNC ERROR WEBDAV_MOVE_UNRESOLVED: Direct WebDAV MOVE outcome unresolved; protective conflict requires qualified recovery; preserve local and remote versions";
constexpr bool watch_match(bool typed_reason,std::string_view error) noexcept{return typed_reason&&error==error_event;}
struct Copy {const wchar_t* en;const wchar_t* zh;};
inline constexpr Copy detail{
    L"WebDAV MOVE outcome is unresolved. Synchronization has stopped to protect a conflict; it will not retry automatically. Preserve the local and remote versions and the original index. Cancel or disconnect normally. Qualified recovery is required before resuming. [WEBDAV_MOVE_UNRESOLVED]",
    L"WebDAV 移动操作结果尚未确认。为保护冲突数据，同步已停止，不会自动重试。请保留本地和远端版本及原索引，正常取消或断开连接；核实并安全恢复后才能继续同步。[WEBDAV_MOVE_UNRESOLVED]"};
}
