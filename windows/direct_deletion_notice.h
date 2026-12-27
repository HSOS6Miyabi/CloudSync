#pragma once
// Presentation only. The saved preference and backend verification remain independent.
namespace direct_deletion_ui {
inline constexpr wchar_t settings[]=L"Removal requires a verified file identity on a Windows Local destination. Network storage removal is not supported; enabling alone does not remove files. Within an unchanged scope, moving or renaming a tracked file into an exclusion may remove a qualified old destination copy; the excluded new path is not uploaded. A scope change alone does not propagate deletion. Destination deletions never remove local files.";
inline constexpr wchar_t settings_zh[]=L"删除需要验证 Windows 本地目标的文件身份。目前不支持删除网络存储目标文件；仅开启开关不会删除文件。在同步范围不变时，将已跟踪文件移动或重命名到排除路径，可能删除符合条件的目标端原副本；排除后的新路径不会上传。仅改变同步范围不会传播删除。目标端删除不会移除本地文件。";
inline constexpr wchar_t requested[]=L"On — removal requires a verified file identity on a Windows Local destination. Network storage removal is not supported. Within an unchanged scope, deleting a tracked local file or moving it to an excluded path may remove a qualified old destination copy. The excluded new path is not uploaded. A scope change alone does not propagate deletion. Destination deletions never remove local files.";
inline constexpr wchar_t requested_zh[]=L"开启 — 删除需要验证 Windows 本地目标的文件身份。目前不支持删除网络存储目标文件。在同步范围不变时，删除已跟踪的本地文件或将其移到排除路径，可能删除符合条件的目标端原副本。排除后的新路径不会上传。仅改变同步范围不会传播删除。目标端删除不会移除本地文件。";
inline constexpr wchar_t retained[]=L"Off — local deletions leave destination copies intact. Destination deletions never remove local files. Turning this on requests verified removal for Windows Local destinations only; network storage removal is not supported.";
inline constexpr wchar_t retained_zh[]=L"关闭 — 本地删除会保留目标端副本。目标端删除不会移除本地文件。开启仅请求对 Windows 本地目标执行身份验证后的删除；目前不支持删除网络存储目标文件。";
inline constexpr wchar_t const* wizard(bool requested_delete) noexcept { return requested_delete?requested:retained; }
}
