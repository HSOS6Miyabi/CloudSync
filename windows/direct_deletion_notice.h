#pragma once
#include <string_view>
// Presentation only. The saved preference and backend verification remain independent.
namespace direct_deletion_ui {
inline constexpr wchar_t settings[]=L"Removal requires a verified file identity on a Windows Local destination. Network storage file deletion is not supported. Turning this on may remove qualified destination copies of previously missing tracked local files on the next sync. Within an unchanged scope, moving or renaming a tracked file into an exclusion may remove a qualified old destination copy; the excluded new path is not uploaded. A scope change alone does not propagate deletion. Destination deletions never remove local files.";
inline constexpr wchar_t settings_zh[]=L"删除需要验证 Windows 本地目标的文件身份。目前不支持删除网络存储目标文件。开启后，下次同步也可能删除此前已缺失的已跟踪本地文件在目标端符合条件的副本。在同步范围不变时，将已跟踪文件移动或重命名到排除路径，可能删除符合条件的目标端原副本；排除后的新路径不会上传。仅改变同步范围不会传播删除。目标端删除不会移除本地文件。";
inline constexpr wchar_t requested[]=L"On — removal requires a verified file identity on a Windows Local destination. Network storage file deletion is not supported. Turning this on may remove qualified destination copies of previously missing tracked local files on the next sync. Within an unchanged scope, deleting a tracked local file or moving it to an excluded path may remove a qualified old destination copy. The excluded new path is not uploaded. A scope change alone does not propagate deletion. Destination deletions never remove local files.";
inline constexpr wchar_t requested_zh[]=L"开启 — 删除需要验证 Windows 本地目标的文件身份。目前不支持删除网络存储目标文件。开启后，下次同步也可能删除此前已缺失的已跟踪本地文件在目标端符合条件的副本。在同步范围不变时，删除已跟踪的本地文件或将其移到排除路径，可能删除符合条件的目标端原副本。排除后的新路径不会上传。仅改变同步范围不会传播删除。目标端删除不会移除本地文件。";
inline constexpr wchar_t retained[]=L"Off — local deletions leave destination copies intact. Destination deletions never remove local files. Turning this on may remove qualified Windows Local destination copies of previously missing tracked local files on the next sync. Network storage file deletion is not supported.";
inline constexpr wchar_t retained_zh[]=L"关闭 — 本地删除会保留目标端副本。目标端删除不会移除本地文件。开启后，下次同步也可能删除此前已缺失的已跟踪本地文件在 Windows 本地目标中符合条件的副本。目前不支持删除网络存储目标文件。";
inline constexpr wchar_t const* wizard(bool requested_delete) noexcept { return requested_delete?requested:retained; }
// One-way desktop Direct only. The separately opted-in CLI bidirectional
// transports have their own capability checks; they are not this UI mode.
constexpr bool can_request(std::wstring_view backend) noexcept {return backend==L"local";}
constexpr bool network(std::wstring_view backend) noexcept {
    return backend==L"s3"||backend==L"webdav"||backend==L"sftp"||backend==L"ftp"||backend==L"ftps";
}
constexpr wchar_t const* unavailable(std::wstring_view backend,bool saved_requested,bool zh) noexcept {
    if(network(backend)){
        if(saved_requested)return zh?L"此网络目标不支持单向删除传播。已有开启偏好保留，无法安全删除的请求仍由同步程序保留待处理。":L"This network destination does not support one-way deletion propagation. The saved On preference is preserved; the agent holds deletion requests it cannot safely apply.";
        return zh?L"此网络目标不支持单向删除传播。本地删除会保留目标端副本。":L"This network destination does not support one-way deletion propagation. Local deletions retain destination copies.";
    }
    return zh?L"尚未确认目标类型。仅选择 Windows 本地目标时可更改此设置，已保存偏好保持不变。":L"Destination type is not confirmed. This setting can be changed only for a Windows Local destination; the saved preference is unchanged.";
}
}
