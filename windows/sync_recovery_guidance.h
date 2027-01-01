#pragma once
#include <algorithm>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

// Event text can select troubleshooting advice. The actual repair is gated
// by the current workspace, live worker, offer and explicit user gesture.
namespace sync_recovery {
enum class Issue {
    Unknown, Network, Service, Busy, Disk, Quota, Access, Login, Locked, Changed,
    Workspace, Configuration, Scope, Index, Transforms, Provider, Connection,
    Identity, Certificate, Conflict, RemoteRetained, WpsRetained, LocalRetained,
    Reconcile, Upload, UploadMetadata, Delete, Ticket, Move, Publication, Integrity,
    Multipart, UploadData, FileType, FileProtection
};
enum class Destination { Activity, Settings, Folder, Pending, Preprocessors };
struct Advice {
    Destination destination;
    std::wstring_view zh, en;
    std::wstring_view text(bool chinese) const { return chinese ? zh : en; }
};

inline constexpr Issue wps_issue(std::wstring_view key) noexcept {
    using enum Issue;
    if(key==L"upload-metadata-mismatch")return UploadMetadata;
    if(key==L"upload-commit-pending")return Upload;
    if(key==L"upload-ticket-rejected")return Ticket;
    if(key==L"upload-type-denied")return FileType;
    if(key==L"upload-block-failed")return Multipart;
    if(key==L"upload-send-failed")return UploadData;
    if(key==L"file-locked")return Locked;
    if(key==L"file-protection")return FileProtection;
    if(key==L"remote-directory-delete-hold")return WpsRetained;
    if(key==L"local-directory-delete-hold")return LocalRetained;
    if(key==L"directory-conflict-hold"||key==L"api-error-409")return Conflict;
    if(key==L"delete-confirm-timeout")return Delete;
    if(key==L"reconciliation-required")return Reconcile;
    if(key==L"network-unavailable"||key==L"network-transport")return Network;
    if(key==L"api-error-429")return Busy;
    if(key==L"api-error-5xx"||key==L"request-failed"||key==L"remote-snapshot-failed")return Service;
    if(key==L"api-error-401"||key==L"authentication-required"||key==L"session-unverified"||
       key==L"session-renewal-failed"||key==L"sign-in-failed"||key==L"session-configuration-invalid")return Login;
    if(key==L"api-error-403"||key==L"access-denied"||key==L"local-io-permission-denied")return Access;
    if(key==L"local-io-sharing-violation")return Locked;
    if(key==L"transient-local-race")return Changed;
    if(key==L"sqlite-error"||key==L"index-unavailable"||key==L"binding-invalid"||key==L"state-binding-mismatch")return Index;
    if(key==L"configuration-invalid"||key==L"options-invalid")return Configuration;
    if(key==L"transform-invalid"||key==L"transform-mismatch")return Transforms;
    if(key==L"api-error-404"||key==L"list-spaces-failed"||key==L"scope-unavailable"||key==L"scope-unverified"||
       key==L"reserved-root-name"||key==L"selection-group-mismatch"||key==L"selection-not-folder"||
       key==L"selection-parent-missing"||key==L"selection-type-unconfirmed")return Scope;
    if(key==L"local-io"||key==L"local-scan-failed"||key==L"workspace-unavailable"||key==L"environment-unavailable")return Workspace;
    if(key==L"cfapi-placeholder-error"||key==L"cloud-provider-unavailable"||key==L"registration-failed")return Provider;
    if(key==L"metadata-invalid"||key==L"identity-invalid")return Integrity;
    return Unknown;
}

// Older agents and other backends can emit an untyped SYNC ERROR. Match
// common symptoms only for troubleshooting. Never echo the supplied text.
inline Issue symptom(std::wstring_view source) {
    using enum Issue;
    std::wstring s(source.substr(0,4096));
    for(auto& c:s)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';
    auto has=[&](std::wstring_view key){return s.find(key)!=std::wstring::npos;};
    if(has(L"certificate")||has(L"untrusted root")||has(L"证书"))return Certificate;
    if(has(L"host key")||has(L"host identity")||has(L"主机密钥"))return Identity;
    if(has(L"disk full")||has(L"no space left")||has(L"not enough space")||has(L"free disk space")||
       has(L"os error 112")||has(L"磁盘空间")||has(L"磁盘已满"))return Disk;
    if(has(L"quota")||has(L"storage full")||has(L"insufficient storage")||has(L" 507 ")||has(L"配额")||has(L"云端空间不足"))return Quota;
    if(has(L"invalid_grant")||has(L"unauthorized")||has(L"token expired")||has(L"authentication required")||
       has(L"sign-in")||has(L" 401")||has(L"登录已过期"))return Login;
    if(has(L"permission denied")||has(L"access denied")||has(L"access is denied")||has(L"forbidden")||
       has(L" 403")||has(L"拒绝访问")||has(L"没有权限"))return Access;
    if(has(L"database is locked")||has(L"sqlite")||has(L"original index")||has(L"index directory")||has(L"原索引"))return Index;
    if(has(L"sharing violation")||has(L"used by another process")||has(L"os error 32")||has(L"os error 33")||
       has(L"file is locked")||has(L"另一个程序")||has(L"占用"))return Locked;
    if(has(L"changed since scan")||has(L"changed while")||has(L"file changed")||has(L"文件已改变"))return Changed;
    if(has(L"too many requests")||has(L"rate limit")||has(L" 429")||has(L"请求过于频繁"))return Busy;
    if(has(L"timed out")||has(L"timeout")||has(L"network")||has(L"dns error")||has(L"connection refused")||
       has(L"connection reset")||has(L"连接超时")||has(L"网络"))return Network;
    if(has(L"service unavailable")||has(L"bad gateway")||has(L" 500 ")||has(L" 502 ")||has(L" 503 ")||has(L" 504 "))return Service;
    if(has(L"checksum")||has(L"hash mismatch")||has(L"content mismatch")||has(L"校验失败"))return Integrity;
    if(has(L"files on-demand")||has(L"cloud filter")||has(L"placeholder")||has(L"按需文件")||has(L"占位符"))return Provider;
    if(has(L"binary event pipe")||has(L"ipc protocol")||has(L"进程间通信"))return Connection;
    if(has(L"conflict cop")||has(L"冲突副本"))return Conflict;
    if(has(L"preprocessing")||has(L"preprocessor")||has(L"预处理"))return Transforms;
    if(has(L"configuration")||has(L"配置文件"))return Configuration;
    if(has(L"not found")||has(L"no such file")||has(L"path too long")||has(L"local workspace")||has(L"找不到路径"))return Workspace;
    return Unknown;
}

inline constexpr Advice advice(Issue issue) noexcept {
    using enum Issue;
    using enum Destination;
    switch(issue){
    case WpsRetained: return {Folder,
        L"删除会同步到其他设备。选「恢复」可找回本机缺少的项目，暂时不选也能继续同步其他文件。",
        L"Deletion syncs to other devices. Restore brings back the missing items. Other files can sync while you decide."};
    case RemoteRetained: return {Activity,
        L"在服务端核对保留目录，检查隐藏项和其他设备的更改。确认已备份后再决定如何处理。其他文件可以继续同步。",
        L"Review the retained folders on the server, including hidden items and changes from other devices. Back them up before deciding what to do. Other files can continue syncing."};
    case LocalRetained: return {Folder,
        L"本地文件夹仍有内容。先在同步目录外备份，显示隐藏文件并核对云端回收站。若云端误删，请从回收站恢复原目录。",
        L"Back up the local folder outside the workspace, show hidden items and check the cloud recycle bin. Restore the original folder there if it was removed by mistake."};
    case UploadMetadata: return {Pending,
        L"上传回执与 WPS 文件信息不一致。点「核对上传并继续」可重新读取云端版本。匹配后自动继续，仍有差异时保留两端内容和记录。",
        L"The receipt and WPS metadata disagree. Verify uploads to read the current cloud version. Sync resumes on a match. Any discrepancies keep both copies and the record intact."};
    case Upload: return {Pending,
        L"CloudSync 会核对云端版本，必要时下载文件比对。确认一致的文件会标为已同步，确认没有提交的文件会继续上传。无法确认时保留两端内容和记录。",
        L"CloudSync checks the cloud version and downloads a copy for comparison if needed. Matches are marked synced. Proven unsubmitted files can resume uploading. Other copies and records stay intact."};
    case Reconcile: return {Pending,
        L"先核对待处理项的操作类型、路径和云端版本。若只读检查要求断开同步，请先断开此工作区并保留文件。确认两端内容前不要清理记录、删除索引或重复提交。",
        L"Check the operation, path and cloud version in Pending items. If read-only inspection requires disconnection, disconnect this workspace and keep the files. Verify both copies before any settlement. Keep the index and do not resubmit."};
    case Delete: return {Activity,
        L"先核对云端原位置和回收站，保留本地副本与索引。在确认删除结果前，请勿重复删除或在原路径创建替代文件。",
        L"Check the original cloud location and recycle bin. Keep local copies and the index. Do not repeat the deletion or create a replacement at that path until the outcome is clear."};
    case Conflict: return {Folder,
        L"对照两端版本和冲突副本，把需要保留的内容先复制到同步目录外。合并并保存目标版本，确认下一轮同步结果后再处理副本。",
        L"Compare both versions and any conflict copies. Back up the versions you need outside the sync folder. Merge and save the intended version, then check the next pass before removing copies."};
    case Login: return {Settings,
        L"在工作区设置中使用原账号重新登录并完成授权。核对所选团队和文件夹，再重新连接此工作区。",
        L"Sign in again with the original account in Workspace settings and complete authorization. Verify the selected team and folders, then reconnect this workspace."};
    case Access: return {Settings,
        L"检查本地目录能否读写，并在服务端确认当前账号有权访问所选目录。共享权限已变更时，请联系目录所有者恢复权限。",
        L"Check read and write access to the local folder and verify the account can access the selected folder online. Ask the folder owner to restore changed permissions."};
    case Multipart: return {Activity,
        L"上传在合并或提交文件前中断。可以立即重试，CloudSync 会先核对当前文件，再申请新的上传会话。",
        L"The multipart upload stopped before file submission. Retry to check the file and start a fresh upload session."};
    case UploadData: return {Activity,
        L"本地文件已保留。可以重试，CloudSync 会先检查是否有待确认的上传结果。",
        L"The local file is safe. Retry to check for any unverified upload before sending data."};
    case FileType: return {Folder,
        L"服务端明确拒绝了这种文件类型。可在资源管理器中右键选择“排除同步”，保留本地文件。需要上传时请联系空间管理员。",
        L"The provider rejected this file type. Choose Exclude from sync in Explorer to keep it locally, or contact the workspace administrator."};
    case FileProtection: return {Folder,
        L"请在 Windows 安全中心查看保护历史记录。文件可以安全访问后，再重试同步。",
        L"Review Protection history in Windows Security. Retry when the file can be accessed safely."};
    case Ticket: return {Settings,
        L"核对 WPS 目标文件夹的上传权限、剩余容量和单文件限制。若网页端也无法上传，请联系团队管理员检查限制。",
        L"Check WPS upload permissions, remaining quota and the file size limit for the destination. If online uploads also fail, ask your team administrator about restrictions."};
    case Network: return {Activity,
        L"先确认能打开服务端网页或访问存储地址，再检查网络、代理和 VPN。连接恢复后等待下一轮同步，仍失败时查看活动中的请求错误。",
        L"Check whether the service or storage endpoint is reachable, then check your connection, proxy and VPN. Allow a pass after connectivity returns. If it fails, review the request error in Activity."};
    case Service: return {Activity,
        L"确认服务端能列出目标目录。若服务暂时不可用，请稍后再试。若持续失败，请将脱敏后的诊断和发生时间交给服务管理员。",
        L"Check whether the service lists the destination folder. If unavailable, allow time for recovery. For persistent failures, give the service administrator redacted diagnostics and the time of failure."};
    case Busy: return {Activity,
        L"服务端限制了请求频率。暂停其他批量任务，等待几分钟再检查同步结果，避免连续点击立即同步。",
        L"Pause other bulk transfers and allow a few minutes for the service limit to clear. Avoid clicking Sync now repeatedly."};
    case Disk: return {Folder,
        L"检查同步目录和索引所在磁盘的可用空间，为临时副本留出空间。优先清理同步目录外的无关文件，请勿删除索引或暂存文件。",
        L"Check the drives containing the workspace and index. Leave room for temporary copies by freeing unrelated space outside the workspace. Keep the index and staged files."};
    case Quota: return {Settings,
        L"在服务端查看个人或团队剩余容量和单个文件的大小上限。先申请扩容或备份后整理云端内容，保留尚未上传的本地文件。",
        L"Check account or team quota and the maximum file size online. Request more space or back up cloud data before freeing space. Keep local files that have not uploaded."};
    case Locked: return {Folder,
        L"保存文件，关闭正在编辑、预览或占用它的程序。等待文件解锁后再同步。若仍失败，检查是否有另一个同步工具同时使用此目录。",
        L"Save the file and close programs editing or previewing it. Wait for the lock to be released. If it persists, check for another sync tool using this folder."};
    case Changed: return {Folder,
        L"文件在同步期间有变化。先完成保存或复制，关闭写入程序，等文件大小稳定后再同步。不要覆盖另一端可能已更新的版本。",
        L"Finish saving or copying the file and close the writer. Let its size stabilize before syncing. Preserve newer versions on the other side."};
    case Workspace: return {Folder,
        L"确认原磁盘已连接、盘符和同步路径未改变，并检查文件名、路径长度及读写权限。若原目录暂时不可用，请先恢复它，避免用空目录替代。",
        L"Check the original drive, drive letter, path, file names, path length and permissions. Restore access to the original folder instead of substituting an empty one."};
    case Index: return {Settings,
        L"核对原账号、同步目录、选定范围和索引是否属于同一工作区，并关闭占用该索引的其他实例。不要删除、重建或手工修改索引。",
        L"Verify the original account, folder, scope and index belong to this workspace. Close any other instance using that index. Do not delete, rebuild or edit it."};
    case Configuration: return {Settings,
        L"在工作区设置中核对存储类型、服务地址、配置文件和原目录。确认与原工作区一致后，再保存并重新连接。",
        L"Check storage type, service address, configuration file and original folder in Workspace settings. Save and reconnect only after verifying this is the original workspace."};
    case Scope: return {Settings,
        L"用原账号确认云端团队和文件夹仍存在且有权限。在工作区设置中核对选定范围和同名目录，确认后再重新连接。",
        L"Use the original account to check the cloud team, folders and access. Verify the selected scope and any duplicate folder names in Workspace settings before reconnecting."};
    case Transforms: return {Preprocessors,
        L"核对前处理器、密钥和文件规则是否与原工作区一致。先恢复原配置，保留加密原件与索引，再重新连接。",
        L"Check preprocessors, keys and file rules against the original workspace. Restore its settings and keep encrypted originals and the index before reconnecting."};
    case Provider: return {Settings,
        L"确认原同步盘在线且按需文件可用。先保存本地编辑，再从工作区重新连接。保留占位文件，请勿手工注销同步根。",
        L"Check that the original drive and Files On-Demand are available. Save local edits and reconnect this workspace. Keep placeholders and avoid manually unregistering the sync root."};
    case Connection: return {Activity,
        L"保存本地编辑并正常退出 CloudSync，再启动同一版本的桌面端和同步核心。若仍中断，请复制诊断并记录版本。",
        L"Save local edits and exit CloudSync normally. Restart with matching desktop and core versions. If the connection still fails, copy the diagnostics and record the version."};
    case Certificate: return {Settings,
        L"核对服务地址、计算机时间和证书有效期。向管理员确认服务器证书与受信任的证书链，请勿关闭证书验证。",
        L"Check the endpoint, computer clock and certificate expiry. Verify the certificate and trust chain with your administrator. Keep certificate verification enabled."};
    case Identity: return {Settings,
        L"通过独立可信渠道向管理员核对服务器地址和主机密钥指纹。仅在确认一致后更新连接配置。请勿直接接受陌生密钥。",
        L"Verify the server address and host key fingerprint with the administrator through a trusted channel. Update connection settings only after a match. Do not accept an unfamiliar key."};
    case Move: return {Activity,
        L"在服务端分别核对移动前后的路径与版本。备份两处内容，并保留原索引和待处理记录。确认结果前不要再次移动或覆盖。",
        L"Review the source and destination paths and versions on the server. Back up both, keeping the original index and pending records. Avoid another move or overwrite until verified."};
    case Publication: return {Activity,
        L"在对象存储控制台核对目标对象、版本和上传结果。保留本地副本、索引和待处理记录，确认前不要重新发布或清理对象。",
        L"Check the object, versions and upload result in the storage console. Keep local copies, the index and pending records. Avoid republishing or removing objects before verification."};
    case Integrity: return {Activity,
        L"分别保留本地和云端版本，核对文件大小、修改时间和版本记录。若校验仍不一致，请先复制诊断，避免覆盖任一版本。",
        L"Keep both versions and compare sizes, modification times and history. If verification still fails, copy diagnostics and avoid overwriting either version."};
    case Unknown: break;
    }
    return {Activity,
        L"在活动记录中找到本次失败的项目。确认原同步盘可读写、服务可访问、账号仍有权限。若再次失败，请保留原文件和索引，复制诊断并隐去个人信息后交给维护者。",
        L"Find the failed item in Activity. Check the original drive is writable, the service is reachable and the account still has access. If it fails again, keep originals and the index. Copy diagnostics and remove personal information before sharing with support."};
}

inline std::wstring_view summary(Issue issue, bool zh) noexcept {
    using enum Issue;
    switch(issue){
    case Network:return zh?L"无法连接同步服务。请检查网络、代理和 VPN，连接恢复后再同步。":L"Cannot reach the service. Check your network, proxy and VPN before syncing again.";
    case Service:return zh?L"暂时无法读取服务端信息。请确认能访问目标目录，稍后再试。":L"Cannot read the service response. Check access to the destination and try again later.";
    case Busy:return zh?L"请求过于频繁。请稍等几分钟，避免反复点击立即同步。":L"Too many requests. Allow a few minutes before syncing again.";
    case Disk:return zh?L"请检查同步盘和索引盘的可用空间，保留暂存文件和索引。":L"Check free space on the workspace and index drives. Keep the staged files and index.";
    case Quota:return zh?L"请检查云端剩余容量和文件大小限制，保留未上传的本地文件。":L"Check cloud quota and file size limits. Keep local files that have not uploaded.";
    case Access:return zh?L"访问被拒绝。请检查本地目录和云端共享权限。":L"Access denied. Check local folder and cloud sharing permissions.";
    case Login:return zh?L"请在工作区设置中用原账号重新登录，确认授权后再连接。":L"Sign in again with the original account in Workspace settings and verify access.";
    case Locked:return zh?L"文件被占用。请保存并关闭正在使用它的程序。":L"File in use. Save your changes and close the application using it.";
    case Changed:return zh?L"文件仍在变化或被占用。请等保存或复制完成后再同步。":L"The file is changing or in use. Let the save or copy finish before syncing.";
    case Workspace:return zh?L"请检查原磁盘、目录路径和读写权限。不要用空目录替换原目录。":L"Check the original drive, folder path and permissions. Do not substitute an empty folder.";
    case Configuration:return zh?L"请核对工作区配置和存储地址，确认无误后再连接。":L"Check the workspace configuration and storage address before reconnecting.";
    case Scope:return zh?L"请核对原账号、所选云端目录和共享权限。":L"Check the original account, selected cloud folders and sharing permissions.";
    case Index:return zh?L"请核对原索引和工作区是否匹配，并关闭其他占用实例。保留索引。":L"Check the original index and workspace match. Close other instances using the index and keep it intact.";
    case Transforms:return zh?L"请核对原工作区的前处理器、密钥和文件规则。":L"Check the workspace's original preprocessors, keys and file rules.";
    case Provider:return zh?L"请检查按需文件和原同步盘，保存本地编辑后重新连接。":L"Check Files On-Demand and the original drive. Save edits before reconnecting.";
    case Connection:return zh?L"请保存编辑并正常重启 CloudSync，确认桌面端与同步核心版本一致。":L"Save your edits and restart CloudSync with matching desktop and core versions.";
    case Identity:return zh?L"请先向管理员核对服务器密钥指纹，不要直接接受新密钥。":L"Verify the host key fingerprint with your administrator before accepting a change.";
    case Certificate:return zh?L"请核对服务器地址、系统时间和证书，不要关闭证书验证。":L"Check the endpoint, system clock and certificate. Keep verification enabled.";
    case Conflict:return zh?L"请先备份两端版本，比较并合并后再处理冲突副本。":L"Back up both versions and compare them before resolving the conflict.";
    case WpsRetained:return zh?L"本地找不到这些项目。你删除了它们吗？暂不选择会保留另一端的副本。":L"Did you delete the missing items? The other copies will stay until you choose.";
    case RemoteRetained:return zh?L"已保留云端目录。请查看详情核对路径和子项。":L"Cloud folders retained. Review the paths and their contents in Details.";
    case LocalRetained:return zh?L"本地目录有未确认的内容。请先备份，并核对云端回收站。":L"Local contents retained. Back them up and check the cloud recycle bin.";
    case UploadMetadata:return zh?L"云端返回的版本信息有差异。核对后，内容一致的文件会继续同步。":L"The upload receipt and cloud metadata differ. Verify again to resume matching files.";
    case Upload:return zh?L"需要核对云端是否已收到文件。其他文件可继续同步。":L"Check whether the cloud received the upload. Other files can continue syncing.";
    case Reconcile:return zh?L"请先在待处理项中只读核对操作类型和路径，保留原文件与索引。":L"Inspect the operation and path in Pending items. Keep the original files and index.";
    case Delete:return zh?L"删除结果尚未确认。请查看云端原位置和回收站，避免重复删除。":L"Deletion unconfirmed. Check the original location and recycle bin before taking further action.";
    case Multipart:return zh?L"分块上传中断。可直接重试，本地文件已保留。":L"Multipart upload stopped. Retry with your local file intact.";
    case UploadData:return zh?L"上传数据未获确认。请重试同步。":L"Upload data was not confirmed. Retry the sync.";
    case FileType:return zh?L"服务端不允许上传此类型的文件。可保留本地文件并排除同步。":L"The service blocked this file type. You can keep the file locally and exclude it from sync.";
    case FileProtection:return zh?L"Windows 已拦截文件访问。请查看保护历史记录。":L"Windows blocked access to this file. Review Protection history.";
    case Ticket:return zh?L"服务端未批准本次上传。请检查上传权限、空间和文件大小限制。":L"Upload request rejected. Check write access, available space and file size limits.";
    case Integrity:return zh?L"文件信息或内容校验未通过。请保留两端版本并核对版本记录。":L"File verification failed. Keep both versions and compare version history.";
    case Move:case Publication:case Unknown:break;
    }
    return zh?L"请在活动记录中核对失败项目，检查原同步盘、网络和账号权限。查看详情可获取处理步骤。":L"Check the failed item in Activity, then verify the drive, connection and account access. See Details for next steps.";
}

inline constexpr bool retry_appropriate(Issue issue) noexcept {
    using enum Issue;
    return issue==Multipart || issue==UploadData || issue==Unknown || issue==Network || issue==Service || issue==Changed ||
        issue==Locked || issue==Disk || issue==Quota || issue==Access || issue==Workspace;
}

// The worker owns the actual target identities. Neither a displayed
// filename nor a notification argument can select an item for deletion.
inline bool valid_signal(std::wstring_view id) noexcept {
    return id.size()==32 && id.find_first_not_of(L"0123456789abcdef")==id.npos;
}
inline bool valid_review_path(std::wstring_view p) noexcept {
    if(p.empty()||p.size()>32767||p.front()==L'/'||p.back()==L'/'||
       p.find_first_of(L"\r\n\\:")!=p.npos||p.find(L'\0')!=p.npos)return false;
    for(;;){
        auto end=p.find(L'/');
        auto component=p.substr(0,end);
        if(component.empty()||component==L"."||component==L"..")return false;
        if(end==p.npos)return true;
        p.remove_prefix(end+1);
    }
}

// Keep both ends of long names visible in compact surfaces. Full paths stay
// visible in review. Never cut a UTF-16 pair at either boundary.
inline std::wstring short_name(std::wstring_view path,size_t limit=32){
    auto leaf=path.substr(path.find_last_of(L'/')+1);
    if(leaf.size()<=limit||limit<5)return std::wstring(leaf);
    auto left=(limit-1)*3/5;
    auto right=leaf.size()-(limit-1-left);
    if(leaf[left-1]>=0xd800&&leaf[left-1]<=0xdbff)--left;
    if(leaf[right]>=0xdc00&&leaf[right]<=0xdfff)++right;
    return std::wstring(leaf.substr(0,left))+L"…"+std::wstring(leaf.substr(right));
}
template<class Row>
inline std::wstring notice_items(std::vector<Row> const& items,bool zh){
    if(items.size()<2)return {};
    auto preview=short_name(items[0].path,22)+(zh?L"、":L", ")+short_name(items[1].path,22);
    if(items.size()>2)preview+=zh?L" 等":L" and more";
    return preview+(zh?L"。":L". ");
}

struct MissingItem {
    std::wstring path,blocked;
    bool file=false,online=false;
    unsigned children=0;
    bool operator==(MissingItem const&) const = default;
    bool can_remove() const noexcept {return blocked.empty();}
    std::wstring reason(bool zh) const {
        if(blocked==L"outside-scope")return zh?L"有未选择同步的内容，删除会影响这些文件":L"Contains files outside your sync selection";
        if(blocked==L"changed")return zh?L"其他设备更新了内容，已保留新版本":L"The other copy changed. The new version is protected";
        if(blocked==L"nonempty")return zh?L"此存储只能删除空文件夹":L"This storage only supports deleting empty folders";
        if(!can_remove())return zh?L"暂时无法确认内容是否有变化":L"Changes could not be verified";
        return {};
    }
    std::wstring question(bool zh) const {
        auto name=short_name(path);
        if(zh)return (file?L"你删除了文件「":L"你删除了文件夹「")+name+L"」吗？";
        return (file?L"Did you delete the file “":L"Did you delete the folder “")+name+L"”?";
    }
    std::wstring description(bool zh) const {
        std::wstring s=path;
        if(!file) s+=zh?L"（含 "+std::to_wstring(children)+L" 项）":
            L" ("+std::to_wstring(children)+(children==1?L" item)":L" items)");
        s+=zh?L" 在这台电脑上找不到，另一端仍有副本。":L" is missing from this PC. A copy remains on the other side.";
        if(blocked==L"outside-scope")s+=zh?L" 文件夹还包含未选择同步的内容，已禁止整夹删除。":
            L" It also contains items outside the sync selection. Folder deletion is blocked.";
        else if(blocked==L"changed")s+=zh?L" 云端内容已变化，已暂停删除以保留新版本。":
            L" Cloud content changed. Deletion is blocked to keep the new version.";
        else if(blocked==L"nonempty")s+=zh?L" 当前存储只支持安全删除空文件夹，可以先恢复整个文件夹。":
            L" This storage can safely delete only empty folders. You can restore this folder.";
        else if(!can_remove())s+=zh?L" 暂时无法安全删除，已保留云端副本。":L" Cloud deletion is unavailable. The copy is safe.";
        s+=online?(zh?L" 恢复后先显示文件，打开时再下载。":L" Restored files download when you open them."):
            (zh?L" 恢复时会下载缺少的内容。":L" Recovery downloads missing content.");
        return s;
    }
};

struct RestoreOffer {
    std::wstring token,apply,verify;
    unsigned count=0,uploads=0;
    std::vector<MissingItem> items;
    void clear(){ token.clear(); apply.clear(); verify.clear(); items.clear(); count=uploads=0; }
    bool assign(std::wstring_view id, double number, double pending=0,std::wstring_view selection={}) {
        clear();
        if(!valid_signal(id) || !(number>=0 && number<=500000) || number!=static_cast<unsigned>(number) ||
           !(pending>=0 && pending<=20) || pending!=static_cast<unsigned>(pending) ||
           (number==0 && pending==0) || (!selection.empty()&&
                (!valid_signal(selection)||selection==id||number==0)))return false;
        token=id; apply=selection; count=static_cast<unsigned>(number); uploads=static_cast<unsigned>(pending);
        return true;
    }
    bool matches(std::vector<std::wstring> const& paths) const {
        if(token.empty()||count==0||items.size()!=count||paths.size()!=(std::min)(size_t{20},items.size()))return false;
        return std::equal(paths.begin(),paths.end(),items.begin(),
            [](auto const& path,auto const& item){return item.path==path;});
    }
    std::wstring question(bool zh) const {
        if(items.size()==1)return items.front().question(zh);
        return zh?L"你删除了这 "+std::to_wstring(count)+L" 个文件或文件夹吗？":
            L"Did you delete these "+std::to_wstring(count)+L" items?";
    }
    std::wstring description(bool zh) const {
        auto allowed=removable_count();
        std::wstring s;
        if(allowed){
            const bool folders=std::any_of(items.begin(),items.end(),[](auto const& i){return !i.file&&i.can_remove();});
            if(folders)s=zh?L"其他设备也会删除这些项目和文件夹里的内容。":L"Deletion includes folder contents on your other devices.";
            else s=zh?L"其他设备也会删除所选文件。":L"Your other devices will also delete the selected files.";
            if(allowed<count)s+=zh?L" 其中 "+std::to_wstring(count-allowed)+L" 项只能恢复。":
                L" "+std::to_wstring(count-allowed)+L" can only be restored.";
        }else if(count==1&&!items.empty()&&!items.front().can_remove())s=items.front().reason(zh)+(zh?L"。":L".");
        else s=zh?L"为保护其他文件，暂时不能删除。可在详情中查看原因。":
            L"Deletion is blocked to protect other files. See details for the reason.";
        if(allowed==count)s+=zh?L" 误删请选恢复。":L" Choose Restore if this was a mistake.";
        return s;
    }
    std::wstring decision_label(bool zh) const {
        return zh?L"查看并处理（"+std::to_wstring(count)+L" 项）":L"Review items ("+std::to_wstring(count)+L")";
    }
    unsigned removable_count() const {
        if(apply.empty()||items.size()!=count)return 0;
        return static_cast<unsigned>(std::count_if(items.begin(),items.end(),[](auto const& i){return i.can_remove();}));
    }
    // GUI and toast share this mask. A protected row stays pending on
    // delete, even if the user selected the entire list.
    std::vector<uint8_t> decision_mask(std::vector<uint8_t> selected,bool remove) const {
        if(items.size()!=count||selected.size()!=count||apply.empty())return {};
        bool any=false;
        for(size_t i=0;i<selected.size();++i){
            if(selected[i]>1)return {};
            if(remove&&selected[i])selected[i]=items[i].can_remove()?2:0;
            any|=selected[i]!=0;
        }
        if(!any)return {};
        return selected;
    }
    std::wstring event_name() const {
        return token.empty()?std::wstring{}:L"Local\\CloudSync-Restore-"+token;
    }
};

// Assemble pages off-screen. A truncated sequence is never a usable
// selection. The first twenty paths must also match this pass's Activity.
struct MissingPages {
    std::wstring token;
    std::vector<MissingItem> rows;
    void clear(){token.clear();rows.clear();}
    bool start(std::wstring_view id,double offset,unsigned size) {
        if(offset==0){clear();token=id;}
        if(!valid_signal(id)||id!=token||offset!=static_cast<double>(rows.size())||size>64||
           rows.size()+size>500000){clear();return false;}
        return true;
    }
    bool add(MissingItem item,double children) {
        if(!valid_review_path(item.path)||
           !(children>=0&&children<=500000)||children!=static_cast<unsigned>(children)||
           (item.file&&children!=0)||rows.size()>=500000){clear();return false;}
        item.children=static_cast<unsigned>(children);
        rows.push_back(std::move(item));
        return true;
    }
    bool finish(RestoreOffer& result,std::wstring_view id,double count,double uploads,
                std::wstring_view apply,std::vector<std::wstring> const& paths){
        result.clear();
        if(id!=token||count!=static_cast<double>(rows.size())||!result.assign(id,count,uploads,apply)){
            clear();return false;
        }
        result.items=std::move(rows);
        clear();
        if(result.count&&!result.matches(paths)){result.clear();return false;}
        return true;
    }
};

struct ConflictItem {
    std::wstring path;
    uint64_t localTime=0,remoteTime=0,localSize=0,remoteSize=0;
};

struct ConflictOffer {
    std::wstring token,latest,remote,local;
    std::vector<ConflictItem> items;
    bool canKeepLocal=true;
    void clear(){*this=ConflictOffer{};}
    bool complete() const{
        return !items.empty()&&valid_signal(token)&&valid_signal(latest)&&valid_signal(remote)&&valid_signal(local)&&
            token!=latest&&token!=remote&&token!=local&&latest!=remote&&latest!=local&&remote!=local;
    }
    std::wstring question(bool zh) const {
        if(items.size()==1){
            auto const& path=items.front().path;
            auto name=short_name(path);
            return zh?L"「"+name+L"」有两个版本，要保留哪一个？":L"Which version of “"+name+L"” should be kept?";
        }
        auto n=std::to_wstring(items.size());
        return zh?n+L" 个文件有冲突，要保留哪些版本？":L"Which versions should be kept for "+n+L" files?";
    }
    std::wstring explanation(bool zh) const {
        if(!canKeepLocal)return zh?
            L"当前存储无法安全替换远端版本。你可以都保留，或只保留远端版本并替换本地文件。稍后决定会保留两端现状。":
            L"This storage cannot safely replace the remote copy. Keep both, or keep the remote version and replace local files. Decide later to leave both unchanged.";
        return zh?L"选择会应用到所有冲突文件。仅保留一端会替换另一端，时间相同或未知时「保留最新的」会保留两份。":
            L"Both sides changed. Your choice applies to all listed files. Keeping one version replaces the other. Newest compares each pair and keeps both if dates match or are unknown.";
    }
};

struct ConflictPages {
    ConflictOffer staged;
    void clear(){staged.clear();}
    bool start(std::wstring_view signal,double offset,unsigned page){
        if(offset==0){clear();staged.token=signal;}
        if(!valid_signal(signal)||signal!=staged.token||offset!=static_cast<double>(staged.items.size())||
           page==0||page>64||staged.items.size()+page>500000){clear();return false;}
        return true;
    }
    bool add(std::wstring path,double localTime,double remoteTime,double localSize,double remoteSize,bool canLocal=true){
        auto valid=[](double n){return n>=0&&n<=9007199254740991.0&&n==static_cast<uint64_t>(n);};
        if(staged.token.empty()||!valid_review_path(path)||
           !valid(localTime)||!valid(remoteTime)||!valid(localSize)||!valid(remoteSize)){
            clear();return false;
        }
        staged.canKeepLocal=staged.canKeepLocal&&canLocal;
        staged.items.push_back({std::move(path),static_cast<uint64_t>(localTime),static_cast<uint64_t>(remoteTime),
            static_cast<uint64_t>(localSize),static_cast<uint64_t>(remoteSize)});
        return true;
    }
    bool finish(ConflictOffer& out,double total,std::wstring latest,std::wstring remote,std::wstring local){
        staged.latest=std::move(latest);staged.remote=std::move(remote);staged.local=std::move(local);
        out.clear();
        if(!staged.complete()||total!=static_cast<double>(staged.items.size())){clear();return false;}
        out=std::move(staged);clear();return true;
    }
};

// Schedule one prompt only after a completed pass and a short quiet period.
// A second pass restarts the countdown. Dismissing the question is not an answer.
struct MissingPrompt {
    static constexpr std::uint64_t quietMs=5000;
    std::wstring pending,shown,inventory;
    std::uint64_t after=0,quietUntil=0;
    void begin_pass(){pending.clear();after=0;}
    void resolved(){begin_pass();shown.clear();inventory.clear();quietUntil=0;notifiedPaths.clear();}
    // Use every row, even beyond the activity preview. A subset left over
    // after review is not a new incident. These hashes are used only to
    // suppress reminders, never to authorize an action.
    std::vector<std::size_t> notifiedPaths;
    template<class Row> bool new_items(std::vector<Row> const& items) {
        std::vector<std::size_t> keys;
        keys.reserve(items.size());
        auto cursor=notifiedPaths.begin();
        for(auto const& item:items){
            auto key=std::hash<std::wstring_view>{}(item.path);
            if constexpr(requires {item.file;})keys.push_back(item.file?key:~key);
            else keys.push_back(key);
        }
        bool changed=false;
        for(auto key:keys){
            cursor=std::find(cursor,notifiedPaths.end(),key);
            if(cursor==notifiedPaths.end()){changed=true;break;}
            ++cursor;
        }
        notifiedPaths=std::move(keys);
        return changed;
    }
    void arm(std::wstring const& token,std::uint64_t now) {
        if(token==shown||token.empty()){begin_pass();return;}
        // Frequent identical scans must not perpetually defer a question.
        // begin_pass still prevents display until a fresh complete list.
        if(token!=inventory){inventory=token;quietUntil=now+quietMs;}
        pending=token;after=quietUntil;
    }
    bool take(std::wstring const& token,std::uint64_t now) {
        if(pending.empty()||pending!=token||now<after)return false;
        shown=pending;begin_pass();return true;
    }
};

struct LocalRetainedItem {
    std::wstring path,blocked;
    unsigned children=0;
    bool hasExcluded=false;
    bool operator==(LocalRetainedItem const&) const = default;
    bool can_recycle() const noexcept {return blocked.empty();}
    std::wstring reason(bool zh) const {
        if(blocked==L"reparse-or-symlink")return zh?L"包含符号链接或重解析点，不能自动移至回收站":L"Contains a symlink or reparse point; cannot move to Recycle Bin automatically";
        if(!can_recycle())return zh?L"包含受保护内容，不能自动移至回收站":L"Contains protected content; cannot move to Recycle Bin automatically";
        return {};
    }
};

struct LocalRetainedOffer {
    std::wstring token,apply;
    unsigned count=0;
    std::vector<LocalRetainedItem> items;
    void clear(){token.clear();apply.clear();items.clear();count=0;}
    bool assign(std::wstring_view id,double number,std::wstring_view selection={}) {
        clear();
        if(!valid_signal(id)||!(number>=1&&number<=500000)||number!=static_cast<unsigned>(number)||
           (!selection.empty()&&!valid_signal(selection)))return false;
        token=id;apply=selection;count=static_cast<unsigned>(number);
        return true;
    }
    bool complete() const noexcept {
        return count>0&&items.size()==count&&valid_signal(token)&&valid_signal(apply);
    }
    unsigned recyclable_count() const {
        if(apply.empty()||items.size()!=count)return 0;
        return static_cast<unsigned>(std::count_if(items.begin(),items.end(),[](auto const& i){return i.can_recycle();}));
    }
    // choice: 1 = KeepAndUpload, 2 = RecycleLocal, 3 = ExcludeLocal.
    // Blocked items stay Hold (0) when RecycleLocal is chosen.
    std::vector<uint8_t> decision_mask(std::vector<uint8_t> selected,uint8_t choice) const {
        if(items.size()!=count||selected.size()!=count||apply.empty()||(choice!=1&&choice!=2&&choice!=3))return {};
        bool any=false;
        for(size_t i=0;i<selected.size();++i){
            if(selected[i]>1)return {};
            if(selected[i]){
                if(choice==2&&!items[i].can_recycle())selected[i]=0;
                else selected[i]=choice;
            }
            any|=selected[i]!=0;
        }
        if(!any)return {};
        return selected;
    }
    std::wstring question(bool zh) const {
        if(items.size()==1)return zh?L"本地目录「"+short_name(items.front().path)+L"」仍有内容，要如何处理？":
            L"Local folder “"+short_name(items.front().path)+L"” still has contents. How should it be handled?";
        return zh?std::to_wstring(count)+L" 个本地目录仍有内容，要如何处理？":
            std::to_wstring(count)+L" local folders still have contents. How should they be handled?";
    }
    std::wstring description(bool zh) const {
        return zh?L"云端已删除这些目录，但本地仍有未确认内容。可保留并重新上传、仅保留本地并加入排除，或移至系统回收站。":
            L"These folders were deleted in the cloud, but still contain local items. Keep and re-upload, exclude locally, or move to Recycle Bin.";
    }
};

struct LocalRetainedPages {
    std::wstring token;
    std::vector<LocalRetainedItem> rows;
    void clear(){token.clear();rows.clear();}
    bool start(std::wstring_view id,double offset,unsigned size){
        if(offset==0){clear();token=id;}
        if(!valid_signal(id)||id!=token||offset!=static_cast<double>(rows.size())||size>64||
           rows.size()+size>500000){clear();return false;}
        return true;
    }
    bool add(LocalRetainedItem item,double children){
        if(!valid_review_path(item.path)||!(children>=0&&children<=500000)||
           children!=static_cast<unsigned>(children)||rows.size()>=500000){clear();return false;}
        item.children=static_cast<unsigned>(children);
        rows.push_back(std::move(item));
        return true;
    }
    bool finish(LocalRetainedOffer& out,std::wstring_view id,double count,std::wstring_view apply){
        out.clear();
        if(id!=token||count!=static_cast<double>(rows.size())||!out.assign(id,count,apply)){
            clear();return false;
        }
        out.items=std::move(rows);
        clear();
        if(!out.complete()){out.clear();return false;}
        return true;
    }
};

enum class Fix { None, Restore, Verify, Inspect, Retry, Reconnect, SignIn, KeepBoth, Review, Capacity, Configure, Processors, Folder, Activity, CheckAccess, LocalRetained };
struct Context {
    bool connected=false;
    bool canConnect=false;
    bool wps=false;
    bool interactive=false;
    bool permanent=false;
    bool protectedHold=false;
    bool hasMissing=false;
    bool hasCopies=false;
    bool pendingVisible=false;
    bool loginSupported=false;
    bool canCheckAccess=false;
    bool hasLocalRetained=false;
    bool hasPendingUploads=false;
};

inline constexpr bool is_generic_fallback(Fix f) noexcept {
    return f==Fix::Retry||f==Fix::Reconnect||f==Fix::Folder||f==Fix::Activity||f==Fix::Review;
}

inline constexpr Fix fix(Issue issue,Context const& c) noexcept {
    if(!c.interactive)return Fix::None;
    if(!c.wps&&(issue==Issue::Upload||issue==Issue::UploadMetadata||issue==Issue::WpsRetained))return Fix::None;
    if(c.protectedHold)return c.pendingVisible?Fix::Review:Fix::None;
    if(issue==Issue::Login)return c.loginSupported?Fix::SignIn:Fix::Configure;
    if(issue==Issue::Disk||issue==Issue::Quota)return Fix::Capacity;
    if(issue==Issue::Transforms)return Fix::Processors;
    if(issue==Issue::FileType||issue==Issue::FileProtection)return Fix::Folder;
    if(issue==Issue::Access||issue==Issue::Scope||issue==Issue::Ticket)
        return c.canCheckAccess?Fix::CheckAccess:Fix::Configure;
    if(issue==Issue::Identity||issue==Issue::Certificate||issue==Issue::Index||issue==Issue::Configuration)
        return Fix::Configure;
    if(c.connected&&c.hasMissing&&issue==Issue::RemoteRetained)return Fix::Restore;
    if(c.connected&&c.wps){
        if(c.hasMissing){
            if(issue==Issue::WpsRetained)return Fix::Restore;
            if(issue==Issue::Upload||issue==Issue::UploadMetadata)return Fix::Verify;
        }
        if(issue==Issue::Upload||issue==Issue::UploadMetadata)return Fix::Verify;
        if(issue==Issue::Reconcile||issue==Issue::Delete)return Fix::Inspect;
    }
    if(issue==Issue::Conflict&&c.hasCopies&&!c.permanent&&c.connected)return Fix::KeepBoth;
    if(issue==Issue::Reconcile&&c.pendingVisible)return Fix::Inspect;
    if(issue==Issue::LocalRetained){
        if(c.wps&&c.hasPendingUploads)return Fix::Verify;
        if(c.connected&&c.hasLocalRetained)return Fix::LocalRetained;
        if(c.connected&&c.hasMissing)return Fix::Restore;
        return c.pendingVisible?Fix::Review:c.connected?Fix::Folder:Fix::Activity;
    }
    if(issue==Issue::Conflict)
        return c.pendingVisible?Fix::Review:c.connected?Fix::Folder:Fix::Activity;
    if(issue==Issue::Move||issue==Issue::Publication||issue==Issue::Integrity||issue==Issue::Busy||issue==Issue::RemoteRetained)
        return c.pendingVisible?Fix::Review:Fix::Activity;
    if(c.permanent)return c.pendingVisible?Fix::Review:Fix::Configure;
    if(issue==Issue::Connection||issue==Issue::Provider)
        return (c.connected||c.canConnect)?Fix::Reconnect:Fix::None;
    if(retry_appropriate(issue)){
        if(c.connected)return Fix::Retry;
        if(c.canConnect)return Fix::Reconnect;
    }
    return Fix::None;
}

inline std::wstring fix_label(Fix action,bool zh,unsigned folders=0) {
    switch(action){
    case Fix::Restore:
        if(folders>1)return zh?L"查看并处理（"+std::to_wstring(folders)+L" 项）":L"Review items ("+std::to_wstring(folders)+L")";
        return zh?L"查看并处理":L"Review item";
    case Fix::Verify:return zh?L"核对上传并继续":L"Verify uploads and continue";
    case Fix::Inspect:return zh?L"只读检查待处理项":L"Inspect pending items";
    case Fix::Retry:return zh?L"重新检查并同步":L"Recheck and sync";
    case Fix::Reconnect:return zh?L"重新连接并同步":L"Reconnect and sync";
    case Fix::SignIn:return zh?L"重新登录":L"Sign in again";
    case Fix::KeepBoth:return zh?L"保留两份并继续":L"Keep both and continue";
    case Fix::Review:return zh?L"查看待处理项":L"Review pending items";
    case Fix::Capacity:return zh?L"检查可用空间":L"Check available space";
    case Fix::Configure:return zh?L"检查连接设置":L"Review connection";
    case Fix::Processors:return zh?L"检查前处理设置":L"Check preprocessors";
    case Fix::Folder:return zh?L"查看本地文件":L"Show local files";
    case Fix::Activity:return zh?L"查看受影响的项目":L"Show affected items";
    case Fix::LocalRetained:
        if(folders>1)return zh?L"处理保留目录（"+std::to_wstring(folders)+L"）…":L"Retained folders ("+std::to_wstring(folders)+L")…";
        return zh?L"处理保留目录…":L"Resolve retained folder…";
    case Fix::CheckAccess:return zh?L"检查访问权限并重试":L"Check access and retry";
    case Fix::None:break;
    }
    return {};
}

inline std::wstring_view fix_hint(Fix action,bool zh) {
    switch(action){
    case Fix::Restore:return zh?
        L"查看清单，选择删除或恢复。":L"Review the list and choose whether to delete or restore.";
    case Fix::Verify:return zh?
        L"核对云端版本，必要时下载比对。只有确认未提交的文件才会重新上传。":
        L"Check the cloud version and compare a download if needed. Only files proven unsubmitted may be uploaded again.";
    case Fix::LocalRetained:return zh?L"选择保留并重新上传、加入排除，或移至系统回收站。":L"Choose to keep and re-upload, exclude locally, or move to Recycle Bin.";
    case Fix::CheckAccess:return zh?L"只读检查账号与空间列表，访问恢复后重新同步。":L"Check account and listing access without writing data. Resume sync if available.";
    case Fix::Inspect:return zh?L"读取并显示待处理操作，不会清理记录或修改文件。":L"Check pending operations without clearing records or changing files.";
    case Fix::KeepBoth:return zh?L"保留已生成的冲突副本并启动下一轮同步。":L"Keep the conflict copies already created and start the next pass.";
    case Fix::SignIn:return zh?L"正常断开当前连接并打开授权窗口，保留本地文件和索引。":L"Disconnect normally and open sign-in. Keep local files and the index.";
    case Fix::Reconnect:return zh?L"使用此工作区的配置重新连接。":L"Reconnect using this workspace's configuration.";
    default:return {};
    }
}

// These relative names come only from current-pass structured events. They
// are rendered as selectable text, never used as commands or copied to logs.
struct AffectedItems {
    std::vector<std::wstring> uploads, missing, conflicts, localRetained;
    static void add(std::vector<std::wstring>& items,std::wstring_view path) {
        if(items.size()>=20||path.empty()||path.size()>32767||path.find_first_of(L"\r\n")!=path.npos)return;
        if(std::find(items.begin(),items.end(),path)==items.end())items.emplace_back(path);
    }
    void begin_pass(){uploads.clear();missing.clear();conflicts.clear();localRetained.clear();}
};
} // namespace sync_recovery
