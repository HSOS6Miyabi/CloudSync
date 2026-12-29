#pragma once
#include <string_view>
namespace provider_recycle {
enum class Mode {direct, native, managed_local, restic, wps, google_drive, onedrive, unknown};
enum class Storage {local,s3,webdav,sftp,ftp,ftps,unknown};
enum class Evidence {not_qualified, document_only, internal_implementation_only, independently_qualified};
enum class Direction {local,remote};
struct Scope {Mode mode;Storage storage;};
struct ActiveEvidence {
    unsigned schema=0;
    Scope scope{Mode::unknown,Storage::unknown};
    bool exact_workspace=false,exact_pair=false;
    Evidence local=Evidence::not_qualified,remote=Evidence::not_qualified,
             original_restore=Evidence::not_qualified;
};
constexpr bool equal(Scope a,Scope b){return a.mode==b.mode&&a.storage==b.storage;}
constexpr bool valid_scope(Scope s){
    if(s.mode==Mode::wps||s.mode==Mode::google_drive||s.mode==Mode::onedrive)return s.storage==Storage::unknown; // provider-managed, no borrowed Direct transport
    if(s.mode==Mode::managed_local)return s.storage==Storage::local;
    if(s.mode==Mode::native)return true; // server-hosted native mode has no Direct storage JSON unless server storage is specified
    if(s.mode==Mode::direct||s.mode==Mode::restic)return s.storage!=Storage::unknown;
    return false;
}
constexpr Scope scope_for_workspace_mode(int workspace_mode,Storage storage=Storage::unknown) noexcept {
    switch(workspace_mode){
        case 0:return {Mode::native,storage};
        case 1:return {Mode::direct,storage};
        case 2:return {Mode::restic,storage};
        case 3:return {Mode::wps,Storage::unknown};
        case 5:return {Mode::google_drive,Storage::unknown};
        case 6:return {Mode::onedrive,Storage::unknown};
        default:return {Mode::unknown,Storage::unknown};
    }
}
constexpr bool valid_evidence(Scope requested,const ActiveEvidence& e){
    return valid_scope(requested)&&e.schema==1&&equal(requested,e.scope)&&e.exact_workspace&&e.exact_pair;
}
constexpr bool can_recycle(Scope requested,Direction d,const ActiveEvidence& e){
    return !(requested.mode==Mode::managed_local&&d==Direction::remote)&&valid_evidence(requested,e)&&
        (d==Direction::local?e.local:e.remote)==Evidence::independently_qualified;
}
constexpr bool can_restore_original_both_ways(Scope requested,const ActiveEvidence& e){
    return can_recycle(requested,Direction::local,e)&&can_recycle(requested,Direction::remote,e)&&
        e.original_restore==Evidence::independently_qualified;
}
// Only the future exact active capability can select the default. Unknown or
// incomplete qualification has no default choice; do not silently set off or
// permanent, and never rewrite existing config on read or Cancel.
constexpr bool default_both_recycle_for_new(Scope requested,const ActiveEvidence& e,bool new_workspace){
    return new_workspace&&can_restore_original_both_ways(requested,e);
}
struct Copy {std::wstring_view zh,en;};
constexpr Copy unqualified_local{L"尚未验证 Windows 回收站及原对象关联。",L"Windows Recycle Bin and original-object association are not yet verified."};
constexpr Copy unqualified_remote{L"当前没有已验证的远端回收站或 CloudSync 原对象回收实现。",L"No verified remote Trash or CloudSync original-object recycle implementation."};
constexpr Copy unqualified_restore{L"尚未验证两端按原对象恢复。不能把重新上传当作恢复。",L"Original-object recovery on both sides is not verified. Upload is not a substitute for restore."};
constexpr Copy local_ok{L"此工作区的 Windows 回收站支持已验证。",L"Windows recycling is verified for this workspace."};
constexpr Copy remote_ok{L"此工作区的远端原对象回收已验证。",L"Remote original-object recycling is verified for this workspace."};
constexpr Copy restore_ok{L"此工作区已验证两端原对象恢复。",L"Original-object restore on both sides is verified for this workspace."};
constexpr Copy wps_doc{L"WPS 文档说明提供云回收站；原对象回收与恢复尚未完成实际验证。",L"WPS documents a cloud Recycle Bin; original-object recycling and restore are not yet verified."};
constexpr Copy core_native{L"原生模式已具备内部原对象恢复记录基础；实际工作区的回收与恢复尚未完成验证。",L"Native has internal original-object ledger work; workspace recycle and restore are not yet qualified."};
constexpr Copy core_managed{L"受管理本地仓库为本地模式，没有远端回收站；内部文件恢复不同于 Windows 回收站。",L"Managed Local is a local mode with no remote Trash; internal file-restore work is not Windows Recycle Bin proof."};
constexpr Copy restic_history{L"Restic 快照与文件历史不是原对象回收站。",L"Restic snapshots and file history are not an original-object Recycle Bin."};
constexpr Copy direct_general{L"此存储传输方式没有经 CloudSync 验证的统一远端回收站。后续专用 CloudSync 回收存储须独立完成验证，不会借用普通目录。",L"This transport has no CloudSync-verified common remote Trash. Future dedicated CloudSync recycle storage must be qualified separately, not use an ordinary folder."};
constexpr Copy onedrive_local{L"尚未验证 Windows 回收站。桌面端始终关闭删除传播；本地被远端替换的文件会归档到 .cloudsync-work/onedrive-previous-*。",L"Windows Recycle Bin is not yet verified. Desktop keeps deletion propagation off; locally replaced files are archived in .cloudsync-work/onedrive-previous-*."};
constexpr Copy onedrive_remote{L"OneDrive 提供云端回收站（OneDrive Recycle Bin）；桌面端始终关闭远端删除传播，原对象回收尚未完成验证。",L"OneDrive provides the OneDrive Recycle Bin; desktop keeps remote deletion off, and original-object recycling is not yet verified."};
constexpr Copy onedrive_restore{L"尚未验证两端按原对象恢复。可在 OneDrive 回收站恢复云端项目，在 .cloudsync-work/onedrive-previous-* 查看本地归档文件；不能把重新上传当作恢复。",L"Original-object recovery on both sides is not yet verified. Restore cloud items in the OneDrive Recycle Bin and check .cloudsync-work/onedrive-previous-* for locally archived files; upload is not a substitute for restore."};
constexpr Copy google_drive_local{L"尚未验证 Windows 回收站。桌面端始终关闭删除传播；本地被远端替换的文件会归档到 .cloudsync-work。",L"Windows Recycle Bin is not yet verified. Desktop keeps deletion propagation off; locally replaced files are archived in .cloudsync-work."};
constexpr Copy google_drive_remote{L"Google Drive 提供云端回收站（Google Drive Trash）；桌面端始终关闭远端删除传播，原对象回收尚未完成验证。",L"Google Drive provides Google Drive Trash; desktop keeps remote deletion off, and original-object recycling is not yet verified."};
constexpr Copy google_drive_restore{L"尚未验证两端按原对象恢复。可在 Google Drive 回收站恢复云端项目，在 .cloudsync-work 查看本地归档文件；不能把重新上传当作恢复。",L"Original-object recovery on both sides is not yet verified. Restore cloud items in Google Drive Trash and check .cloudsync-work for locally archived files; upload is not a substitute for restore."};
constexpr Copy direction_copy(Scope requested,Direction d,const ActiveEvidence& e){
    if(can_recycle(requested,d,e))return d==Direction::local?local_ok:remote_ok;
    if(d==Direction::local){
        if(requested.mode==Mode::onedrive)return onedrive_local;
        if(requested.mode==Mode::google_drive)return google_drive_local;
        return unqualified_local;
    }
    switch(requested.mode){
        case Mode::wps:return wps_doc;
        case Mode::onedrive:return onedrive_remote;
        case Mode::google_drive:return google_drive_remote;
        case Mode::native:return core_native;
        case Mode::managed_local:return core_managed;
        case Mode::restic:return restic_history;
        case Mode::direct:return valid_scope(requested)?direct_general:unqualified_remote;
        default:return unqualified_remote;
    }
}
constexpr Copy restore_copy(Scope requested,const ActiveEvidence& e){
    if(can_restore_original_both_ways(requested,e))return restore_ok;
    if(requested.mode==Mode::onedrive)return onedrive_restore;
    if(requested.mode==Mode::google_drive)return google_drive_restore;
    return unqualified_restore;
}
}
