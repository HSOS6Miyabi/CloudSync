#pragma once
#include <string>
#include <utility>
namespace cloudsync::wps_deletion_display {
struct Summary {std::wstring text;bool warning;};
 // General current provider limitation, never an item-level state claim.
 inline std::wstring recovery_limits(bool chinese){
     return chinese
       ?L"当前回收站恢复限制：如果开启删除传播，普通文件和已下载全部或部分内容的干净按需占位文件可能失去本地数据，不进入 Windows 回收站；纯联机占位文件可能没有可供本地恢复的内容。WPS 云端原对象恢复与 Windows 原对象恢复的双向联动尚未实现。无法仅凭按需文件开关判断某个文件的实际驻留或回收状态。"
       :L"Current recovery limits: if deletion propagation is enabled, ordinary files and clean Files On-Demand placeholders with fully or partially downloaded content may lose local bytes without entering the Windows Recycle Bin; online-only placeholders may have no local content to recover. Two-way restoration of the original WPS and Windows recycle items is not implemented. The Files On-Demand setting alone does not establish an individual item's actual residency or recycle state.";
 }
// The caller supplies the actual effective saved directions. Unknown never
// masquerades as Off; this is presentation only and must not write options.
inline Summary describe(bool supported,bool remote,bool local,bool chinese){
    if(!supported)return {chinese?L"删除方向未知或不受支持；未更改已保存设置。":L"Deletion directions are unknown or unsupported; saved settings are unchanged.",true};
    std::wstring text=chinese?L"本地删除 → WPS 删除：":L"Local deletion → WPS deletion: ";
    text+=remote?(chinese?L"开启":L"On"):(chinese?L"关闭":L"Off");
    text+=chinese?L"；WPS 删除 → 本地删除：":L"; WPS deletion → local deletion: ";
    text+=local?(chinese?L"开启":L"On"):(chinese?L"关闭":L"Off");
    if(local)text+=chinese?L"。未修改的本地副本可能被永久删除。":L". Unchanged local copies may be permanently removed.";
    if(!remote&&!local)text+=chinese?L"。不会自动删除另一端的副本。本机找不到文件时，会询问你是否删除了它。":L". Deletions do not propagate automatically. If a local item is missing, CloudSync asks whether you deleted it.";
    return {std::move(text),remote||local};
}
// Review shows the actual proposed direction pair, not an implied recycle policy.
// An untouched asymmetric legacy pair remains unchanged; unsupported is unknown.
inline Summary review(bool supported,bool preserve_saved,bool saved_remote,bool saved_local,bool requested_both,bool chinese){
    auto summary=describe(supported,preserve_saved?saved_remote:requested_both,
        preserve_saved?saved_local:requested_both,chinese);
    if(supported&&preserve_saved&&saved_remote!=saved_local)summary.text+=chinese
        ?L" 已保留原先两个方向的不同设置。":L" The existing different direction settings are preserved.";
    return summary;
}
inline std::wstring new_configuration_default_note(bool chinese){
    return chinese
      ?L"新建 WPS 同步默认关闭两个方向的删除传播：当前 WPS 与 Windows 原对象回收站恢复联动尚未通过验收。旧配置缺少某个方向的设置时，该方向仍按旧版默认开启。保存前请分别确认两个方向。"
      :L"New WPS setups default both deletion directions to Off because original-item recovery between WPS and the Windows Recycle Bin is not yet verified. An existing configuration missing a deletion field keeps the legacy On setting for that direction. Review each direction before saving.";
}
}