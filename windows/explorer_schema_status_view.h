#pragma once
#include <string_view>
// Presentation only. The exact current companion supplies the read-only
// existing-schema result. No return value authorizes registration mutation.
namespace explorer_schema_status_view {
enum class State { Unknown, Legacy, EmptyV2, CompleteV2, ResourcesUnavailable };
constexpr State classify(std::wstring_view status,std::wstring_view hresult,std::wstring_view next,
                         bool registrationChanged,bool localFilesChanged,bool badgeConfirmed) noexcept {
    if(registrationChanged||localFilesChanged||badgeConfirmed||hresult!=L"0x00000000")return State::Unknown;
    if((status==L"legacy_no_definitions"||status==L"legacy_scope_only")&&next==L"preserve_root_verified_upgrade_required")return State::Legacy;
    if(status==L"joint_v2_empty"&&next==L"preserve_root_verified_upgrade_required")return State::EmptyV2;
    if(status==L"joint_v2_complete"&&next==L"schema_verified_only")return State::CompleteV2;
    if(status==L"joint_v2_resource_unavailable"&&next==L"check_current_installed_resources")return State::ResourcesUnavailable;
    return State::Unknown;
}
constexpr wchar_t const* message(State state,bool zh) noexcept {
    switch(state){
    case State::Legacy:
        return zh?L"保存的同步目录使用旧版注册。完整状态需要经过验证的原位升级；当前不自动修改注册，也不需要删除或重建目录。":
                  L"The saved sync folder uses a legacy registration. Full status requires a verified same-folder upgrade. No registration is changed; do not delete or recreate the folder.";
    case State::EmptyV2:
        return zh?L"已验证此目录使用 V2 注册，但缺少自定义属性定义。需经过验证的原位修复；保留目录、文件与索引，不自动重新注册。":
                  L"This folder has a verified V2 registration without custom property definitions. A verified same-folder repair is required. Keep the folder, files and index; no automatic re-registration.";
    case State::CompleteV2:
        return zh?L"已验证 V2 注册定义及资源组件完整。这不证明每个文件的状态已发布或显示。":
                  L"V2 registration definitions and resources are verified. This does not prove that each file's status has been published or displayed.";
    case State::ResourcesUnavailable:
        return zh?L"V2 注册定义完整，但当前图标资源未通过检查。请检查或修复正式安装的组件后再检查，无需先重建同步目录。":
                  L"V2 registration definitions are complete, but current icon resources could not be verified. Check or repair the official installed components and then check again; do not recreate the folder first.";
    default:
        return zh?L"无法确认当前注册状态。保留现有目录和文件；本次未修改注册或文件。":
                  L"Current registration could not be confirmed. Keep the existing folder and files; this check did not modify registration or files.";
    }
}
}
