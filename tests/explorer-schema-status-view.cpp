#include "../windows/explorer_schema_status_view.h"
#include <cstdlib>
#include <string_view>
using namespace explorer_schema_status_view;
static void require(bool ok){if(!ok)std::abort();}
int main(){
    constexpr auto ok=L"0x00000000";constexpr auto upgrade=L"preserve_root_verified_upgrade_required";
    require(classify(L"legacy_no_definitions",ok,upgrade,false,false,false)==State::Legacy);
    require(classify(L"legacy_scope_only",ok,upgrade,false,false,false)==State::Legacy);
    require(classify(L"joint_v2_empty",ok,upgrade,false,false,false)==State::EmptyV2);
    require(classify(L"joint_v2_complete",ok,L"schema_verified_only",false,false,false)==State::CompleteV2);
    require(classify(L"joint_v2_resource_unavailable",ok,L"check_current_installed_resources",false,false,false)==State::ResourcesUnavailable);
    require(classify(L"joint_v2_complete",L"0x80070490",L"schema_verified_only",false,false,false)==State::Unknown);
    require(classify(L"joint_v2_complete",ok,upgrade,false,false,false)==State::Unknown);
    require(classify(L"joint_v2_complete",ok,L"schema_verified_only",true,false,false)==State::Unknown);
    require(classify(L"joint_v2_complete",ok,L"schema_verified_only",false,true,false)==State::Unknown);
    require(classify(L"joint_v2_complete",ok,L"schema_verified_only",false,false,true)==State::Unknown);
    require(classify(L"unknown",ok,L"schema_verified_only",false,false,false)==State::Unknown);
    require(std::wstring_view(message(State::CompleteV2,false)).find(L"does not prove")!=std::wstring_view::npos);
    require(std::wstring_view(message(State::EmptyV2,true)).find(L"不自动重新注册")!=std::wstring_view::npos);
    require(std::wstring_view(message(State::ResourcesUnavailable,true)).find(L"修复正式安装")!=std::wstring_view::npos);
}
