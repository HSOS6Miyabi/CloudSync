#pragma once
#include <string_view>
namespace workspace_retirement_failure {
enum class Kind { Unknown, CfRegistrationUnavailable };
constexpr Kind classify(std::string_view output) noexcept {
    constexpr std::string_view prefix="CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1";
    constexpr std::string_view match="CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001";
    bool seen=false;Kind result=Kind::Unknown;
    while(!output.empty()){
        auto end=output.find('\n');auto line=output.substr(0,end);
        if(!line.empty()&&line.back()=='\r')line.remove_suffix(1);
        if(line.starts_with(prefix)){
            if(seen)return Kind::Unknown;
            seen=true;
            if(end!=std::string_view::npos&&line==match)result=Kind::CfRegistrationUnavailable;
        }
        if(end==std::string_view::npos)break;
        output.remove_prefix(end+1);
    }
    return result;
}
constexpr wchar_t const* cf_message(bool chinese) noexcept {
    return chinese
        ?L"Windows 无法核实云文件同步根注册（0x80070001）。为保护文件，工作区保持停用，移除未获确认。请先复核移除状态，并联系管理员检查 Windows 文件按需组件，不要直接重试。"
        :L"Windows could not verify the cloud sync-root registration (0x80070001). To protect your files, the workspace stays inactive and removal is unconfirmed. Recheck removal status and ask your administrator to check Windows Files On-Demand. Do not retry directly.";
}
static_assert(classify("Error: Cloud Filter HRESULT 0x80070001")==Kind::Unknown);
static_assert(classify("CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001")==Kind::Unknown);
static_assert(classify("CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001\r\nError: Cloud Filter HRESULT 0x80070001\r\n")==Kind::CfRegistrationUnavailable);
static_assert(classify("CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070005")==Kind::Unknown);
static_assert(classify("CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001 extra")==Kind::Unknown);
static_assert(classify("CLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001\nCLOUDSYNC_WORKSPACE_RETIRE_FAILURE_V1 code=cf_registration_unavailable hresult=0x80070001")==Kind::Unknown);
}
