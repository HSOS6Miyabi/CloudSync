#pragma once
#include "transfer_advisory_v2/wire_gate.h"

namespace native_advisory_launch {
inline constexpr std::wstring_view capability_command=L"native-transfer-advisory-capabilities --iocp";
inline constexpr std::string_view capability_reply=
    R"({"native_transfer_advisory_v2":true,"max_frame":8192,"max_active":64,"iocp":true})";
inline bool exact_reply(std::string_view text)noexcept{
    if(text.size()>=2&&text.substr(text.size()-2)=="\r\n")text.remove_suffix(2);
    else if(!text.empty()&&text.back()=='\n')text.remove_suffix(1);
    return text==capability_reply;
}
enum class EndpointRole { ActivityWriter, AdvisoryWriter };
inline constexpr std::array<EndpointRole,2> exact_inherited_writers{
    EndpointRole::ActivityWriter,EndpointRole::AdvisoryWriter
};
struct LaunchFacts {
    int workspace_mode=-1;
    bool files_on_demand=true,ordinary_watch=false,existing_child=true,startup_stop=false;
};
constexpr bool ordinary_native(LaunchFacts f)noexcept{
    return f.workspace_mode==0&&!f.files_on_demand&&f.ordinary_watch&&!f.existing_child&&!f.startup_stop;
}
constexpr bool native_watch(LaunchFacts f)noexcept{
    return f.workspace_mode==0&&f.ordinary_watch&&!f.existing_child&&!f.startup_stop;
}
inline constexpr bool paired_transport_implemented=true;
constexpr bool shipping_admission(LaunchFacts f,bool exact_companion_reply)noexcept{
    return paired_transport_implemented&&native_watch(f)&&exact_companion_reply;
}
static_assert(transfer_advisory_v2_fixture::max_frame==8192&&transfer_advisory_v2_fixture::max_active==64);
}
