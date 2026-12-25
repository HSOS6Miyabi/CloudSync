#pragma once
#include <string_view>
namespace sftp_identity_notice {
enum class Kind { none,unverified,changed };
struct Copy {const wchar_t* en;const wchar_t* zh;};
constexpr Kind watch_kind(std::string_view event,bool current_hold) noexcept {
    if(!current_hold)return Kind::none;
    if(event=="SYNC ERROR SFTP_HOST_IDENTITY_REJECTED: SSH host key verification failed")return Kind::unverified;
    if(event=="SYNC ERROR SFTP_HOST_IDENTITY_REJECTED: SFTP reconnect host identity changed; explicit revalidation is required")return Kind::changed;
    return Kind::none;
}
constexpr Copy startup{
    L"SFTP server fingerprint is unverified. Connection stopped before sign-in. Cancel or disconnect. Verify the fingerprint independently with your server administrator for this exact host and port, then select a verified known_hosts file and reconnect explicitly. No automatic trust change.",
    L"SFTP 服务器指纹尚未验证，已在登录前停止连接。请取消或断开连接；通过独立可信渠道向管理员核实该主机及端口的指纹，再选择已验证的 known_hosts 文件并手动重连。不会自动信任新指纹。"};
constexpr Copy changed{
    L"SFTP server fingerprint changed and the new fingerprint is unverified. Reconnection stopped before sign-in. Disconnect, independently verify the new fingerprint for this exact host and port with your server administrator, then select a verified known_hosts file and reconnect explicitly. No automatic trust change.",
    L"SFTP 服务器指纹发生变化，新指纹尚未验证。已在登录前停止重连。请断开连接，通过独立可信渠道向管理员核实该主机及端口的新指纹，再选择已验证的 known_hosts 文件并手动重连。不会自动信任新指纹。"};
constexpr Copy watch_copy(Kind kind) noexcept {return kind==Kind::changed?changed:startup;}
}
