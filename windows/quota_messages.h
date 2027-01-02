#pragma once
// Translate only fixed codes from the matching storage report. Never display
// raw provider payloads, host names, command stderr or credential details.
inline std::wstring quota_message(std::wstring_view code,bool zh,bool success){
    if(success){
        if(code==L"wps-company-quota")return zh?L"WPS 企业共享空间":L"WPS company storage";
        if(code==L"wps-user-quota")return zh?L"WPS 用户空间":L"WPS user storage";
        return {};
    }
    if(code==L"quota-credential")return zh?L"无法读取已保存的凭据。请检查连接设置。":L"Saved credentials unavailable. Check connection settings.";
    if(code==L"wps-auth")return zh?L"WPS 登录已失效，请重新登录。":L"WPS sign-in expired. Sign in again.";
    if(code==L"wps-no-company")return zh?L"WPS 账号未提供企业 ID，无法查询企业配额。":L"No company ID for this WPS account.";
    if(code==L"quota-access-denied")return zh?L"当前账号无权查看配额。":L"Permission to view quota denied.";
    if(code==L"quota-timeout")return zh?L"容量查询超时，请稍后刷新。":L"Storage query timed out. Refresh to retry.";
    if(code==L"quota-network"||code==L"quota-connection-failed")return zh?L"无法连接容量服务，请检查网络。":L"Cannot connect to the storage service.";
    if(code==L"quota-redirect")return zh?L"配额查询重定向被连接安全策略拒绝，或跳转后未取得有效配额。":L"Quota redirect blocked by connection policy or did not return valid quota.";
    if(code==L"quota-rate-limit")return zh?L"服务端限制了查询频率，请稍后刷新。":L"Too many capacity requests. Try again later.";
    if(code==L"quota-service")return zh?L"容量服务暂时不可用。":L"Storage service temporarily unavailable.";
    if(code==L"quota-identity")return zh?L"SFTP 主机身份与保存的指纹不符。":L"SFTP host identity could not be verified.";
    if(code==L"quota-config-invalid")return zh?L"无法读取容量查询配置，请检查存储设置。":L"Invalid storage configuration.";
    if(code==L"quota-command")return zh?L"容量查询程序执行失败，请检查连接配置。":L"Capacity command failed. Check connection settings.";
    if(code==L"quota-unsupported")return zh?L"服务端未提供容量查询能力。":L"Server does not report capacity.";
    if(code==L"wps-no-quota")return zh?L"WPS 未返回可核实的空间用量。":L"WPS did not report usable quota values.";
    return zh?L"容量响应不完整或格式错误。":L"Incomplete or invalid capacity response.";
}
