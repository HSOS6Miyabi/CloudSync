#pragma once
#include "wps_startup_diagnostic.h"
#include <optional>
#include <string_view>
namespace wps_watch_ui {
enum class Operation {watch,startup,detach};
struct Fault{Operation operation;std::wstring stage,code;};
inline bool token(std::string_view s){
    if(s.empty()||s.size()>64)return false;
    for(char c:s)if(!((c>='a'&&c<='z')||c=='-'))return false;
    return true;
}
inline std::optional<Fault> parse(std::string_view line){
    if(line.size()>192)return {};
    Operation op;std::string_view prefix;
    if(line.starts_with("SYNC ERROR WPS watch stage ")){op=Operation::watch;prefix="SYNC ERROR WPS watch stage ";}
    else if(line.starts_with("SYNC ERROR WPS startup stage ")){op=Operation::startup;prefix="SYNC ERROR WPS startup stage ";}
    else if(line.starts_with("DETACH ERROR: WPS watch stage ")){op=Operation::detach;prefix="DETACH ERROR: WPS watch stage ";}
    else return {};
    auto tail=line.substr(prefix.size());auto split=tail.find(" (");
    if(split==std::string_view::npos||tail.size()<split+4||tail.back()!=')')return {};
    auto stage=tail.substr(0,split),code=tail.substr(split+2,tail.size()-split-3);
    if(!token(stage)||!token(code))return {};
    std::wstring s(stage.begin(),stage.end()),c(code.begin(),code.end());
    if(!wps_startup_ui::stage_text(s)||!wps_startup_ui::code_text(c))return {};
    if(c==L"reconciliation-required"&&(s!=L"synchronization"||op==Operation::detach))return {};
    return Fault{op,std::move(s),std::move(c)};
}
struct Copy{std::wstring_view zh,en;};
enum class Attention{None,Reconcile,SignIn};
constexpr Attention attention_kind(Operation op,std::wstring_view stage,std::wstring_view code){
    if(op==Operation::detach)return Attention::None;
    if(stage==L"synchronization"&&code==L"reconciliation-required")return Attention::Reconcile;
    if(code==L"authentication-required")return Attention::SignIn;
    return Attention::None;
}
struct AttentionCopy{Copy title,detail;};
constexpr AttentionCopy attention_copy(Attention value){
    if(value==Attention::Reconcile)return {
        {L"WPS 有未确认的操作",L"WPS operation needs reconciliation"},
        {L"相关项目的未决记录已保留，不会自动替换或重复提交该项目。其他检查可以继续，请查看活动记录并核对该项目。",L"The unresolved record is retained; the affected item will not be automatically replaced or resubmitted. Other checks may continue; review Activity and reconcile this item."}};
    if(value==Attention::SignIn)return {
        {L"WPS 登录需要续期",L"WPS sign-in needs renewal"},
        {L"请通过正常 WPS 登录设置续期会话。当前同步未完成。",L"Renew the session through the normal WPS sign-in setup. Synchronization is incomplete."}};
    return {{L"",L""},{L"",L""}};
}
static_assert(attention_kind(Operation::watch,L"synchronization",L"reconciliation-required")==Attention::Reconcile);
static_assert(attention_kind(Operation::startup,L"synchronization",L"reconciliation-required")==Attention::Reconcile);
static_assert(attention_kind(Operation::watch,L"scope",L"reconciliation-required")==Attention::None);
static_assert(attention_kind(Operation::detach,L"synchronization",L"reconciliation-required")==Attention::None);
static_assert(attention_kind(Operation::watch,L"synchronization",L"authentication-required")==Attention::SignIn);
static_assert(attention_kind(Operation::watch,L"synchronization",L"network-unavailable")==Attention::None);
static_assert(attention_kind(Operation::watch,L"synchronization",L"access-denied")==Attention::None);
// Only fixed, known host auxiliary diagnostic categories, not their body.
// Actual ordinary ACTIVITY path/status fields use the original structured UI.
inline std::optional<Copy> auxiliary(std::string_view line){
    if(line=="WPS transparent transforms are enabled; Files On-Demand is disabled and files are downloaded as ordinary local files")
        return Copy{L"WPS 已启用预处理，按需文件关闭，将下载普通文件。",L"WPS preprocessing is enabled; Files On-Demand is disabled and regular files are downloaded."};
    if(line=="WPS Files On-Demand unavailable; downloading files normally")
        return Copy{L"WPS 按需文件不可用，改为普通下载。",L"WPS Files On-Demand is unavailable; downloading normally."};
    if(line.starts_with("WPS native change notifications unavailable"))
        return Copy{L"WPS 原生变更通知不可用，继续定时轮询。",L"WPS native change notifications are unavailable; interval polling continues."};
    if(line.starts_with("WPS reserved local metadata name excluded;"))
        return Copy{L"WPS 保留的本地元数据名称已排除。",L"A WPS item with a reserved local metadata name was excluded."};
    if(line.starts_with("WPS availability reconciliation failed"))
        return Copy{L"WPS 文件可用性核对失败。",L"WPS file availability reconciliation failed."};
    if(line.starts_with("WPS Files On-Demand placeholder creation failed")||line.starts_with("WPS placeholder update failed"))
        return Copy{L"WPS 占位文件创建或更新失败；请检查后续实际下载状态。",L"WPS placeholder creation or update failed; check subsequent download status."};
    if(line.starts_with("WPS placeholder identity update after rename failed")||line.starts_with("WPS placeholder mark after upload failed")||line.starts_with("WPS placeholder could not be restored")||line.starts_with("WPS in-sync retrofit"))
        return Copy{L"WPS 占位文件或同步标记更新未确认。",L"WPS placeholder or in-sync state update was not confirmed."};
    if(line=="WPS upload committed; Explorer representation pending.")
        return Copy{L"WPS 上传已提交，资源管理器状态仍待更新。",L"WPS upload committed; Explorer representation pending."};
    return {};
}
}