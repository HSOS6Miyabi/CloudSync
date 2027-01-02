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
// WPS has not confirmed the rename or move of this folder. Names both places.
struct FolderMove{std::string_view from,to;};
constexpr std::optional<FolderMove> unconfirmed_folder(std::string_view line){
    constexpr std::string_view start="(reconciliation-required): folder ",arrow=" -> ",end=" is not confirmed by WPS; ";
    auto from=line.find(start);
    if(from==std::string_view::npos)return {};
    from+=start.size();
    auto middle=line.find(arrow,from);
    auto last=line.rfind(end);
    if(middle==std::string_view::npos||last==std::string_view::npos||last<=middle+arrow.size()||middle==from)return {};
    auto to=middle+arrow.size();
    return FolderMove{line.substr(from,middle-from),line.substr(to,last-to)};
}
static_assert(unconfirmed_folder("SYNC ERROR: WPS watch stage synchronization (reconciliation-required): folder Team/a b -> Team/c is not confirmed by WPS; rename")->from=="Team/a b");
static_assert(unconfirmed_folder("SYNC ERROR: WPS watch stage synchronization (reconciliation-required): folder Team/a b -> Team/c is not confirmed by WPS; rename")->to=="Team/c");
static_assert(!unconfirmed_folder("SYNC ERROR: WPS watch stage synchronization (reconciliation-required)"));
inline std::optional<Fault> parse(std::string_view line){
    // Two paths can be longer than any other diagnostic.
    if(line.size()>(unconfirmed_folder(line)?8192:384))return {};
    Operation op;std::string_view prefix;
    if(line.starts_with("SYNC ERROR WPS watch stage ")){op=Operation::watch;prefix="SYNC ERROR WPS watch stage ";}
    else if(line.starts_with("SYNC ERROR: WPS watch stage ")){op=Operation::watch;prefix="SYNC ERROR: WPS watch stage ";}
    else if(line.starts_with("SYNC ERROR WPS startup stage ")){op=Operation::startup;prefix="SYNC ERROR WPS startup stage ";}
    else if(line.starts_with("SYNC ERROR: WPS startup stage ")){op=Operation::startup;prefix="SYNC ERROR: WPS startup stage ";}
    else if(line.starts_with("DETACH ERROR: WPS watch stage ")){op=Operation::detach;prefix="DETACH ERROR: WPS watch stage ";}
    else if(line.starts_with("DETACH ERROR WPS watch stage ")){op=Operation::detach;prefix="DETACH ERROR WPS watch stage ";}
    else return {};
    auto tail=line.substr(prefix.size());
    auto split=tail.find(" (");
    if(split==std::string_view::npos)return {};
    auto close=tail.find(')',split+2);
    if(close==std::string_view::npos)return {};
    if(close+1!=tail.size()&&!tail.substr(close+1).starts_with(": "))return {};
    auto stage=tail.substr(0,split),code=tail.substr(split+2,close-(split+2));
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
        {L"受影响的操作已暂停，工作区同步尚未完成。原文件、暂存文件、新文件与索引已保留。请查看活动记录和待处理项。核对前不会自动替换文件或重复提交。请勿删除索引。无待处理或未知状态不代表全局同步成功。",L"Affected operations are paused. Synchronization is incomplete. Original, staged, and new files and the index are retained without automatic replacement or resubmission. Review Activity and Pending items. Keep the index. No-pending or unknown status is not global sync success."}};
    if(value==Attention::SignIn)return {
        {L"WPS 登录需要续期",L"WPS sign-in needs renewal"},
        {L"请通过正常 WPS 登录设置续期会话。当前同步未完成。",L"Renew the session through the normal WPS sign-in setup. Synchronization is incomplete."}};
    return {{L"",L""},{L"",L""}};
}
// The typed category can describe namespace/local-replace/upload holds.
// Its copy must distinguish a hold on affected operations and retention of original, staged,
// and new files plus index from inspection/settlement, must never identify an
// unrelated historical upload or promise a retry, and must never imply that
// no_pending or UNKNOWN equals global sync success.
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"Affected operations are paused")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"Synchronization is incomplete")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"Original, staged, and new files and the index are retained")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"No-pending or unknown status is not global sync success")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"Other checks may continue")==std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"upload")==std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.find(L"retry")==std::wstring_view::npos);
static_assert(attention_copy(Attention::SignIn).detail.en.find(L"retry")==std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.zh.find(L"受影响的操作已暂停")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.zh.find(L"同步尚未完成")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.zh.find(L"原文件、暂存文件、新文件与索引已保留")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.zh.find(L"无待处理或未知状态不代表全局同步成功")!=std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.zh.find(L"其他检查可以继续")==std::wstring_view::npos);
static_assert(attention_copy(Attention::Reconcile).detail.en.size()<=500);
static_assert(attention_copy(Attention::Reconcile).detail.zh.size()<=500);
static_assert(attention_copy(Attention::SignIn).detail.en.size()<=500);
static_assert(attention_copy(Attention::SignIn).detail.zh.size()<=500);
static_assert(attention_kind(Operation::watch,L"synchronization",L"reconciliation-required")==Attention::Reconcile);
static_assert(attention_kind(Operation::startup,L"synchronization",L"reconciliation-required")==Attention::Reconcile);
static_assert(attention_kind(Operation::watch,L"scope",L"reconciliation-required")==Attention::None);
static_assert(attention_kind(Operation::detach,L"synchronization",L"reconciliation-required")==Attention::None);
static_assert(attention_kind(Operation::watch,L"synchronization",L"authentication-required")==Attention::SignIn);
static_assert(attention_kind(Operation::watch,L"synchronization",L"network-unavailable")==Attention::None);
static_assert(attention_kind(Operation::watch,L"synchronization",L"access-denied")==Attention::None);
// Only fixed, known host auxiliary diagnostic categories, not their body.
// Actual ordinary ACTIVITY path/status fields use the original structured UI.
struct CycleError { std::wstring consecutive; std::wstring category; std::wstring detail; };
inline std::optional<CycleError> parse_cycle_error(std::string_view line){
    constexpr std::string_view kPrefix="WPS sync cycle error (consecutive=";
    constexpr std::string_view kMid=", category=";
    constexpr std::string_view kDetail=", detail=";
    if(line.size()>384||!line.starts_with(kPrefix))return {};
    auto rest=line.substr(kPrefix.size());
    auto mid=rest.find(kMid);
    if(mid==std::string_view::npos||mid==0||mid>12)return {};
    auto count=rest.substr(0,mid);
    for(char c:count)if(c<'0'||c>'9')return {};
    auto catRest=rest.substr(mid+kMid.size());
    auto close=catRest.find_first_of(",)");
    if(close==std::string_view::npos||close==0||close>64)return {};
    auto cat=catRest.substr(0,close);
    for(char c:cat)if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'))return {};
    std::string_view detail;
    if(catRest[close]==','){
        auto dRest=catRest.substr(close);
        if(!dRest.starts_with(kDetail))return {};
        dRest.remove_prefix(kDetail.size());
        auto dClose=dRest.find(')');
        if(dClose==std::string_view::npos||dClose==0||dClose>160)return {};
        detail=dRest.substr(0,dClose);
        if(!detail.starts_with("WPS upload ")&&!detail.starts_with("WPS sync "))return {};
        for(char c:detail){
            bool ok=(c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c==' '||c==':'||c=='_'||c=='='||c=='-';
            if(!ok)return {};
        }
    }
    return CycleError{
        std::wstring(count.begin(),count.end()),
        std::wstring(cat.begin(),cat.end()),
        std::wstring(detail.begin(),detail.end())
    };
}
inline std::optional<Copy> auxiliary(std::string_view line){
    if(line=="WPS transparent transforms are enabled; Files On-Demand is disabled and files are downloaded as ordinary local files")
        return Copy{L"WPS 已启用预处理，按需文件关闭，将下载普通文件。",L"WPS preprocessing is enabled; Files On-Demand is disabled and regular files are downloaded."};
    if(line.starts_with("WPS transparent transforms are enabled; keeping Files On-Demand active"))
        return Copy{L"WPS 已启用预处理，普通文件继续使用按需文件，已转换文件保持本地可用。",L"WPS preprocessing is enabled; plain files stay Files On-Demand while transformed files remain local."};
    if(line.starts_with("WPS transparent preprocessor policy hot-reloaded"))
        return Copy{L"WPS 透明预处理规则已热更新。",L"WPS transparent preprocessor policy hot-reloaded."};
    if(line=="WPS Files On-Demand unavailable; downloading files normally")
        return Copy{L"WPS 按需文件不可用，改为普通下载。",L"WPS Files On-Demand is unavailable; downloading normally."};
    if(line.starts_with("WPS native change notifications unavailable"))
        return Copy{L"WPS 原生变更通知不可用，继续定时轮询。",L"WPS native change notifications are unavailable; interval polling continues."};
    if(line.starts_with("WPS reserved local metadata name excluded;"))
        return Copy{L"WPS 保留的本地元数据名称已排除。",L"A WPS item with a reserved local metadata name was excluded."};
    if(line.starts_with("IN-SYNC RETROFITTED "))
        return Copy{L"已更新本机已有文件的同步图标。",L"Updated sync icons for existing local files."};
    if(line.starts_with("WPS observed content verified but placeholder update failed:"))
        return Copy{L"文件内容已核对，本机图标尚未更新。关闭占用文件的程序后可点「立即同步」。",L"File contents verified. Close apps using the file and select Sync now to refresh its icon."};
    if(line.starts_with("WPS availability reconciliation failed"))
        return Copy{L"WPS 文件可用性核对失败。",L"WPS file availability reconciliation failed."};
    if(line.starts_with("WPS Files On-Demand placeholder creation failed")||line.starts_with("WPS placeholder update failed"))
        return Copy{L"WPS 占位文件创建或更新失败；请检查后续实际下载状态。",L"WPS placeholder creation or update failed; check subsequent download status."};
    if(line.starts_with("WPS placeholder identity update after rename failed")||line.starts_with("WPS placeholder mark after upload failed")||line.starts_with("WPS placeholder could not be restored")||line.starts_with("WPS in-sync retrofit"))
        return Copy{L"WPS 占位文件或同步标记更新未确认。",L"WPS placeholder or in-sync state update was not confirmed."};
    if(line.starts_with("WPS synced directory in-sync state update deferred")||line.starts_with("WPS root directory in-sync state update deferred"))
        return Copy{L"WPS 目录同步图标状态刷新已延后（不影响文件同步）。",L"WPS directory sync icon refresh was deferred (file sync unaffected)."};
    if(line=="WPS upload committed; Explorer representation pending.")
        return Copy{L"WPS 上传已提交，资源管理器状态仍待更新。",L"WPS upload committed; Explorer representation pending."};
    if(line.starts_with("WPS availability reconciliation:")&&line.find(" errors=0")==std::string_view::npos)
        return Copy{L"部分文件的本机可用状态未能更新。关闭占用文件的程序后可点「立即同步」。",L"Some files could not change availability. Close apps using them and select Sync now."};
    if(line.starts_with("WPS availability reconciliation:"))
        return Copy{L"WPS 按需文件可用性同步完成。",L"WPS Files On-Demand availability reconciled."};
    if(line.starts_with("WPS session renewal failed")||line.starts_with("WPS proactive session renewal failed"))
        return Copy{L"WPS 会话自动续期失败，稍后重试。",L"WPS automatic session renewal failed; will retry."};
    if(line.starts_with("WPS local filesystem watcher unavailable"))
        return Copy{L"WPS 本地文件监听暂不可用，继续定时扫描。",L"WPS local filesystem watcher unavailable; periodic scanning continues."};
    if(line.starts_with("WPS metadata witness retained:")||line.starts_with("WPS metadata witnesses retained:"))
        return Copy{L"WPS 已保留本地元数据核验记录，供后续同步复核。",L"WPS retained local metadata verification witness for subsequent sync checks."};
    if(line.starts_with("WPS controlled block receipt retained:")||line.starts_with("WPS durable block receipt retained:"))
        return Copy{L"WPS 已保留分块上传回执记录，供后续核对。",L"WPS retained upload block receipt record for subsequent verification."};
    if(line.starts_with("WPS startup resident mark deferred"))
        return Copy{L"WPS 启动时常驻标记已延后刷新（不影响文件同步）。",L"WPS startup resident state mark refresh was deferred (file sync unaffected)."};
    if(line.starts_with("WPS observed content verified but resident placeholder update failed:"))
        return Copy{L"文件内容已核对，常驻占位状态尚未更新。关闭占用程序后可点「立即同步」。",L"File contents verified; resident placeholder state update failed. Close apps using the file and select Sync now."};
    if(line.starts_with("WPS resident retrofit"))
        return Copy{L"WPS 正在整理已有本地文件的常驻同步状态。",L"WPS updated resident sync state for existing local files."};
    if(line.starts_with("WPS transform reload skipped:"))
        return Copy{L"WPS 预处理规则热重载已跳过，继续沿用当前有效规则。",L"WPS preprocessor policy hot-reload was skipped; keeping the active policy."};
    if(line.starts_with("WPS config repair requires owned external-config intent"))
        return Copy{L"WPS 配置自动修复需要受管配置写入许可，已跳过旧式改写。",L"WPS config auto-repair requires owned external-config intent; legacy rewrite skipped."};
    if(line.starts_with("WPS original tracking:"))
        return Copy{L"WPS 原文件追踪状态已记录。",L"WPS original file tracking state recorded."};
    if(line.starts_with("WPS: the replaced version of ")||line.starts_with("WPS: the interrupted replacement of "))
        return Copy{L"WPS 已保留被替换文件的原始版本，供后续核对。",L"WPS preserved the replaced file version for review."};
    if(line.starts_with("WPS sync cycle error ("))
        return Copy{L"WPS 同步周期出错，请查看活动记录中的错误类别。",L"WPS sync cycle failed; review the error category in Activity."};
    return {};
}
}