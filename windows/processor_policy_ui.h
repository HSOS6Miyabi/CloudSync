#pragma once
#include "incompressible_extensions.h"
#include "processor_history_ui.h"
#include "reference_inventory_ui.h"
#include "reference_page_controls.h"
#include "ordinary_history_page_controls.h"
#include "owner_qualification_ui.h"
#include "owner_management_policy_ui.h"
#include "split_checksum_owner_ui.h"
#include "initial_route_owner_ui.h"
// Bilingual WinUI 3 Fluent Transparent Preprocessor Policy Page & Editor
// shared by:
//   1. Top-level Settings tab ("Preprocessors" / "前处理器") via build_embedded_page(...)
//   2. Managed Local repository & File Explorer shell verb 7a48 modal dialog via show_dialog(...)
namespace processor_policy_ui {

using JsonObj = winrt::Windows::Data::Json::JsonObject;
using JsonArr = winrt::Windows::Data::Json::JsonArray;
using JsonVal = winrt::Windows::Data::Json::JsonValue;
using JsonType = winrt::Windows::Data::Json::JsonValueType;

enum class Surface { ManagedLocal, OrdinaryWorkspace };
enum class CliVerb { Get, SetDefault, SetRule, RemoveRule, ReconcileDirectory };
enum class BackendKind { ManagedLocal, Wps365, DirectS3, Other };
enum class PillTone { Neutral, Accent, Success, Warning };

inline constexpr uint64_t kMiB = 1024ULL * 1024ULL;
inline constexpr uint64_t kDefaultSplitThresholdBytes = 1024ULL * kMiB;
inline constexpr uint64_t kDefaultSplitPartBytes = 256ULL * kMiB;
inline constexpr uint64_t kSplitPartGranularityMiB = 4ULL;
inline constexpr uint64_t kMinSplitPartMiB = 4ULL;
inline constexpr uint64_t kMaxSplitPartMiB = 4096ULL;

struct EffectiveView {
    std::wstring compression = L"off";
    int compressionLevel = 0;
    bool contentCrypt = false;
    bool pack = false;
    bool selfPreview = false;
    std::wstring previewRoute = L"provider";
    std::wstring splitMode = L"off";
    uint64_t splitThresholdBytes = kDefaultSplitThresholdBytes;
    uint64_t splitPartBytes = kDefaultSplitPartBytes;
};

struct RuleItem {
    std::wstring kind = L"directory";
    std::wstring path;
    std::wstring compression = L"inherit";
    int compressionLevel = -1;
    std::wstring contentCrypt = L"inherit";
    std::wstring pack = L"inherit";
    std::wstring selfPreview = L"inherit";
    std::wstring splitMode = L"inherit";
    uint64_t splitThresholdBytes = kDefaultSplitThresholdBytes;
    uint64_t splitPartBytes = kDefaultSplitPartBytes;
};

struct TargetView {
    bool present = false;
    bool isRoot = false;
    bool existsLocally = false;
    std::wstring requested;
    std::wstring relativePath;
    std::wstring kind = L"directory";
    EffectiveView effective;
};

struct PolicySnapshot {
    bool success = false;
    std::wstring failure = L"not-run";
    std::wstring surface;
    std::wstring executionScope;
    unsigned processorMask = 0;
    bool formatBound = false;
    bool formatEditable = true;
    bool compressionLevelEditable = true;
    std::wstring formatLimitReason;
    bool configurationSaved = false;
    bool activated = false;
    bool processorWriteActive = false;
    bool splitExecutionActive = false;
    bool keyReady = false;
    processor_keys::State keyState = processor_keys::State::Unsupported;
    bool previewKeyAssumed = false;
    uint64_t policyRevision = 0;
    uint64_t controlGeneration = 0;
    bool controlGenerationObserved = false;
    uint64_t splitRevision = 0;
    uint64_t catalogGeneration = 0;
    std::wstring policyDigest;
    std::wstring workspaceRoot;
    EffectiveView defaults;
    std::vector<RuleItem> rules;
    TargetView target;
};

struct CliRequest {
    Surface surface = Surface::OrdinaryWorkspace;
    CliVerb verb = CliVerb::Get;
    fs::path workspace;
    fs::path state;
    std::wstring storageConfig,profileId;
    uint64_t expectedRevision = 0;
    std::optional<uint64_t> expectedControlGeneration;
    uint64_t expectedSplitRevision = 0;
    std::wstring kind = L"directory";
    std::wstring path;
    std::wstring compression = L"inherit";
    std::optional<int> compressionLevel;
    std::wstring contentCrypt = L"inherit";
    std::wstring pack = L"inherit";
    std::wstring selfPreview = L"inherit";
    std::wstring splitMode = L"inherit";
    bool hasSplitSizing = false;
    uint64_t splitThresholdBytes = kDefaultSplitThresholdBytes;
    uint64_t splitPartBytes = kDefaultSplitPartBytes;
    std::wstring target;
};

inline std::wstring tr_text(wchar_t const* en, wchar_t const* zh) {
    return ui::chinese() ? zh : en;
}

inline uint64_t json_u64(JsonObj const& obj, wchar_t const* key, uint64_t fallback = 0) {
    if (!obj.HasKey(key)) return fallback;
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() != JsonType::Number) return fallback;
    double n = val.GetNumber();
    if (!std::isfinite(n) || n < 0 || n > 9007199254740991.0 || std::floor(n) != n)
        throw std::runtime_error("Invalid preprocessor policy integer");
    return static_cast<uint64_t>(n);
}

inline bool json_bool(JsonObj const& obj, wchar_t const* key, bool fallback = false) {
    if (!obj.HasKey(key)) return fallback;
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() != JsonType::Boolean) return fallback;
    return val.GetBoolean();
}

inline std::wstring json_str(JsonObj const& obj, wchar_t const* key, std::wstring fallback = L"") {
    if (!obj.HasKey(key)) return fallback;
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() != JsonType::String) return fallback;
    return std::wstring(val.GetString());
}

inline std::wstring strip_verbatim_prefix(std::wstring path) {
    if (path.starts_with(L"\\\\?\\UNC\\") || path.starts_with(L"\\\\?\\unc\\")) {
        return L"\\\\" + path.substr(8);
    }
    if (path.starts_with(L"\\\\?\\")) {
        return path.substr(4);
    }
    return path;
}

inline bool workspace_roots_match(std::wstring const& returned, fs::path const& expected) {
    if (returned.empty() || expected.empty()) return false;
    auto a = strip_verbatim_prefix(returned);
    auto b = strip_verbatim_prefix(expected.wstring());
    if (setup_ui::path_within(a, b) && setup_ui::path_within(b, a)) return true;
    std::error_code ec;
    if (fs::equivalent(fs::path(returned), expected, ec) && !ec) return true;
    ec.clear();
    auto ca = strip_verbatim_prefix(fs::weakly_canonical(fs::path(returned), ec).wstring());
    if (ec) ca = a;
    ec.clear();
    auto cb = strip_verbatim_prefix(fs::weakly_canonical(expected, ec).wstring());
    if (ec) cb = b;
    return setup_ui::path_within(ca, cb) && setup_ui::path_within(cb, ca);
}

inline bool is_native_server_mode_label(std::wstring const& modeLabel) {
    if (modeLabel.empty()) return false;
    std::wstring low = modeLabel;
    std::transform(low.begin(), low.end(), low.begin(), towlower);
    return low.find(L"cloudsync server") != std::wstring::npos ||
           low.find(L"cloudsync 服务器") != std::wstring::npos ||
           low == L"native";
}

inline std::wstring safe_cli_error(std::string const& raw, DWORD exitCode) {
    if (raw.find("WPS workspace format already bound") != std::string::npos) return L"wps-format-bound";
    if (raw.find("outside the synchronization scope") != std::string::npos) return L"outside-sync-scope";
    if (raw.find("managed profile shared master required") != std::string::npos) return L"master-required";
    if (raw.find("transform_crypt_password") != std::string::npos) return L"wps-crypt-password-required";
    if (raw.find("configuration-preview only") != std::string::npos) return L"ordinary-preview-only";
    if (raw.find("revision conflict") != std::string::npos || raw.find("generation") != std::string::npos) return L"revision-conflict";
    if (raw.find("outside workspace root") != std::string::npos || raw.find("escaped workspace root") != std::string::npos) return L"outside-workspace";
    if (raw.find("differs from on-disk item kind") != std::string::npos) return L"kind-mismatch";
    if (raw.find("reparse point") != std::string::npos || raw.find("symlink") != std::string::npos || raw.find("unsafe local file type") != std::string::npos) return L"reparse-point";
    if (raw.find("set-default") != std::string::npos) return L"root-needs-default";
    if (raw.find("must be disjoint") != std::string::npos || raw.find("workspace root unavailable") != std::string::npos || raw.find("state directory unavailable") != std::string::npos) return L"invalid-local-path";
    if (raw.find("parse storage configuration") != std::string::npos || raw.find("missing backend field") != std::string::npos) return L"storage-invalid";
    if (raw.find("storage") != std::string::npos && (raw.find("not found") != std::string::npos || raw.find("no such file") != std::string::npos || raw.find("cannot find") != std::string::npos)) return L"storage-unavailable";
    if (raw.find("multiple of 4 MiB") != std::string::npos) return L"invalid-split-part-size";
    if (raw.find("threshold must be greater than or equal") != std::string::npos) return L"invalid-split-threshold";
    if (raw.find("invalid") != std::string::npos || raw.find("reserved") != std::string::npos) return L"invalid-path-or-rule";
    return L"cli-exit-" + std::to_wstring(exitCode);
}

inline std::wstring friendly_error(std::wstring const& code) {
    if (code == L"wps-format-bound")
        return tr_text(L"This workspace uses a fixed storage format. Set up compression and encryption before syncing a new workspace.",
                       L"这个工作区的存储格式已固定。请在新工作区首次同步前设置压缩或加密。");
    if (code == L"outside-sync-scope")
        return tr_text(L"Include this item in your sync selection before applying a preprocessor.",
                       L"请先将该项目加入同步范围，再设置前处理器。");
    if (code == L"wps-crypt-password-required")
        return tr_text(L"Content encryption requires an encryption key in the storage configuration first.",
                       L"开启内容加密前，请先在存储配置中设置加密密钥。");
    if (code == L"ordinary-preview-only")
        return tr_text(L"This storage configuration currently supports policy preview only. Bind a supported storage backend or update the companion to save changes.",
                       L"当前存储配置仅支持策略预览。请绑定受支持的存储后端或更新配套程序后再保存修改。");
    if (code == L"storage-unavailable")
        return tr_text(L"The bound storage configuration file was not found. Re-save your workspace settings and refresh.",
                       L"未找到当前工作区绑定的存储配置文件，请在工作区设置中重新保存连接配置后刷新。");
    if (code == L"storage-invalid")
        return tr_text(L"The bound storage configuration file could not be parsed. Re-save your storage settings in Workspaces and refresh.",
                       L"无法解析当前工作区绑定的存储配置文件，请在“工作区”中重新保存存储配置后刷新。");
    if (code == L"master-required")
        return tr_text(L"The protected shared master key is unavailable. Enter the shared master key in the Managed Local window first.",
                       L"未找到本机受保护的共享主密钥，请先在受管理本地仓库窗口输入共享主密钥。");
    if (code == L"revision-conflict")
        return tr_text(L"Policy revision changed concurrently. Select 'Refresh policy' to load the latest rules before saving again.",
                       L"预处理策略版本已并发变更，请点击“刷新策略”加载最新规则后再重新保存。");
    if (code == L"outside-workspace")
        return tr_text(L"The selected folder or file must be inside the current workspace root.",
                       L"所选子文件夹或文件必须位于当前工作区根目录之内。");
    if (code == L"kind-mismatch")
        return tr_text(L"The target kind (Folder vs. File) does not match the item currently on disk.",
                       L"所选规则类型（目录 / 单文件）与磁盘上的实际条目类型不一致。");
    if (code == L"reparse-point")
        return tr_text(L"Symbolic links and NTFS reparse points are not accepted.",
                       L"不支持符号链接或 NTFS 重解析点路径。");
    if (code == L"root-needs-default")
        return tr_text(L"Use 'Save workspace defaults' above to change the workspace root settings.",
                       L"工作区根目录请使用上方的“保存工作区默认策略”进行修改。");
    if (code == L"invalid-split-part-size")
        return tr_text(L"Chunk size must be a positive integer multiple of 4 MiB (e.g., 4, 16, 64, 256 MiB).",
                       L"分片大小必须为 4 MiB 的正整数倍（例如 4、16、64、256 MiB）。");
    if (code == L"invalid-split-threshold")
        return tr_text(L"Split threshold must be greater than or equal to the chunk size.",
                       L"触发阈值必须大于或等于分片大小。");
    if (code == L"invalid-split-threshold-value")
        return tr_text(L"Enter a valid positive integer split threshold in MiB.",
                       L"请输入有效的正整数触发阈值（MiB）。");
    if (code == L"invalid-path-or-rule")
        return tr_text(L"Enter a valid relative workspace path (for example: archive/2026 or docs/report.pdf).",
                       L"请输入有效的工作区相对路径（例如 archive/2026 或 docs/report.pdf）。");
    if (code == L"invalid-local-path")
        return tr_text(L"The workspace or state directory path is unavailable. Reopen this workspace and try again.",
                       L"工作区或状态目录路径无效，请重新打开此工作区后重试。");
    if (code == L"ipc-unavailable")
        return tr_text(L"The desktop IPC channel is unavailable. Restart CloudSync or select 'Refresh policy' to retry.",
                       L"桌面 IPC 通道不可用，请重启 CloudSync 或点击“刷新策略”重试。");
    if (code == L"companion-unavailable")
        return tr_text(L"Paired cloudsync.exe companion was not found next to CloudSyncDesktop.exe.",
                       L"未在桌面程序同目录找到配套的 cloudsync.exe。");
    if (code == L"operation-interrupted")
        return tr_text(L"The policy query timed out and was stopped. Select 'Refresh policy' to try again.",
                       L"策略查询超时并已中止，请点击“刷新策略”重试。");
    if (code == L"mutation-uncertain")
        return tr_text(L"The save operation timed out and its outcome is uncertain. Select 'Refresh policy' to verify the saved rules.",
                       L"保存操作超时，无法确认是否已写入。请点击“刷新策略”核对当前保存的规则。");
    if (code == L"child-read-failed" || code == L"invalid-receipt")
        return tr_text(L"Could not read a valid response from the companion process. Select 'Refresh policy' to retry.",
                       L"无法读取配套程序返回的有效策略结果，请点击“刷新策略”重试。");
    if (code == L"result-too-large")
        return tr_text(L"The policy response exceeded the display size limit. Select 'Refresh policy' or inspect the workspace configuration.",
                       L"策略响应超出显示大小限制，请点击“刷新策略”或检查工作区配置。");
    if (code.starts_with(L"child-start-"))
        return tr_text(L"Could not start the paired CloudSync companion. Verify the installation and select 'Refresh policy' to retry.",
                       L"无法启动配套的 CloudSync 服务程序，请检查安装完整性后点击“刷新策略”重试。");
    return tr_text(L"The preprocessor policy operation did not complete. Select 'Refresh policy' to retry.",
                   L"透明预处理策略操作未能完成，请点击“刷新策略”重试。");
}

inline constexpr int compression_maximum(std::wstring_view algorithm) noexcept {
    return algorithm == L"zstd" ? 22 : 9;
}

inline int compression_level(JsonObj const& obj, int fallback, std::wstring_view algorithm) {
    if (!obj.HasKey(L"compression_level")) return fallback;
    double level = obj.GetNamedNumber(L"compression_level");
    // A rule may specify a level while inheriting its algorithm from a parent.
    const int maximum = algorithm == L"gzip" ? 9 : 22;
    if (!(level >= fallback && level <= maximum) || level != static_cast<int>(level))
        throw std::runtime_error("Invalid compression level");
    return static_cast<int>(level);
}

inline EffectiveView parse_effective(JsonObj const& eff) {
    EffectiveView out;
    out.compression = json_str(eff, L"compression", L"off");
    out.compressionLevel = compression_level(eff, 0, out.compression);
    out.contentCrypt = json_bool(eff, L"content_crypt", false);
    out.pack = json_bool(eff, L"pack", false);
    out.selfPreview = json_bool(eff, L"self_preview", false);
    if (eff.HasKey(L"preview_route") && eff.GetNamedValue(L"preview_route").ValueType() == JsonType::String) {
        out.previewRoute = std::wstring(eff.GetNamedString(L"preview_route"));
    } else if (out.selfPreview) {
        out.previewRoute = L"encrypted_self_hosted";
    }
    out.splitMode = json_str(eff, L"split_mode", L"off");
    out.splitThresholdBytes = json_u64(eff, L"split_threshold_bytes", 1073741824ULL);
    out.splitPartBytes = json_u64(eff, L"split_part_bytes", 268435456ULL);
    return out;
}

inline JsonObj effective_to_json(EffectiveView const& eff) {
    JsonObj obj;
    obj.Insert(L"compression", JsonVal::CreateStringValue(hstring(eff.compression)));
    obj.Insert(L"compression_level", JsonVal::CreateNumberValue(eff.compressionLevel));
    obj.Insert(L"content_crypt", JsonVal::CreateBooleanValue(eff.contentCrypt));
    obj.Insert(L"pack", JsonVal::CreateBooleanValue(eff.pack));
    obj.Insert(L"self_preview", JsonVal::CreateBooleanValue(eff.selfPreview));
    obj.Insert(L"preview_route", JsonVal::CreateStringValue(hstring(eff.previewRoute)));
    obj.Insert(L"split_mode", JsonVal::CreateStringValue(hstring(eff.splitMode)));
    obj.Insert(L"split_threshold_bytes", JsonVal::CreateNumberValue(static_cast<double>(eff.splitThresholdBytes)));
    obj.Insert(L"split_part_bytes", JsonVal::CreateNumberValue(static_cast<double>(eff.splitPartBytes)));
    return obj;
}

inline RuleItem parse_rule(JsonObj const& r) {
    RuleItem item;
    item.kind = json_str(r, L"kind", L"directory");
    item.path = json_str(r, L"path", L"");
    item.compression = json_str(r, L"compression", L"inherit");
    item.compressionLevel = compression_level(r, -1, item.compression);
    item.contentCrypt = json_str(r, L"content_crypt", L"inherit");
    item.pack = json_str(r, L"pack", L"inherit");
    item.selfPreview = json_str(r, L"self_preview", L"inherit");
    item.splitMode = json_str(r, L"split_mode", L"inherit");
    item.splitThresholdBytes = json_u64(r, L"split_threshold_bytes", 1073741824ULL);
    item.splitPartBytes = json_u64(r, L"split_part_bytes", 268435456ULL);
    return item;
}

inline JsonObj rule_to_json(RuleItem const& item) {
    JsonObj obj;
    obj.Insert(L"kind", JsonVal::CreateStringValue(hstring(item.kind)));
    obj.Insert(L"path", JsonVal::CreateStringValue(hstring(item.path)));
    obj.Insert(L"compression", JsonVal::CreateStringValue(hstring(item.compression)));
    obj.Insert(L"compression_level", JsonVal::CreateNumberValue(item.compressionLevel));
    obj.Insert(L"content_crypt", JsonVal::CreateStringValue(hstring(item.contentCrypt)));
    obj.Insert(L"pack", JsonVal::CreateStringValue(hstring(item.pack)));
    obj.Insert(L"self_preview", JsonVal::CreateStringValue(hstring(item.selfPreview)));
    obj.Insert(L"split_mode", JsonVal::CreateStringValue(hstring(item.splitMode)));
    obj.Insert(L"split_threshold_bytes", JsonVal::CreateNumberValue(static_cast<double>(item.splitThresholdBytes)));
    obj.Insert(L"split_part_bytes", JsonVal::CreateNumberValue(static_cast<double>(item.splitPartBytes)));
    return obj;
}

inline PolicySnapshot fail_snapshot(std::wstring code) {
    PolicySnapshot s;
    s.failure = std::move(code);
    return s;
}

inline bool valid_cli_token(std::wstring const& token) {
    if (token.empty() || token.size() > 64) return false;
    for (wchar_t c : token) {
        if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'_' || c == L'-'))
            return false;
    }
    return true;
}

inline std::wstring build_cli_arguments(CliRequest const& req) {
    std::wstring command;
    if (req.surface == Surface::ManagedLocal) {
        if(req.profileId.empty()||req.storageConfig.empty()||!req.workspace.is_absolute()||!req.state.is_absolute()||!fs::path(req.storageConfig).is_absolute())throw std::runtime_error("Managed policy owner binding is missing");
        command += L"--desktop-profile "+quote(req.profileId)+L" --processor-family cloudsync managed-local --root "+quote(req.workspace.wstring())+L" --state "+quote(req.state.wstring())+L" --storage "+quote(req.storageConfig);
        switch (req.verb) {
            case CliVerb::Get: command += L" processor-policy-get"; break;
            case CliVerb::SetDefault: command += L" processor-policy-set-default"; break;
            case CliVerb::SetRule: command += L" processor-policy-set-rule"; break;
            case CliVerb::RemoveRule: command += L" processor-policy-remove-rule"; break;
            case CliVerb::ReconcileDirectory: command += L" processor-policy-reconcile-directory"; break;
        }
    } else {
        command += L"processor-policy --root " + quote(req.workspace.wstring()) + L" --state " + quote(req.state.wstring());
        if (!req.storageConfig.empty()) {
            command += L" --storage " + quote(req.storageConfig);
        }
        switch (req.verb) {
            case CliVerb::Get: command += L" get"; break;
            case CliVerb::SetDefault: command += L" set-default"; break;
            case CliVerb::SetRule: command += L" set-rule"; break;
            case CliVerb::RemoveRule: command += L" remove-rule"; break;
            case CliVerb::ReconcileDirectory: command += L" reconcile-directory"; break;
        }
    }

    if (req.verb != CliVerb::Get) {
        command += L" --expected-revision " + std::to_wstring(req.expectedRevision);
        command += L" --expected-split-revision " + std::to_wstring(req.expectedSplitRevision);
    }
    if (req.verb == CliVerb::SetDefault) {
        command += L" --compression " + req.compression +
                   L" --content-crypt " + req.contentCrypt +
                   L" --self-preview " + req.selfPreview +
                   L" --split " + req.splitMode;
        if (!req.pack.empty() && req.pack != L"inherit") {
            command += L" --pack " + req.pack;
        }
        if (req.hasSplitSizing && (req.splitMode == L"rclone" || req.splitMode == L"openlist")) {
            command += L" --threshold-bytes " + std::to_wstring(req.splitThresholdBytes) +
                       L" --part-bytes " + std::to_wstring(req.splitPartBytes);
        }
    } else if (req.verb == CliVerb::SetRule) {
        command += L" --kind " + req.kind +
                   L" --path " + quote(req.path) +
                   L" --compression " + req.compression +
                   L" --content-crypt " + req.contentCrypt +
                   L" --self-preview " + req.selfPreview +
                   L" --split " + req.splitMode;
        if (!req.pack.empty() && (req.surface == Surface::OrdinaryWorkspace || req.pack != L"inherit")) {
            command += L" --pack " + req.pack;
        }
        if (req.hasSplitSizing && (req.splitMode == L"rclone" || req.splitMode == L"openlist")) {
            command += L" --threshold-bytes " + std::to_wstring(req.splitThresholdBytes) +
                       L" --part-bytes " + std::to_wstring(req.splitPartBytes);
        }
    } else if (req.verb == CliVerb::RemoveRule) {
        command += L" --kind " + req.kind + L" --path " + quote(req.path);
    }
    if ((req.verb == CliVerb::SetDefault || req.verb == CliVerb::SetRule) && req.compressionLevel)
        command += L" --compression-level=" + std::to_wstring(*req.compressionLevel);
    if (!req.target.empty() && req.target.find(L'\0') == std::wstring::npos) {
        command += L" --target " + quote(req.target);
    }
    return command;
}

inline PolicySnapshot parse_policy_receipt(std::string const& rawOut);

// desktop_ipc.h reports every failure as `false` plus a message.  Classify the
// message so callers report transport failures directly (never falling back to
// spawning the CLI / reading stdout) and flag lost mutation responses safely.
enum class IpcFailureKind {
    Transport,          // never delivered / never executed: report ipc-unavailable
    TransportAfterSend, // delivered, response lost: a mutation may have applied
    Server,             // server executed the request and reported an error
};

inline IpcFailureKind classify_ipc_failure(std::wstring const& error) {
    if (error.empty()) return IpcFailureKind::Transport;
    if (error.starts_with(L"IPC response ")) return IpcFailureKind::TransportAfterSend;
    constexpr wchar_t const* transport[] = {
        L"IPC request ",
        L"desktop IPC server ",
        L"cannot start the desktop IPC server",
        L"cannot create IPC event",
        L"cloudsync.exe is not available for desktop IPC",
        L"Workspace retirement has paused desktop IPC",
        L"unsupported IPC operation",
        L"invalid processor_policy request",
        L"invalid wps_inspect request",
        L"invalid storage_usage_v2 ",
        L"invalid cli_json_rpc request",
    };
    for (auto prefix : transport) {
        if (error.starts_with(prefix)) return IpcFailureKind::Transport;
    }
    return IpcFailureKind::Server;
}

// OP_PROCESSOR_POLICY request body (field names match `ProcessorPolicyRequest`
// in src/desktop_ipc.rs).  Mirrors build_cli_arguments() for the ordinary surface.
inline std::string build_ipc_policy_request(CliRequest const& req, std::optional<bool> wpsKeyReady = {}) {
    JsonObj obj;
    if (wpsKeyReady.has_value()) obj.Insert(L"wps_key_ready", JsonVal::CreateBooleanValue(*wpsKeyReady));
    auto str = [&](wchar_t const* key, std::wstring const& value) {
        obj.Insert(key, JsonVal::CreateStringValue(hstring(value)));
    };
    switch (req.verb) {
        case CliVerb::Get: str(L"action", L"get"); break;
        case CliVerb::SetDefault: str(L"action", L"set-default"); break;
        case CliVerb::SetRule: str(L"action", L"set-rule"); break;
        case CliVerb::RemoveRule: str(L"action", L"remove-rule"); break;
        case CliVerb::ReconcileDirectory: str(L"action", L"reconcile-directory"); break;
    }
    str(L"root", req.workspace.wstring());
    str(L"state", req.state.wstring());
    if (!req.storageConfig.empty()) str(L"storage", req.storageConfig);
    if (req.verb != CliVerb::Get) {
        if(req.surface==Surface::OrdinaryWorkspace){
            if(!req.expectedControlGeneration)throw std::runtime_error("Missing observed control generation");
            obj.Insert(L"expected_control_generation",JsonVal::CreateNumberValue(static_cast<double>(*req.expectedControlGeneration)));
        }
        obj.Insert(L"expected_revision", JsonVal::CreateNumberValue(static_cast<double>(req.expectedRevision)));
        obj.Insert(L"expected_split_revision", JsonVal::CreateNumberValue(static_cast<double>(req.expectedSplitRevision)));
    }
    if (req.verb == CliVerb::SetDefault) {
        str(L"compression", req.compression);
        str(L"content_crypt", req.contentCrypt);
        str(L"self_preview", req.selfPreview);
        str(L"split_mode", req.splitMode);
        if (!req.pack.empty() && req.pack != L"inherit") str(L"pack", req.pack);
        if (req.hasSplitSizing && (req.splitMode == L"rclone" || req.splitMode == L"openlist")) {
            obj.Insert(L"threshold_bytes", JsonVal::CreateNumberValue(static_cast<double>(req.splitThresholdBytes)));
            obj.Insert(L"part_bytes", JsonVal::CreateNumberValue(static_cast<double>(req.splitPartBytes)));
        }
    } else if (req.verb == CliVerb::SetRule) {
        str(L"kind", req.kind);
        str(L"path", req.path);
        str(L"compression", req.compression);
        str(L"content_crypt", req.contentCrypt);
        str(L"self_preview", req.selfPreview);
        str(L"split_mode", req.splitMode);
        if (!req.pack.empty()) str(L"pack", req.pack);
        if (req.hasSplitSizing && (req.splitMode == L"rclone" || req.splitMode == L"openlist")) {
            obj.Insert(L"threshold_bytes", JsonVal::CreateNumberValue(static_cast<double>(req.splitThresholdBytes)));
            obj.Insert(L"part_bytes", JsonVal::CreateNumberValue(static_cast<double>(req.splitPartBytes)));
        }
    } else if (req.verb == CliVerb::RemoveRule) {
        str(L"kind", req.kind);
        str(L"path", req.path);
    }
    if ((req.verb == CliVerb::SetDefault || req.verb == CliVerb::SetRule) && req.compressionLevel)
        obj.Insert(L"compression_level", JsonVal::CreateNumberValue(*req.compressionLevel));
    if (!req.target.empty() && req.target.find(L'\0') == std::wstring::npos) str(L"target", req.target);
    return winrt::to_string(obj.Stringify());
}

// Ordinary-workspace processor policy strictly uses desktop IPC Channel B.
// On ANY IPC failure (transport OR server error), fail closed and return the
// error directly — NEVER fall back to spawning cloudsync.exe / reading stdout.
inline PolicySnapshot run_ipc(CliRequest const& req) {
    std::string request;
    try {
        std::optional<bool> keyReady;
        if (!req.storageConfig.empty() && req.verb != CliVerb::Get) {
            auto state = processor_keys::query(req.storageConfig);
            if (state != processor_keys::State::Unsupported && state != processor_keys::State::External)
                keyReady = state == processor_keys::State::Ready;
        }
        request = build_ipc_policy_request(req, keyReady);
    } catch (...) {
        return fail_snapshot(L"ipc-unavailable");
    }
    std::string response;
    std::wstring error;
    const bool ok = desktop_ipc::processor_policy_json(request, response, error, 60000);
    if (!request.empty()) SecureZeroMemory(request.data(), request.size());
    if (ok) {
        auto snap = parse_policy_receipt(response);
        if (snap.success && (snap.executionScope == L"wps_storage_transforms" || snap.executionScope == L"storage_transforms") && !req.storageConfig.empty()) {
            snap.keyState = processor_keys::query(req.storageConfig);
            if (snap.keyState != processor_keys::State::Unsupported && snap.keyState != processor_keys::State::External)
                snap.keyReady = snap.keyState == processor_keys::State::Ready;
        }
        return snap;
    }
    switch (classify_ipc_failure(error)) {
        case IpcFailureKind::Transport:
            return fail_snapshot(L"ipc-unavailable");
        case IpcFailureKind::TransportAfterSend:
            return fail_snapshot(req.verb == CliVerb::Get ? L"ipc-unavailable" : L"mutation-uncertain");
        case IpcFailureKind::Server:
        default: {
            std::string raw;
            try { raw = winrt::to_string(hstring(error)); } catch (...) {}
            return fail_snapshot(safe_cli_error(raw, 1));
        }
    }
}

inline PolicySnapshot run_cli(CliRequest const& req, std::wstring master = L"") {
    managed_master_cache::Wipe masterWipe{master};
    if (!managed_local_manual::valid_path_text(req.state) ||
        (req.surface == Surface::OrdinaryWorkspace && !managed_local_manual::valid_path_text(req.workspace))) {
        return fail_snapshot(L"invalid-local-path");
    }
    if (!req.storageConfig.empty() && !managed_local_manual::valid_path_text(fs::path(req.storageConfig))) {
        return fail_snapshot(L"invalid-local-path");
    }
    if(req.surface==Surface::ManagedLocal&&(!managed_master_cache::valid_profile(req.profileId)||!managed_local_manual::valid_path_text(req.workspace)||!managed_local_manual::valid_path_text(fs::path(req.storageConfig))))return fail_snapshot(L"managed-owner-binding-required");
    if (req.surface == Surface::ManagedLocal && (master.empty() || master.size() > 1024 || master.find(L'\0') != std::wstring::npos)) {
        return fail_snapshot(L"master-required");
    }
    if (req.verb == CliVerb::SetDefault) {
        if (!valid_cli_token(req.compression) || !valid_cli_token(req.contentCrypt) ||
            !valid_cli_token(req.selfPreview) || !valid_cli_token(req.splitMode) ||
            (!req.pack.empty() && !valid_cli_token(req.pack)))
            return fail_snapshot(L"invalid-path-or-rule");
    } else if (req.verb == CliVerb::SetRule) {
        if (!valid_cli_token(req.kind) || req.path.empty() || req.path.find(L'\0') != std::wstring::npos ||
            !valid_cli_token(req.compression) || !valid_cli_token(req.contentCrypt) ||
            !valid_cli_token(req.selfPreview) || !valid_cli_token(req.splitMode) ||
            (!req.pack.empty() && !valid_cli_token(req.pack)))
            return fail_snapshot(L"invalid-path-or-rule");
    } else if (req.verb == CliVerb::RemoveRule) {
        if (!valid_cli_token(req.kind) || req.path.empty() || req.path.find(L'\0') != std::wstring::npos)
            return fail_snapshot(L"invalid-path-or-rule");
    }

    // Ordinary workspaces strictly use resident desktop IPC (OP_PROCESSOR_POLICY)
    // and fail closed on error — zero CLI/stdout fallback.
    // Managed Local keeps its isolated CLOUDSYNC_MANAGED_MASTER process boundary
    // because the ephemeral shared master key must never live inside the shared
    // resident ipc-server process.
    if (req.surface == Surface::OrdinaryWorkspace) {
        return run_ipc(req);
    }

    auto executable = executable_dir() / L"cloudsync.exe";
    if (!fs::is_regular_file(executable)) return fail_snapshot(L"companion-unavailable");

    auto arguments = build_cli_arguments(req);

    decision_process::Environment environment(child_environment(L""), {}, master);
    auto& env = environment.block;
    if (!master.empty()) SecureZeroMemory(master.data(), master.size() * sizeof(wchar_t));

    process_runner::RunOptions opts;
    opts.working_directory = executable.parent_path();
    opts.timeout = std::chrono::seconds{60};
    opts.stderr_mode = process_runner::StderrMode::SeparatePipe;
    opts.max_stdout_bytes = 2u * 1024u * 1024u;
    opts.max_stderr_bytes = 256u * 1024u;
    opts.allow_stderr_truncation = true;
    opts.terminate_on_interrupt = req.verb == CliVerb::Get;
    auto result = process_runner::run_process(executable, arguments, env, opts);
    auto& rawOut = result.stdout_bytes;
    auto& rawErr = result.stderr_bytes;
    struct RawWipe {
        std::string& value;
        ~RawWipe() { if (!value.empty()) SecureZeroMemory(value.data(), value.size()); }
    } rawOutWipe{rawOut}, rawErrWipe{rawErr};

    if (result.launch_failed) {
        if (result.input_setup_failed) return fail_snapshot(L"child-input-failed");
        if (result.pipe_setup_failed) return fail_snapshot(L"child-pipe-failed");
        if (result.handle_restriction_failed) return fail_snapshot(L"child-handle-restriction-failed");
        return fail_snapshot(L"child-start-" + std::to_wstring(result.win32_error));
    }
    if (result.timed_out || result.cancelled || result.win32_error) {
        if (req.verb != CliVerb::Get) return fail_snapshot(L"mutation-uncertain");
        if (result.timed_out || result.cancelled) return fail_snapshot(L"operation-interrupted");
        return fail_snapshot(L"child-read-failed");
    }
    if (result.truncated) return fail_snapshot(L"result-too-large");
    if (result.exit_code != 0) return fail_snapshot(safe_cli_error(!rawErr.empty() ? rawErr : rawOut, result.exit_code));
    return parse_policy_receipt(rawOut);
}

inline PolicySnapshot parse_policy_receipt(std::string const& rawOut) {
    try {
        size_t first = rawOut.find_first_not_of(" \t\r\n");
        size_t last = rawOut.find_last_not_of(" \t\r\n");
        if (first == std::string::npos || last == std::string::npos) return fail_snapshot(L"invalid-receipt");
        auto trimmedOut = rawOut.substr(first, last - first + 1);
        auto json = JsonObj::Parse(winrt::to_hstring(trimmedOut));
        if (json_u64(json, L"schema") != 1) return fail_snapshot(L"invalid-receipt");
        PolicySnapshot snap;
        snap.success = true;
        snap.failure.clear();
        snap.surface = json_str(json, L"surface");
        snap.executionScope = json_str(json, L"execution_scope");
        snap.processorMask = static_cast<unsigned>(json_u64(json, L"processor_mask")) & 31u;
        snap.formatBound = json_bool(json, L"format_bound", false);
        snap.formatEditable = json_bool(json, L"format_editable", !snap.formatBound);
        snap.compressionLevelEditable = json_bool(json, L"compression_level_editable", !snap.formatBound);
        snap.formatLimitReason = json_str(json, L"format_limit_reason", L"");
        snap.configurationSaved = json_bool(json, L"configuration_saved", false);
        snap.activated = json_bool(json, L"activated", false);
        snap.processorWriteActive = json_bool(json, L"processor_write_active", snap.activated);
        snap.splitExecutionActive = json_bool(json, L"split_execution_active", false);
        snap.keyReady = json_bool(json, L"key_ready", false);
        snap.previewKeyAssumed = json_bool(json, L"preview_key_assumed", false);
        snap.policyRevision = json_u64(json, L"policy_revision");
        snap.controlGenerationObserved=json.HasKey(L"control_generation")&&
            json.GetNamedValue(L"control_generation").ValueType()==JsonType::Number;
        if(snap.controlGenerationObserved)snap.controlGeneration=json_u64(json,L"control_generation");
        snap.splitRevision = json_u64(json, L"split_revision");
        snap.catalogGeneration = json_u64(json, L"catalog_generation");
        snap.policyDigest = json_str(json, L"policy_digest");
        snap.workspaceRoot = json_str(json, L"workspace_root");
        snap.defaults = parse_effective(json.GetNamedObject(L"default"));
        auto arr = json.GetNamedArray(L"rules");
        for (uint32_t i = 0; i < arr.Size(); ++i) {
            snap.rules.push_back(parse_rule(arr.GetObjectAt(i)));
        }
        if (json.HasKey(L"target") && json.GetNamedValue(L"target").ValueType() == JsonType::Object) {
            auto t = json.GetNamedObject(L"target");
            snap.target.present = true;
            snap.target.requested = json_str(t, L"requested");
            snap.target.relativePath = json_str(t, L"relative_path");
            snap.target.isRoot = json_bool(t, L"is_root", false);
            snap.target.kind = json_str(t, L"kind", L"directory");
            snap.target.existsLocally = json_bool(t, L"exists_locally", false);
            snap.target.effective = parse_effective(t.GetNamedObject(L"effective"));
        }
        return snap;
    } catch (...) {
        return fail_snapshot(L"invalid-receipt");
    }
}

inline int compression_default_index(std::wstring const& c) {
    if (c == L"gzip") return 1;
    if (c == L"zstd") return 2;
    return 0;
}
inline std::wstring compression_default_token(int idx) {
    if (idx == 1) return L"gzip";
    if (idx == 2) return L"zstd";
    return L"off";
}
inline int split_default_index(std::wstring const& s) {
    if (s == L"rclone_simple_json" || s == L"rclone") return 1;
    if (s == L"open_list_folder" || s == L"openlist") return 2;
    return 0;
}
inline std::wstring split_default_token(int idx) {
    if (idx == 1) return L"rclone";
    if (idx == 2) return L"openlist";
    return L"off";
}
inline int compression_rule_index(std::wstring const& c) {
    if (c == L"off" || c == L"raw") return 1;
    if (c == L"gzip") return 2;
    if (c == L"zstd") return 3;
    return 0;
}
inline std::wstring compression_rule_token(int idx) {
    if (idx == 1) return L"off";
    if (idx == 2) return L"gzip";
    if (idx == 3) return L"zstd";
    return L"inherit";
}
inline int tri_bool_index(std::wstring const& v) {
    if (v == L"on" || v == L"true") return 1;
    if (v == L"off" || v == L"false") return 2;
    return 0;
}
inline std::wstring tri_bool_token(int idx) {
    if (idx == 1) return L"on";
    if (idx == 2) return L"off";
    return L"inherit";
}
inline int split_rule_index(std::wstring const& s) {
    if (s == L"off") return 1;
    if (s == L"rclone_simple_json" || s == L"rclone") return 2;
    if (s == L"open_list_folder" || s == L"openlist") return 3;
    return 0;
}
inline std::wstring split_rule_token(int idx) {
    if (idx == 1) return L"off";
    if (idx == 2) return L"rclone";
    if (idx == 3) return L"openlist";
    return L"inherit";
}

inline std::wstring format_byte_size(uint64_t bytes) {
    constexpr uint64_t GiB = 1024ULL * 1024ULL * 1024ULL;
    constexpr uint64_t MiB = 1024ULL * 1024ULL;
    constexpr uint64_t KiB = 1024ULL;
    if (bytes >= GiB && (bytes % GiB) == 0) return std::to_wstring(bytes / GiB) + L" GiB";
    if (bytes >= MiB && (bytes % MiB) == 0) return std::to_wstring(bytes / MiB) + L" MiB";
    if (bytes >= KiB && (bytes % KiB) == 0) return std::to_wstring(bytes / KiB) + L" KiB";
    wchar_t buf[64]{};
    if (bytes >= GiB) {
        swprintf_s(buf, L"%.1f GiB", static_cast<double>(bytes) / static_cast<double>(GiB));
        return buf;
    }
    if (bytes >= MiB) {
        swprintf_s(buf, L"%.1f MiB", static_cast<double>(bytes) / static_cast<double>(MiB));
        return buf;
    }
    return std::to_wstring(bytes) + L" B";
}

inline bool is_split_configured_mode(std::wstring const& mode) {
    return mode == L"rclone_simple_json" || mode == L"rclone" ||
           mode == L"open_list_folder" || mode == L"openlist";
}

inline std::wstring format_split_sizing_summary(uint64_t thresholdBytes, uint64_t partBytes) {
    return tr_text(L"Threshold ≥ ", L"触发阈值 ≥ ") + format_byte_size(thresholdBytes) +
           tr_text(L" · Part size ", L" · 分片大小 ") + format_byte_size(partBytes);
}

inline uint64_t bytes_to_mib_display(uint64_t bytes, uint64_t fallbackMiB) {
    if (bytes < kMiB) return fallbackMiB;
    return bytes / kMiB;
}

inline bool parse_positive_u64_mib(std::wstring const& raw, uint64_t& outMiB) {
    size_t first = raw.find_first_not_of(L" \t\r\n");
    if (first == std::wstring::npos) return false;
    size_t last = raw.find_last_not_of(L" \t\r\n");
    uint64_t acc = 0;
    for (size_t i = first; i <= last; ++i) {
        wchar_t c = raw[i];
        if (c < L'0' || c > L'9') return false;
        uint64_t digit = static_cast<uint64_t>(c - L'0');
        if (acc > (UINT64_MAX - digit) / 10ULL) return false;
        acc = acc * 10ULL + digit;
    }
    if (acc == 0) return false;
    outMiB = acc;
    return true;
}

inline std::wstring read_editable_combo_text(ComboBox const& combo) {
    if (!combo) return L"";
    std::wstring txt = std::wstring(combo.Text());
    if (txt.find_first_not_of(L" \t\r\n") != std::wstring::npos) return txt;
    if (auto item = combo.SelectedItem()) {
        try { return std::wstring(unbox_value<hstring>(item)); } catch (...) {}
    }
    return txt;
}

inline void set_editable_combo_mib(ComboBox const& combo, uint64_t mib) {
    if (!combo) return;
    auto text = std::to_wstring(mib);
    int foundIdx = -1;
    auto items = combo.Items();
    for (uint32_t i = 0; i < items.Size(); ++i) {
        try {
            if (std::wstring(unbox_value<hstring>(items.GetAt(i))) == text) {
                foundIdx = static_cast<int>(i);
                break;
            }
        } catch (...) {}
    }
    combo.SelectedIndex(foundIdx);
    combo.Text(hstring(text));
}

inline ComboBox make_split_part_combobox(wchar_t const* automationId, std::wstring const& headerText) {
    ComboBox combo;
    combo.Header(box_value(hstring(headerText)));
    combo.IsEditable(true);
    combo.MinWidth(0);
    combo.HorizontalAlignment(HorizontalAlignment::Stretch);
    combo.PlaceholderText(L"256");
    Automation::AutomationProperties::SetAutomationId(combo, automationId);
    Automation::AutomationProperties::SetName(combo, hstring(headerText));
    for (wchar_t const* preset : {L"4", L"16", L"32", L"64", L"128", L"256", L"512", L"1024"}) {
        combo.Items().Append(box_value(hstring(preset)));
    }
    set_editable_combo_mib(combo, kDefaultSplitPartBytes / kMiB);
    return combo;
}

inline TextBox make_split_threshold_textbox(wchar_t const* automationId, std::wstring const& headerText) {
    TextBox tb;
    tb.Header(box_value(hstring(headerText)));
    tb.MinWidth(0);
    tb.HorizontalAlignment(HorizontalAlignment::Stretch);
    tb.PlaceholderText(L"1024");
    tb.Text(std::to_wstring(kDefaultSplitThresholdBytes / kMiB));
    Automation::AutomationProperties::SetAutomationId(tb, automationId);
    Automation::AutomationProperties::SetName(tb, hstring(headerText));
    return tb;
}

inline bool validate_split_inputs(
    ComboBox const& partCombo,
    TextBox const& thresholdBox,
    uint64_t& outThresholdBytes,
    uint64_t& outPartBytes,
    std::wstring& outErrCode)
{
    uint64_t partMiB = 0;
    if (!parse_positive_u64_mib(read_editable_combo_text(partCombo), partMiB) ||
        partMiB < kMinSplitPartMiB || partMiB > kMaxSplitPartMiB ||
        (partMiB % kSplitPartGranularityMiB) != 0) {
        outErrCode = L"invalid-split-part-size";
        return false;
    }
    uint64_t thresholdMiB = 0;
    constexpr uint64_t kMaxThresholdMiB = static_cast<uint64_t>(INT64_MAX) / kMiB;
    if (!thresholdBox ||
        !parse_positive_u64_mib(std::wstring(thresholdBox.Text()), thresholdMiB) ||
        thresholdMiB > kMaxThresholdMiB) {
        outErrCode = L"invalid-split-threshold-value";
        return false;
    }
    if (thresholdMiB < partMiB) {
        outErrCode = L"invalid-split-threshold";
        return false;
    }
    outThresholdBytes = thresholdMiB * kMiB;
    outPartBytes = partMiB * kMiB;
    return true;
}

inline std::wstring format_split_label(std::wstring const& mode) {
    if (mode == L"rclone_simple_json" || mode == L"rclone") return L"rclone";
    if (mode == L"open_list_folder" || mode == L"openlist") return L"OpenList";
    if (mode == L"inherit") return tr_text(L"inherit", L"继承");
    return tr_text(L"off", L"关闭");
}
inline int recommended_level(std::wstring_view comp) {
    return comp == L"gzip" ? 6 : 3;
}
inline std::wstring format_comp_label(std::wstring const& comp, int level) {
    if (comp == L"gzip" || comp == L"zstd") {
        std::wstring label = comp == L"gzip" ? L"Gzip" : L"Zstd";
        if (level < 0) return label + tr_text(L" (inherited level)", L"（继承等级）");
        return label + L" " + std::to_wstring(level ? level : recommended_level(comp));
    }
    if (comp == L"inherit") {
        if (level > 0) return tr_text(L"inherit algorithm, level ", L"继承算法，等级 ") + std::to_wstring(level);
        if (level == 0) return tr_text(L"inherit algorithm, default level", L"继承算法，默认等级");
        return tr_text(L"inherit", L"继承");
    }
    return tr_text(L"off (raw)", L"关闭（原始）");
}

struct CompressionParent {
    std::wstring algorithm = L"off";
    int level = 0;
};

// Resolve the saved parent, excluding the exact rule being edited. Algorithm
// and strength can be supplied by different ancestors in any snapshot order.
inline CompressionParent compression_parent(PolicySnapshot const& snapshot, std::wstring path) {
    CompressionParent parent{snapshot.defaults.compression, snapshot.defaults.compressionLevel};
    std::replace(path.begin(), path.end(), L'\\', L'/');
    auto first = path.find_first_not_of(L" \t\r\n/");
    if (first == std::wstring::npos) return parent;
    path = path.substr(first, path.find_last_not_of(L" \t\r\n/") - first + 1);
    size_t algorithmDepth = 0, levelDepth = 0;
    for (auto const& rule : snapshot.rules) {
        auto depth = rule.path.size();
        if (rule.kind != L"directory" || !depth || depth >= path.size() || path[depth] != L'/') continue;
        auto n = static_cast<int>(depth);
        if (CompareStringOrdinal(rule.path.data(), n, path.data(), n, TRUE) != CSTR_EQUAL) continue;
        if (depth > algorithmDepth && rule.compression != L"inherit") {
            parent.algorithm = rule.compression;
            algorithmDepth = depth;
        }
        if (depth > levelDepth && rule.compressionLevel >= 0) {
            parent.level = rule.compressionLevel;
            levelDepth = depth;
        }
    }
    return parent;
}

// The wire distinguishes an inherited level (-1) from the algorithm default
// (0). Keep those sentinels out of the slider's keyboard and tooltip range.
struct CompressionLevelEditor {
    StackPanel body;
    TextBlock caption;
    Slider slider;
    Button recommended;
    Button inherit{nullptr};
    std::wstring algorithm;
    CompressionParent parent;
    int level = 0;
    bool updating = false;

    void set_enabled(bool enabled) {
        slider.IsEnabled(enabled);
        recommended.IsEnabled(enabled);
        if (inherit) inherit.IsEnabled(enabled);
    }

    void set_parent(CompressionParent value) {
        if (parent.algorithm == value.algorithm && parent.level == value.level) return;
        parent = std::move(value);
        if (algorithm == L"inherit" || level < 0) load(algorithm, level);
    }

    void load(std::wstring const& comp, int value) {
        algorithm = comp;
        auto const& effective = comp == L"inherit" ? parent.algorithm : comp;
        int maximum = compression_maximum(effective);
        bool enabled = effective == L"gzip" || effective == L"zstd";
        if (enabled && value > maximum) value = comp == L"inherit" ? -1 : 0;
        level = value;
        body.Visibility(enabled ? Visibility::Visible : Visibility::Collapsed);
        if (!enabled) return;
        auto suggested = recommended_level(effective);
        auto resolved = value < 0 ? parent.level : value;
        auto displayed = resolved > 0 && resolved <= maximum ? resolved : suggested;
        // Maximum can synchronously change Value when switching to Gzip.
        updating = true;
        slider.Maximum(maximum);
        slider.Value(displayed);
        updating = false;
        auto label = format_comp_label(effective, displayed);
        if (value < 0) label += tr_text(L" · inherited level", L" · 继承等级");
        if (displayed >= 20) label += tr_text(L" · Uses more memory", L" · 占用更多内存");
        caption.Text(hstring(label));
        recommended.Content(box_value(hstring(tr_text(L"Default ", L"推荐 ")+std::to_wstring(suggested))));
        Automation::AutomationProperties::SetName(slider, hstring(
            label+tr_text(L", compression level", L"，压缩等级")));
    }
    static std::shared_ptr<CompressionLevelEditor> create(
        ComboBox const& box, wchar_t const* id, bool rule, bool quick = false) {
        auto editor = std::make_shared<CompressionLevelEditor>();
        std::weak_ptr<CompressionLevelEditor> weak = editor;
        auto& e = *editor;
        e.body.Spacing(4);
        e.caption.TextWrapping(TextWrapping::Wrap);
        e.caption.FontSize(13);
        e.caption.LineHeight(20);
        e.body.Children().Append(e.caption);
        e.slider.Minimum(1);
        e.slider.Maximum(compression_maximum(L"gzip"));
        e.slider.StepFrequency(1);
        e.slider.SmallChange(1);
        e.slider.LargeChange(1);
        e.slider.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(e.slider, id);
        e.slider.ValueChanged([weak](auto&&, auto const& args) {
            if (auto live=weak.lock(); live && !live->updating)
                live->load(live->algorithm, static_cast<int>(args.NewValue()+0.5));
        });
        e.body.Children().Append(e.slider);
        StackPanel actions;
        actions.Orientation(Orientation::Horizontal);
        actions.Spacing(8);
        e.recommended.Padding({10,5,10,5});
        e.recommended.Click([weak](auto&&,auto&&) {
            if (auto live=weak.lock()) live->load(live->algorithm,0);
        });
        actions.Children().Append(e.recommended);
        if (rule) {
            e.inherit=Button();
            e.inherit.Padding({10,5,10,5});
            e.inherit.Content(box_value(hstring(tr_text(L"Inherit",L"继承等级"))));
            e.inherit.Click([weak](auto&&,auto&&) {
                if (auto live=weak.lock()) live->load(live->algorithm,-1);
            });
            actions.Children().Append(e.inherit);
        }
        e.body.Children().Append(actions);
        box.SelectionChanged([weak,rule,quick](auto const& sender,auto&&) {
            if (auto live=weak.lock()) {
                int idx=sender.template as<ComboBox>().SelectedIndex();
                if (quick && (idx==2 || idx==3)) idx=5-idx;
                auto token=rule?compression_rule_token(idx):compression_default_token(idx);
                live->load(token,token==L"inherit"?-1:0);
            }
        });
        e.load(rule?L"inherit":L"off",rule?-1:0);
        return editor;
    }
};
inline std::wstring format_tri_label(std::wstring const& v) {
    if (v == L"on") return tr_text(L"on", L"开启");
    if (v == L"off") return tr_text(L"off", L"关闭");
    return tr_text(L"inherit", L"继承");
}

inline std::wstring format_preview_route(std::wstring const& route) {
    if (route == L"provider") return tr_text(L"Storage provider", L"存储服务提供方");
    if (route == L"encrypted_self_hosted" || route == L"self_hosted" || route == L"self-hosted")
        return tr_text(L"Encrypted self-hosted", L"加密缩略图自托管");
    if (route == L"unavailable_missing_key")
        return tr_text(L"Unavailable (encryption key required)", L"暂不可用（缺少加密密钥）");
    if (route == L"local") return tr_text(L"Local", L"本地");
    if (route == L"none" || route == L"off" || route == L"disabled") return tr_text(L"Off", L"关闭");
    return route;
}

inline BackendKind classify_backend(Surface surface, std::wstring const& modeLabel, std::wstring const& executionScope) {
    if (surface == Surface::ManagedLocal || executionScope.find(L"managed_local") != std::wstring::npos)
        return BackendKind::ManagedLocal;
    auto contains_ci = [](std::wstring const& haystack, wchar_t const* needle) {
        if (haystack.empty() || !needle || !*needle) return false;
        std::wstring h = haystack;
        std::wstring n = needle;
        std::transform(h.begin(), h.end(), h.begin(), towlower);
        std::transform(n.begin(), n.end(), n.begin(), towlower);
        return h.find(n) != std::wstring::npos;
    };
    if (contains_ci(modeLabel, L"wps") || contains_ci(modeLabel, L"金山") || contains_ci(executionScope, L"wps"))
        return BackendKind::Wps365;
    if (contains_ci(modeLabel, L"s3") || contains_ci(executionScope, L"s3"))
        return BackendKind::DirectS3;
    return BackendKind::Other;
}

inline std::wstring format_backend_badge(Surface surface, std::wstring const& modeLabel, std::wstring const& executionScope, bool isConnected) {
    std::wstring label = modeLabel;
    if (label.empty()) {
        switch (classify_backend(surface, modeLabel, executionScope)) {
            case BackendKind::ManagedLocal: label = tr_text(L"Managed Local", L"受管理本地仓库"); break;
            case BackendKind::Wps365: label = L"WPS 365"; break;
            case BackendKind::DirectS3: label = L"Direct S3"; break;
            case BackendKind::Other: label = tr_text(L"Workspace", L"当前工作区"); break;
        }
    }
    if (surface == Surface::ManagedLocal) return label;
    return label + L" · " + (isConnected ? tr_text(L"Connected", L"已连接") : tr_text(L"Offline", L"未连接"));
}

inline std::wstring format_execution_scope_message(
    Surface surface,
    std::wstring const& modeLabel,
    std::wstring const& storageConfig,
    std::wstring const& executionScope)
{
    switch (classify_backend(surface, modeLabel, executionScope)) {
        case BackendKind::ManagedLocal:
            return tr_text(
                L"Managed Local repository encryption and compression take effect immediately. Split and preview settings are persisted alongside policy.",
                L"受管理本地仓库加密与压缩实时生效，分块与缩略图策略同步保存。");
        case BackendKind::Wps365:
            if (!storageConfig.empty()) {
                return tr_text(
                    L"Transparent compression, content encryption, and path rules can be changed anytime and apply to subsequent writes while existing files remain readable.",
                    L"透明压缩、内容加密与路径规则可随时调整，对后续写入生效，已有文件保持兼容读取。");
            }
            return tr_text(
                L"Workspace preprocessor policy loaded. Bind a storage configuration to write changes directly on save.",
                L"工作区预处理策略已加载，绑定存储配置后保存将立即写入存储配置。");
        case BackendKind::DirectS3:
            return tr_text(
                L"Bound to Direct S3 small-file packing and large-file split routing; saved rules update workspace preprocessor routing.",
                L"已绑定 Direct S3 打包与分块路由，保存后将同步更新工作区预处理策略。");
        case BackendKind::Other:
        default:
            return tr_text(
                L"Workspace preprocessor policy is saved with live effective pipeline preview and File Explorer status badges.",
                L"工作区预处理策略已保存，可实时预览路径生效规则与资源管理器状态角标。");
    }
}

inline std::wstring format_expected_explorer_glyphs(EffectiveView const& e) {
    std::vector<std::wstring> glyphs;
    if (e.compression == L"gzip") glyphs.push_back(tr_text(L"Compressed (Gzip)", L"已压缩 (Gzip)"));
    else if (e.compression == L"zstd") glyphs.push_back(tr_text(L"Compressed (Zstd)", L"已压缩 (Zstd)"));
    if (e.contentCrypt) glyphs.push_back(tr_text(L"Encrypted (Crypt)", L"已加密 (Crypt)"));
    if (e.pack) glyphs.push_back(tr_text(L"Packed (Data Pack)", L"小文件打包 (Pack)"));
    if (e.splitMode == L"rclone_simple_json" || e.splitMode == L"rclone")
        glyphs.push_back(tr_text(L"Split (rclone)", L"大文件分块 (rclone)"));
    else if (e.splitMode == L"open_list_folder" || e.splitMode == L"openlist")
        glyphs.push_back(tr_text(L"Split (OpenList)", L"大文件分块 (OpenList)"));
    if (e.selfPreview) glyphs.push_back(tr_text(L"Self-Hosted Preview", L"加密缩略图自托管"));
    if (glyphs.empty()) {
        return tr_text(L"No extra preprocessor badges (raw passthrough)", L"无额外预处理角标（原始直传）");
    }
    std::wstring joined;
    for (size_t i = 0; i < glyphs.size(); ++i) {
        if (i) joined += L" · ";
        joined += glyphs[i];
    }
    return joined;
}

inline std::wstring format_defaults_summary(EffectiveView const& e) {
    std::wstring splitDesc = format_split_label(e.splitMode);
    if (is_split_configured_mode(e.splitMode)) {
        splitDesc += L" (" + format_split_sizing_summary(e.splitThresholdBytes, e.splitPartBytes) + L")";
    }
    return tr_text(L"Compression: ", L"默认压缩：") + format_comp_label(e.compression,e.compressionLevel) +
        tr_text(L" · Encryption: ", L" · 内容加密：") + (e.contentCrypt ? tr_text(L"on", L"开启") : tr_text(L"off", L"关闭")) +
        tr_text(L" · Data Pack: ", L" · 小文件打包：") + (e.pack ? tr_text(L"on", L"开启") : tr_text(L"off", L"关闭")) +
        tr_text(L" · Preview: ", L" · 缩略图路由：") + format_preview_route(e.previewRoute) +
        tr_text(L" · Split: ", L" · 大文件分块：") + splitDesc;
}

inline std::wstring format_effective_summary(TargetView const& t) {
    if (!t.present) {
        return tr_text(
            L"Enter a relative path above and select 'Check effective policy' (or press Enter) to preview the resolved pipeline, thumbnail route, and File Explorer badges.",
            L"在上方输入工作区相对路径并点击“检查生效策略”（或按回车），即可查看继承合并后的最终流水线、缩略图路由与资源管理器预期角标。");
    }
    std::wstring subject = t.isRoot
        ? tr_text(L"[Workspace root] ", L"【工作区根目录】")
        : ((t.kind == L"file" ? tr_text(L"[File] ", L"【单文件】") : tr_text(L"[Subfolder] ", L"【子文件夹】")) + t.relativePath + L" — ");
    auto const& e = t.effective;
    std::wstring splitDesc = format_split_label(e.splitMode);
    if (is_split_configured_mode(e.splitMode)) {
        splitDesc += L" (" + format_split_sizing_summary(e.splitThresholdBytes, e.splitPartBytes) + L")";
    }
    return subject +
        tr_text(L"Compression: ", L"压缩：") + format_comp_label(e.compression,e.compressionLevel) +
        tr_text(L" → Encryption: ", L" → 加密：") + (e.contentCrypt ? tr_text(L"on", L"开启") : tr_text(L"off", L"关闭")) +
        tr_text(L" → Pack: ", L" → 打包：") + (e.pack ? tr_text(L"on", L"开启") : tr_text(L"off", L"关闭")) +
        tr_text(L" · Split: ", L" · 分块：") + splitDesc +
        tr_text(L" · Preview: ", L" · 缩略图：") + format_preview_route(e.previewRoute) +
        tr_text(L" · Explorer badges: ", L" · 资源管理器角标：") + format_expected_explorer_glyphs(e);
}

inline std::wstring format_rule_title(RuleItem const& r) {
    std::wstring kindTag = r.kind == L"file" ? tr_text(L"[File] ", L"[文件] ") : tr_text(L"[Folder] ", L"[目录] ");
    return kindTag + r.path;
}

inline std::wstring format_rule_detail(RuleItem const& r) {
    std::wstring splitDesc = format_split_label(r.splitMode);
    if (is_split_configured_mode(r.splitMode)) {
        splitDesc += L" (" + format_split_sizing_summary(r.splitThresholdBytes, r.splitPartBytes) + L")";
    }
    return tr_text(L"Compression: ", L"压缩：") + format_comp_label(r.compression,r.compressionLevel) +
        tr_text(L" · Crypt: ", L" · 加密：") + format_tri_label(r.contentCrypt) +
        tr_text(L" · Pack: ", L" · 打包：") + format_tri_label(r.pack) +
        tr_text(L" · Preview: ", L" · 缩略图：") + format_tri_label(r.selfPreview) +
        tr_text(L" · Split: ", L" · 分块：") + splitDesc;
}

inline std::wstring format_rule_row(RuleItem const& r) {
    return format_rule_title(r) + L"  →  " + format_rule_detail(r);
}

inline std::vector<std::pair<std::wstring, PillTone>> rule_badge_tokens(RuleItem const& r) {
    std::vector<std::pair<std::wstring, PillTone>> out;
    if (r.compression == L"gzip") out.emplace_back(L"Gzip", PillTone::Accent);
    else if (r.compression == L"zstd") out.emplace_back(L"Zstd", PillTone::Accent);
    else if (r.compression == L"off" || r.compression == L"raw")
        out.emplace_back(tr_text(L"Raw", L"关闭压缩"), PillTone::Neutral);

    if (r.contentCrypt == L"on") out.emplace_back(tr_text(L"Crypt", L"加密"), PillTone::Success);
    else if (r.contentCrypt == L"off") out.emplace_back(tr_text(L"Plaintext", L"明文"), PillTone::Neutral);

    if (r.pack == L"on") out.emplace_back(tr_text(L"Pack", L"打包"), PillTone::Accent);
    else if (r.pack == L"off") out.emplace_back(tr_text(L"No pack", L"不打包"), PillTone::Neutral);

    if (r.selfPreview == L"on") out.emplace_back(tr_text(L"Self-Preview", L"自托管缩略图"), PillTone::Success);
    else if (r.selfPreview == L"off") out.emplace_back(tr_text(L"No preview", L"关闭缩略图"), PillTone::Neutral);

    if (r.splitMode == L"rclone_simple_json" || r.splitMode == L"rclone")
        out.emplace_back(L"rclone · " + format_byte_size(r.splitPartBytes), PillTone::Warning);
    else if (r.splitMode == L"open_list_folder" || r.splitMode == L"openlist")
        out.emplace_back(L"OpenList · " + format_byte_size(r.splitPartBytes), PillTone::Warning);
    else if (r.splitMode == L"off")
        out.emplace_back(tr_text(L"No split", L"关闭分块"), PillTone::Neutral);

    if (out.empty()) out.emplace_back(tr_text(L"Inherit", L"继承默认"), PillTone::Neutral);
    return out;
}

// Theme-aware WinUI 3 brush helpers (zero hardcoded Light-only colors).
inline void apply_accent_style(Button const& target) noexcept {
    try {
        if (auto app = Application::Current()) {
            if (auto found = app.Resources().TryLookup(box_value(L"AccentButtonStyle"))) {
                if (auto style = found.try_as<Style>()) {
                    target.Style(style);
                    return;
                }
            }
        }
    } catch (...) {}
}

inline void apply_secondary_foreground(TextBlock const& target) noexcept {
    try {
        if (auto app = Application::Current()) {
            if (auto found = app.Resources().TryLookup(box_value(L"TextFillColorSecondaryBrush"))) {
                if (auto b = found.try_as<Media::Brush>()) {
                    target.Foreground(b);
                    return;
                }
            }
        }
    } catch (...) {}
    target.Opacity(0.74);
}

inline Media::Brush lookup_theme_brush(wchar_t const* resourceKey, Media::Brush fallback) noexcept {
    try {
        if (auto app = Application::Current()) {
            if (auto found = app.Resources().TryLookup(box_value(resourceKey))) {
                if (auto b = found.try_as<Media::Brush>()) return b;
            }
        }
    } catch (...) {}
    return fallback;
}

inline void style_pill(Border const& border, TextBlock const& label, PillTone tone, ElementTheme theme) {
    if (!border || !label) return;
    bool dark = (theme == ElementTheme::Dark);
    switch (tone) {
        case PillTone::Accent:
            border.Background(dark ? brush(96, 205, 255, 34) : brush(0, 103, 192, 22));
            border.BorderBrush(dark ? brush(96, 205, 255, 92) : brush(0, 103, 192, 68));
            label.Foreground(accent_brush(theme));
            break;
        case PillTone::Success:
            border.Background(dark ? brush(112, 225, 158, 32) : brush(20, 122, 62, 22));
            border.BorderBrush(dark ? brush(112, 225, 158, 92) : brush(20, 122, 62, 68));
            label.Foreground(success_brush(theme));
            break;
        case PillTone::Warning:
            border.Background(dark ? brush(255, 205, 128, 32) : brush(148, 82, 0, 22));
            border.BorderBrush(dark ? brush(255, 205, 128, 92) : brush(148, 82, 0, 68));
            label.Foreground(warning_brush(theme));
            break;
        case PillTone::Neutral:
        default:
            border.Background(brush(128, 128, 128, dark ? 34 : 24));
            border.BorderBrush(brush(128, 128, 128, dark ? 72 : 56));
            label.Foreground(subdued_brush(theme));
            break;
    }
}

struct PillRef {
    Border border{nullptr};
    TextBlock label{nullptr};
    PillTone tone = PillTone::Neutral;

    void set(std::wstring const& text, PillTone nextTone, ElementTheme theme) {
        tone = nextTone;
        if (label) label.Text(hstring(text));
        style_pill(border, label, tone, theme);
    }
    void apply_theme(ElementTheme theme) const {
        style_pill(border, label, tone, theme);
    }
};

inline PillRef make_pill(std::wstring const& initialText, PillTone tone, ElementTheme theme, wchar_t const* automationId = nullptr, double fontSize = 11.5) {
    PillRef p;
    p.tone = tone;
    p.label = raw_text(hstring(initialText), fontSize, true);
    p.label.TextWrapping(TextWrapping::NoWrap);
    p.label.TextTrimming(TextTrimming::CharacterEllipsis);
    p.label.MaxLines(1);
    p.border = Border();
    p.border.CornerRadius({10, 10, 10, 10});
    p.border.BorderThickness({1, 1, 1, 1});
    p.border.Padding({9, 3, 9, 3});
    p.border.Child(p.label);
    if (automationId && *automationId) {
        Automation::AutomationProperties::SetAutomationId(p.border, automationId);
        Automation::AutomationProperties::SetName(p.border, hstring(initialText));
    }
    p.apply_theme(theme);
    return p;
}

inline Border make_themed_card(UIElement const& body, wchar_t const* automationId = nullptr) {
    Border b;
    b.CornerRadius({12, 12, 12, 12});
    b.Padding({20, 18, 20, 18});
    b.BorderThickness({1, 1, 1, 1});
    b.BorderBrush(lookup_theme_brush(L"CardStrokeColorDefaultBrush", brush(128, 128, 128, 45)));
    b.Background(lookup_theme_brush(L"CardBackgroundFillColorDefaultBrush", brush(128, 128, 128, 14)));
    b.Child(body);
    if (automationId && *automationId) {
        Automation::AutomationProperties::SetAutomationId(b, automationId);
    }
    return b;
}

inline StackPanel make_card_header(wchar_t const* iconGlyph, std::wstring const& title, ElementTheme theme, std::vector<FontIcon>& themedIcons) {
    StackPanel row;
    row.Orientation(Orientation::Horizontal);
    row.Spacing(10);
    auto ic = glyph(iconGlyph, 18);
    ic.VerticalAlignment(VerticalAlignment::Center);
    ic.Foreground(accent_brush(theme));
    themedIcons.push_back(ic);
    auto heading = raw_text(hstring(title), 16, true);
    heading.VerticalAlignment(VerticalAlignment::Center);
    row.Children().Append(ic);
    row.Children().Append(heading);
    return row;
}

inline StackPanel make_toggle_tile(
    ToggleSwitch& outToggle,
    std::wstring const& title,
    std::wstring const& subtitle,
    wchar_t const* automationId)
{
    StackPanel tile;
    tile.Spacing(2);
    tile.HorizontalAlignment(HorizontalAlignment::Stretch);

    outToggle = ToggleSwitch();
    outToggle.MinWidth(0);
    outToggle.HorizontalAlignment(HorizontalAlignment::Stretch);
    auto hdr = raw_text(hstring(title), 13.5, true);
    hdr.TextWrapping(TextWrapping::Wrap);
    outToggle.Header(hdr);
    outToggle.OnContent(box_value(hstring(tr_text(L"On", L"开启"))));
    outToggle.OffContent(box_value(hstring(tr_text(L"Off", L"关闭"))));
    Automation::AutomationProperties::SetAutomationId(outToggle, automationId);
    Automation::AutomationProperties::SetName(outToggle, hstring(title));
    tile.Children().Append(outToggle);

    auto cap = raw_text(hstring(subtitle), 12);
    cap.TextWrapping(TextWrapping::Wrap);
    apply_secondary_foreground(cap);
    tile.Children().Append(cap);
    return tile;
}

#include "processor_key_ui.h"
#include "processor_history_panel.h"

struct EditorState : std::enable_shared_from_this<EditorState> {
    bool embedded = false;
    Surface surface = Surface::OrdinaryWorkspace;
    fs::path workspace;
    fs::path stateDir;
    std::wstring storageConfig,ownerProfileId;
    std::wstring modeLabel;
    bool isConnected = false;
    std::wstring master;
    HWND ownerHwnd = nullptr;
    std::function<void()> onSavedCallback;
    std::function<void()> onOpenWorkspacesCallback;
    std::function<void()> onOpenSetupWizardCallback;

    bool busy = false;
    bool mutating = false;
    bool closed = false;
    bool qualifiedSnapshot = false;
    bool suppressRuleSelection = false;
    bool lastDefaultPack = false;
    bool pendingRefresh = false;
    std::wstring pendingTarget;
    uint64_t requestEpoch = 0;
    uint64_t policyRevision = 0;
    uint64_t splitRevision = 0;
    std::vector<RuleItem> currentRules;
    PolicySnapshot lastSnapshot;

    FrameworkElement themeRoot{nullptr};
    ContentDialog dialog{nullptr};
    Border emptyStateCard{nullptr};
    StackPanel configuredHost{nullptr};

    // Header & status card controls
    PillRef backendBadge;
    PillRef revisionPill;
    PillRef keyReadinessPill;
    PillRef rulesCountPill;
    InfoBar scopeBar{nullptr};
    TextBlock scopeText{nullptr};
    ProgressBar progress{nullptr};
    InfoBar statusBar{nullptr};
    Button refreshBtn{nullptr};
    TextBlock surfaceSummary{nullptr};
    TextBlock statusText{nullptr};
    TextBlock readonlyDefaultsSummary{nullptr};

    // Card 1: Workspace default preprocessors
    ComboBox defaultCompression{nullptr};
    std::shared_ptr<CompressionLevelEditor> defaultLevel;
    ToggleSwitch defaultCrypt{nullptr};
    std::shared_ptr<ContentKeyPanel> keyPanel;
    bool focusKeyPending = false;
    bool loadingCrypt = false;
    ToggleSwitch defaultPack{nullptr};
    ToggleSwitch defaultPreview{nullptr};
    ComboBox defaultSplit{nullptr};
    CheckBox splitChecksumEnabled{nullptr};ComboBox splitChecksumRclone{nullptr};
    Button splitChecksumRefresh{nullptr},splitChecksumSave{nullptr};TextBlock splitChecksumStatus{nullptr};
    split_checksum_owner_ui::Observation splitChecksumObserved;
    Button initialRouteEnable{nullptr};TextBlock initialRouteStatus{nullptr};
    uint64_t initialRouteReviewGeneration=0;
    // Do not permit a second confirmation after unknown/proven dispatch in
    // this editor. Reopen and inspect the exact owner's receipt.
    std::optional<owner_qualification_ui::Binding> initialRouteAttemptScope;
    bool initialRouteApplied=false;
    Grid defaultSplitSizingRow{nullptr};
    ComboBox defaultSplitPartMib{nullptr};
    TextBox defaultSplitThresholdMib{nullptr};
    TextBlock defaultSplitDetail{nullptr};
    TextBlock extraScopeHint{nullptr};
    Button saveDefaultBtn{nullptr};
    std::shared_ptr<HistoryProcessorPanel> historyPanel;
    owner_qualification_ui::Binding historyQualificationBinding,historySeedBinding,historyRetentionBinding;
    std::optional<owner_qualification_ui::Receipt> historyQualificationReceipt;

    // Card 2: Per-folder & per-file rules
    ComboBox ruleKind{nullptr};
    TextBox rulePath{nullptr};
    Button browseFolderBtn{nullptr};
    Button browseFileBtn{nullptr};
    ComboBox ruleCompression{nullptr};
    std::shared_ptr<CompressionLevelEditor> ruleLevel;
    ComboBox ruleCrypt{nullptr};
    ComboBox rulePack{nullptr};
    ComboBox rulePreview{nullptr};
    TextBlock ruleExtraScopeHint{nullptr};
    Button saveRuleBtn{nullptr};
    Button resetRuleBtn{nullptr};
    Button reconcileRuleBtn{nullptr};
    TextBlock emptyRulesHint{nullptr};
    ListView ruleList{nullptr};
    Button removeSelectedBtn{nullptr};

    // Card 3: Live effective pipeline preview
    TextBox previewPathInput{nullptr};
    Button previewTargetBtn{nullptr};
    Border previewBox{nullptr};
    TextBlock previewSubject{nullptr};
    StackPanel previewPipelineRow{nullptr};
    TextBlock previewRouteText{nullptr};
    TextBlock previewGlyphsText{nullptr};
    TextBlock resolvedSummary{nullptr};

    // Themed accents refreshed on ActualThemeChanged
    std::vector<FontIcon> accentIcons;

    ElementTheme current_theme() const noexcept {
        try {
            if (themeRoot) return themeRoot.ActualTheme();
        } catch (...) {}
        return ElementTheme::Default;
    }

    bool is_configured() const noexcept {
        return !workspace.empty() && !stateDir.empty();
    }

    void clear_controls() noexcept {
        // A coroutine owns the old panel until its IPC returns. Resetting
        // the UI pointer alone would leave its detached owner job running.
        if(historyPanel){try{historyPanel->close();}catch(...){}}
        historyPanel.reset();historyQualificationBinding={};historySeedBinding={};historyRetentionBinding={};historyQualificationReceipt.reset();
        themeRoot = nullptr;
        dialog = nullptr;
        emptyStateCard = nullptr;
        configuredHost = nullptr;
        backendBadge = {};
        revisionPill = {};
        keyReadinessPill = {};
        rulesCountPill = {};
        scopeBar = nullptr;
        scopeText = nullptr;
        progress = nullptr;
        statusBar = nullptr;
        refreshBtn = nullptr;
        surfaceSummary = nullptr;
        statusText = nullptr;
        readonlyDefaultsSummary = nullptr;
        defaultCompression = nullptr;
        defaultLevel.reset();
        defaultCrypt = nullptr;
        if (keyPanel) keyPanel->clear_inputs();
        keyPanel.reset();
        defaultPack = nullptr;
        defaultPreview = nullptr;
        defaultSplit = nullptr;
        splitChecksumEnabled=nullptr;splitChecksumRclone=nullptr;splitChecksumRefresh=nullptr;splitChecksumSave=nullptr;splitChecksumStatus=nullptr;splitChecksumObserved={};
        ++initialRouteReviewGeneration;initialRouteEnable=nullptr;initialRouteStatus=nullptr;
        defaultSplitSizingRow = nullptr;
        defaultSplitPartMib = nullptr;
        defaultSplitThresholdMib = nullptr;
        defaultSplitDetail = nullptr;
        extraScopeHint = nullptr;
        saveDefaultBtn = nullptr;
        ruleKind = nullptr;
        rulePath = nullptr;
        browseFolderBtn = nullptr;
        browseFileBtn = nullptr;
        ruleCompression = nullptr;
        ruleLevel.reset();
        ruleCrypt = nullptr;
        rulePack = nullptr;
        rulePreview = nullptr;
        ruleExtraScopeHint = nullptr;
        saveRuleBtn = nullptr;
        resetRuleBtn = nullptr;
        reconcileRuleBtn = nullptr;
        emptyRulesHint = nullptr;
        ruleList = nullptr;
        removeSelectedBtn = nullptr;
        previewPathInput = nullptr;
        previewTargetBtn = nullptr;
        previewBox = nullptr;
        previewSubject = nullptr;
        previewPipelineRow = nullptr;
        previewRouteText = nullptr;
        previewGlyphsText = nullptr;
        resolvedSummary = nullptr;
        accentIcons.clear();
        onSavedCallback = nullptr;
        onOpenWorkspacesCallback = nullptr;
        onOpenSetupWizardCallback = nullptr;
    }

    void wipe_master() noexcept {
        if (!master.empty()) {
            SecureZeroMemory(master.data(), master.size() * sizeof(wchar_t));
            master.clear();
        }
    }
    ~EditorState() { wipe_master(); }

    void refresh_theme(ElementTheme theme) {
        if (closed) return;
        backendBadge.apply_theme(theme);
        revisionPill.apply_theme(theme);
        keyReadinessPill.apply_theme(theme);
        rulesCountPill.apply_theme(theme);
        auto accent = accent_brush(theme);
        for (auto const& ic : accentIcons) {
            if (ic) ic.Foreground(accent);
        }
        if (previewBox) {
            bool dark = (theme == ElementTheme::Dark);
            previewBox.Background(lookup_theme_brush(L"SubtleFillColorSecondaryBrush", brush(128, 128, 128, dark ? 24 : 16)));
            previewBox.BorderBrush(lookup_theme_brush(L"CardStrokeColorDefaultBrush", brush(128, 128, 128, dark ? 64 : 44)));
        }
        if (removeSelectedBtn) {
            removeSelectedBtn.Foreground(critical_brush(theme));
            removeSelectedBtn.BorderBrush(danger_border_brush(theme));
        }
        if (lastSnapshot.success) {
            render_rule_list(lastSnapshot.rules);
            render_target_preview(lastSnapshot.target);
        }
    }

    void update_configured_visibility() {
        bool configured = is_configured();
        if (emptyStateCard) emptyStateCard.Visibility(configured ? Visibility::Collapsed : Visibility::Visible);
        if (configuredHost) configuredHost.Visibility(configured ? Visibility::Visible : Visibility::Collapsed);
    }

    enum class HeaderLoadState { Loading, Loaded, Failed };

    void update_surface_summary_root(std::wstring const& rootPath) {
        if (!surfaceSummary) return;
        auto clean = strip_verbatim_prefix(rootPath);
        if (clean.empty()) {
            surfaceSummary.Text(hstring(tr_text(L"Workspace root unavailable", L"工作区根目录不可用")));
            return;
        }
        auto rootLabel = tr_text(L"Workspace root: ", L"工作区根目录：") + clean;
        surfaceSummary.Text(hstring(rootLabel));
        ToolTipService::SetToolTip(surfaceSummary, box_value(hstring(clean)));
    }

    void update_header_badges(PolicySnapshot const* snap = nullptr, HeaderLoadState loadState = HeaderLoadState::Loading) {
        auto theme = current_theme();
        std::wstring execScope = snap ? snap->executionScope : std::wstring{};
        auto badgeText = format_backend_badge(surface, modeLabel, execScope, isConnected);
        auto bKind = classify_backend(surface, modeLabel, execScope);
        PillTone badgeTone = (bKind == BackendKind::ManagedLocal || isConnected) ? PillTone::Accent : PillTone::Neutral;
        backendBadge.set(badgeText, badgeTone, theme);
        if (backendBadge.border) {
            Automation::AutomationProperties::SetName(backendBadge.border, hstring(badgeText));
        }

        if (scopeText) {
            auto description = format_execution_scope_message(surface, modeLabel, storageConfig, execScope);
            if (snap && snap->formatLimitReason == L"wps-format-bound")
                description = snap->compressionLevelEditable
                    ? tr_text(L"The storage format is fixed. You can change the level of existing compression for future writes.",
                              L"存储格式已固定。可以调整已有压缩算法的等级，供后续写入使用。")
                    : tr_text(L"The storage format is fixed. This workspace has no adjustable compression level.",
                              L"存储格式已固定。此工作区没有可调整的压缩等级。");
            else if (snap && snap->formatLimitReason == L"wps-original-recovery")
                description = tr_text(L"Original file recovery requires unmodified file contents. Compression and encryption are unavailable.",
                                      L"原始文件恢复需要保持文件内容不变，无法开启压缩和加密。");
            else if (snap && snap->formatLimitReason == L"configuration-only")
                description = tr_text(L"This storage supports policy preview only. Changes are unavailable.",
                                      L"此存储仅支持预览策略，无法更改设置。");
            scopeText.Text(hstring(description));
        }
        if (scopeBar) {
            scopeBar.Severity(InfoBarSeverity::Informational);
            scopeBar.IsOpen(loadState != HeaderLoadState::Failed);
        }

        if (snap && snap->success) {
            std::wstring revStr = tr_text(L"Policy v", L"策略 v") + std::to_wstring(snap->policyRevision) +
                                  tr_text(L" · Split v", L" · 分块 v") + std::to_wstring(snap->splitRevision);
            revisionPill.set(revStr, PillTone::Neutral, theme);
            if (revisionPill.border) {
                Automation::AutomationProperties::SetName(revisionPill.border, hstring(revStr));
            }

            if (snap->keyReady) {
                auto keyStr = tr_text(L"Key ready", L"密钥就绪");
                keyReadinessPill.set(keyStr, PillTone::Success, theme);
                if (keyReadinessPill.border) Automation::AutomationProperties::SetName(keyReadinessPill.border, hstring(keyStr));
            } else if (surface == Surface::OrdinaryWorkspace && !storageConfig.empty()) {
                auto keyStr = tr_text(L"Storage-bound", L"已绑定存储配置");
                keyReadinessPill.set(keyStr, PillTone::Success, theme);
                if (keyReadinessPill.border) Automation::AutomationProperties::SetName(keyReadinessPill.border, hstring(keyStr));
            } else if (surface == Surface::OrdinaryWorkspace) {
                auto keyStr = tr_text(L"Policy rules active", L"规则预览就绪");
                keyReadinessPill.set(keyStr, PillTone::Neutral, theme);
                if (keyReadinessPill.border) Automation::AutomationProperties::SetName(keyReadinessPill.border, hstring(keyStr));
            } else {
                auto keyStr = tr_text(L"Key unavailable", L"密钥未就绪");
                keyReadinessPill.set(keyStr, PillTone::Warning, theme);
                if (keyReadinessPill.border) Automation::AutomationProperties::SetName(keyReadinessPill.border, hstring(keyStr));
            }
        } else if (loadState == HeaderLoadState::Failed) {
            revisionPill.set(tr_text(L"Policy v—", L"策略 v—"), PillTone::Neutral, theme);
            auto failStr = tr_text(L"Load failed", L"读取失败");
            keyReadinessPill.set(failStr, PillTone::Warning, theme);
            if (keyReadinessPill.border) Automation::AutomationProperties::SetName(keyReadinessPill.border, hstring(failStr));
        } else {
            revisionPill.set(tr_text(L"Policy v—", L"策略 v—"), PillTone::Neutral, theme);
            auto checkStr = tr_text(L"Checking…", L"检查中…");
            keyReadinessPill.set(checkStr, PillTone::Neutral, theme);
            if (keyReadinessPill.border) Automation::AutomationProperties::SetName(keyReadinessPill.border, hstring(checkStr));
        }
    }

    void set_status(std::wstring const& msg, InfoBarSeverity severity = InfoBarSeverity::Informational) {
        if (statusText) statusText.Text(hstring(msg));
        if (statusBar) {
            statusBar.Severity(severity);
            statusBar.IsOpen(!msg.empty());
        }
    }

    void set_busy(bool value) {
        busy = value;
        if(historyPanel){
            historyPanel->editorBusy=value;
            if(value)historyPanel->cancel_ordinary_request();
            historyPanel->sync_ordinary_access();
        }
        if (!value) mutating = false;
        if (progress) progress.Visibility(value ? Visibility::Visible : Visibility::Collapsed);
        bool configured = is_configured();
        if (refreshBtn) refreshBtn.IsEnabled(!value && configured);
        for (auto const& btn : {browseFolderBtn, browseFileBtn, previewTargetBtn}) {
            if (btn) btn.IsEnabled(!value && configured);
        }
        bool canMutate = !value && configured && qualifiedSnapshot;
        bool canFormat = canMutate && lastSnapshot.formatEditable;
        bool canLevel = canMutate && lastSnapshot.compressionLevelEditable;
        bool limitedTransformScope = lastSnapshot.executionScope == L"wps_storage_transforms" ||
                                     lastSnapshot.executionScope == L"storage_transforms";
        bool supportsExtra = canFormat && !limitedTransformScope;
        auto extraHintText = tr_text(
            L"Compression and Content encryption can be changed at any time on this backend. Large-file split (V2), Small-file data pack, and Self-hosted encrypted preview require multi-object catalog sync and are currently active only on Direct S3 managed routes and Managed Local repositories.",
            L"当前存储后端已支持随时修改「压缩」与「内容加密」。「大文件分块 (V2)」「小文件打包」「加密缩略图自托管」属于多对象目录结构变换，目前仅在 Direct S3 托管路由与受管理本地仓库中生效，因此此处暂不可开启。");
        auto extraVis = limitedTransformScope ? Visibility::Visible : Visibility::Collapsed;
        if (extraScopeHint) extraScopeHint.Visibility(extraVis);
        if (ruleExtraScopeHint) ruleExtraScopeHint.Visibility(extraVis);
        for (auto const& ctrl : {
                 defaultSplit.as<DependencyObject>(),
                 defaultPack.as<DependencyObject>(),
                 defaultPreview.as<DependencyObject>(),
                 rulePack.as<DependencyObject>(),
                 rulePreview.as<DependencyObject>()}) {
            if (!ctrl) continue;
            if (limitedTransformScope) {
                ToolTipService::SetToolTip(ctrl, box_value(hstring(extraHintText)));
            } else {
                ToolTipService::SetToolTip(ctrl, nullptr);
            }
        }
        if (saveDefaultBtn) saveDefaultBtn.IsEnabled(canFormat || (canLevel &&
            (lastSnapshot.defaults.compression == L"gzip" || lastSnapshot.defaults.compression == L"zstd")));
        if (saveRuleBtn) saveRuleBtn.IsEnabled(canFormat || canLevel);
        if (resetRuleBtn) resetRuleBtn.IsEnabled(canFormat);
        if (reconcileRuleBtn) reconcileRuleBtn.IsEnabled(!value && configured);
        if (removeSelectedBtn) removeSelectedBtn.IsEnabled(canFormat && ruleList && ruleList.SelectedIndex() >= 0);
        if (defaultCompression) defaultCompression.IsEnabled(canMutate && lastSnapshot.formatEditable);
        if (defaultLevel) defaultLevel->set_enabled(canMutate && lastSnapshot.compressionLevelEditable);
        if (defaultCrypt) defaultCrypt.IsEnabled(canMutate && lastSnapshot.formatEditable);
        if (keyPanel) keyPanel->set_enabled(!value && configured);
        if (!value && configured && focusKeyPending && !pendingRefresh) focus_content_key();
        if (defaultPack) defaultPack.IsEnabled(supportsExtra);
        if (defaultPreview) defaultPreview.IsEnabled(supportsExtra);
        if (defaultSplit) defaultSplit.IsEnabled(supportsExtra);
        update_checksum_owner_controls();
        update_initial_route_controls();
        if (defaultSplitPartMib) defaultSplitPartMib.IsEnabled(supportsExtra);
        if (defaultSplitThresholdMib) defaultSplitThresholdMib.IsEnabled(supportsExtra);
        if (ruleKind) ruleKind.IsEnabled(!value && configured);
        if (rulePath) rulePath.IsEnabled(!value && configured);
        if (previewPathInput) previewPathInput.IsEnabled(!value && configured);
        if (ruleCompression) ruleCompression.IsEnabled(canMutate && lastSnapshot.formatEditable && !rule_compression_skipped());
        if (ruleLevel) ruleLevel->set_enabled(canMutate && lastSnapshot.compressionLevelEditable && !rule_compression_skipped());
        if (ruleCrypt) ruleCrypt.IsEnabled(canMutate && lastSnapshot.formatEditable);
        if (rulePack) rulePack.IsEnabled(supportsExtra);
        if (rulePreview) rulePreview.IsEnabled(supportsExtra);
        if (ruleList) ruleList.IsEnabled(!value && configured);
    }

    owner_qualification_ui::Binding checksum_owner_binding()const{
        if(surface!=Surface::OrdinaryWorkspace||!qualifiedSnapshot||!lastSnapshot.success||!lastSnapshot.controlGenerationObserved||!isConnected)return {};
        return {workspace.wstring(),stateDir.wstring(),storageConfig,{lastSnapshot.controlGeneration,lastSnapshot.policyRevision,lastSnapshot.splitRevision},true};
    }
    void update_checksum_owner_controls(){
        if(!splitChecksumEnabled||!splitChecksumRclone||!splitChecksumRefresh||!splitChecksumSave)return;
        auto scope=checksum_owner_binding();
        bool eligible=!busy&&owner_qualification_ui::valid_scope(scope);
        bool editable=eligible&&splitChecksumObserved.confirmed&&splitChecksumObserved.editable&&splitChecksumObserved.binding==scope;
        splitChecksumEnabled.IsEnabled(editable);
        bool checked=splitChecksumEnabled.IsChecked()&&splitChecksumEnabled.IsChecked().Value();
        splitChecksumRclone.IsEnabled(editable&&checked);
        splitChecksumRefresh.IsEnabled(eligible);
        auto wanted=split_checksum_owner_ui::draft(checked,splitChecksumRclone.SelectedIndex());
        splitChecksumSave.IsEnabled(editable&&wanted&&wanted!=splitChecksumObserved.value);
    }
    void show_checksum_owner_observation(split_checksum_owner_ui::Observation const& actual){
        splitChecksumObserved=actual;
        if(!splitChecksumEnabled||!splitChecksumStatus)return;
        splitChecksumEnabled.IsChecked(bool(actual.value&&*actual.value!=L"off"));
        splitChecksumRclone.SelectedIndex(actual.value&&*actual.value==L"rclone_sha1_open_list_sha256"?1:0);
        auto note=!actual.confirmed?tr_text(L"Checksum preference not verified; editing held.",L"尚未核验兼容校验偏好，暂不可编辑。"):
            !actual.value?tr_text(L"No committed split preference observed; editing held.",L"未读取到已提交分块偏好，暂不可编辑。"):
            actual.preferenceOnly?tr_text(L"Saved future format preference; does not enable split processing.",L"已保存未来格式偏好，不代表已启用分块。"):
            tr_text(L"Owner-qualified format preference; no claim that split is enabled.",L"Owner 已核验格式偏好，不代表分块已启用。");
        if(actual.confirmed&&!actual.editable)note+=tr_text(L" Editing held by the owner.",L" Owner 未允许编辑。");
        splitChecksumStatus.Text(hstring(note));update_checksum_owner_controls();
    }
    winrt::fire_and_forget checksum_owner_command(bool save){
        using namespace split_checksum_owner_ui;
        auto self=shared_from_this();winrt::apartment_context uiThread;
        if(closed||busy)co_return;
        auto scope=checksum_owner_binding();if(!valid_scope(scope))co_return;
        auto old=splitChecksumObserved;std::optional<std::wstring> wanted;
        if(save){
            if(!old.confirmed||!old.editable||old.binding!=scope||!splitChecksumSave.IsEnabled())co_return;
            wanted=draft(splitChecksumEnabled.IsChecked()&&splitChecksumEnabled.IsChecked().Value(),splitChecksumRclone.SelectedIndex());
            if(!wanted||wanted==old.value)co_return;
        }
        auto epoch=requestEpoch;set_busy(true);mutating=save;
        if(save&&historyPanel&&historyPanel->ordinaryPage)historyPanel->ordinaryPage->bind({});
        Observation receipt;bool dispatched=false;
        co_await winrt::resume_background();
        try{
            auto payload=request(scope,wanted);std::string response;std::wstring error;dispatched=true;
            if(desktop_ipc::processor_policy_json(to_string(payload.Stringify()),response,error,60000)&&!response.empty()){
                auto reply=J::Parse(to_hstring(response));
                receipt=save?applied(reply,old,*wanted):decode(reply,scope);
            }
        }catch(...){}
        co_await uiThread;
        if(closed)co_return;
        if(requestEpoch!=epoch){set_busy(false);co_return;}
        if(checksum_owner_binding()!=scope){show_checksum_owner_observation({});set_busy(false);co_return;}
        if(save){
            // No second hash/CLI/fallback or silent retry. The policy-wide
            // ordinary editor's prior revision is now stale even if unknown.
            qualifiedSnapshot=false;
            historyQualificationBinding={};historySeedBinding={};historyRetentionBinding={};historyQualificationReceipt.reset();
            if(historyPanel){historyPanel->qualificationAvailable=false;historyPanel->seedAvailable=false;historyPanel->retentionAvailable=false;historyPanel->refresh();}
            if(receipt.confirmed){
                show_checksum_owner_observation(receipt);
                set_status(tr_text(L"Checksum preference saved and read back. Refresh policy before further edits.",L"兼容校验偏好已保存并实际回读。继续编辑前请刷新策略。"),InfoBarSeverity::Success);
            }else{
                show_checksum_owner_observation({});
                set_status(dispatched?tr_text(L"Checksum preference result unknown or held. Refresh policy; do not retry blindly.",L"兼容偏好结果未知或暂缓。请刷新策略，不要盲目重试。"):tr_text(L"Checksum request held.",L"兼容偏好请求暂缓。"),InfoBarSeverity::Warning);
            }
        }else{
            show_checksum_owner_observation(receipt);
            if(!receipt.confirmed)set_status(tr_text(L"Checksum preference not verified; refresh policy.",L"兼容偏好未核验，请刷新策略。"),InfoBarSeverity::Warning);
        }
        set_busy(false);
    }
    bool initial_route_surface() const{
        // Live OP11 only, never shell/dialog/offline activation or Restic.
        return embedded&&surface==Surface::OrdinaryWorkspace&&modeLabel==ui::tr(L"Standard storage (one-way)");
    }
    owner_qualification_ui::Binding initial_route_binding() const{
        if(!initial_route_surface()||!isConnected||workspace.empty()||stateDir.empty()||storageConfig.empty())return {};
        return {workspace.wstring(),stateDir.wstring(),storageConfig,{},true};
    }
    void update_initial_route_controls(){
        if(!initialRouteEnable||!initialRouteStatus)return;
        auto scope=initial_route_binding();
        const bool showing=initial_route_surface(),attempted=initialRouteAttemptScope&&*initialRouteAttemptScope==scope;
        initialRouteEnable.Visibility(showing?Visibility::Visible:Visibility::Collapsed);
        initialRouteStatus.Visibility(showing?Visibility::Visible:Visibility::Collapsed);
        initialRouteEnable.IsEnabled(showing&&!busy&&initial_route_owner_ui::bound(scope)&&!attempted&&!(historyPanel&&historyPanel->busy));
        initialRouteStatus.Text(hstring(attempted?
            (initialRouteApplied?tr_text(L"Activation confirmed by the live owner. Refresh policy before editing.",L"实时 Owner 已确认启用，继续编辑前请刷新策略。"):
            tr_text(L"Activation was dispatched. Reopen and inspect the actual owner; do not retry an uncertain result.",L"已派发启用操作。请重新打开并核验真实 Owner；结果不确定时不要重试。")):
            tr_text(L"Only an unused original S3 workspace with an existing workspace key may activate Pack/Split. The owner checks eligibility; no file encryption is enabled automatically.",L"仅有现有工作区密钥、从未使用的 S3 原始工作区可启用打包/分块，由 Owner 核验资格，不会自动开启文件加密。")));
    }
    winrt::fire_and_forget initial_route_command(){
        auto self=shared_from_this();
        if(closed||busy||!initialRouteEnable||!initialRouteEnable.IsEnabled()||(historyPanel&&historyPanel->busy))co_return;
        const auto scope=initial_route_binding();if(!initial_route_owner_ui::bound(scope)||(initialRouteAttemptScope&&*initialRouteAttemptScope==scope))co_return;
        const auto epoch=requestEpoch,review=++initialRouteReviewGeneration;
        auto owner=themeRoot;
        auto current=[self,scope,epoch,review,owner]{
            return !self->closed&&self->requestEpoch==epoch&&self->initialRouteReviewGeneration==review&&
                self->themeRoot==owner&&owner&&owner.XamlRoot()&&owner.Visibility()==Visibility::Visible&&
                self->ownerHwnd&&IsWindowVisible(self->ownerHwnd)&&self->initial_route_binding()==scope;
        };
        if(!current())co_return;
        set_busy(true);
        int32_t result=initial_route_owner_ui::Held;
        try{
            result=co_await initial_route_owner_ui::activate(scope,owner,current,[self,scope]{
                // From the single confirmed dispatch onward, stale policy and
                // history permissions cannot be reused. Do not reconnect or
                // resubmit behind the user's back.
                self->initialRouteAttemptScope=scope;self->initialRouteApplied=false;self->mutating=true;self->qualifiedSnapshot=false;
                self->historyQualificationBinding={};self->historySeedBinding={};self->historyRetentionBinding={};self->historyQualificationReceipt.reset();
                if(self->historyPanel){self->historyPanel->qualificationAvailable=false;self->historyPanel->seedAvailable=false;self->historyPanel->retentionAvailable=false;self->historyPanel->load({}, {},false);}
                self->show_checksum_owner_observation({});
            });
        }catch(...){result=initialRouteAttemptScope&&*initialRouteAttemptScope==scope?initial_route_owner_ui::Unknown:initial_route_owner_ui::Held;}
        if(closed)co_return;
        const bool sameWorkspace=requestEpoch==epoch&&initial_route_binding()==scope;
        if(initialRouteAttemptScope&&*initialRouteAttemptScope==scope&&result==initial_route_owner_ui::Applied)initialRouteApplied=true;
        set_busy(false);
        if(sameWorkspace){
            if(result==initial_route_owner_ui::Applied)set_status(tr_text(L"Initial layout activated and confirmed by the live owner. Refresh the policy before editing.",L"初始布局已启用且实时 Owner 已确认，继续编辑前请刷新策略。"),InfoBarSeverity::Success);
            else if(result==initial_route_owner_ui::Unknown)set_status(tr_text(L"Activation result unknown or held after confirmation. Reopen and inspect the actual owner; do not retry.",L"确认后启用结果未知或暂缓。请重新打开并核验真实 Owner，不要重试。"),InfoBarSeverity::Warning);
            else if(result==initial_route_owner_ui::Held)set_status(tr_text(L"Initial layout eligibility or preview not verified. Existing key, unused workspace and live owner are required. Nothing was confirmed.",L"未核验初始布局资格或预览。需要现有密钥、未使用工作区和实时 Owner；未执行确认。"),InfoBarSeverity::Warning);
            else if(result==initial_route_owner_ui::InvalidSelection)set_status(tr_text(L"Select packing or a valid split layout.",L"请选择打包或有效分块布局。"),InfoBarSeverity::Warning);
        }
        if(pendingRefresh&&is_configured()){
            pendingRefresh=false;auto target=std::exchange(pendingTarget,std::wstring{});
            if(!sameWorkspace||!initialRouteAttemptScope||*initialRouteAttemptScope!=scope){
                CliRequest req;req.target=std::move(target);bool hasTarget=!req.target.empty();
                execute_async(std::move(req),hasTarget,tr_text(L"Policy refreshed.",L"已刷新策略。"));
            }
        }
    }
    void update_default_split_detail_from_inputs() {
        if (!defaultSplitDetail) return;
        uint64_t thresh = 0, part = 0;
        std::wstring err;
        if (defaultSplitPartMib && defaultSplitThresholdMib &&
            validate_split_inputs(defaultSplitPartMib, defaultSplitThresholdMib, thresh, part, err)) {
            defaultSplitDetail.Text(hstring(format_split_sizing_summary(thresh, part)));
        } else if (lastSnapshot.success) {
            defaultSplitDetail.Text(hstring(format_split_sizing_summary(
                lastSnapshot.defaults.splitThresholdBytes, lastSnapshot.defaults.splitPartBytes)));
        }
    }

    void update_split_sizing_visibility() {
        bool showDef = defaultSplit && defaultSplit.SelectedIndex() >= 1;
        if (defaultSplitSizingRow)
            defaultSplitSizingRow.Visibility(showDef ? Visibility::Visible : Visibility::Collapsed);
        if (defaultSplitDetail) {
            defaultSplitDetail.Visibility(showDef ? Visibility::Visible : Visibility::Collapsed);
            if (showDef) update_default_split_detail_from_inputs();
        }
    }

    void load_rule_into_form(RuleItem const& item) {
        if (ruleKind) ruleKind.SelectedIndex(item.kind == L"file" ? 1 : 0);
        if (rulePath) rulePath.Text(hstring(item.path));
        load_rule_options(item);
    }

    bool rule_compression_skipped() const {
        if (!ruleKind || !rulePath) return false;
        return ruleKind.SelectedIndex() == 1 && ::cloudsync::is_high_entropy_file_path(std::wstring(rulePath.Text()));
    }

    void update_rule_compression_availability() {
        const bool canMutate = !busy && qualifiedSnapshot;
        const bool skipped = rule_compression_skipped();
        if (ruleCompression) ruleCompression.IsEnabled(canMutate && lastSnapshot.formatEditable && !skipped);
        if (ruleLevel) ruleLevel->set_enabled(canMutate && lastSnapshot.compressionLevelEditable && !skipped);
    }

    void update_rule_parent() {
        if (!rulePath || !ruleLevel) return;
        auto typed = std::wstring(rulePath.Text());
        if (!lastSnapshot.formatEditable && lastSnapshot.compressionLevelEditable) {
            // A fixed format still allows a level-only override. Never copy
            // disabled algorithm/encryption choices from the previous path.
            std::replace(typed.begin(), typed.end(), L'\\', L'/');
            auto first = typed.find_first_not_of(L" \t\r\n/");
            if (first != std::wstring::npos)
                typed = typed.substr(first, typed.find_last_not_of(L" \t\r\n/") - first + 1);
            RuleItem inherited;
            inherited.path = typed;
            auto found = std::find_if(lastSnapshot.rules.begin(), lastSnapshot.rules.end(), [&](auto const& item) {
                return CompareStringOrdinal(item.path.c_str(), -1, typed.c_str(), -1, TRUE) == CSTR_EQUAL;
            });
            if (found != lastSnapshot.rules.end() && ruleKind)
                ruleKind.SelectedIndex(found->kind == L"file" ? 1 : 0);
            load_rule_options(found != lastSnapshot.rules.end() ? *found : inherited);
            if (saveRuleBtn) saveRuleBtn.IsEnabled(!busy && qualifiedSnapshot && !typed.empty() &&
                ruleLevel->body.Visibility()==Visibility::Visible);
        } else ruleLevel->set_parent(compression_parent(lastSnapshot, typed));
        update_rule_compression_availability();
    }

    void load_rule_options(RuleItem const& item) {
        if (ruleLevel) ruleLevel->set_parent(compression_parent(lastSnapshot, item.path));
        if (ruleCompression) ruleCompression.SelectedIndex(compression_rule_index(item.compression));
        if (ruleLevel) ruleLevel->load(item.compression, item.compressionLevel);
        if (ruleCrypt) {
            loadingCrypt = true;
            ruleCrypt.SelectedIndex(tri_bool_index(item.contentCrypt));
            loadingCrypt = false;
        }
        if (rulePack) rulePack.SelectedIndex(tri_bool_index(item.pack));
        if (rulePreview) rulePreview.SelectedIndex(tri_bool_index(item.selfPreview));
        update_split_sizing_visibility();
    }

    void render_rule_list(std::vector<RuleItem> const& rules) {
        if (!ruleList) return;
        auto theme = current_theme();
        suppressRuleSelection = true;
        std::wstring currentTyped = rulePath ? std::wstring(rulePath.Text()) : std::wstring{};
        int matchIdx = -1;
        ruleList.Items().Clear();

        if (emptyRulesHint) {
            emptyRulesHint.Visibility(rules.empty() ? Visibility::Visible : Visibility::Collapsed);
        }
        std::wstring countText = std::to_wstring(rules.size()) + tr_text(L" rules", L" 条规则");
        rulesCountPill.set(countText, rules.empty() ? PillTone::Neutral : PillTone::Accent, theme);

        for (size_t i = 0; i < rules.size(); ++i) {
            auto const& item = rules[i];
            auto fullStr = format_rule_row(item);

            Grid rowGrid;
            rowGrid.ColumnSpacing(10);
            col_def(rowGrid, GridUnitType::Auto);
            col_def(rowGrid, GridUnitType::Star);

            auto icon = glyph(item.kind == L"file" ? L"\uE8A5" : L"\uE8B7", 16);
            icon.Foreground(accent_brush(theme));
            icon.VerticalAlignment(VerticalAlignment::Top);
            icon.Margin({0, 3, 0, 0});
            Grid::SetColumn(icon, 0);
            rowGrid.Children().Append(icon);

            StackPanel rowBody;
            rowBody.Spacing(5);
            TextBlock pathBlock;
            pathBlock.Text(hstring(item.path));
            pathBlock.FontSize(13);
            pathBlock.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            pathBlock.TextWrapping(TextWrapping::NoWrap);
            pathBlock.TextTrimming(TextTrimming::CharacterEllipsis);
            pathBlock.MaxLines(1);
            rowBody.Children().Append(pathBlock);

            auto badges = rule_badge_tokens(item);
            StackPanel badgeRows;
            badgeRows.Spacing(4);
            StackPanel currentRow;
            currentRow.Orientation(Orientation::Horizontal);
            currentRow.Spacing(6);
            int inRow = 0;
            for (auto const& [label, tone] : badges) {
                if (inRow == 3) {
                    badgeRows.Children().Append(currentRow);
                    currentRow = StackPanel();
                    currentRow.Orientation(Orientation::Horizontal);
                    currentRow.Spacing(6);
                    inRow = 0;
                }
                auto pill = make_pill(label, tone, theme, nullptr, 11.0);
                pill.border.Padding({7, 2, 7, 2});
                pill.border.CornerRadius({6, 6, 6, 6});
                currentRow.Children().Append(pill.border);
                ++inRow;
            }
            if (inRow > 0) badgeRows.Children().Append(currentRow);
            rowBody.Children().Append(badgeRows);

            Grid::SetColumn(rowBody, 1);
            rowGrid.Children().Append(rowBody);

            ListViewItem row;
            row.Content(rowGrid);
            row.MinHeight(48);
            row.Padding({10, 7, 10, 7});
            row.Margin({0, 2, 0, 2});
            row.CornerRadius({8, 8, 8, 8});
            row.HorizontalContentAlignment(HorizontalAlignment::Stretch);
            ToolTipService::SetToolTip(row, box_value(hstring(fullStr)));
            Automation::AutomationProperties::SetName(row, hstring(fullStr));
            ruleList.Items().Append(row);

            if (!currentTyped.empty() && _wcsicmp(item.path.c_str(), currentTyped.c_str()) == 0) {
                matchIdx = static_cast<int>(i);
            }
        }
        if (matchIdx >= 0) ruleList.SelectedIndex(matchIdx);
        suppressRuleSelection = false;
        if (removeSelectedBtn) removeSelectedBtn.IsEnabled(!busy && qualifiedSnapshot && lastSnapshot.formatEditable && ruleList.SelectedIndex() >= 0);
    }

    void render_target_preview(TargetView const& t) {
        auto theme = current_theme();
        if (resolvedSummary) resolvedSummary.Text(hstring(format_effective_summary(t)));
        if (!previewSubject || !previewPipelineRow || !previewRouteText || !previewGlyphsText) return;

        previewPipelineRow.Children().Clear();
        if (!t.present) {
            previewSubject.Text(hstring(tr_text(L"No path checked yet", L"尚未检查目标路径")));
            auto hintPill = make_pill(tr_text(L"Enter a path above and press Enter", L"输入路径并按回车查看流水线"), PillTone::Neutral, theme);
            previewPipelineRow.Children().Append(hintPill.border);
            previewRouteText.Text(hstring(tr_text(L"Thumbnail route: —", L"缩略图路由：—")));
            previewGlyphsText.Text(hstring(tr_text(L"Expected Explorer badges: —", L"资源管理器预期角标：—")));
            return;
        }

        std::wstring subject;
        if (t.isRoot) {
            subject = tr_text(L"Workspace root (default pipeline)", L"工作区根目录（默认流水线）");
        } else {
            subject = (t.kind == L"file" ? tr_text(L"File: ", L"单文件：") : tr_text(L"Subfolder: ", L"子文件夹：")) + t.relativePath;
            subject += t.existsLocally
                ? tr_text(L" · exists locally", L" · 本地已存在")
                : tr_text(L" · rule pre-configured", L" · 预配置规则");
        }
        previewSubject.Text(hstring(subject));

        auto const& e = t.effective;
        auto add_arrow = [&]() {
            auto arr = raw_text(L"→", 12, true);
            arr.VerticalAlignment(VerticalAlignment::Center);
            apply_secondary_foreground(arr);
            previewPipelineRow.Children().Append(arr);
        };

        // Stage 1: Compression
        std::wstring s1 = (e.compression == L"gzip") ? tr_text(L"Compress: Gzip", L"压缩: Gzip")
                        : (e.compression == L"zstd") ? tr_text(L"Compress: Zstd", L"压缩: Zstd")
                        : tr_text(L"Raw bytes", L"原始直传");
        previewPipelineRow.Children().Append(
            make_pill(s1, (e.compression == L"gzip" || e.compression == L"zstd") ? PillTone::Accent : PillTone::Neutral, theme).border);

        add_arrow();

        // Stage 2: Encryption
        std::wstring s2 = e.contentCrypt ? tr_text(L"Encrypt: On", L"加密: 开启") : tr_text(L"Plaintext", L"明文");
        previewPipelineRow.Children().Append(
            make_pill(s2, e.contentCrypt ? PillTone::Success : PillTone::Neutral, theme).border);

        add_arrow();

        // Stage 3: Pack / Split
        std::wstring s3;
        PillTone s3Tone = PillTone::Neutral;
        bool hasSplit = (e.splitMode == L"rclone_simple_json" || e.splitMode == L"rclone" ||
                         e.splitMode == L"open_list_folder" || e.splitMode == L"openlist");
        if (e.pack && hasSplit) {
            s3 = tr_text(L"Pack + Split (", L"打包 + 分块 (") + format_split_label(e.splitMode) + L")";
            s3Tone = PillTone::Warning;
        } else if (e.pack) {
            s3 = tr_text(L"Data Pack", L"小文件打包");
            s3Tone = PillTone::Accent;
        } else if (hasSplit) {
            s3 = tr_text(L"Split: ", L"分块: ") + format_split_label(e.splitMode) +
                 L" (≥" + format_byte_size(e.splitThresholdBytes) + L" · " + format_byte_size(e.splitPartBytes) + L")";
            s3Tone = PillTone::Warning;
        } else {
            s3 = tr_text(L"Direct object", L"直存对象");
        }
        previewPipelineRow.Children().Append(make_pill(s3, s3Tone, theme).border);

        previewRouteText.Text(hstring(
            tr_text(L"Thumbnail route: ", L"缩略图路由：") + format_preview_route(e.previewRoute)));
        previewGlyphsText.Text(hstring(
            tr_text(L"Expected Explorer badges: ", L"资源管理器预期角标：") + format_expected_explorer_glyphs(e)));
    }

    // Independent readonly reference metadata request. No ordinary
    // inventory capability, content preview, restore or purge is inferred.
    winrt::fire_and_forget observe_history_reference_page(reference_page_ui::Query query,
        reference_page_ui::Binding scope,reference_inventory_ui::Summary summary,uint64_t serial){
        auto self=shared_from_this();auto panel=historyPanel;winrt::apartment_context uiThread;
        if(!panel||!panel->referencePage)co_return;
        auto view=panel->referencePage;const auto epoch=requestEpoch;
        auto current=[&]{return !closed&&historyPanel==panel&&requestEpoch==epoch&&isConnected&&
            surface==Surface::OrdinaryWorkspace&&workspace.wstring()==scope.root&&stateDir.wstring()==scope.state&&storageConfig==scope.storage&&
            view->serial==serial&&view->binding==scope&&view->summary==summary;};
        if(panel->busy||!current()||!reference_page_ui::ready(summary,scope,query.kind)){
            view->finish(serial,{});co_return;
        }
        panel->busy=true;panel->refresh();
        co_await winrt::resume_background();
        auto result=reference_page_ui::fetch(scope,summary,query);
        co_await uiThread;
        if(!current()){
            if(historyPanel==panel){panel->busy=false;if(view->serial==serial)panel->load_reference_inventory(reference_inventory_ui::held());panel->refresh();}
            co_return;
        }
        panel->busy=false;
        if(result)view->finish(serial,std::move(result));
        else panel->load_reference_inventory(reference_inventory_ui::held());
        panel->refresh();
    }

    // Independent ordinary archive metadata request. The current owner
    // subject and exact inventory digest protect selected rows; no packed
    // reference head, destructive action token or content request is used.
    winrt::fire_and_forget observe_ordinary_history_page(ordinary_history_page_ui::Query query,
        ordinary_history_page_ui::RequestTicket ticket){
        auto self=shared_from_this();auto panel=historyPanel;winrt::apartment_context uiThread;
        if(!panel||!panel->ordinaryPage)co_return;
        auto view=panel->ordinaryPage;const auto epoch=requestEpoch;
        auto const& scope=ticket.scope;
        auto current=[&]{return !closed&&historyPanel==panel&&requestEpoch==epoch&&isConnected&&
            surface==Surface::OrdinaryWorkspace&&workspace.wstring()==scope.binding.root&&stateDir.wstring()==scope.binding.state&&storageConfig==scope.binding.storage&&
            ticket.active(view->serial,view->scope);};
        if(busy||!current()||!ordinary_history_page_ui::ready(scope)||!panel->begin_ordinary_request(ticket)){
            view->finish(ticket,{});co_return;
        }
        co_await winrt::resume_background();
        // The exact view ticket remains alive across the auxiliary IPC call.
        // Its cancellation closes only that browse pipe/owner job.
        auto result=ordinary_history_page_ui::fetch(scope,query,ticket.token);
        co_await uiThread;
        const bool stillCurrent=current();
        if(!panel->end_ordinary_request(ticket))co_return;
        if(closed||historyPanel!=panel)co_return;
        if(stillCurrent)view->finish(ticket,std::move(result));
        else if(view->serial==ticket.generation)view->bind({});
        panel->refresh();
    }

    winrt::fire_and_forget observe_history_owner(){
        auto self=shared_from_this();winrt::apartment_context uiThread;
        auto panel=historyPanel;
        if(!panel||panel->busy||closed||surface!=Surface::OrdinaryWorkspace||!isConnected||
           workspace.empty()||stateDir.empty()||storageConfig.empty())co_return;
        auto root=workspace.wstring(),state=stateDir.wstring(),storage=storageConfig;
        auto epoch=requestEpoch;panel->busy=true;panel->qualificationAvailable=false;panel->seedAvailable=false;panel->retentionAvailable=false;historyQualificationBinding={};historySeedBinding={};historyRetentionBinding={};panel->refresh();
        const bool previouslyReported=reference_inventory_ui::reported(panel->referenceSummary);
        auto reference=previouslyReported?reference_inventory_ui::held():reference_inventory_ui::Summary{};
        panel->load_reference_inventory(reference);
        if(panel->ordinaryPage)panel->ordinaryPage->bind({});
        processor_history_ui::State current;processor_history_ui::Capability facts;
        bool accepted=false,nativeDocumented=false,effective=false,inventory=false,probeSupported=false;
        owner_qualification_ui::Binding qualifiedBinding,seedBinding,retentionBinding,referenceBinding;
        ordinary_history_page_ui::Scope ordinaryScope;
        std::optional<uint64_t> seconds;std::wstring recent;
        auto exactInt=[](JsonObj const& j,wchar_t const* key)->std::optional<uint64_t>{
            if(!j.HasKey(key)||j.GetNamedValue(key).ValueType()!=JsonType::Number)return {};
            auto n=j.GetNamedNumber(key);if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)return {};
            return static_cast<uint64_t>(n);
        };
        co_await winrt::resume_background();
        try{
            auto invoke=[&](JsonObj const& j){
                std::string response;std::wstring error;
                if(!desktop_ipc::processor_policy_json(to_string(j.Stringify()),response,error,60000)||response.empty())throw std::runtime_error("history observe held");
                return JsonObj::Parse(to_hstring(response));
            };
            JsonObj q;q.Insert(L"action",JsonVal::CreateStringValue(L"get"));
            q.Insert(L"root",JsonVal::CreateStringValue(hstring(root)));q.Insert(L"state",JsonVal::CreateStringValue(hstring(state)));q.Insert(L"storage",JsonVal::CreateStringValue(hstring(storage)));
            auto prior=invoke(q);
            auto cg=exactInt(prior,L"control_generation"),rev=exactInt(prior,L"policy_revision"),split=exactInt(prior,L"split_revision");
            if(!cg||!rev||!split)throw std::runtime_error("owner revision missing");
            q.Insert(L"action",JsonVal::CreateStringValue(L"history-observe"));
            q.Insert(L"expected_control_generation",JsonVal::CreateNumberValue(static_cast<double>(*cg)));
            q.Insert(L"expected_revision",JsonVal::CreateNumberValue(static_cast<double>(*rev)));
            q.Insert(L"expected_split_revision",JsonVal::CreateNumberValue(static_cast<double>(*split)));
            auto result=invoke(q);
            if(exactInt(result,L"expected_control_generation")!=cg||exactInt(result,L"expected_revision")!=rev||exactInt(result,L"expected_split_revision")!=split)throw std::runtime_error("history revision drift");
            auto saved=result.GetNamedObject(L"current"),status=result.GetNamedObject(L"status");
            current.enabled=saved.GetNamedBoolean(L"history_enabled");
            auto max=exactInt(saved,L"history_max_versions");
            if(max){if(!*max||*max>UINT32_MAX)throw std::runtime_error("bad history limit");current.maxVersions=static_cast<uint32_t>(*max);}
            else if(saved.HasKey(L"history_max_versions")&&saved.GetNamedValue(L"history_max_versions").ValueType()!=JsonType::Null)throw std::runtime_error("invalid max");
            current.strategy=processor_history_ui::parse_strategy(std::wstring(saved.GetNamedString(L"history_strategy")));
            if(!current.strategy||status.GetNamedBoolean(L"requested")!=current.enabled||
               status.GetNamedString(L"history_strategy")!=saved.GetNamedString(L"history_strategy"))throw std::runtime_error("history policy mismatch");
            auto native=status.GetNamedString(L"native_history"),availability=status.GetNamedString(L"availability");
            if(native==L"native")facts.native=processor_history_ui::NativeHistory::Native;
            else if(native==L"unsupported")facts.native=processor_history_ui::NativeHistory::Unsupported;
            else if(native!=L"unknown")throw std::runtime_error("unknown history capability");
            facts.restic=availability==L"restic_snapshots";
            facts.reliableMove=status.GetNamedString(L"native_move")==L"qualified";
            facts.observed=true;
            effective=status.GetNamedBoolean(L"enabled");
            inventory=result.GetNamedBoolean(L"history_inventory_qualified");
            reference=reference_inventory_ui::decode(result);
            if(previouslyReported&&!reference_inventory_ui::reported(reference))reference=reference_inventory_ui::held();
            nativeDocumented=result.GetNamedString(L"native_history_protocol",L"unknown")==L"documented";
            seconds=exactInt(saved,L"history_recent_delete_seconds");if(!seconds||!*seconds||*seconds>604800)throw std::runtime_error("history recent range");
            recent=std::wstring(result.GetNamedString(L"recent_reactivation_status"));
            probeSupported=*cg>0&&owner_qualification_ui::supports(result,owner_qualification_ui::Kind::History);
            if(probeSupported)qualifiedBinding={root,state,storage,{*cg,*rev,*split},true};
            owner_qualification_ui::Binding observed{root,state,storage,{*cg,*rev,*split},true};
            if(reference_page_ui::ready(reference,observed,reference_page_ui::Kind::HistoryList))referenceBinding=observed;
            ordinaryScope=ordinary_history_page_ui::decode_scope(result,observed);
            if(owner_management_policy_ui::seed_supported(result,observed))seedBinding=observed;
            if(!current.enabled&&owner_management_policy_ui::inactive_retention_supported(result,observed))retentionBinding=observed;
            accepted=true;
        }catch(...){reference=previouslyReported||reference_inventory_ui::reported(reference)?reference_inventory_ui::held():reference_inventory_ui::Summary{};}
        co_await uiThread;
        if(closed||historyPanel!=panel||requestEpoch!=epoch||workspace.wstring()!=root||stateDir.wstring()!=state||storageConfig!=storage||!isConnected){
            panel->busy=false;panel->qualificationAvailable=false;panel->refresh();co_return;
        }
        panel->busy=false;
        // Actual Observe is not an owner mutation/retention authorization.
        // Keep all controls disabled until explicit live preview/apply routes.
        panel->load(accepted?current:processor_history_ui::State{},accepted?facts:processor_history_ui::Capability{},false);
        panel->load_reference_inventory(reference,accepted?referenceBinding:reference_page_ui::Binding{});
        if(panel->ordinaryPage)panel->ordinaryPage->bind(accepted?ordinaryScope:ordinary_history_page_ui::Scope{});
        historyQualificationBinding=qualifiedBinding;historySeedBinding=seedBinding;historyRetentionBinding=retentionBinding;
        panel->seedAvailable=owner_management_policy_ui::seed_scope(seedBinding);
        panel->retentionAvailable=owner_qualification_ui::valid_scope(retentionBinding);
        if(historyQualificationReceipt&&!historyQualificationReceipt->matches(qualifiedBinding,historyQualificationReceipt->purpose,GetTickCount64()))historyQualificationReceipt.reset();
        panel->qualificationAvailable=accepted&&probeSupported&&!facts.reliableMove&&!facts.restic;
        if(accepted){
            panel->load_recent(seconds,recent);
            std::wstring note=tr_text(L"Saved history policy: ",L"已保存历史策略：")+(current.enabled?tr_text(L"On",L"开启"):tr_text(L"Off",L"关闭"));
            if(historyQualificationReceipt&&!effective)note+=tr_text(L". Synthetic capability verified; actual policy activation still requires separate owner preview.",L"；合成能力验证通过，实际开启仍须独立 Owner 预览。");
            note+=effective?tr_text(L". Active according to owner.",L"；Owner 报告已生效。"):tr_text(L". Not active according to owner.",L"；Owner 报告未生效。");
            if(facts.native==processor_history_ui::NativeHistory::Native)note+=tr_text(L" Native history exists; additional CloudSync history has duplicate storage costs and requires a separate confirmation.",L" 已有供应商原生历史；启用 CloudSync 历史会产生额外存储成本，须单独确认。");
            else if(nativeDocumented)note+=tr_text(L" Provider history API documented; actual account support unknown.",L" 供应商历史 API 已有文档；当前账户实际支持未知。");
            if(!inventory)note+=tr_text(L" No verified history inventory; not proof of zero archives.",L" 尚无已核验历史清单，不表示归档为零。");
            if(panel->retentionAvailable)note+=tr_text(L" Inactive retention preference may be saved separately; it neither enables history nor deletes archives.",L" 可单独保存未启用历史的保留偏好；不启用历史或删除归档。");
            note+=tr_text(L" Changes and permanent cleanup are held until actual owner preview/confirmation is available.",L" 修改与永久清理等待真实 Owner 预览及确认能力。");
            panel->capabilities.Text(hstring(note));

        }
        panel->maximum.IsEnabled(panel->retentionAvailable&&!panel->committed.enabled&&bool(panel->requestRetention));
        panel->saveRetention.IsEnabled(panel->maximum.IsEnabled());
        panel->seedPolicy.IsEnabled(panel->seedAvailable&&bool(panel->requestSeed));
        panel->observe.IsEnabled(panel->observationAvailable&&bool(panel->requestObserve));
        panel->qualify.IsEnabled(panel->qualificationAvailable&&bool(panel->requestQualification));
        panel->qualificationMaximum.IsEnabled(panel->qualify.IsEnabled());
    }

    winrt::fire_and_forget qualify_history_owner(){
        using namespace owner_qualification_ui;
        auto self=shared_from_this();auto panel=historyPanel;
        if(!panel||panel->busy||closed||!panel->qualificationAvailable||!valid_scope(historyQualificationBinding))co_return;
        auto max=recycle_settings_ui::positive_decimal(std::wstring(panel->qualificationMaximum.Text()),UINT32_MAX);
        if(!max){panel->capabilities.Text(hstring(tr_text(L"Enter a positive test version limit.",L"请输入正整数测试版本上限。")));co_return;}
        const auto scope=historyQualificationBinding;const auto epoch=requestEpoch;
        auto current=[self,panel,scope,epoch]{return !self->closed&&self->historyPanel==panel&&self->requestEpoch==epoch&&self->isConnected&&
            self->workspace.wstring()==scope.root&&self->stateDir.wstring()==scope.state&&self->storageConfig==scope.storage&&self->historyQualificationBinding==scope;};
        if(!current())co_return;
        if(panel->ordinaryPage)panel->ordinaryPage->bind({});
        panel->retentionAvailable=false;historyRetentionBinding={};panel->busy=true;panel->refresh();int32_t result=Held;auto receipt=std::make_shared<Receipt>();
        try{result=co_await verify(scope,Purpose{Kind::History,static_cast<uint32_t>(*max),{},{}},themeRoot,current,receipt);}catch(...){result=owner_qualification_ui::Result::Unknown;}
        if(!current()){panel->busy=false;panel->qualificationAvailable=false;panel->refresh();co_return;}
        panel->busy=false;
        if(result==Qualified||result==owner_qualification_ui::Result::Unknown||result==Stale){
            panel->qualificationAvailable=false;historyQualificationBinding={};historyQualificationReceipt=result==Qualified?std::optional<Receipt>{*receipt}:std::nullopt;
            panel->capabilities.Text(hstring(result==Qualified?tr_text(L"Synthetic capability verified; saved policy unchanged. Re-observe before separately enabling.",L"合成能力验证通过；已保存策略未改变。请重新观察后再单独开启。"):
                tr_text(L"Outcome unconfirmed. Re-observe; no automatic retry or enable.",L"结果未确认。请重新观察；不会自动重试或开启。")));
        }else if(result==Held)panel->capabilities.Text(hstring(tr_text(L"Capability preview unavailable; no test performed.",L"能力预览不可用；未执行测试。")));
        panel->observe.IsEnabled(panel->observationAvailable&&bool(panel->requestObserve));
        panel->qualify.IsEnabled(panel->qualificationAvailable&&bool(panel->requestQualification));
        panel->qualificationMaximum.IsEnabled(panel->qualify.IsEnabled());
    }

    winrt::fire_and_forget seed_history_owner_policy(){
        using namespace owner_management_policy_ui;
        auto self=shared_from_this();auto panel=historyPanel;
        if(!panel||panel->busy||closed||!panel->seedAvailable||!seed_scope(historySeedBinding))co_return;
        const auto scope=historySeedBinding;const auto epoch=requestEpoch;
        auto current=[self,panel,scope,epoch]{return !self->closed&&self->historyPanel==panel&&self->requestEpoch==epoch&&self->isConnected&&
            self->workspace.wstring()==scope.root&&self->stateDir.wstring()==scope.state&&self->storageConfig==scope.storage&&self->historySeedBinding==scope;};
        if(!current())co_return;
        if(panel->ordinaryPage)panel->ordinaryPage->bind({});
        panel->busy=true;panel->refresh();int32_t result=Result::Held;
        try{result=co_await seed(scope,themeRoot,current);}catch(...){result=Result::Unknown;}
        if(!current()){panel->busy=false;panel->seedAvailable=false;panel->refresh();co_return;}
        panel->busy=false;
        if(result!=Result::Cancelled){panel->seedAvailable=false;historySeedBinding={};}
        panel->refresh();
        if(result!=Result::Cancelled)panel->capabilities.Text(hstring(result==Result::Qualified?
            tr_text(L"Initial policy created (1/1/0). No feature enabled. Re-observe before qualification.",L"初始策略已建立（1/1/0）；功能未开启。请重新观察后验证能力。"):
            tr_text(L"Initialization unconfirmed; re-observe, no automatic retry.",L"初始化结果未确认；请重新观察，不自动重试。")));
    }
    winrt::fire_and_forget save_history_inactive_retention(){
        using namespace owner_management_policy_ui;
        auto self=shared_from_this();auto panel=historyPanel;
        if(!panel||panel->busy||closed||panel->committed.enabled||!panel->retentionAvailable||!valid_scope(historyRetentionBinding))co_return;
        auto draft=panel->draft();if(!draft||draft->enabled){panel->capabilities.Text(hstring(tr_text(L"Enter a positive version limit or leave it blank.",L"请输入正整数版本上限或留空。")));co_return;}
        if(draft->maxVersions==panel->committed.maxVersions)co_return;
        Change change;change.kind=Kind::History;change.inactivePreference=true;change.maxVersions=draft->maxVersions;
        const auto scope=historyRetentionBinding;const auto epoch=requestEpoch;
        auto current=[self,panel,scope,epoch]{return !self->closed&&self->historyPanel==panel&&self->requestEpoch==epoch&&self->isConnected&&
            self->workspace.wstring()==scope.root&&self->stateDir.wstring()==scope.state&&self->storageConfig==scope.storage&&self->historyRetentionBinding==scope&&!panel->committed.enabled;};
        if(!current())co_return;
        if(panel->ordinaryPage)panel->ordinaryPage->bind({});
        panel->busy=true;panel->refresh();int32_t result=Result::Held;
        try{result=co_await save_inactive_retention(scope,change,themeRoot,current);}catch(...){result=Result::Unknown;}
        if(!current()){panel->busy=false;panel->retentionAvailable=false;panel->refresh();co_return;}
        panel->busy=false;
        if(result==Result::Qualified){panel->committed.maxVersions=change.maxVersions;historyQualificationReceipt.reset();}
        if(result==Result::Qualified||result==Result::Unknown||result==Result::Stale){panel->retentionAvailable=false;historyRetentionBinding={};panel->qualificationAvailable=false;historyQualificationBinding={};historyQualificationReceipt.reset();}
        panel->refresh();
        if(result==Result::Qualified)panel->capabilities.Text(hstring(tr_text(L"Inactive history retention saved; history remains off. Re-observe before further edits.",L"已保存未启用历史的保留偏好；历史仍关闭。进一步修改前请重新观察。")));
        else if(result==Result::Unknown||result==Result::Stale)panel->capabilities.Text(hstring(tr_text(L"Save result unconfirmed; re-observe, no automatic retry.",L"保存结果未确认；请重新观察，不自动重试。")));
        else if(result==Result::Held)panel->capabilities.Text(hstring(tr_text(L"Owner held retention preview; policy not modified.",L"Owner 暂不允许保留偏好预览；策略未修改。")));
    }
    void apply_snapshot(PolicySnapshot const& snap, bool syncFormToTarget) {
        if(historyPanel&&historyPanel->ordinaryPage&&historyPanel->ordinaryPage->available()){
            auto const& rev=historyPanel->ordinaryPage->scope.binding.revision;
            if(!snap.controlGenerationObserved||rev.control!=snap.controlGeneration||rev.policy!=snap.policyRevision||rev.split!=snap.splitRevision)
                historyPanel->ordinaryPage->bind({});
        }
        lastSnapshot = snap;
        if(splitChecksumObserved.confirmed&&splitChecksumObserved.binding!=checksum_owner_binding())show_checksum_owner_observation({});
        policyRevision = snap.policyRevision;
        splitRevision = snap.splitRevision;
        lastDefaultPack = snap.defaults.pack;

        update_header_badges(&snap, HeaderLoadState::Loaded);
        update_surface_summary_root(snap.workspaceRoot);
        if (readonlyDefaultsSummary) readonlyDefaultsSummary.Text(hstring(format_defaults_summary(snap.defaults)));

        if (defaultCompression) defaultCompression.SelectedIndex(compression_default_index(snap.defaults.compression));
        if (defaultLevel) defaultLevel->load(snap.defaults.compression, snap.defaults.compressionLevel);
        if (defaultCrypt) {
            loadingCrypt = true;
            defaultCrypt.IsOn(snap.defaults.contentCrypt);
            loadingCrypt = false;
        }
        if (defaultPack) defaultPack.IsOn(snap.defaults.pack);
        if (defaultPreview) defaultPreview.IsOn(snap.defaults.selfPreview);
        if (defaultSplit) defaultSplit.SelectedIndex(split_default_index(snap.defaults.splitMode));
        set_editable_combo_mib(defaultSplitPartMib, bytes_to_mib_display(snap.defaults.splitPartBytes, kDefaultSplitPartBytes / kMiB));
        if (defaultSplitThresholdMib) {
            defaultSplitThresholdMib.Text(std::to_wstring(bytes_to_mib_display(snap.defaults.splitThresholdBytes, kDefaultSplitThresholdBytes / kMiB)));
        }
        if (defaultSplitDetail) {
            defaultSplitDetail.Text(hstring(format_split_sizing_summary(
                snap.defaults.splitThresholdBytes, snap.defaults.splitPartBytes)));
        }
        update_split_sizing_visibility();

        currentRules = snap.rules;
        update_rule_parent();
        render_rule_list(currentRules);

        if (snap.target.present && syncFormToTarget) {
            if (!snap.target.isRoot) {
                bool matchedExisting = false;
                for (size_t i = 0; i < currentRules.size(); ++i) {
                    if (_wcsicmp(currentRules[i].path.c_str(), snap.target.relativePath.c_str()) == 0) {
                        load_rule_into_form(currentRules[i]);
                        if (ruleList) {
                            suppressRuleSelection = true;
                            ruleList.SelectedIndex(static_cast<int>(i));
                            suppressRuleSelection = false;
                        }
                        matchedExisting = true;
                        break;
                    }
                }
                if (!matchedExisting) {
                    RuleItem blank;
                    blank.kind = snap.target.kind;
                    blank.path = snap.target.relativePath;
                    load_rule_into_form(blank);
                }
                if (previewPathInput) previewPathInput.Text(hstring(snap.target.relativePath));
            } else {
                if (rulePath) rulePath.Text(L"");
                if (previewPathInput) previewPathInput.Text(L"");
            }
        }
        render_target_preview(snap.target);
    }

    void focus_content_key() {
        if (!keyPanel) return;
        focusKeyPending = busy;
        if (busy) return;
        if (keyPanel->state == processor_keys::State::Ready) {
            keyPanel->backup.Focus(FocusState::Programmatic);
            keyPanel->backup.StartBringIntoView();
        } else if (keyPanel->state == processor_keys::State::External) {
            keyPanel->status.StartBringIntoView();
        } else if (keyPanel->state == processor_keys::State::Unsupported) {
            if (defaultCrypt) defaultCrypt.StartBringIntoView();
        } else keyPanel->ready_or_guide();
    }

    winrt::fire_and_forget key_action(KeyAction action, std::shared_ptr<KeyInput> input) {
        auto self = shared_from_this();
        winrt::apartment_context uiThread;
        if (closed || busy || !is_configured() || !keyPanel || !keyPanel->can(action) ||
            storageConfig.empty() || surface != Surface::OrdinaryWorkspace) co_return;
        auto epoch = requestEpoch;
        auto storage = storageConfig;
        auto root = workspace.wstring(), index = stateDir.wstring();
        auto expected = keyPanel->state;
        const bool boundFormat = qualifiedSnapshot && lastSnapshot.formatBound;
        const bool localOnly = keyPanel->localOnly;
        mutating = true;
        set_busy(true);
        std::wstring file;
        if (action != KeyAction::Setup) file = processor_keys::picker(ownerHwnd, action == KeyAction::Export);
        // The picker can dispatch messages. Check the binding again afterwards.
        bool cancelled = action != KeyAction::Setup && file.empty();
        if (closed) co_return;
        if (storage != storageConfig || root != workspace.native() || index != stateDir.native() ||
            requestEpoch != epoch || !keyPanel || !keyPanel->can(action)) cancelled = true;
        bool success = false;
        bool localAfter = false;
        auto observed = expected;
        if (!cancelled) {
            co_await winrt::resume_background();
            if (processor_keys::query(storage) == expected &&
                (!localOnly || expected != processor_keys::State::Empty || processor_keys::preparable(storage))) {
                if (action == KeyAction::Setup)
                    success = processor_keys::set(storage, input->password, input->salt, index, root);
                else if (action == KeyAction::Export)
                    success = processor_keys::backup(storage, input->password, file, root);
                else
                    success = processor_keys::restore(storage, input->password, file, root, index);
            }
            input->clear();
            observed = processor_keys::query(storage);
            localAfter = boundFormat && (observed == processor_keys::State::Empty ||
                observed == processor_keys::State::Ready) && processor_keys::preparable(storage);
            co_await uiThread;
        }
        input->clear();
        if (closed) co_return;
        set_busy(false);
        if (!cancelled && epoch == requestEpoch && storage == storageConfig && keyPanel) {
            keyPanel->update(observed, lastSnapshot.formatBound || !qualifiedSnapshot, localAfter);
            if (qualifiedSnapshot && observed != processor_keys::State::Unsupported && observed != processor_keys::State::External) {
                lastSnapshot.keyState = observed;
                lastSnapshot.keyReady = observed == processor_keys::State::Ready;
                update_header_badges(&lastSnapshot, HeaderLoadState::Loaded);
            }
            if (success && observed == processor_keys::State::Ready) {
                auto message = action == KeyAction::Export
                    ? tr_text(L"Encrypted key backup saved. Keep the backup password separately.", L"已导出加密备份。请将备份密码分开保管。")
                    : localAfter && expected == processor_keys::State::Empty
                    ? ContentKeyPanel::local_key_saved()
                    : action == KeyAction::Restore
                    ? tr_text(L"Key restored. Reconnect to use it for sync.", L"密钥已恢复。重新连接后，同步将使用此密钥。")
                    : tr_text(L"Key saved. Export a backup before enabling encryption. Reconnect to use the key for sync.",
                              L"密钥已设置。请先导出备份，再开启加密。重新连接后，同步将使用此密钥。");
                set_status(message, InfoBarSeverity::Success);
            } else {
                set_status(action == KeyAction::Restore
                    ? tr_text(L"Could not restore the key. Check the password, backup file and version. Refresh before trying again.",
                              L"未能恢复密钥。请检查密码、备份文件是否完整以及版本是否受支持，刷新后再试。")
                    : action == KeyAction::Export
                    ? tr_text(L"Could not confirm export. Choose a new file outside the sync folder.", L"未能确认导出。请在同步目录外选择一个新文件。")
                    : tr_text(L"Could not confirm key setup. Refresh the policy to check the key before retrying.",
                              L"未能确认密钥设置结果。请刷新策略，核对密钥状态后再试。"), InfoBarSeverity::Warning);
            }
            if (statusBar) statusBar.StartBringIntoView();
        }
        if (pendingRefresh && is_configured()) {
            pendingRefresh = false;
            CliRequest refresh;
            refresh.target = std::exchange(pendingTarget, std::wstring{});
            bool hasTarget = !refresh.target.empty();
            execute_async(std::move(refresh), hasTarget, tr_text(L"Policy refreshed.", L"已刷新策略。"));
        }
    }

    winrt::fire_and_forget execute_async(CliRequest req, bool syncFormToTarget, std::wstring okMessage) {
        auto self = shared_from_this();
        winrt::apartment_context ui_thread;
        if (self->busy || self->closed || !self->is_configured()) co_return;
        if (req.verb != CliVerb::Get && !self->qualifiedSnapshot) {
            self->set_status(tr_text(L"Select 'Refresh policy' before saving.", L"请先点击“刷新策略”后再保存。"), InfoBarSeverity::Warning);
            co_return;
        }
        const uint64_t epoch = self->requestEpoch;
        req.surface = self->surface;
        req.workspace = self->workspace;
        req.state = self->stateDir;
        req.storageConfig = self->storageConfig;req.profileId=self->ownerProfileId;
        req.expectedRevision = self->policyRevision;
        if(self->lastSnapshot.controlGenerationObserved)req.expectedControlGeneration=self->lastSnapshot.controlGeneration;
        if(req.verb!=CliVerb::Get&&req.surface==Surface::OrdinaryWorkspace&&!req.expectedControlGeneration){
            self->set_status(tr_text(L"Current owner control generation was not observed. Refresh policy before saving.",
                L"未核验当前 Owner 控制代次。请刷新策略后再保存。"),InfoBarSeverity::Warning);co_return;
        }
        req.expectedSplitRevision = self->splitRevision;
        std::wstring masterCopy = self->master;
        managed_master_cache::Wipe copyWipe{masterCopy};

        self->mutating = (req.verb != CliVerb::Get);
        if(self->mutating&&self->historyPanel&&self->historyPanel->ordinaryPage)self->historyPanel->ordinaryPage->bind({});
        self->set_busy(true);
        if (req.verb == CliVerb::Get && !self->lastSnapshot.success) {
            self->update_header_badges(nullptr, HeaderLoadState::Loading);
            if (self->surfaceSummary) {
                self->surfaceSummary.Text(hstring(tr_text(
                    L"Loading workspace preprocessor policy…",
                    L"正在读取工作区透明预处理策略…")));
            }
        }
        self->set_status(
            req.verb == CliVerb::Get
                ? tr_text(L"Loading workspace preprocessor policy…", L"正在读取工作区透明预处理策略…")
                : tr_text(L"Saving preprocessor policy changes…", L"正在保存透明预处理策略…"),
            InfoBarSeverity::Informational);
        PolicySnapshot snap;
        bool wps = classify_backend(self->surface, self->modeLabel, L"") == BackendKind::Wps365;
        co_await winrt::resume_background();
        try {
            snap = run_cli(req, std::move(masterCopy));
        } catch (...) {
            snap = fail_snapshot(L"unexpected-ui-failure");
        }
        if (snap.keyState == processor_keys::State::Unsupported && !req.storageConfig.empty())
            snap.keyState = processor_keys::query(req.storageConfig);
        // Preparing a local key does not grant permission to edit a bound
        // sync format. The storage writer independently rechecks eligibility.
        const bool localOnly = snap.success && snap.formatBound && !snap.defaults.contentCrypt &&
            (snap.executionScope == L"wps_storage_transforms" || snap.executionScope == L"storage_transforms") &&
            (snap.keyState == processor_keys::State::Empty || snap.keyState == processor_keys::State::Ready) &&
            processor_keys::preparable(req.storageConfig);
        co_await ui_thread;
        if (self->closed) co_return;
        if (self->requestEpoch != epoch) {
            self->set_busy(false);
            if (self->pendingRefresh && self->is_configured()) {
                self->pendingRefresh = false;
                auto nextTarget = std::move(self->pendingTarget);
                self->pendingTarget.clear();
                CliRequest nextReq;
                nextReq.verb = CliVerb::Get;
                nextReq.target = nextTarget;
                self->execute_async(
                    std::move(nextReq),
                    !nextTarget.empty(),
                    tr_text(L"Workspace preprocessor policy loaded.", L"已加载工作区透明预处理策略。"));
            }
            co_return;
        }

        if (self->keyPanel) {
            auto keyState = snap.keyState;
            if (keyState == processor_keys::State::Unsupported && req.storageConfig.empty() &&
                classify_backend(self->surface,self->modeLabel,snap.executionScope)==BackendKind::Wps365)
                keyState = processor_keys::State::Error;
            else if (keyState == processor_keys::State::Unsupported && !req.storageConfig.empty())
                keyState = processor_keys::query(req.storageConfig);
            self->keyPanel->update(keyState, !snap.success || snap.formatBound, localOnly);
        }
        bool benignTargetError = (req.verb == CliVerb::Get) &&
            (snap.failure == L"outside-workspace" || snap.failure == L"invalid-path-or-rule" ||
             snap.failure == L"kind-mismatch" || snap.failure == L"reparse-point");
        bool keepPriorSnapshot = benignTargetError ||
            (req.verb != CliVerb::Get && self->lastSnapshot.success &&
             (snap.failure == L"wps-crypt-password-required" || snap.failure == L"invalid-path-or-rule" ||
              snap.failure == L"outside-workspace" || snap.failure == L"kind-mismatch" ||
              snap.failure == L"reparse-point" || snap.failure == L"root-needs-default"));
        if (!snap.success) {
            if(self->historyPanel&&self->historyPanel->ordinaryPage)self->historyPanel->ordinaryPage->bind({});
            if (!keepPriorSnapshot) {
                self->qualifiedSnapshot = false;
                self->update_header_badges(nullptr, HeaderLoadState::Failed);
                self->update_surface_summary_root(self->workspace.wstring());
            } else if (self->lastSnapshot.success) {
                self->update_header_badges(&self->lastSnapshot, HeaderLoadState::Loaded);
                self->update_surface_summary_root(self->lastSnapshot.workspaceRoot);
            }
            self->set_busy(false);
            self->set_status(
                friendly_error(snap.failure),
                keepPriorSnapshot || snap.failure == L"revision-conflict" || snap.failure == L"mutation-uncertain" || snap.failure == L"ordinary-preview-only"
                    ? InfoBarSeverity::Warning
                    : InfoBarSeverity::Error);
            co_return;
        }
        if (!workspace_roots_match(snap.workspaceRoot, self->workspace)) {
            if(self->historyPanel&&self->historyPanel->ordinaryPage)self->historyPanel->ordinaryPage->bind({});
            self->qualifiedSnapshot = false;
            if (self->keyPanel) self->keyPanel->update(processor_keys::State::Error);
            self->update_header_badges(nullptr, HeaderLoadState::Failed);
            self->update_surface_summary_root(self->workspace.wstring());
            self->set_busy(false);
            self->set_status(tr_text(L"Current workspace root identity did not match. Reopen this workspace.", L"当前工作区根目录不匹配，请重新打开工作区。"), InfoBarSeverity::Error);
            co_return;
        }
        // Missing generation may still be displayed read-only, never used
        // for an ordinary owner mutation. A genuinely observed zero is valid.
        self->qualifiedSnapshot=req.surface==Surface::ManagedLocal||snap.controlGenerationObserved;
        self->apply_snapshot(snap, syncFormToTarget);
        self->set_busy(false);
        self->set_status(okMessage, req.verb == CliVerb::Get ? InfoBarSeverity::Informational : InfoBarSeverity::Success);
        if (req.verb != CliVerb::Get && self->onSavedCallback) {
            try { self->onSavedCallback(); } catch (...) {}
        }
        if (self->pendingRefresh && self->is_configured()) {
            self->pendingRefresh = false;
            auto nextTarget = std::move(self->pendingTarget);
            self->pendingTarget.clear();
            CliRequest nextReq;
            nextReq.verb = CliVerb::Get;
            nextReq.target = nextTarget;
            self->execute_async(
                std::move(nextReq),
                !nextTarget.empty(),
                tr_text(L"Workspace preprocessor policy refreshed.", L"已刷新工作区透明预处理策略。"));
        }
    }

    void trigger_preview_target(std::wstring explicitTarget = L"", bool fromRuleBox = false) {
        if (busy || closed || !is_configured()) return;
        std::wstring typed = explicitTarget;
        if (typed.empty()) {
            if (fromRuleBox && rulePath) typed = std::wstring(rulePath.Text());
            else if (previewPathInput) typed = std::wstring(previewPathInput.Text());
        }
        if (previewPathInput && fromRuleBox) previewPathInput.Text(hstring(typed));
        // Empty path resolves workspace root effective pipeline (useful for live testing!).
        CliRequest req;
        req.verb = CliVerb::Get;
        req.target = typed.empty() ? workspace.wstring() : typed;
        execute_async(std::move(req), false,
                      tr_text(L"Resolved effective preprocessor pipeline for target path.",
                              L"已解析目标路径的最终生效预处理流水线。"));
    }

    void browse_workspace_item(bool pickFolder) {
        if (busy || closed || !is_configured()) return;
        try {
            auto picker = create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
            DWORD opts = 0;
            check_hresult(picker->GetOptions(&opts));
            opts |= FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_DONTADDTORECENT;
            if (pickFolder) opts |= FOS_PICKFOLDERS;
            else opts |= FOS_FILEMUSTEXIST;
            check_hresult(picker->SetOptions(opts));
            std::error_code ec;
            if (!workspace.empty() && fs::is_directory(workspace, ec) && !ec) {
                com_ptr<IShellItem> rootItem;
                if (SUCCEEDED(SHCreateItemFromParsingName(workspace.c_str(), nullptr, IID_PPV_ARGS(rootItem.put())))) {
                    picker->SetFolder(rootItem.get());
                }
            }
            auto hr = picker->Show(ownerHwnd);
            if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return;
            check_hresult(hr);
            com_ptr<IShellItem> item;
            check_hresult(picker->GetResult(item.put()));
            PWSTR rawName = nullptr;
            check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH, &rawName));
            fs::path chosen(rawName);
            CoTaskMemFree(rawName);

            auto rootCanon = fs::canonical(workspace);
            auto chosenCanon = fs::canonical(chosen);
            if (chosenCanon == rootCanon) {
                set_status(friendly_error(L"root-needs-default"), InfoBarSeverity::Warning);
                return;
            }
            auto rel = chosenCanon.lexically_relative(rootCanon).generic_wstring();
            if (rel.empty() || rel.starts_with(L"..")) {
                set_status(friendly_error(L"outside-workspace"), InfoBarSeverity::Warning);
                return;
            }
            if (ruleKind) ruleKind.SelectedIndex(pickFolder ? 0 : 1);
            if (rulePath) rulePath.Text(hstring(rel));
            if (previewPathInput) previewPathInput.Text(hstring(rel));
            CliRequest req;
            req.verb = CliVerb::Get;
            req.target = chosenCanon.wstring();
            execute_async(std::move(req), true,
                          tr_text(L"Loaded effective preprocessor state for selected path.",
                                  L"已加载所选路径的当前生效预处理状态。"));
        } catch (...) {
            set_status(tr_text(L"Could not inspect the selected local path.", L"无法读取所选本地路径。"), InfoBarSeverity::Error);
        }
    }
};

using DialogState = EditorState;

// Builds the responsive 2-column grid (collapses to 1-column below 380 DIP so zero clipping at 700px / 150%-200% DPI).
inline void bind_responsive_two_column(
    Grid const& grid,
    std::vector<FrameworkElement> items,
    double breakpoint = 380.0)
{
    auto stacked = std::make_shared<bool>(false);
    auto applyLayout = [grid, items = std::move(items)](bool oneCol) {
        grid.ColumnDefinitions().Clear();
        grid.RowDefinitions().Clear();
        if (oneCol) {
            col_def(grid, GridUnitType::Star);
            for (size_t i = 0; i < items.size(); ++i) {
                row_def(grid, GridUnitType::Auto);
                Grid::SetRow(items[i], static_cast<int32_t>(i));
                Grid::SetColumn(items[i], 0);
                Grid::SetColumnSpan(items[i], 1);
            }
        } else {
            col_def(grid, GridUnitType::Star);
            col_def(grid, GridUnitType::Star);
            size_t rows = (items.size() + 1) / 2;
            for (size_t r = 0; r < rows; ++r) row_def(grid, GridUnitType::Auto);
            for (size_t i = 0; i < items.size(); ++i) {
                int32_t row = static_cast<int32_t>(i / 2);
                int32_t col = static_cast<int32_t>(i % 2);
                Grid::SetRow(items[i], row);
                Grid::SetColumn(items[i], col);
                bool spanFull = (col == 0 && i + 1 == items.size());
                Grid::SetColumnSpan(items[i], spanFull ? 2 : 1);
            }
        }
    };
    applyLayout(false);
    grid.SizeChanged([stacked, applyLayout, breakpoint](auto&&, SizeChangedEventArgs const& e) {
        double w = static_cast<double>(e.NewSize().Width);
        if (!std::isfinite(w) || w <= 0.0) return;
        bool wantOneCol = (w < breakpoint);
        if (wantOneCol != *stacked) {
            *stacked = wantOneCol;
            applyLayout(wantOneCol);
        }
    });
}

// Populates the shared sleek WinUI 3 Fluent editor cards (Header/Status, Card 1 Defaults,
// Card 2 Per-Folder/Per-File Rules + List, Card 3 Live Effective Pipeline Preview).
inline void populate_editor_cards(
    std::shared_ptr<EditorState> const& state,
    StackPanel const& host,
    ElementTheme theme,
    bool includeStatusCard)
{
    auto weakState = std::weak_ptr<EditorState>(state);

    // 0. Header & Status Card (for Embedded Page; modal dialog pins status controls above ScrollViewer)
    if (includeStatusCard) {
        StackPanel statusBody;
        statusBody.Spacing(10);

        Grid topRow;
        topRow.ColumnSpacing(10);
        col_def(topRow, GridUnitType::Star);
        col_def(topRow, GridUnitType::Auto);

        StackPanel badgesArea;
        badgesArea.Spacing(6);

        StackPanel primaryPills;
        primaryPills.Orientation(Orientation::Horizontal);
        primaryPills.Spacing(6);
        state->backendBadge = make_pill(
            format_backend_badge(state->surface, state->modeLabel, L"", state->isConnected),
            PillTone::Accent, theme, L"PreprocessorBackendBadge");
        primaryPills.Children().Append(state->backendBadge.border);

        state->revisionPill = make_pill(
            tr_text(L"Policy v—", L"策略 v—"),
            PillTone::Neutral, theme, L"PreprocessorPolicyRevisionPill");
        primaryPills.Children().Append(state->revisionPill.border);
        badgesArea.Children().Append(primaryPills);

        StackPanel secondaryPills;
        secondaryPills.Orientation(Orientation::Horizontal);
        secondaryPills.Spacing(6);
        state->keyReadinessPill = make_pill(
            tr_text(L"Checking…", L"检查中…"),
            PillTone::Neutral, theme, L"PreprocessorKeyReadinessPill");
        secondaryPills.Children().Append(state->keyReadinessPill.border);
        badgesArea.Children().Append(secondaryPills);

        Grid::SetColumn(badgesArea, 0);
        topRow.Children().Append(badgesArea);

        state->refreshBtn = Button();
        state->refreshBtn.Padding({12, 7, 12, 7});
        state->refreshBtn.VerticalAlignment(VerticalAlignment::Top);
        StackPanel refreshContent;
        refreshContent.Orientation(Orientation::Horizontal);
        refreshContent.Spacing(6);
        auto refreshIc = glyph(L"\uE72C", 14);
        refreshIc.VerticalAlignment(VerticalAlignment::Center);
        auto refreshLbl = raw_text(hstring(tr_text(L"Refresh policy", L"刷新策略")), 13);
        refreshLbl.VerticalAlignment(VerticalAlignment::Center);
        refreshContent.Children().Append(refreshIc);
        refreshContent.Children().Append(refreshLbl);
        state->refreshBtn.Content(refreshContent);
        Automation::AutomationProperties::SetAutomationId(state->refreshBtn, L"RefreshProcessorPolicyButton");
        Automation::AutomationProperties::SetName(state->refreshBtn, hstring(tr_text(L"Refresh policy", L"刷新策略")));
        state->refreshBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) {
                CliRequest req;
                req.verb = CliVerb::Get;
                if (live->previewPathInput && !live->previewPathInput.Text().empty())
                    req.target = std::wstring(live->previewPathInput.Text());
                else if (live->rulePath && !live->rulePath.Text().empty())
                    req.target = std::wstring(live->rulePath.Text());
                live->execute_async(std::move(req), false,
                                    tr_text(L"Workspace preprocessor policy refreshed.",
                                            L"已刷新工作区透明预处理策略。"));
            }
        });
        Grid::SetColumn(state->refreshBtn, 1);
        topRow.Children().Append(state->refreshBtn);
        statusBody.Children().Append(topRow);

        state->surfaceSummary = raw_text(hstring(tr_text(L"Loading workspace preprocessor policy…", L"正在读取工作区透明预处理策略…")), 12);
        state->surfaceSummary.TextWrapping(TextWrapping::NoWrap);
        state->surfaceSummary.TextTrimming(TextTrimming::CharacterEllipsis);
        state->surfaceSummary.MaxLines(1);
        state->surfaceSummary.IsTextSelectionEnabled(true);
        apply_secondary_foreground(state->surfaceSummary);
        Automation::AutomationProperties::SetAutomationId(state->surfaceSummary, L"PreprocessorPolicySurfaceSummary");
        statusBody.Children().Append(state->surfaceSummary);

        state->scopeText = raw_text(hstring(format_execution_scope_message(state->surface, state->modeLabel, state->storageConfig, L"")), 12.5);
        state->scopeText.TextWrapping(TextWrapping::Wrap);
        state->scopeText.IsTextSelectionEnabled(true);
        state->scopeBar = InfoBar();
        state->scopeBar.IsClosable(false);
        state->scopeBar.IsOpen(true);
        state->scopeBar.Severity(InfoBarSeverity::Informational);
        state->scopeBar.Content(state->scopeText);
        Automation::AutomationProperties::SetAutomationId(state->scopeBar, L"PreprocessorScopeInfoBar");
        statusBody.Children().Append(state->scopeBar);

        state->progress = ProgressBar();
        state->progress.IsIndeterminate(true);
        state->progress.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(state->progress, L"PreprocessorProgressBar");
        statusBody.Children().Append(state->progress);

        state->statusText = raw_text(L"", 13);
        state->statusText.TextWrapping(TextWrapping::Wrap);
        state->statusText.IsTextSelectionEnabled(true);
        Automation::AutomationProperties::SetAutomationId(state->statusText, L"PreprocessorPolicyStatusText");
        Automation::AutomationProperties::SetLiveSetting(state->statusText, Automation::Peers::AutomationLiveSetting::Polite);

        state->statusBar = InfoBar();
        state->statusBar.IsClosable(false);
        state->statusBar.IsOpen(false);
        state->statusBar.Severity(InfoBarSeverity::Informational);
        state->statusBar.Content(state->statusText);
        Automation::AutomationProperties::SetAutomationId(state->statusBar, L"PreprocessorStatusInfoBar");
        statusBody.Children().Append(state->statusBar);

        host.Children().Append(make_themed_card(statusBody, L"PreprocessorStatusCard"));
    }

    // 1. Card 1 — Workspace Default Preprocessors
    {
        StackPanel defaultSection;
        defaultSection.Spacing(12);
        defaultSection.Children().Append(make_card_header(
            L"\uE9E9",
            tr_text(L"1. Workspace default preprocessors", L"1. 工作区默认预处理规则"),
            theme, state->accentIcons));

        auto defaultHint = raw_text(hstring(tr_text(
            L"All subfolders and files inherit these defaults unless overridden below. Large-file splitting (V2) is workspace-global and automatically applies to any file exceeding the threshold to stay under single-file size limits.",
            L"未单独配置规则的子文件夹与文件默认继承此处策略；大文件分块 (V2) 为工作区全局策略，开启后自动对超过阈值的文件生效以规避单文件大小上限，无需为单个文件单独设置。")), 12.5);
        apply_secondary_foreground(defaultHint);
        defaultSection.Children().Append(defaultHint);

        Grid defaultsGrid;
        defaultsGrid.ColumnSpacing(12);
        defaultsGrid.RowSpacing(10);

        // Tile 1: Compression
        StackPanel compTile;
        compTile.Spacing(4);
        auto defaultCompHeader = tr_text(L"Compression", L"压缩算法");
        state->defaultCompression = ComboBox();
        state->defaultCompression.Header(box_value(hstring(defaultCompHeader)));
        state->defaultCompression.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->defaultCompression, L"DefaultCompression");
        Automation::AutomationProperties::SetName(state->defaultCompression, hstring(defaultCompHeader));
        for (auto const& item : {
                 tr_text(L"Off (raw bytes)", L"关闭 (原始字节)"),
                 std::wstring(L"Gzip"),
                 std::wstring(L"Zstd")})
            state->defaultCompression.Items().Append(box_value(hstring(item)));
        state->defaultCompression.SelectedIndex(0);
        compTile.Children().Append(state->defaultCompression);
        state->defaultLevel = CompressionLevelEditor::create(state->defaultCompression, L"DefaultCompressionLevel", false);
        compTile.Children().Append(state->defaultLevel->body);

        // Tile 2: Large-File Split V2
        StackPanel splitTile;
        splitTile.Spacing(4);
        auto defaultSplitHeader = tr_text(L"Large-file split (V2, workspace global)", L"大文件分块 (V2，工作区全局)");
        state->defaultSplit = ComboBox();
        state->defaultSplit.Header(box_value(hstring(defaultSplitHeader)));
        state->defaultSplit.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->defaultSplit, L"DefaultSplitMode");
        Automation::AutomationProperties::SetName(state->defaultSplit, hstring(defaultSplitHeader));
        for (auto const& item : {
                 tr_text(L"Off", L"关闭"),
                 tr_text(L"rclone chunker (Simple JSON)", L"rclone chunker (Simple JSON)"),
                 tr_text(L"OpenList (.folder)", L"OpenList (.folder)")})
            state->defaultSplit.Items().Append(box_value(hstring(item)));
        state->defaultSplit.SelectedIndex(0);
        state->defaultSplit.SelectionChanged([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->update_split_sizing_visibility();
        });
        splitTile.Children().Append(state->defaultSplit);

        state->defaultSplitSizingRow = Grid();
        state->defaultSplitSizingRow.ColumnSpacing(8);
        state->defaultSplitSizingRow.Margin({0, 4, 0, 0});
        col_def(state->defaultSplitSizingRow, GridUnitType::Star);
        col_def(state->defaultSplitSizingRow, GridUnitType::Star);

        state->defaultSplitPartMib = make_split_part_combobox(
            L"DefaultSplitPartMib",
            tr_text(L"Chunk size (MiB, ×4)", L"分片大小（MiB，4 的整数倍）"));
        state->defaultSplitPartMib.SelectionChanged([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->update_default_split_detail_from_inputs();
        });
        state->defaultSplitPartMib.LostFocus([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->update_default_split_detail_from_inputs();
        });
        Grid::SetColumn(state->defaultSplitPartMib, 0);
        state->defaultSplitSizingRow.Children().Append(state->defaultSplitPartMib);

        state->defaultSplitThresholdMib = make_split_threshold_textbox(
            L"DefaultSplitThresholdMib",
            tr_text(L"Split threshold (MiB)", L"触发阈值（MiB）"));
        state->defaultSplitThresholdMib.TextChanged([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->update_default_split_detail_from_inputs();
        });
        Grid::SetColumn(state->defaultSplitThresholdMib, 1);
        state->defaultSplitSizingRow.Children().Append(state->defaultSplitThresholdMib);
        splitTile.Children().Append(state->defaultSplitSizingRow);

        state->defaultSplitDetail = raw_text(hstring(format_split_sizing_summary(
            kDefaultSplitThresholdBytes, kDefaultSplitPartBytes)), 11.5);
        apply_secondary_foreground(state->defaultSplitDetail);
        splitTile.Children().Append(state->defaultSplitDetail);
        state->splitChecksumEnabled=CheckBox();state->splitChecksumEnabled.Content(box_value(hstring(tr_text(L"Compatible external-tool checksums (optional)",L"兼容外部工具校验和（可选）"))));
        state->splitChecksumEnabled.IsChecked(false);Automation::AutomationProperties::SetAutomationId(state->splitChecksumEnabled,L"SplitChecksumCompatibility");splitTile.Children().Append(state->splitChecksumEnabled);
        state->splitChecksumRclone=ComboBox();state->splitChecksumRclone.Header(box_value(hstring(tr_text(L"rclone checksum algorithm",L"rclone 校验算法"))));
        for(auto value:{L"MD5",L"SHA1"})state->splitChecksumRclone.Items().Append(box_value(hstring(value)));
        state->splitChecksumRclone.SelectedIndex(0);Automation::AutomationProperties::SetAutomationId(state->splitChecksumRclone,L"SplitChecksumRcloneAlgorithm");splitTile.Children().Append(state->splitChecksumRclone);
        auto checksumNote=raw_text(hstring(tr_text(L"Off by default (BLAKE3). Adds one selected rclone checksum or OpenList SHA-256 only for the actual supported split format. Independent of protocol-required and encryption integrity checks.",L"默认关闭（BLAKE3）。仅在实际支持的分块格式上附加一种 rclone 校验和或 OpenList SHA-256，与协议强制校验、加密完整性独立。")),11.5);
        checksumNote.TextWrapping(TextWrapping::Wrap);apply_secondary_foreground(checksumNote);splitTile.Children().Append(checksumNote);
        state->splitChecksumStatus=raw_text(L"",11.5);state->splitChecksumStatus.TextWrapping(TextWrapping::Wrap);apply_secondary_foreground(state->splitChecksumStatus);splitTile.Children().Append(state->splitChecksumStatus);
        state->splitChecksumRefresh=button(hstring(tr_text(L"Refresh checksum preference",L"刷新兼容校验偏好")));
        state->splitChecksumSave=button(hstring(tr_text(L"Save checksum preference",L"保存兼容校验偏好")));
        Automation::AutomationProperties::SetAutomationId(state->splitChecksumRefresh,L"SplitChecksumObserveOwner");Automation::AutomationProperties::SetAutomationId(state->splitChecksumSave,L"SplitChecksumSavePreference");
        splitTile.Children().Append(state->splitChecksumRefresh);splitTile.Children().Append(state->splitChecksumSave);
        state->splitChecksumEnabled.Checked([weak=weakState](auto&&,auto&&){if(auto live=weak.lock();live&&!live->closed)live->update_checksum_owner_controls();});
        state->splitChecksumEnabled.Unchecked([weak=weakState](auto&&,auto&&){if(auto live=weak.lock();live&&!live->closed)live->update_checksum_owner_controls();});
        state->splitChecksumRclone.SelectionChanged([weak=weakState](auto&&,auto&&){if(auto live=weak.lock();live&&!live->closed)live->update_checksum_owner_controls();});
        state->splitChecksumRefresh.Click([weak=weakState](auto&&,auto&&){if(auto live=weak.lock();live&&!live->closed)live->checksum_owner_command(false);});
        state->splitChecksumSave.Click([weak=weakState](auto&&,auto&&){if(auto live=weak.lock();live&&!live->closed)live->checksum_owner_command(true);});
        state->show_checksum_owner_observation({});
        state->update_split_sizing_visibility();

        // Tile 3: Content Encryption
        auto cryptTile = make_toggle_tile(
            state->defaultCrypt,
            tr_text(L"Content encryption", L"内容加密"),
            tr_text(L"rclone / OpenList transparent crypt", L"rclone / OpenList 透明加密"),
            L"DefaultContentCrypt");
        state->keyPanel = ContentKeyPanel::create(state->dialog != nullptr);
        cryptTile.Children().Append(state->keyPanel->root);
        state->keyPanel->send = [weak=weakState](KeyAction action, std::shared_ptr<KeyInput> input) {
            if (auto live=weak.lock(); live && !live->closed) live->key_action(action, std::move(input));
        };
        state->defaultCrypt.Toggled([weak=weakState](auto&&,auto&&) {
            if (auto live=weak.lock(); live && !live->loadingCrypt && live->defaultCrypt &&
                live->defaultCrypt.IsOn() && live->keyPanel && !live->keyPanel->ready_or_guide())
                live->defaultCrypt.IsOn(false);
        });

        // Tile 4: Small-File Data Pack
        auto packTile = make_toggle_tile(
            state->defaultPack,
            tr_text(L"Small-file data pack (Experimental)", L"小文件打包（实验性特性）"),
            tr_text(L"Experimental immutable small-file packing. When provider-native recycle is selected, packed items do not support history or recycle; member references are unlisted and garbage collected. With qualified CloudSync-owned recycle, history/trash use logical references and physical space is reclaimed by garbage collection.",
                L"实验性不可变小文件打包。选择供应商原生回收站时，已打包文件不支持历史或回收，仅移除成员引用并由垃圾回收释放空间；选择已核验的 CloudSync 自有回收站时，历史和回收按逻辑引用管理，物理空间由垃圾回收释放。"),
            L"DefaultDataPack");

        // Tile 5: Encrypted Self-Hosted Preview
        auto previewTile = make_toggle_tile(
            state->defaultPreview,
            tr_text(L"Self-hosted encrypted preview", L"加密缩略图自托管"),
            tr_text(L"Generate & host encrypted thumbnails privately", L"加密缩略图自托管，避免明文泄露给网盘服务端"),
            L"DefaultSelfPreview");

        defaultsGrid.Children().Append(compTile);
        defaultsGrid.Children().Append(splitTile);
        defaultsGrid.Children().Append(cryptTile);
        defaultsGrid.Children().Append(packTile);
        defaultsGrid.Children().Append(previewTile);
        state->historyPanel=HistoryProcessorPanel::create();
        state->historyPanel->observationAvailable=state->surface==Surface::OrdinaryWorkspace&&state->isConnected&&!state->storageConfig.empty();
        state->historyPanel->requestRetention=[weak=weakState]{if(auto live=weak.lock();live&&!live->closed)live->save_history_inactive_retention();};
        state->historyPanel->requestSeed=[weak=weakState]{if(auto live=weak.lock();live&&!live->closed)live->seed_history_owner_policy();};
        state->historyPanel->requestQualification=[weak=weakState]{if(auto live=weak.lock();live&&!live->closed)live->qualify_history_owner();};
        state->historyPanel->requestObserve=[weak=weakState]{if(auto live=weak.lock();live&&!live->closed)live->observe_history_owner();};
        state->historyPanel->ordinaryPage->requestPage=[weak=weakState](auto q,auto ticket){
            if(auto live=weak.lock();live&&!live->closed)live->observe_ordinary_history_page(std::move(q),std::move(ticket));
        };
        state->historyPanel->referencePage->requestPage=[weak=weakState](auto q,auto scope,auto summary,uint64_t serial){
            if(auto live=weak.lock();live&&!live->closed)live->observe_history_reference_page(std::move(q),std::move(scope),std::move(summary),serial);
        };
        state->historyPanel->refresh();
        defaultsGrid.Children().Append(state->historyPanel->root);
        bind_responsive_two_column(defaultsGrid, {compTile, splitTile, cryptTile, packTile, previewTile,state->historyPanel->root}, 380.0);
        defaultSection.Children().Append(defaultsGrid);

        state->extraScopeHint = raw_text(hstring(tr_text(
            L"Compression and Content encryption can be changed at any time on this backend. Large-file split (V2), Small-file data pack, and Self-hosted encrypted preview require multi-object catalog sync and are currently active only on Direct S3 managed routes and Managed Local repositories.",
            L"当前存储后端已支持随时修改「压缩」与「内容加密」。「大文件分块 (V2)」「小文件打包」「加密缩略图自托管」属于多对象目录结构变换，目前仅在 Direct S3 托管路由与受管理本地仓库中生效，因此此处暂不可开启。")), 12);
        apply_secondary_foreground(state->extraScopeHint);
        state->extraScopeHint.TextWrapping(TextWrapping::Wrap);
        state->extraScopeHint.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(state->extraScopeHint, L"PreprocessorExtraScopeHint");
        defaultSection.Children().Append(state->extraScopeHint);

        state->initialRouteEnable=button(hstring(tr_text(L"Review initial Pack/Split activation…",L"检查初始打包/分块启用资格…")));
        Automation::AutomationProperties::SetAutomationId(state->initialRouteEnable,L"InitialRouteActivate");
        state->initialRouteStatus=raw_text(L"",12);state->initialRouteStatus.TextWrapping(TextWrapping::Wrap);apply_secondary_foreground(state->initialRouteStatus);
        state->initialRouteEnable.Click([weak=weakState](auto&&,auto&&){if(auto live=weak.lock();live&&!live->closed)live->initial_route_command();});
        defaultSection.Children().Append(state->initialRouteStatus);defaultSection.Children().Append(state->initialRouteEnable);
        state->update_initial_route_controls();

        auto saveDefaultLabel = tr_text(L"Save workspace defaults", L"保存工作区默认策略");
        state->saveDefaultBtn = button(hstring(saveDefaultLabel));
        state->saveDefaultBtn.HorizontalAlignment(HorizontalAlignment::Left);
        state->saveDefaultBtn.Padding({18, 9, 18, 9});
        apply_accent_style(state->saveDefaultBtn);
        Automation::AutomationProperties::SetAutomationId(state->saveDefaultBtn, L"PreprocessorSaveDefaults");
        Automation::AutomationProperties::SetName(state->saveDefaultBtn, hstring(saveDefaultLabel));
        state->saveDefaultBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) {
                CliRequest req;
                req.verb = CliVerb::SetDefault;
                if (live->defaultCrypt.IsOn() && live->keyPanel && !live->keyPanel->ready_or_guide()) return;
                req.compression = compression_default_token(live->defaultCompression.SelectedIndex());
                req.compressionLevel = live->defaultLevel->level;
                req.contentCrypt = live->defaultCrypt.IsOn() ? L"on" : L"off";
                bool packOn = live->defaultPack && live->defaultPack.IsOn();
                if (live->surface == Surface::OrdinaryWorkspace || packOn || live->lastDefaultPack) {
                    req.pack = packOn ? L"on" : L"off";
                } else {
                    req.pack = L"inherit";
                }
                req.selfPreview = live->defaultPreview.IsOn() ? L"on" : L"off";
                req.splitMode = split_default_token(live->defaultSplit.SelectedIndex());
                if (is_split_configured_mode(req.splitMode)) {
                    uint64_t threshBytes = 0, partBytes = 0;
                    std::wstring errCode;
                    if (!validate_split_inputs(live->defaultSplitPartMib, live->defaultSplitThresholdMib,
                                               threshBytes, partBytes, errCode)) {
                        live->set_status(friendly_error(errCode), InfoBarSeverity::Warning);
                        return;
                    }
                    req.hasSplitSizing = true;
                    req.splitThresholdBytes = threshBytes;
                    req.splitPartBytes = partBytes;
                }
                if (live->previewPathInput && !live->previewPathInput.Text().empty())
                    req.target = std::wstring(live->previewPathInput.Text());
                else if (live->rulePath && !live->rulePath.Text().empty())
                    req.target = std::wstring(live->rulePath.Text());
                live->execute_async(std::move(req), false,
                                    tr_text(L"Workspace default preprocessor policy saved.",
                                            L"工作区默认透明预处理策略已保存。"));
            }
        });
        defaultSection.Children().Append(state->saveDefaultBtn);

        host.Children().Append(make_themed_card(defaultSection, L"PreprocessorDefaultsCard"));
    }

    // 2. Card 2 — Per-Folder & Per-File Rules
    {
        StackPanel ruleSection;
        ruleSection.Spacing(12);
        ruleSection.Children().Append(make_card_header(
            L"\uE8B7",
            tr_text(L"2. Per-folder & per-file rules", L"2. 按子目录 / 单文件独立规则"),
            theme, state->accentIcons));

        auto ruleHint = raw_text(hstring(tr_text(
            L"Precedence: Workspace defaults → shallowest folder → deepest folder → exact file. Choose 'Inherit default' to keep parent settings or override any stage independently.",
            L"生效优先级：工作区默认 → 上级子目录 → 最深子目录 → 精确单文件。选择“继承默认”保留上级设置，或按阶段单独开启 / 关闭。")), 12.5);
        apply_secondary_foreground(ruleHint);
        ruleSection.Children().Append(ruleHint);

        // Scope + Path row
        Grid targetGrid;
        targetGrid.ColumnSpacing(12);
        targetGrid.RowSpacing(10);

        auto ruleKindHeader = tr_text(L"Rule scope", L"规则范围");
        state->ruleKind = ComboBox();
        state->ruleKind.Header(box_value(hstring(ruleKindHeader)));
        state->ruleKind.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->ruleKind, L"RuleTargetKind");
        Automation::AutomationProperties::SetName(state->ruleKind, hstring(ruleKindHeader));
        state->ruleKind.Items().Append(box_value(hstring(tr_text(L"Subfolder (recursive)", L"子文件夹（递归）"))));
        state->ruleKind.Items().Append(box_value(hstring(tr_text(L"Single file (exact)", L"单个文件（精确）"))));
        state->ruleKind.SelectedIndex(0);
        state->ruleKind.SelectionChanged([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock()) live->update_rule_compression_availability();
        });

        auto rulePathHeader = tr_text(L"Workspace-relative path", L"工作区相对路径");
        state->rulePath = TextBox();
        state->rulePath.Header(box_value(hstring(rulePathHeader)));
        state->rulePath.PlaceholderText(hstring(tr_text(L"e.g. archive/2026 or docs/report.pdf", L"例如 archive/2026 或 docs/report.pdf")));
        state->rulePath.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->rulePath, L"RuleRelativePath");
        Automation::AutomationProperties::SetName(state->rulePath, hstring(rulePathHeader));
        state->rulePath.KeyDown([weak = weakState](auto&&, Input::KeyRoutedEventArgs const& e) {
            if (e.Key() == Windows::System::VirtualKey::Enter) {
                if (auto live = weak.lock(); live && !live->closed) live->trigger_preview_target(L"", true);
                e.Handled(true);
            }
        });

        targetGrid.Children().Append(state->ruleKind);
        targetGrid.Children().Append(state->rulePath);
        bind_responsive_two_column(targetGrid, {state->ruleKind, state->rulePath}, 420.0);
        ruleSection.Children().Append(targetGrid);

        // Browse buttons row
        Grid pickerRow;
        pickerRow.ColumnSpacing(8);
        col_def(pickerRow, GridUnitType::Star);
        col_def(pickerRow, GridUnitType::Star);

        auto browseFolderLabel = tr_text(L"Pick subfolder…", L"选择子文件夹…");
        state->browseFolderBtn = button(hstring(browseFolderLabel));
        state->browseFolderBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->browseFolderBtn, L"BrowseSubfolderButton");
        Automation::AutomationProperties::SetName(state->browseFolderBtn, hstring(browseFolderLabel));
        state->browseFolderBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->browse_workspace_item(true);
        });
        Grid::SetColumn(state->browseFolderBtn, 0);
        pickerRow.Children().Append(state->browseFolderBtn);

        auto browseFileLabel = tr_text(L"Pick file…", L"选择文件…");
        state->browseFileBtn = button(hstring(browseFileLabel));
        state->browseFileBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->browseFileBtn, L"BrowseFileButton");
        Automation::AutomationProperties::SetName(state->browseFileBtn, hstring(browseFileLabel));
        state->browseFileBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->browse_workspace_item(false);
        });
        Grid::SetColumn(state->browseFileBtn, 1);
        pickerRow.Children().Append(state->browseFileBtn);
        ruleSection.Children().Append(pickerRow);

        // Tri-state override selectors (responsive 2-column grid)
        Grid stageGrid;
        stageGrid.ColumnSpacing(12);
        stageGrid.RowSpacing(10);

        auto ruleCompHeader = tr_text(L"Compression override", L"压缩覆写");
        state->ruleCompression = ComboBox();
        state->ruleCompression.Header(box_value(hstring(ruleCompHeader)));
        state->ruleCompression.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->ruleCompression, L"RuleCompression");
        Automation::AutomationProperties::SetName(state->ruleCompression, hstring(ruleCompHeader));
        for (auto const& item : {
                 tr_text(L"Inherit default", L"继承默认"),
                 tr_text(L"Off (raw bytes)", L"关闭 (原始字节)"),
                 std::wstring(L"Gzip"),
                 std::wstring(L"Zstd")})
            state->ruleCompression.Items().Append(box_value(hstring(item)));
        state->ruleCompression.SelectedIndex(0);

        auto ruleCryptHeader = tr_text(L"Encryption override", L"内容加密覆写");
        state->ruleCrypt = ComboBox();
        state->ruleCrypt.Header(box_value(hstring(ruleCryptHeader)));
        state->ruleCrypt.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->ruleCrypt, L"RuleContentCrypt");
        Automation::AutomationProperties::SetName(state->ruleCrypt, hstring(ruleCryptHeader));
        for (auto const& item : {
                 tr_text(L"Inherit default", L"继承默认"),
                 tr_text(L"On (encrypt)", L"开启加密"),
                 tr_text(L"Off (plaintext)", L"关闭 (明文)")})
            state->ruleCrypt.Items().Append(box_value(hstring(item)));
        state->ruleCrypt.SelectedIndex(0);
        state->ruleCrypt.SelectionChanged([weak=weakState](auto&&,auto&&) {
            if (auto live=weak.lock(); live && !live->loadingCrypt && live->ruleCrypt &&
                live->ruleCrypt.SelectedIndex()==1 && live->keyPanel && !live->keyPanel->ready_or_guide())
                live->ruleCrypt.SelectedIndex(0);
        });

        auto rulePackHeader = tr_text(L"Data pack override (Experimental)", L"小文件打包覆写（实验性特性）");
        state->rulePack = ComboBox();
        state->rulePack.Header(box_value(hstring(rulePackHeader)));
        state->rulePack.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->rulePack, L"RuleDataPack");
        Automation::AutomationProperties::SetName(state->rulePack, hstring(rulePackHeader));
        ToolTipService::SetToolTip(state->rulePack,box_value(hstring(tr_text(
            L"With native recycle selected, packed items have no history or recycle; only member references and garbage collection. Qualified CloudSync-owned recycle uses logical references.",
            L"选择原生回收路径时，已打包文件不支持历史或回收，仅移除成员引用并垃圾回收；已核验的 CloudSync 自有回收路径按逻辑引用管理。"))));
        for (auto const& item : {
                 tr_text(L"Inherit default", L"继承默认"),
                 tr_text(L"On (experimental packing)", L"开启实验性打包"),
                 tr_text(L"Off", L"关闭打包")})
            state->rulePack.Items().Append(box_value(hstring(item)));
        state->rulePack.SelectedIndex(0);

        auto rulePreviewHeader = tr_text(L"Self-hosted preview override", L"加密缩略图覆写");
        state->rulePreview = ComboBox();
        state->rulePreview.Header(box_value(hstring(rulePreviewHeader)));
        state->rulePreview.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->rulePreview, L"RuleSelfPreview");
        Automation::AutomationProperties::SetName(state->rulePreview, hstring(rulePreviewHeader));
        for (auto const& item : {
                 tr_text(L"Inherit default", L"继承默认"),
                 tr_text(L"On", L"开启自托管"),
                 tr_text(L"Off", L"关闭")})
            state->rulePreview.Items().Append(box_value(hstring(item)));
        state->rulePreview.SelectedIndex(0);

        StackPanel ruleCompTile;
        ruleCompTile.Spacing(4);
        ruleCompTile.Children().Append(state->ruleCompression);
        state->ruleLevel = CompressionLevelEditor::create(state->ruleCompression, L"RuleCompressionLevel", true);
        state->rulePath.TextChanged([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock()) live->update_rule_parent();
        });
        ruleCompTile.Children().Append(state->ruleLevel->body);
        stageGrid.Children().Append(ruleCompTile);
        stageGrid.Children().Append(state->ruleCrypt);
        stageGrid.Children().Append(state->rulePack);
        stageGrid.Children().Append(state->rulePreview);
        bind_responsive_two_column(stageGrid, {ruleCompTile, state->ruleCrypt, state->rulePack, state->rulePreview}, 420.0);
        ruleSection.Children().Append(stageGrid);

        state->ruleExtraScopeHint = raw_text(hstring(tr_text(
            L"Compression and Content encryption can be changed at any time on this backend. Small-file data pack and Self-hosted encrypted preview require multi-object catalog sync and are currently active only on Direct S3 managed routes and Managed Local repositories. Large-file split (V2) is configured globally in Section 1.",
            L"当前存储后端已支持随时修改「压缩」与「内容加密」。「小文件打包」「加密缩略图自托管」属于多对象目录结构变换，目前仅在 Direct S3 托管路由与受管理本地仓库中生效，因此此处暂不可开启。「大文件分块 (V2)」请在上方「1. 工作区默认预处理规则」中全局配置。")), 12);
        apply_secondary_foreground(state->ruleExtraScopeHint);
        state->ruleExtraScopeHint.TextWrapping(TextWrapping::Wrap);
        state->ruleExtraScopeHint.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(state->ruleExtraScopeHint, L"PreprocessorRuleExtraScopeHint");
        ruleSection.Children().Append(state->ruleExtraScopeHint);

        // Save / Reset rule buttons
        Grid ruleActions;
        ruleActions.ColumnSpacing(8);
        col_def(ruleActions, GridUnitType::Star);
        col_def(ruleActions, GridUnitType::Star);

        auto saveRuleLabel = tr_text(L"Save path rule", L"保存此路径规则");
        state->saveRuleBtn = button(hstring(saveRuleLabel));
        state->saveRuleBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
        apply_accent_style(state->saveRuleBtn);
        Automation::AutomationProperties::SetAutomationId(state->saveRuleBtn, L"SavePreprocessorRuleButton");
        Automation::AutomationProperties::SetName(state->saveRuleBtn, hstring(saveRuleLabel));
        state->saveRuleBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) {
                auto typed = std::wstring(live->rulePath.Text());
                if (typed.empty()) {
                    live->set_status(friendly_error(L"invalid-path-or-rule"), InfoBarSeverity::Warning);
                    return;
                }
                CliRequest req;
                req.verb = CliVerb::SetRule;
                req.kind = live->ruleKind.SelectedIndex() == 1 ? L"file" : L"directory";
                req.path = typed;
                req.compression = compression_rule_token(live->ruleCompression.SelectedIndex());
                live->ruleLevel->set_parent(compression_parent(live->lastSnapshot, typed));
                req.compressionLevel = live->ruleLevel->level;
                req.contentCrypt = tri_bool_token(live->ruleCrypt.SelectedIndex());
                if (req.contentCrypt == L"on" && live->keyPanel && !live->keyPanel->ready_or_guide()) return;
                req.pack = tri_bool_token(live->rulePack.SelectedIndex());
                req.selfPreview = tri_bool_token(live->rulePreview.SelectedIndex());
                req.splitMode = L"inherit";
                req.hasSplitSizing = false;
                req.target = typed;
                live->execute_async(std::move(req), true,
                                    tr_text(L"Path preprocessor rule saved.",
                                            L"此路径的独立预处理规则已保存。"));
            }
        });
        Grid::SetColumn(state->saveRuleBtn, 0);
        ruleActions.Children().Append(state->saveRuleBtn);

        auto resetRuleLabel = tr_text(L"Reset to inherit", L"恢复继承");
        state->resetRuleBtn = button(hstring(resetRuleLabel));
        state->resetRuleBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->resetRuleBtn, L"ResetPathToInheritButton");
        Automation::AutomationProperties::SetName(state->resetRuleBtn, hstring(resetRuleLabel));
        state->resetRuleBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) {
                auto typed = std::wstring(live->rulePath.Text());
                if (typed.empty()) {
                    live->set_status(friendly_error(L"invalid-path-or-rule"), InfoBarSeverity::Warning);
                    return;
                }
                CliRequest req;
                req.verb = CliVerb::RemoveRule;
                req.kind = live->ruleKind.SelectedIndex() == 1 ? L"file" : L"directory";
                req.path = typed;
                req.target = typed;
                live->execute_async(std::move(req), true,
                                    tr_text(L"Override removed; path now inherits workspace defaults.",
                                            L"已移除覆盖规则，该路径已恢复继承上级 / 工作区默认策略。"));
            }
        });
        Grid::SetColumn(state->resetRuleBtn, 1);
        ruleActions.Children().Append(state->resetRuleBtn);
        ruleSection.Children().Append(ruleActions);

        auto reconcileRuleLabel = tr_text(L"Reconcile existing files now", L"立即一致化已有文件");
        state->reconcileRuleBtn = button(hstring(reconcileRuleLabel));
        state->reconcileRuleBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->reconcileRuleBtn, L"ReconcilePreprocessorRuleButton");
        Automation::AutomationProperties::SetName(state->reconcileRuleBtn, hstring(reconcileRuleLabel));
        state->reconcileRuleBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed && !live->busy && live->is_configured()) {
                CliRequest req;
                req.verb = CliVerb::ReconcileDirectory;
                req.workspace = live->workspace;
                req.state = live->stateDir;
                req.storageConfig = live->storageConfig;
                auto typed = std::wstring(live->rulePath.Text());
                req.target = typed.empty() ? live->workspace.wstring() : typed;
                live->set_busy(true);
                auto json = build_ipc_policy_request(req);
                [weak, json = std::move(json)]() -> winrt::fire_and_forget {
                    winrt::apartment_context ui;
                    std::string response;
                    std::wstring error;
                    bool ok = false;
                    co_await winrt::resume_background();
                    try {
                        ok = desktop_ipc::processor_policy_json(json, response, error, 60000);
                    } catch (...) {
                        ok = false;
                    }
                    co_await ui;
                    if (auto self = weak.lock(); self && !self->closed) {
                        self->set_busy(false);
                        if (ok) {
                            self->set_status(
                                tr_text(L"Started reconciling preprocessor state. Only files differing from current rules will be re-processed and uploaded.",
                                        L"已开始一致化前处理状态，将仅重新处理并上传与当前规则不一致的已有文件。"),
                                InfoBarSeverity::Success);
                        } else {
                            self->set_status(
                                error.empty()
                                    ? tr_text(L"Couldn't start preprocessor reconciliation. Check workspace connection and try again.",
                                              L"无法启动前处理一致化。请检查工作区连接状态后重试。")
                                    : error,
                                InfoBarSeverity::Error);
                        }
                    }
                }();
            }
        });
        ruleSection.Children().Append(state->reconcileRuleBtn);

        ruleSection.Children().Append(separator());

        // Active rules list sub-section
        Grid listHeader;
        listHeader.ColumnSpacing(8);
        col_def(listHeader, GridUnitType::Star);
        col_def(listHeader, GridUnitType::Auto);

        auto listTitle = raw_text(hstring(tr_text(L"Active path rules", L"已配置的独立规则")), 14, true);
        listTitle.VerticalAlignment(VerticalAlignment::Center);
        Grid::SetColumn(listTitle, 0);
        listHeader.Children().Append(listTitle);

        state->rulesCountPill = make_pill(tr_text(L"0 rules", L"0 条规则"), PillTone::Neutral, theme, L"PreprocessorRulesCountPill");
        Grid::SetColumn(state->rulesCountPill.border, 1);
        listHeader.Children().Append(state->rulesCountPill.border);
        ruleSection.Children().Append(listHeader);

        state->emptyRulesHint = raw_text(hstring(tr_text(
            L"No per-folder or per-file overrides yet. All paths inherit workspace defaults.",
            L"当前尚未配置子目录或单文件独立规则，所有路径均继承工作区默认策略。")), 12);
        apply_secondary_foreground(state->emptyRulesHint);
        ruleSection.Children().Append(state->emptyRulesHint);

        state->ruleList = ListView();
        state->ruleList.SelectionMode(ListViewSelectionMode::Single);
        state->ruleList.MaxHeight(state->embedded ? 220 : 170);
        state->ruleList.Padding({0, 2, 0, 2});
        state->ruleList.CornerRadius({8, 8, 8, 8});
        state->ruleList.HorizontalAlignment(HorizontalAlignment::Stretch);
        state->ruleList.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->ruleList, L"ProcessorPolicyRuleList");
        Automation::AutomationProperties::SetName(state->ruleList, hstring(tr_text(
            L"Active per-folder and per-file rules",
            L"已配置的子目录与单文件独立规则列表")));
        state->ruleList.SelectionChanged([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) {
                if (live->suppressRuleSelection || live->busy) return;
                int idx = live->ruleList.SelectedIndex();
                if (live->removeSelectedBtn) {
                    live->removeSelectedBtn.IsEnabled(live->qualifiedSnapshot && live->lastSnapshot.formatEditable && idx >= 0);
                }
                if (idx >= 0 && static_cast<size_t>(idx) < live->currentRules.size()) {
                    auto const& chosen = live->currentRules[static_cast<size_t>(idx)];
                    live->load_rule_into_form(chosen);
                    if (live->previewPathInput) live->previewPathInput.Text(hstring(chosen.path));
                    live->set_status(
                        tr_text(L"Selected rule loaded into editor. Select 'Check effective policy' below to preview the resolved pipeline.",
                                L"已将选中规则载入编辑器；点击下方“检查生效策略”可实时预览合并后的流水线。"),
                        InfoBarSeverity::Informational);
                }
            }
        });
        ruleSection.Children().Append(state->ruleList);

        auto removeSelectedLabel = tr_text(L"Delete selected rule", L"删除选中规则");
        state->removeSelectedBtn = button(hstring(removeSelectedLabel));
        state->removeSelectedBtn.IsEnabled(false);
        state->removeSelectedBtn.HorizontalAlignment(HorizontalAlignment::Left);
        state->removeSelectedBtn.Foreground(critical_brush(theme));
        state->removeSelectedBtn.BorderBrush(danger_border_brush(theme));
        Automation::AutomationProperties::SetAutomationId(state->removeSelectedBtn, L"RemoveSelectedProcessorRuleButton");
        Automation::AutomationProperties::SetName(state->removeSelectedBtn, hstring(removeSelectedLabel));
        state->removeSelectedBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) {
                int idx = live->ruleList.SelectedIndex();
                if (idx < 0 || static_cast<size_t>(idx) >= live->currentRules.size()) return;
                auto chosen = live->currentRules[static_cast<size_t>(idx)];
                CliRequest req;
                req.verb = CliVerb::RemoveRule;
                req.kind = chosen.kind;
                req.path = chosen.path;
                req.target = chosen.path;
                live->execute_async(std::move(req), true,
                                    tr_text(L"Selected preprocessor rule deleted.",
                                            L"已删除选中的独立预处理规则。"));
            }
        });
        ruleSection.Children().Append(state->removeSelectedBtn);

        host.Children().Append(make_themed_card(ruleSection, L"PreprocessorRulesCard"));
    }

    // 3. Card 3 — Live Effective Pipeline Preview & Tester
    {
        StackPanel previewSection;
        previewSection.Spacing(10);
        previewSection.Children().Append(make_card_header(
            L"\uE721",
            tr_text(L"3. Live effective pipeline preview", L"3. 路径生效策略预览与测试"),
            theme, state->accentIcons));

        auto previewHint = raw_text(hstring(tr_text(
            L"Enter any workspace-relative path (or leave blank for workspace root) to preview the resolved compression → encryption → pack / split pipeline and expected File Explorer badges.",
            L"输入任意工作区相对路径（留空则测试根目录），实时预览继承合并后的“压缩 → 加密 → 打包 / 分块”流水线与资源管理器预期状态角标。")), 12.5);
        apply_secondary_foreground(previewHint);
        previewSection.Children().Append(previewHint);

        Grid previewQueryRow;
        previewQueryRow.ColumnSpacing(8);
        col_def(previewQueryRow, GridUnitType::Star);
        col_def(previewQueryRow, GridUnitType::Auto);

        state->previewPathInput = TextBox();
        state->previewPathInput.PlaceholderText(hstring(tr_text(
            L"e.g. archive/2026/photo.jpg (blank = root)",
            L"例如 archive/2026/photo.jpg（留空测试根目录）")));
        state->previewPathInput.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->previewPathInput, L"PreviewTargetPathInput");
        Automation::AutomationProperties::SetName(state->previewPathInput, hstring(tr_text(L"Target path to preview", L"要预览生效策略的目标路径")));
        state->previewPathInput.KeyDown([weak = weakState](auto&&, Input::KeyRoutedEventArgs const& e) {
            if (e.Key() == Windows::System::VirtualKey::Enter) {
                if (auto live = weak.lock(); live && !live->closed) live->trigger_preview_target();
                e.Handled(true);
            }
        });
        Grid::SetColumn(state->previewPathInput, 0);
        previewQueryRow.Children().Append(state->previewPathInput);

        auto previewTargetLabel = tr_text(L"Check effective policy", L"检查生效策略");
        state->previewTargetBtn = button(hstring(previewTargetLabel));
        state->previewTargetBtn.VerticalAlignment(VerticalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(state->previewTargetBtn, L"PreviewEffectivePolicyButton");
        Automation::AutomationProperties::SetName(state->previewTargetBtn, hstring(previewTargetLabel));
        state->previewTargetBtn.Click([weak = weakState](auto&&, auto&&) {
            if (auto live = weak.lock(); live && !live->closed) live->trigger_preview_target();
        });
        Grid::SetColumn(state->previewTargetBtn, 1);
        previewQueryRow.Children().Append(state->previewTargetBtn);
        previewSection.Children().Append(previewQueryRow);

        // Recessed preview panel
        StackPanel previewContent;
        previewContent.Spacing(8);

        state->previewSubject = raw_text(hstring(tr_text(L"No path checked yet", L"尚未检查目标路径")), 13, true);
        previewContent.Children().Append(state->previewSubject);

        state->previewPipelineRow = StackPanel();
        state->previewPipelineRow.Orientation(Orientation::Horizontal);
        state->previewPipelineRow.Spacing(6);
        Automation::AutomationProperties::SetAutomationId(state->previewPipelineRow, L"ResolvedPipelineChain");
        ScrollViewer pipelineScroll;
        pipelineScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Auto);
        pipelineScroll.HorizontalScrollMode(ScrollMode::Auto);
        pipelineScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Disabled);
        pipelineScroll.VerticalScrollMode(ScrollMode::Disabled);
        pipelineScroll.Content(state->previewPipelineRow);
        previewContent.Children().Append(pipelineScroll);

        state->previewRouteText = raw_text(hstring(tr_text(L"Thumbnail route: —", L"缩略图路由：—")), 12.5);
        apply_secondary_foreground(state->previewRouteText);
        Automation::AutomationProperties::SetAutomationId(state->previewRouteText, L"ResolvedPreviewRoute");
        previewContent.Children().Append(state->previewRouteText);

        state->previewGlyphsText = raw_text(hstring(tr_text(L"Expected Explorer badges: —", L"资源管理器预期角标：—")), 12.5);
        apply_secondary_foreground(state->previewGlyphsText);
        Automation::AutomationProperties::SetAutomationId(state->previewGlyphsText, L"ResolvedExplorerGlyphs");
        previewContent.Children().Append(state->previewGlyphsText);

        state->resolvedSummary = raw_text(hstring(format_effective_summary(TargetView{})), 12);
        state->resolvedSummary.TextWrapping(TextWrapping::Wrap);
        state->resolvedSummary.IsTextSelectionEnabled(true);
        apply_secondary_foreground(state->resolvedSummary);
        Automation::AutomationProperties::SetAutomationId(state->resolvedSummary, L"ResolvedEffectiveSummary");
        Automation::AutomationProperties::SetLiveSetting(state->resolvedSummary, Automation::Peers::AutomationLiveSetting::Polite);
        previewContent.Children().Append(state->resolvedSummary);

        bool dark = (theme == ElementTheme::Dark);
        state->previewBox = Border();
        state->previewBox.CornerRadius({8, 8, 8, 8});
        state->previewBox.BorderThickness({1, 1, 1, 1});
        state->previewBox.Padding({14, 12, 14, 12});
        state->previewBox.Background(lookup_theme_brush(L"SubtleFillColorSecondaryBrush", brush(128, 128, 128, dark ? 24 : 16)));
        state->previewBox.BorderBrush(lookup_theme_brush(L"CardStrokeColorDefaultBrush", brush(128, 128, 128, dark ? 64 : 44)));
        state->previewBox.Child(previewContent);
        previewSection.Children().Append(state->previewBox);

        state->render_target_preview(TargetView{});
        host.Children().Append(make_themed_card(previewSection, L"PreprocessorPreviewCard"));
    }
}

// ============================================================================
// Embeddable Settings Page API (for top-level "Preprocessors" / "前处理器" tab)
// ============================================================================
struct EmbeddedPageHost {
    FrameworkElement root{nullptr};
    std::shared_ptr<EditorState> state;

    void refresh(
        fs::path workspace,
        fs::path stateDir,
        std::wstring storageConfig = L"",
        std::wstring modeLabel = L"",
        bool isConnected = false,
        std::wstring targetPath = L"")
    {
        if (!state || state->closed) return;
        if (!workspace.empty() && stateDir.empty()) {
            auto defState = setup_ui::default_index_directory(workspace.wstring());
            if (!defState.empty()) stateDir = fs::path(defState);
        }
        if (is_native_server_mode_label(modeLabel)) {
            storageConfig.clear();
        }
        bool bindingChanged =
            state->workspace != workspace ||
            state->stateDir != stateDir ||
            state->storageConfig != storageConfig;

        state->surface = Surface::OrdinaryWorkspace;
        state->workspace = std::move(workspace);
        state->stateDir = std::move(stateDir);
        state->storageConfig = std::move(storageConfig);
        state->modeLabel = std::move(modeLabel);
        state->isConnected = isConnected;
        if(state->historyPanel){
            state->historyPanel->observationAvailable=isConnected&&!state->storageConfig.empty();
            if(bindingChanged||!isConnected){state->historySeedBinding={};state->historyRetentionBinding={};state->historyPanel->retentionAvailable=false;state->historyQualificationReceipt.reset();state->historyPanel->seedAvailable=false;state->historyQualificationBinding={};state->historyPanel->qualificationAvailable=false;state->historyPanel->load({}, {},false);}
            state->historyPanel->refresh();
        }
        if (bindingChanged && state->keyPanel) {
            state->keyPanel->dismiss();
            state->keyPanel->update(processor_keys::State::Unsupported);
            state->focusKeyPending = false;
        }

        state->update_configured_visibility();
        if (!state->is_configured()) {
            ++state->requestEpoch;
            state->qualifiedSnapshot = false;
            state->pendingRefresh = false;
            state->pendingTarget.clear();
            state->set_busy(false);
            return;
        }

        state->update_header_badges(
            bindingChanged ? nullptr : (state->lastSnapshot.success ? &state->lastSnapshot : nullptr),
            (!bindingChanged && state->lastSnapshot.success) ? EditorState::HeaderLoadState::Loaded : EditorState::HeaderLoadState::Loading);

        if (bindingChanged) {
            ++state->requestEpoch;
            state->qualifiedSnapshot = false;
            state->lastSnapshot = {};
            state->policyRevision = 0;
            state->splitRevision = 0;
            state->lastDefaultPack = false;
            state->currentRules.clear();
            if (state->defaultCompression) state->defaultCompression.SelectedIndex(0);
            if (state->defaultLevel) state->defaultLevel->load(L"off", 0);
            if (state->defaultCrypt) state->defaultCrypt.IsOn(false);
            if (state->defaultPack) state->defaultPack.IsOn(false);
            if (state->defaultPreview) state->defaultPreview.IsOn(false);
            if (state->defaultSplit) state->defaultSplit.SelectedIndex(0);
            state->show_checksum_owner_observation({});
            set_editable_combo_mib(state->defaultSplitPartMib, kDefaultSplitPartBytes / kMiB);
            if (state->defaultSplitThresholdMib) state->defaultSplitThresholdMib.Text(std::to_wstring(kDefaultSplitThresholdBytes / kMiB));
            if (state->ruleKind) state->ruleKind.SelectedIndex(0);
            if (state->rulePath) state->rulePath.Text(L"");
            if (state->ruleCompression) state->ruleCompression.SelectedIndex(0);
            if (state->ruleLevel) {
                state->ruleLevel->set_parent({});
                state->ruleLevel->load(L"inherit", -1);
            }
            if (state->ruleCrypt) state->ruleCrypt.SelectedIndex(0);
            if (state->rulePack) state->rulePack.SelectedIndex(0);
            if (state->rulePreview) state->rulePreview.SelectedIndex(0);
            state->update_split_sizing_visibility();
            if (state->previewPathInput) state->previewPathInput.Text(L"");
            if (state->surfaceSummary) {
                state->surfaceSummary.Text(hstring(tr_text(
                    L"Loading workspace preprocessor policy…",
                    L"正在读取工作区透明预处理策略…")));
            }
            state->render_rule_list({});
            state->render_target_preview({});
            state->set_busy(state->busy);
        }
        if (state->busy) {
            state->pendingRefresh = true;
            state->pendingTarget = std::move(targetPath);
            return;
        }

        CliRequest req;
        req.verb = CliVerb::Get;
        req.target = targetPath;
        state->execute_async(
            std::move(req),
            !targetPath.empty(),
            targetPath.empty()
                ? tr_text(L"Workspace preprocessor policy loaded.", L"已加载工作区透明预处理策略。")
                : tr_text(L"Loaded preprocessor policy for the selected path.", L"已加载所选路径的透明预处理策略。"));
    }

    void focus_target(std::wstring targetPath) {
        if (!state || state->closed || !state->is_configured() || targetPath.empty()) return;
        if (state->busy) {
            state->pendingRefresh = true;
            state->pendingTarget = std::move(targetPath);
            return;
        }
        CliRequest req;
        req.verb = CliVerb::Get;
        req.target = std::move(targetPath);
        state->execute_async(
            std::move(req),
            true,
            tr_text(L"Focused path received from File Explorer.",
                    L"已定位到资源管理器传入的目标路径。"));
    }

    void focus_content_key() {
        if (state && !state->closed) state->focus_content_key();
    }

    void set_owner(Window ownerWindow) {
        if (!state || state->closed) return;
        state->ownerHwnd = ownerWindow ? hwnd(ownerWindow) : nullptr;
    }

    void set_master(std::wstring master) {
        if (!state || state->closed) return;
        state->wipe_master();
        state->master = std::move(master);
    }

    bool is_busy() const noexcept {
        return state && !state->closed && state->busy;
    }

    // Settings navigation and window hiding do not necessarily destroy the
    // WinUI subtree. Cancel its precise read-only request at that boundary.
    void cancel_history_browse() noexcept {
        if(state&&state->historyPanel){
            try{state->historyPanel->cancel_ordinary_request();}catch(...){}
        }
    }

    void dispose() noexcept {
        if (state) {
            state->closed = true;
            ++state->requestEpoch;
            state->wipe_master();
            state->clear_controls();
        }
        root = nullptr;
    }

    ~EmbeddedPageHost() { dispose(); }
};

inline std::shared_ptr<EmbeddedPageHost> build_embedded_page(
    Window ownerWindow,
    std::function<void()> onSaved = nullptr,
    std::function<void()> onOpenWorkspaces = nullptr,
    std::function<void()> onOpenSetupWizard = nullptr)
{
    auto host = std::make_shared<EmbeddedPageHost>();
    auto state = std::make_shared<EditorState>();
    state->embedded = true;
    state->surface = Surface::OrdinaryWorkspace;
    state->ownerHwnd = ownerWindow ? hwnd(ownerWindow) : nullptr;
    state->onSavedCallback = std::move(onSaved);
    state->onOpenWorkspacesCallback = std::move(onOpenWorkspaces);
    state->onOpenSetupWizardCallback = std::move(onOpenSetupWizard);
    host->state = state;

    ElementTheme initialTheme = ElementTheme::Default;
    if (ownerWindow && ownerWindow.Content()) {
        if (auto rootEl = ownerWindow.Content().try_as<FrameworkElement>()) {
            initialTheme = rootEl.ActualTheme();
        }
    }

    StackPanel pageRoot;
    pageRoot.Spacing(14);
    pageRoot.Padding({24, 20, 24, 24});
    pageRoot.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(pageRoot, L"PreprocessorsSettingsPage");
    state->themeRoot = pageRoot;

    // Top-level page header matching CloudSyncDesktop Settings tabs
    auto titleBlock = raw_text(hstring(tr_text(L"Preprocessors", L"前处理器")), 27, true);
    Automation::AutomationProperties::SetAutomationId(titleBlock, L"PreprocessorPageTitle");
    pageRoot.Children().Append(titleBlock);

    auto subtitleBlock = raw_text(hstring(tr_text(
        L"Configure workspace defaults and per-folder / per-file transparent compression, encryption, small-file packing, self-hosted previews, and large-file splitting.",
        L"统一管理工作区默认及按子文件夹 / 单文件的透明压缩、内容加密、小文件打包、加密缩略图自托管与大文件分块规则。")), 13);
    apply_secondary_foreground(subtitleBlock);
    pageRoot.Children().Append(subtitleBlock);

    // Clean Fluent empty-state card shown when no workspace is configured yet
    auto weakState = std::weak_ptr<EditorState>(state);
    // An async review may not show/confirm on a detached settings tab,
    // even when the user returns to that same workspace a moment later.
    pageRoot.Unloaded([weak=weakState](auto&&,auto&&){if(auto live=weak.lock())++live->initialRouteReviewGeneration;});
    StackPanel emptyBody;
    emptyBody.Spacing(12);
    emptyBody.Padding({4, 6, 4, 6});

    StackPanel emptyHeader;
    emptyHeader.Orientation(Orientation::Horizontal);
    emptyHeader.Spacing(12);
    auto emptyIcon = glyph(L"\uE9E9", 26);
    emptyIcon.Foreground(accent_brush(initialTheme));
    emptyIcon.VerticalAlignment(VerticalAlignment::Center);
    state->accentIcons.push_back(emptyIcon);
    auto emptyTitle = raw_text(hstring(tr_text(L"No workspace configured yet", L"尚未配置同步工作区")), 17, true);
    emptyTitle.VerticalAlignment(VerticalAlignment::Center);
    emptyHeader.Children().Append(emptyIcon);
    emptyHeader.Children().Append(emptyTitle);
    emptyBody.Children().Append(emptyHeader);

    auto emptyDesc = raw_text(hstring(tr_text(
        L"Configure your local sync folder and cloud storage backend in Workspaces or run the Setup Wizard first. Once a workspace is configured, you can edit transparent preprocessor rules and test effective pipelines here.",
        L"请先在“工作区”页面完成本地同步目录与云端存储配置，或运行设置向导。配置完成后即可在此编辑透明预处理规则并实时预览各路径的生效流水线。")), 13);
    apply_secondary_foreground(emptyDesc);
    emptyBody.Children().Append(emptyDesc);

    if (state->onOpenWorkspacesCallback || state->onOpenSetupWizardCallback) {
        StackPanel emptyActions;
        emptyActions.Orientation(Orientation::Horizontal);
        emptyActions.Spacing(10);
        if (state->onOpenWorkspacesCallback) {
            auto openWsLabel = tr_text(L"Open Workspaces", L"前往工作区设置");
            auto openWsBtn = button(hstring(openWsLabel));
            apply_accent_style(openWsBtn);
            Automation::AutomationProperties::SetAutomationId(openWsBtn, L"PreprocessorEmptyOpenWorkspaces");
            Automation::AutomationProperties::SetName(openWsBtn, hstring(openWsLabel));
            openWsBtn.Click([weak = weakState](auto&&, auto&&) {
                if (auto live = weak.lock(); live && !live->closed && live->onOpenWorkspacesCallback) {
                    try { live->onOpenWorkspacesCallback(); } catch (...) {}
                }
            });
            emptyActions.Children().Append(openWsBtn);
        }
        if (state->onOpenSetupWizardCallback) {
            auto openWizLabel = tr_text(L"Run Setup Wizard", L"运行设置向导");
            auto openWizBtn = button(hstring(openWizLabel));
            Automation::AutomationProperties::SetAutomationId(openWizBtn, L"PreprocessorEmptyOpenWizard");
            Automation::AutomationProperties::SetName(openWizBtn, hstring(openWizLabel));
            openWizBtn.Click([weak = weakState](auto&&, auto&&) {
                if (auto live = weak.lock(); live && !live->closed && live->onOpenSetupWizardCallback) {
                    try { live->onOpenSetupWizardCallback(); } catch (...) {}
                }
            });
            emptyActions.Children().Append(openWizBtn);
        }
        emptyBody.Children().Append(emptyActions);
    }

    state->emptyStateCard = make_themed_card(emptyBody, L"PreprocessorEmptyStateCard");
    pageRoot.Children().Append(state->emptyStateCard);

    // Configured workspace editor stack
    state->configuredHost = StackPanel();
    state->configuredHost.Spacing(14);
    state->configuredHost.HorizontalAlignment(HorizontalAlignment::Stretch);
    populate_editor_cards(state, state->configuredHost, initialTheme, true);
    pageRoot.Children().Append(state->configuredHost);

    // Theme-change listener for live Dark/Light adaptation
    pageRoot.ActualThemeChanged([weak = weakState](FrameworkElement const& sender, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) {
            live->refresh_theme(sender.ActualTheme());
        }
    });

    state->update_configured_visibility();
    state->set_busy(false);
    host->root = pageRoot;
    return host;
}

// ============================================================================
// Modal Dialog API (Managed Local & Explorer shell verb 7a48)
// ============================================================================
inline std::weak_ptr<EditorState> g_active_dialog;

inline bool retarget_open_dialog(
    std::wstring const& targetPath,
    Surface surface,
    fs::path const& workspace,
    fs::path const& stateDir,
    HWND owner)
{
    if (auto active = g_active_dialog.lock()) {
        if (!active->closed && !targetPath.empty() &&
            active->surface == surface && active->workspace == workspace &&
            active->stateDir == stateDir && active->ownerHwnd == owner) {
            if (active->busy) {
                active->pendingRefresh = true;
                active->pendingTarget = targetPath;
                return true;
            }
            CliRequest req;
            req.verb = CliVerb::Get;
            req.target = targetPath;
            active->execute_async(std::move(req), true,
                                  tr_text(L"Focused path received from File Explorer.",
                                          L"已定位到资源管理器传入的目标路径。"));
            return true;
        }
    }
    return false;
}

inline winrt::fire_and_forget show_dialog(
    Window ownerWindow,
    Surface surface,
    fs::path workspace,
    fs::path stateDir,
    std::wstring initialTarget = L"",
    std::wstring master = L"",
    std::function<void()> onSaved = nullptr,
    std::wstring storageConfig = L"",
    std::wstring modeLabel = L"",
    std::function<void()> onClosed = nullptr,
    bool isConnected = false,
    std::wstring ownerProfileId = L"")
{
    managed_master_cache::Wipe inputMasterWipe{master};
    struct CloseNotifier {
        std::function<void()> cb;
        ~CloseNotifier() {
            if (cb) {
                try { cb(); } catch (...) {}
            }
        }
    } closeGuard{std::move(onClosed)};

    if (!ownerWindow || !ownerWindow.Content()) co_return;
    if (surface == Surface::OrdinaryWorkspace) {
        if (!workspace.empty() && stateDir.empty()) {
            auto defState = setup_ui::default_index_directory(workspace.wstring());
            if (!defState.empty()) stateDir = fs::path(defState);
        }
        if (is_native_server_mode_label(modeLabel)) {
            storageConfig.clear();
        }
    }
    if (retarget_open_dialog(initialTarget, surface, workspace, stateDir, hwnd(ownerWindow))) co_return;
    if (auto existing = g_active_dialog.lock(); existing && !existing->closed) co_return;

    auto state = std::make_shared<EditorState>();
    state->embedded = false;
    state->surface = surface;
    state->workspace = std::move(workspace);
    state->stateDir = std::move(stateDir);
    state->storageConfig = std::move(storageConfig);state->ownerProfileId=std::move(ownerProfileId);
    state->modeLabel = std::move(modeLabel);
    state->isConnected = isConnected;
    state->master = master;
    state->ownerHwnd = hwnd(ownerWindow);
    state->onSavedCallback = std::move(onSaved);
    g_active_dialog = state;

    auto rootElement = ownerWindow.Content().as<FrameworkElement>();
    auto theme = rootElement.ActualTheme();
    double ownerWidth = rootElement.ActualWidth();
    double dialogMaxWidth = (std::isfinite(ownerWidth) && ownerWidth > 0.0)
        ? std::clamp(ownerWidth - 40.0, 360.0, 740.0)
        : 720.0;

    ContentDialog dialog;
    dialog.XamlRoot(rootElement.XamlRoot());
    dialog.RequestedTheme(theme);
    dialog.Resources().Insert(box_value(L"ContentDialogMaxWidth"), box_value(dialogMaxWidth));
    dialog.Title(box_value(hstring(tr_text(
        L"Transparent preprocessor policy",
        L"透明预处理策略（工作区默认 / 子文件夹 / 单文件）"))));
    dialog.CloseButtonText(hstring(tr_text(L"Close", L"关闭")));
    dialog.DefaultButton(ContentDialogButton::None);
    Automation::AutomationProperties::SetAutomationId(dialog, L"PreprocessorPolicyDialog");
    state->dialog = dialog;
    state->themeRoot = dialog;
    if (state->keyPanel) state->keyPanel->insideOuterDialog = true;
    auto weakState = std::weak_ptr<EditorState>(state);
    dialog.Closing([weak = weakState](auto&&, auto const& args) {
        if (auto live = weak.lock()) {
            if (live->busy && live->mutating) {
                args.Cancel(true);
                return;
            }
            live->closed = true;
            ++live->requestEpoch;
            if(live->historyPanel){try{live->historyPanel->close();}catch(...){}}
        }
    });

    // Pinned top header (outside ScrollViewer) so badges, Refresh, Progress, and InfoBars stay above the fold.
    Grid outer;
    outer.RowSpacing(10);
    outer.HorizontalAlignment(HorizontalAlignment::Stretch);
    outer.MaxWidth(680);
    row_def(outer, GridUnitType::Auto);
    row_def(outer, GridUnitType::Star);

    StackPanel topHeader;
    topHeader.Spacing(8);

    Grid headerRow;
    headerRow.ColumnSpacing(8);
    col_def(headerRow, GridUnitType::Star);
    col_def(headerRow, GridUnitType::Auto);

    StackPanel badgeStack;
    badgeStack.Spacing(4);
    StackPanel pillRow;
    pillRow.Orientation(Orientation::Horizontal);
    pillRow.Spacing(6);
    state->backendBadge = make_pill(
        format_backend_badge(state->surface, state->modeLabel, L"", state->isConnected),
        (state->surface == Surface::ManagedLocal || state->isConnected) ? PillTone::Accent : PillTone::Neutral,
        theme, L"PreprocessorBackendBadge");
    pillRow.Children().Append(state->backendBadge.border);
    state->revisionPill = make_pill(
        tr_text(L"Policy v—", L"策略 v—"),
        PillTone::Neutral, theme, L"PreprocessorPolicyRevisionPill");
    pillRow.Children().Append(state->revisionPill.border);
    badgeStack.Children().Append(pillRow);

    StackPanel secondaryPillRow;
    secondaryPillRow.Orientation(Orientation::Horizontal);
    secondaryPillRow.Spacing(6);
    state->keyReadinessPill = make_pill(
        tr_text(L"Checking…", L"检查中…"),
        PillTone::Neutral, theme, L"PreprocessorKeyReadinessPill");
    secondaryPillRow.Children().Append(state->keyReadinessPill.border);
    badgeStack.Children().Append(secondaryPillRow);

    state->surfaceSummary = raw_text(hstring(tr_text(L"Loading workspace preprocessor policy…", L"正在读取工作区透明预处理策略…")), 12);
    state->surfaceSummary.TextWrapping(TextWrapping::NoWrap);
    state->surfaceSummary.TextTrimming(TextTrimming::CharacterEllipsis);
    state->surfaceSummary.MaxLines(1);
    state->surfaceSummary.IsTextSelectionEnabled(true);
    apply_secondary_foreground(state->surfaceSummary);
    Automation::AutomationProperties::SetAutomationId(state->surfaceSummary, L"PreprocessorPolicySurfaceSummary");
    badgeStack.Children().Append(state->surfaceSummary);

    Grid::SetColumn(badgeStack, 0);
    headerRow.Children().Append(badgeStack);

    state->refreshBtn = button(hstring(tr_text(L"Refresh policy", L"刷新策略")));
    state->refreshBtn.VerticalAlignment(VerticalAlignment::Top);
    Automation::AutomationProperties::SetAutomationId(state->refreshBtn, L"RefreshProcessorPolicyButton");
    Automation::AutomationProperties::SetName(state->refreshBtn, hstring(tr_text(L"Refresh policy", L"刷新策略")));
    state->refreshBtn.Click([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) {
            CliRequest req;
            req.verb = CliVerb::Get;
            if (live->previewPathInput && !live->previewPathInput.Text().empty())
                req.target = std::wstring(live->previewPathInput.Text());
            else if (live->rulePath && !live->rulePath.Text().empty())
                req.target = std::wstring(live->rulePath.Text());
            live->execute_async(std::move(req), false,
                                tr_text(L"Workspace preprocessor policy refreshed.",
                                        L"已刷新工作区透明预处理策略。"));
        }
    });
    Grid::SetColumn(state->refreshBtn, 1);
    headerRow.Children().Append(state->refreshBtn);
    topHeader.Children().Append(headerRow);

    state->scopeText = raw_text(hstring(format_execution_scope_message(state->surface, state->modeLabel, state->storageConfig, L"")), 12);
    state->scopeText.TextWrapping(TextWrapping::Wrap);
    state->scopeBar = InfoBar();
    state->scopeBar.IsClosable(false);
    state->scopeBar.IsOpen(true);
    state->scopeBar.Severity(InfoBarSeverity::Informational);
    state->scopeBar.Content(state->scopeText);
    Automation::AutomationProperties::SetAutomationId(state->scopeBar, L"PreprocessorScopeInfoBar");
    topHeader.Children().Append(state->scopeBar);

    state->progress = ProgressBar();
    state->progress.IsIndeterminate(true);
    state->progress.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(state->progress, L"PreprocessorProgressBar");
    topHeader.Children().Append(state->progress);

    state->statusText = raw_text(L"", 12.5);
    state->statusText.TextWrapping(TextWrapping::Wrap);
    state->statusText.IsTextSelectionEnabled(true);
    Automation::AutomationProperties::SetAutomationId(state->statusText, L"PreprocessorPolicyStatusText");
    Automation::AutomationProperties::SetLiveSetting(state->statusText, Automation::Peers::AutomationLiveSetting::Polite);

    state->statusBar = InfoBar();
    state->statusBar.IsClosable(false);
    state->statusBar.IsOpen(false);
    state->statusBar.Severity(InfoBarSeverity::Informational);
    state->statusBar.Content(state->statusText);
    Automation::AutomationProperties::SetAutomationId(state->statusBar, L"PreprocessorStatusInfoBar");
    topHeader.Children().Append(state->statusBar);

    Grid::SetRow(topHeader, 0);
    outer.Children().Append(topHeader);

    StackPanel container;
    container.Spacing(12);
    container.HorizontalAlignment(HorizontalAlignment::Stretch);
    container.Padding({0, 0, 12, 4});
    populate_editor_cards(state, container, theme, false);

    // Fix ContentDialog MaxHeight clipping at 150%-200% DPI: subtract pinned header + dialog chrome.
    auto computeMaxScrollHeight = [](double ownerH) -> double {
        return (std::isfinite(ownerH) && ownerH > 0.0)
            ? std::clamp(ownerH - 280.0, 160.0, 480.0)
            : 420.0;
    };
    ScrollViewer scroll;
    scroll.MaxHeight(computeMaxScrollHeight(rootElement.ActualHeight()));
    scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    scroll.HorizontalScrollMode(ScrollMode::Disabled);
    scroll.Content(container);
    Grid::SetRow(scroll, 1);
    outer.Children().Append(scroll);
    dialog.Content(outer);

    auto sizeToken = rootElement.SizeChanged([weakScroll = winrt::make_weak(scroll), computeMaxScrollHeight](auto&&, SizeChangedEventArgs const& e) {
        if (auto sv = weakScroll.get()) {
            sv.MaxHeight(computeMaxScrollHeight(static_cast<double>(e.NewSize().Height)));
        }
    });
    auto themeToken = rootElement.ActualThemeChanged([weak = weakState](FrameworkElement const& sender, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) {
            auto t = sender.ActualTheme();
            if (live->dialog) live->dialog.RequestedTheme(t);
            live->refresh_theme(t);
        }
    });

    state->set_busy(false);
    if (!state->is_configured()) {
        state->update_header_badges(nullptr, EditorState::HeaderLoadState::Failed);
        state->update_surface_summary_root(state->workspace.wstring());
        state->set_status(friendly_error(L"invalid-local-path"), InfoBarSeverity::Warning);
    } else {
        CliRequest initialReq;
        initialReq.verb = CliVerb::Get;
        initialReq.target = initialTarget;
        state->execute_async(
            std::move(initialReq),
            !initialTarget.empty(),
            initialTarget.empty()
                ? tr_text(L"Workspace preprocessor policy loaded.", L"已加载工作区透明预处理策略。")
                : tr_text(L"Loaded preprocessor policy for the selected Explorer item.", L"已定位并加载所选路径的透明预处理策略。"));
    }

    try {
        co_await dialog.ShowAsync();
    } catch (...) {}

    try { rootElement.SizeChanged(sizeToken); } catch (...) {}
    try { rootElement.ActualThemeChanged(themeToken); } catch (...) {}
    state->closed = true;
    ++state->requestEpoch;
    state->wipe_master();
    state->clear_controls();
}

} // namespace processor_policy_ui
