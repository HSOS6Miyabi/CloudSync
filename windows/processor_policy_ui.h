#pragma once
// Bilingual WinUI 3 per-subfolder and per-file Transparent Preprocessor Policy
// editor shared by both Managed Local repositories and ordinary Desktop
// workspaces (Settings -> Sync and backup, and Explorer Shell verb 7a48).
namespace processor_policy_ui {

using JsonObj = winrt::Windows::Data::Json::JsonObject;
using JsonArr = winrt::Windows::Data::Json::JsonArray;
using JsonVal = winrt::Windows::Data::Json::JsonValue;
using JsonType = winrt::Windows::Data::Json::JsonValueType;

enum class Surface { ManagedLocal, OrdinaryWorkspace };
enum class CliVerb { Get, SetDefault, SetRule, RemoveRule };

struct EffectiveView {
    std::wstring compression = L"off";
    bool contentCrypt = false;
    bool selfPreview = false;
    std::wstring previewRoute = L"provider";
    std::wstring splitMode = L"off";
    uint64_t splitThresholdBytes = 1073741824ULL;
    uint64_t splitPartBytes = 268435456ULL;
};

struct RuleItem {
    std::wstring kind = L"directory";
    std::wstring path;
    std::wstring compression = L"inherit";
    std::wstring contentCrypt = L"inherit";
    std::wstring selfPreview = L"inherit";
    std::wstring splitMode = L"inherit";
    uint64_t splitThresholdBytes = 1073741824ULL;
    uint64_t splitPartBytes = 268435456ULL;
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
    bool activated = false;
    bool keyReady = false;
    uint64_t policyRevision = 0;
    uint64_t controlGeneration = 0;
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
    uint64_t expectedRevision = 0;
    uint64_t expectedSplitRevision = 0;
    std::wstring kind = L"directory";
    std::wstring path;
    std::wstring compression = L"inherit";
    std::wstring contentCrypt = L"inherit";
    std::wstring selfPreview = L"inherit";
    std::wstring splitMode = L"inherit";
    std::wstring target;
};

inline std::wstring tr_text(wchar_t const* en, wchar_t const* zh) {
    return ui::chinese() ? zh : en;
}

inline uint64_t json_u64(JsonObj const& obj, wchar_t const* key, uint64_t fallback = 0) {
    if (!obj.HasKey(key)) return fallback;
    double n = obj.GetNamedNumber(key);
    if (!std::isfinite(n) || n < 0 || n > 9007199254740991.0 || std::floor(n) != n)
        throw std::runtime_error("Invalid preprocessor policy integer");
    return static_cast<uint64_t>(n);
}

inline std::wstring safe_cli_error(std::string const& raw, DWORD exitCode) {
    if (raw.find("managed profile shared master required") != std::string::npos) return L"master-required";
    if (raw.find("revision conflict") != std::string::npos || raw.find("generation") != std::string::npos) return L"revision-conflict";
    if (raw.find("outside workspace root") != std::string::npos || raw.find("escaped workspace root") != std::string::npos) return L"outside-workspace";
    if (raw.find("differs from on-disk item kind") != std::string::npos) return L"kind-mismatch";
    if (raw.find("reparse point") != std::string::npos || raw.find("symlink") != std::string::npos) return L"reparse-point";
    if (raw.find("set-default") != std::string::npos) return L"root-needs-default";
    if (raw.find("invalid") != std::string::npos || raw.find("reserved") != std::string::npos) return L"invalid-path-or-rule";
    return L"cli-exit-" + std::to_wstring(exitCode);
}

inline std::wstring friendly_error(std::wstring const& code) {
    if (code == L"ordinary-preview-only")
        return tr_text(L"Read-only policy preview. This workspace has no verified transfer integration.",
                       L"仅可预览策略：此工作区尚未验证传输集成。");
    if (code == L"master-required")
        return tr_text(L"The protected shared master key is unavailable. Enter the shared master key in the Managed Local window first.",
                       L"未找到本机受保护的共享主密钥，请先在受管理本地仓库窗口输入共享主密钥。");
    if (code == L"revision-conflict")
        return tr_text(L"Policy revision changed concurrently. Select 'Refresh policy' above to load the latest rules before saving again.",
                       L"预处理策略版本已并发变更，请点击上方“刷新策略”加载最新规则后再重新保存。");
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
    if (code == L"invalid-path-or-rule")
        return tr_text(L"Enter a valid relative workspace path (for example: archive/2026 or docs/report.pdf).",
                       L"请输入有效的工作区相对路径（例如 archive/2026 或 docs/report.pdf）。");
    if (code == L"invalid-local-path")
        return tr_text(L"The workspace or state directory path is unavailable. Reopen this workspace and try again.",
                       L"工作区或状态目录路径无效，请重新打开此工作区后重试。");
    if (code == L"companion-unavailable")
        return tr_text(L"Paired cloudsync.exe companion was not found next to CloudSyncDesktop.exe.",
                       L"未在桌面程序同目录找到配套的 cloudsync.exe。");
    if (code == L"operation-interrupted")
        return tr_text(L"The policy query timed out and was stopped. Select 'Refresh policy' to try again.",
                       L"策略查询超时并已中止，请点击“刷新策略”重试。");
    if (code == L"mutation-uncertain")
        return tr_text(L"The save operation timed out and its outcome is uncertain. Select 'Refresh policy' or close and reopen to verify the saved rules.",
                       L"保存操作超时，无法确认是否已写入。请点击“刷新策略”或关闭后重新打开，以核对当前策略。");
    if (code == L"child-read-failed" || code == L"invalid-receipt")
        return tr_text(L"Could not read a valid response from the companion process. Select 'Refresh policy' to retry.",
                       L"无法读取配套程序返回的有效策略结果，请点击“刷新策略”重试。");
    if (code == L"result-too-large")
        return tr_text(L"The policy response exceeded the display size limit. Select 'Refresh policy' or inspect the workspace configuration.",
                       L"策略响应超出显示大小限制，请点击“刷新策略”或检查工作区配置。");
    return tr_text(L"Preprocessor policy command did not complete. Select 'Refresh policy' to retry. Diagnostic code: ",
                   L"透明预处理策略操作未完成，请点击“刷新策略”重试。诊断代码：") + code;
}

inline EffectiveView parse_effective(JsonObj const& eff) {
    EffectiveView out;
    if (eff.HasKey(L"compression")) out.compression = std::wstring(eff.GetNamedString(L"compression"));
    if (eff.HasKey(L"content_crypt")) out.contentCrypt = eff.GetNamedBoolean(L"content_crypt");
    if (eff.HasKey(L"self_preview")) out.selfPreview = eff.GetNamedBoolean(L"self_preview");
    if (eff.HasKey(L"preview_route")) out.previewRoute = std::wstring(eff.GetNamedString(L"preview_route"));
    if (eff.HasKey(L"split_mode")) out.splitMode = std::wstring(eff.GetNamedString(L"split_mode"));
    out.splitThresholdBytes = json_u64(eff, L"split_threshold_bytes", 1073741824ULL);
    out.splitPartBytes = json_u64(eff, L"split_part_bytes", 268435456ULL);
    return out;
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

inline PolicySnapshot run_cli(CliRequest const& req, std::wstring master = L"") {
    if(req.surface==Surface::OrdinaryWorkspace&&req.verb!=CliVerb::Get)return fail_snapshot(L"ordinary-preview-only");
    managed_master_cache::Wipe masterWipe{master};
    if (!managed_local_manual::valid_path_text(req.state) ||
        (req.surface == Surface::OrdinaryWorkspace && !managed_local_manual::valid_path_text(req.workspace))) {
        return fail_snapshot(L"invalid-local-path");
    }
    if (req.surface == Surface::ManagedLocal && (master.empty() || master.size() > 1024 || master.find(L'\0') != std::wstring::npos)) {
        return fail_snapshot(L"master-required");
    }
    auto executable = executable_dir() / L"cloudsync.exe";
    if (!fs::is_regular_file(executable)) return fail_snapshot(L"companion-unavailable");

    std::wstring command = quote(executable.wstring());
    if (req.surface == Surface::ManagedLocal) {
        command += L" managed-local --state " + quote(req.state.wstring());
        switch (req.verb) {
            case CliVerb::Get: command += L" processor-policy-get"; break;
            case CliVerb::SetDefault: command += L" processor-policy-set-default"; break;
            case CliVerb::SetRule: command += L" processor-policy-set-rule"; break;
            case CliVerb::RemoveRule: command += L" processor-policy-remove-rule"; break;
        }
    } else {
        command += L" processor-policy --root " + quote(req.workspace.wstring()) + L" --state " + quote(req.state.wstring());
        switch (req.verb) {
            case CliVerb::Get: command += L" get"; break;
            case CliVerb::SetDefault: command += L" set-default"; break;
            case CliVerb::SetRule: command += L" set-rule"; break;
            case CliVerb::RemoveRule: command += L" remove-rule"; break;
        }
    }

    if (req.verb != CliVerb::Get) {
        command += L" --expected-revision " + std::to_wstring(req.expectedRevision);
        command += L" --expected-split-revision " + std::to_wstring(req.expectedSplitRevision);
    }
    if (req.verb == CliVerb::SetDefault) {
        if (!valid_cli_token(req.compression) || !valid_cli_token(req.contentCrypt) ||
            !valid_cli_token(req.selfPreview) || !valid_cli_token(req.splitMode))
            return fail_snapshot(L"invalid-path-or-rule");
        command += L" --compression " + req.compression +
                   L" --content-crypt " + req.contentCrypt +
                   L" --self-preview " + req.selfPreview +
                   L" --split " + req.splitMode;
    } else if (req.verb == CliVerb::SetRule) {
        if (!valid_cli_token(req.kind) || req.path.empty() || req.path.find(L'\0') != std::wstring::npos ||
            !valid_cli_token(req.compression) || !valid_cli_token(req.contentCrypt) ||
            !valid_cli_token(req.selfPreview) || !valid_cli_token(req.splitMode))
            return fail_snapshot(L"invalid-path-or-rule");
        command += L" --kind " + req.kind +
                   L" --path " + quote(req.path) +
                   L" --compression " + req.compression +
                   L" --content-crypt " + req.contentCrypt +
                   L" --self-preview " + req.selfPreview +
                   L" --split " + req.splitMode;
    } else if (req.verb == CliVerb::RemoveRule) {
        if (!valid_cli_token(req.kind) || req.path.empty() || req.path.find(L'\0') != std::wstring::npos)
            return fail_snapshot(L"invalid-path-or-rule");
        command += L" --kind " + req.kind + L" --path " + quote(req.path);
    }
    if (!req.target.empty() && req.target.find(L'\0') == std::wstring::npos) {
        command += L" --target " + quote(req.target);
    }

    auto ordinary = child_environment(L"");
    managed_local_manual::BlockWipe ordinaryWipe{ordinary};
    constexpr wchar_t const* allowed[] = {
        L"SystemRoot=", L"WINDIR=", L"PATH=", L"TEMP=", L"TMP=", L"USERPROFILE=",
        L"LOCALAPPDATA=", L"APPDATA=", L"PROGRAMDATA=", L"SystemDrive=", L"HOMEDRIVE=", L"HOMEPATH="
    };
    std::vector<wchar_t> env;
    managed_local_manual::BlockWipe envWipe{env};
    std::vector<std::wstring> entries;
    struct EntriesWipe {
        std::vector<std::wstring>& items;
        ~EntriesWipe() {
            for (auto& entry : items)
                if (!entry.empty()) SecureZeroMemory(entry.data(), entry.size() * sizeof(wchar_t));
        }
    } entriesWipe{entries};

    for (auto p = ordinary.data(); *p; p += wcslen(p) + 1) {
        if (std::any_of(std::begin(allowed), std::end(allowed), [&](auto prefix) {
                return _wcsnicmp(p, prefix, wcslen(prefix)) == 0;
            })) {
            entries.emplace_back(p);
        }
    }
    std::wstring variable;
    managed_master_cache::Wipe variableWipe{variable};
    if (req.surface == Surface::ManagedLocal) {
        variable = std::wstring(L"CLOUDSYNC_MANAGED_MASTER=") + master;
        entries.push_back(variable);
    }
    std::sort(entries.begin(), entries.end(), [](auto const& a, auto const& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });
    for (auto const& item : entries) {
        env.insert(env.end(), item.begin(), item.end());
        env.push_back(0);
    }
    env.push_back(0);

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    managed_local_manual::Handle reader, writer, input;
    if (!CreatePipe(&reader.value, &writer.value, &sa, 0) || !SetHandleInformation(reader.value, HANDLE_FLAG_INHERIT, 0))
        return fail_snapshot(L"child-pipe-failed");
    input.value = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    if (input.value == INVALID_HANDLE_VALUE) return fail_snapshot(L"child-input-failed");

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.value;
    startup.StartupInfo.hStdOutput = writer.value;
    startup.StartupInfo.hStdError = writer.value;
    SIZE_T required = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &required);
    if (!required) return fail_snapshot(L"child-handle-restriction-failed");
    std::vector<unsigned char> buffer(required);
    startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
    if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &required))
        return fail_snapshot(L"child-handle-restriction-failed");
    struct Attributes {
        LPPROC_THREAD_ATTRIBUTE_LIST value;
        ~Attributes() { DeleteProcThreadAttributeList(value); }
    } attributes{startup.lpAttributeList};
    HANDLE inherited[] = {input.value, writer.value};
    if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr))
        return fail_snapshot(L"child-handle-restriction-failed");

    PROCESS_INFORMATION pi{};
    managed_local_manual::Handle child, thread;
    BOOL started = CreateProcessW(
        executable.c_str(), command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
        env.data(), executable.parent_path().c_str(), &startup.StartupInfo, &pi);
    DWORD spawnError = started ? 0 : GetLastError();
    SecureZeroMemory(env.data(), env.size() * sizeof(wchar_t));
    if (!variable.empty()) SecureZeroMemory(variable.data(), variable.size() * sizeof(wchar_t));
    for (auto& entry : entries)
        if (!entry.empty()) SecureZeroMemory(entry.data(), entry.size() * sizeof(wchar_t));
    if (!master.empty()) SecureZeroMemory(master.data(), master.size() * sizeof(wchar_t));
    if (!started) return fail_snapshot(L"child-start-" + std::to_wstring(spawnError));

    child.value = pi.hProcess;
    thread.value = pi.hThread;
    CloseHandle(writer.value);
    writer.value = nullptr;

    auto deadline = GetTickCount64() + 60000ULL;
    std::string raw;
    bool readFailed = false, tooLarge = false, timedOut = false;
    for (;;) {
        if (GetTickCount64() >= deadline) {
            timedOut = true;
            break;
        }
        DWORD available = 0;
        if (PeekNamedPipe(reader.value, nullptr, 0, nullptr, &available, nullptr) && available) {
            char chunk[4096]{};
            DWORD n = 0;
            if (!ReadFile(reader.value, chunk, std::min<DWORD>(available, sizeof(chunk)), &n, nullptr)) {
                readFailed = true;
                break;
            }
            if (raw.size() + n <= 2u * 1024u * 1024u && !tooLarge) raw.append(chunk, n);
            else tooLarge = true;
            SecureZeroMemory(chunk, sizeof(chunk));
            continue;
        }
        if (WaitForSingleObject(child.value, 0) == WAIT_OBJECT_0) break;
        Sleep(12);
    }
    bool mutationUncertain = false;
    if (readFailed || timedOut) {
        if (req.verb == CliVerb::Get) {
            TerminateProcess(child.value, 1);
            WaitForSingleObject(child.value, 2000);
        } else {
            // Bound wait so Closing is never trapped forever; report uncertain outcome.
            WaitForSingleObject(child.value, 2000);
            mutationUncertain = true;
        }
    }
    DWORD exitCode = 1;
    if (!mutationUncertain && !GetExitCodeProcess(child.value, &exitCode)) readFailed = true;
    struct RawWipe {
        std::string& value;
        ~RawWipe() { if (!value.empty()) SecureZeroMemory(value.data(), value.size()); }
    } rawWipe{raw};

    if (mutationUncertain) return fail_snapshot(L"mutation-uncertain");
    if (timedOut) return fail_snapshot(L"operation-interrupted");
    if (readFailed) return fail_snapshot(L"child-read-failed");
    if (tooLarge) return fail_snapshot(L"result-too-large");
    if (exitCode != 0) return fail_snapshot(safe_cli_error(raw, exitCode));

    try {
        auto json = JsonObj::Parse(winrt::to_hstring(raw));
        if (json_u64(json, L"schema") != 1) return fail_snapshot(L"invalid-receipt");
        PolicySnapshot snap;
        snap.success = true;
        snap.failure.clear();
        snap.surface = std::wstring(json.GetNamedString(L"surface"));
        snap.executionScope = std::wstring(json.GetNamedString(L"execution_scope"));
        snap.activated = json.GetNamedBoolean(L"activated");
        snap.keyReady = json.GetNamedBoolean(L"key_ready");
        snap.policyRevision = json_u64(json, L"policy_revision");
        snap.controlGeneration = json_u64(json, L"control_generation");
        snap.splitRevision = json_u64(json, L"split_revision");
        snap.catalogGeneration = json_u64(json, L"catalog_generation");
        snap.policyDigest = std::wstring(json.GetNamedString(L"policy_digest"));
        snap.workspaceRoot = std::wstring(json.GetNamedString(L"workspace_root"));
        snap.defaults = parse_effective(json.GetNamedObject(L"default"));
        auto arr = json.GetNamedArray(L"rules");
        for (uint32_t i = 0; i < arr.Size(); ++i) {
            auto r = arr.GetObjectAt(i);
            RuleItem item;
            item.kind = std::wstring(r.GetNamedString(L"kind"));
            item.path = std::wstring(r.GetNamedString(L"path"));
            item.compression = std::wstring(r.GetNamedString(L"compression"));
            item.contentCrypt = std::wstring(r.GetNamedString(L"content_crypt"));
            item.selfPreview = std::wstring(r.GetNamedString(L"self_preview"));
            item.splitMode = std::wstring(r.GetNamedString(L"split_mode"));
            item.splitThresholdBytes = json_u64(r, L"split_threshold_bytes", 1073741824ULL);
            item.splitPartBytes = json_u64(r, L"split_part_bytes", 268435456ULL);
            snap.rules.push_back(std::move(item));
        }
        if (json.HasKey(L"target") && json.GetNamedValue(L"target").ValueType() == JsonType::Object) {
            auto t = json.GetNamedObject(L"target");
            snap.target.present = true;
            snap.target.requested = std::wstring(t.GetNamedString(L"requested"));
            snap.target.relativePath = std::wstring(t.GetNamedString(L"relative_path"));
            snap.target.isRoot = t.GetNamedBoolean(L"is_root");
            snap.target.kind = std::wstring(t.GetNamedString(L"kind"));
            snap.target.existsLocally = t.GetNamedBoolean(L"exists_locally");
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

inline std::wstring format_split_label(std::wstring const& mode) {
    if (mode == L"rclone_simple_json" || mode == L"rclone") return L"rclone";
    if (mode == L"open_list_folder" || mode == L"openlist") return L"OpenList";
    if (mode == L"inherit") return tr_text(L"inherit", L"继承");
    return tr_text(L"off", L"关闭");
}
inline std::wstring format_comp_label(std::wstring const& comp) {
    if (comp == L"gzip") return L"Gzip";
    if (comp == L"zstd") return L"Zstd";
    if (comp == L"inherit") return tr_text(L"inherit", L"继承");
    return tr_text(L"off (raw)", L"关闭（原始）");
}
inline std::wstring format_tri_label(std::wstring const& v) {
    if (v == L"on") return tr_text(L"on", L"开启");
    if (v == L"off") return tr_text(L"off", L"关闭");
    return tr_text(L"inherit", L"继承");
}

inline std::wstring format_preview_route(std::wstring const& route) {
    if (route == L"provider") return tr_text(L"Provider", L"存储服务提供方");
    if (route == L"self_hosted" || route == L"self-hosted") return tr_text(L"Self-hosted", L"自托管缩略图");
    if (route == L"local") return tr_text(L"Local", L"本地");
    if (route == L"none" || route == L"off" || route == L"disabled") return tr_text(L"Off", L"关闭");
    return route;
}

inline std::wstring format_defaults_summary(EffectiveView const& e) {
    return tr_text(L"Compression: ", L"默认压缩：") + format_comp_label(e.compression) +
        tr_text(L" · Content encryption: ", L" · 内容加密：") + (e.contentCrypt ? tr_text(L"on", L"开启") : tr_text(L"off", L"关闭")) +
        tr_text(L" · Thumbnail route: ", L" · 缩略图路由：") + format_preview_route(e.previewRoute) +
        tr_text(L" · Large-file split: ", L" · 大文件切块：") + format_split_label(e.splitMode);
}

inline std::wstring format_effective_summary(TargetView const& t) {
    if (!t.present) {
        return tr_text(
            L"Enter or pick a subfolder / file above and select 'Check effective policy' (or save a rule) to inspect the resolved preprocessor pipeline.",
            L"在上方输入或选择子文件夹 / 单文件，点击“查询当前生效策略”（或保存规则）即可查看继承合并后的最终生效流水线。");
    }
    std::wstring subject = t.isRoot
        ? tr_text(L"[Workspace root] ", L"【工作区根目录】")
        : ((t.kind == L"file" ? tr_text(L"[File] ", L"【单文件】") : tr_text(L"[Subfolder] ", L"【子文件夹】")) + t.relativePath + L" — ");
    auto const& e = t.effective;
    return subject +
        tr_text(L"Resolved compression policy: ", L"解析后的压缩策略：") + format_comp_label(e.compression) +
        tr_text(L" · Content encryption: ", L" · 内容加密：") + (e.contentCrypt ? tr_text(L"on", L"开启") : tr_text(L"off", L"关闭")) +
        tr_text(L" · Thumbnail route: ", L" · 缩略图路由：") + format_preview_route(e.previewRoute) +
        tr_text(L" · Large-file split: ", L" · 大文件切块：") + format_split_label(e.splitMode);
}

inline std::wstring format_rule_title(RuleItem const& r) {
    std::wstring kindTag = r.kind == L"file" ? tr_text(L"[File] ", L"[文件] ") : tr_text(L"[Folder] ", L"[目录] ");
    return kindTag + r.path;
}

inline std::wstring format_rule_detail(RuleItem const& r) {
    return tr_text(L"Compression: ", L"压缩：") + format_comp_label(r.compression) +
        tr_text(L" · Crypt: ", L" · 加密：") + format_tri_label(r.contentCrypt) +
        tr_text(L" · Thumbnail: ", L" · 缩略图：") + format_tri_label(r.selfPreview) +
        tr_text(L" · Split: ", L" · 切块：") + format_split_label(r.splitMode);
}

inline std::wstring format_rule_row(RuleItem const& r) {
    return format_rule_title(r) + L"  →  " + format_rule_detail(r);
}

inline void apply_accent_style(Button const& target) noexcept {
    try {
        if (auto app = Application::Current()) {
            if (auto found = app.Resources().TryLookup(box_value(L"AccentButtonStyle"))) {
                if (auto style = found.try_as<Style>()) target.Style(style);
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
    target.Opacity(0.75);
}

struct DialogState : std::enable_shared_from_this<DialogState> {
    Surface surface = Surface::OrdinaryWorkspace;
    fs::path workspace;
    fs::path stateDir;
    std::wstring master;
    HWND ownerHwnd = nullptr;
    std::function<void()> onSavedCallback;

    bool busy = false;
    bool closed = false;
    bool qualifiedSnapshot = false;
    bool suppressRuleSelection = false;
    uint64_t policyRevision = 0;
    uint64_t splitRevision = 0;
    std::vector<RuleItem> currentRules;

    ContentDialog dialog{nullptr};
    ProgressBar progress{nullptr};
    InfoBar statusBar{nullptr};
    Button refreshBtn{nullptr};
    TextBlock surfaceSummary{nullptr};
    TextBlock statusText{nullptr};
    TextBlock readonlyDefaultsSummary{nullptr};

    ComboBox defaultCompression{nullptr};
    ToggleSwitch defaultCrypt{nullptr};
    ToggleSwitch defaultPreview{nullptr};
    ComboBox defaultSplit{nullptr};
    Button saveDefaultBtn{nullptr};

    ComboBox ruleKind{nullptr};
    TextBox rulePath{nullptr};
    Button browseFolderBtn{nullptr};
    Button browseFileBtn{nullptr};
    Button previewTargetBtn{nullptr};

    ComboBox ruleCompression{nullptr};
    ComboBox ruleCrypt{nullptr};
    ComboBox rulePreview{nullptr};
    ComboBox ruleSplit{nullptr};
    TextBlock resolvedSummary{nullptr};
    Button saveRuleBtn{nullptr};
    Button resetRuleBtn{nullptr};

    ListView ruleList{nullptr};
    Button removeSelectedBtn{nullptr};

    void clear_controls() noexcept {
        dialog = nullptr;
        progress = nullptr;
        statusBar = nullptr;
        refreshBtn = nullptr;
        surfaceSummary = nullptr;
        statusText = nullptr;
        readonlyDefaultsSummary = nullptr;
        defaultCompression = nullptr;
        defaultCrypt = nullptr;
        defaultPreview = nullptr;
        defaultSplit = nullptr;
        saveDefaultBtn = nullptr;
        ruleKind = nullptr;
        rulePath = nullptr;
        browseFolderBtn = nullptr;
        browseFileBtn = nullptr;
        previewTargetBtn = nullptr;
        ruleCompression = nullptr;
        ruleCrypt = nullptr;
        rulePreview = nullptr;
        ruleSplit = nullptr;
        resolvedSummary = nullptr;
        saveRuleBtn = nullptr;
        resetRuleBtn = nullptr;
        ruleList = nullptr;
        removeSelectedBtn = nullptr;
        onSavedCallback = nullptr;
    }

    void wipe_master() noexcept {
        if (!master.empty()) {
            SecureZeroMemory(master.data(), master.size() * sizeof(wchar_t));
            master.clear();
        }
    }
    ~DialogState() { wipe_master(); }

    void set_status(std::wstring const& msg, InfoBarSeverity severity = InfoBarSeverity::Informational) {
        if (statusText) statusText.Text(hstring(msg));
        if (statusBar) {
            statusBar.Severity(severity);
            statusBar.IsOpen(!msg.empty());
        }
    }

    void set_busy(bool value) {
        busy = value;
        if (progress) progress.Visibility(value ? Visibility::Visible : Visibility::Collapsed);
        if (refreshBtn) refreshBtn.IsEnabled(!value);
        for (auto const& btn : {browseFolderBtn, browseFileBtn, previewTargetBtn}) {
            if (btn) btn.IsEnabled(!value);
        }
        bool canMutate = !value && qualifiedSnapshot && surface == Surface::ManagedLocal;
        for (auto const& btn : {saveDefaultBtn, saveRuleBtn, resetRuleBtn}) {
            if (btn) btn.IsEnabled(canMutate);
        }
        if (removeSelectedBtn) removeSelectedBtn.IsEnabled(canMutate && ruleList && ruleList.SelectedIndex() >= 0);
        if (defaultCompression) defaultCompression.IsEnabled(canMutate);
        if (defaultCrypt) defaultCrypt.IsEnabled(canMutate);
        if (defaultPreview) defaultPreview.IsEnabled(canMutate);
        if (defaultSplit) defaultSplit.IsEnabled(canMutate);
        if (ruleKind) ruleKind.IsEnabled(!value);
        if (rulePath) rulePath.IsEnabled(!value);
        if (ruleCompression) ruleCompression.IsEnabled(canMutate);
        if (ruleCrypt) ruleCrypt.IsEnabled(canMutate);
        if (rulePreview) rulePreview.IsEnabled(canMutate);
        if (ruleSplit) ruleSplit.IsEnabled(canMutate);
        if (ruleList) ruleList.IsEnabled(!value);
    }

    void load_rule_into_form(RuleItem const& item) {
        if (ruleKind) ruleKind.SelectedIndex(item.kind == L"file" ? 1 : 0);
        if (rulePath) rulePath.Text(hstring(item.path));
        if (ruleCompression) ruleCompression.SelectedIndex(compression_rule_index(item.compression));
        if (ruleCrypt) ruleCrypt.SelectedIndex(tri_bool_index(item.contentCrypt));
        if (rulePreview) rulePreview.SelectedIndex(tri_bool_index(item.selfPreview));
        if (ruleSplit) ruleSplit.SelectedIndex(split_rule_index(item.splitMode));
    }

    void apply_snapshot(PolicySnapshot const& snap, bool syncFormToTarget) {
        policyRevision = snap.policyRevision;
        splitRevision = snap.splitRevision;
        // Keep the originally bound workspace; a reply never retargets the operation.

        std::wstring scopeText = surface == Surface::ManagedLocal
            ? tr_text(L"Managed Local repository (compression and content encryption policy; split and thumbnail settings do not prove execution) · Policy rev ",
                      L"受管理本地仓库（压缩与内容加密策略；切块与缩略图配置不代表已执行） · 策略版本 ")
            : tr_text(L"Read-only workspace policy preview (transfer integration not verified) · Policy rev ",
                      L"工作区只读策略预览（传输集成尚未验证） · 策略版本 ");
        scopeText += std::to_wstring(snap.policyRevision) +
                     tr_text(L", Split rev ", L"，切块策略版本 ") + std::to_wstring(snap.splitRevision) +
                     tr_text(L" · Root: ", L" · 根目录：") + snap.workspaceRoot;
        if (surfaceSummary) surfaceSummary.Text(hstring(scopeText));
        if (readonlyDefaultsSummary) readonlyDefaultsSummary.Text(hstring(format_defaults_summary(snap.defaults)));

        if (defaultCompression) defaultCompression.SelectedIndex(compression_default_index(snap.defaults.compression));
        if (defaultCrypt) defaultCrypt.IsOn(snap.defaults.contentCrypt);
        if (defaultPreview) defaultPreview.IsOn(snap.defaults.selfPreview);
        if (defaultSplit) defaultSplit.SelectedIndex(split_default_index(snap.defaults.splitMode));

        currentRules = snap.rules;
        if (ruleList) {
            suppressRuleSelection = true;
            std::wstring currentTyped = rulePath ? std::wstring(rulePath.Text()) : std::wstring{};
            int matchIdx = -1;
            ruleList.Items().Clear();
            for (size_t i = 0; i < currentRules.size(); ++i) {
                auto const& item = currentRules[i];
                auto titleStr = format_rule_title(item);
                auto detailStr = format_rule_detail(item);
                auto fullStr = format_rule_row(item);

                StackPanel rowBody;
                rowBody.Spacing(2);
                rowBody.Padding({0, 2, 0, 2});
                TextBlock titleBlock;
                titleBlock.Text(hstring(titleStr));
                titleBlock.FontSize(13);
                titleBlock.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
                titleBlock.TextWrapping(TextWrapping::NoWrap);
                titleBlock.TextTrimming(TextTrimming::CharacterEllipsis);
                titleBlock.MaxLines(1);
                rowBody.Children().Append(titleBlock);

                TextBlock detailBlock;
                detailBlock.Text(hstring(detailStr));
                detailBlock.FontSize(12);
                detailBlock.TextWrapping(TextWrapping::Wrap);
                apply_secondary_foreground(detailBlock);
                rowBody.Children().Append(detailBlock);

                ListViewItem row;
                row.Content(rowBody);
                row.MinHeight(44);
                row.Padding({10, 6, 10, 6});
                row.Margin({0, 2, 0, 2});
                row.CornerRadius({6, 6, 6, 6});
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
            if (removeSelectedBtn) removeSelectedBtn.IsEnabled(!busy && qualifiedSnapshot && surface == Surface::ManagedLocal && ruleList.SelectedIndex() >= 0);
        }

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
            } else if (rulePath) {
                rulePath.Text(L"");
            }
        }
        if (resolvedSummary) resolvedSummary.Text(hstring(format_effective_summary(snap.target)));
    }

    winrt::fire_and_forget execute_async(CliRequest req, bool syncFormToTarget, std::wstring okMessage) {
        auto self = shared_from_this();
        winrt::apartment_context ui_thread;
        if (self->busy || self->closed) co_return;
        if (req.verb != CliVerb::Get && self->surface == Surface::OrdinaryWorkspace) {
            self->set_status(friendly_error(L"ordinary-preview-only"), InfoBarSeverity::Warning);
            co_return;
        }
        if (req.verb != CliVerb::Get && !self->qualifiedSnapshot) {
            self->set_status(tr_text(L"Select 'Refresh policy' above before saving.", L"请先点击上方“刷新策略”后再保存。"), InfoBarSeverity::Warning);
            co_return;
        }
        req.surface = self->surface;
        req.workspace = self->workspace;
        req.state = self->stateDir;
        req.expectedRevision = self->policyRevision;
        req.expectedSplitRevision = self->splitRevision;
        std::wstring masterCopy = self->master;
        managed_master_cache::Wipe copyWipe{masterCopy};

        self->set_busy(true);
        self->set_status(
            req.verb == CliVerb::Get
                ? tr_text(L"Loading verified preprocessor policy…", L"正在读取经校验的透明预处理策略…")
                : tr_text(L"Applying verified preprocessor policy operation…", L"正在执行经校验的透明预处理策略操作…"),
            InfoBarSeverity::Informational);
        PolicySnapshot snap;
        co_await winrt::resume_background();
        try {
            snap = run_cli(req, std::move(masterCopy));
        } catch (...) {
            snap = fail_snapshot(L"unexpected-ui-failure");
        }
        co_await ui_thread;
        if (self->closed) co_return;
        bool benignTargetError = (req.verb == CliVerb::Get) &&
            (snap.failure == L"outside-workspace" || snap.failure == L"invalid-path-or-rule" ||
             snap.failure == L"kind-mismatch" || snap.failure == L"reparse-point");
        if (!snap.success) {
            if (!benignTargetError) self->qualifiedSnapshot = false;
            self->set_busy(false);
            self->set_status(
                friendly_error(snap.failure),
                benignTargetError || snap.failure == L"revision-conflict" || snap.failure == L"mutation-uncertain"
                    ? InfoBarSeverity::Warning
                    : InfoBarSeverity::Error);
            co_return;
        }
        if (snap.workspaceRoot.empty() || !setup_ui::path_within(snap.workspaceRoot, self->workspace.wstring()) || !setup_ui::path_within(self->workspace.wstring(), snap.workspaceRoot)) {
            self->qualifiedSnapshot = false;
            self->set_busy(false);
            self->set_status(tr_text(L"Current root identity did not match. Reopen this workspace.", L"当前工作区根目录不匹配，请重新打开。"), InfoBarSeverity::Error);
            co_return;
        }
        self->qualifiedSnapshot = true;
        self->apply_snapshot(snap, syncFormToTarget);
        self->set_busy(false);
        self->set_status(okMessage, req.verb == CliVerb::Get ? InfoBarSeverity::Informational : InfoBarSeverity::Success);
        if (req.verb != CliVerb::Get && self->onSavedCallback) {
            try { self->onSavedCallback(); } catch (...) {}
        }
    }

    void trigger_preview_target() {
        if (busy || closed) return;
        auto typed = rulePath ? std::wstring(rulePath.Text()) : std::wstring{};
        if (typed.empty()) {
            set_status(friendly_error(L"invalid-path-or-rule"), InfoBarSeverity::Warning);
            return;
        }
        CliRequest req;
        req.verb = CliVerb::Get;
        req.target = typed;
        execute_async(std::move(req), false,
                      tr_text(L"Resolved effective preprocessor pipeline for target path.",
                              L"已解析目标路径的最终生效预处理流水线。"));
    }

    void browse_workspace_item(bool pickFolder) {
        if (busy || closed) return;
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

inline std::weak_ptr<DialogState> g_active_dialog;

inline bool retarget_open_dialog(std::wstring const& targetPath,Surface surface,fs::path const& workspace,fs::path const& stateDir,HWND owner) {
    if (auto active = g_active_dialog.lock()) {
        if (!active->closed && !active->busy && !targetPath.empty() && active->surface==surface && active->workspace==workspace && active->stateDir==stateDir && active->ownerHwnd==owner) {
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
    std::function<void()> onSaved = nullptr)
{
    managed_master_cache::Wipe inputMasterWipe{master};
    if (!ownerWindow || !ownerWindow.Content()) co_return;
    if (retarget_open_dialog(initialTarget,surface,workspace,stateDir,hwnd(ownerWindow))) co_return;
    if (auto existing = g_active_dialog.lock(); existing && !existing->closed) co_return;

    auto state = std::make_shared<DialogState>();
    state->surface = surface;
    state->workspace = std::move(workspace);
    state->stateDir = std::move(stateDir);
    state->master = master;
    state->ownerHwnd = hwnd(ownerWindow);
    state->onSavedCallback = std::move(onSaved);
    g_active_dialog = state;

    auto rootElement = ownerWindow.Content().as<FrameworkElement>();
    ContentDialog dialog;
    dialog.XamlRoot(rootElement.XamlRoot());
    dialog.RequestedTheme(rootElement.ActualTheme());
    dialog.Resources().Insert(box_value(L"ContentDialogMaxWidth"), box_value(720.0));
    dialog.Title(box_value(hstring(tr_text(
        L"Transparent preprocessor policy (per-subfolder & per-file)",
        L"透明预处理策略（工作区默认 / 子文件夹 / 单文件）"))));
    dialog.CloseButtonText(hstring(tr_text(L"Close", L"关闭")));
    dialog.DefaultButton(ContentDialogButton::None);
    Automation::AutomationProperties::SetAutomationId(dialog, L"PreprocessorPolicyDialog");
    state->dialog = dialog;
    auto weakState = std::weak_ptr<DialogState>(state);
    dialog.Closing([weak = weakState](auto&&, auto const& args) {
        if (auto live = weak.lock(); live && live->busy) args.Cancel(true);
    });

    bool editableSurface = (surface == Surface::ManagedLocal);

    // Pinned top header (outside ScrollViewer) so status, progress, and Refresh stay above the fold.
    Grid outer;
    outer.RowSpacing(10);
    outer.HorizontalAlignment(HorizontalAlignment::Stretch);
    outer.MaxWidth(640);
    row_def(outer, GridUnitType::Auto);
    row_def(outer, GridUnitType::Star);

    StackPanel topHeader;
    topHeader.Spacing(8);

    Grid summaryRow;
    summaryRow.ColumnSpacing(8);
    col_def(summaryRow, GridUnitType::Star);
    col_def(summaryRow, GridUnitType::Auto);

    state->surfaceSummary = raw_text(hstring(tr_text(L"Loading workspace preprocessor policy…", L"正在读取工作区透明预处理策略…")), 12);
    state->surfaceSummary.TextWrapping(TextWrapping::Wrap);
    state->surfaceSummary.IsTextSelectionEnabled(true);
    apply_secondary_foreground(state->surfaceSummary);
    Automation::AutomationProperties::SetAutomationId(state->surfaceSummary, L"PreprocessorPolicySurfaceSummary");
    Grid::SetColumn(state->surfaceSummary, 0);
    summaryRow.Children().Append(state->surfaceSummary);

    state->refreshBtn = button(hstring(tr_text(L"Refresh policy", L"刷新策略")));
    state->refreshBtn.VerticalAlignment(VerticalAlignment::Top);
    Automation::AutomationProperties::SetAutomationId(state->refreshBtn, L"RefreshProcessorPolicyButton");
    Automation::AutomationProperties::SetName(state->refreshBtn, hstring(tr_text(L"Refresh policy", L"刷新策略")));
    state->refreshBtn.Click([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) {
            CliRequest req;
            req.verb = CliVerb::Get;
            if (live->rulePath) req.target = std::wstring(live->rulePath.Text());
            live->execute_async(std::move(req), false,
                                tr_text(L"Workspace preprocessor policy refreshed.",
                                        L"已刷新工作区透明预处理策略。"));
        }
    });
    Grid::SetColumn(state->refreshBtn, 1);
    summaryRow.Children().Append(state->refreshBtn);
    topHeader.Children().Append(summaryRow);

    state->progress = ProgressBar();
    state->progress.IsIndeterminate(true);
    state->progress.Visibility(Visibility::Collapsed);
    topHeader.Children().Append(state->progress);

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
    topHeader.Children().Append(state->statusBar);

    Grid::SetRow(topHeader, 0);
    outer.Children().Append(topHeader);

    StackPanel container;
    container.Spacing(12);
    container.HorizontalAlignment(HorizontalAlignment::Stretch);
    container.Padding({0, 0, 12, 4});

    // 1. Workspace Default Card (Editable for ManagedLocal; clean read-only summary for OrdinaryWorkspace)
    if (!editableSurface) {
        StackPanel roDefaultSection;
        roDefaultSection.Spacing(6);
        roDefaultSection.Children().Append(raw_text(hstring(tr_text(L"1. Workspace default preprocessors (read-only)", L"1. 工作区默认预处理器（只读）")), 15, true));
        state->readonlyDefaultsSummary = raw_text(hstring(tr_text(L"Loading workspace defaults…", L"正在读取工作区默认策略…")), 13);
        state->readonlyDefaultsSummary.TextWrapping(TextWrapping::Wrap);
        state->readonlyDefaultsSummary.IsTextSelectionEnabled(true);
        roDefaultSection.Children().Append(state->readonlyDefaultsSummary);
        container.Children().Append(card(roDefaultSection));
    }

    StackPanel defaultSection;
    defaultSection.Spacing(8);
    defaultSection.Children().Append(raw_text(hstring(tr_text(L"1. Workspace default preprocessors", L"1. 工作区默认预处理器（全局基线）")), 15, true));
    auto defaultHint = raw_text(hstring(tr_text(
        L"Subfolders and files inherit these defaults unless overridden by a more specific directory or file rule below.",
        L"未单独配置规则的子文件夹与文件默认继承此处设置；下方更具体的子目录或单文件规则可单独开启或关闭任意阶段。")), 12);
    apply_secondary_foreground(defaultHint);
    defaultSection.Children().Append(defaultHint);

    auto defaultCompHeader = tr_text(L"Default compression", L"默认透明压缩");
    state->defaultCompression = ComboBox();
    state->defaultCompression.Header(box_value(hstring(defaultCompHeader)));
    state->defaultCompression.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->defaultCompression, L"DefaultCompression");
    Automation::AutomationProperties::SetName(state->defaultCompression, hstring(defaultCompHeader));
    for (auto const& item : {tr_text(L"Off (raw)", L"关闭（原始直传）"), std::wstring(L"Gzip"), std::wstring(L"Zstd")})
        state->defaultCompression.Items().Append(box_value(hstring(item)));
    state->defaultCompression.SelectedIndex(0);
    defaultSection.Children().Append(state->defaultCompression);

    auto defaultCryptHeader = tr_text(L"Default content encryption (rclone / OpenList crypt)", L"默认内容透明加密（rclone / OpenList crypt）");
    state->defaultCrypt = ToggleSwitch();
    state->defaultCrypt.Header(box_value(hstring(defaultCryptHeader)));
    Automation::AutomationProperties::SetAutomationId(state->defaultCrypt, L"DefaultContentCrypt");
    Automation::AutomationProperties::SetName(state->defaultCrypt, hstring(defaultCryptHeader));
    defaultSection.Children().Append(state->defaultCrypt);

    auto defaultPreviewHeader = tr_text(L"Default encrypted self-hosted thumbnail setting", L"默认自托管加密缩略图配置");
    state->defaultPreview = ToggleSwitch();
    state->defaultPreview.Header(box_value(hstring(defaultPreviewHeader)));
    Automation::AutomationProperties::SetAutomationId(state->defaultPreview, L"DefaultSelfPreview");
    Automation::AutomationProperties::SetName(state->defaultPreview, hstring(defaultPreviewHeader));
    defaultSection.Children().Append(state->defaultPreview);

    auto defaultSplitHeader = tr_text(L"Default large-file chunking setting only (≥ 1 GiB, 256 MiB parts)", L"默认大文件切块配置（仅配置，阈值 1 GiB，分片 256 MiB）");
    state->defaultSplit = ComboBox();
    state->defaultSplit.Header(box_value(hstring(defaultSplitHeader)));
    state->defaultSplit.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->defaultSplit, L"DefaultSplitMode");
    Automation::AutomationProperties::SetName(state->defaultSplit, hstring(defaultSplitHeader));
    for (auto const& item : {
             tr_text(L"Off", L"关闭大文件切块"),
             tr_text(L"rclone chunker (simple JSON)", L"开启 rclone 兼容切块 (simple JSON)"),
             tr_text(L"OpenList chunker (.folder)", L"开启 OpenList 兼容切块 (.folder)")})
        state->defaultSplit.Items().Append(box_value(hstring(item)));
    state->defaultSplit.SelectedIndex(0);
    defaultSection.Children().Append(state->defaultSplit);

    auto saveDefaultLabel = tr_text(L"Save workspace defaults", L"保存工作区默认策略");
    state->saveDefaultBtn = button(hstring(saveDefaultLabel));
    apply_accent_style(state->saveDefaultBtn);
    Automation::AutomationProperties::SetAutomationId(state->saveDefaultBtn, L"SaveDefaultPreprocessorPolicy");
    Automation::AutomationProperties::SetName(state->saveDefaultBtn, hstring(saveDefaultLabel));
    state->saveDefaultBtn.Click([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) {
            CliRequest req;
            req.verb = CliVerb::SetDefault;
            req.compression = compression_default_token(live->defaultCompression.SelectedIndex());
            req.contentCrypt = live->defaultCrypt.IsOn() ? L"on" : L"off";
            req.selfPreview = live->defaultPreview.IsOn() ? L"on" : L"off";
            req.splitMode = split_default_token(live->defaultSplit.SelectedIndex());
            req.target = std::wstring(live->rulePath.Text());
            live->execute_async(std::move(req), false,
                                tr_text(L"Workspace default preprocessor policy saved.",
                                        L"工作区默认透明预处理策略已保存。"));
        }
    });
    defaultSection.Children().Append(state->saveDefaultBtn);
    auto defaultCard = card(defaultSection);
    if (!editableSurface) defaultCard.Visibility(Visibility::Collapsed);
    container.Children().Append(defaultCard);

    // 2. Per-Subfolder / Per-File Effective Policy Checker & Override Card
    StackPanel ruleSection;
    ruleSection.Spacing(8);
    ruleSection.Children().Append(raw_text(hstring(editableSurface
        ? tr_text(L"2. Subfolder or single-file independent switch", L"2. 子文件夹 / 单文件独立开关")
        : tr_text(L"2. Check effective policy by subfolder or file", L"2. 查询子文件夹 / 单文件生效策略")), 15, true));
    auto ruleHint = raw_text(hstring(editableSurface
        ? tr_text(L"Precedence: Workspace default → shallowest subfolder → deepest subfolder → exact file. Choose 'Inherit' to keep parent settings or 'On' / 'Off' to override independently.",
                  L"优先级：工作区默认 → 上级子目录 → 最深子目录 → 精确单文件。选择“继承”保留上级设置，或单独指定“开启 / 关闭”。")
        : tr_text(L"Enter or browse a subfolder or file inside this workspace to inspect its inherited preprocessor pipeline.",
                  L"输入或浏览此工作区内的子文件夹或单文件，即可查询继承合并后的最终生效预处理策略。")), 12);
    apply_secondary_foreground(ruleHint);
    ruleSection.Children().Append(ruleHint);

    auto ruleKindHeader = tr_text(L"Rule scope", L"规则作用范围");
    state->ruleKind = ComboBox();
    state->ruleKind.Header(box_value(hstring(ruleKindHeader)));
    state->ruleKind.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->ruleKind, L"RuleTargetKind");
    Automation::AutomationProperties::SetName(state->ruleKind, hstring(ruleKindHeader));
    state->ruleKind.Items().Append(box_value(hstring(tr_text(L"Subfolder (applies to directory subtree)", L"子文件夹（对整个子目录树递归生效）"))));
    state->ruleKind.Items().Append(box_value(hstring(tr_text(L"Single file (exact file override)", L"单文件（仅对该文件精确覆盖）"))));
    state->ruleKind.SelectedIndex(0);
    if (!editableSurface) state->ruleKind.Visibility(Visibility::Collapsed);
    ruleSection.Children().Append(state->ruleKind);

    auto rulePathHeader = tr_text(L"Workspace-relative subfolder or file path", L"工作区相对路径（子文件夹或文件路径）");
    state->rulePath = TextBox();
    state->rulePath.Header(box_value(hstring(rulePathHeader)));
    state->rulePath.PlaceholderText(hstring(tr_text(L"e.g. archive/encrypted or media/public/demo.mp4", L"例如 archive/encrypted 或 media/public/demo.mp4")));
    Automation::AutomationProperties::SetAutomationId(state->rulePath, L"RuleRelativePath");
    Automation::AutomationProperties::SetName(state->rulePath, hstring(rulePathHeader));
    state->rulePath.KeyDown([weak = weakState](auto&&, Input::KeyRoutedEventArgs const& e) {
        if (e.Key() == Windows::System::VirtualKey::Enter) {
            if (auto live = weak.lock(); live && !live->closed) live->trigger_preview_target();
            e.Handled(true);
        }
    });
    ruleSection.Children().Append(state->rulePath);

    Grid pickerRow;
    pickerRow.ColumnSpacing(8);
    pickerRow.RowSpacing(8);
    col_def(pickerRow, GridUnitType::Star);
    col_def(pickerRow, GridUnitType::Star);
    row_def(pickerRow, GridUnitType::Auto);
    row_def(pickerRow, GridUnitType::Auto);

    auto browseFolderLabel = tr_text(L"Pick subfolder…", L"选择子文件夹…");
    state->browseFolderBtn = button(hstring(browseFolderLabel));
    state->browseFolderBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->browseFolderBtn, L"BrowseSubfolderButton");
    Automation::AutomationProperties::SetName(state->browseFolderBtn, hstring(browseFolderLabel));
    state->browseFolderBtn.Click([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) live->browse_workspace_item(true);
    });
    Grid::SetRow(state->browseFolderBtn, 0);
    Grid::SetColumn(state->browseFolderBtn, 0);
    pickerRow.Children().Append(state->browseFolderBtn);

    auto browseFileLabel = tr_text(L"Pick file…", L"选择单文件…");
    state->browseFileBtn = button(hstring(browseFileLabel));
    state->browseFileBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->browseFileBtn, L"BrowseFileButton");
    Automation::AutomationProperties::SetName(state->browseFileBtn, hstring(browseFileLabel));
    state->browseFileBtn.Click([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) live->browse_workspace_item(false);
    });
    Grid::SetRow(state->browseFileBtn, 0);
    Grid::SetColumn(state->browseFileBtn, 1);
    pickerRow.Children().Append(state->browseFileBtn);

    auto previewTargetLabel = tr_text(L"Check effective policy", L"查询当前生效策略");
    state->previewTargetBtn = button(hstring(previewTargetLabel));
    state->previewTargetBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->previewTargetBtn, L"PreviewEffectivePolicyButton");
    Automation::AutomationProperties::SetName(state->previewTargetBtn, hstring(previewTargetLabel));
    state->previewTargetBtn.Click([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) live->trigger_preview_target();
    });
    Grid::SetRow(state->previewTargetBtn, 1);
    Grid::SetColumn(state->previewTargetBtn, 0);
    Grid::SetColumnSpan(state->previewTargetBtn, 2);
    pickerRow.Children().Append(state->previewTargetBtn);
    ruleSection.Children().Append(pickerRow);

    Grid stageGrid;
    stageGrid.ColumnSpacing(8);
    stageGrid.RowSpacing(8);
    col_def(stageGrid, GridUnitType::Star);
    col_def(stageGrid, GridUnitType::Star);
    row_def(stageGrid, GridUnitType::Auto);
    row_def(stageGrid, GridUnitType::Auto);

    auto ruleCompHeader = tr_text(L"Compression override", L"透明压缩开关");
    state->ruleCompression = ComboBox();
    state->ruleCompression.Header(box_value(hstring(ruleCompHeader)));
    state->ruleCompression.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->ruleCompression, L"RuleCompression");
    Automation::AutomationProperties::SetName(state->ruleCompression, hstring(ruleCompHeader));
    for (auto const& item : {
             tr_text(L"Inherit parent / workspace", L"继承上级 / 工作区默认"),
             tr_text(L"Off (raw)", L"单独关闭压缩（原始）"),
             tr_text(L"On: Gzip", L"单独开启：Gzip"),
             tr_text(L"On: Zstd", L"单独开启：Zstd")})
        state->ruleCompression.Items().Append(box_value(hstring(item)));
    state->ruleCompression.SelectedIndex(0);
    Grid::SetRow(state->ruleCompression, 0);
    Grid::SetColumn(state->ruleCompression, 0);
    stageGrid.Children().Append(state->ruleCompression);

    auto ruleCryptHeader = tr_text(L"Content encryption override", L"内容透明加密开关");
    state->ruleCrypt = ComboBox();
    state->ruleCrypt.Header(box_value(hstring(ruleCryptHeader)));
    state->ruleCrypt.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->ruleCrypt, L"RuleContentCrypt");
    Automation::AutomationProperties::SetName(state->ruleCrypt, hstring(ruleCryptHeader));
    for (auto const& item : {
             tr_text(L"Inherit parent / workspace", L"继承上级 / 工作区默认"),
             tr_text(L"On (encrypt)", L"单独开启加密"),
             tr_text(L"Off (plaintext)", L"单独关闭加密（明文）")})
        state->ruleCrypt.Items().Append(box_value(hstring(item)));
    state->ruleCrypt.SelectedIndex(0);
    Grid::SetRow(state->ruleCrypt, 0);
    Grid::SetColumn(state->ruleCrypt, 1);
    stageGrid.Children().Append(state->ruleCrypt);

    auto rulePreviewHeader = tr_text(L"Encrypted thumbnail override", L"自托管加密缩略图开关");
    state->rulePreview = ComboBox();
    state->rulePreview.Header(box_value(hstring(rulePreviewHeader)));
    state->rulePreview.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->rulePreview, L"RuleSelfPreview");
    Automation::AutomationProperties::SetName(state->rulePreview, hstring(rulePreviewHeader));
    for (auto const& item : {
             tr_text(L"Inherit parent / workspace", L"继承上级 / 工作区默认"),
             tr_text(L"On", L"单独开启"),
             tr_text(L"Off", L"单独关闭")})
        state->rulePreview.Items().Append(box_value(hstring(item)));
    state->rulePreview.SelectedIndex(0);
    Grid::SetRow(state->rulePreview, 1);
    Grid::SetColumn(state->rulePreview, 0);
    stageGrid.Children().Append(state->rulePreview);

    auto ruleSplitHeader = tr_text(L"Large-file chunking override", L"大文件透明切块开关");
    state->ruleSplit = ComboBox();
    state->ruleSplit.Header(box_value(hstring(ruleSplitHeader)));
    state->ruleSplit.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->ruleSplit, L"RuleSplitMode");
    Automation::AutomationProperties::SetName(state->ruleSplit, hstring(ruleSplitHeader));
    for (auto const& item : {
             tr_text(L"Inherit parent / workspace", L"继承上级 / 工作区默认"),
             tr_text(L"Off", L"单独关闭切块"),
             tr_text(L"On: rclone simple JSON", L"单独开启：rclone 切块"),
             tr_text(L"On: OpenList .folder", L"单独开启：OpenList 切块")})
        state->ruleSplit.Items().Append(box_value(hstring(item)));
    state->ruleSplit.SelectedIndex(0);
    Grid::SetRow(state->ruleSplit, 1);
    Grid::SetColumn(state->ruleSplit, 1);
    stageGrid.Children().Append(state->ruleSplit);
    if (!editableSurface) stageGrid.Visibility(Visibility::Collapsed);
    ruleSection.Children().Append(stageGrid);

    state->resolvedSummary = raw_text(hstring(format_effective_summary(TargetView{})), 12);
    state->resolvedSummary.TextWrapping(TextWrapping::Wrap);
    state->resolvedSummary.IsTextSelectionEnabled(true);
    Automation::AutomationProperties::SetAutomationId(state->resolvedSummary, L"ResolvedEffectiveSummary");
    Automation::AutomationProperties::SetLiveSetting(state->resolvedSummary, Automation::Peers::AutomationLiveSetting::Polite);
    ruleSection.Children().Append(state->resolvedSummary);

    Grid ruleActions;
    ruleActions.ColumnSpacing(8);
    col_def(ruleActions, GridUnitType::Star);
    col_def(ruleActions, GridUnitType::Star);

    auto saveRuleLabel = tr_text(L"Save subfolder / file rule", L"保存子文件夹 / 单文件规则");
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
            req.contentCrypt = tri_bool_token(live->ruleCrypt.SelectedIndex());
            req.selfPreview = tri_bool_token(live->rulePreview.SelectedIndex());
            req.splitMode = split_rule_token(live->ruleSplit.SelectedIndex());
            req.target = typed;
            live->execute_async(std::move(req), true,
                                tr_text(L"Subfolder / file preprocessor rule saved.",
                                        L"子文件夹 / 单文件独立预处理规则已保存。"));
        }
    });
    Grid::SetColumn(state->saveRuleBtn, 0);
    ruleActions.Children().Append(state->saveRuleBtn);

    auto resetRuleLabel = tr_text(L"Reset path to inherit", L"恢复继承（移除该路径规则）");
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
                                tr_text(L"Override removed; path now inherits parent / workspace settings.",
                                        L"已移除单独覆盖规则，该路径已恢复继承上级 / 工作区设置。"));
        }
    });
    Grid::SetColumn(state->resetRuleBtn, 1);
    ruleActions.Children().Append(state->resetRuleBtn);
    if (!editableSurface) ruleActions.Visibility(Visibility::Collapsed);
    ruleSection.Children().Append(ruleActions);
    container.Children().Append(card(ruleSection));

    // 3. Configured Rules List Card
    StackPanel listSection;
    listSection.Spacing(8);
    listSection.Children().Append(raw_text(hstring(tr_text(
        L"3. Configured subfolder and file rules",
        L"3. 已配置的子文件夹与单文件规则列表")), 15, true));
    state->ruleList = ListView();
    state->ruleList.SelectionMode(ListViewSelectionMode::Single);
    state->ruleList.MaxHeight(190);
    state->ruleList.Padding({0, 2, 0, 2});
    state->ruleList.CornerRadius({8, 8, 8, 8});
    state->ruleList.HorizontalAlignment(HorizontalAlignment::Stretch);
    state->ruleList.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(state->ruleList, L"ProcessorPolicyRuleList");
    Automation::AutomationProperties::SetName(state->ruleList, hstring(tr_text(
        L"Configured subfolder and file rules",
        L"已配置的子文件夹与单文件规则列表")));
    state->ruleList.SelectionChanged([weak = weakState](auto&&, auto&&) {
        if (auto live = weak.lock(); live && !live->closed) {
            if (live->suppressRuleSelection || live->busy) return;
            int idx = live->ruleList.SelectedIndex();
            if (live->removeSelectedBtn) {
                live->removeSelectedBtn.IsEnabled(live->qualifiedSnapshot && live->surface == Surface::ManagedLocal && idx >= 0);
            }
            if (idx >= 0 && static_cast<size_t>(idx) < live->currentRules.size()) {
                auto const& chosen = live->currentRules[static_cast<size_t>(idx)];
                live->load_rule_into_form(chosen);
                live->set_status(
                    tr_text(L"Selected rule loaded into editor. Select 'Check effective policy' to inspect resolved pipeline.",
                            L"已将选中规则载入上方路径框；点击“查询当前生效策略”可查看解析后的流水线。"),
                    InfoBarSeverity::Informational);
            }
        }
    });
    listSection.Children().Append(state->ruleList);

    auto removeSelectedLabel = tr_text(L"Remove selected rule", L"移除列表中选中的规则");
    state->removeSelectedBtn = button(hstring(removeSelectedLabel));
    state->removeSelectedBtn.IsEnabled(false);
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
                                tr_text(L"Selected preprocessor rule removed.",
                                        L"已移除选中的预处理规则。"));
        }
    });
    if (!editableSurface) state->removeSelectedBtn.Visibility(Visibility::Collapsed);
    listSection.Children().Append(state->removeSelectedBtn);
    container.Children().Append(card(listSection));

    double ownerHeight = rootElement.ActualHeight();
    double maxScrollHeight = ownerHeight > 0.0
        ? std::clamp(ownerHeight * 0.68, 220.0, 560.0)
        : 460.0;
    ScrollViewer scroll;
    scroll.MaxHeight(maxScrollHeight);
    scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    scroll.Content(container);
    Grid::SetRow(scroll, 1);
    outer.Children().Append(scroll);
    dialog.Content(outer);

    state->set_busy(false); // No mutation controls before a qualified readback.
    CliRequest initialReq;
    initialReq.verb = CliVerb::Get;
    initialReq.target = initialTarget;
    state->execute_async(
        std::move(initialReq),
        !initialTarget.empty(),
        initialTarget.empty()
            ? tr_text(L"Workspace preprocessor policy loaded.", L"已加载工作区透明预处理策略。")
            : tr_text(L"Loaded preprocessor policy for the selected Explorer item.", L"已定位并加载所选路径的透明预处理策略。"));

    try {
        co_await dialog.ShowAsync();
    } catch (...) {}
    state->closed = true;
    state->wipe_master();
    state->clear_controls();
}

} // namespace processor_policy_ui
