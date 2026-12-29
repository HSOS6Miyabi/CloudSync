// Included inside struct App in windows/main.cpp.
// Self-contained Windows 11 WinUI 3 Fluent companion module for direct conflict,
// WPS pending reconciliation (inspect/settle), and protective HOLD decision UI.
//
// Integration Contract (3 lines in windows/main.cpp, zero impact on R3-10
// wps-attention-ui-smoke.ps1 WizardBodyScroll/WizardErrorDetailScroll/WizardError/WizardCancel):
//   1. Top includes (next to explorer_joint_v3_desktop_route.h):
//        #include "conflict_pending_decision_route.h"
//   2. Inside struct App (next to #include "explorer_joint_v3_desktop_app.h"):
//        #include "conflict_pending_decision_ui.h"
//   3. Mount & refresh:
//        syncPage.Children().Append(conflict_decision_build_card());
//        conflict_decision_sync_from_app(); // in update_status() & refresh_sync_page_controls()
//
// Security & Reliability Invariants:
// - Normally Visibility::Collapsed; shows automatically only on ordinary conflict,
//   WPS Attention::Reconcile / SignIn, or Direct S3 / WebDAV / SFTP HOLD.
// - Calls paired `cloudsync.exe` on a background thread with strict allowlisted
//   OS environment (NEVER passes CLOUDSYNC_DESKTOP_PROFILE, CLOUDSYNC_TOKEN, or
//   credentials), PROC_THREAD_ATTRIBUTE_HANDLE_LIST handle restriction, full
//   pipe draining, timeout enforcement, and SecureZeroMemory buffer wiping.
// - Explicit settlement ALWAYS requires an up-to-date verified inspect result
//   (`pending_settle_eligible`), a stopped workspace, re-entrancy protection,
//   `weak` capture to prevent UAF, and a double-confirmation ContentDialog with
//   Close as the default button.
// - Never claims no_pending / UNKNOWN / failure / single-item settle as global
//   synchronization success; never triggers blind auto-retry or deletes index.

struct ConflictDecisionExecOutput {
    bool ok = false;
    DWORD exitCode = 1;
    std::string rawStdout;
    std::wstring diag;
};

bool conflictDecisionBusy = false;
wps_watch_ui::Attention conflictDecisionWpsAttention = wps_watch_ui::Attention::None;
bool conflictDecisionDirectS3Hold = false;
conflict_pending_decision_route::WpsInspectResult conflictDecisionLastInspect{};
conflict_pending_decision_route::WpsSettleResult conflictDecisionLastSettle{};
conflict_pending_decision_route::DecisionRoute conflictDecisionRoute{};
fs::path conflictDecisionInspectedRoot;
fs::path conflictDecisionInspectedState;
std::wstring conflictDecisionCopyableSummary;

// WinUI 3 controls owned by the on-demand decision card (all dedicated AutomationIds).
Border conflictDecisionCard{nullptr};
InfoBar conflictDecisionInfoBar{nullptr};
ProgressRing conflictDecisionProgress{nullptr};
TextBlock conflictDecisionStatusText{nullptr};
Button conflictDecisionOpenFolderBtn{nullptr};
Button conflictDecisionHistoryBtn{nullptr};
Button conflictDecisionRecheckBtn{nullptr};
Button conflictDecisionWpsInspectBtn{nullptr};
Button conflictDecisionWpsSettleBtn{nullptr};
Button conflictDecisionDisconnectBtn{nullptr};
Button conflictDecisionActivityBtn{nullptr};
Button conflictDecisionSettingsBtn{nullptr};
Button conflictDecisionCopyResultBtn{nullptr};
ListView conflictDecisionResultList{nullptr};

std::wstring conflict_decision_tr(wchar_t const* en, wchar_t const* zh) const {
    return ui::chinese() ? zh : en;
}

std::wstring conflict_decision_pick(
    conflict_pending_decision_route::BilingualCopy const& copy) const {
    return std::wstring(ui::chinese() ? copy.zh : copy.en);
}

void conflict_decision_reset_wps_inspection_state() {
    conflictDecisionLastInspect = conflict_pending_decision_route::WpsInspectResult{};
    conflictDecisionLastInspect.outcome =
        conflict_pending_decision_route::WpsInspectOutcome::not_inspected;
    conflictDecisionLastSettle = conflict_pending_decision_route::WpsSettleResult{};
    conflictDecisionLastSettle.outcome =
        conflict_pending_decision_route::WpsSettleOutcome::not_attempted;
    conflictDecisionInspectedRoot.clear();
    conflictDecisionInspectedState.clear();
}

void conflict_decision_note_wps_attention(wps_watch_ui::Attention attention) {
    if (conflictDecisionWpsAttention != attention) {
        conflictDecisionWpsAttention = attention;
        conflict_decision_reset_wps_inspection_state();
    }
    conflict_decision_sync_from_app();
}

void conflict_decision_note_direct_s3_hold(bool active) {
    conflictDecisionDirectS3Hold = active;
    conflict_decision_sync_from_app();
}

std::pair<fs::path, fs::path> conflict_decision_resolve_workspace_paths() const {
    fs::path resolvedRoot = child ? activeRoot : fs::path{};
    if (resolvedRoot.empty()) {
        auto savedRoot = load_setting(L"Root");
        if (!savedRoot.empty()) {
            resolvedRoot = fs::path(savedRoot);
        } else if (root) {
            auto typedRoot = std::wstring(root.Text());
            if (!typedRoot.empty()) resolvedRoot = fs::path(typedRoot);
        }
    }

    fs::path resolvedState = child ? activeState : fs::path{};
    if (resolvedState.empty()) {
        auto savedState = load_setting(L"State");
        if (!savedState.empty()) {
            resolvedState = fs::path(savedState);
        } else if (state) {
            auto typedState = std::wstring(state.Text());
            if (!typedState.empty()) resolvedState = fs::path(typedState);
        }
    }
    return {std::move(resolvedRoot), std::move(resolvedState)};
}

conflict_pending_decision_route::WorkspaceFacts conflict_decision_collect_facts() const {
    using namespace conflict_pending_decision_route;
    WorkspaceFacts f{};
    f.panel_status_state = panelStatusState;
    f.workspace_running = (child != nullptr);

    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    std::error_code ec;
    f.has_local_root =
        is_valid_cli_path_arg(resolvedRoot.wstring()) && fs::is_directory(resolvedRoot, ec) && !ec;
    ec.clear();
    f.has_state_dir =
        is_valid_cli_path_arg(resolvedState.wstring()) && fs::is_directory(resolvedState, ec) && !ec;
    ec.clear();
    f.exact_companion_pair = fs::is_regular_file(executable_dir() / L"cloudsync.exe", ec) && !ec;

    const int currentMode = child ? connectedWorkspaceMode : mode();
    f.supports_version_history = (currentMode == 2 || currentMode == 3);

    // Direct HOLDs: live hold handles + startup hold diagnostics + explicit note.
    f.direct_sftp_identity_hold =
        (child != nullptr && sftpIdentityHoldChild == child) ||
        (directFirstUseFailure == sftp_identity_notice::startup.en ||
         directFirstUseFailure == sftp_identity_notice::startup.zh ||
         directFirstUseFailure == sftp_identity_notice::changed.en ||
         directFirstUseFailure == sftp_identity_notice::changed.zh);
    f.direct_webdav_move_hold =
        (child != nullptr && webdavMoveHoldChild == child) ||
        directMoveStartupHold ||
        (panelStatusDetail.find(webdav_move_notice::reason) != std::wstring::npos);
    f.direct_s3_hold =
        conflictDecisionDirectS3Hold ||
        (directFirstUseFailure == s3_publication_notice::detail.en ||
         directFirstUseFailure == s3_publication_notice::detail.zh) ||
        (panelStatusDetail.find(s3_publication_notice::reason) != std::wstring::npos);

    // WPS Attention detection: explicit tracker + startup state + typed copy fallback.
    const auto reconcileCopy = wps_watch_ui::attention_copy(wps_watch_ui::Attention::Reconcile);
    const auto signInCopy = wps_watch_ui::attention_copy(wps_watch_ui::Attention::SignIn);
    const bool startupReconcile =
        wpsStartup.stage == L"synchronization" && wpsStartup.code == L"reconciliation-required";
    const bool titleMatchesReconcile =
        panelStatusTitle == reconcileCopy.title.en || panelStatusTitle == reconcileCopy.title.zh;
    const bool titleMatchesSignIn =
        panelStatusTitle == signInCopy.title.en || panelStatusTitle == signInCopy.title.zh;

    f.wps_reconcile_attention =
        (conflictDecisionWpsAttention == wps_watch_ui::Attention::Reconcile) ||
        startupReconcile ||
        titleMatchesReconcile;
    f.wps_sign_in_attention =
        !f.wps_reconcile_attention &&
        ((conflictDecisionWpsAttention == wps_watch_ui::Attention::SignIn) || titleMatchesSignIn);

    // Inspect snapshot applies ONLY if it matches the currently resolved root & state.
    const bool pathsMatchInspect =
        !conflictDecisionInspectedRoot.empty() &&
        !conflictDecisionInspectedState.empty() &&
        conflictDecisionInspectedRoot == resolvedRoot &&
        conflictDecisionInspectedState == resolvedState;

    f.wps_inspect_outcome =
        pathsMatchInspect ? conflictDecisionLastInspect.outcome : WpsInspectOutcome::not_inspected;
    f.wps_settle_outcome =
        pathsMatchInspect ? conflictDecisionLastSettle.outcome : WpsSettleOutcome::not_attempted;
    return f;
}

static ConflictDecisionExecOutput conflict_decision_invoke_isolated_cli(
    std::wstring const& subcommandArgs,
    DWORD timeoutMs = 120000) {
    ConflictDecisionExecOutput out{};
    auto exe = executable_dir() / L"cloudsync.exe";
    std::error_code ec;
    if (!fs::is_regular_file(exe, ec) || ec) {
        out.diag = L"companion-cloudsync-missing";
        return out;
    }

    std::wstring cmd = quote(exe.wstring()) + L" " + subcommandArgs;

    struct VecWipe {
        std::vector<wchar_t>& v;
        ~VecWipe() {
            if (!v.empty()) SecureZeroMemory(v.data(), v.size() * sizeof(wchar_t));
        }
    };
    struct EntriesWipe {
        std::vector<std::wstring>& v;
        ~EntriesWipe() {
            for (auto& s : v) {
                if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
            }
        }
    };
    struct HandleGuard {
        HANDLE value = nullptr;
        HandleGuard() = default;
        HandleGuard(HandleGuard const&) = delete;
        HandleGuard& operator=(HandleGuard const&) = delete;
        ~HandleGuard() {
            if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        }
    };

    // Strict OS-only allowlist: NEVER forwards CLOUDSYNC_DESKTOP_PROFILE,
    // CLOUDSYNC_TOKEN, or any workspace credential (also enforced by Rust CLI).
    auto baseEnv = child_environment(L"");
    VecWipe baseEnvWipe{baseEnv};
    constexpr wchar_t const* allowed[] = {
        L"SystemRoot=", L"WINDIR=", L"PATH=", L"TEMP=", L"TMP=",
        L"USERPROFILE=", L"LOCALAPPDATA=", L"APPDATA=", L"PROGRAMDATA=",
        L"SystemDrive=", L"HOMEDRIVE=", L"HOMEPATH="
    };
    std::vector<std::wstring> entries;
    EntriesWipe entriesWipe{entries};

    for (auto p = baseEnv.data(); *p; p += wcslen(p) + 1) {
        if (std::any_of(std::begin(allowed), std::end(allowed), [&](wchar_t const* pfx) {
                return _wcsnicmp(p, pfx, wcslen(pfx)) == 0;
            })) {
            entries.emplace_back(p);
        }
    }
    std::sort(entries.begin(), entries.end(), [](std::wstring const& a, std::wstring const& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });

    std::vector<wchar_t> env;
    VecWipe envWipe{env};
    for (auto const& item : entries) {
        env.insert(env.end(), item.begin(), item.end());
        env.push_back(0);
    }
    env.push_back(0);

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HandleGuard reader, writer, input;
    if (!CreatePipe(&reader.value, &writer.value, &sa, 0) ||
        !SetHandleInformation(reader.value, HANDLE_FLAG_INHERIT, 0)) {
        out.diag = L"pipe-failed";
        return out;
    }
    input.value = CreateFileW(
        L"NUL",
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa,
        OPEN_EXISTING,
        0,
        nullptr);
    if (input.value == INVALID_HANDLE_VALUE) {
        out.diag = L"nul-input-failed";
        return out;
    }

    STARTUPINFOEXW sx{};
    sx.StartupInfo.cb = sizeof(sx);
    sx.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    sx.StartupInfo.hStdInput = input.value;
    sx.StartupInfo.hStdOutput = writer.value;
    sx.StartupInfo.hStdError = writer.value;

    SIZE_T reqSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &reqSize);
    if (!reqSize) {
        out.diag = L"attr-size-failed";
        return out;
    }
    std::vector<unsigned char> attrBuf(reqSize);
    sx.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    if (!InitializeProcThreadAttributeList(sx.lpAttributeList, 1, 0, &reqSize)) {
        out.diag = L"attr-init-failed";
        return out;
    }
    struct AttrGuard {
        LPPROC_THREAD_ATTRIBUTE_LIST p;
        ~AttrGuard() { DeleteProcThreadAttributeList(p); }
    } attrGuard{sx.lpAttributeList};

    HANDLE inherited[] = {input.value, writer.value};
    if (!UpdateProcThreadAttribute(
            sx.lpAttributeList,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherited,
            sizeof(inherited),
            nullptr,
            nullptr)) {
        out.diag = L"attr-update-failed";
        return out;
    }

    PROCESS_INFORMATION pi{};
    HandleGuard proc, thread;
    BOOL started = CreateProcessW(
        exe.c_str(),
        cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
        env.data(),
        exe.parent_path().c_str(),
        &sx.StartupInfo,
        &pi);
    DWORD spawnErr = started ? 0 : GetLastError();
    if (!env.empty()) SecureZeroMemory(env.data(), env.size() * sizeof(wchar_t));
    for (auto& s : entries) {
        if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    }

    if (!started) {
        out.diag = L"child-spawn-" + std::to_wstring(spawnErr);
        return out;
    }
    proc.value = pi.hProcess;
    thread.value = pi.hThread;
    CloseHandle(writer.value);
    writer.value = nullptr;

    const auto deadline = GetTickCount64() + timeoutMs;
    bool timedOut = false;
    bool readFailed = false;
    bool tooLarge = false;
    auto drain_available = [&]() -> bool {
        DWORD avail = 0;
        if (!PeekNamedPipe(reader.value, nullptr, 0, nullptr, &avail, nullptr)) {
            if (GetLastError() != ERROR_BROKEN_PIPE) {
                readFailed = true;
            }
            return false;
        }
        if (!avail) return false;
        char chunk[4096]{};
        DWORD n = 0;
        if (!ReadFile(reader.value, chunk, std::min<DWORD>(avail, sizeof(chunk)), &n, nullptr)) {
            if (GetLastError() != ERROR_BROKEN_PIPE) {
                readFailed = true;
            }
            return false;
        }
        if (out.rawStdout.size() + n <= conflict_pending_decision_route::max_cli_json_bytes && !tooLarge) {
            out.rawStdout.append(chunk, n);
        } else {
            tooLarge = true;
        }
        SecureZeroMemory(chunk, sizeof(chunk));
        return n > 0;
    };

    for (;;) {
        if (GetTickCount64() >= deadline) {
            timedOut = true;
            break;
        }
        if (drain_available()) {
            continue;
        }
        if (readFailed) {
            break;
        }
        const DWORD waitRc = WaitForSingleObject(proc.value, 5);
        if (waitRc == WAIT_OBJECT_0) {
            while (!readFailed && drain_available()) {}
            break;
        }
        if (waitRc == WAIT_FAILED) {
            readFailed = true;
            break;
        }
    }

    if (timedOut || readFailed) {
        TerminateProcess(proc.value, 1);
        WaitForSingleObject(proc.value, 3000);
    }
    DWORD code = 1;
    if (!GetExitCodeProcess(proc.value, &code)) {
        readFailed = true;
    }
    out.exitCode = code;
    if (timedOut) {
        out.diag = L"child-timeout";
        return out;
    }
    if (readFailed || tooLarge) {
        out.diag = tooLarge ? L"output-too-large" : L"pipe-read-failed";
        return out;
    }
    out.ok = (code == 0);
    if (!out.ok) {
        out.diag = widen_text(out.rawStdout);
        if (out.diag.size() > 360) {
            out.diag = out.diag.substr(0, 360) + L"…";
        }
    }
    return out;
}

static bool conflict_decision_copy_to_clipboard(std::wstring const& textToCopy) noexcept {
    if (textToCopy.empty()) return false;
    if (!OpenClipboard(nullptr)) return false;
    struct ClipboardGuard {
        ~ClipboardGuard() { CloseClipboard(); }
    } guard{};
    if (!EmptyClipboard()) return false;
    const SIZE_T bytes = (textToCopy.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) return false;
    void* dst = GlobalLock(mem);
    if (!dst) {
        GlobalFree(mem);
        return false;
    }
    memcpy(dst, textToCopy.c_str(), bytes);
    GlobalUnlock(mem);
    if (!SetClipboardData(CF_UNICODETEXT, mem)) {
        GlobalFree(mem);
        return false;
    }
    return true;
}

void conflict_decision_populate_result_rows(std::vector<std::wstring> const& rows) {
    conflictDecisionCopyableSummary.clear();
    if (!conflictDecisionResultList) return;
    conflictDecisionResultList.Items().Clear();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i > 0) conflictDecisionCopyableSummary += L"\r\n";
        conflictDecisionCopyableSummary += rows[i];

        auto rowText = raw_text(hstring(rows[i]), 12);
        rowText.TextWrapping(TextWrapping::Wrap);
        rowText.IsTextSelectionEnabled(true);
        conflictDecisionResultList.Items().Append(rowText);
    }
    const bool hasRows = !rows.empty();
    conflictDecisionResultList.Visibility(hasRows ? Visibility::Visible : Visibility::Collapsed);
    if (conflictDecisionCopyResultBtn) {
        conflictDecisionCopyResultBtn.Visibility(hasRows ? Visibility::Visible : Visibility::Collapsed);
        conflictDecisionCopyResultBtn.IsEnabled(!conflictDecisionBusy && hasRows);
    }
}

void conflict_decision_render_wps_inspect_rows(
    conflict_pending_decision_route::WpsInspectResult const& res,
    std::wstring const& extraDiag = L"") {
    using namespace conflict_pending_decision_route;
    std::vector<std::wstring> rows;
    rows.push_back(
        conflict_decision_tr(L"Inspection summary: ", L"只读检查结论：") +
        conflict_decision_pick(inspect_outcome_summary(res.outcome)));
    rows.push_back(
        conflict_decision_tr(L"Status: ", L"状态：") +
        (res.raw_status.empty() ? conflict_decision_tr(L"(unavailable)", L"（不可用）") : widen_text(res.raw_status)) +
        conflict_decision_tr(L" | Diagnostic: ", L" | 诊断码：") +
        widen_text(res.diagnostic_code));

    if (res.outcome == WpsInspectOutcome::pending_settle_eligible ||
        res.outcome == WpsInspectOutcome::pending_retained_not_settleable) {
        rows.push_back(
            conflict_decision_tr(L"Target path: ", L"目标相对路径：") + widen_text(res.relative_path));
        rows.push_back(
            conflict_decision_tr(L"Phase / Epoch: ", L"阶段 / 代际：") +
            widen_text(res.phase) + L" / " + std::to_wstring(res.epoch) +
            conflict_decision_tr(L" | Published candidate: ", L" | 已发布候选：") +
            (res.already_published_candidate ? conflict_decision_tr(L"yes", L"是") : conflict_decision_tr(L"no", L"否")) +
            conflict_decision_tr(L" | Baseline current: ", L" | 基线一致：") +
            (res.baseline_current ? conflict_decision_tr(L"yes", L"是") : conflict_decision_tr(L"no", L"否")));
        rows.push_back(
            conflict_decision_tr(L"Operation: ", L"操作编号：") + widen_text(res.operation));
        rows.push_back(
            conflict_decision_tr(L"Active file: ", L"当前文件：") +
            widen_text(res.active.status) + L" — " + widen_text(res.active.path));
        rows.push_back(
            conflict_decision_tr(L"Download stage: ", L"下载暂存：") +
            widen_text(res.download_stage.status) + L" — " + widen_text(res.download_stage.path));
        rows.push_back(
            conflict_decision_tr(L"Original quarantine: ", L"原件隔离区：") +
            widen_text(res.original_quarantine.status) + L" — " + widen_text(res.original_quarantine.path));
        rows.push_back(
            conflict_decision_tr(L"Upload history provenance: ", L"上传历史溯源：") +
            widen_text(res.upload_history_provenance));
        rows.push_back(
            conflict_decision_tr(L"Pending digest: ", L"待处理摘要：") + widen_text(res.pending_digest));
        rows.push_back(
            conflict_decision_tr(L"Observation digest: ", L"观测摘要：") + widen_text(res.observation_digest));
        rows.push_back(
            conflict_decision_tr(L"Proposed baseline digest: ", L"建议基线摘要：") +
            (res.proposed_baseline_digest.empty()
                 ? conflict_decision_tr(L"(null — unavailable)", L"（空 — 不可结算）")
                 : widen_text(res.proposed_baseline_digest)));
    }
    if (!extraDiag.empty()) {
        rows.push_back(conflict_decision_tr(L"CLI detail: ", L"CLI 详情：") + extraDiag);
    }
    conflict_decision_populate_result_rows(rows);
}

void conflict_decision_render_wps_settle_rows(
    conflict_pending_decision_route::WpsSettleResult const& res,
    std::wstring const& extraDiag = L"") {
    using namespace conflict_pending_decision_route;
    std::vector<std::wstring> rows;
    rows.push_back(
        conflict_decision_tr(L"Settlement result: ", L"显式结算结果：") +
        conflict_decision_pick(settle_outcome_summary(res.outcome)));
    rows.push_back(
        conflict_decision_tr(L"Status: ", L"状态：") +
        (res.raw_status.empty() ? conflict_decision_tr(L"(unconfirmed)", L"（未确认）") : widen_text(res.raw_status)) +
        conflict_decision_tr(L" | Diagnostic: ", L" | 诊断码：") +
        widen_text(res.diagnostic_code));
    if (res.outcome == WpsSettleOutcome::settled_existing_publication) {
        rows.push_back(
            conflict_decision_tr(L"Operation: ", L"操作编号：") + widen_text(res.operation) +
            L" | epoch=" + std::to_wstring(res.epoch));
        rows.push_back(
            conflict_decision_tr(L"Baseline updated: ", L"基线已更新：") +
            conflict_decision_tr(L"yes", L"是") +
            conflict_decision_tr(L" | Pending cleared: ", L" | 待处理项已清除：") +
            conflict_decision_tr(L"yes", L"是") +
            conflict_decision_tr(L" | Workspace files mutated: ", L" | 数据文件被修改：") +
            conflict_decision_tr(L"no", L"否") +
            conflict_decision_tr(L" | Provider called: ", L" | 调用远端：") +
            conflict_decision_tr(L"no", L"否"));
        rows.push_back(
            conflict_decision_tr(L"Settled baseline digest: ", L"已结算基线摘要：") +
            widen_text(res.proposed_baseline_digest));
    }
    if (!extraDiag.empty()) {
        rows.push_back(conflict_decision_tr(L"CLI detail: ", L"CLI 详情：") + extraDiag);
    }
    conflict_decision_populate_result_rows(rows);
}

void conflict_decision_apply_button_visibility_and_state() {
    if (!conflictDecisionCard) return;
    const auto& r = conflictDecisionRoute;
    const bool idle = !conflictDecisionBusy;

    conflictDecisionCard.Visibility(r.panel_visible ? Visibility::Visible : Visibility::Collapsed);
    if (conflictDecisionProgress) {
        conflictDecisionProgress.IsActive(conflictDecisionBusy);
        conflictDecisionProgress.Visibility(conflictDecisionBusy ? Visibility::Visible : Visibility::Collapsed);
    }
    if (!r.panel_visible) return;

    const auto banner = conflict_pending_decision_route::situation_banner_copy(r.situation);
    if (conflictDecisionInfoBar) {
        conflictDecisionInfoBar.IsOpen(true);
        conflictDecisionInfoBar.Title(hstring(conflict_decision_pick(banner.title)));
        conflictDecisionInfoBar.Message(hstring(conflict_decision_pick(banner.message)));
        conflictDecisionInfoBar.Severity(
            r.is_protective_hold ? InfoBarSeverity::Error : InfoBarSeverity::Warning);
    }

    auto setBtn = [idle](Button const& btn, bool visible, bool enabled) {
        if (!btn) return;
        btn.Visibility(visible ? Visibility::Visible : Visibility::Collapsed);
        btn.IsEnabled(idle && enabled);
    };

    const bool isConflict = (r.situation == conflict_pending_decision_route::SituationKind::ordinary_conflict);
    const bool isWpsReconcile =
        (r.situation == conflict_pending_decision_route::SituationKind::wps_reconcile_pending);
    const bool isHold =
        r.situation == conflict_pending_decision_route::SituationKind::direct_s3_hold ||
        r.situation == conflict_pending_decision_route::SituationKind::direct_webdav_move_hold ||
        r.situation == conflict_pending_decision_route::SituationKind::direct_sftp_identity_hold;

    setBtn(conflictDecisionOpenFolderBtn, r.allow_open_local_folder, r.allow_open_local_folder);
    setBtn(conflictDecisionHistoryBtn, isConflict, r.allow_view_restore_history);
    setBtn(conflictDecisionRecheckBtn, isConflict, r.allow_readonly_recheck);
    setBtn(conflictDecisionWpsInspectBtn, isWpsReconcile, r.allow_wps_inspect);
    setBtn(conflictDecisionWpsSettleBtn, isWpsReconcile, r.allow_wps_explicit_settle);
    setBtn(conflictDecisionDisconnectBtn, r.allow_disconnect_normal, r.allow_disconnect_normal);
    setBtn(conflictDecisionActivityBtn, isHold || isWpsReconcile || isConflict, r.allow_open_activity_details);
    setBtn(conflictDecisionSettingsBtn, r.allow_open_connection_settings, r.allow_open_connection_settings);
    if (conflictDecisionCopyResultBtn) {
        const bool hasSummary = !conflictDecisionCopyableSummary.empty();
        conflictDecisionCopyResultBtn.Visibility(hasSummary ? Visibility::Visible : Visibility::Collapsed);
        conflictDecisionCopyResultBtn.IsEnabled(idle && hasSummary);
    }

    if (conflictDecisionStatusText) {
        std::wstring statusMsg;
        if (conflictDecisionBusy) {
            statusMsg = conflict_decision_tr(
                L"Running isolated read-only check / decision command…",
                L"正在后台执行隔离检查或显式决策命令…");
        } else if (isWpsReconcile && r.requires_stop_before_wps_inspect) {
            statusMsg = conflict_decision_tr(
                L"Workspace is currently running. Disconnect first so the index is cold before running read-only WPS inspection.",
                L"当前工作区正在运行。WPS 本地替换只读检查要求索引处于完全停止状态，请先点击「断开同步」后再执行只读检查。");
        } else if (isWpsReconcile &&
                   conflictDecisionLastSettle.outcome !=
                       conflict_pending_decision_route::WpsSettleOutcome::not_attempted) {
            statusMsg = conflict_decision_pick(
                conflict_pending_decision_route::settle_outcome_summary(conflictDecisionLastSettle.outcome));
        } else if (isWpsReconcile) {
            statusMsg = conflict_decision_pick(
                conflict_pending_decision_route::inspect_outcome_summary(conflictDecisionLastInspect.outcome));
        } else if (isConflict && !r.allow_view_restore_history) {
            statusMsg = conflict_decision_tr(
                L"Open the local folder to review preserved conflict copies, or run a read-only recheck. Version history is available for Restic and WPS 365 workspaces.",
                L"请打开本地同步目录核对保留的冲突副本，或执行只读重新核查。（历史版本恢复仅适用于 Restic 与 WPS 365 工作区。）");
        }
        conflictDecisionStatusText.Text(hstring(statusMsg));
        conflictDecisionStatusText.Visibility(statusMsg.empty() ? Visibility::Collapsed : Visibility::Visible);
    }
}

void conflict_decision_sync_from_app() {
    auto facts = conflict_decision_collect_facts();
    conflictDecisionRoute = conflict_pending_decision_route::classify(facts);
    if (!conflictDecisionRoute.panel_visible && !conflictDecisionBusy) {
        conflictDecisionCopyableSummary.clear();
        if (conflictDecisionResultList) {
            conflictDecisionResultList.Items().Clear();
            conflictDecisionResultList.Visibility(Visibility::Collapsed);
        }
    }
    conflict_decision_apply_button_visibility_and_state();
}

void conflict_decision_run_ordinary_readonly_recheck() {
    if (conflictDecisionBusy || quitting) return;
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    std::vector<std::wstring> rows;
    std::error_code ec;
    const bool rootOk = !resolvedRoot.empty() && fs::is_directory(resolvedRoot, ec) && !ec;
    ec.clear();
    const bool stateOk = !resolvedState.empty() && fs::is_directory(resolvedState, ec) && !ec;
    rows.push_back(
        conflict_decision_tr(
            L"Read-only recheck completed (no files or index modified; not global sync success).",
            L"已完成只读重新核查（未修改本地文件或索引，不代表全局同步成功）。"));
    rows.push_back(
        conflict_decision_tr(L"Local workspace folder: ", L"本地同步目录：") +
        (resolvedRoot.empty() ? conflict_decision_tr(L"(not configured)", L"（未配置）") : resolvedRoot.wstring()) +
        (rootOk ? conflict_decision_tr(L" [accessible]", L" [可访问]") : conflict_decision_tr(L" [unavailable]", L" [不可用]")));
    rows.push_back(
        conflict_decision_tr(L"Index / state directory: ", L"本地索引目录：") +
        (resolvedState.empty() ? conflict_decision_tr(L"(not configured)", L"（未配置）") : resolvedState.wstring()) +
        (stateOk ? conflict_decision_tr(L" [present]", L" [存在]") : conflict_decision_tr(L" [unavailable]", L" [不可用]")));
    rows.push_back(
        conflict_decision_tr(L"Current reported state: ", L"当前状态：") +
        ui::tr(panelStatusTitle) + L" — " + ui::tr(panelStatusDetail));
    conflict_decision_populate_result_rows(rows);
    add_log(conflict_decision_tr(
        L"Conflict decision panel: read-only recheck refreshed workspace state.",
        L"冲突决策面板：已完成只读重新核查，未触发自动重试或删除索引。"));
    conflict_decision_sync_from_app();
}

winrt::fire_and_forget conflict_decision_run_wps_inspect_async() {
    if (conflictDecisionBusy || quitting || rebuilding) co_return;
    if (child != nullptr) {
        conflict_decision_sync_from_app();
        co_return;
    }

    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    auto argsOpt = conflict_pending_decision_route::build_wps_inspect_args(
        resolvedRoot.wstring(),
        resolvedState.wstring());
    if (!argsOpt) {
        conflictDecisionLastInspect = conflict_pending_decision_route::WpsInspectResult{};
        conflictDecisionLastInspect.outcome =
            conflict_pending_decision_route::WpsInspectOutcome::process_failed;
        conflictDecisionLastInspect.diagnostic_code = "invalid_workspace_paths";
        conflict_decision_render_wps_inspect_rows(
            conflictDecisionLastInspect,
            conflict_decision_tr(
                L"Workspace root and state must be distinct valid absolute local paths.",
                L"本地同步目录与索引目录必须为彼此独立的有效绝对路径。"));
        conflict_decision_sync_from_app();
        co_return;
    }

    conflictDecisionBusy = true;
    conflictDecisionLastSettle = conflict_pending_decision_route::WpsSettleResult{};
    conflictDecisionLastSettle.outcome =
        conflict_pending_decision_route::WpsSettleOutcome::not_attempted;
    conflict_decision_apply_button_visibility_and_state();

    auto weak = get_weak();
    winrt::apartment_context uiCtx;
    std::wstring args = *argsOpt;
    ConflictDecisionExecOutput exec{};

    co_await winrt::resume_background();
    try {
        exec = conflict_decision_invoke_isolated_cli(args);
    } catch (...) {
        exec.ok = false;
        exec.exitCode = 1;
        exec.diag = L"inspect-exec-exception";
    }
    co_await uiCtx;

    auto self = weak.get();
    if (!self || self->quitting || self->rebuilding) co_return;
    self->conflictDecisionBusy = false;

    auto parsed = conflict_pending_decision_route::parse_wps_inspect_output(
        exec.ok,
        static_cast<std::uint32_t>(exec.exitCode),
        exec.rawStdout);
    self->conflictDecisionLastInspect = parsed;
    self->conflictDecisionInspectedRoot = resolvedRoot;
    self->conflictDecisionInspectedState = resolvedState;

    self->conflict_decision_render_wps_inspect_rows(parsed, exec.ok ? L"" : exec.diag);
    self->add_log(
        self->conflict_decision_tr(L"WPS read-only inspect: ", L"WPS 只读检查结果：") +
        self->conflict_decision_pick(
            conflict_pending_decision_route::inspect_outcome_summary(parsed.outcome)));
    self->conflict_decision_sync_from_app();
}

winrt::fire_and_forget conflict_decision_confirm_and_settle_wps_async() {
    if (conflictDecisionBusy || modalDialogOpen || quitting || rebuilding || child != nullptr) {
        co_return;
    }
    if (!conflictDecisionLastInspect.can_explicitly_settle()) {
        conflict_decision_sync_from_app();
        co_return;
    }

    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    if (resolvedRoot != conflictDecisionInspectedRoot ||
        resolvedState != conflictDecisionInspectedState) {
        conflict_decision_reset_wps_inspection_state();
        conflict_decision_sync_from_app();
        co_return;
    }

    auto settleArgsOpt = conflict_pending_decision_route::build_wps_settle_args(
        resolvedRoot.wstring(),
        resolvedState.wstring(),
        conflictDecisionLastInspect);
    if (!settleArgsOpt) {
        conflict_decision_sync_from_app();
        co_return;
    }

    auto owner = settings;
    if (!owner || !owner.Content()) co_return;
    auto contentRoot = owner.Content().try_as<FrameworkElement>();
    if (!contentRoot || !contentRoot.XamlRoot()) co_return;

    auto weak = get_weak();
    auto reviewedSnapshot = conflictDecisionLastInspect;
    std::wstring settleArgs = *settleArgsOpt;

    ContentDialogResult choice = ContentDialogResult::None;
    {
        ModalDialogGuard modal{modalDialogOpen};
        if (!modal) co_return;

        ContentDialog dialog;
        dialog.XamlRoot(contentRoot.XamlRoot());
        dialog.RequestedTheme(contentRoot.ActualTheme());
        dialog.Title(box_value(hstring(conflict_decision_tr(
            L"Confirm explicit WPS local replacement settlement",
            L"二次确认：显式结算 WPS 本地替换待处理项"))));
        dialog.PrimaryButtonText(hstring(conflict_decision_tr(
            L"Confirm explicit settlement",
            L"确认显式结算")));
        dialog.CloseButtonText(ui::htr(L"Cancel"));
        dialog.DefaultButton(ContentDialogButton::Close);

        StackPanel body;
        body.Spacing(8);

        auto intro = raw_text(hstring(conflict_decision_tr(
            L"Review the exact verified item below before confirming. Settlement updates ONLY the stopped local index baseline and clears this single pending record.",
            L"请在确认前核对下方经只读检查核验的目标项。显式结算仅更新已停止的本地索引基线并清除该条待处理记录。")), 13);
        intro.TextWrapping(TextWrapping::Wrap);
        body.Children().Append(intro);

        auto addDetailLine = [&](std::wstring const& line) {
            auto t = raw_text(hstring(line), 12);
            t.TextWrapping(TextWrapping::Wrap);
            t.IsTextSelectionEnabled(true);
            body.Children().Append(t);
        };

        addDetailLine(
            conflict_decision_tr(L"Target file: ", L"目标文件：") +
            widen_text(reviewedSnapshot.relative_path));
        addDetailLine(
            conflict_decision_tr(L"Operation: ", L"操作编号：") +
            widen_text(reviewedSnapshot.operation) + L" (epoch 6 / published)");
        addDetailLine(
            conflict_decision_tr(L"Active / Quarantine: ", L"当前文件 / 隔离区原件：") +
            widen_text(reviewedSnapshot.active.status) + L" / " +
            widen_text(reviewedSnapshot.original_quarantine.status));
        addDetailLine(
            conflict_decision_tr(L"Upload history provenance: ", L"上传历史溯源：") +
            widen_text(reviewedSnapshot.upload_history_provenance));
        addDetailLine(
            conflict_decision_tr(L"Pending digest: ", L"待处理摘要：") +
            widen_text(reviewedSnapshot.pending_digest));
        addDetailLine(
            conflict_decision_tr(L"Observation digest: ", L"观测摘要：") +
            widen_text(reviewedSnapshot.observation_digest));
        addDetailLine(
            conflict_decision_tr(L"Proposed baseline digest: ", L"建议基线摘要：") +
            widen_text(reviewedSnapshot.proposed_baseline_digest));

        auto risk = raw_text(hstring(conflict_decision_tr(
            L"Retention & risk notice:\n"
            L"• Original quarantined copy and workspace data files are preserved (files_mutated = false; no remote API call).\n"
            L"• Do NOT delete the index directory.\n"
            L"• Settling this item does NOT mean global synchronization succeeded.\n"
            L"• If settlement fails or its outcome is uncertain, do NOT retry blindly — run read-only inspection again.",
            L"保留与风险说明：\n"
            L"• 隔离区原件与工作区数据文件均原样保留（files_mutated = false，不发起远端请求）。\n"
            L"• 切勿删除本地索引目录。\n"
            L"• 显式结算该条目仅完成本次已发布替换的索引确认，不代表全局同步成功。\n"
            L"• 若结算失败或提交结果不确定，切勿盲目自动重试，请重新执行只读检查核对。")), 12);
        risk.TextWrapping(TextWrapping::Wrap);
        risk.Foreground(warning_brush(contentRoot.ActualTheme()));
        body.Children().Append(risk);

        dialog.Content(dialog_scroll(body, contentRoot, 420.0));
        choice = co_await dialog.ShowAsync();
    }

    auto selfAfterDialog = weak.get();
    if (!selfAfterDialog || selfAfterDialog->quitting || selfAfterDialog->rebuilding) co_return;
    if (choice != ContentDialogResult::Primary) co_return;

    // Re-verify live preconditions after user confirmation.
    if (selfAfterDialog->conflictDecisionBusy || selfAfterDialog->child != nullptr) {
        selfAfterDialog->conflict_decision_sync_from_app();
        co_return;
    }
    auto [curRoot, curState] = selfAfterDialog->conflict_decision_resolve_workspace_paths();
    if (curRoot != resolvedRoot || curState != resolvedState) {
        selfAfterDialog->conflict_decision_reset_wps_inspection_state();
        selfAfterDialog->conflict_decision_sync_from_app();
        co_return;
    }

    selfAfterDialog->conflictDecisionBusy = true;
    selfAfterDialog->conflict_decision_apply_button_visibility_and_state();

    winrt::apartment_context uiCtx;
    ConflictDecisionExecOutput exec{};
    co_await winrt::resume_background();
    try {
        exec = conflict_decision_invoke_isolated_cli(settleArgs);
    } catch (...) {
        exec.ok = false;
        exec.exitCode = 1;
        exec.diag = L"settle-exec-exception";
    }
    co_await uiCtx;

    auto self = weak.get();
    if (!self || self->quitting || self->rebuilding) co_return;
    self->conflictDecisionBusy = false;

    auto settleResult = conflict_pending_decision_route::parse_wps_settle_output(
        exec.ok,
        static_cast<std::uint32_t>(exec.exitCode),
        exec.rawStdout,
        reviewedSnapshot);
    self->conflictDecisionLastSettle = settleResult;

    self->conflict_decision_render_wps_settle_rows(settleResult, exec.ok ? L"" : exec.diag);
    auto summaryMsg = self->conflict_decision_pick(
        conflict_pending_decision_route::settle_outcome_summary(settleResult.outcome));
    self->add_log(
        self->conflict_decision_tr(L"WPS explicit settle: ", L"WPS 显式结算：") + summaryMsg);
    self->settings_message(
        summaryMsg,
        settleResult.outcome ==
                conflict_pending_decision_route::WpsSettleOutcome::settled_existing_publication
            ? 0
            : 2);
    self->conflict_decision_sync_from_app();
}

UIElement conflict_decision_build_card() {
    conflict_decision_reset_wps_inspection_state();

    StackPanel body;
    body.Spacing(10);

    conflictDecisionInfoBar = InfoBar();
    conflictDecisionInfoBar.IsOpen(true);
    conflictDecisionInfoBar.IsClosable(false);
    conflictDecisionInfoBar.Severity(InfoBarSeverity::Warning);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionInfoBar, L"ConflictDecisionInfoBar");
    body.Children().Append(conflictDecisionInfoBar);

    StackPanel statusRow;
    statusRow.Orientation(Orientation::Horizontal);
    statusRow.Spacing(8);
    conflictDecisionProgress = ProgressRing();
    conflictDecisionProgress.Width(18);
    conflictDecisionProgress.Height(18);
    conflictDecisionProgress.IsActive(false);
    conflictDecisionProgress.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionProgress, L"ConflictDecisionProgress");
    statusRow.Children().Append(conflictDecisionProgress);

    conflictDecisionStatusText = raw_text(L"", 12);
    conflictDecisionStatusText.TextWrapping(TextWrapping::Wrap);
    conflictDecisionStatusText.IsTextSelectionEnabled(true);
    conflictDecisionStatusText.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionStatusText, L"ConflictDecisionStatusText");
    statusRow.Children().Append(conflictDecisionStatusText);
    body.Children().Append(statusRow);

    // Primary & secondary decision buttons (WinUI 3 AccentButtonStyle for key actions).
    StackPanel actionsRow;
    actionsRow.Orientation(Orientation::Horizontal);
    actionsRow.Spacing(8);

    conflictDecisionOpenFolderBtn = button(hstring(conflict_decision_tr(
        L"Open local sync folder", L"打开本地同步目录")));
    apply_accent_button(conflictDecisionOpenFolderBtn);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionOpenFolderBtn, L"ConflictDecisionOpenFolderBtn");
    conflictDecisionOpenFolderBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->open_folder(); });
        }
    });
    actionsRow.Children().Append(conflictDecisionOpenFolderBtn);

    conflictDecisionHistoryBtn = button(hstring(conflict_decision_tr(
        L"View & restore version history", L"查看并恢复历史版本")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionHistoryBtn, L"ConflictDecisionHistoryBtn");
    conflictDecisionHistoryBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            const int targetMode = self->child ? self->connectedWorkspaceMode : self->mode();
            self->choose_history_source(targetMode);
        }
    });
    actionsRow.Children().Append(conflictDecisionHistoryBtn);

    conflictDecisionRecheckBtn = button(hstring(conflict_decision_tr(
        L"Read-only recheck", L"只读重新核查")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionRecheckBtn, L"ConflictDecisionRecheckBtn");
    conflictDecisionRecheckBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->conflict_decision_run_ordinary_readonly_recheck(); });
        }
    });
    actionsRow.Children().Append(conflictDecisionRecheckBtn);

    conflictDecisionWpsInspectBtn = button(hstring(conflict_decision_tr(
        L"Inspect pending item (read-only)", L"只读检查待处理项")));
    apply_accent_button(conflictDecisionWpsInspectBtn);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionWpsInspectBtn, L"ConflictDecisionWpsInspectBtn");
    conflictDecisionWpsInspectBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_run_wps_inspect_async();
        }
    });
    actionsRow.Children().Append(conflictDecisionWpsInspectBtn);

    conflictDecisionWpsSettleBtn = button(hstring(conflict_decision_tr(
        L"Explicit settle…", L"显式结算…")));
    apply_danger_button(conflictDecisionWpsSettleBtn, settings_theme());
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionWpsSettleBtn, L"ConflictDecisionWpsSettleBtn");
    conflictDecisionWpsSettleBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_confirm_and_settle_wps_async();
        }
    });
    actionsRow.Children().Append(conflictDecisionWpsSettleBtn);

    conflictDecisionDisconnectBtn = button(hstring(conflict_decision_tr(
        L"Disconnect workspace", L"断开同步")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionDisconnectBtn, L"ConflictDecisionDisconnectBtn");
    conflictDecisionDisconnectBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && self->child) {
            self->safe([self] { self->stop_agent(false); });
        }
    });
    actionsRow.Children().Append(conflictDecisionDisconnectBtn);

    conflictDecisionActivityBtn = button(hstring(conflict_decision_tr(
        L"Open activity details", L"查看活动详情")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionActivityBtn, L"ConflictDecisionActivityBtn");
    conflictDecisionActivityBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] {
                self->show_settings(0);
                if (self->activityExpander) self->activityExpander.IsExpanded(true);
            });
        }
    });
    actionsRow.Children().Append(conflictDecisionActivityBtn);

    conflictDecisionSettingsBtn = button(hstring(conflict_decision_tr(
        L"Connection settings", L"连接设置")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionSettingsBtn, L"ConflictDecisionSettingsBtn");
    conflictDecisionSettingsBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->show_settings(1); });
        }
    });
    actionsRow.Children().Append(conflictDecisionSettingsBtn);

    conflictDecisionCopyResultBtn = button(hstring(conflict_decision_tr(
        L"Copy result", L"复制检查结果")));
    conflictDecisionCopyResultBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionCopyResultBtn, L"ConflictDecisionCopyResultBtn");
    conflictDecisionCopyResultBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            if (conflict_decision_copy_to_clipboard(self->conflictDecisionCopyableSummary)) {
                self->settings_message(
                    self->conflict_decision_tr(
                        L"Copied read-only inspection result to clipboard.",
                        L"已复制只读检查结果到剪贴板。"),
                    0);
            }
        }
    });
    actionsRow.Children().Append(conflictDecisionCopyResultBtn);

    ScrollViewer actionsScroll;
    actionsScroll.HorizontalScrollMode(ScrollMode::Auto);
    actionsScroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Auto);
    actionsScroll.VerticalScrollMode(ScrollMode::Disabled);
    actionsScroll.VerticalScrollBarVisibility(ScrollBarVisibility::Disabled);
    actionsScroll.Content(actionsRow);
    body.Children().Append(actionsScroll);

    conflictDecisionResultList = ListView();
    conflictDecisionResultList.SelectionMode(ListViewSelectionMode::Single);
    conflictDecisionResultList.IsItemClickEnabled(false);
    conflictDecisionResultList.MaxHeight(220);
    conflictDecisionResultList.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionResultList, L"ConflictDecisionResultList");
    Automation::AutomationProperties::SetName(
        conflictDecisionResultList,
        hstring(conflict_decision_tr(
            L"Read-only inspection and settlement results",
            L"只读检查与显式结算结果列表")));
    body.Children().Append(conflictDecisionResultList);

    conflictDecisionCard = card(body);
    conflictDecisionCard.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionCard, L"ConflictDecisionCard");
    conflictDecisionCard.ActualThemeChanged([weak = get_weak()](FrameworkElement const&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && !self->rebuilding &&
            self->conflictDecisionWpsSettleBtn) {
            apply_danger_button(self->conflictDecisionWpsSettleBtn, self->settings_theme());
        }
    });

    conflict_decision_sync_from_app();
    return conflictDecisionCard;
}
